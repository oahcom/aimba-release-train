"""Decoupled release-train promotion split to prevent Head-of-Line (HOL) blocking.

Reuses existing release-train primitives:
- `replay_verified_commits` (scripts/ci/release_train_integration.py)
- `bisect_batch` (scripts/ci/release_train_selection.py)
- `verify_rebased_review_evidence` & `_patch_id` (scripts/ci/release_train_evidence.py)
- `run_phase2_promotion` & `assert_not_future_release_branch` (scripts/ci/release_train_phase2.py)
- `_write_tx_checkpoint` & `_clear_tx_checkpoint` (scripts/ci/release_train_locking.py)
"""
from __future__ import annotations

import inspect
import re
import shutil
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git, resolve_open_pr_replay_commits
from release_train_integration import replay_verified_commits
from release_train_evidence import _patch_id, verify_rebased_review_evidence
from release_train_locking import _clear_tx_checkpoint, _load_tx_checkpoint, _write_tx_checkpoint
from owner_rejection import (
    DEFAULT_MAX_OWNER_REJECT_ROUNDS,
    ReplayConflictError,
    extract_owner_rejection_metadata,
    isolate_and_replay_remaining_prs,
    validate_rejection_decision,
)
from release_train_phase2 import assert_not_future_release_branch, run_phase2_promotion
from release_train_promotion_isolation import (
    CIQueueTimeoutError,
    SubsetProbeCache,
    _can_fast_forward_prefix,
    _checkout_reset_staging,
    _is_ci_queue_timeout,
    _is_empty_commit,
    _record_owner_rejections,
    _replay_after_owner_reject,
    _resolve_playable_atomic_units,
    _restore_checkout_and_delete_staging,
    _rollback_staging_on_error,
    _run_chunk_bisect_and_verify,
    _run_owner_approval_isolation_loop,
    _validate_and_snapshot_staging_state,
    run_bisect_probe,
)
from release_train_selection import bisect_batch, format_release_notes
try:
    from scripts.ci._release_train_parallel_split import (
        SpeculativeState,
        load_batch_telemetry,
        save_batch_telemetry,
    )
    from scripts.ci.gh_transient_retry import RateLimitExceededError
    from scripts.ci.release_train_signal_guard import get_active_signal_guard
    from scripts.ci.release_train_split_config import SplitExecutionConfig
    from scripts.ci.release_train_worktree_pool import CleanupWAL, WorktreePool
except ImportError:  # pragma: no cover
    from _release_train_parallel_split import (  # type: ignore[no-redef]
        SpeculativeState,
        load_batch_telemetry,
        save_batch_telemetry,
    )
    from gh_transient_retry import RateLimitExceededError  # type: ignore[no-redef]
    from release_train_signal_guard import get_active_signal_guard  # type: ignore[no-redef]
    from release_train_split_config import SplitExecutionConfig  # type: ignore[no-redef]
    from release_train_worktree_pool import CleanupWAL, WorktreePool  # type: ignore[no-redef]


class BaselineDriftError(RuntimeError):
    """Raised Fail-Closed when origin/main moves concurrently during promotion."""


@dataclass(frozen=True)
class PromotionCandidate:
    """Single audited candidate commit eligible for decoupled promotion."""

    sha: str
    pr_number: int
    head_sha: str
    comments: Sequence[Any] = ()
    subject: str = ""
    is_open_pr: bool = True


@dataclass(frozen=True)
class IsolatedFailure:
    """Structured diagnostic for a single commit isolated out of a batch."""

    pr_number: int
    sha: str
    stage: str  # "validation" | "evidence" | "replay" | "ci"
    reason: str


@dataclass(frozen=True)
class PromotionSplitResult:
    """Outcome of a decoupled promotion split run."""

    promoted: bool
    main_before: str
    promoted_main: str
    today_branch: str
    release_tag: Optional[str]
    accepted_prs: Tuple[int, ...]
    accepted_shas: Tuple[str, ...]
    skipped_idempotent_prs: Tuple[int, ...]
    ejected: Tuple[IsolatedFailure, ...]
    diagnostics: Tuple[str, ...]
    owner_rejection_metadata: Dict[int, Dict[str, str]] = field(default_factory=dict)
    today_branch_converged: bool = True
    issue_close_summary: Dict[str, Any] = field(default_factory=dict)


def collect_promoted_patch_ids(
    repo_dir: str,
    promoted_ref: str = "origin/main",
    *,
    lookback: int = 200,
) -> Set[str]:
    """Collect stable git patch-ids already present on promoted_ref for cross-round idempotency."""
    if lookback < 1:
        raise ValueError("lookback must be >= 1")
    rev = _run_git(repo_dir, ["rev-list", "--no-merges", "-n", str(lookback), promoted_ref])
    if rev.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot inspect {promoted_ref} history for patch-id idempotency: {rev.stderr.strip()}"
        )
    patch_ids: Set[str] = set()
    for line in rev.stdout.splitlines():
        sha = line.strip().lower()
        if not _HEX40_RE.fullmatch(sha):
            continue
        pid = _patch_id(sha, repo_dir)
        if pid:
            patch_ids.add(pid)
    return patch_ids


try:
    from scripts.ci._release_train_promotion_split_helpers import (
        classify_candidate_idempotency,
        execute_phase2_split_promotion,
        verify_single_candidate_evidence,
    )
except ImportError:
    from _release_train_promotion_split_helpers import (  # type: ignore[no-redef]
        classify_candidate_idempotency,
        execute_phase2_split_promotion,
        verify_single_candidate_evidence,
    )


def filter_idempotent_candidates(
    candidates: Sequence[PromotionCandidate],
    repo_dir: str,
    promoted_patch_ids: Set[str],
    *,
    fetch_commit: Optional[Callable[[str], Any]] = None,
    base_sha: Optional[str] = None,
    exclude_refs: Sequence[str] = (),
) -> Tuple[List[PromotionCandidate], List[PromotionCandidate], List[IsolatedFailure]]:
    """Skip candidates whose patch-id is already on promoted_main or duplicated in-batch."""
    remaining: List[PromotionCandidate] = []
    skipped_idempotent: List[PromotionCandidate] = []
    invalid: List[IsolatedFailure] = []
    seen_in_batch: Set[str] = set()

    for cand in candidates:
        status, failure = classify_candidate_idempotency(
            cand, repo_dir, promoted_patch_ids, seen_in_batch,
            fetch_commit=fetch_commit, base_sha=base_sha, exclude_refs=exclude_refs,
            hex40_re=_HEX40_RE, run_git_fn=_run_git, patch_id_fn=_patch_id,
            resolve_commits_fn=_resolve_candidate_commit_shas, isolated_failure_cls=IsolatedFailure,
        )
        if status == "invalid" and failure is not None:
            invalid.append(failure)
        elif status == "skipped":
            skipped_idempotent.append(cand)
        else:
            remaining.append(cand)

    return remaining, skipped_idempotent, invalid

def _resolve_candidate_commit_shas(
    repo_dir: str,
    cand: PromotionCandidate,
    base_sha: str,
    *,
    exclude_refs: Sequence[str] = (),
) -> Tuple[List[str], Optional[str]]:
    """Return ordered commit SHAs to replay atomically for a candidate PR (1 PR = 1 atomic commit)."""
    sha = str(cand.sha or "").strip().lower()
    if not cand.is_open_pr:
        return [sha], None
    return resolve_open_pr_replay_commits(
        repo_dir, sha, base_sha,
        pr_number=cand.pr_number, subject=cand.subject, exclude_refs=exclude_refs,
    )


def _invoke_owner_approval_callback(
    callback: Callable[..., Tuple[str, Any, Sequence[int]]],
    target_sha: str,
    accepted_prs: Sequence[int],
    staging_branch: str,
    *,
    partial_batch: bool = False,
) -> Tuple[str, Any, Sequence[int]]:
    """Call owner_approval_callback with staging_branch/partial_batch when accepted, preserving 2/3-arg compat."""
    side_effect = getattr(callback, "side_effect", None)
    sig_target = side_effect if callable(side_effect) else callback
    accepts_staging = False
    accepts_partial_batch = False
    try:
        params = list(inspect.signature(sig_target).parameters.values())
        positional = [
            p for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        accepts_staging = has_varargs or len(positional) >= 3
        accepts_partial_batch = has_varkw or any(
            p.name == "partial_batch"
            and p.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            for p in params
        )
    except (TypeError, ValueError):
        accepts_staging = False
        accepts_partial_batch = False
    kwargs: Dict[str, Any] = {"partial_batch": partial_batch} if accepts_partial_batch else {}
    if accepts_staging:
        return callback(target_sha, accepted_prs, staging_branch, **kwargs)
    return callback(target_sha, accepted_prs, **kwargs)


_CHERRY_PICK_FOOTER_RE = re.compile(r"\(cherry picked from commit ([0-9a-f]{40})\)", re.IGNORECASE)


def verify_candidate_evidence(
    candidates: Sequence[PromotionCandidate],
    *,
    repo: str,
    repo_dir: str,
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]] = None,
    fetch_commit: Optional[Callable[[str], Any]] = None,
) -> Tuple[List[PromotionCandidate], List[IsolatedFailure]]:
    """Verify each candidate's review evidence independently to avoid HOL blocking."""
    if not callable(review_verifier):
        raise ValueError("review_verifier must be callable")
    verified: List[PromotionCandidate] = []
    failures: List[IsolatedFailure] = []
    for cand in candidates:
        ok, reason = verify_single_candidate_evidence(
            cand, repo=repo, repo_dir=repo_dir,
            review_verifier=review_verifier, session_verifier=session_verifier,
            fetch_commit=fetch_commit, run_git_fn=_run_git,
            verify_evidence_fn=verify_rebased_review_evidence,
            cherry_pick_footer_re=_CHERRY_PICK_FOOTER_RE,
        )
        if ok:
            verified.append(cand)
        else:
            failures.append(IsolatedFailure(
                pr_number=cand.pr_number,
                sha=cand.sha,
                stage="evidence",
                reason=reason or "review evidence verification failed",
            ))
    return verified, failures

def isolate_and_build_promotion_head(
    candidates: Sequence[PromotionCandidate],
    *,
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    batch_size: int = 4,
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
    convergence_ref: Optional[str] = None,
    split_config: Optional[SplitExecutionConfig] = None,
    wal: Optional[CleanupWAL] = None,
    telemetry_path: Optional[Path] = None,
) -> Tuple[str, List[PromotionCandidate], List[IsolatedFailure]]:
    """Build a verified promotion head via chunked bisect_batch + replay_verified_commits.

    Rolls back staging_branch to base_sha on any unisolatable or infrastructure error.
    """
    if not callable(verify_candidate_ci):
        raise ValueError("verify_candidate_ci must be callable")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")

    clean_base, branch_ref, original_ref, original_sha = _validate_and_snapshot_staging_state(
        repo_dir, base_sha, staging_branch
    )
    atomic_units, candidate_commits, ejected = _resolve_playable_atomic_units(
        candidates,
        repo_dir=repo_dir,
        clean_base=clean_base,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        resolve_candidate_commits_fn=_resolve_candidate_commit_shas,
        isolated_failure_cls=IsolatedFailure,
        patch_id_fn=_patch_id,
    )
    orig_order = {(c.pr_number, c.sha.lower()): idx for idx, c in enumerate(candidates)}
    current_base = clean_base
    accepted: List[PromotionCandidate] = []

    use_parallel_cfg = split_config is not None and split_config.speculative_mode != "serial_legacy"
    telemetry = load_batch_telemetry(telemetry_path, split_config) if use_parallel_cfg and split_config is not None else None
    spec_state: Optional[SpeculativeState] = None
    max_lanes = 1
    if use_parallel_cfg and split_config is not None and telemetry is not None:
        rec_window, max_lanes = telemetry.recommended_window_and_lanes(split_config)
        eff_window = min(batch_size, rec_window) if batch_size < rec_window else rec_window
        spec_state = SpeculativeState(
            current_window=max(1, eff_window),
            min_window=min(split_config.speculative_min_batch_size, max(1, eff_window)),
            max_window=max(split_config.promotion_batch_size, batch_size),
            shrink_factor=split_config.speculative_shrink_factor,
            mode=split_config.speculative_mode,
        )

    wt_pool: Optional[WorktreePool] = None
    wt_root: Optional[Path] = None
    if use_parallel_cfg and max_lanes > 1:
        wt_root = Path(repo_dir).parent / f"wt-pool-{uuid.uuid4().hex[:8]}"
        wt_pool = WorktreePool(repo_dir, wt_root, wal=wal, guard=get_active_signal_guard())

    hit_throttle_or_timeout = False
    completed_cleanly = False
    try:
        _checkout_reset_staging(repo_dir, staging_branch, clean_base)
        idx = 0
        while idx < len(atomic_units):
            step = spec_state.current_window if spec_state is not None else batch_size
            chunk_units = atomic_units[idx : idx + max(1, step)]
            idx += len(chunk_units)
            current_base, chunk_accepted, chunk_ejected = _run_chunk_bisect_and_verify(
                chunk_units=chunk_units,
                chunk_base=current_base,
                repo_dir=repo_dir,
                staging_branch=staging_branch,
                candidate_commits=candidate_commits,
                orig_order=orig_order,
                total_candidates=len(candidates),
                verify_candidate_ci=verify_candidate_ci,
                isolated_failure_cls=IsolatedFailure,
                convergence_ref=convergence_ref,
                split_config=split_config if use_parallel_cfg else None,
                spec_state=spec_state,
                worktree_pool=wt_pool,
                max_lanes=max_lanes,
            )
            ejected.extend(chunk_ejected)
            accepted.extend(chunk_accepted)
        completed_cleanly = True
    except Exception as exc:
        if isinstance(exc, (CIQueueTimeoutError, RateLimitExceededError)):
            hit_throttle_or_timeout = True
        _rollback_staging_on_error(repo_dir, staging_branch, branch_ref, clean_base)
        raise
    finally:
        if wt_pool is not None:
            wt_pool.cleanup_all()
        if wt_root is not None and wt_root.exists() and not wt_root.is_symlink():
            shutil.rmtree(wt_root, ignore_errors=True)
        if telemetry is not None and split_config is not None and (completed_cleanly or hit_throttle_or_timeout):
            telemetry.record_outcome(
                total_units=len(atomic_units),
                failed_units=len(ejected),
                hit_throttle_or_timeout=hit_throttle_or_timeout,
                cfg=split_config,
            )
            save_batch_telemetry(telemetry_path, telemetry)
        _restore_checkout_and_delete_staging(
            repo_dir, staging_branch, branch_ref, original_ref, original_sha
        )

    return current_base, accepted, ejected


def _make_unpromoted_result(
    *,
    main_before: str,
    today_branch: str,
    skipped_idempotent: Sequence[PromotionCandidate],
    all_ejected: Sequence[IsolatedFailure],
    diagnostics: Sequence[str],
    owner_rejection_metadata: Optional[Dict[int, Dict[str, str]]] = None,
) -> PromotionSplitResult:
    return PromotionSplitResult(
        promoted=False,
        main_before=main_before,
        promoted_main=main_before,
        today_branch=today_branch,
        release_tag=None,
        accepted_prs=(),
        accepted_shas=(),
        skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
        ejected=tuple(all_ejected),
        diagnostics=tuple(diagnostics),
        owner_rejection_metadata=dict(owner_rejection_metadata or {}),
    )


def _resolve_today_exclude_refs(
    gh: Any,
    repo_dir: str,
    today_branch: str,
) -> Tuple[Tuple[str, ...], Optional[str]]:
    """Resolve today_branch remote snapshot SHA for open-PR commit exclusion."""
    exclude_refs_list: List[str] = []
    today_remote_ref = f"refs/remotes/origin/{today_branch}"
    fetched_today = False
    if _run_git(repo_dir, ["rev-parse", "--verify", f"{today_remote_ref}^{{commit}}"]).returncode != 0:
        ls_today = gh._git_remote(
            ["ls-remote", "--heads", "origin", f"refs/heads/{today_branch}"],
            cwd=repo_dir,
        )
        if ls_today.strip():
            gh._git_remote(
                ["fetch", "--no-tags", "origin", f"refs/heads/{today_branch}:{today_remote_ref}"],
                cwd=repo_dir,
            )
            fetched_today = True
    today_resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{today_remote_ref}^{{commit}}"])
    today_snapshot_sha: Optional[str] = None
    if today_resolved.returncode == 0 and _HEX40_RE.fullmatch(today_resolved.stdout.strip()):
        today_snapshot_sha = today_resolved.stdout.strip().lower()
        exclude_refs_list.append(today_snapshot_sha)
    elif fetched_today:
        raise RuntimeError(
            f"Fail-Closed: fetched {today_branch} but could not resolve {today_remote_ref} to a valid commit SHA: "
            f"{today_resolved.stderr.strip() or today_resolved.stdout.strip()!r}"
        )
    return tuple(exclude_refs_list), today_snapshot_sha


def _guard_origin_main_unchanged(
    gh: Any,
    repo_dir: str,
    main_before: str,
    drift_message_prefix: str,
    drift_message_suffix: str,
) -> None:
    """Fetch origin/main and raise BaselineDriftError if it moved since main_before."""
    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    live_main = _require_hex40(gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main")
    if live_main != main_before:
        raise BaselineDriftError(
            f"{drift_message_prefix}: origin/main moved ({main_before[:12]} -> {live_main[:12]}); "
            f"{drift_message_suffix}"
        )


def promote_decoupled_batch(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    today_branch: str,
    tag_base: str,
    candidates: Sequence[PromotionCandidate],
    lock_path: Path,
    required_checks: Sequence[str],
    review_verifier: Callable[..., Tuple[bool, str]],
    verify_candidate_ci: Callable[[str, Sequence[PromotionCandidate]], Tuple[bool, List[str]]],
    session_verifier: Optional[Callable[..., Any]] = None,
    batch_size: int = 4,
    idempotency_lookback: int = 200,
    expected_main_sha: Optional[str] = None,
    now: Optional[datetime] = None,
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any] = _write_tx_checkpoint,
    clear_tx_checkpoint: Callable[[Path], Any] = _clear_tx_checkpoint,
    run_phase2_promotion_fn: Callable[..., str] = run_phase2_promotion,
    on_promotion_started: Optional[Callable[[], None]] = None,
    fetch_candidate_commit: Optional[Callable[[str], Any]] = None,
    owner_approval_callback: Optional[Callable[..., Tuple[str, Any, Sequence[int]]]] = None,
    staging_branch: Optional[str] = None,
    partial_batch: bool = False,
    sync_staging_ref: Optional[Callable[[str], Any]] = None,
    max_owner_reject_rounds: int = DEFAULT_MAX_OWNER_REJECT_ROUNDS,
    split_config: Optional[SplitExecutionConfig] = None,
    wal: Optional[CleanupWAL] = None,
    convergence_ref_override: Optional[str] = None,
) -> PromotionSplitResult:
    """Orchestrate decoupled promotion with HOL isolation, patch-id idempotency, and Phase 2 sync.

    Guarantees:
    - Never creates future release/YYYY-MM-(DD+1) branches (Fail-Closed via assert_not_future_release_branch).
    - Skips already-promoted patches across rounds via stable git `_patch_id()`.
    - Isolates bad commits (evidence, replay conflict, CI) so verified commits still promote.
    - Aborts Fail-Closed with rollback on origin/main baseline drift (TOCTOU).
    """
    assert_not_future_release_branch(today_branch, now=now)
    if _load_tx_checkpoint(lock_path) is not None:
        raise RuntimeError(
            f"Fail-Closed: existing unfinished Phase 2 checkpoint for {lock_path}; "
            "recover pending promotion before starting a new split batch"
        )
    staging_branch = staging_branch or today_branch.replace("release/", "release-staging/split-", 1)
    diagnostics: List[str] = []

    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    main_before = _require_hex40(gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "origin/main")
    if expected_main_sha is not None:
        exp = _require_hex40(expected_main_sha, "expected_main_sha")
        if main_before != exp:
            raise BaselineDriftError(
                f"Baseline drift before promotion: expected origin/main={exp[:12]}, live={main_before[:12]}"
            )

    promoted_patch_ids = collect_promoted_patch_ids(repo_dir, "FETCH_HEAD", lookback=idempotency_lookback)
    exclude_refs, today_snapshot_sha = _resolve_today_exclude_refs(gh, repo_dir, today_branch)

    fetch_commit = fetch_candidate_commit or (
        lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=repo_dir)
    )
    remaining, skipped_idempotent, invalid_failures = filter_idempotent_candidates(
        candidates,
        repo_dir,
        promoted_patch_ids,
        fetch_commit=fetch_commit,
        base_sha=main_before,
        exclude_refs=exclude_refs,
    )
    if skipped_idempotent:
        diagnostics.append(
            "skipped_idempotent_prs=" + ",".join(f"#{c.pr_number}" for c in skipped_idempotent)
        )

    verified, evidence_failures = verify_candidate_evidence(
        remaining,
        repo=repo,
        repo_dir=repo_dir,
        review_verifier=review_verifier,
        session_verifier=session_verifier,
        fetch_commit=fetch_commit,
    )
    all_ejected: List[IsolatedFailure] = [*invalid_failures, *evidence_failures]
    if not verified:
        return _make_unpromoted_result(
            main_before=main_before,
            today_branch=today_branch,
            skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected,
            diagnostics=diagnostics,
        )

    telemetry_path = lock_path.parent / "batch_telemetry.json" if split_config is not None else None
    effective_convergence_ref = today_snapshot_sha
    if (
        partial_batch
        and convergence_ref_override
        and today_snapshot_sha
        and not any(c.is_open_pr for c in candidates)
    ):
        norm_override = str(convergence_ref_override).strip().lower()
        if (
            _HEX40_RE.fullmatch(norm_override)
            and _run_git(repo_dir, ["merge-base", "--is-ancestor", norm_override, today_snapshot_sha]).returncode == 0
        ):
            effective_convergence_ref = norm_override
    target_sha, accepted_candidates, bisect_failures = isolate_and_build_promotion_head(
        verified,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        verify_candidate_ci=verify_candidate_ci,
        batch_size=batch_size,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        convergence_ref=effective_convergence_ref,
        split_config=split_config,
        wal=wal,
        telemetry_path=telemetry_path,
    )
    all_ejected.extend(bisect_failures)
    if not accepted_candidates or target_sha == main_before:
        return _make_unpromoted_result(
            main_before=main_before,
            today_branch=today_branch,
            skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected,
            diagnostics=diagnostics,
        )

    _guard_origin_main_unchanged(
        gh,
        repo_dir,
        main_before,
        "Baseline drift before Phase 2",
        "aborted Fail-Closed without modifying official branches",
    )
    if owner_approval_callback is None:
        raise RuntimeError("Fail-Closed: exact-target Owner A-I approval callback is required before Phase 2")

    integrated_pr_numbers = {c.pr_number for c in candidates if not c.is_open_pr}
    isolated_integrated = any(f.pr_number in integrated_pr_numbers for f in all_ejected)

    (
        early_result,
        target_sha,
        accepted_candidates,
        accepted_prs,
        owner_rejection_metadata,
        owner_isolated_any,
    ) = _run_owner_approval_isolation_loop(
        gh,
        repo_dir=repo_dir,
        main_before=main_before,
        today_branch=today_branch,
        staging_branch=staging_branch,
        target_sha=target_sha,
        accepted_candidates=accepted_candidates,
        skipped_idempotent=skipped_idempotent,
        all_ejected=all_ejected,
        diagnostics=diagnostics,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        verify_candidate_ci=verify_candidate_ci,
        owner_approval_callback=owner_approval_callback,
        sync_staging_ref=sync_staging_ref,
        partial_batch=partial_batch,
        isolated_integrated=isolated_integrated,
        max_owner_reject_rounds=max_owner_reject_rounds,
        resolve_candidate_commits_fn=_resolve_candidate_commit_shas,
        invoke_owner_approval_fn=_invoke_owner_approval_callback,
        guard_main_unchanged_fn=_guard_origin_main_unchanged,
        unpromoted_result_fn=_make_unpromoted_result,
        isolated_failure_cls=IsolatedFailure,
        convergence_ref=effective_convergence_ref,
    )
    if early_result is not None:
        return early_result

    _guard_origin_main_unchanged(
        gh,
        repo_dir,
        main_before,
        "Baseline drift during Owner approval",
        "aborted Fail-Closed without writing checkpoint or modifying official branches",
    )

    effective_partial = bool(partial_batch) or isolated_integrated or owner_isolated_any
    return execute_phase2_split_promotion(
        gh,
        repo=repo,
        repo_dir=repo_dir,
        today_branch=today_branch,
        tag_base=tag_base,
        main_before=main_before,
        target_sha=target_sha,
        accepted_candidates=accepted_candidates,
        accepted_prs=accepted_prs,
        skipped_idempotent=skipped_idempotent,
        all_ejected=all_ejected,
        diagnostics=diagnostics,
        owner_rejection_metadata=owner_rejection_metadata,
        today_snapshot_sha=today_snapshot_sha,
        effective_partial=effective_partial,
        lock_path=lock_path,
        required_checks=required_checks,
        now=now,
        write_tx_checkpoint=write_tx_checkpoint,
        clear_tx_checkpoint=clear_tx_checkpoint,
        run_phase2_promotion_fn=run_phase2_promotion_fn,
        on_promotion_started=on_promotion_started,
        format_release_notes_fn=format_release_notes,
        promotion_split_result_cls=PromotionSplitResult,
    )
