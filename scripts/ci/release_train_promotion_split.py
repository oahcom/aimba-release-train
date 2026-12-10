"""Decoupled release-train promotion split to prevent Head-of-Line (HOL) blocking.

Reuses existing release-train primitives:
- `replay_verified_commits` (scripts/ci/release_train_integration.py)
- `bisect_batch` (scripts/ci/release_train_selection.py)
- `verify_rebased_review_evidence` & `_patch_id` (scripts/ci/release_train_integration_evidence.py)
- `run_phase2_promotion` & `assert_not_future_release_branch` (scripts/ci/release_train_phase2.py)
- `_write_tx_checkpoint` & `_clear_tx_checkpoint` (scripts/ci/release_train_locking.py)
"""
from __future__ import annotations

import inspect
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_promotion_split", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_promotion_split") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_promotion_split"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_promotion_split"):
        _scripts_ci_pkg.release_train_promotion_split = sys.modules["scripts.ci.release_train_promotion_split"]

from release_train_locking import _clear_tx_checkpoint, _load_tx_checkpoint, _write_tx_checkpoint
from release_train_integration_evidence import _patch_id
from release_train_owner_rejection import (
    DEFAULT_MAX_OWNER_REJECT_ROUNDS,
    ReplayConflictError,
    extract_owner_rejection_metadata,
    isolate_and_replay_remaining_prs,
    validate_rejection_decision,
)
from release_train_forward_fix import expand_rejected_prs_for_atomic_bundles
from release_train_phase2 import assert_not_future_release_branch, run_phase2_promotion
from release_train_promotion_isolation import (
    BaselineDriftError,
    IsolatedFailure,
    PromotionCandidate,
    PromotionSplitResult,
    _HEX40_RE,
    _can_fast_forward_prefix,
    _checkout_reset_staging,
    _is_empty_commit,
    _require_hex40,
    _resolve_candidate_commit_shas,
    _run_git,
    collect_promoted_patch_ids,
    filter_idempotent_candidates,
    isolate_and_build_promotion_head,
    verify_candidate_evidence,
)
from release_train_selection import format_release_notes

__all__ = [
    "BaselineDriftError",
    "IsolatedFailure",
    "PromotionCandidate",
    "PromotionSplitResult",
    "ReplayConflictError",
    "collect_promoted_patch_ids",
    "filter_idempotent_candidates",
    "verify_candidate_evidence",
    "isolate_and_build_promotion_head",
    "promote_decoupled_batch",
]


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


def _fetch_live_main_and_guard_drift(
    gh: Any,
    repo_dir: str,
    main_before: str,
    context_msg: str,
) -> None:
    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    live_main = _require_hex40(gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main")
    if live_main != main_before:
        raise BaselineDriftError(
            f"Baseline drift {context_msg}: origin/main moved ({main_before[:12]} -> {live_main[:12]}); "
            "aborted Fail-Closed without modifying official branches"
        )


def _resolve_today_exclude_refs(gh: Any, repo_dir: str, today_branch: str) -> Tuple[str, ...]:
    today_remote_ref = f"refs/remotes/origin/{today_branch}"
    if _run_git(repo_dir, ["rev-parse", "--verify", f"{today_remote_ref}^{{commit}}"]).returncode != 0:
        try:
            ls_today = gh._git_remote(
                ["ls-remote", "--heads", "origin", f"refs/heads/{today_branch}"],
                cwd=repo_dir,
            )
            if ls_today.strip():
                gh._git_remote(
                    ["fetch", "--no-tags", "origin", f"refs/heads/{today_branch}:{today_remote_ref}"],
                    cwd=repo_dir,
                )
        except Exception:
            pass
    today_resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{today_remote_ref}^{{commit}}"])
    if today_resolved.returncode == 0 and _HEX40_RE.fullmatch(today_resolved.stdout.strip()):
        return (today_resolved.stdout.strip().lower(),)
    return ()


def _unpromoted_result(
    *,
    main_before: str,
    today_branch: str,
    skipped_idempotent: Sequence[PromotionCandidate],
    all_ejected: Sequence[IsolatedFailure],
    diagnostics: Sequence[str],
    extra_diag: Optional[str] = None,
    owner_rejection_metadata: Optional[Dict[int, Dict[str, str]]] = None,
) -> PromotionSplitResult:
    diag_tuple = tuple([*diagnostics, extra_diag]) if extra_diag else tuple(diagnostics)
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
        diagnostics=diag_tuple,
        owner_rejection_metadata=dict(owner_rejection_metadata or {}),
    )


def _record_owner_rejections(
    actionable_rejected: Sequence[int],
    approval_decision: Any,
    accepted_candidates: Sequence[PromotionCandidate],
    target_sha: str,
    rejected_owners: Sequence[Any],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    all_ejected: List[IsolatedFailure],
) -> None:
    round_meta = extract_owner_rejection_metadata(approval_decision)
    reason_text = str(getattr(approval_decision, "reason", "") or "Rejected by Owner release approval gate")
    for pr_num in actionable_rejected:
        if pr_num in round_meta:
            owner_rejection_metadata[pr_num] = round_meta[pr_num]
        else:
            owner_rejection_metadata.setdefault(
                pr_num,
                {
                    "owner_id": ",".join(str(o) for o in rejected_owners) or "UNKNOWN",
                    "session_id": "unknown",
                    "summary": reason_text,
                    "release_sha": target_sha,
                },
            )
        cand_obj = next((c for c in accepted_candidates if c.pr_number == pr_num), None)
        all_ejected.append(
            IsolatedFailure(
                pr_number=pr_num,
                sha=cand_obj.sha if cand_obj is not None else target_sha,
                stage="owner_reject",
                reason=owner_rejection_metadata[pr_num].get("summary") or reason_text,
            )
        )


def _handle_non_approved_decision(
    approval_decision: Any,
    *,
    repo_dir: str,
    accepted_prs: Sequence[int],
    accepted_candidates: Sequence[PromotionCandidate],
    target_sha: str,
    main_before: str,
    today_branch: str,
    skipped_idempotent: Sequence[PromotionCandidate],
    all_ejected: List[IsolatedFailure],
    diagnostics: List[str],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
) -> Tuple[Optional[PromotionSplitResult], Tuple[int, ...]]:
    rejected_owners = getattr(approval_decision, "rejected_owners", ()) or ()
    raw_rejected_prs = getattr(approval_decision, "rejected_prs", ()) or ()
    is_explicit_batch_block = bool(getattr(approval_decision, "batch_block", False))
    if not rejected_owners and not raw_rejected_prs and not is_explicit_batch_block:
        return _unpromoted_result(
            main_before=main_before, today_branch=today_branch, skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected, diagnostics=diagnostics, extra_diag="owner_approval_denied",
            owner_rejection_metadata=owner_rejection_metadata,
        ), ()
    actionable_rejected, batch_block = validate_rejection_decision(approval_decision, active_pr_numbers=accepted_prs)
    if not batch_block:
        actionable_rejected = expand_rejected_prs_for_atomic_bundles(
            actionable_rejected,
            accepted_candidates,
            repo_dir=repo_dir,
        )
    if batch_block:
        diagnostics.append("owner_batch_block")
        return _unpromoted_result(
            main_before=main_before, today_branch=today_branch, skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected, diagnostics=diagnostics, extra_diag="owner_approval_denied",
            owner_rejection_metadata=owner_rejection_metadata,
        ), ()
    _record_owner_rejections(
        actionable_rejected, approval_decision, accepted_candidates, target_sha,
        rejected_owners, owner_rejection_metadata, all_ejected,
    )
    return None, actionable_rejected


def _run_owner_approval_isolation_loop(
    gh: Any,
    *,
    repo_dir: str,
    main_before: str,
    today_branch: str,
    staging_branch: str,
    target_sha: str,
    accepted_candidates: List[PromotionCandidate],
    skipped_idempotent: Sequence[PromotionCandidate],
    all_ejected: List[IsolatedFailure],
    diagnostics: List[str],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    owner_approval_callback: Callable[..., Tuple[str, Any, Sequence[int]]],
    verify_candidate_ci: Callable[[str, Sequence[PromotionCandidate]], Tuple[bool, List[str]]],
    sync_staging_ref: Optional[Callable[[str], Any]],
    partial_batch: bool,
    isolated_integrated: bool,
    max_owner_reject_rounds: int,
) -> Tuple[Optional[PromotionSplitResult], str, List[PromotionCandidate], bool, Dict[int, Dict[str, str]]]:
    max_rounds = max(1, int(max_owner_reject_rounds))
    owner_rejection_metadata: Dict[int, Dict[str, str]] = {}
    owner_isolated_any = False
    accepted_prs = [c.pr_number for c in accepted_candidates]

    for review_round in range(1, max_rounds + 1):
        if sync_staging_ref is not None:
            sync_staging_ref(target_sha)
        effective_partial = bool(partial_batch) or isolated_integrated or owner_isolated_any
        approved_sha, approval_decision, approved_prs = _invoke_owner_approval_callback(
            owner_approval_callback, target_sha, accepted_prs, staging_branch, partial_batch=effective_partial,
        )
        if approved_sha != target_sha:
            raise RuntimeError(
                f"Fail-Closed: Owner approval SHA mismatch (approved={str(approved_sha)[:12]}, target={target_sha[:12]})"
            )
        if getattr(approval_decision, "approved", None) is True:
            if list(approved_prs) != accepted_prs:
                raise RuntimeError("Fail-Closed: Owner approval PR set does not exactly match prepared accepted PRs")
            return None, target_sha, accepted_candidates, owner_isolated_any, owner_rejection_metadata

        stop_res, actionable_rejected = _handle_non_approved_decision(
            approval_decision,
            repo_dir=repo_dir,
            accepted_prs=accepted_prs, accepted_candidates=accepted_candidates,
            target_sha=target_sha, main_before=main_before, today_branch=today_branch,
            skipped_idempotent=skipped_idempotent, all_ejected=all_ejected,
            diagnostics=diagnostics, owner_rejection_metadata=owner_rejection_metadata,
        )
        if stop_res is not None:
            return stop_res, target_sha, accepted_candidates, owner_isolated_any, owner_rejection_metadata
        owner_isolated_any = True
        diagnostics.append(f"owner_reject_round_{review_round}=" + ",".join(f"#{n}" for n in actionable_rejected))
        if review_round >= max_rounds:
            raise RuntimeError(
                f"Fail-Closed: exceeded max_owner_reject_rounds ({max_rounds}) during Owner PR-level REJECT isolation"
            )

        target_sha, accepted_candidates = isolate_and_replay_remaining_prs(
            accepted_candidates,
            rejected_prs=actionable_rejected,
            base_sha=main_before,
            staging_branch=staging_branch,
            repo_dir=repo_dir,
            resolve_candidate_commits=_resolve_candidate_commit_shas,
            exclude_refs=exclude_refs,
            promoted_patch_ids=promoted_patch_ids,
        )
        accepted_prs = [c.pr_number for c in accepted_candidates]
        if not accepted_candidates or target_sha == main_before:
            return _unpromoted_result(
                main_before=main_before, today_branch=today_branch, skipped_idempotent=skipped_idempotent,
                all_ejected=all_ejected, diagnostics=diagnostics, extra_diag="owner_reject_all_isolated",
                owner_rejection_metadata=owner_rejection_metadata,
            ), target_sha, accepted_candidates, owner_isolated_any, owner_rejection_metadata

        ci_ok, ci_reasons = verify_candidate_ci(target_sha, accepted_candidates)
        if not ci_ok:
            raise RuntimeError(
                "Fail-Closed: isolated replay target failed Required CI before Owner re-review: "
                + ("; ".join(ci_reasons) or "unknown CI failure")
            )
        _fetch_live_main_and_guard_drift(gh, repo_dir, main_before, "during Owner REJECT isolation")

    return None, target_sha, accepted_candidates, owner_isolated_any, owner_rejection_metadata


def _finalize_split_phase2_promotion(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    today_branch: str,
    tag_base: str,
    main_before: str,
    target_sha: str,
    accepted_candidates: Sequence[PromotionCandidate],
    skipped_idempotent: Sequence[PromotionCandidate],
    all_ejected: Sequence[IsolatedFailure],
    diagnostics: Sequence[str],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    lock_path: Path,
    required_checks: Sequence[str],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    run_phase2_promotion_fn: Callable[..., str],
    on_promotion_started: Optional[Callable[[], None]],
    is_partial_batch: bool,
    now: Optional[datetime] = None,
) -> PromotionSplitResult:
    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    post_approval_main = _require_hex40(
        gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main"
    )
    if post_approval_main != main_before:
        raise BaselineDriftError(
            f"Baseline drift during Owner approval: origin/main moved ({main_before[:12]} -> {post_approval_main[:12]}); "
            "aborted Fail-Closed without writing checkpoint or modifying official branches"
        )
    accepted_prs = [c.pr_number for c in accepted_candidates]
    release_notes = format_release_notes(
        tag=tag_base, today_branch=today_branch, next_branch="",
        main_before=main_before, main_after=target_sha, accepted=accepted_prs,
        ejected=[{"number": f.pr_number, "reason": f"{f.stage}: {f.reason}"} for f in all_ejected],
        skipped=[(c.pr_number, "already_promoted_patch_id") for c in skipped_idempotent],
    )
    phase2_tx: Dict[str, Any] = {
        "repo": repo, "today_branch": today_branch, "next_branch": "",
        "tag_base": tag_base, "main_before": main_before, "target_sha": target_sha,
        "accepted": accepted_prs, "release_notes": release_notes, "completed_stages": [],
        "partial_batch": is_partial_batch,
    }
    write_tx_checkpoint(lock_path, phase2_tx)
    if on_promotion_started is not None:
        on_promotion_started()
    release_tag = run_phase2_promotion_fn(
        gh, repo_dir, phase2_tx, lock_path, required_checks,
        write_tx_checkpoint, clear_tx_checkpoint, lambda _gh, _old, _new: [],
        # Forward injected `now` consistently (when `now=None`, Phase 2 evaluates live CST wall clock).
        now=now,
    )
    return PromotionSplitResult(
        promoted=True,
        main_before=main_before,
        promoted_main=target_sha,
        today_branch=today_branch,
        release_tag=release_tag,
        accepted_prs=tuple(accepted_prs),
        accepted_shas=tuple(c.sha for c in accepted_candidates),
        skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
        ejected=tuple(all_ejected),
        diagnostics=tuple(diagnostics),
        owner_rejection_metadata=owner_rejection_metadata,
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
) -> PromotionSplitResult:
    """Orchestrate decoupled promotion with HOL isolation, patch-id idempotency, and Phase 2 sync."""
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
    exclude_refs = _resolve_today_exclude_refs(gh, repo_dir, today_branch)
    fetch_commit = fetch_candidate_commit or (
        lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=repo_dir)
    )
    remaining, skipped_idempotent, invalid_failures = filter_idempotent_candidates(
        candidates, repo_dir, promoted_patch_ids,
        fetch_commit=fetch_commit, base_sha=main_before, exclude_refs=exclude_refs,
    )
    if skipped_idempotent:
        diagnostics.append("skipped_idempotent_prs=" + ",".join(f"#{c.pr_number}" for c in skipped_idempotent))

    verified, evidence_failures = verify_candidate_evidence(
        remaining, repo=repo, repo_dir=repo_dir,
        review_verifier=review_verifier, session_verifier=session_verifier, fetch_commit=fetch_commit,
    )
    all_ejected: List[IsolatedFailure] = [*invalid_failures, *evidence_failures]
    if not verified:
        return _unpromoted_result(
            main_before=main_before, today_branch=today_branch,
            skipped_idempotent=skipped_idempotent, all_ejected=all_ejected, diagnostics=diagnostics,
        )

    target_sha, accepted_candidates, bisect_failures = isolate_and_build_promotion_head(
        verified, base_sha=main_before, staging_branch=staging_branch, repo_dir=repo_dir,
        verify_candidate_ci=verify_candidate_ci, batch_size=batch_size,
        exclude_refs=exclude_refs, promoted_patch_ids=promoted_patch_ids,
    )
    all_ejected.extend(bisect_failures)
    if not accepted_candidates or target_sha == main_before:
        return _unpromoted_result(
            main_before=main_before, today_branch=today_branch,
            skipped_idempotent=skipped_idempotent, all_ejected=all_ejected, diagnostics=diagnostics,
        )

    _fetch_live_main_and_guard_drift(gh, repo_dir, main_before, "before Phase 2")
    if owner_approval_callback is None:
        raise RuntimeError("Fail-Closed: exact-target Owner A-I approval callback is required before Phase 2")

    integrated_pr_numbers = {c.pr_number for c in candidates if not c.is_open_pr}
    isolated_integrated = any(f.pr_number in integrated_pr_numbers for f in all_ejected)
    early_result, target_sha, accepted_candidates, owner_isolated_any, owner_rejection_metadata = (
        _run_owner_approval_isolation_loop(
            gh, repo_dir=repo_dir, main_before=main_before, today_branch=today_branch,
            staging_branch=staging_branch, target_sha=target_sha,
            accepted_candidates=accepted_candidates, skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected, diagnostics=diagnostics, exclude_refs=exclude_refs,
            promoted_patch_ids=promoted_patch_ids, owner_approval_callback=owner_approval_callback,
            verify_candidate_ci=verify_candidate_ci, sync_staging_ref=sync_staging_ref,
            partial_batch=partial_batch, isolated_integrated=isolated_integrated,
            max_owner_reject_rounds=max_owner_reject_rounds,
        )
    )
    if early_result is not None:
        return early_result

    return _finalize_split_phase2_promotion(
        gh, repo=repo, repo_dir=repo_dir, today_branch=today_branch, tag_base=tag_base,
        main_before=main_before, target_sha=target_sha,
        accepted_candidates=accepted_candidates, skipped_idempotent=skipped_idempotent,
        all_ejected=all_ejected, diagnostics=diagnostics,
        owner_rejection_metadata=owner_rejection_metadata, lock_path=lock_path,
        required_checks=required_checks, write_tx_checkpoint=write_tx_checkpoint,
        clear_tx_checkpoint=clear_tx_checkpoint, run_phase2_promotion_fn=run_phase2_promotion_fn,
        on_promotion_started=on_promotion_started,
        is_partial_batch=bool(partial_batch) or isolated_integrated or owner_isolated_any,
        now=now,
    )
