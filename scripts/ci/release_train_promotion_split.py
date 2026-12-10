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
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_owner_rejection import (
    DEFAULT_MAX_OWNER_REJECT_ROUNDS,
    ReplayConflictError,
    extract_owner_rejection_metadata,
    isolate_and_replay_remaining_prs,
    isolate_and_replay_with_cascade_recovery,
    prescreen_manifest_base_pointers,
    validate_rejection_decision,
)
from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git
from release_train_integration import replay_verified_commits
from release_train_forward_fix import (
    chunk_atomic_units,
    expand_rejected_prs_for_atomic_bundles,
    group_atomic_candidate_units,
    resolve_promotion_split_superseding,
)
from release_train_integration_evidence import _patch_id, verify_rebased_review_evidence
from release_train_locking import _clear_tx_checkpoint, _load_tx_checkpoint, _write_tx_checkpoint
from release_train_phase2 import assert_not_future_release_branch, run_phase2_promotion
from release_train_selection import bisect_batch, format_release_notes

class BaselineDriftError(RuntimeError):
    """Raised Fail-Closed when origin/main moves concurrently during promotion."""


class CIQueueTimeoutError(RuntimeError):
    """Raised Fail-Closed when required CI checks remain queued/pending past timeout.

    Distinct from code/test failures so bisection never splits a healthy batch or
    multiplies GitHub Actions queue congestion during runner starvation.
    """


def _is_ci_queue_timeout(reasons: Sequence[str]) -> bool:
    cleaned = [str(r or "").strip() for r in (reasons or ()) if str(r or "").strip()]
    if not cleaned:
        return False
    return all(
        r.startswith("timeout after ") or r.lower().endswith(":cancelled")
        for r in cleaned
    )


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


def _is_empty_commit(repo_dir: str, sha: str) -> bool:
    """Return True only when a single-parent commit has the exact same tree as its parent."""
    parents = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha])
    if parents.returncode != 0:
        return False
    fields = parents.stdout.split()
    if len(fields) != 2:
        return False
    cur_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[0]}^{{tree}}"])
    par_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[1]}^{{tree}}"])
    return (
        cur_tree.returncode == 0
        and par_tree.returncode == 0
        and cur_tree.stdout.strip() == par_tree.stdout.strip()
    )


def _can_fast_forward_prefix(
    repo_dir: str,
    base_sha: str,
    commit_shas: Sequence[str],
) -> Optional[str]:
    """Return tip SHA if commit_shas is an exact contiguous first-parent prefix on base_sha."""
    if not commit_shas:
        return None
    normalized = [str(s or "").strip().lower() for s in commit_shas]
    if any(not _HEX40_RE.fullmatch(s) for s in normalized):
        return None
    tip_sha = normalized[-1]
    anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip_sha])
    if anc.returncode != 0:
        return None
    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip_sha}"])
    if rev.returncode != 0:
        return None
    actual = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
    return tip_sha if actual == normalized else None


def _find_patch_equivalent_staging_tip(
    repo_dir: str,
    base_sha: str,
    subset_shas: Sequence[str],
    reusable_staging_shas: Sequence[str],
) -> Optional[str]:
    """Return an existing remote staging tip SHA if base_sha..tip has the exact ordered patch-ids of subset_shas."""
    if not subset_shas or not reusable_staging_shas:
        return None
    expected_pids = [_patch_id(s, repo_dir) for s in subset_shas]
    if any(p is None for p in expected_pids):
        return None
    for raw_tip in reusable_staging_shas:
        tip = str(raw_tip or "").strip().lower()
        if not _HEX40_RE.fullmatch(tip):
            continue
        if _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip]).returncode != 0:
            continue
        merges = _run_git(repo_dir, ["rev-list", "--merges", f"{base_sha}..{tip}"])
        if merges.returncode != 0 or merges.stdout.strip():
            continue
        rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip}"])
        if rev.returncode != 0:
            continue
        actual_shas = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
        if len(actual_shas) != len(expected_pids):
            continue
        actual_pids = [_patch_id(s, repo_dir) for s in actual_shas]
        if actual_pids == expected_pids:
            return tip
    return None


def _checkout_reset_staging(repo_dir: str, staging_branch: str, target_sha: str) -> None:
    co = _run_git(repo_dir, ["checkout", "-B", staging_branch, target_sha])
    if co.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot checkout {staging_branch} at {target_sha[:12]}: {co.stderr.strip()}"
        )
    rst = _run_git(repo_dir, ["reset", "--hard", target_sha])
    if rst.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot reset {staging_branch} to {target_sha[:12]}: {rst.stderr.strip()}"
        )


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
        sha = str(cand.sha or "").strip().lower()
        if not _HEX40_RE.fullmatch(sha):
            invalid.append(IsolatedFailure(
                pr_number=cand.pr_number,
                sha=str(cand.sha or ""),
                stage="validation",
                reason="candidate commit SHA is not a valid 40-char hex SHA",
            ))
            continue
        resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
        if resolved.returncode != 0 and fetch_commit is not None:
            try:
                fetch_commit(sha)
            except Exception:
                pass
            resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
        if resolved.returncode != 0:
            invalid.append(IsolatedFailure(
                pr_number=cand.pr_number,
                sha=sha,
                stage="validation",
                reason=f"candidate commit object unavailable: {resolved.stderr.strip() or sha[:12]}",
            ))
            continue
        if base_sha is not None and cand.is_open_pr:
            commit_shas, err = _resolve_candidate_commit_shas(
                repo_dir, cand, base_sha, exclude_refs=exclude_refs,
            )
            if err is not None:
                invalid.append(IsolatedFailure(
                    pr_number=cand.pr_number,
                    sha=sha,
                    stage="validation",
                    reason=err,
                ))
                continue
            raw_pids = [_patch_id(csha, repo_dir) for csha in commit_shas]
            if any(p is None for p in raw_pids):
                # Fail-Closed: cannot prove idempotency when patch-id is unavailable; retain candidate.
                seen_in_batch.update(p for p in raw_pids if p is not None)
            else:
                pids = [p for p in raw_pids if p is not None]
                if raw_pids and all(p in promoted_patch_ids or p in seen_in_batch for p in pids):
                    skipped_idempotent.append(cand)
                    continue
                seen_in_batch.update(pids)
        else:
            pid = _patch_id(sha, repo_dir)
            if pid is not None and (pid in promoted_patch_ids or pid in seen_in_batch):
                skipped_idempotent.append(cand)
                continue
            if pid is not None:
                seen_in_batch.add(pid)
        remaining.append(cand)

    return remaining, skipped_idempotent, invalid


def _resolve_candidate_commit_shas(
    repo_dir: str,
    cand: PromotionCandidate,
    base_sha: str,
    *,
    exclude_refs: Sequence[str] = (),
) -> Tuple[List[str], Optional[str]]:
    """Return ordered commit SHAs to replay atomically for a candidate PR."""
    sha = str(cand.sha or "").strip().lower()
    if not cand.is_open_pr:
        return [sha], None
    mb = _run_git(repo_dir, ["merge-base", base_sha, sha])
    if mb.returncode != 0:
        return [], f"cannot determine merge-base for PR #{cand.pr_number}: {mb.stderr.strip() or sha[:12]}"
    rev_spec = [sha, f"^{base_sha}"]
    for ex_ref in exclude_refs:
        clean_ex = str(ex_ref or "").strip()
        if clean_ex:
            rev_spec.append(f"^{clean_ex}")
    merges = _run_git(repo_dir, ["rev-list", "--merges", *rev_spec])
    if merges.returncode != 0:
        return [], f"cannot inspect merge commits for PR #{cand.pr_number}: {merges.stderr.strip() or sha[:12]}"
    if merges.stdout.strip():
        return [], f"merge_commit_requires_linear_history: PR #{cand.pr_number} contains merge commit(s)"
    rev = _run_git(repo_dir, ["rev-list", "--reverse", *rev_spec])
    if rev.returncode != 0:
        return [], f"cannot enumerate commits for PR #{cand.pr_number}: {rev.stderr.strip() or sha[:12]}"
    commits = [line.strip().lower() for line in rev.stdout.splitlines() if _HEX40_RE.fullmatch(line.strip())]
    return commits, None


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
        ok, reason, _verified_via = verify_rebased_review_evidence(
            cand.comments,
            cand.head_sha,
            cand.sha,
            review_verifier=review_verifier,
            session_verifier=session_verifier,
            pr_number=cand.pr_number,
            repo=repo,
            repo_dir=repo_dir,
            fetch_commit=fetch_commit,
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
    return resolve_promotion_split_superseding(
        candidates,
        verified,
        failures,
        repo=repo,
        repo_dir=repo_dir,
        review_verifier=review_verifier,
        session_verifier=session_verifier,
        fetch_commit=fetch_commit,
        verify_rebased_fn=verify_rebased_review_evidence,
    )


def isolate_and_build_promotion_head(
    candidates: Sequence[PromotionCandidate],
    *,
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    verify_candidate_ci: Callable[[str, Sequence[PromotionCandidate]], Tuple[bool, List[str]]],
    batch_size: int = 4,
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
    reusable_staging_shas: Sequence[str] = (),
) -> Tuple[str, List[PromotionCandidate], List[IsolatedFailure]]:
    """Build a verified promotion head via chunked bisect_batch + replay_verified_commits.

    Rolls back staging_branch to base_sha on any unisolatable or infrastructure error.
    """
    if not callable(verify_candidate_ci):
        raise ValueError("verify_candidate_ci must be callable")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    clean_base = _require_hex40(base_sha, "base_sha")
    branch_ref = f"refs/heads/{staging_branch}"
    existing_branch = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if existing_branch.returncode == 0:
        raise RuntimeError(f"Fail-Closed: temporary staging branch already exists: {staging_branch}")
    if existing_branch.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    original_branch = _run_git(repo_dir, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    original_ref = original_branch.stdout.strip() if original_branch.returncode == 0 else ""
    original_sha = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if original_sha.returncode != 0:
        raise RuntimeError("Fail-Closed: cannot preserve original checkout before staging")
    original_sha = original_sha.stdout.strip()
    current_base = clean_base
    accepted: List[PromotionCandidate] = []
    ejected: List[IsolatedFailure] = []
    candidate_commits: Dict[Tuple[int, str], List[str]] = {}
    atomic_units: List[Tuple[PromotionCandidate, ...]] = []
    skip_pids = set(promoted_patch_ids or ())
    for unit in group_atomic_candidate_units(candidates, repo_dir=repo_dir):
        unit_shas: Dict[Tuple[int, str], List[str]] = {}
        unit_errors: Dict[Tuple[int, str], str] = {}
        empty_members: List[PromotionCandidate] = []
        for cand in unit:
            shas, err = _resolve_candidate_commit_shas(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
            if err is not None:
                unit_errors[(cand.pr_number, cand.sha.lower())] = err
                continue
            if cand.is_open_pr:
                filtered_shas: List[str] = []
                for csha in shas:
                    pid = _patch_id(csha, repo_dir)
                    if pid is not None and pid in skip_pids:
                        continue
                    if pid is None and _is_empty_commit(repo_dir, csha):
                        continue
                    filtered_shas.append(csha)
                shas = filtered_shas
            if not shas:
                empty_members.append(cand)
                continue
            unit_shas[(cand.pr_number, cand.sha.lower())] = shas
        if unit_errors:
            bundle_reason = "; ".join(f"#{pr}: {r}" for (pr, _), r in unit_errors.items())
            for cand in unit:
                reason = unit_errors.get((cand.pr_number, cand.sha.lower())) or f"atomic_bundle_aborted: {bundle_reason}"
                ejected.append(IsolatedFailure(pr_number=cand.pr_number, sha=cand.sha, stage="replay", reason=reason))
            continue
        if empty_members:
            if unit_shas:
                missing_prs = ", ".join(f"#{c.pr_number}" for c in empty_members)
                for cand in unit:
                    ejected.append(IsolatedFailure(
                        pr_number=cand.pr_number, sha=cand.sha, stage="replay",
                        reason=f"atomic_bundle_aborted: member(s) {missing_prs} resolved to zero playable commits",
                    ))
            continue
        candidate_commits.update(unit_shas)
        atomic_units.append(unit)

    orig_order = {(c.pr_number, c.sha.lower()): idx for idx, c in enumerate(candidates)}

    def _flatten_units(unit_subset: Sequence[Tuple[PromotionCandidate, ...]]) -> List[PromotionCandidate]:
        return sorted(
            (c for unit in unit_subset for c in unit),
            key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), len(candidates)),
        )

    def run_git_for_replay(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return _run_git(repo_dir, args)

    try:
        _checkout_reset_staging(repo_dir, staging_branch, clean_base)
        for chunk_units in chunk_atomic_units(atomic_units, batch_size):
            chunk_base = current_base
            verified_subset_sha: Dict[Tuple[str, ...], str] = {}
            conflict_shas: Set[str] = set()
            conflict_prs: Set[int] = set()

            def test_subset(subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
                _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
                subset_shas = [
                    csha
                    for c in subset
                    for csha in candidate_commits[(c.pr_number, c.sha.lower())]
                ]
                ff_tip = _can_fast_forward_prefix(repo_dir, chunk_base, subset_shas)
                if ff_tip is None and reusable_staging_shas:
                    ff_tip = _find_patch_equivalent_staging_tip(
                        repo_dir, chunk_base, subset_shas, reusable_staging_shas
                    )
                if ff_tip is not None:
                    _checkout_reset_staging(repo_dir, staging_branch, ff_tip)
                    replay_bad: List[Dict[str, Any]] = []
                else:
                    payload = [
                        {"commit": {"sha": csha}, "pr_number": c.pr_number}
                        for c in subset
                        for csha in candidate_commits[(c.pr_number, c.sha.lower())]
                    ]
                    _replayed, replay_bad = replay_verified_commits(payload, run_git_for_replay)
                if replay_bad:
                    reasons: List[str] = []
                    for item in replay_bad:
                        bad_sha = str(item.get("commit") or "").strip().lower()
                        if bad_sha:
                            conflict_shas.add(bad_sha)
                        bad_num = item.get("number")
                        if bad_num is not None:
                            conflict_prs.add(int(bad_num))
                        reasons.append(f"replay conflict on PR #{item.get('number')}: {item.get('reason')}")
                    _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
                    return False, reasons

                head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
                if head_proc.returncode != 0:
                    raise RuntimeError(f"Fail-Closed: cannot resolve staging HEAD: {head_proc.stderr.strip()}")
                cand_sha = _require_hex40(head_proc.stdout, "staging HEAD")
                ok, ci_reasons = verify_candidate_ci(cand_sha, subset)
                if not ok and _is_ci_queue_timeout(ci_reasons or ()):
                    raise CIQueueTimeoutError(
                        f"Fail-Closed CI queue/pending timeout for {cand_sha[:12]} (skipping bisection): "
                        + "; ".join(str(r) for r in (ci_reasons or ()))
                    )
                if ok:
                    verified_subset_sha[tuple(c.sha.lower() for c in subset)] = cand_sha
                return bool(ok), list(ci_reasons or [])

            def test_unit_subset(unit_subset: Sequence[Tuple[PromotionCandidate, ...]]) -> Tuple[bool, List[str]]:
                return test_subset(_flatten_units(unit_subset))

            ok_units, bad_units = bisect_batch(chunk_units, test_unit_subset)
            ok_items = _flatten_units(ok_units)
            for bad_unit, reasons in bad_units:
                for bad_cand in bad_unit:
                    stage = "replay" if (bad_cand.pr_number in conflict_prs or bad_cand.sha.lower() in conflict_shas) else "ci"
                    ejected.append(IsolatedFailure(
                        pr_number=bad_cand.pr_number,
                        sha=bad_cand.sha,
                        stage=stage,
                        reason="; ".join(reasons) or f"{stage} verification failed",
                    ))

            if not ok_items:
                _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
                continue

            subset_key = tuple(c.sha.lower() for c in ok_items)
            cached_sha = verified_subset_sha.get(subset_key)
            if cached_sha:
                _checkout_reset_staging(repo_dir, staging_branch, cached_sha)
                current_base = cached_sha
                accepted.extend(ok_items)
                continue

            # Deterministic fallback verification when bisect combined without cache hit
            comb_ok, comb_reasons = test_subset(ok_items)
            if not comb_ok:
                _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
                raise RuntimeError(
                    "Fail-Closed: surviving bisected subset failed deterministic re-verification: "
                    + ("; ".join(comb_reasons) or "unknown error")
                )
            current_base = verified_subset_sha[subset_key]
            accepted.extend(ok_items)
    except Exception:
        branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            _checkout_reset_staging(repo_dir, staging_branch, clean_base)
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
        raise
    finally:
        restore = _run_git(repo_dir, ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha])
        if restore.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot restore checkout after staging: {restore.stderr.strip()}")
        branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            deleted = _run_git(repo_dir, ["branch", "-D", staging_branch])
            if deleted.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot clean temporary staging branch {staging_branch}: {deleted.stderr.strip()}")
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}: {branch_state.stderr.strip()}")

    return current_base, accepted, ejected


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
    reusable_staging_shas: Sequence[str] = (),
    isolate_owner_replay_conflicts: bool = False,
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
    exclude_refs = tuple(exclude_refs_list)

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
        )

    verified, hygiene_isolated = prescreen_manifest_base_pointers(
        verified,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        resolve_candidate_commits=_resolve_candidate_commit_shas,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
    )
    if hygiene_isolated:
        for h_item in hygiene_isolated:
            all_ejected.append(
                IsolatedFailure(
                    pr_number=int(h_item["pr_number"]),
                    sha=str(h_item.get("sha") or ""),
                    stage=str(h_item.get("stage") or "hygiene"),
                    reason=str(h_item.get("reason") or "manifest_base_pointer_policy"),
                )
            )
        diagnostics.append(
            "manifest_base_pointer_prescreen_isolated="
            + ",".join(f"#{int(it['pr_number'])}" for it in hygiene_isolated)
        )
        print(
            "INFO: local manifest base-pointer prescreen isolated PR(s): "
            + ", ".join(f"#{int(it['pr_number'])}" for it in hygiene_isolated),
            file=sys.stderr,
        )
    if not verified:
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
        )

    target_sha, accepted_candidates, bisect_failures = isolate_and_build_promotion_head(
        verified,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        verify_candidate_ci=verify_candidate_ci,
        batch_size=batch_size,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        reusable_staging_shas=reusable_staging_shas,
    )
    all_ejected.extend(bisect_failures)

    if not accepted_candidates or target_sha == main_before:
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
        )

    # TOCTOU Baseline Drift Guard before Phase 2 remote writes
    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    live_main = _require_hex40(gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main")
    if live_main != main_before:
        raise BaselineDriftError(
            f"Baseline drift before Phase 2: origin/main moved ({main_before[:12]} -> {live_main[:12]}); "
            "aborted Fail-Closed without modifying official branches"
        )

    accepted_prs = [c.pr_number for c in accepted_candidates]
    if owner_approval_callback is None:
        raise RuntimeError("Fail-Closed: exact-target Owner A-I approval callback is required before Phase 2")
    max_rounds = max(1, int(max_owner_reject_rounds))
    owner_rejection_metadata: Dict[int, Dict[str, str]] = {}
    owner_isolated_any = False
    integrated_pr_numbers = {c.pr_number for c in candidates if not c.is_open_pr}
    isolated_integrated = any(f.pr_number in integrated_pr_numbers for f in all_ejected)

    for review_round in range(1, max_rounds + 1):
        if sync_staging_ref is not None:
            sync_staging_ref(target_sha)
        effective_partial_batch = bool(partial_batch) or isolated_integrated or owner_isolated_any
        approved_sha, approval_decision, approved_prs = _invoke_owner_approval_callback(
            owner_approval_callback,
            target_sha,
            accepted_prs,
            staging_branch,
            partial_batch=effective_partial_batch,
        )
        if approved_sha != target_sha:
            raise RuntimeError(
                f"Fail-Closed: Owner approval SHA mismatch (approved={str(approved_sha)[:12]}, target={target_sha[:12]})"
            )
        if getattr(approval_decision, "approved", None) is True:
            if list(approved_prs) != accepted_prs:
                raise RuntimeError("Fail-Closed: Owner approval PR set does not exactly match prepared accepted PRs")
            break

        # Owner did not approve: check whether this is a structured REJECT vs missing/non-rejection failure
        rejected_owners = getattr(approval_decision, "rejected_owners", ()) or ()
        raw_rejected_prs = getattr(approval_decision, "rejected_prs", ()) or ()
        is_explicit_batch_block = bool(getattr(approval_decision, "batch_block", False))
        if not rejected_owners and not raw_rejected_prs and not is_explicit_batch_block:
            return PromotionSplitResult(
                promoted=False, main_before=main_before, promoted_main=main_before,
                today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
                skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
                ejected=tuple(all_ejected),
                diagnostics=tuple([*diagnostics, "owner_approval_denied"]),
                owner_rejection_metadata=owner_rejection_metadata,
            )

        actionable_rejected, batch_block = validate_rejection_decision(
            approval_decision,
            active_pr_numbers=accepted_prs,
        )
        if not batch_block:
            actionable_rejected = expand_rejected_prs_for_atomic_bundles(
                actionable_rejected,
                accepted_candidates,
                repo_dir=repo_dir,
            )
        if batch_block:
            diagnostics.append("owner_batch_block")
            return PromotionSplitResult(
                promoted=False, main_before=main_before, promoted_main=main_before,
                today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
                skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
                ejected=tuple(all_ejected),
                diagnostics=tuple([*diagnostics, "owner_approval_denied"]),
                owner_rejection_metadata=owner_rejection_metadata,
            )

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
        owner_isolated_any = True
        diagnostics.append(
            f"owner_reject_round_{review_round}=" + ",".join(f"#{n}" for n in actionable_rejected)
        )

        if review_round >= max_rounds:
            raise RuntimeError(
                f"Fail-Closed: exceeded max_owner_reject_rounds ({max_rounds}) during Owner PR-level REJECT isolation"
            )

        if isolate_owner_replay_conflicts:
            target_sha, accepted_candidates, cascade_isolated = isolate_and_replay_with_cascade_recovery(
                accepted_candidates,
                rejected_prs=actionable_rejected,
                base_sha=main_before,
                staging_branch=staging_branch,
                repo_dir=repo_dir,
                resolve_candidate_commits=_resolve_candidate_commit_shas,
                exclude_refs=exclude_refs,
                promoted_patch_ids=promoted_patch_ids,
            )
            for c_item in cascade_isolated:
                all_ejected.append(
                    IsolatedFailure(
                        pr_number=int(c_item["pr_number"]),
                        sha=str(c_item.get("sha") or ""),
                        stage=str(c_item.get("stage") or "replay"),
                        reason=str(c_item.get("reason") or "replay_conflict_cascade"),
                    )
                )
            if cascade_isolated:
                diagnostics.append(
                    f"owner_reject_round_{review_round}_cascade="
                    + ",".join(f"#{int(it['pr_number'])}" for it in cascade_isolated)
                )
        else:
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
            return PromotionSplitResult(
                promoted=False, main_before=main_before, promoted_main=main_before,
                today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
                skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
                ejected=tuple(all_ejected),
                diagnostics=tuple([*diagnostics, "owner_reject_all_isolated"]),
                owner_rejection_metadata=owner_rejection_metadata,
            )

        # Verify Required CI on the newly isolated replay target before Owner re-review
        ci_ok, ci_reasons = verify_candidate_ci(target_sha, accepted_candidates)
        if not ci_ok:
            raise RuntimeError(
                "Fail-Closed: isolated replay target failed Required CI before Owner re-review: "
                + ("; ".join(ci_reasons) or "unknown CI failure")
            )

        # Mid-loop TOCTOU Baseline Drift Guard before next Owner review round
        gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
        mid_main = _require_hex40(gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main")
        if mid_main != main_before:
            raise BaselineDriftError(
                f"Baseline drift during Owner REJECT isolation: origin/main moved ({main_before[:12]} -> {mid_main[:12]}); "
                "aborted Fail-Closed without modifying official branches"
            )

    # Second TOCTOU Baseline Drift Guard after Owner A-I approval window, before checkpoint/Phase 2
    gh._git_remote(["fetch", "origin", "main"], cwd=repo_dir)
    post_approval_main = _require_hex40(
        gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=repo_dir), "live origin/main"
    )
    if post_approval_main != main_before:
        raise BaselineDriftError(
            f"Baseline drift during Owner approval: origin/main moved ({main_before[:12]} -> {post_approval_main[:12]}); "
            "aborted Fail-Closed without writing checkpoint or modifying official branches"
        )

    release_notes = format_release_notes(
        tag=tag_base,
        today_branch=today_branch,
        next_branch="",
        main_before=main_before,
        main_after=target_sha,
        accepted=accepted_prs,
        ejected=[{"number": f.pr_number, "reason": f"{f.stage}: {f.reason}"} for f in all_ejected],
        skipped=[(c.pr_number, "already_promoted_patch_id") for c in skipped_idempotent],
    )
    effective_partial = bool(partial_batch) or isolated_integrated or owner_isolated_any
    phase2_tx: Dict[str, Any] = {
        "repo": repo,
        "today_branch": today_branch,
        "next_branch": "",
        "tag_base": tag_base,
        "main_before": main_before,
        "target_sha": target_sha,
        "accepted": accepted_prs,
        "release_notes": release_notes,
        "completed_stages": [],
        "partial_batch": effective_partial,
    }
    if today_snapshot_sha is not None and not effective_partial:
        phase2_tx["expected_today_sha"] = today_snapshot_sha
    write_tx_checkpoint(lock_path, phase2_tx)
    if on_promotion_started is not None:
        on_promotion_started()
    release_tag = run_phase2_promotion_fn(
        gh,
        repo_dir,
        phase2_tx,
        lock_path,
        required_checks,
        write_tx_checkpoint,
        clear_tx_checkpoint,
        lambda _gh, _old, _new: [],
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
