"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import concurrent.futures
import inspect
import subprocess
import sys
import tempfile
import threading
import time
import os
import json
import hashlib
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from owner_rejection import notify_rejected_integrated_prs
from release_train_promotion_split import (
    PromotionCandidate, PromotionSplitResult, _invoke_owner_approval_callback, promote_decoupled_batch,
)
try:
    from scripts.ci._release_train_promotion_split_helpers import (
        CleanupWAL,
        DEFAULT_MAX_CI_PROBES_PER_CYCLE,
        DEFAULT_MIN_CORE_RATE_REMAINING,
        resolve_pending_cleanup_dir,
        warn_legacy_track_b_env_vars,
    )
    from scripts.ci.gh_transient_retry import RateLimitExceededError
    from scripts.ci.release_train_signal_guard import RunCancelledError, get_active_signal_guard
    from scripts.ci._release_train_promotion_isolation_helpers import validate_bisect_stagger_seconds
    from scripts.ci._release_train_integrated_conflict_guard import (
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )
except ImportError:  # pragma: no cover
    from _release_train_promotion_split_helpers import (  # type: ignore[no-redef]
        CleanupWAL,
        DEFAULT_MAX_CI_PROBES_PER_CYCLE,
        DEFAULT_MIN_CORE_RATE_REMAINING,
        resolve_pending_cleanup_dir,
        warn_legacy_track_b_env_vars,
    )
    from gh_transient_retry import RateLimitExceededError  # type: ignore[no-redef]
    from release_train_signal_guard import RunCancelledError, get_active_signal_guard  # type: ignore[no-redef]
    from _release_train_promotion_isolation_helpers import validate_bisect_stagger_seconds  # type: ignore[no-redef]
    from _release_train_integrated_conflict_guard import (  # type: ignore[no-redef]
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )


def promote_approved_candidates(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    lock_path: Path,
    today_branch: str,
    tag_base: str,
    expected_main_sha: str,
    accepted_prs: Sequence[int],
    candidate_prs: Sequence[Any],
    required_checks: Sequence[str],
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    batch_size: int,
    timeout_per_pr: int,
    now: datetime,
    wait_for_checks: Callable[..., Tuple[bool, List[str]]],
    on_promotion_started: Callable[[], None],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    run_phase2_promotion: Callable[..., str],
    owner_approval_callback: Callable[..., Tuple[str, Any, Sequence[int]]],
    partial_batch: bool = False,
    integrated_pr_numbers: Sequence[int] = (),
    integrated_commit_shas: Optional[Dict[int, str]] = None,
    preverified_ci_shas: Optional[Sequence[str]] = None,
    convergence_ref_override: Optional[str] = None,
    default_branch: str = "main",
) -> PromotionSplitResult:
    """Prepare candidates, obtain exact-target A-I approval, then execute Phase 2."""
    candidates, pr_by_sha = _build_promotion_candidates(
        accepted_prs, candidate_prs, integrated_pr_numbers, integrated_commit_shas,
    )
    if not candidates:
        return _empty_promotion_result(expected_main_sha, today_branch)

    warn_legacy_track_b_env_vars()

    staging_prefix = today_branch.replace("release/", "release-staging/split-", 1)
    local_staging_branch = f"{staging_prefix}-{uuid.uuid4().hex[:10]}"
    wal = CleanupWAL(resolve_pending_cleanup_dir(lock_file=lock_path), repo_dir=repo_dir, repo=repo)
    staging_mgr = _StagingRefManager(
        gh, repo_dir=repo_dir, staging_prefix=staging_prefix, required_checks=required_checks,
        timeout_per_pr=timeout_per_pr, wait_for_checks=wait_for_checks, preverified_ci_shas=preverified_ci_shas,
        wal=wal,
    )

    try:
        def _owner_approval_with_real_branch(
            target_sha: str,
            prepared_prs: Sequence[int],
            split_staging_branch: Optional[str] = None,
            partial_batch: bool = False,
        ) -> Tuple[str, Any, Sequence[int]]:
            effective_branch = staging_mgr.active_remote_branch or split_staging_branch or local_staging_branch
            return _invoke_owner_approval_callback(
                owner_approval_callback,
                target_sha,
                prepared_prs,
                effective_branch,
                partial_batch=bool(partial_batch),
            )

        return promote_decoupled_batch(
            gh,
            repo=repo,
            repo_dir=repo_dir,
            today_branch=today_branch,
            tag_base=tag_base,
            candidates=candidates,
            lock_path=lock_path,
            required_checks=required_checks,
            review_verifier=review_verifier,
            verify_candidate_ci=staging_mgr.verify_candidate_ci_isolated,
            session_verifier=session_verifier,
            batch_size=batch_size,
            expected_main_sha=expected_main_sha,
            now=now,
            write_tx_checkpoint=write_tx_checkpoint,
            clear_tx_checkpoint=clear_tx_checkpoint,
            run_phase2_promotion_fn=run_phase2_promotion,
            on_promotion_started=on_promotion_started,
            fetch_candidate_commit=lambda sha: _fetch_candidate_commit(gh, repo_dir, pr_by_sha, sha),
            owner_approval_callback=_owner_approval_with_real_branch,
            staging_branch=local_staging_branch,
            partial_batch=partial_batch,
            sync_staging_ref=staging_mgr.sync_ref,
            convergence_ref_override=convergence_ref_override,
            **({"default_branch": default_branch} if default_branch != "main" else {}),
        )
    finally:
        guard = get_active_signal_guard()
        cleanup_budget = guard.remaining_cleanup_budget(floor_seconds=2.0) if guard is not None else 12.0
        staging_mgr.cleanup(budget_seconds=cleanup_budget)
        wal.finalize_if_empty()


def _resolve_promote_extra_kwargs(
    promote_fn: Any, convergence_ref_override: Optional[str], default_branch: str,
) -> Dict[str, Any]:
    extra: Dict[str, Any] = {}
    try:
        params = inspect.signature(promote_fn).parameters
    except (TypeError, ValueError):
        params = None
    has_varkw = bool(params and any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()))
    if convergence_ref_override and params is not None and ("convergence_ref_override" in params or has_varkw):
        extra["convergence_ref_override"] = convergence_ref_override
    if default_branch != "main":
        if params is None or not ("default_branch" in params or has_varkw):
            raise RuntimeError(f"promote_fn does not support non-main default_branch {default_branch!r}")
        extra["default_branch"] = default_branch
    return extra


def run_decoupled_promotion_with_owner_gate(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    lock_path: Path,
    today_branch: str,
    staging_branch: str,
    tag_base: str,
    main_sha: str,
    last_good_sha: str,
    integrated_prs: Sequence[Any],
    surviving_prs: Sequence[Any],
    active_required: Sequence[str],
    timeout_per_pr: int,
    batch_size: int,
    target_now: datetime,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    ejected: List[Dict[str, Any]],
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    verify_review_evidence_fn: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    run_owner_approval_gate_fn: Callable[..., Tuple[Any, ...]],
    on_promotion_started: Callable[[], None],
    write_tx_checkpoint_fn: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint_fn: Callable[[Path], Any],
    run_phase2_promotion_fn: Callable[..., str],
    promote_fn: Callable[..., PromotionSplitResult] = promote_approved_candidates,
    skipped: Optional[List[Tuple[int, str]]] = None,
    partial_batch: bool = False,
    integrated_commit_shas: Optional[Dict[int, str]] = None,
    preverified_ci_shas: Optional[Sequence[str]] = None,
    convergence_ref_override: Optional[str] = None,
    phase2_meta_out: Optional[Dict[str, Any]] = None,
    default_branch: str = "main",
) -> Tuple[str, List[int], Any, List[Dict[str, Any]], List[str], str, Optional[str], bool]:
    """Bind A-I owner approval to the exact prepared split SHA and run decoupled Phase 2."""
    approval_decision: Any = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"
    candidates = [*integrated_prs, *surviving_prs]
    by_number = {p.number: p for p in candidates}
    integrated_nums = {p.number for p in integrated_prs}
    surviving_nums = {p.number for p in surviving_prs}
    outer_partial_batch = bool(partial_batch)

    def approve_prepared_target(
        target_sha: str,
        prepared_prs: Sequence[int],
        split_staging_branch: Optional[str] = None,
        partial_batch: Optional[bool] = None,
    ) -> Tuple[str, Any, Sequence[int]]:
        nonlocal last_good_sha, approval_decision, approval_diagnostics
        nonlocal impacted_module_owners, chief_owner
        exact_integrated, exact_surviving = _resolve_exact_candidates(prepared_prs, by_number, integrated_nums)
        effective_staging_branch = split_staging_branch or staging_branch
        effective_partial_batch = outer_partial_batch if partial_batch is None else bool(partial_batch)
        (
            approved_sha, gate_accepted, approval_decision, approval_diagnostics,
            impacted_module_owners, chief_owner,
        ) = run_owner_approval_gate_fn(
            gh, repo, repo_dir, main_sha, main_sha, target_sha, today_branch,
            effective_staging_branch, exact_integrated, exact_surviving, active_required,
            timeout_per_pr=timeout_per_pr, chatgpt_eval_cmd=chatgpt_eval_cmd,
            approval_issue=approval_issue, session_db=session_db,
            push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
            ejected=ejected, verify_owner_session_fn=verify_owner_session_fn,
            preserve_target_sha=True, partial_batch=effective_partial_batch,
        )
        last_good_sha = approved_sha
        return approved_sha, approval_decision, gate_accepted

    promote_extra_kwargs = _resolve_promote_extra_kwargs(promote_fn, convergence_ref_override, default_branch)
    split_result = promote_fn(
        gh, repo=repo, repo_dir=repo_dir, lock_path=lock_path,
        today_branch=today_branch, tag_base=tag_base, expected_main_sha=main_sha,
        accepted_prs=[p.number for p in candidates], candidate_prs=candidates,
        required_checks=active_required, review_verifier=verify_review_evidence_fn,
        session_verifier=session_verifier, batch_size=batch_size, timeout_per_pr=timeout_per_pr,
        now=target_now, wait_for_checks=wait_for_checks_fn,
        on_promotion_started=on_promotion_started, write_tx_checkpoint=write_tx_checkpoint_fn,
        clear_tx_checkpoint=clear_tx_checkpoint_fn, run_phase2_promotion=run_phase2_promotion_fn,
        owner_approval_callback=approve_prepared_target,
        partial_batch=partial_batch,
        integrated_pr_numbers=sorted(integrated_nums),
        integrated_commit_shas=integrated_commit_shas,
        preverified_ci_shas=preverified_ci_shas,
        **promote_extra_kwargs,
    )
    accepted = list(split_result.accepted_prs)
    rejected_integrated_prs = _process_ejected_items(
        gh, split_result.ejected, today_branch=today_branch,
        surviving_nums=surviving_nums, integrated_nums=integrated_nums, ejected=ejected,
        main_sha=main_sha, lock_file=lock_path,
    )
    if rejected_integrated_prs:
        notify_rejected_integrated_prs(
            gh,
            rejected_integrated_prs,
            metadata_by_pr=getattr(split_result, "owner_rejection_metadata", {}) or {},
            today_branch=today_branch,
        )
    if skipped is not None:
        for pr_num in split_result.skipped_idempotent_prs:
            skipped.append((pr_num, "already_promoted_patch_id"))
    if phase2_meta_out is not None:
        phase2_meta_out["today_branch_converged"] = bool(
            getattr(split_result, "today_branch_converged", True)
        )
        phase2_meta_out["issue_close_summary"] = dict(
            getattr(split_result, "issue_close_summary", None) or {}
        )
        phase2_meta_out["promotion_diagnostics"] = list(getattr(split_result, "diagnostics", ()) or ())
        phase2_meta_out["promotion_idempotent_noop"] = _is_all_candidates_idempotent_noop(split_result, candidates)
    final_sha = split_result.promoted_main if split_result.promoted else last_good_sha
    return (
        final_sha, accepted, approval_decision, approval_diagnostics,
        impacted_module_owners, chief_owner, split_result.release_tag, split_result.promoted,
    )


def _is_all_candidates_idempotent_noop(split_result: Any, candidates: Sequence[Any]) -> bool:
    if getattr(split_result, "promoted", True) or (getattr(split_result, "accepted_prs", ()) or ()) or (getattr(split_result, "ejected", ()) or ()):
        return False
    skipped_ids = {int(p) for p in (getattr(split_result, "skipped_idempotent_prs", ()) or ()) if p is not None}
    cand_ids = {int(c.number) for c in candidates}
    return bool(cand_ids) and cand_ids <= skipped_ids


def _build_promotion_candidates(
    accepted_prs: Sequence[int], candidate_prs: Sequence[Any],
    integrated_pr_numbers: Sequence[int], integrated_commit_shas: Optional[Dict[int, str]],
) -> Tuple[List[PromotionCandidate], Dict[str, int]]:
    accepted_set = set(accepted_prs)
    integrated_set = set(integrated_pr_numbers)
    integrated_sha_map = {int(k): str(v) for k, v in (integrated_commit_shas or {}).items() if v}
    candidates: List[PromotionCandidate] = []
    pr_by_sha: Dict[str, int] = {}
    for pr in candidate_prs:
        if pr.number not in accepted_set:
            continue
        is_integrated = pr.number in integrated_set
        cand_sha = integrated_sha_map.get(pr.number, pr.head_sha) if is_integrated else pr.head_sha
        candidates.append(PromotionCandidate(
            sha=cand_sha, pr_number=pr.number, head_sha=pr.head_sha,
            comments=pr.comments, subject=pr.title, is_open_pr=not is_integrated,
            attested_by_pr=getattr(pr, "attested_by_pr", None),
            attested_by_promoted_main_pr=getattr(pr, "attested_by_promoted_main_pr", False) is True,
            attested_by_promoted_main_sha=str(getattr(pr, "attested_by_promoted_main_sha", "") or ""),
        ))
        pr_by_sha[str(pr.head_sha).lower()] = pr.number
        pr_by_sha[str(cand_sha).lower()] = pr.number
    return candidates, pr_by_sha


def _empty_promotion_result(expected_main_sha: str, today_branch: str) -> PromotionSplitResult:
    return PromotionSplitResult(
        promoted=False, main_before=expected_main_sha, promoted_main=expected_main_sha,
        today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
        skipped_idempotent_prs=(), ejected=(), diagnostics=("no_candidates",),
    )


def _fetch_candidate_commit(gh: Any, repo_dir: str, pr_by_sha: Dict[str, int], sha: str) -> None:
    pr_number = pr_by_sha.get(str(sha).lower())
    if pr_number is None:
        raise RuntimeError(f"Fail-Closed: no trusted PR ref for candidate commit {str(sha)[:12]}")
    gh._git_remote(["fetch", "--no-tags", "origin", f"refs/pull/{pr_number}/head"], cwd=repo_dir)


def _is_lease_rejection(exc: Exception) -> bool:
    msg = str(exc).lower()
    return any(tok in msg for tok in ("stale info", "[rejected]", "cannot lock ref", "non-fast-forward", "fetch first"))


def _sleep_stagger_cancellable(
    stagger_val: float,
    eff_cancel: Optional[threading.Event],
    guard: Any,
    clean_sha: str,
) -> None:
    if stagger_val <= 0.0:
        return
    deadline = time.monotonic() + stagger_val
    while True:
        if (eff_cancel is not None and eff_cancel.is_set()) or (guard is not None and guard.is_cancelled()):
            raise RunCancelledError(f"cancelled during stagger before pushing {clean_sha[:12]}")
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return
        step = min(0.05, remaining)
        if eff_cancel is not None:
            if eff_cancel.wait(timeout=step):
                raise RunCancelledError(f"cancelled during stagger before pushing {clean_sha[:12]}")
        else:
            time.sleep(step)


class _StagingRefManager:
    """Thread-safe tracker for concurrent per-lane split-CI staging branches with lease cleanup."""

    def __init__(
        self, gh: Any, *, repo_dir: str, staging_prefix: str, required_checks: Sequence[str],
        timeout_per_pr: int, wait_for_checks: Callable[..., Tuple[bool, List[str]]],
        preverified_ci_shas: Optional[Sequence[str]],
        max_ci_probes_per_cycle: int = DEFAULT_MAX_CI_PROBES_PER_CYCLE,
        min_core_rate_remaining: int = DEFAULT_MIN_CORE_RATE_REMAINING,
        wal: Optional[CleanupWAL] = None,
    ) -> None:
        self.gh = gh
        self.repo_dir = repo_dir
        self.staging_prefix = staging_prefix
        self.required_checks = required_checks
        self.timeout_per_pr = timeout_per_pr
        self.wait_for_checks = wait_for_checks
        self.preverified_set = {str(s).strip().lower() for s in (preverified_ci_shas or ()) if s and str(s).strip()}
        self.max_ci_probes_per_cycle = max(1, int(max_ci_probes_per_cycle))
        self.min_core_rate_remaining = max(0, int(min_core_rate_remaining))
        self.wal = wal
        self._lock = threading.RLock()
        self.active_remote_branch: Optional[str] = None
        self.last_remote_sha = ""
        self.tracked_remote_branches: Dict[str, Set[str]] = {}
        self.in_flight_branches: Set[str] = set()
        self._closed = False
        self._probe_count = 0
        self._last_rate_check_mono = 0.0

    def _raise_if_cancelled_or_closed(
        self, clean_sha: str, eff_cancel: Optional[threading.Event], guard: Any, stage: str,
    ) -> None:
        with self._lock:
            is_closed = self._closed
        if is_closed or (eff_cancel is not None and eff_cancel.is_set()) or (guard is not None and guard.is_cancelled()):
            raise RunCancelledError(f"cancelled/closed {stage} {clean_sha[:12]}")

    def _allocate_fresh_remote_branch(self) -> str:
        with self._lock:
            branch = f"{self.staging_prefix}-{uuid.uuid4().hex[:10]}"
            while branch in self.tracked_remote_branches or branch in self.in_flight_branches:
                branch = f"{self.staging_prefix}-{uuid.uuid4().hex[:10]}"
            self.in_flight_branches.add(branch)
        try:
            existing_ref = self.gh._git_remote(
                ["ls-remote", "--heads", "origin", f"refs/heads/{branch}"], cwd=self.repo_dir,
            )
        except BaseException:
            with self._lock:
                self.in_flight_branches.discard(branch)
            raise
        if existing_ref.strip():
            with self._lock:
                self.in_flight_branches.discard(branch)
            raise RuntimeError(f"Fail-Closed: split CI staging branch already exists: {branch}")
        return branch

    def _delete_remote_staging_branch(
        self, branch: str, allowed_shas: Set[str], *, push_timeout: int = 30,
    ) -> bool:
        def _git_remote_cleanup(subargs: Sequence[str], *, timeout: Optional[int] = None) -> str:
            kw: Dict[str, Any] = {"cwd": self.repo_dir}
            if timeout is not None:
                kw["timeout"] = timeout
            try:
                params = inspect.signature(self.gh._git_remote).parameters
                if "allow_during_cleanup" in params or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
                ):
                    kw["allow_during_cleanup"] = True
            except (TypeError, ValueError):
                pass
            return self.gh._git_remote(subargs, **kw)

        try:
            current = _git_remote_cleanup(
                ["ls-remote", "--heads", "origin", f"refs/heads/{branch}"],
            ).strip().split()
            if current:
                remote_sha = current[0].lower()
                if remote_sha not in allowed_shas:
                    raise RuntimeError("remote staging ref moved; refusing to delete an unowned SHA")
                _git_remote_cleanup(
                    ["push", f"--force-with-lease=refs/heads/{branch}:{remote_sha}", "origin", f":refs/heads/{branch}"],
                    timeout=push_timeout,
                )
            if self.wal is not None:
                self.wal.clear_remote_branch(branch)
            return True
        except (Exception, RunCancelledError) as cleanup_exc:
            print(
                f"WARNING: failed to delete split CI staging branch {branch}: "
                f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                file=sys.stderr,
            )
            return False

    def _check_probe_budget_and_rate(self, *, check_rate_limit: bool = True) -> None:
        with self._lock:
            if self._probe_count >= self.max_ci_probes_per_cycle:
                raise RuntimeError(
                    f"Fail-Closed: split CI probe budget exhausted ({self._probe_count}/{self.max_ci_probes_per_cycle})"
                )
            self._probe_count += 1
            now_m = time.monotonic()
            need_rate_check = (now_m - self._last_rate_check_mono) >= 15.0
            if check_rate_limit and need_rate_check:
                self._last_rate_check_mono = now_m
        if check_rate_limit and need_rate_check and hasattr(self.gh, "_run"):
            try:
                raw = self.gh._run(["gh", "api", "rate_limit"])
                payload = json.loads(raw)
                core_obj = (payload.get("resources") or {}).get("core") or {}
                core_rem = int(core_obj.get("remaining", 5000))
                reset_epoch = int(core_obj.get("reset", 0)) if core_obj.get("reset") is not None else None
            except RateLimitExceededError:
                raise
            except (RuntimeError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError, OSError):
                core_rem = None
                reset_epoch = None
            if core_rem is not None and core_rem < self.min_core_rate_remaining:
                wait_s = max(30.0, float(reset_epoch - time.time())) if reset_epoch else 300.0
                raise RateLimitExceededError(
                    f"Fail-Closed: GitHub Core rate limit remaining {core_rem} < {self.min_core_rate_remaining}",
                    resource="core",
                    remaining=core_rem,
                    reset_epoch=reset_epoch,
                    wait_seconds=min(wait_s, 3600.0),
                )

    def _abort_closed_push(self, new_branch: str, clean_sha: str) -> None:
        deleted = False
        try:
            deleted = self._delete_remote_staging_branch(new_branch, {clean_sha}, push_timeout=10)
        finally:
            with self._lock:
                self.in_flight_branches.discard(new_branch)
                if deleted:
                    self.tracked_remote_branches.pop(new_branch, None)
        raise RunCancelledError(f"closed during push for {clean_sha[:12]}")

    def _push_lane_branch(
        self, clean_sha: str, *, set_as_active: bool, eff_cancel: Optional[threading.Event] = None,
    ) -> str:
        guard = get_active_signal_guard()
        self._raise_if_cancelled_or_closed(clean_sha, eff_cancel, guard, "before allocating branch for")
        new_branch = self._allocate_fresh_remote_branch()
        with self._lock:
            if self._closed or (eff_cancel is not None and eff_cancel.is_set()) or (guard is not None and guard.is_cancelled()):
                self.in_flight_branches.discard(new_branch)
                raise RunCancelledError(f"cancelled/closed before pushing {clean_sha[:12]}")
            self.tracked_remote_branches.setdefault(new_branch, set()).add(clean_sha)
            # Record WAL under mgr._lock (fixed lock order mgr._lock -> wal._lock) so
            # cleanup() + finalize_if_empty() cannot interleave and allow WAL resurrection.
            if self.wal is not None:
                try:
                    self.wal.record_remote_branch(new_branch, clean_sha)
                except ValueError:
                    pass
        try:
            self.gh._git_remote(
                ["push", f"--force-with-lease=refs/heads/{new_branch}:", "origin", f"{clean_sha}:refs/heads/{new_branch}"],
                cwd=self.repo_dir,
            )
        except BaseException as push_exc:
            with self._lock:
                self.in_flight_branches.discard(new_branch)
                if isinstance(push_exc, Exception) and _is_lease_rejection(push_exc):
                    tracked = self.tracked_remote_branches.get(new_branch)
                    if tracked is not None:
                        tracked.discard(clean_sha)
                    if tracked is not None and not tracked:
                        self.tracked_remote_branches.pop(new_branch, None)
            raise
        with self._lock:
            closed_after_push = self._closed
        if closed_after_push:
            self._abort_closed_push(new_branch, clean_sha)
        if set_as_active:
            with self._lock:
                prev_branch = self.active_remote_branch
                self.active_remote_branch = new_branch
                self.last_remote_sha = clean_sha
                prev_allowed = set(self.tracked_remote_branches.get(prev_branch, set())) if prev_branch else set()
                prev_in_flight = prev_branch in self.in_flight_branches if prev_branch else False
            if prev_branch and prev_branch != new_branch and not prev_in_flight:
                if self._delete_remote_staging_branch(prev_branch, prev_allowed):
                    with self._lock:
                        self.tracked_remote_branches.pop(prev_branch, None)
        return new_branch

    def push_to_fresh_remote_staging(
        self, target_sha: str, *, eff_cancel: Optional[threading.Event] = None,
    ) -> str:
        clean_sha = str(target_sha).strip().lower()
        br = self._push_lane_branch(clean_sha, set_as_active=True, eff_cancel=eff_cancel)
        with self._lock:
            self.in_flight_branches.discard(br)
        return br

    def sync_ref(self, target_sha: str) -> None:
        clean_target = str(target_sha).strip().lower()
        with self._lock:
            if self.active_remote_branch is not None and self.last_remote_sha.lower() == clean_target:
                return
        self.push_to_fresh_remote_staging(clean_target)

    def _invoke_wait_for_checks(
        self,
        clean_sha: str,
        *,
        cancel_event: Optional[threading.Event] = None,
        stagger_seconds: float = 0.0,
        active_lanes: int = 1,
    ) -> Tuple[bool, List[str]]:
        kwargs: Dict[str, Any] = {
            "required": self.required_checks,
            "timeout_seconds": self.timeout_per_pr,
        }
        try:
            params = inspect.signature(self.wait_for_checks).parameters
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if cancel_event is not None and ("cancel_event" in params or has_varkw):
                kwargs["cancel_event"] = cancel_event
            if stagger_seconds > 0 and ("stagger_seconds" in params or has_varkw):
                kwargs["stagger_seconds"] = stagger_seconds
            if active_lanes > 1 and ("active_lanes" in params or has_varkw):
                kwargs["active_lanes"] = active_lanes
        except (TypeError, ValueError):
            pass
        return self.wait_for_checks(self.gh.get_check_runs, clean_sha, **kwargs)

    def verify_candidate_ci(
        self,
        candidate_sha: str,
        _subset: Sequence[PromotionCandidate],
        *,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[bool, List[str]]:
        clean_sha = str(candidate_sha).strip().lower()
        guard = get_active_signal_guard()
        eff_cancel = cancel_event if cancel_event is not None else (guard.cancel_event if guard is not None else None)
        if (eff_cancel is not None and eff_cancel.is_set()) or (guard is not None and guard.is_cancelled()):
            raise RunCancelledError(f"cancelled before pushing {clean_sha[:12]}")
        self._check_probe_budget_and_rate(check_rate_limit=False)
        self.push_to_fresh_remote_staging(clean_sha, eff_cancel=eff_cancel)
        if clean_sha in self.preverified_set:
            return True, []
        return self._invoke_wait_for_checks(clean_sha, cancel_event=eff_cancel)

    def verify_candidate_ci_isolated(
        self,
        candidate_sha: str,
        _subset: Sequence[PromotionCandidate],
        *,
        lane_id: str = "",
        cancel_event: Optional[threading.Event] = None,
        stagger_seconds: float = 0.0,
        is_final_combined: bool = False,
    ) -> Tuple[bool, List[str]]:
        clean_sha = str(candidate_sha).strip().lower()
        stagger_val = validate_bisect_stagger_seconds(stagger_seconds)
        guard = get_active_signal_guard()
        eff_cancel = cancel_event if cancel_event is not None else (guard.cancel_event if guard is not None else None)
        if (eff_cancel is not None and eff_cancel.is_set()) or (guard is not None and guard.is_cancelled()):
            raise RunCancelledError(f"cancelled before pushing {clean_sha[:12]}")
        _sleep_stagger_cancellable(stagger_val, eff_cancel, guard, clean_sha)
        self._check_probe_budget_and_rate()
        self._raise_if_cancelled_or_closed(clean_sha, eff_cancel, guard, "after rate check for")
        if not lane_id and not is_final_combined and cancel_event is None and stagger_val <= 0.0:
            self.push_to_fresh_remote_staging(clean_sha, eff_cancel=eff_cancel)
            if clean_sha in self.preverified_set:
                return True, []
            return self._invoke_wait_for_checks(clean_sha, cancel_event=eff_cancel)
        branch = self._push_lane_branch(clean_sha, set_as_active=is_final_combined, eff_cancel=eff_cancel)
        try:
            if clean_sha in self.preverified_set:
                return True, []
            with self._lock:
                lanes_now = max(1, len(self.in_flight_branches))
            return self._invoke_wait_for_checks(
                clean_sha, cancel_event=eff_cancel, stagger_seconds=0.0, active_lanes=lanes_now,
            )
        finally:
            with self._lock:
                self.in_flight_branches.discard(branch)
                allowed = set(self.tracked_remote_branches.get(branch, set())) | {clean_sha}
            if not is_final_combined:
                if self._delete_remote_staging_branch(branch, allowed, push_timeout=15):
                    with self._lock:
                        self.tracked_remote_branches.pop(branch, None)

    def cleanup(self, *, budget_seconds: float = 12.0) -> None:
        with self._lock:
            self._closed = True
            items = [(br, set(shas)) for br, shas in self.tracked_remote_branches.items()]
        if not items:
            return
        if len(items) == 1:
            br, shas = items[0]
            if self._delete_remote_staging_branch(br, shas, push_timeout=max(5, int(min(15, budget_seconds)))):
                with self._lock:
                    self.tracked_remote_branches.pop(br, None)
            return
        per_timeout = max(4, int(min(10, budget_seconds)))
        deadline = time.monotonic() + max(2.0, float(budget_seconds))
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(items))) as ex:
            fut_map = {
                ex.submit(self._delete_remote_staging_branch, br, shas, push_timeout=per_timeout): br
                for br, shas in items
            }
            for fut, br in fut_map.items():
                rem = max(0.1, deadline - time.monotonic())
                try:
                    if fut.result(timeout=rem):
                        with self._lock:
                            self.tracked_remote_branches.pop(br, None)
                except (Exception, RunCancelledError):
                    pass

def _resolve_exact_candidates(
    prepared_prs: Sequence[int], by_number: Dict[int, Any], integrated_nums: Set[int],
) -> Tuple[List[Any], List[Any]]:
    exact_candidates = [by_number[n] for n in prepared_prs if n in by_number]
    if len(exact_candidates) != len(prepared_prs):
        raise RuntimeError("Fail-Closed: prepared PR set cannot be mapped to trusted candidate metadata")
    return (
        [p for p in exact_candidates if p.number in integrated_nums],
        [p for p in exact_candidates if p.number not in integrated_nums],
    )


def _eject_surviving_pr(gh: Any, pr_number: int, reason: str) -> None:
    try:
        gh.eject_pr(pr_number, f"Isolated out of decoupled promotion batch ({reason})")
    except Exception as eject_exc:
        print(f"WARNING: failed to eject isolated PR #{pr_number}: {type(eject_exc).__name__}: {eject_exc}", file=sys.stderr)


def _dispatch_ejected_item(
    gh: Any, item: Any, *, today_branch: str, surviving_nums: Set[int], integrated_nums: Set[int],
    main_sha: str = "", conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
    escalation_threshold: Optional[int] = None,
) -> Optional[int]:
    reason = f"{item.stage}: {item.reason}"
    if item.pr_number in surviving_nums:
        _eject_surviving_pr(gh, item.pr_number, reason)
        return None
    if item.stage == "owner_reject" and item.pr_number in integrated_nums:
        return item.pr_number
    if item.pr_number in integrated_nums:
        _eject_integrated_pr(
            gh, item.pr_number, today_branch, item.reason, reason, str(item.stage or ""),
            main_sha=main_sha, conflict_state_path=conflict_state_path, lock_file=lock_file,
            escalation_threshold=escalation_threshold,
        )
    return None


def _process_ejected_items(
    gh: Any, split_ejected: Sequence[Any], *, today_branch: str,
    surviving_nums: Set[int], integrated_nums: Set[int], ejected: List[Dict[str, Any]],
    main_sha: str = "", conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
) -> List[int]:
    escalation_threshold = _resolve_integrated_conflict_escalation_threshold()
    rejected_integrated_prs: List[int] = []
    for item in split_ejected:
        rejected_pr = _dispatch_ejected_item(
            gh, item, today_branch=today_branch,
            surviving_nums=surviving_nums, integrated_nums=integrated_nums,
            main_sha=main_sha, conflict_state_path=conflict_state_path, lock_file=lock_file,
            escalation_threshold=escalation_threshold,
        )
        if rejected_pr is not None:
            rejected_integrated_prs.append(rejected_pr)
        ejected.append({"number": item.pr_number, "reason": f"{item.stage}: {item.reason}"})
    return rejected_integrated_prs
