"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import concurrent.futures
import inspect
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

from release_train_owner_rejection import notify_rejected_integrated_prs
from release_train_promotion_split import (
    PromotionCandidate, PromotionSplitResult, _invoke_owner_approval_callback, promote_decoupled_batch,
)
try:
    from scripts.ci.gh_transient_retry import RateLimitExceededError
    from scripts.ci.release_train_signal_guard import RunCancelledError, get_active_signal_guard
    from scripts.ci.release_train_split_config import SplitExecutionConfig, load_split_execution_config
    from scripts.ci.release_train_worktree_pool import CleanupWAL, resolve_pending_cleanup_dir
except ImportError:  # pragma: no cover
    from gh_transient_retry import RateLimitExceededError  # type: ignore[no-redef]
    from release_train_signal_guard import RunCancelledError, get_active_signal_guard  # type: ignore[no-redef]
    from release_train_split_config import SplitExecutionConfig, load_split_execution_config  # type: ignore[no-redef]
    from release_train_worktree_pool import CleanupWAL, resolve_pending_cleanup_dir  # type: ignore[no-redef]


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
    split_config: Optional[SplitExecutionConfig] = None,
) -> PromotionSplitResult:
    """Prepare candidates, obtain exact-target A-I approval, then execute Phase 2."""
    candidates, pr_by_sha = _build_promotion_candidates(
        accepted_prs, candidate_prs, integrated_pr_numbers, integrated_commit_shas,
    )
    if not candidates:
        return _empty_promotion_result(expected_main_sha, today_branch)

    eff_split_config = split_config
    if eff_split_config is None:
        try:
            eff_split_config = load_split_execution_config(explicit_batch_size=max(1, min(128, int(batch_size))))
        except ValueError:
            eff_split_config = SplitExecutionConfig(promotion_batch_size=max(1, min(128, int(batch_size))))

    staging_prefix = today_branch.replace("release/", "release-staging/split-", 1)
    local_staging_branch = f"{staging_prefix}-{uuid.uuid4().hex[:10]}"
    wal = CleanupWAL(resolve_pending_cleanup_dir(lock_file=lock_path), repo_dir=repo_dir)
    staging_mgr = _StagingRefManager(
        gh, repo_dir=repo_dir, staging_prefix=staging_prefix, required_checks=required_checks,
        timeout_per_pr=timeout_per_pr, wait_for_checks=wait_for_checks, preverified_ci_shas=preverified_ci_shas,
        split_config=eff_split_config, wal=wal,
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
            split_config=eff_split_config,
            wal=wal,
        )
    finally:
        guard = get_active_signal_guard()
        cleanup_budget = guard.remaining_cleanup_budget(floor_seconds=2.0) if guard is not None else 12.0
        staging_mgr.cleanup(budget_seconds=cleanup_budget)
        wal.finalize_if_empty()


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
    phase2_meta_out: Optional[Dict[str, Any]] = None,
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
    final_sha = split_result.promoted_main if split_result.promoted else last_good_sha
    return (
        final_sha, accepted, approval_decision, approval_diagnostics,
        impacted_module_owners, chief_owner, split_result.release_tag, split_result.promoted,
    )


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


class _StagingRefManager:
    """Thread-safe tracker for concurrent per-lane split-CI staging branches with lease cleanup."""

    def __init__(
        self, gh: Any, *, repo_dir: str, staging_prefix: str, required_checks: Sequence[str],
        timeout_per_pr: int, wait_for_checks: Callable[..., Tuple[bool, List[str]]],
        preverified_ci_shas: Optional[Sequence[str]],
        split_config: Optional[SplitExecutionConfig] = None,
        wal: Optional[CleanupWAL] = None,
    ) -> None:
        self.gh = gh
        self.repo_dir = repo_dir
        self.staging_prefix = staging_prefix
        self.required_checks = required_checks
        self.timeout_per_pr = timeout_per_pr
        self.wait_for_checks = wait_for_checks
        self.preverified_set = {str(s).strip().lower() for s in (preverified_ci_shas or ()) if s and str(s).strip()}
        self.split_config = split_config or SplitExecutionConfig()
        self.wal = wal
        self._lock = threading.RLock()
        self.active_remote_branch: Optional[str] = None
        self.last_remote_sha = ""
        self.tracked_remote_branches: Dict[str, Set[str]] = {}
        self.in_flight_branches: Set[str] = set()
        self._probe_count = 0
        self._last_rate_check_mono = 0.0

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
        try:
            current = self.gh._git_remote(
                ["ls-remote", "--heads", "origin", f"refs/heads/{branch}"], cwd=self.repo_dir,
            ).strip().split()
            if current:
                remote_sha = current[0].lower()
                if remote_sha not in allowed_shas:
                    raise RuntimeError("remote staging ref moved; refusing to delete an unowned SHA")
                self.gh._git_remote(
                    ["push", f"--force-with-lease=refs/heads/{branch}:{remote_sha}", "origin", f":refs/heads/{branch}"],
                    cwd=self.repo_dir, timeout=push_timeout,
                )
            if self.wal is not None:
                self.wal.clear_remote_branch(branch)
            return True
        except Exception as cleanup_exc:
            print(
                f"WARNING: failed to delete split CI staging branch {branch}: "
                f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                file=sys.stderr,
            )
            return False

    def _check_probe_budget_and_rate(self) -> None:
        with self._lock:
            if self._probe_count >= self.split_config.max_ci_probes_per_cycle:
                raise RuntimeError(
                    f"Fail-Closed: split CI probe budget exhausted ({self._probe_count}/{self.split_config.max_ci_probes_per_cycle})"
                )
            self._probe_count += 1
            now_m = time.monotonic()
            need_rate_check = (now_m - self._last_rate_check_mono) >= 15.0
            if need_rate_check:
                self._last_rate_check_mono = now_m
        if need_rate_check and hasattr(self.gh, "_run"):
            try:
                raw = self.gh._run(["gh", "api", "rate_limit"])
                payload = json.loads(raw)
                core_obj = (payload.get("resources") or {}).get("core") or {}
                core_rem = int(core_obj.get("remaining", 5000))
                reset_epoch = int(core_obj.get("reset", 0)) if core_obj.get("reset") is not None else None
            except RateLimitExceededError:
                raise
            except (RuntimeError, ValueError, KeyError, TypeError, AttributeError):
                core_rem = None
                reset_epoch = None
            if core_rem is not None and core_rem < self.split_config.min_core_rate_remaining:
                wait_s = max(30.0, float(reset_epoch - time.time())) if reset_epoch else 300.0
                raise RateLimitExceededError(
                    f"Fail-Closed: GitHub Core rate limit remaining {core_rem} < {self.split_config.min_core_rate_remaining}",
                    resource="core",
                    remaining=core_rem,
                    reset_epoch=reset_epoch,
                    wait_seconds=min(wait_s, 3600.0),
                )

    def _push_lane_branch(self, clean_sha: str, *, set_as_active: bool) -> str:
        new_branch = self._allocate_fresh_remote_branch()
        with self._lock:
            self.tracked_remote_branches.setdefault(new_branch, set()).add(clean_sha)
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
        except Exception as push_exc:
            with self._lock:
                self.in_flight_branches.discard(new_branch)
                if _is_lease_rejection(push_exc):
                    self.tracked_remote_branches[new_branch].discard(clean_sha)
                    if not self.tracked_remote_branches[new_branch]:
                        self.tracked_remote_branches.pop(new_branch, None)
            raise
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

    def push_to_fresh_remote_staging(self, target_sha: str) -> str:
        clean_sha = str(target_sha).strip().lower()
        br = self._push_lane_branch(clean_sha, set_as_active=True)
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

    def verify_candidate_ci(self, candidate_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        clean_sha = str(candidate_sha).strip().lower()
        self.push_to_fresh_remote_staging(clean_sha)
        if clean_sha in self.preverified_set:
            return True, []
        return self._invoke_wait_for_checks(clean_sha)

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
        if not lane_id and not is_final_combined and cancel_event is None and stagger_seconds <= 0:
            return self.verify_candidate_ci(candidate_sha, _subset)
        clean_sha = str(candidate_sha).strip().lower()
        if cancel_event is not None and cancel_event.is_set():
            raise RunCancelledError(f"cancelled before pushing {clean_sha[:12]}")
        self._check_probe_budget_and_rate()
        if stagger_seconds > 0 and cancel_event is not None:
            if cancel_event.wait(timeout=stagger_seconds):
                raise RunCancelledError(f"cancelled during stagger before pushing {clean_sha[:12]}")
        branch = self._push_lane_branch(clean_sha, set_as_active=is_final_combined)
        try:
            if clean_sha in self.preverified_set:
                return True, []
            with self._lock:
                lanes_now = max(1, len(self.in_flight_branches))
            return self._invoke_wait_for_checks(
                clean_sha, cancel_event=cancel_event, stagger_seconds=0.0, active_lanes=lanes_now,
            )
        finally:
            with self._lock:
                self.in_flight_branches.discard(branch)
                allowed = set(self.tracked_remote_branches.get(branch, set()))
            if not is_final_combined:
                if self._delete_remote_staging_branch(branch, allowed, push_timeout=15):
                    with self._lock:
                        self.tracked_remote_branches.pop(branch, None)

    def cleanup(self, *, budget_seconds: float = 12.0) -> None:
        with self._lock:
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
                except Exception:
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


def _invoke_integrated_eject(eject_fn: Callable[..., Any], pr_number: int, reason_text: str) -> None:
    try:
        eject_fn(pr_number, reason_text, is_integrated=True)
    except TypeError:
        eject_fn(pr_number, reason_text)


NEEDS_OWNER_TRIAGE_LABEL = "needs-owner-triage"
INTEGRATED_CONFLICT_ESCALATION_THRESHOLD = 2
_DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME = "integrated_conflict_replay_state.json"
_DEFAULT_PERSISTENT_STATE_DIR = "/var/lib/aimba-release-train"


def _conflict_detail_fingerprint(raw_reason: Any) -> str:
    normalized = " ".join(str(raw_reason or "").strip().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _default_conflict_state_path(
    conflict_state_path: Optional[Path] = None,
    *,
    lock_file: Optional[Union[str, Path]] = None,
) -> Path:
    if conflict_state_path is not None:
        return Path(conflict_state_path)
    state_dir = (
        (os.environ.get("AIMBA_RELEASE_TRAIN_STATE_DIR") or "").strip()
        or (os.environ.get("AIMBA_STATE_DIR") or "").strip()
    )
    if state_dir:
        return Path(state_dir) / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME
    if lock_file is not None and str(lock_file).strip():
        return Path(str(lock_file).strip()).parent / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME
    return Path(_DEFAULT_PERSISTENT_STATE_DIR) / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME


def _record_integrated_conflict_hit(
    state_path: Path,
    *,
    pr_number: int,
    main_sha: str,
    fingerprint: str,
    threshold: int = INTEGRATED_CONFLICT_ESCALATION_THRESHOLD,
) -> Tuple[int, bool]:
    """Atomically increment consecutive conflict count for (pr_number, main_sha, fingerprint).

    Returns (new_count, newly_escalated). Any change in main_sha or fingerprint resets prior counts.
    """
    state_path.parent.mkdir(parents=True, exist_ok=True)
    data: Dict[str, Any] = {}
    try:
        if state_path.exists():
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
    except Exception as exc:
        print(f"WARNING: failed to read integrated conflict state {state_path}: {type(exc).__name__}: {exc}", file=sys.stderr)
        data = {}

    pr_key = str(pr_number)
    prev = data.get(pr_key)
    if (
        isinstance(prev, dict)
        and str(prev.get("main_sha") or "") == main_sha
        and str(prev.get("fingerprint") or "") == fingerprint
    ):
        count = int(prev.get("count") or 0) + 1
        already_escalated = bool(prev.get("escalated"))
    else:
        count = 1
        already_escalated = False

    should_escalate = count >= threshold
    newly_escalated = should_escalate and not already_escalated
    data[pr_key] = {
        "main_sha": main_sha,
        "fingerprint": fingerprint,
        "count": count,
        "escalated": should_escalate or already_escalated,
    }

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".conflict_replay_", suffix=".tmp", dir=str(state_path.parent))
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return count, newly_escalated


def _escalate_repeated_integrated_conflict(
    gh: Any,
    *,
    pr_number: int,
    today_branch: str,
    main_sha: str,
    fingerprint: str,
    count: int,
    newly_escalated: bool,
    reason: str,
) -> None:
    add_label_fn = getattr(gh, "add_pr_label", None) or getattr(gh, "add_label", None)
    if callable(add_label_fn):
        try:
            add_label_fn(pr_number, NEEDS_OWNER_TRIAGE_LABEL)
        except Exception as label_exc:
            print(
                f"WARNING: failed to add {NEEDS_OWNER_TRIAGE_LABEL} to integrated PR #{pr_number}: "
                f"{type(label_exc).__name__}: {label_exc}",
                file=sys.stderr,
            )
    else:
        print(
            f"WARNING: gh client lacks add_pr_label/add_label; cannot add {NEEDS_OWNER_TRIAGE_LABEL} "
            f"to integrated PR #{pr_number} (count={count}, main_sha={main_sha}, fp={fingerprint})",
            file=sys.stderr,
        )

    if newly_escalated:
        comment_fn = getattr(gh, "comment_pr", None)
        if callable(comment_fn):
            try:
                comment_fn(
                    pr_number,
                    (
                        f"**[Release Train Conflict Escalation]** Integrated PR #{pr_number} hit consecutive "
                        f"`merge_back_conflict_with_release_branch` {count} times against `main@{main_sha or 'unknown'}` "
                        f"(branch `{today_branch}`, fingerprint `{fingerprint}`). Added `{NEEDS_OWNER_TRIAGE_LABEL}` "
                        f"to break infinite replay loop until resolved.\n\nReason: {reason}"
                    ),
                )
            except Exception as comment_exc:
                print(
                    f"WARNING: failed to post triage comment for integrated PR #{pr_number}: "
                    f"{type(comment_exc).__name__}: {comment_exc}",
                    file=sys.stderr,
                )


def _eject_integrated_pr(
    gh: Any,
    pr_number: int,
    today_branch: str,
    raw_reason: Any,
    reason: str,
    stage: str = "",
    *,
    main_sha: str = "",
    conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
) -> None:
    if stage == "owner_reject_cascade":
        print(f"WARNING: deferring integrated PR #{pr_number} without release-ejected label ({reason})", file=sys.stderr)
        return
    if "merge_back_conflict_with_release_branch" in str(raw_reason or ""):
        fp = _conflict_detail_fingerprint(raw_reason)
        state_file = _default_conflict_state_path(conflict_state_path, lock_file=lock_file)
        try:
            count, newly_escalated = _record_integrated_conflict_hit(
                state_file, pr_number=pr_number, main_sha=str(main_sha or ""), fingerprint=fp,
            )
        except Exception as state_exc:
            print(
                f"WARNING: failed to persist conflict replay count for PR #{pr_number}: "
                f"{type(state_exc).__name__}: {state_exc}; deferring without label",
                file=sys.stderr,
            )
            return
        if count < INTEGRATED_CONFLICT_ESCALATION_THRESHOLD:
            print(
                f"WARNING: deferring integrated PR #{pr_number} without release-ejected label "
                f"(conflict_count={count}/{INTEGRATED_CONFLICT_ESCALATION_THRESHOLD}, main_sha={main_sha}, fp={fp}; {reason})",
                file=sys.stderr,
            )
            return
        _escalate_repeated_integrated_conflict(
            gh,
            pr_number=pr_number,
            today_branch=today_branch,
            main_sha=str(main_sha or ""),
            fingerprint=fp,
            count=count,
            newly_escalated=newly_escalated,
            reason=reason,
        )
        return
    eject_fn = getattr(gh, "eject_pr", None)
    if not callable(eject_fn):
        return
    try:
        _invoke_integrated_eject(eject_fn, pr_number, f"Failed promotion batch on {today_branch} ({reason})")
    except Exception as eject_exc:
        print(f"WARNING: failed to eject integrated PR #{pr_number}: {type(eject_exc).__name__}: {eject_exc}", file=sys.stderr)


def _dispatch_ejected_item(
    gh: Any, item: Any, *, today_branch: str, surviving_nums: Set[int], integrated_nums: Set[int],
    main_sha: str = "", conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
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
        )
    return None


def _process_ejected_items(
    gh: Any, split_ejected: Sequence[Any], *, today_branch: str,
    surviving_nums: Set[int], integrated_nums: Set[int], ejected: List[Dict[str, Any]],
    main_sha: str = "", conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
) -> List[int]:
    rejected_integrated_prs: List[int] = []
    for item in split_ejected:
        rejected_pr = _dispatch_ejected_item(
            gh, item, today_branch=today_branch,
            surviving_nums=surviving_nums, integrated_nums=integrated_nums,
            main_sha=main_sha, conflict_state_path=conflict_state_path, lock_file=lock_file,
        )
        if rejected_pr is not None:
            rejected_integrated_prs.append(rejected_pr)
        ejected.append({"number": item.pr_number, "reason": f"{item.stage}: {item.reason}"})
    return rejected_integrated_prs
