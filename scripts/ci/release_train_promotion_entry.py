"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from release_train_owner_rejection import notify_rejected_integrated_prs
from release_train_promotion_split import (
    PromotionCandidate, PromotionSplitResult, _invoke_owner_approval_callback, promote_decoupled_batch,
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
) -> PromotionSplitResult:
    """Prepare candidates, obtain exact-target A-I approval, then execute Phase 2."""
    candidates, pr_by_sha = _build_promotion_candidates(
        accepted_prs, candidate_prs, integrated_pr_numbers, integrated_commit_shas,
    )
    if not candidates:
        return _empty_promotion_result(expected_main_sha, today_branch)

    staging_prefix = today_branch.replace("release/", "release-staging/split-", 1)
    local_staging_branch = f"{staging_prefix}-{uuid.uuid4().hex[:10]}"
    staging_mgr = _StagingRefManager(
        gh, repo_dir=repo_dir, staging_prefix=staging_prefix, required_checks=required_checks,
        timeout_per_pr=timeout_per_pr, wait_for_checks=wait_for_checks, preverified_ci_shas=preverified_ci_shas,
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
            verify_candidate_ci=staging_mgr.verify_candidate_ci,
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
        )
    finally:
        staging_mgr.cleanup()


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
    """Tracks fresh per-push split-CI staging branches with lease-protected cleanup."""

    def __init__(
        self, gh: Any, *, repo_dir: str, staging_prefix: str, required_checks: Sequence[str],
        timeout_per_pr: int, wait_for_checks: Callable[..., Tuple[bool, List[str]]],
        preverified_ci_shas: Optional[Sequence[str]],
    ) -> None:
        self.gh = gh
        self.repo_dir = repo_dir
        self.staging_prefix = staging_prefix
        self.required_checks = required_checks
        self.timeout_per_pr = timeout_per_pr
        self.wait_for_checks = wait_for_checks
        self.preverified_set = {str(s).strip().lower() for s in (preverified_ci_shas or ()) if s and str(s).strip()}
        self.active_remote_branch: Optional[str] = None
        self.last_remote_sha = ""
        self.tracked_remote_branches: Dict[str, Set[str]] = {}

    def _allocate_fresh_remote_branch(self) -> str:
        branch = f"{self.staging_prefix}-{uuid.uuid4().hex[:10]}"
        while branch in self.tracked_remote_branches:
            branch = f"{self.staging_prefix}-{uuid.uuid4().hex[:10]}"
        existing_ref = self.gh._git_remote(
            ["ls-remote", "--heads", "origin", f"refs/heads/{branch}"], cwd=self.repo_dir,
        )
        if existing_ref.strip():
            raise RuntimeError(f"Fail-Closed: split CI staging branch already exists: {branch}")
        return branch

    def _delete_remote_staging_branch(self, branch: str, allowed_shas: Set[str]) -> bool:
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
                    cwd=self.repo_dir, timeout=30,
                )
            return True
        except Exception as cleanup_exc:
            print(
                f"WARNING: failed to delete split CI staging branch {branch}: "
                f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                file=sys.stderr,
            )
            return False

    def push_to_fresh_remote_staging(self, target_sha: str) -> str:
        clean_sha = str(target_sha).strip().lower()
        new_branch = self._allocate_fresh_remote_branch()
        self.tracked_remote_branches.setdefault(new_branch, set()).add(clean_sha)
        try:
            self.gh._git_remote(
                ["push", f"--force-with-lease=refs/heads/{new_branch}:", "origin", f"{clean_sha}:refs/heads/{new_branch}"],
                cwd=self.repo_dir,
            )
        except Exception as push_exc:
            if _is_lease_rejection(push_exc):
                self.tracked_remote_branches[new_branch].discard(clean_sha)
                if not self.tracked_remote_branches[new_branch]:
                    self.tracked_remote_branches.pop(new_branch, None)
            raise
        prev_branch = self.active_remote_branch
        self.active_remote_branch = new_branch
        self.last_remote_sha = clean_sha
        if prev_branch and prev_branch != new_branch:
            if self._delete_remote_staging_branch(prev_branch, self.tracked_remote_branches.get(prev_branch, set())):
                self.tracked_remote_branches.pop(prev_branch, None)
        return new_branch

    def sync_ref(self, target_sha: str) -> None:
        clean_target = str(target_sha).strip().lower()
        if self.active_remote_branch is not None and self.last_remote_sha.lower() == clean_target:
            return
        self.push_to_fresh_remote_staging(clean_target)

    def verify_candidate_ci(self, candidate_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        clean_sha = str(candidate_sha).strip().lower()
        self.push_to_fresh_remote_staging(clean_sha)
        if clean_sha in self.preverified_set:
            return True, []
        return self.wait_for_checks(
            self.gh.get_check_runs, clean_sha, required=self.required_checks, timeout_seconds=self.timeout_per_pr,
        )

    def cleanup(self) -> None:
        for branch, allowed_shas in list(self.tracked_remote_branches.items()):
            self._delete_remote_staging_branch(branch, allowed_shas)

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


def _eject_integrated_pr(gh: Any, pr_number: int, today_branch: str, raw_reason: Any, reason: str, stage: str = "") -> None:
    if stage == "owner_reject_cascade" or "merge_back_conflict_with_release_branch" in str(raw_reason or ""):
        print(f"WARNING: deferring integrated PR #{pr_number} without release-ejected label ({reason})", file=sys.stderr)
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
) -> Optional[int]:
    reason = f"{item.stage}: {item.reason}"
    if item.pr_number in surviving_nums:
        _eject_surviving_pr(gh, item.pr_number, reason)
        return None
    if item.stage == "owner_reject" and item.pr_number in integrated_nums:
        return item.pr_number
    if item.pr_number in integrated_nums:
        _eject_integrated_pr(gh, item.pr_number, today_branch, item.reason, reason, str(item.stage or ""))
    return None


def _process_ejected_items(
    gh: Any, split_ejected: Sequence[Any], *, today_branch: str,
    surviving_nums: Set[int], integrated_nums: Set[int], ejected: List[Dict[str, Any]],
) -> List[int]:
    rejected_integrated_prs: List[int] = []
    for item in split_ejected:
        rejected_pr = _dispatch_ejected_item(
            gh, item, today_branch=today_branch,
            surviving_nums=surviving_nums, integrated_nums=integrated_nums,
        )
        if rejected_pr is not None:
            rejected_integrated_prs.append(rejected_pr)
        ejected.append({"number": item.pr_number, "reason": f"{item.stage}: {item.reason}"})
    return rejected_integrated_prs
