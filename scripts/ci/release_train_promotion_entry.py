"""Production entry adapter for the reviewed, decoupled promotion pipeline."""
from __future__ import annotations

import json
import os
import re
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from release_train_owner_rejection import notify_rejected_integrated_prs
from release_train_promotion_split import (
    PromotionCandidate, PromotionSplitResult, _invoke_owner_approval_callback, promote_decoupled_batch,
)
from release_train_selection import evaluate_checks

_REUSABLE_SPLIT_BRANCH_RE = re.compile(r"^release-staging/split-\d{4}-\d{2}-\d{2}-[0-9a-f]{6,16}$")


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
            sha=cand_sha,
            pr_number=pr.number,
            head_sha=pr.head_sha,
            comments=pr.comments,
            subject=pr.title,
            is_open_pr=not is_integrated,
        ))
        pr_by_sha[str(pr.head_sha).lower()] = pr.number
        pr_by_sha[str(cand_sha).lower()] = pr.number
    if not candidates:
        return PromotionSplitResult(
            promoted=False, main_before=expected_main_sha, promoted_main=expected_main_sha,
            today_branch=today_branch, release_tag=None, accepted_prs=(), accepted_shas=(),
            skipped_idempotent_prs=(), ejected=(), diagnostics=("no_candidates",),
        )

    staging_branch = today_branch.replace("release/", "release-staging/split-", 1) + "-" + uuid.uuid4().hex[:10]
    staging_push_attempted = False
    last_remote_sha = ""
    attempted_shas: Set[str] = set()

    def fetch_candidate_commit(sha: str) -> None:
        pr_number = pr_by_sha.get(str(sha).lower())
        if pr_number is None:
            raise RuntimeError(f"Fail-Closed: no trusted PR ref for candidate commit {str(sha)[:12]}")
        gh._git_remote(
            ["fetch", "--no-tags", "origin", f"refs/pull/{pr_number}/head"],
            cwd=repo_dir,
        )

    reusable_remote_shas: Dict[str, str] = {}
    reused_verified_shas: Set[str] = set()

    def _discover_reusable_staging_shas() -> Tuple[str, ...]:
        split_prefix = today_branch.replace("release/", "release-staging/split-", 1)
        found: List[Tuple[str, str]] = []
        seen_shas: Set[str] = set()

        def _add_candidate(sha_raw: str, branch_name: str) -> None:
            sha_cand = str(sha_raw or "").strip().lower()
            if (
                len(sha_cand) == 40
                and all(c in "0123456789abcdef" for c in sha_cand)
                and (
                    branch_name.startswith(f"{split_prefix}-")
                    or _REUSABLE_SPLIT_BRANCH_RE.fullmatch(branch_name) is not None
                )
                and branch_name != staging_branch
                and sha_cand not in seen_shas
            ):
                seen_shas.add(sha_cand)
                found.append((sha_cand, branch_name))

        api_fn = getattr(gh, "_run_with_transient_retry", None)
        if callable(api_fn):
            for run_status in ("success", "in_progress", "queued"):
                try:
                    raw_runs = api_fn([
                        "gh", "api",
                        f"repos/{repo}/actions/runs?event=push&status={run_status}&per_page=30",
                    ])
                    payload = json.loads(raw_runs or "{}")
                    for run in payload.get("workflow_runs") or ():
                        if isinstance(run, dict):
                            _add_candidate(str(run.get("head_sha") or ""), str(run.get("head_branch") or ""))
                except Exception as exc:
                    print(
                        f"WARNING: failed to query actions/runs (status={run_status}) for reusable staging SHAs: "
                        f"{type(exc).__name__}: {exc}",
                        file=sys.stderr,
                    )

        try:
            raw = gh._git_remote(
                ["ls-remote", "--heads", "origin", "refs/heads/release-staging/split-*"],
                cwd=repo_dir,
            )
            for line in (raw or "").splitlines():
                parts = line.strip().split()
                if len(parts) == 2 and parts[1].startswith("refs/heads/"):
                    _add_candidate(parts[0], parts[1][len("refs/heads/"):])
        except Exception as exc:
            print(
                f"WARNING: failed to list remote reusable staging branches ({split_prefix}-*): "
                f"{type(exc).__name__}: {exc}",
                file=sys.stderr,
            )

        if not found:
            return ()
        found.sort(key=lambda item: (0 if item[1].startswith(f"{split_prefix}-") else 1))
        success_shas: List[str] = []
        pending_shas: List[str] = []
        for sha_cand, branch_name in found[:8]:
            try:
                gh._git_remote(["fetch", "--no-tags", "origin", sha_cand], cwd=repo_dir)
            except Exception as exc:
                print(
                    f"WARNING: failed to fetch reusable staging commit {sha_cand[:12]} ({branch_name}): "
                    f"{type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                continue
            state = "PENDING"
            try:
                runs = gh.get_check_runs(sha_cand)
                state, _details = evaluate_checks(runs, required=required_checks)
            except Exception as exc:
                print(
                    f"WARNING: failed to read check-runs for reusable staging commit {sha_cand[:12]} ({branch_name}): "
                    f"{type(exc).__name__}: {exc}",
                    file=sys.stderr,
                )
                state = "PENDING"
            if state == "FAILURE":
                continue
            reusable_remote_shas[sha_cand] = branch_name
            if state == "SUCCESS":
                success_shas.append(sha_cand)
            else:
                pending_shas.append(sha_cand)
        return tuple([*success_shas, *pending_shas])

    def sync_staging_ref(target_sha: str) -> None:
        nonlocal staging_push_attempted, last_remote_sha
        clean_target = str(target_sha).strip().lower()
        if clean_target in reused_verified_shas or last_remote_sha.lower() == clean_target:
            return
        expected = last_remote_sha
        staging_push_attempted = True
        attempted_shas.add(clean_target)
        gh._git_remote(
            ["push", f"--force-with-lease=refs/heads/{staging_branch}:{expected}", "origin", f"{clean_target}:refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
        last_remote_sha = clean_target

    preverified_set = {str(s).strip().lower() for s in (preverified_ci_shas or ()) if s and str(s).strip()}

    def verify_candidate_ci(candidate_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        nonlocal staging_push_attempted, last_remote_sha
        clean_sha = str(candidate_sha).strip().lower()
        if clean_sha in reusable_remote_shas:
            runs = gh.get_check_runs(clean_sha)
            state, details = evaluate_checks(runs, required=required_checks)
            if state == "SUCCESS":
                reused_verified_shas.add(clean_sha)
                print(
                    f"INFO: reusing pre-verified CI-green remote staging commit {clean_sha[:12]} "
                    f"({reusable_remote_shas[clean_sha]})",
                    file=sys.stderr,
                )
                return True, []
            if state == "FAILURE":
                return False, details
            ok, wait_details = wait_for_checks(
                gh.get_check_runs,
                clean_sha,
                required=required_checks,
                timeout_seconds=timeout_per_pr,
            )
            if ok:
                reused_verified_shas.add(clean_sha)
            return ok, wait_details
        expected = last_remote_sha
        staging_push_attempted = True
        attempted_shas.add(clean_sha)
        gh._git_remote(
            ["push", f"--force-with-lease=refs/heads/{staging_branch}:{expected}", "origin", f"{clean_sha}:refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
        last_remote_sha = clean_sha
        if clean_sha in preverified_set:
            return True, []
        return wait_for_checks(
            gh.get_check_runs,
            clean_sha,
            required=required_checks,
            timeout_seconds=timeout_per_pr,
        )

    try:
        existing_ref = gh._git_remote(
            ["ls-remote", "--heads", "origin", f"refs/heads/{staging_branch}"],
            cwd=repo_dir,
        )
        if existing_ref.strip():
            raise RuntimeError(f"Fail-Closed: split CI staging branch already exists: {staging_branch}")
        reusable_shas = _discover_reusable_staging_shas()

        def _owner_approval_with_real_branch(
            target_sha: str,
            prepared_prs: Sequence[int],
            split_staging_branch: Optional[str] = None,
            partial_batch: bool = False,
        ) -> Tuple[str, Any, Sequence[int]]:
            clean_target = str(target_sha or "").strip().lower()
            effective_branch = (
                reusable_remote_shas[clean_target]
                if clean_target in reused_verified_shas and clean_target in reusable_remote_shas
                else (split_staging_branch or staging_branch)
            )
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
            verify_candidate_ci=verify_candidate_ci,
            session_verifier=session_verifier,
            batch_size=batch_size,
            expected_main_sha=expected_main_sha,
            now=now,
            write_tx_checkpoint=write_tx_checkpoint,
            clear_tx_checkpoint=clear_tx_checkpoint,
            run_phase2_promotion_fn=run_phase2_promotion,
            on_promotion_started=on_promotion_started,
            fetch_candidate_commit=fetch_candidate_commit,
            owner_approval_callback=_owner_approval_with_real_branch,
            staging_branch=staging_branch,
            partial_batch=partial_batch,
            sync_staging_ref=sync_staging_ref,
            reusable_staging_shas=reusable_shas,
            isolate_owner_replay_conflicts=os.environ.get("AIMBA_ISOLATE_REPLAY_CONFLICTS", "1").strip() == "1",
        )
    finally:
        if staging_push_attempted and attempted_shas:
            try:
                current = gh._git_remote(
                    ["ls-remote", "--heads", "origin", f"refs/heads/{staging_branch}"],
                    cwd=repo_dir,
                ).strip().split()
                if current:
                    remote_sha = current[0].lower()
                    if remote_sha not in attempted_shas:
                        raise RuntimeError("remote staging ref moved; refusing to delete an unowned SHA")
                    gh._git_remote(
                        ["push", f"--force-with-lease=refs/heads/{staging_branch}:{remote_sha}", "origin", f":refs/heads/{staging_branch}"],
                        cwd=repo_dir,
                        timeout=30,
                    )
            except Exception as cleanup_exc:
                print(
                    f"WARNING: failed to delete split CI staging branch {staging_branch}: "
                    f"{type(cleanup_exc).__name__}: {cleanup_exc}",
                    file=sys.stderr,
                )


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
        exact_candidates = [by_number[n] for n in prepared_prs if n in by_number]
        if len(exact_candidates) != len(prepared_prs):
            raise RuntimeError("Fail-Closed: prepared PR set cannot be mapped to trusted candidate metadata")
        exact_integrated = [p for p in exact_candidates if p.number in integrated_nums]
        exact_surviving = [p for p in exact_candidates if p.number not in integrated_nums]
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
    rejected_integrated_prs: List[int] = []
    for item in split_result.ejected:
        reason = f"{item.stage}: {item.reason}"
        if item.pr_number in surviving_nums:
            try:
                gh.eject_pr(item.pr_number, f"Isolated out of decoupled promotion batch ({reason})")
            except Exception as eject_exc:
                print(
                    f"WARNING: failed to eject isolated PR #{item.pr_number}: "
                    f"{type(eject_exc).__name__}: {eject_exc}",
                    file=sys.stderr,
                )
        elif item.stage == "owner_reject" and item.pr_number in integrated_nums:
            rejected_integrated_prs.append(item.pr_number)
        elif item.pr_number in integrated_nums:
            if "merge_back_conflict_with_release_branch" in str(item.reason or ""):
                print(
                    f"WARNING: deferring integrated PR #{item.pr_number} without release-ejected label ({reason})",
                    file=sys.stderr,
                )
                ejected.append({"number": item.pr_number, "reason": reason})
                continue
            eject_fn = getattr(gh, "eject_pr", None)
            if callable(eject_fn):
                try:
                    eject_fn(item.pr_number, f"Failed promotion batch on {today_branch} ({reason})", is_integrated=True)
                except TypeError:
                    eject_fn(item.pr_number, f"Failed promotion batch on {today_branch} ({reason})")
                except Exception as eject_exc:
                    print(f"WARNING: failed to eject integrated PR #{item.pr_number}: {type(eject_exc).__name__}: {eject_exc}", file=sys.stderr)
        ejected.append({"number": item.pr_number, "reason": reason})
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
    final_sha = split_result.promoted_main if split_result.promoted else last_good_sha
    return (
        final_sha, accepted, approval_decision, approval_diagnostics,
        impacted_module_owners, chief_owner, split_result.release_tag, split_result.promoted,
    )
