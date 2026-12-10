"""Immutable stage contexts and linear orchestration helpers for run_release_train (Issue #10 Stage 1)."""
from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_selection import CandidatePR, bisect_batch


@dataclass(frozen=True)
class TrainRunContext:
    """Immutable per-run identity and target branch metadata."""

    repo: str
    dry_run: bool
    lock_path: Path
    target_date: date
    today_branch: str
    next_branch: str
    tag_base: str
    today_branch_exists: bool
    branch_selection_status: str = "today"
    carryover_from: Optional[str] = None


@dataclass
class ReleaseGuardState:
    """Mutable lifecycle flags shared with the unpromoted-branch unlock guard."""

    promoted: bool = False
    promotion_started: bool = False
    today_branch_unlocked: bool = False
    active_required_for_unlock: Optional[Sequence[str]] = None


def resolve_review_session_verifier(
    repo: str,
    session_db: Optional[str],
    *,
    require_review_evidence: bool,
    dry_run: bool,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    make_verifier_fn: Callable[..., Any],
) -> Optional[Callable[[str, str], Tuple[bool, str]]]:
    """Validate --session-db fail-closed constraints and construct the SQLite provenance verifier."""
    if require_review_evidence:
        if not session_db or not str(session_db).strip():
            raise RuntimeError(
                "Strict release mode requires --session-db (Fail-Closed: cannot skip SQLite provenance verification)"
            )
        db_p = Path(session_db)
        if not db_p.is_file():
            raise RuntimeError(f"Strict release mode session provenance DB missing at {db_p} (Fail-Closed)")
        return make_verifier_fn(db_p, repo=repo)
    needs_owner_db = not dry_run and (chatgpt_eval_cmd or approval_issue is not None)
    if needs_owner_db and (not session_db or not str(session_db).strip() or not Path(session_db).is_file()):
        raise RuntimeError("Owner approval gate requires a readable --session-db for SQLite provenance (Fail-Closed)")
    if session_db and Path(session_db).is_file():
        return make_verifier_fn(Path(session_db), repo=repo)
    return None


def resolve_integration_session_verifier(
    repo: str,
    session_db: Optional[str],
    *,
    make_verifier_fn: Callable[..., Any],
) -> Callable[[str, str], Tuple[bool, str]]:
    """Enforce mandatory SQLite provenance DB when auditing pre-integrated release commits."""
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError(
            "Auditing pre-integrated release commits requires --session-db; "
            "the strict 2/2 evidence gate cannot be bypassed"
        )
    return make_verifier_fn(Path(session_db), repo=repo)


def unlock_today_branch_if_unpromoted(
    gh: Any,
    ctx: TrainRunContext,
    state: ReleaseGuardState,
    *,
    propagate_errors: bool = False,
    tx_checkpoint_path_fn: Callable[[Path], Path],
    may_unlock_fn: Callable[[date], bool],
    load_required_checks_fn: Callable[..., Sequence[str]],
) -> None:
    """Safely unlock an unpromoted daytime integration branch before CST midnight."""
    if state.today_branch_unlocked or state.promoted or state.promotion_started or ctx.dry_run:
        return
    if tx_checkpoint_path_fn(ctx.lock_path).exists() or not may_unlock_fn(ctx.target_date):
        return
    try:
        unlock_required = (
            state.active_required_for_unlock
            if state.active_required_for_unlock is not None
            else load_required_checks_fn()
        )
        gh.reconcile_integration_release_protection(ctx.today_branch, unlock_required, locked=False)
        state.today_branch_unlocked = True
    except Exception as unlock_exc:
        print(f"CRITICAL: failed to unlock {ctx.today_branch} during cleanup: {unlock_exc}", file=sys.stderr)
        if propagate_errors:
            state.today_branch_unlocked = True
            raise


def build_dry_run_summary(
    ctx: TrainRunContext,
    eligible: Sequence[Any],
    skipped: Sequence[Tuple[int, str]],
    *,
    batch_size: int,
    max_commits: int = 0,
    require_review_evidence: bool,
    sess_verifier: Optional[Callable[[str, str], Tuple[bool, str]]],
    verify_review_evidence_fn: Callable[..., Tuple[bool, str]],
) -> Dict[str, Any]:
    """Assemble the read-only dry-run report with advisory review evidence warnings."""
    advisory_warnings: List[Dict[str, Any]] = []
    for pr in eligible:
        ok_rev, rev_reason = verify_review_evidence_fn(
            pr.comments, pr.head_sha, session_verifier=sess_verifier, pr_number=pr.number, repo=ctx.repo
        )
        if not ok_rev:
            advisory_warnings.append({"number": pr.number, "warning": rev_reason})
    return {
        "mode": "dry_run",
        "repo": ctx.repo,
        "today_branch": ctx.today_branch,
        "next_branch": ctx.next_branch,
        "branch_selection_status": ctx.branch_selection_status,
        "carryover_from": ctx.carryover_from,
        "tag": ctx.tag_base,
        "batch_size": batch_size,
        "max_commits": max_commits,
        "require_review_evidence": require_review_evidence,
        "scanned_bases": ["main", ctx.today_branch],
        "eligible_prs": [{"number": p.number, "base": p.base_branch, "title": p.title} for p in eligible],
        "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
        "review_evidence_warnings": advisory_warnings,
    }


def clone_main_for_staging(
    gh: Any,
    repo: str,
    tmpdir: str,
    *,
    load_required_checks_fn: Callable[..., Sequence[str]],
) -> Tuple[Sequence[str], str]:
    """Clone main into tmpdir, configure git identity, reconcile main protection, and return (required_checks, main_sha)."""
    repo_url = f"https://github.com/{repo}.git"
    ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
    clone_args = ["clone", "--no-tags", "--single-branch", "--branch", "main"]
    if ref_repo and Path(ref_repo).exists():
        clone_args.extend(["--reference-if-able", ref_repo])
    gh._git_remote([*clone_args, repo_url, tmpdir])
    gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
    gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
    active_required = load_required_checks_fn(Path(tmpdir))
    gh.reconcile_main_protection(active_required, locked=True)
    main_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    return active_required, main_sha


def cleanup_staging_branch(
    gh: Any,
    tmpdir: str,
    staging_branch: str,
    staging_pushed: bool,
    *,
    staging_lease_sha: Optional[str] = None,
    delete_staging_fn: Optional[Callable[..., None]] = None,
) -> None:
    """Best-effort lease-guarded deletion of the temporary remote staging branch on unwind."""
    if not staging_pushed or not staging_lease_sha:
        return
    try:
        if delete_staging_fn is not None:
            delete_staging_fn(gh, tmpdir, staging_branch, staging_lease_sha, timeout=30)
        else:
            gh._git_remote(["push", "origin", f":refs/heads/{staging_branch}"], cwd=tmpdir, timeout=30)
    except Exception as exc:
        print(
            f"WARNING: failed to delete staging branch {staging_branch}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )


def build_execute_result(
    ctx: TrainRunContext,
    *,
    main_sha: str,
    last_good_sha: str,
    promoted: bool,
    release_tag: Optional[str],
    max_commits: int = 0,
    partial_batch: bool = False,
    impacted_module_owners: Sequence[str],
    chief_owner: str,
    approval_decision: Any,
    approval_diagnostics: Sequence[Dict[str, Any]],
    accepted: Sequence[int],
    ejected: Sequence[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]],
) -> Dict[str, Any]:
    """Assemble the final execute-mode release train result dictionary."""
    return {
        "mode": "execute",
        "repo": ctx.repo,
        "today_branch": ctx.today_branch,
        "next_branch": ctx.next_branch,
        "branch_selection_status": ctx.branch_selection_status,
        "carryover_from": ctx.carryover_from,
        "release_tag": release_tag,
        "main_before": main_sha,
        "main_after": last_good_sha if promoted else main_sha,
        "candidate_release_sha": last_good_sha,
        "promoted": promoted,
        "max_commits": max_commits,
        "partial_batch": partial_batch,
        "impacted_module_owners": list(impacted_module_owners),
        "chief_owner": chief_owner,
        "approval_status": approval_decision.reason if approval_decision else "no_changes",
        "approval_diagnostics": list(approval_diagnostics),
        "accepted_prs": list(accepted),
        "ejected_prs": list(ejected),
        "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
    }


def _merge_pr_no_ff(tmpdir: str, today_branch: str, pr_number: int) -> bool:
    """Attempt a non-fast-forward merge of pr-<number> into tmpdir; abort cleanly on conflict."""
    proc = subprocess.run(
        ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{pr_number}", f"pr-{pr_number}"],
        cwd=tmpdir, text=True, capture_output=True, timeout=120,
    )
    if proc.returncode != 0:
        subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
        return False
    return True


def _rehearse_eligible_prs(
    gh: Any,
    tmpdir: str,
    eligible: Sequence[CandidatePR],
    today_branch: str,
    last_good_sha: str,
    ejected: List[Dict[str, Any]],
) -> List[CandidatePR]:
    """Phase 1A: fetch eligible PR heads and run pre-merge rehearsal strictly on staging."""
    rehearsed: List[CandidatePR] = []
    for pr in eligible:
        gh._git_remote(["fetch", "origin", f"pull/{pr.number}/head:pr-{pr.number}"], cwd=tmpdir)
        pr_sha = gh._run(["git", "rev-parse", f"pr-{pr.number}"], cwd=tmpdir).strip()
        if pr_sha != pr.head_sha:
            gh.eject_pr(pr.number, f"PR HEAD moved after check verification ({pr.head_sha[:9]} -> {pr_sha[:9]})")
            ejected.append({"number": pr.number, "reason": "head_moved"})
            continue
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        rehearsal = subprocess.run(
            ["git", "merge", "--no-commit", "--no-ff", f"pr-{pr.number}"],
            cwd=tmpdir, text=True, capture_output=True, timeout=120,
        )
        subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        if rehearsal.returncode != 0:
            gh.eject_pr(pr.number, f"Failed pre-merge rehearsal against {today_branch} (merge conflict)")
            ejected.append({"number": pr.number, "reason": "pre_merge_rehearsal_conflict"})
            continue
        rehearsed.append(pr)
    return rehearsed


def _test_staging_subset(
    gh: Any,
    tmpdir: str,
    subset: Sequence[CandidatePR],
    *,
    today_branch: str,
    batch_base: str,
    active_required: Sequence[str],
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    verified_subset_sha: Dict[Tuple[int, ...], str],
    push_state: Dict[str, str],
) -> Tuple[bool, List[str]]:
    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
    for item in subset:
        if not _merge_pr_no_ff(tmpdir, today_branch, item.number):
            gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
            return False, [f"merge conflict on PR #{item.number}"]
    cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    push_staging_fn()
    push_state["last_pushed_sha"] = cand_sha
    ok, failed = wait_for_checks_fn(gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_per_pr)
    if ok:
        verified_subset_sha[tuple(p.number for p in subset)] = cand_sha
    return ok, failed


def _commit_ok_subset(
    gh: Any,
    tmpdir: str,
    ok_items: Sequence[CandidatePR],
    *,
    today_branch: str,
    batch_base: str,
    active_required: Sequence[str],
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    verified_subset_sha: Dict[Tuple[int, ...], str],
    push_state: Dict[str, str],
    ejected: List[Dict[str, Any]],
) -> Tuple[str, List[CandidatePR]]:
    ok_key = tuple(p.number for p in ok_items)
    cached_sha = verified_subset_sha.get(ok_key)
    if cached_sha:
        gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
        if push_state["last_pushed_sha"] != cached_sha:
            push_staging_fn()
            push_state["last_pushed_sha"] = cached_sha
        return cached_sha, list(ok_items)
    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
    for item in ok_items:
        gh._run(
            ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
            cwd=tmpdir,
        )
    combined_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    push_staging_fn()
    push_state["last_pushed_sha"] = combined_sha
    comb_ok, comb_bad = wait_for_checks_fn(
        gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr
    )
    if comb_ok:
        return combined_sha, list(ok_items)
    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
    reason_str = "; ".join(comb_bad) or "failed combined staging checks"
    for item in ok_items:
        gh.eject_pr(item.number, reason_str)
        ejected.append({"number": item.number, "reason": reason_str})
    return batch_base, []


def _process_staging_chunk(
    gh: Any,
    tmpdir: str,
    chunk: Sequence[CandidatePR],
    *,
    today_branch: str,
    batch_base: str,
    active_required: Sequence[str],
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
    bisect_batch_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]],
) -> Tuple[str, List[CandidatePR]]:
    verified_subset_sha: Dict[Tuple[int, ...], str] = {}
    push_state = {"last_pushed_sha": ""}
    ok_items, bad_items = bisect_batch_fn(
        chunk,
        lambda subset: _test_staging_subset(
            gh, tmpdir, subset, today_branch=today_branch, batch_base=batch_base,
            active_required=active_required, timeout_per_pr=timeout_per_pr,
            push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
            verified_subset_sha=verified_subset_sha, push_state=push_state,
        ),
    )
    for bad_pr, reasons in bad_items:
        reason_str = "; ".join(reasons) or "failed release checks"
        gh.eject_pr(bad_pr.number, reason_str)
        ejected.append({"number": bad_pr.number, "reason": reason_str})
    if not ok_items:
        return batch_base, []
    return _commit_ok_subset(
        gh, tmpdir, ok_items, today_branch=today_branch, batch_base=batch_base,
        active_required=active_required, timeout_per_pr=timeout_per_pr,
        push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
        verified_subset_sha=verified_subset_sha, push_state=push_state, ejected=ejected,
    )


def run_staging_integration_batches(
    gh: Any,
    tmpdir: str,
    eligible: Sequence[CandidatePR],
    today_branch: str,
    last_good_sha: str,
    active_required: Sequence[str],
    *,
    batch_size: int,
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
    bisect_batch_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]] = bisect_batch,
) -> Tuple[str, List[CandidatePR]]:
    """Run Phase 1A (pre-merge rehearsal) and Phase 1B (speculative batch integration + bisect)."""
    surviving_prs: List[CandidatePR] = []
    rehearsed_prs = _rehearse_eligible_prs(gh, tmpdir, eligible, today_branch, last_good_sha, ejected)
    step = max(1, batch_size)
    for idx in range(0, len(rehearsed_prs), step):
        last_good_sha, added = _process_staging_chunk(
            gh, tmpdir, rehearsed_prs[idx : idx + step],
            today_branch=today_branch, batch_base=last_good_sha,
            active_required=active_required, timeout_per_pr=timeout_per_pr,
            push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
            ejected=ejected, bisect_batch_fn=bisect_batch_fn,
        )
        surviving_prs.extend(added)
    return last_good_sha, surviving_prs


def run_owner_gate_and_promotion(
    gh: Any,
    ctx: TrainRunContext,
    guard_state: ReleaseGuardState,
    tmpdir: str,
    *,
    main_sha: str,
    integration_base_sha: str,
    last_good_sha: str,
    staging_branch: str,
    integrated_prs: List[CandidatePR],
    surviving_prs: List[CandidatePR],
    active_required: Sequence[str],
    timeout_per_pr: int,
    batch_size: int,
    target_now: Any,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    ejected: List[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]],
    partial_batch: bool,
    integrated_commit_shas: Dict[int, str],
    require_review_evidence: bool,
    sess_verifier: Any,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    verify_review_evidence_fn: Callable[..., Tuple[bool, str]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    run_owner_approval_gate_fn: Callable[..., Tuple[Any, ...]],
    run_decoupled_promotion_fn: Callable[..., Tuple[Any, ...]],
    promote_fn: Callable[..., Any],
    execute_phase2_fn: Callable[..., str],
    format_release_notes_fn: Callable[..., str],
    run_phase2_promotion_fn: Callable[..., str],
    retarget_open_prs_fn: Callable[..., Any],
    write_tx_checkpoint_fn: Callable[..., Any],
    clear_tx_checkpoint_fn: Callable[..., Any],
) -> Tuple[str, List[int], Any, List[Dict[str, Any]], List[str], str, Optional[str]]:
    on_started = lambda: setattr(guard_state, "promotion_started", True)
    if require_review_evidence:
        (
            last_good_sha, accepted, approval_decision, approval_diagnostics,
            impacted_module_owners, chief_owner, release_tag, promoted,
        ) = run_decoupled_promotion_fn(
            gh, repo=ctx.repo, repo_dir=tmpdir, lock_path=ctx.lock_path, today_branch=ctx.today_branch,
            staging_branch=staging_branch, tag_base=ctx.tag_base, main_sha=main_sha,
            last_good_sha=last_good_sha, integrated_prs=integrated_prs, surviving_prs=surviving_prs,
            active_required=active_required, timeout_per_pr=timeout_per_pr, batch_size=batch_size,
            target_now=target_now, chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
            session_db=session_db, ejected=ejected, push_staging_fn=push_staging_fn,
            skipped=skipped, partial_batch=partial_batch,
            integrated_commit_shas=integrated_commit_shas,
            wait_for_checks_fn=wait_for_checks_fn, verify_review_evidence_fn=verify_review_evidence_fn,
            session_verifier=sess_verifier, verify_owner_session_fn=verify_owner_session_fn,
            run_owner_approval_gate_fn=run_owner_approval_gate_fn, on_promotion_started=on_started,
            write_tx_checkpoint_fn=write_tx_checkpoint_fn, clear_tx_checkpoint_fn=clear_tx_checkpoint_fn,
            run_phase2_promotion_fn=run_phase2_promotion_fn, promote_fn=promote_fn,
        )
        guard_state.promoted = promoted
        return (
            last_good_sha, accepted, approval_decision, approval_diagnostics,
            impacted_module_owners, chief_owner, release_tag,
        )
    (
        last_good_sha, accepted, approval_decision,
        approval_diagnostics, impacted_module_owners, chief_owner,
    ) = run_owner_approval_gate_fn(
        gh, ctx.repo, tmpdir, main_sha, integration_base_sha, last_good_sha,
        ctx.today_branch, staging_branch, integrated_prs, surviving_prs, active_required,
        timeout_per_pr=timeout_per_pr, chatgpt_eval_cmd=chatgpt_eval_cmd,
        approval_issue=approval_issue, session_db=session_db,
        push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
        ejected=ejected, verify_owner_session_fn=verify_owner_session_fn, partial_batch=partial_batch,
    )
    release_tag: Optional[str] = None
    if approval_decision is not None and approval_decision.approved and last_good_sha != main_sha:
        release_tag = execute_phase2_fn(
            gh, ctx.repo, tmpdir, ctx.lock_path,
            tag_base=ctx.tag_base, today_branch=ctx.today_branch, next_branch=ctx.next_branch,
            main_sha=main_sha, last_good_sha=last_good_sha,
            accepted=accepted, ejected=ejected, skipped=skipped,
            approval_decision=approval_decision, active_required=active_required,
            on_promotion_started=on_started, partial_batch=partial_batch,
            format_release_notes_fn=format_release_notes_fn,
            run_phase2_promotion_fn=run_phase2_promotion_fn, retarget_open_prs_fn=retarget_open_prs_fn,
            write_tx_checkpoint_fn=write_tx_checkpoint_fn, clear_tx_checkpoint_fn=clear_tx_checkpoint_fn,
        )
        guard_state.promoted = True
    return (
        last_good_sha, accepted, approval_decision, approval_diagnostics,
        impacted_module_owners, chief_owner, release_tag,
    )
