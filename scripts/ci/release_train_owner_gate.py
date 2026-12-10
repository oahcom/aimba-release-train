"""Staging batch integration (Phase 1A/1B) and canonical A-I owner approval gate (Phase 1C)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_evidence import (
    REVIEW_EVIDENCE_RE,
    find_verified_owner_session_in_sqlite,
    verify_owner_session_in_sqlite,
)
from release_train_orchestration import _merge_pr_no_ff, run_staging_integration_batches
from release_train_owner_dispatch import (
    DEFAULT_OWNER_MAX_WORKERS,
    dispatch_stage1_module_owners,
    eval_owner_via_cmd,
)
from release_train_selection import CandidatePR

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def _parse_ls_remote_branch_sha(output: str, staging_branch: str) -> str:
    """Strictly parse `git ls-remote origin refs/heads/<staging_branch>` (Fail-Closed)."""
    target_ref = f"refs/heads/{staging_branch}"
    matches: List[str] = []
    for raw_line in (output or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise RuntimeError(f"Malformed git ls-remote line for {target_ref}: {raw_line!r} (Fail-Closed)")
        sha, ref = parts[0].lower(), parts[1]
        if ref == target_ref:
            if not _HEX40_RE.fullmatch(sha):
                raise RuntimeError(f"Invalid remote SHA {parts[0]!r} for {target_ref} (Fail-Closed)")
            matches.append(sha)
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly 1 remote ref for {target_ref}, got {len(matches)} (Fail-Closed)")
    return matches[0]


def push_staging_with_lease(
    gh: Any, tmpdir: str, staging_branch: str, expected_remote_sha: Optional[str] = None
) -> str:
    """Push staging ref using compare-and-swap --force-with-lease (Fail-Closed, never --force)."""
    if expected_remote_sha is None:
        ls_out = gh._git_remote(["ls-remote", "origin", f"refs/heads/{staging_branch}"], cwd=tmpdir)
        lease_sha = "" if not (ls_out or "").strip() else _parse_ls_remote_branch_sha(ls_out, staging_branch)
    else:
        lease_sha = expected_remote_sha.strip().lower()
        if lease_sha and not _HEX40_RE.fullmatch(lease_sha):
            raise RuntimeError(f"Invalid staging lease SHA {expected_remote_sha!r} for {staging_branch} (Fail-Closed)")
    try:
        gh._git_remote(
            ["push", f"--force-with-lease=refs/heads/{staging_branch}:{lease_sha}", "origin", f"{staging_branch}:refs/heads/{staging_branch}"],
            cwd=tmpdir,
        )
    except Exception as exc:
        detail = (getattr(exc, "stderr", "") or str(exc)).strip()
        raise RuntimeError(f"Staging lease push failed for {staging_branch} (expected_remote_sha={lease_sha or '<absent>'}): {detail} (Fail-Closed)") from exc
    return gh._run(["git", "rev-parse", staging_branch], cwd=tmpdir).strip().lower()


def delete_staging_with_lease(
    gh: Any, tmpdir: str, staging_branch: str, expected_remote_sha: str, *, timeout: int = 30
) -> None:
    """Delete staging ref only if remote still matches expected_remote_sha (Fail-Closed)."""
    lease_sha = (expected_remote_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(lease_sha):
        raise RuntimeError(f"Invalid staging cleanup lease SHA {expected_remote_sha!r} for {staging_branch} (Fail-Closed)")
    try:
        gh._git_remote(
            ["push", f"--force-with-lease=refs/heads/{staging_branch}:{lease_sha}", "origin", f":refs/heads/{staging_branch}"],
            cwd=tmpdir, timeout=timeout,
        )
    except Exception as exc:
        detail = (getattr(exc, "stderr", "") or str(exc)).strip()
        raise RuntimeError(f"Staging lease cleanup failed for {staging_branch} (expected_remote_sha={lease_sha}): {detail} (Fail-Closed)") from exc


def _sync_staging_branch(
    gh: Any, tmpdir: str, integration_base_sha: str, today_branch: str, staging_branch: str,
    surviving_prs: Sequence[CandidatePR], push_staging_fn: Callable[[], None],
) -> Tuple[str, bool]:
    """Atomically reset -> rebuild surviving_prs -> push staging -> verify remote SHA == HEAD."""
    gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
    rebuild_ok = True
    for item in surviving_prs:
        mproc = subprocess.run(
            ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
            cwd=tmpdir, text=True, capture_output=True, timeout=120,
        )
        if mproc.returncode != 0:
            gh._run(["git", "merge", "--abort"], cwd=tmpdir)
            gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
            rebuild_ok = False
            break
    rebuilt_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip().lower()
    if not _HEX40_RE.fullmatch(rebuilt_sha):
        raise RuntimeError(f"Invalid local staging HEAD SHA after sync: {rebuilt_sha!r} (Fail-Closed)")
    if (not surviving_prs or not rebuild_ok) and rebuilt_sha != integration_base_sha.strip().lower():
        raise RuntimeError(f"Staging HEAD drift after reset: expected {integration_base_sha}, got {rebuilt_sha} (Fail-Closed)")
    push_staging_fn()
    ls_out = gh._git_remote(["ls-remote", "origin", f"refs/heads/{staging_branch}"], cwd=tmpdir)
    remote_sha = _parse_ls_remote_branch_sha(ls_out, staging_branch)
    if remote_sha != rebuilt_sha:
        raise RuntimeError(f"Remote staging SHA mismatch for {staging_branch}: expected {rebuilt_sha}, got {remote_sha} (Fail-Closed)")
    return rebuilt_sha, rebuild_ok


def _record_approval_diagnostic(
    approval_diagnostics: List[Dict[str, Any]],
    *,
    round_num: int,
    source: str,
    stage: str,
    owner: str,
    session_id: str,
    phase: str,
    reason: str,
) -> None:
    diag = {
        "round": round_num,
        "source": source,
        "stage": stage,
        "owner": owner,
        "session_id": session_id,
        "phase": phase,
        "reason": reason,
    }
    approval_diagnostics.append(diag)
    print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _append_diag_dict(diagnostics: List[Dict[str, Any]], diag: Optional[Dict[str, Any]]) -> None:
    if diag is not None:
        diagnostics.append(diag)
        print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _collect_cmd_approvals(
    tmpdir: str, owners_cfg: Any, impacted_module_owners: Sequence[str], chief_owner: str, *,
    chatgpt_eval_cmd: str, session_db: Optional[str], staging_branch: str, last_good_sha: str,
    accepted: Sequence[int], changed_files: Sequence[str], diff_summary: str, main_sha: str,
    baseline_only: bool = False, partial_batch: bool = False, source_release_branch: Optional[str] = None,
    integrated_pr_numbers: Sequence[int] = (), pr_worker_sessions: Sequence[str] = (), round_num: int,
    approval_diagnostics: List[Dict[str, Any]], verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[ra.OwnerApproval]] = find_verified_owner_session_in_sqlite,
    owner_max_workers: int = DEFAULT_OWNER_MAX_WORKERS, owner_retry_attempts: int = ra.DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0, fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> List[ra.OwnerApproval]:
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = main_sha
    eval_argv = shlex.split(chatgpt_eval_cmd)
    collected: List[ra.OwnerApproval] = []
    stage1_ok = True
    module_prompts = [
        (
            oid,
            ra.build_owner_review_prompt(
                Path(tmpdir), oid, owners_cfg,
                release_branch=staging_branch, release_sha=last_good_sha,
                pr_numbers=accepted, changed_files=changed_files,
                diff_summary=diff_summary, trusted_ref=main_sha,
                baseline_only=baseline_only, partial_batch=partial_batch,
                source_release_branch=source_release_branch,
                integrated_pr_numbers=integrated_pr_numbers,
                domain_scoped=True,
            ),
        )
        for oid in impacted_module_owners
    ]
    stage1_results = dispatch_stage1_module_owners(
        owner_prompts=module_prompts,
        eval_argv=eval_argv,
        round_num=round_num,
        last_good_sha=last_good_sha,
        session_db=session_db,
        base_forbidden_sessions=pr_worker_sessions,
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        owner_max_workers=owner_max_workers,
        owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds,
        fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn,
        ra_mod=ra,
    )
    for _oid, parsed, diag in stage1_results:
        _append_diag_dict(approval_diagnostics, diag)
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if stage1_ok:
        chief_prompt = ra.build_owner_review_prompt(
            Path(tmpdir), chief_owner, owners_cfg,
            release_branch=staging_branch, release_sha=last_good_sha,
            pr_numbers=accepted, changed_files=changed_files,
            diff_summary=diff_summary, prior_module_approvals=collected,
            trusted_ref=main_sha, baseline_only=baseline_only,
            partial_batch=partial_batch, source_release_branch=source_release_branch,
            integrated_pr_numbers=integrated_pr_numbers,
            domain_scoped=True,
        )
        parsed_chief, diag_chief = eval_owner_via_cmd(
            eval_argv=eval_argv, prompt=chief_prompt, owner_id=chief_owner,
            stage="chief", round_num=round_num, last_good_sha=last_good_sha,
            session_db=session_db,
            forbidden_sessions=[*pr_worker_sessions, *(ap.session_id for ap in collected)],
            verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            owner_retry_attempts=owner_retry_attempts,
            owner_retry_delay_seconds=owner_retry_delay_seconds,
            fallback_eval_cmd=fallback_eval_cmd, sleep_fn=sleep_fn, ra_mod=ra,
        )
        _append_diag_dict(approval_diagnostics, diag_chief)
        if parsed_chief is not None:
            collected.append(parsed_chief)
    return collected


def _fetch_issue_comments(gh: Any, repo: str, approval_issue: int) -> List[Dict[str, Any]]:
    raw_payload = json.loads(
        gh._run_with_transient_retry(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]
        )
    )
    return [
        c
        for item in (raw_payload if isinstance(raw_payload, list) else [])
        for c in (item if isinstance(item, list) else [item])
        if isinstance(c, dict)
    ]


def _scan_issue_comments_for_owner(
    raw_comments: Sequence[Dict[str, Any]],
    owner: str,
    stage: str,
    *,
    last_good_sha: str,
    expected_prompt_sha: str,
    session_db: str,
    round_num: int,
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
) -> List[ra.OwnerApproval]:
    verified: List[ra.OwnerApproval] = []
    for c in raw_comments:
        body = str(c.get("body") or "")
        parsed, _parse_reason = ra.parse_owner_approval(body, expected_owner=owner, expected_sha=last_good_sha)
        if parsed is None:
            continue
        ok_os, verify_reason = verify_owner_session_fn(
            Path(session_db), parsed.session_id, last_good_sha,
            expected_owner=owner, expected_approval=parsed, comment_body=body,
            expected_prompt_sha256=expected_prompt_sha,
        )
        if ok_os:
            verified.append(parsed)
        else:
            _record_approval_diagnostic(
                approval_diagnostics, round_num=round_num, source="approval_issue",
                stage=stage, owner=owner, session_id=parsed.session_id,
                phase="sqlite_verify", reason=verify_reason,
            )
    return verified


def _dedupe_approvals_by_session(approvals: Sequence[ra.OwnerApproval]) -> List[ra.OwnerApproval]:
    seen_sids: set[str] = set()
    unique: List[ra.OwnerApproval] = []
    for ap in approvals:
        if ap.session_id not in seen_sids:
            seen_sids.add(ap.session_id)
            unique.append(ap)
    return unique


def _collect_issue_approvals(
    gh: Any,
    repo: str,
    tmpdir: str,
    owners_cfg: Any,
    impacted_module_owners: Sequence[str],
    chief_owner: str,
    *,
    approval_issue: int,
    session_db: Optional[str],
    staging_branch: str,
    last_good_sha: str,
    accepted: Sequence[int],
    changed_files: Sequence[str],
    diff_summary: str,
    main_sha: str,
    baseline_only: bool = False,
    partial_batch: bool = False,
    source_release_branch: Optional[str] = None,
    integrated_pr_numbers: Sequence[int] = (),
    round_num: int,
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
) -> List[ra.OwnerApproval]:
    if not session_db or not Path(session_db).is_file():
        raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
    raw_comments = _fetch_issue_comments(gh, repo, approval_issue)
    collected: List[ra.OwnerApproval] = []
    stage1_backup_collected: List[ra.OwnerApproval] = []
    stage1_backup_ok = True
    for oid in impacted_module_owners:
        expected_p = ra.build_owner_review_prompt(
            Path(tmpdir), oid, owners_cfg,
            release_branch=staging_branch, release_sha=last_good_sha,
            pr_numbers=accepted, changed_files=changed_files, diff_summary=diff_summary,
            trusted_ref=main_sha, baseline_only=baseline_only,
            partial_batch=partial_batch, source_release_branch=source_release_branch,
            integrated_pr_numbers=integrated_pr_numbers,
            domain_scoped=True,
        )
        oid_approvals = _scan_issue_comments_for_owner(
            raw_comments, oid, "module", last_good_sha=last_good_sha,
            expected_prompt_sha=hashlib.sha256(expected_p.encode("utf-8")).hexdigest(),
            session_db=session_db, round_num=round_num,
            approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
        )
        collected.extend(oid_approvals)
        if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
            stage1_backup_ok = False
        else:
            stage1_backup_collected.extend(_dedupe_approvals_by_session(oid_approvals))
    if stage1_backup_ok:
        expected_chief_p = ra.build_owner_review_prompt(
            Path(tmpdir), chief_owner, owners_cfg,
            release_branch=staging_branch, release_sha=last_good_sha,
            pr_numbers=accepted, changed_files=changed_files, diff_summary=diff_summary,
            prior_module_approvals=stage1_backup_collected, trusted_ref=main_sha,
            baseline_only=baseline_only,
            partial_batch=partial_batch, source_release_branch=source_release_branch,
            integrated_pr_numbers=integrated_pr_numbers,
            domain_scoped=True,
        )
        collected.extend(
            _scan_issue_comments_for_owner(
                raw_comments, chief_owner, "chief", last_good_sha=last_good_sha,
                expected_prompt_sha=hashlib.sha256(expected_chief_p.encode("utf-8")).hexdigest(),
                session_db=session_db, round_num=round_num,
                approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
            )
        )
    return collected


def _extract_comment_worker_sessions(cbody: str) -> List[str]:
    sessions: List[str] = []
    for m_ev in REVIEW_EVIDENCE_RE.finditer(cbody or ""):
        try:
            ev_obj = json.loads(m_ev.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(ev_obj, dict):
            ws = str(ev_obj.get("worker_session") or "").strip()
            if ws:
                sessions.append(ws)
    return sessions


def _extract_pr_worker_sessions(approval_prs: Sequence[CandidatePR]) -> List[str]:
    sessions: List[str] = []
    for pr in approval_prs:
        for cbody in pr.comments or []:
            sessions.extend(_extract_comment_worker_sessions(cbody))
    return sessions


def _evaluate_approval_round(
    gh: Any,
    repo: str,
    tmpdir: str,
    main_sha: str,
    last_good_sha: str,
    staging_branch: str,
    approval_prs: Sequence[CandidatePR],
    owners_cfg: Any,
    *,
    baseline_only: bool = False,
    partial_batch: bool = False,
    source_release_branch: Optional[str] = None,
    integrated_pr_numbers: Sequence[int] = (),
    round_num: int,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[ra.OwnerApproval]] = find_verified_owner_session_in_sqlite,
    owner_max_workers: int = DEFAULT_OWNER_MAX_WORKERS,
    owner_retry_attempts: int = ra.DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0,
    fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Tuple[ra.ApprovalGateDecision, List[str], str]:
    accepted = [p.number for p in approval_prs]
    raw_changed = gh._run(
        ["git", "-c", "core.quotePath=false", "diff", "--name-only", "-z", f"{main_sha}..{last_good_sha}"],
        cwd=tmpdir,
    )
    changed_files = [p for p in raw_changed.split("\x00") if p]
    diff_summary = gh._run(
        ["git", "-c", "core.quotePath=false", "diff", "--stat", f"{main_sha}..{last_good_sha}"],
        cwd=tmpdir,
    )
    impacted_module_owners, chief_owner = ra.resolve_impacted_owners(changed_files, owners_cfg)
    pr_worker_sessions = _extract_pr_worker_sessions(approval_prs)
    collected: List[ra.OwnerApproval] = []
    if chatgpt_eval_cmd:
        collected.extend(
            _collect_cmd_approvals(
                tmpdir, owners_cfg, impacted_module_owners, chief_owner,
                chatgpt_eval_cmd=chatgpt_eval_cmd, session_db=session_db,
                staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
                changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
                baseline_only=baseline_only, partial_batch=partial_batch,
                source_release_branch=source_release_branch,
                integrated_pr_numbers=integrated_pr_numbers,
                pr_worker_sessions=pr_worker_sessions,
                round_num=round_num, approval_diagnostics=approval_diagnostics,
                verify_owner_session_fn=verify_owner_session_fn,
                find_verified_owner_session_fn=find_verified_owner_session_fn,
                owner_max_workers=owner_max_workers,
                owner_retry_attempts=owner_retry_attempts,
                owner_retry_delay_seconds=owner_retry_delay_seconds,
                fallback_eval_cmd=fallback_eval_cmd,
                sleep_fn=sleep_fn,
            )
        )
    if approval_issue is not None:
        collected.extend(
            _collect_issue_approvals(
                gh, repo, tmpdir, owners_cfg, impacted_module_owners, chief_owner,
                approval_issue=approval_issue, session_db=session_db,
                staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
                changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
                baseline_only=baseline_only, partial_batch=partial_batch,
                source_release_branch=source_release_branch,
                integrated_pr_numbers=integrated_pr_numbers,
                round_num=round_num, approval_diagnostics=approval_diagnostics,
                verify_owner_session_fn=verify_owner_session_fn,
            )
        )
    decision = ra.verify_all_owner_approvals(
        impacted_module_owners, chief_owner, collected,
        expected_sha=last_good_sha, forbidden_sessions=pr_worker_sessions,
    )
    return decision, impacted_module_owners, chief_owner


def _sync_and_reverify_after_rejection(
    gh: Any,
    tmpdir: str,
    integration_base_sha: str,
    today_branch: str,
    staging_branch: str,
    integrated_prs: List[CandidatePR],
    surviving_prs: List[CandidatePR],
    active_required: Sequence[str],
    *,
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
) -> Tuple[str, List[CandidatePR], List[int], bool]:
    last_good_sha, rebuild_ok = _sync_staging_branch(
        gh, tmpdir, integration_base_sha, today_branch, staging_branch, surviving_prs, push_staging_fn
    )
    if not rebuild_ok:
        return last_good_sha, [], [p.number for p in integrated_prs], False
    if not surviving_prs:
        return last_good_sha, surviving_prs, [p.number for p in integrated_prs], True
    ci_ok, _ci_bad = wait_for_checks_fn(
        gh.get_check_runs, last_good_sha, required=active_required, timeout_seconds=timeout_per_pr
    )
    if not ci_ok:
        last_good_sha, _ = _sync_staging_branch(
            gh, tmpdir, integration_base_sha, today_branch, staging_branch, [], push_staging_fn
        )
        return last_good_sha, [], [p.number for p in integrated_prs], False
    return last_good_sha, surviving_prs, [p.number for p in integrated_prs + surviving_prs], True


def run_owner_approval_gate(
    gh: Any,
    repo: str,
    tmpdir: str,
    main_sha: str,
    integration_base_sha: str,
    last_good_sha: str,
    today_branch: str,
    staging_branch: str,
    integrated_prs: List[CandidatePR],
    surviving_prs: List[CandidatePR],
    active_required: Sequence[str],
    *,
    timeout_per_pr: int,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]] = verify_owner_session_in_sqlite,
    find_verified_owner_session_fn: Callable[..., Optional[ra.OwnerApproval]] = find_verified_owner_session_in_sqlite,
    owner_max_workers: int = DEFAULT_OWNER_MAX_WORKERS,
    owner_retry_attempts: int = ra.DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0,
    fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    preserve_target_sha: bool = False,
    partial_batch: bool = False,
) -> Tuple[str, List[int], Optional[ra.ApprovalGateDecision], List[Dict[str, Any]], List[str], str]:
    """Run Phase 1C canonical A-I owner approval gate with reject -> eject -> rebuild -> re-verify loop."""
    accepted: List[int] = []
    approval_decision: Optional[ra.ApprovalGateDecision] = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"
    owners_cfg = ra.load_release_owners_from_git(Path(tmpdir), main_sha)
    integrated_nums = {p.number for p in integrated_prs}
    src_release_branch = today_branch if partial_batch else None

    for round_idx in range(max(1, len(surviving_prs) + 1)):
        if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
            break
        approval_prs = [*integrated_prs, *surviving_prs]
        accepted = [p.number for p in approval_prs]
        integrated_pr_nums = [p.number for p in integrated_prs]
        baseline_only = not surviving_prs and bool(integrated_prs)
        approval_decision, impacted_module_owners, chief_owner = _evaluate_approval_round(
            gh, repo, tmpdir, main_sha, last_good_sha, staging_branch, approval_prs, owners_cfg,
            baseline_only=baseline_only, partial_batch=partial_batch,
            source_release_branch=src_release_branch, integrated_pr_numbers=integrated_pr_nums,
            round_num=round_idx + 1, chatgpt_eval_cmd=chatgpt_eval_cmd,
            approval_issue=approval_issue, session_db=session_db,
            approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            owner_max_workers=owner_max_workers, owner_retry_attempts=owner_retry_attempts,
            owner_retry_delay_seconds=owner_retry_delay_seconds,
            fallback_eval_cmd=fallback_eval_cmd, sleep_fn=sleep_fn,
        )
        if approval_decision.approved or preserve_target_sha:
            # Under decoupled split promotion (preserve_target_sha=True), hand the
            # decision back to promote_decoupled_batch() for PR-level REJECT isolation,
            # safe staging replay, Required CI, and controlled re-review.
            break
        rejected_integrated = set(approval_decision.rejected_prs) & integrated_nums
        if rejected_integrated:
            raise RuntimeError(
                "Owner approval rejected already-integrated PR(s) "
                + ", ".join(f"#{n}" for n in sorted(rejected_integrated))
                + "; refusing promotion rather than silently rewriting the integration branch"
            )
        rejected_set = set(approval_decision.rejected_prs) & {p.number for p in surviving_prs}
        if not rejected_set:
            break
        for bad_pr_num in sorted(rejected_set):
            gh.eject_pr(bad_pr_num, f"Rejected by A-I Release Approval Gate: {approval_decision.reason}")
            ejected.append({"number": bad_pr_num, "reason": approval_decision.reason})
        surviving_prs = [p for p in surviving_prs if p.number not in rejected_set]
        # Atomically sync local + remote staging (including empty surviving_prs) and verify remote SHA
        last_good_sha, surviving_prs, accepted, keep_going = _sync_and_reverify_after_rejection(
            gh, tmpdir, integration_base_sha, today_branch, staging_branch,
            integrated_prs, surviving_prs, active_required,
            timeout_per_pr=timeout_per_pr, push_staging_fn=push_staging_fn,
            wait_for_checks_fn=wait_for_checks_fn,
        )
        if not keep_going:
            break

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
