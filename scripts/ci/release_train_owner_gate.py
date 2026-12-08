"""Staging batch integration (Phase 1A/1B) and canonical A-I owner approval gate (Phase 1C)."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_evidence import REVIEW_EVIDENCE_RE, verify_owner_session_in_sqlite
from release_train_orchestration import _merge_pr_no_ff, run_staging_integration_batches
from release_train_selection import CandidatePR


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


def _eval_single_owner_via_cmd(
    tmpdir: str,
    owner: str,
    stage: str,
    owners_cfg: Any,
    *,
    staging_branch: str,
    last_good_sha: str,
    accepted: Sequence[int],
    changed_files: Sequence[str],
    diff_summary: str,
    main_sha: str,
    eval_argv: Sequence[str],
    session_db: str,
    round_num: int,
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    prior_module_approvals: Optional[Sequence[ra.OwnerApproval]] = None,
) -> Optional[ra.OwnerApproval]:
    prompt_kwargs: Dict[str, Any] = {
        "release_branch": staging_branch,
        "release_sha": last_good_sha,
        "pr_numbers": accepted,
        "changed_files": changed_files,
        "diff_summary": diff_summary,
        "trusted_ref": main_sha,
    }
    if prior_module_approvals is not None:
        prompt_kwargs["prior_module_approvals"] = prior_module_approvals
    prompt = ra.build_owner_review_prompt(Path(tmpdir), owner, owners_cfg, **prompt_kwargs)
    raw_reply, dispatched_sid = ra.dispatch_chatgpt_owner_eval_with_session(eval_argv, prompt, require_session_id=True)
    parsed, parse_reason = ra.parse_owner_approval(
        raw_reply, expected_owner=owner, expected_sha=last_good_sha,
        expected_session_id=dispatched_sid, require_expected_session_id=True,
    )
    if parsed is None:
        _record_approval_diagnostic(
            approval_diagnostics, round_num=round_num, source="chatgpt_eval_cmd",
            stage=stage, owner=owner, session_id=dispatched_sid, phase="parse", reason=parse_reason,
        )
        return None
    ok_os, verify_reason = verify_owner_session_fn(
        Path(session_db), dispatched_sid, last_good_sha,
        expected_owner=owner, expected_approval=parsed, comment_body=raw_reply,
        expected_prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
    )
    if not ok_os:
        _record_approval_diagnostic(
            approval_diagnostics, round_num=round_num, source="chatgpt_eval_cmd",
            stage=stage, owner=owner, session_id=dispatched_sid, phase="sqlite_verify", reason=verify_reason,
        )
        return None
    return parsed


def _collect_cmd_approvals(
    tmpdir: str,
    owners_cfg: Any,
    impacted_module_owners: Sequence[str],
    chief_owner: str,
    *,
    chatgpt_eval_cmd: str,
    session_db: Optional[str],
    staging_branch: str,
    last_good_sha: str,
    accepted: Sequence[int],
    changed_files: Sequence[str],
    diff_summary: str,
    main_sha: str,
    round_num: int,
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
) -> List[ra.OwnerApproval]:
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = main_sha
    eval_argv = shlex.split(chatgpt_eval_cmd)
    collected: List[ra.OwnerApproval] = []
    stage1_ok = True
    for oid in impacted_module_owners:
        parsed = _eval_single_owner_via_cmd(
            tmpdir, oid, "module", owners_cfg,
            staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
            changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
            eval_argv=eval_argv, session_db=session_db, round_num=round_num,
            approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
        )
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if stage1_ok:
        parsed_chief = _eval_single_owner_via_cmd(
            tmpdir, chief_owner, "chief", owners_cfg,
            staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
            changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
            eval_argv=eval_argv, session_db=session_db, round_num=round_num,
            approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
            prior_module_approvals=collected,
        )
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
            pr_numbers=accepted, changed_files=changed_files, diff_summary=diff_summary, trusted_ref=main_sha,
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


def _rebuild_staging_after_rejection(
    gh: Any,
    tmpdir: str,
    today_branch: str,
    integration_base_sha: str,
    surviving_prs: Sequence[CandidatePR],
    active_required: Sequence[str],
    *,
    timeout_per_pr: int,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
) -> Tuple[bool, str]:
    """Rebuild staging from integration_base_sha with surviving PRs and re-verify required checks."""
    gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
    for item in surviving_prs:
        if not _merge_pr_no_ff(tmpdir, today_branch, item.number):
            return False, integration_base_sha
    new_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    push_staging_fn()
    ci_ok, _ci_bad = wait_for_checks_fn(
        gh.get_check_runs, new_sha, required=active_required, timeout_seconds=timeout_per_pr
    )
    return (True, new_sha) if ci_ok else (False, integration_base_sha)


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
    round_num: int,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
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
    collected: List[ra.OwnerApproval] = []
    if chatgpt_eval_cmd:
        collected.extend(
            _collect_cmd_approvals(
                tmpdir, owners_cfg, impacted_module_owners, chief_owner,
                chatgpt_eval_cmd=chatgpt_eval_cmd, session_db=session_db,
                staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
                changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
                round_num=round_num, approval_diagnostics=approval_diagnostics,
                verify_owner_session_fn=verify_owner_session_fn,
            )
        )
    if approval_issue is not None:
        collected.extend(
            _collect_issue_approvals(
                gh, repo, tmpdir, owners_cfg, impacted_module_owners, chief_owner,
                approval_issue=approval_issue, session_db=session_db,
                staging_branch=staging_branch, last_good_sha=last_good_sha, accepted=accepted,
                changed_files=changed_files, diff_summary=diff_summary, main_sha=main_sha,
                round_num=round_num, approval_diagnostics=approval_diagnostics,
                verify_owner_session_fn=verify_owner_session_fn,
            )
        )
    decision = ra.verify_all_owner_approvals(
        impacted_module_owners, chief_owner, collected,
        expected_sha=last_good_sha, forbidden_sessions=_extract_pr_worker_sessions(approval_prs),
    )
    return decision, impacted_module_owners, chief_owner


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
) -> Tuple[str, List[int], Optional[ra.ApprovalGateDecision], List[Dict[str, Any]], List[str], str]:
    """Run Phase 1C canonical A-I owner approval gate with reject -> eject -> rebuild -> re-verify loop."""
    accepted: List[int] = []
    approval_decision: Optional[ra.ApprovalGateDecision] = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"
    owners_cfg = ra.load_release_owners_from_git(Path(tmpdir), main_sha)
    integrated_nums = {p.number for p in integrated_prs}

    for round_idx in range(max(1, len(surviving_prs) + 1)):
        if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
            break
        approval_prs = [*integrated_prs, *surviving_prs]
        accepted = [p.number for p in approval_prs]
        approval_decision, impacted_module_owners, chief_owner = _evaluate_approval_round(
            gh, repo, tmpdir, main_sha, last_good_sha, staging_branch, approval_prs, owners_cfg,
            round_num=round_idx + 1, chatgpt_eval_cmd=chatgpt_eval_cmd,
            approval_issue=approval_issue, session_db=session_db,
            approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
        )
        if approval_decision.approved:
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
        accepted = [p.number for p in integrated_prs + surviving_prs]
        if not surviving_prs:
            last_good_sha = integration_base_sha
            continue
        ok_rebuild, last_good_sha = _rebuild_staging_after_rejection(
            gh, tmpdir, today_branch, integration_base_sha, surviving_prs, active_required,
            timeout_per_pr=timeout_per_pr, push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
        )
        if not ok_rebuild:
            break

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
