"""Staging batch integration (Phase 1A/1B) and canonical A-I owner approval gate (Phase 1C)."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib, json, os, shlex, subprocess, sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path: sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_evidence import REVIEW_EVIDENCE_RE, verify_owner_session_in_sqlite
from release_train_selection import CandidatePR, bisect_batch

@dataclass(frozen=True)
class _ApprovalRoundCtx:
    tmpdir: str
    owners_cfg: Any
    staging_branch: str
    last_good_sha: str
    main_sha: str
    accepted: Sequence[int]
    changed_files: Sequence[str]
    diff_summary: str
    session_db: str
    verify_owner_session_fn: Callable[..., Tuple[bool, str]]
    round_num: int
    diagnostics: List[Dict[str, Any]]

def run_staging_integration_batches(
    gh: Any, tmpdir: str, eligible: Sequence[CandidatePR], today_branch: str,
    last_good_sha: str, active_required: Sequence[str], *, batch_size: int,
    timeout_per_pr: int, push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
    bisect_batch_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]] = bisect_batch,
) -> Tuple[str, List[CandidatePR]]:
    """Run Phase 1A (pre-merge rehearsal) and Phase 1B (speculative batch integration + bisect)."""
    surviving_prs: List[CandidatePR] = []
    rehearsed_prs: List[CandidatePR] = []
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
        rehearsed_prs.append(pr)

    step = max(1, batch_size)
    for idx in range(0, len(rehearsed_prs), step):
        chunk = rehearsed_prs[idx : idx + step]
        batch_base = last_good_sha
        verified_subset_sha: Dict[Tuple[int, ...], str] = {}
        last_pushed_sha = ""

        def test_subset(subset: Sequence[CandidatePR]) -> Tuple[bool, List[str]]:
            nonlocal last_pushed_sha
            gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
            for item in subset:
                mproc = subprocess.run(
                    ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
                    cwd=tmpdir, text=True, capture_output=True, timeout=120,
                )
                if mproc.returncode != 0:
                    subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
                    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                    return False, [f"merge conflict on PR #{item.number}"]
            cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            push_staging_fn()
            last_pushed_sha = cand_sha
            ok, failed = wait_for_checks_fn(gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_per_pr)
            if ok:
                verified_subset_sha[tuple(p.number for p in subset)] = cand_sha
            return ok, failed

        ok_items, bad_items = bisect_batch_fn(chunk, test_subset)
        for bad_pr, reasons in bad_items:
            reason_str = "; ".join(reasons) or "failed release checks"
            gh.eject_pr(bad_pr.number, reason_str)
            ejected.append({"number": bad_pr.number, "reason": reason_str})

        if ok_items:
            cached_sha = verified_subset_sha.get(tuple(p.number for p in ok_items))
            if cached_sha:
                gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
                last_good_sha = cached_sha
                if last_pushed_sha != cached_sha:
                    push_staging_fn()
                surviving_prs.extend(ok_items)
            else:
                gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                for item in ok_items:
                    gh._run(["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"], cwd=tmpdir)
                combined_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
                push_staging_fn()
                comb_ok, comb_bad = wait_for_checks_fn(gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr)
                if comb_ok:
                    last_good_sha = combined_sha
                    surviving_prs.extend(ok_items)
                else:
                    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                    reason_str = "; ".join(comb_bad) or "failed combined staging checks"
                    for item in ok_items:
                        gh.eject_pr(item.number, reason_str)
                        ejected.append({"number": item.number, "reason": reason_str})
    return last_good_sha, surviving_prs

def _record_diag(ctx: _ApprovalRoundCtx, *, source: str, stage: str, owner: str, session_id: str, phase: str, reason: str) -> None:
    diag = {"round": ctx.round_num, "source": source, "stage": stage, "owner": owner, "session_id": session_id, "phase": phase, "reason": reason}
    ctx.diagnostics.append(diag)
    print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)

def _build_prompt(ctx: _ApprovalRoundCtx, owner_id: str, prior_module_approvals: Optional[Sequence[ra.OwnerApproval]] = None) -> str:
    kwargs: Dict[str, Any] = {
        "release_branch": ctx.staging_branch, "release_sha": ctx.last_good_sha,
        "pr_numbers": ctx.accepted, "changed_files": ctx.changed_files,
        "diff_summary": ctx.diff_summary, "trusted_ref": ctx.main_sha,
    }
    if prior_module_approvals is not None:
        kwargs["prior_module_approvals"] = prior_module_approvals
    return ra.build_owner_review_prompt(Path(ctx.tmpdir), owner_id, ctx.owners_cfg, **kwargs)

def _eval_owner_via_cmd(
    ctx: _ApprovalRoundCtx, eval_argv: Sequence[str], owner_id: str, stage: str,
    prior_module_approvals: Optional[Sequence[ra.OwnerApproval]] = None,
) -> Optional[ra.OwnerApproval]:
    prompt = _build_prompt(ctx, owner_id, prior_module_approvals)
    raw_reply, sid = ra.dispatch_chatgpt_owner_eval_with_session(eval_argv, prompt, require_session_id=True)
    parsed, parse_reason = ra.parse_owner_approval(
        raw_reply, expected_owner=owner_id, expected_sha=ctx.last_good_sha, expected_session_id=sid, require_expected_session_id=True,
    )
    if parsed is None:
        _record_diag(ctx, source="chatgpt_eval_cmd", stage=stage, owner=owner_id, session_id=sid, phase="parse", reason=parse_reason)
        return None
    ok_os, verify_reason = ctx.verify_owner_session_fn(
        Path(ctx.session_db), sid, ctx.last_good_sha, expected_owner=owner_id, expected_approval=parsed,
        comment_body=raw_reply, expected_prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
    )
    if not ok_os:
        _record_diag(ctx, source="chatgpt_eval_cmd", stage=stage, owner=owner_id, session_id=sid, phase="sqlite_verify", reason=verify_reason)
        return None
    return parsed

def _collect_cmd_approvals(
    ctx: _ApprovalRoundCtx, chatgpt_eval_cmd: str, impacted_module_owners: Sequence[str], chief_owner: str,
) -> List[ra.OwnerApproval]:
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha
    eval_argv = shlex.split(chatgpt_eval_cmd)
    collected: List[ra.OwnerApproval] = []
    stage1_ok = True
    for oid in impacted_module_owners:
        parsed = _eval_owner_via_cmd(ctx, eval_argv, oid, "module")
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if stage1_ok:
        parsed_chief = _eval_owner_via_cmd(ctx, eval_argv, chief_owner, "chief", prior_module_approvals=collected)
        if parsed_chief is not None:
            collected.append(parsed_chief)
    return collected

def _verify_issue_comments_for_owner(
    ctx: _ApprovalRoundCtx, raw_comments: Sequence[Dict[str, Any]], owner_id: str, stage: str, expected_prompt_sha: str,
) -> List[ra.OwnerApproval]:
    matched: List[ra.OwnerApproval] = []
    for comment in raw_comments:
        body = str(comment.get("body") or "")
        parsed, _ = ra.parse_owner_approval(body, expected_owner=owner_id, expected_sha=ctx.last_good_sha)
        if parsed is None:
            continue
        ok_os, verify_reason = ctx.verify_owner_session_fn(
            Path(ctx.session_db), parsed.session_id, ctx.last_good_sha, expected_owner=owner_id,
            expected_approval=parsed, comment_body=body, expected_prompt_sha256=expected_prompt_sha,
        )
        if ok_os:
            matched.append(parsed)
        else:
            _record_diag(ctx, source="approval_issue", stage=stage, owner=owner_id, session_id=parsed.session_id, phase="sqlite_verify", reason=verify_reason)
    return matched

def _collect_issue_approvals(
    ctx: _ApprovalRoundCtx, gh: Any, repo: str, approval_issue: int, impacted_module_owners: Sequence[str], chief_owner: str,
) -> List[ra.OwnerApproval]:
    raw_payload = json.loads(gh._run_with_transient_retry(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]
    ))
    raw_comments = [c for item in (raw_payload if isinstance(raw_payload, list) else []) for c in (item if isinstance(item, list) else [item]) if isinstance(c, dict)]
    collected: List[ra.OwnerApproval] = []
    stage1_backup: List[ra.OwnerApproval] = []
    stage1_ok = True
    for oid in impacted_module_owners:
        p_sha = hashlib.sha256(_build_prompt(ctx, oid).encode("utf-8")).hexdigest()
        oid_approvals = _verify_issue_comments_for_owner(ctx, raw_comments, oid, "module", p_sha)
        collected.extend(oid_approvals)
        if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
            stage1_ok = False
        else:
            seen: set[str] = set()
            for ap in oid_approvals:
                if ap.session_id not in seen:
                    seen.add(ap.session_id)
                    stage1_backup.append(ap)
    if stage1_ok:
        chief_sha = hashlib.sha256(_build_prompt(ctx, chief_owner, stage1_backup).encode("utf-8")).hexdigest()
        collected.extend(_verify_issue_comments_for_owner(ctx, raw_comments, chief_owner, "chief", chief_sha))
    return collected

def _extract_pr_worker_sessions(approval_prs: Sequence[CandidatePR]) -> List[str]:
    sessions: List[str] = []
    for pr in approval_prs:
        for cbody in pr.comments or []:
            for match in REVIEW_EVIDENCE_RE.finditer(cbody or ""):
                try:
                    ev_obj = json.loads(match.group(1))
                except json.JSONDecodeError:
                    continue
                if isinstance(ev_obj, dict):
                    ws = str(ev_obj.get("worker_session") or "").strip()
                    if ws:
                        sessions.append(ws)
    return sessions

def _eject_rejected_surviving_prs(
    gh: Any, approval_decision: ra.ApprovalGateDecision, integrated_nums: set[int],
    surviving_prs: List[CandidatePR], ejected: List[Dict[str, Any]],
) -> Optional[List[CandidatePR]]:
    rejected_integrated = set(approval_decision.rejected_prs) & integrated_nums
    if rejected_integrated:
        raise RuntimeError(
            "Owner approval rejected already-integrated PR(s) "
            + ", ".join(f"#{n}" for n in sorted(rejected_integrated))
            + "; refusing promotion rather than silently rewriting the integration branch"
        )
    rejected_set = set(approval_decision.rejected_prs) & {p.number for p in surviving_prs}
    if not rejected_set:
        return None
    for bad_pr_num in sorted(rejected_set):
        gh.eject_pr(bad_pr_num, f"Rejected by A-I Release Approval Gate: {approval_decision.reason}")
        ejected.append({"number": bad_pr_num, "reason": approval_decision.reason})
    return [p for p in surviving_prs if p.number not in rejected_set]

def _rebuild_staging_after_rejection(
    gh: Any, tmpdir: str, integration_base_sha: str, today_branch: str, surviving_prs: Sequence[CandidatePR],
    active_required: Sequence[str], *, timeout_per_pr: int, push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
) -> Optional[str]:
    gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
    for item in surviving_prs:
        mproc = subprocess.run(
            ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
            cwd=tmpdir, text=True, capture_output=True, timeout=120,
        )
        if mproc.returncode != 0:
            subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
            return None
    rebuilt_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    push_staging_fn()
    ci_ok, _ = wait_for_checks_fn(gh.get_check_runs, rebuilt_sha, required=active_required, timeout_seconds=timeout_per_pr)
    return rebuilt_sha if ci_ok else None

def _collect_round_approvals(
    gh: Any, repo: str, tmpdir: str, owners_cfg: Any, staging_branch: str, last_good_sha: str,
    main_sha: str, accepted: Sequence[int], changed_files: Sequence[str], diff_summary: str,
    impacted_module_owners: Sequence[str], chief_owner: str, *, chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int], session_db: Optional[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]], round_num: int, diagnostics: List[Dict[str, Any]],
) -> List[ra.OwnerApproval]:
    if not (chatgpt_eval_cmd or approval_issue is not None):
        return []
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        flag = "--chatgpt-eval-cmd" if chatgpt_eval_cmd else "--approval-issue"
        raise RuntimeError(f"{flag} requires a readable --session-db for Owner session provenance (Fail-Closed)")
    ctx = _ApprovalRoundCtx(
        tmpdir=tmpdir, owners_cfg=owners_cfg, staging_branch=staging_branch, last_good_sha=last_good_sha,
        main_sha=main_sha, accepted=accepted, changed_files=changed_files, diff_summary=diff_summary,
        session_db=session_db, verify_owner_session_fn=verify_owner_session_fn,
        round_num=round_num, diagnostics=diagnostics,
    )
    collected: List[ra.OwnerApproval] = []
    if chatgpt_eval_cmd:
        collected.extend(_collect_cmd_approvals(ctx, chatgpt_eval_cmd, impacted_module_owners, chief_owner))
    if approval_issue is not None:
        collected.extend(_collect_issue_approvals(ctx, gh, repo, approval_issue, impacted_module_owners, chief_owner))
    return collected

def run_owner_approval_gate(
    gh: Any, repo: str, tmpdir: str, main_sha: str, integration_base_sha: str, last_good_sha: str,
    today_branch: str, staging_branch: str, integrated_prs: List[CandidatePR], surviving_prs: List[CandidatePR],
    active_required: Sequence[str], *, timeout_per_pr: int, chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int], session_db: Optional[str], push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]], ejected: List[Dict[str, Any]],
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
        changed_files = [p for p in gh._run(["git", "-c", "core.quotePath=false", "diff", "--name-only", "-z", f"{main_sha}..{last_good_sha}"], cwd=tmpdir).split("\x00") if p]
        diff_summary = gh._run(["git", "-c", "core.quotePath=false", "diff", "--stat", f"{main_sha}..{last_good_sha}"], cwd=tmpdir)
        impacted_module_owners, chief_owner = ra.resolve_impacted_owners(changed_files, owners_cfg)

        collected = _collect_round_approvals(
            gh, repo, tmpdir, owners_cfg, staging_branch, last_good_sha, main_sha, accepted,
            changed_files, diff_summary, impacted_module_owners, chief_owner,
            chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue, session_db=session_db,
            verify_owner_session_fn=verify_owner_session_fn, round_num=round_idx + 1, diagnostics=approval_diagnostics,
        )

        approval_decision = ra.verify_all_owner_approvals(
            impacted_module_owners, chief_owner, collected, expected_sha=last_good_sha,
            forbidden_sessions=_extract_pr_worker_sessions(approval_prs),
        )
        if approval_decision.approved:
            break
        remaining_surviving = _eject_rejected_surviving_prs(gh, approval_decision, integrated_nums, surviving_prs, ejected)
        if remaining_surviving is None:
            break
        surviving_prs = remaining_surviving
        accepted = [p.number for p in integrated_prs + surviving_prs]
        if not surviving_prs:
            last_good_sha = integration_base_sha
            continue
        rebuilt_sha = _rebuild_staging_after_rejection(
            gh, tmpdir, integration_base_sha, today_branch, surviving_prs, active_required,
            timeout_per_pr=timeout_per_pr, push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
        )
        if rebuilt_sha is None:
            last_good_sha = integration_base_sha
            break
        last_good_sha = rebuilt_sha

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
