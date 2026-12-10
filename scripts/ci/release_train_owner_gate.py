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
from release_train_owner_dispatch import (
    DEFAULT_OWNER_MAX_WORKERS,
    dispatch_stage1_module_owners,
    eval_owner_via_cmd,
)
from release_train_selection import CandidatePR, bisect_batch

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

    # Phase 1A: Fetch eligible PR heads & perform Pre-Merge Rehearsal strictly on staging (never touch official release/*)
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
            cwd=tmpdir,
            text=True,
            capture_output=True,
            timeout=120,
        )
        subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        if rehearsal.returncode != 0:
            gh.eject_pr(pr.number, f"Failed pre-merge rehearsal against {today_branch} (merge conflict)")
            ejected.append({"number": pr.number, "reason": "pre_merge_rehearsal_conflict"})
            continue
        rehearsed_prs.append(pr)

    # Phase 1B: Speculative batch integration + fallback bisect on temporary staging branch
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
                    cwd=tmpdir,
                    text=True,
                    capture_output=True,
                    timeout=120,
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

        if not ok_items:
            continue
        ok_key = tuple(p.number for p in ok_items)
        cached_sha = verified_subset_sha.get(ok_key)
        if cached_sha:
            gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
            last_good_sha = cached_sha
            if last_pushed_sha != cached_sha:
                push_staging_fn()
                last_pushed_sha = cached_sha
            surviving_prs.extend(ok_items)
            continue
        gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
        for item in ok_items:
            gh._run(
                ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
                cwd=tmpdir,
            )
        combined_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
        push_staging_fn()
        last_pushed_sha = combined_sha
        comb_ok, comb_bad = wait_for_checks_fn(
            gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr
        )
        if comb_ok:
            last_good_sha = combined_sha
            surviving_prs.extend(ok_items)
            continue
        gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
        reason_str = "; ".join(comb_bad) or "failed combined staging checks"
        for item in ok_items:
            gh.eject_pr(item.number, reason_str)
            ejected.append({"number": item.number, "reason": reason_str})

    return last_good_sha, surviving_prs


def _record_approval_diag(
    diagnostics: List[Dict[str, Any]],
    *,
    round_num: int,
    source: str,
    stage: str,
    owner: str,
    session_id: Optional[str],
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
    diagnostics.append(diag)
    print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _append_diag_dict(diagnostics: List[Dict[str, Any]], diag: Optional[Dict[str, Any]]) -> None:
    if diag is not None:
        diagnostics.append(diag)
        print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _extract_worker_sessions_from_comment(cbody: Optional[str]) -> List[str]:
    sessions: List[str] = []
    for m_ev in REVIEW_EVIDENCE_RE.finditer(cbody or ""):
        try:
            ev_obj = json.loads(m_ev.group(1))
        except json.JSONDecodeError:
            continue
        if not isinstance(ev_obj, dict):
            continue
        ws = str(ev_obj.get("worker_session") or "").strip()
        if ws:
            sessions.append(ws)
    return sessions


def _collect_pr_worker_sessions(approval_prs: Sequence[CandidatePR]) -> List[str]:
    sessions: List[str] = []
    for pr in approval_prs:
        for cbody in pr.comments or []:
            sessions.extend(_extract_worker_sessions_from_comment(cbody))
    return sessions


def _build_owner_prompt(
    ctx: Dict[str, Any], owner_id: str, *,
    prior_module_approvals: Optional[Sequence[ra.OwnerApproval]] = None,
) -> str:
    kwargs: Dict[str, Any] = {
        "release_branch": ctx["staging_branch"], "release_sha": ctx["last_good_sha"],
        "pr_numbers": ctx["accepted"], "changed_files": ctx["changed_files"],
        "diff_summary": ctx["diff_summary"], "trusted_ref": ctx["main_sha"],
        "baseline_only": ctx["baseline_only"], "partial_batch": ctx["partial_batch"],
        "source_release_branch": ctx["src_release_branch"],
        "integrated_pr_numbers": ctx["integrated_pr_nums"], "domain_scoped": True,
    }
    if prior_module_approvals is not None:
        kwargs["prior_module_approvals"] = prior_module_approvals
    return ra.build_owner_review_prompt(Path(ctx["tmpdir"]), owner_id, ctx["owners_cfg"], **kwargs)


def _collect_chatgpt_eval_approvals(
    ctx: Dict[str, Any], chatgpt_eval_cmd: str, session_db: Optional[str],
    impacted_module_owners: Sequence[str], chief_owner: str, pr_worker_sessions: Sequence[str],
    collected: List[ra.OwnerApproval], approval_diagnostics: List[Dict[str, Any]],
) -> None:
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = ctx["main_sha"]
    common_kw = {
        "eval_argv": shlex.split(chatgpt_eval_cmd), "round_num": ctx["round_num"],
        "last_good_sha": ctx["last_good_sha"], "session_db": session_db,
        "verify_owner_session_fn": ctx["verify_fn"], "find_verified_owner_session_fn": ctx["find_fn"],
        "owner_retry_attempts": ctx["retry_attempts"], "owner_retry_delay_seconds": ctx["retry_delay"],
        "fallback_eval_cmd": ctx["fallback_cmd"], "sleep_fn": ctx["sleep_fn"], "ra_mod": ra,
    }
    module_prompts = [(oid, _build_owner_prompt(ctx, oid)) for oid in impacted_module_owners]
    stage1_results = dispatch_stage1_module_owners(
        owner_prompts=module_prompts, base_forbidden_sessions=pr_worker_sessions,
        owner_max_workers=ctx["max_workers"], **common_kw,
    )
    stage1_ok = True
    for _oid, parsed, diag in stage1_results:
        _append_diag_dict(approval_diagnostics, diag)
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if not stage1_ok:
        return
    chief_prompt = _build_owner_prompt(ctx, chief_owner, prior_module_approvals=collected)
    parsed_chief, diag_chief = eval_owner_via_cmd(
        prompt=chief_prompt, owner_id=chief_owner, stage="chief",
        forbidden_sessions=[*pr_worker_sessions, *(ap.session_id for ap in collected)],
        **common_kw,
    )
    _append_diag_dict(approval_diagnostics, diag_chief)
    if parsed_chief is not None:
        collected.append(parsed_chief)


def _verify_issue_comments_for_owner(
    raw_comments: Sequence[Dict[str, Any]], ctx: Dict[str, Any], session_db: str,
    owner_id: str, stage: str, expected_prompt_sha: str, approval_diagnostics: List[Dict[str, Any]],
) -> List[ra.OwnerApproval]:
    matched: List[ra.OwnerApproval] = []
    last_good_sha = ctx["last_good_sha"]
    for c in raw_comments:
        body = str(c.get("body") or "")
        parsed, _parse_reason = ra.parse_owner_approval(body, expected_owner=owner_id, expected_sha=last_good_sha)
        if parsed is None:
            continue
        ok_os, verify_reason = ctx["verify_fn"](
            Path(session_db), parsed.session_id, last_good_sha,
            expected_owner=owner_id, expected_approval=parsed,
            comment_body=body, expected_prompt_sha256=expected_prompt_sha,
        )
        if ok_os:
            matched.append(parsed)
        else:
            _record_approval_diag(
                approval_diagnostics, round_num=ctx["round_num"], source="approval_issue", stage=stage,
                owner=owner_id, session_id=parsed.session_id, phase="sqlite_verify", reason=verify_reason,
            )
    return matched


def _dedupe_by_session_id(approvals: Sequence[ra.OwnerApproval]) -> List[ra.OwnerApproval]:
    unique: List[ra.OwnerApproval] = []
    seen: set[str] = set()
    for ap in approvals:
        if ap.session_id not in seen:
            seen.add(ap.session_id)
            unique.append(ap)
    return unique


def _collect_approval_issue_approvals(
    gh: Any, repo: str, approval_issue: int, session_db: Optional[str],
    ctx: Dict[str, Any], impacted_module_owners: Sequence[str], chief_owner: str,
    collected: List[ra.OwnerApproval], approval_diagnostics: List[Dict[str, Any]],
) -> None:
    if not session_db or not Path(session_db).is_file():
        raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
    raw_payload = json.loads(
        gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"])
    )
    raw_comments = [
        c for item in (raw_payload if isinstance(raw_payload, list) else [])
        for c in (item if isinstance(item, list) else [item])
        if isinstance(c, dict)
    ]
    stage1_backup_collected: List[ra.OwnerApproval] = []
    stage1_backup_ok = True
    for oid in impacted_module_owners:
        expected_p_sha = hashlib.sha256(_build_owner_prompt(ctx, oid).encode("utf-8")).hexdigest()
        oid_approvals = _verify_issue_comments_for_owner(
            raw_comments, ctx, session_db, oid, "module", expected_p_sha, approval_diagnostics
        )
        collected.extend(oid_approvals)
        if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
            stage1_backup_ok = False
        else:
            stage1_backup_collected.extend(_dedupe_by_session_id(oid_approvals))
    if not stage1_backup_ok:
        return
    expected_chief_p = _build_owner_prompt(ctx, chief_owner, prior_module_approvals=stage1_backup_collected)
    expected_chief_sha = hashlib.sha256(expected_chief_p.encode("utf-8")).hexdigest()
    collected.extend(
        _verify_issue_comments_for_owner(
            raw_comments, ctx, session_db, chief_owner, "chief", expected_chief_sha, approval_diagnostics
        )
    )


def _handle_rejected_round(
    gh: Any, tmpdir: str, integration_base_sha: str, last_good_sha: str,
    today_branch: str, staging_branch: str, integrated_prs: List[CandidatePR],
    surviving_prs: List[CandidatePR], accepted: List[int],
    approval_decision: ra.ApprovalGateDecision, active_required: Sequence[str], *,
    timeout_per_pr: int, push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]], ejected: List[Dict[str, Any]],
) -> Tuple[str, List[CandidatePR], List[int], bool]:
    surviving_nums = {p.number for p in surviving_prs}
    integrated_nums = {p.number for p in integrated_prs}
    rejected_integrated = set(approval_decision.rejected_prs) & integrated_nums
    if rejected_integrated:
        raise RuntimeError(
            "Owner approval rejected already-integrated PR(s) "
            + ", ".join(f"#{n}" for n in sorted(rejected_integrated))
            + "; refusing promotion rather than silently rewriting the integration branch"
        )
    rejected_set = set(approval_decision.rejected_prs) & surviving_nums
    if not rejected_set:
        return last_good_sha, surviving_prs, accepted, True
    for bad_pr_num in sorted(rejected_set):
        gh.eject_pr(bad_pr_num, f"Rejected by A-I Release Approval Gate: {approval_decision.reason}")
        ejected.append({"number": bad_pr_num, "reason": approval_decision.reason})
    surviving_prs = [p for p in surviving_prs if p.number not in rejected_set]
    accepted = [p.number for p in integrated_prs + surviving_prs]
    # Atomically sync local + remote staging (including empty surviving_prs) and verify remote SHA
    last_good_sha, rebuild_ok = _sync_staging_branch(
        gh, tmpdir, integration_base_sha, today_branch, staging_branch, surviving_prs, push_staging_fn
    )
    if not rebuild_ok:
        return last_good_sha, [], [p.number for p in integrated_prs], True
    if not surviving_prs:
        return last_good_sha, surviving_prs, accepted, False
    ci_ok, _ci_bad = wait_for_checks_fn(gh.get_check_runs, last_good_sha, required=active_required, timeout_seconds=timeout_per_pr)
    if not ci_ok:
        last_good_sha, _ = _sync_staging_branch(
            gh, tmpdir, integration_base_sha, today_branch, staging_branch, [], push_staging_fn
        )
        return last_good_sha, [], [p.number for p in integrated_prs], True
    return last_good_sha, surviving_prs, accepted, False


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
    src_release_branch = today_branch if partial_batch else None
    max_approval_rounds = max(1, len(surviving_prs) + 1)
    for _round in range(max_approval_rounds):
        if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
            break
        approval_prs = [*integrated_prs, *surviving_prs]
        accepted = [p.number for p in approval_prs]
        integrated_pr_nums = [p.number for p in integrated_prs]
        baseline_only = not surviving_prs and bool(integrated_prs)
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

        pr_worker_sessions = _collect_pr_worker_sessions(approval_prs)
        round_ctx = {
            "tmpdir": tmpdir, "owners_cfg": owners_cfg, "staging_branch": staging_branch,
            "last_good_sha": last_good_sha, "accepted": accepted, "changed_files": changed_files,
            "diff_summary": diff_summary, "main_sha": main_sha, "baseline_only": baseline_only,
            "partial_batch": partial_batch, "src_release_branch": src_release_branch,
            "integrated_pr_nums": integrated_pr_nums, "round_num": _round + 1,
            "verify_fn": verify_owner_session_fn, "find_fn": find_verified_owner_session_fn,
            "max_workers": owner_max_workers, "retry_attempts": owner_retry_attempts,
            "retry_delay": owner_retry_delay_seconds, "fallback_cmd": fallback_eval_cmd, "sleep_fn": sleep_fn,
        }
        collected: List[ra.OwnerApproval] = []
        if chatgpt_eval_cmd:
            _collect_chatgpt_eval_approvals(
                round_ctx, chatgpt_eval_cmd, session_db, impacted_module_owners,
                chief_owner, pr_worker_sessions, collected, approval_diagnostics,
            )

        if approval_issue is not None:
            _collect_approval_issue_approvals(
                gh, repo, approval_issue, session_db, round_ctx, impacted_module_owners,
                chief_owner, collected, approval_diagnostics,
            )

        approval_decision = ra.verify_all_owner_approvals(
            impacted_module_owners,
            chief_owner,
            collected,
            expected_sha=last_good_sha,
            forbidden_sessions=pr_worker_sessions,
        )
        if approval_decision.approved or preserve_target_sha:
            # Under decoupled split promotion (preserve_target_sha=True), hand the
            # decision back to promote_decoupled_batch() for PR-level REJECT isolation,
            # safe staging replay, Required CI, and controlled re-review.
            break
        last_good_sha, surviving_prs, accepted, should_break = _handle_rejected_round(
            gh, tmpdir, integration_base_sha, last_good_sha, today_branch, staging_branch,
            integrated_prs, surviving_prs, accepted, approval_decision, active_required,
            timeout_per_pr=timeout_per_pr, push_staging_fn=push_staging_fn,
            wait_for_checks_fn=wait_for_checks_fn, ejected=ejected,
        )
        if should_break:
            break

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
