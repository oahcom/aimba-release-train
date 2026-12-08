"""Staging batch integration (Phase 1A/1B) and canonical A-I owner approval gate (Phase 1C)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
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

        if ok_items:
            ok_key = tuple(p.number for p in ok_items)
            cached_sha = verified_subset_sha.get(ok_key)
            if cached_sha:
                gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
                last_good_sha = cached_sha
                if last_pushed_sha != cached_sha:
                    push_staging_fn()
                    last_pushed_sha = cached_sha
                surviving_prs.extend(ok_items)
            else:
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
                else:
                    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                    reason_str = "; ".join(comb_bad) or "failed combined staging checks"
                    for item in ok_items:
                        gh.eject_pr(item.number, reason_str)
                        ejected.append({"number": item.number, "reason": reason_str})

    return last_good_sha, surviving_prs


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
) -> Tuple[str, List[int], Optional[ra.ApprovalGateDecision], List[Dict[str, Any]], List[str], str]:
    """Run Phase 1C canonical A-I owner approval gate with reject -> eject -> rebuild -> re-verify loop."""
    accepted: List[int] = []
    approval_decision: Optional[ra.ApprovalGateDecision] = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"

    owners_cfg = ra.load_release_owners_from_git(Path(tmpdir), main_sha)
    max_approval_rounds = max(1, len(surviving_prs) + 1)
    for _round in range(max_approval_rounds):
        if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
            break
        approval_prs = [*integrated_prs, *surviving_prs]
        accepted = [p.number for p in approval_prs]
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

        pr_worker_sessions: List[str] = []
        for p in approval_prs:
            for cbody in p.comments or []:
                for m_ev in REVIEW_EVIDENCE_RE.finditer(cbody or ""):
                    try:
                        ev_obj = json.loads(m_ev.group(1))
                        if not isinstance(ev_obj, dict):
                            continue
                        ws = str(ev_obj.get("worker_session") or "").strip()
                        if ws:
                            pr_worker_sessions.append(ws)
                    except json.JSONDecodeError:
                        continue

        collected: List[ra.OwnerApproval] = []
        if chatgpt_eval_cmd:
            if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
                raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
            os.environ["AIMBA_EXPECTED_MAIN_SHA"] = main_sha
            eval_argv = shlex.split(chatgpt_eval_cmd)
            stage1_ok = True
            for oid in impacted_module_owners:
                prompt = ra.build_owner_review_prompt(
                    Path(tmpdir),
                    oid,
                    owners_cfg,
                    release_branch=staging_branch,
                    release_sha=last_good_sha,
                    pr_numbers=accepted,
                    changed_files=changed_files,
                    diff_summary=diff_summary,
                    trusted_ref=main_sha,
                    baseline_only=baseline_only,
                )
                prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
                reused = find_verified_owner_session_fn(
                    Path(session_db),
                    last_good_sha,
                    expected_owner=oid,
                    expected_prompt_sha256=prompt_sha,
                    forbidden_sessions=[*pr_worker_sessions, *(ap.session_id for ap in collected)],
                    verify_owner_session_fn=verify_owner_session_fn,
                )
                if reused is not None and reused.verdict == "APPROVE":
                    print(
                        f"[release-train] reused verified Owner {oid} APPROVE from SQLite "
                        f"(sha={last_good_sha[:12]}, session={reused.session_id})",
                        file=sys.stderr,
                    )
                    collected.append(reused)
                    continue
                raw_reply, dispatched_sid = ra.dispatch_chatgpt_owner_eval_with_session(
                    eval_argv, prompt, require_session_id=True
                )
                parsed, parse_reason = ra.parse_owner_approval(
                    raw_reply,
                    expected_owner=oid,
                    expected_sha=last_good_sha,
                    expected_session_id=dispatched_sid,
                    require_expected_session_id=True,
                )
                if parsed is not None:
                    ok_os, verify_reason = verify_owner_session_fn(
                        Path(session_db),
                        dispatched_sid,
                        last_good_sha,
                        expected_owner=oid,
                        expected_approval=parsed,
                        comment_body=raw_reply,
                        expected_prompt_sha256=prompt_sha,
                    )
                    if not ok_os:
                        diag = {
                            "round": _round + 1,
                            "source": "chatgpt_eval_cmd",
                            "stage": "module",
                            "owner": oid,
                            "session_id": dispatched_sid,
                            "phase": "sqlite_verify",
                            "reason": verify_reason,
                        }
                        approval_diagnostics.append(diag)
                        print(
                            f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                            file=sys.stderr,
                        )
                        parsed = None
                else:
                    diag = {
                        "round": _round + 1,
                        "source": "chatgpt_eval_cmd",
                        "stage": "module",
                        "owner": oid,
                        "session_id": dispatched_sid,
                        "phase": "parse",
                        "reason": parse_reason,
                    }
                    approval_diagnostics.append(diag)
                    print(
                        f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                        file=sys.stderr,
                    )
                if parsed is not None:
                    collected.append(parsed)
                if parsed is None or parsed.verdict != "APPROVE":
                    stage1_ok = False
            if stage1_ok:
                chief_prompt = ra.build_owner_review_prompt(
                    Path(tmpdir),
                    chief_owner,
                    owners_cfg,
                    release_branch=staging_branch,
                    release_sha=last_good_sha,
                    pr_numbers=accepted,
                    changed_files=changed_files,
                    diff_summary=diff_summary,
                    prior_module_approvals=collected,
                    trusted_ref=main_sha,
                    baseline_only=baseline_only,
                )
                chief_prompt_sha = hashlib.sha256(chief_prompt.encode("utf-8")).hexdigest()
                reused_chief = find_verified_owner_session_fn(
                    Path(session_db),
                    last_good_sha,
                    expected_owner=chief_owner,
                    expected_prompt_sha256=chief_prompt_sha,
                    forbidden_sessions=[*pr_worker_sessions, *(ap.session_id for ap in collected)],
                    verify_owner_session_fn=verify_owner_session_fn,
                )
                if reused_chief is not None and reused_chief.verdict == "APPROVE":
                    print(
                        f"[release-train] reused verified Owner {chief_owner} APPROVE from SQLite "
                        f"(sha={last_good_sha[:12]}, session={reused_chief.session_id})",
                        file=sys.stderr,
                    )
                    collected.append(reused_chief)
                else:
                    raw_chief, chief_sid = ra.dispatch_chatgpt_owner_eval_with_session(
                        eval_argv, chief_prompt, require_session_id=True
                    )
                    parsed_chief, parse_reason = ra.parse_owner_approval(
                        raw_chief,
                        expected_owner=chief_owner,
                        expected_sha=last_good_sha,
                        expected_session_id=chief_sid,
                        require_expected_session_id=True,
                    )
                    if parsed_chief is not None:
                        ok_cs, verify_reason = verify_owner_session_fn(
                            Path(session_db),
                            chief_sid,
                            last_good_sha,
                            expected_owner=chief_owner,
                            expected_approval=parsed_chief,
                            comment_body=raw_chief,
                            expected_prompt_sha256=chief_prompt_sha,
                        )
                        if not ok_cs:
                            diag = {
                                "round": _round + 1,
                                "source": "chatgpt_eval_cmd",
                                "stage": "chief",
                                "owner": chief_owner,
                                "session_id": chief_sid,
                                "phase": "sqlite_verify",
                                "reason": verify_reason,
                            }
                            approval_diagnostics.append(diag)
                            print(
                                f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                file=sys.stderr,
                            )
                            parsed_chief = None
                    else:
                        diag = {
                            "round": _round + 1,
                            "source": "chatgpt_eval_cmd",
                            "stage": "chief",
                            "owner": chief_owner,
                            "session_id": chief_sid,
                            "phase": "parse",
                            "reason": parse_reason,
                        }
                        approval_diagnostics.append(diag)
                        print(
                            f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                            file=sys.stderr,
                        )
                    if parsed_chief is not None:
                        collected.append(parsed_chief)

        if approval_issue is not None:
            if not session_db or not Path(session_db).is_file():
                raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
            raw_payload = json.loads(gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]))
            raw_comments = [
                c
                for item in (raw_payload if isinstance(raw_payload, list) else [])
                for c in (item if isinstance(item, list) else [item])
                if isinstance(c, dict)
            ]
            stage1_backup_collected: List[ra.OwnerApproval] = []
            stage1_backup_ok = True
            for oid in impacted_module_owners:
                expected_p = ra.build_owner_review_prompt(
                    Path(tmpdir),
                    oid,
                    owners_cfg,
                    release_branch=staging_branch,
                    release_sha=last_good_sha,
                    pr_numbers=accepted,
                    changed_files=changed_files,
                    diff_summary=diff_summary,
                    trusted_ref=main_sha,
                    baseline_only=baseline_only,
                )
                expected_p_sha = hashlib.sha256(expected_p.encode("utf-8")).hexdigest()
                oid_approvals: List[ra.OwnerApproval] = []
                for c in raw_comments:
                    body = str(c.get("body") or "")
                    parsed, parse_reason = ra.parse_owner_approval(body, expected_owner=oid, expected_sha=last_good_sha)
                    if parsed is not None:
                        ok_os, verify_reason = verify_owner_session_fn(
                            Path(session_db),
                            parsed.session_id,
                            last_good_sha,
                            expected_owner=oid,
                            expected_approval=parsed,
                            comment_body=body,
                            expected_prompt_sha256=expected_p_sha,
                        )
                        if ok_os:
                            collected.append(parsed)
                            oid_approvals.append(parsed)
                        else:
                            diag = {
                                "round": _round + 1,
                                "source": "approval_issue",
                                "stage": "module",
                                "owner": oid,
                                "session_id": parsed.session_id,
                                "phase": "sqlite_verify",
                                "reason": verify_reason,
                            }
                            approval_diagnostics.append(diag)
                            print(
                                f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                file=sys.stderr,
                            )
                if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
                    stage1_backup_ok = False
                else:
                    seen_sids: set[str] = set()
                    for ap in oid_approvals:
                        if ap.session_id not in seen_sids:
                            seen_sids.add(ap.session_id)
                            stage1_backup_collected.append(ap)
            if stage1_backup_ok:
                expected_chief_p = ra.build_owner_review_prompt(
                    Path(tmpdir),
                    chief_owner,
                    owners_cfg,
                    release_branch=staging_branch,
                    release_sha=last_good_sha,
                    pr_numbers=accepted,
                    changed_files=changed_files,
                    diff_summary=diff_summary,
                    prior_module_approvals=stage1_backup_collected,
                    trusted_ref=main_sha,
                    baseline_only=baseline_only,
                )
                expected_chief_sha = hashlib.sha256(expected_chief_p.encode("utf-8")).hexdigest()
                for c in raw_comments:
                    body = str(c.get("body") or "")
                    parsed_c, parse_reason = ra.parse_owner_approval(
                        body, expected_owner=chief_owner, expected_sha=last_good_sha
                    )
                    if parsed_c is not None:
                        ok_cs, verify_reason = verify_owner_session_fn(
                            Path(session_db),
                            parsed_c.session_id,
                            last_good_sha,
                            expected_owner=chief_owner,
                            expected_approval=parsed_c,
                            comment_body=body,
                            expected_prompt_sha256=expected_chief_sha,
                        )
                        if ok_cs:
                            collected.append(parsed_c)
                        else:
                            diag = {
                                "round": _round + 1,
                                "source": "approval_issue",
                                "stage": "chief",
                                "owner": chief_owner,
                                "session_id": parsed_c.session_id,
                                "phase": "sqlite_verify",
                                "reason": verify_reason,
                            }
                            approval_diagnostics.append(diag)
                            print(
                                f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                file=sys.stderr,
                            )

        approval_decision = ra.verify_all_owner_approvals(
            impacted_module_owners,
            chief_owner,
            collected,
            expected_sha=last_good_sha,
            forbidden_sessions=pr_worker_sessions,
        )
        if approval_decision.approved:
            break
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
            break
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
            surviving_prs = []
            accepted = [p.number for p in integrated_prs]
            break
        if not surviving_prs:
            continue
        ci_ok, _ci_bad = wait_for_checks_fn(gh.get_check_runs, last_good_sha, required=active_required, timeout_seconds=timeout_per_pr)
        if not ci_ok:
            surviving_prs = []
            accepted = [p.number for p in integrated_prs]
            last_good_sha, _ = _sync_staging_branch(
                gh, tmpdir, integration_base_sha, today_branch, staging_branch, [], push_staging_fn
            )
            break

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
