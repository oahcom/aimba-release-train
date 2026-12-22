"""Staging integration batches and Phase 1C A-I Owner approval gate helpers."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci.owner_gate_state import DEFAULT_OWNER_RETRY_ATTEMPTS, dispatch_stage1_module_owners, eval_owner_via_cmd, resolve_owner_max_workers
from scripts.ci.owner_scope_roster import (
    find_orphan_paths,
    load_release_owners_from_git as _default_load_release_owners_from_git,
    resolve_impacted_owners as _default_resolve_impacted_owners,
)
from scripts.ci.owner_verdict import (
    APPROVAL_BLOCK_RE,
    MAIN_PROMOTION_APPROVAL_TAG,
    VERDICT_APPROVE,
    VERDICT_CLASSIFICATION_APPROVED,
    VERDICT_CLASSIFICATION_BUG,
    VERDICT_CLASSIFICATION_BUSINESS_REJECT,
    VERDICT_REJECT,
    VERDICT_UNKNOWN,
    ApprovalGateDecision,
    OwnerApproval,
    approval_block_re_for_tag,
    block_targets_owner_sha,
    build_owner_review_prompt as _default_build_owner_review_prompt,
    build_unknown_bug_diagnostic,
    classify_unknown_bug_code,
    classify_verdict,
    parse_owner_approval,
    parse_owner_approval_tristate,
    resolve_expected_approval_tag,
    scan_authoritative_fenced_approvals,
    strip_non_authoritative_markdown,
    verify_all_owner_approvals as _default_verify_all_owner_approvals,
)
from scripts.ci.release_train_drift_gate import (
    collect_git_raw_diff_entries as _default_collect_git_raw_diff_entries,
    compute_owner_domain_scope_fingerprint as _default_compute_owner_domain_scope_fingerprint,
)
from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
from scripts.ci.release_train_evidence import (
    REVIEW_EVIDENCE_RE,
    find_verified_owner_session_in_sqlite,
    verify_owner_session_in_sqlite,
)
from scripts.ci.release_train_git_utils import (
    _HEX40_RE,
    _is_git_ancestor,
    cherry_pick_replay_commits,
    resolve_open_pr_replay_commits,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_promotion_isolation import run_bisect_probe
from scripts.ci.release_train_selection import CandidatePR, bisect_batch


def _facade_attr(name: str, default: Any) -> Any:
    mod = sys.modules.get("scripts.ci.pr_owner_gate") or sys.modules.get("pr_owner_gate")
    return getattr(mod, name, default) if mod is not None else default


def _parse_ls_remote_branch_sha(output: str, staging_branch: str) -> str:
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
    gh: Any, tmpdir: str, staging_branch: str, expected_remote_sha: Optional[str] = None,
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
    gh: Any, tmpdir: str, staging_branch: str, expected_remote_sha: str, *, timeout: int = 30,
) -> None:
    """Delete staging ref only if remote still matches expected_remote_sha (Fail-Closed)."""
    lease_sha = (expected_remote_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(lease_sha):
        raise RuntimeError(f"Invalid staging cleanup lease SHA {expected_remote_sha!r} for {staging_branch} (Fail-Closed)")
    cmd = ["push", f"--force-with-lease=refs/heads/{staging_branch}:{lease_sha}", "origin", f":refs/heads/{staging_branch}"]
    try:
        try:
            gh._git_remote(cmd, cwd=tmpdir, timeout=timeout, allow_during_cleanup=True)
        except TypeError as type_exc:
            if "allow_during_cleanup" not in str(type_exc):
                raise
            gh._git_remote(cmd, cwd=tmpdir, timeout=timeout)
    except Exception as exc:
        detail = (getattr(exc, "stderr", "") or str(exc)).strip()
        raise RuntimeError(f"Staging lease cleanup failed for {staging_branch} (expected_remote_sha={lease_sha}): {detail} (Fail-Closed)") from exc

def _sync_staging_branch(
    gh: Any, tmpdir: str, integration_base_sha: str, today_branch: str, staging_branch: str,
    surviving_prs: Sequence[CandidatePR], push_staging_fn: Callable[[], None],
) -> Tuple[str, bool]:
    gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
    rebuild_ok = True
    for item in surviving_prs:
        mproc = _facade_attr('subprocess', subprocess).run(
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

def _rehearse_replay_commits(
    gh: Any, tmpdir: str, r_shas: Sequence[str], last_good_sha: str,
    fallback_base_sha: Optional[str], today_rehearsal_ref: str, *, defer_today_only: bool = False,
) -> str:
    ahead_of_base = bool(today_rehearsal_ref) and _is_git_ancestor(tmpdir, f"{r_shas[0]}^", last_good_sha) is False
    if not defer_today_only and ahead_of_base:
        gh._run(["git", "reset", "--hard", today_rehearsal_ref], cwd=tmpdir)
        ok = cherry_pick_replay_commits(tmpdir, r_shas)
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        return "ok" if ok else "conflict"
    gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
    ok = cherry_pick_replay_commits(tmpdir, r_shas)
    if not ok and fallback_base_sha and fallback_base_sha != last_good_sha:
        gh._run(["git", "reset", "--hard", fallback_base_sha], cwd=tmpdir)
        ok = cherry_pick_replay_commits(tmpdir, r_shas)
    if not ok and ahead_of_base:
        gh._run(["git", "reset", "--hard", today_rehearsal_ref], cwd=tmpdir)
        ok = cherry_pick_replay_commits(tmpdir, r_shas)
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        return "deferred" if ok else "conflict"
    gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
    return "ok" if ok else "conflict"

def _rehearse_open_prs(
    gh: Any, tmpdir: str, eligible: Sequence[CandidatePR], today_branch: str, last_good_sha: str,
    ejected: List[Dict[str, Any]], *, fallback_base_sha: Optional[str] = None,
    backlog_ancestor_sha: Optional[str] = None, defer_today_only: bool = False,
) -> Tuple[List[CandidatePR], Dict[int, List[str]]]:
    rehearsed_prs: List[CandidatePR] = []
    replay_shas: Dict[int, List[str]] = {}
    effective_today = today_rehearsal_ref = ""
    if eligible and today_branch:
        ls_today = gh._git_remote(["ls-remote", "--heads", "origin", f"refs/heads/{today_branch}"], cwd=tmpdir)
        if ls_today.strip():
            gh._git_remote(["fetch", "--no-tags", "origin", f"+refs/heads/{today_branch}:refs/remotes/origin/{today_branch}"], cwd=tmpdir)
            effective_today = today_branch
            cand_today_ref = f"refs/remotes/origin/{today_branch}"
            if _is_git_ancestor(tmpdir, backlog_ancestor_sha or last_good_sha, cand_today_ref) is True:
                today_rehearsal_ref = cand_today_ref
    for pr in eligible:
        gh._git_remote(["fetch", "origin", f"pull/{pr.number}/head:pr-{pr.number}"], cwd=tmpdir)
        pr_sha = gh._run(["git", "rev-parse", f"pr-{pr.number}"], cwd=tmpdir).strip()
        if pr_sha != pr.head_sha:
            gh.eject_pr(pr.number, f"PR HEAD moved after check verification ({pr.head_sha[:9]} -> {pr_sha[:9]})")
            ejected.append({"number": pr.number, "reason": "head_moved"})
            continue
        r_shas, r_err = resolve_open_pr_replay_commits(
            tmpdir, f"pr-{pr.number}", last_good_sha, pr_number=pr.number, subject=pr.title, today_branch=effective_today,
        )
        if r_err is not None:
            gh.eject_pr(pr.number, f"Failed pre-merge rehearsal against {today_branch} ({r_err})")
            ejected.append({"number": pr.number, "reason": r_err})
            continue
        replay_shas[pr.number] = r_shas
        if r_shas:
            outcome = _rehearse_replay_commits(
                gh, tmpdir, r_shas, last_good_sha, fallback_base_sha, today_rehearsal_ref,
                defer_today_only=defer_today_only,
            )
            if outcome == "deferred":
                print(f"[release-train] deferring PR #{pr.number}: awaiting {effective_today} backlog promotion", file=sys.stderr)
                continue
            if outcome != "ok":
                gh.eject_pr(pr.number, f"Failed pre-merge rehearsal against {today_branch} (merge conflict)")
                ejected.append({"number": pr.number, "reason": "pre_merge_rehearsal_conflict"})
                continue
        rehearsed_prs.append(pr)
    return rehearsed_prs, replay_shas

def _apply_replay_subset(
    gh: Any, tmpdir: str, batch_base: str, subset: Sequence[CandidatePR], replay_shas: Dict[int, List[str]],
) -> Tuple[bool, List[str]]:
    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
    for item in subset:
        if not cherry_pick_replay_commits(tmpdir, replay_shas.get(item.number, ())):
            gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
            return False, [f"merge conflict on PR #{item.number}"]
    return True, []

def run_staging_integration_batches(
    gh: Any, tmpdir: str, eligible: Sequence[CandidatePR], today_branch: str, last_good_sha: str,
    active_required: Sequence[str], *, batch_size: int, timeout_per_pr: int,
    push_staging_fn: Callable[[], None], wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
    bisect_batch_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]] = bisect_batch,
    defer_ci_to_promotion: bool = False, rehearsal_base_sha: Optional[str] = None,
    backlog_ancestor_sha: Optional[str] = None,
) -> Tuple[str, List[CandidatePR]]:
    """Run Phase 1A (pre-merge rehearsal) and Phase 1B (speculative batch integration + bisect)."""
    surviving_prs: List[CandidatePR] = []
    rehearsed_prs, replay_shas = _rehearse_open_prs(
        gh, tmpdir, eligible, today_branch,
        (rehearsal_base_sha or last_good_sha) if defer_ci_to_promotion else last_good_sha,
        ejected, fallback_base_sha=last_good_sha if defer_ci_to_promotion else None,
        backlog_ancestor_sha=backlog_ancestor_sha, defer_today_only=not defer_ci_to_promotion,
    )
    if defer_ci_to_promotion:
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        return last_good_sha, rehearsed_prs

    step = max(1, batch_size)
    for idx in range(0, len(rehearsed_prs), step):
        chunk = rehearsed_prs[idx : idx + step]
        batch_base, last_pushed_sha = last_good_sha, ""

        def _probe_staging_subset(subset: Sequence[CandidatePR]) -> Tuple[bool, List[str], Optional[str]]:
            nonlocal last_pushed_sha
            apply_ok, apply_err = _apply_replay_subset(gh, tmpdir, batch_base, subset, replay_shas)
            if not apply_ok:
                return False, apply_err, None
            cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            push_staging_fn()
            last_pushed_sha = cand_sha
            ok, failed = wait_for_checks_fn(gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_per_pr)
            return ok, failed, (cand_sha if ok else None)

        ok_items, bad_items, probe_cache = _facade_attr('run_bisect_probe', run_bisect_probe)(
            chunk, probe_subset=_probe_staging_subset,
            subset_key=lambda subset: tuple(p.number for p in subset), bisect_fn=bisect_batch_fn,
        )
        for bad_pr, reasons in bad_items:
            reason_str = "; ".join(reasons) or "failed release checks"
            gh.eject_pr(bad_pr.number, reason_str)
            ejected.append({"number": bad_pr.number, "reason": reason_str})
        if ok_items:
            cached_sha = probe_cache.get(tuple(p.number for p in ok_items))
            if cached_sha:
                gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
                last_good_sha = cached_sha
                if last_pushed_sha != cached_sha:
                    push_staging_fn()
                    last_pushed_sha = cached_sha
                surviving_prs.extend(ok_items)
            else:
                comb_apply_ok, comb_bad = _apply_replay_subset(gh, tmpdir, batch_base, ok_items, replay_shas)
                if comb_apply_ok:
                    combined_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
                    push_staging_fn()
                    last_pushed_sha = combined_sha
                    comb_ok, comb_bad = wait_for_checks_fn(
                        gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr,
                    )
                else:
                    comb_ok = False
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


@dataclass
class OwnerGateRoundContext:
    tmpdir: Path
    main_sha: str
    staging_branch: str
    last_good_sha: str
    round_num: int
    owners_cfg: Any
    accepted: List[int]
    integrated_pr_nums: List[int]
    changed_files: List[str]
    diff_summary: str
    impacted_module_owners: List[str]
    chief_owner: str
    baseline_only: bool
    partial_batch: bool
    source_release_branch: Optional[str]
    repo: Optional[str] = None
    pr_head_shas: Mapping[int, str] = field(default_factory=dict)

def build_round_owner_prompt(
    ctx: OwnerGateRoundContext, owner_id: str, *, prior_module_approvals: Optional[List[Any]] = None,
    domain_scope_fingerprint: Optional[str] = None,
) -> str:
    kwargs: Dict[str, Any] = {
        "release_branch": ctx.staging_branch, "release_sha": ctx.last_good_sha, "base_sha": ctx.main_sha,
        "pr_numbers": ctx.accepted, "changed_files": ctx.changed_files, "diff_summary": ctx.diff_summary,
        "trusted_ref": ctx.main_sha, "baseline_only": ctx.baseline_only, "partial_batch": ctx.partial_batch,
        "source_release_branch": ctx.source_release_branch, "integrated_pr_numbers": ctx.integrated_pr_nums,
        "domain_scoped": True, "slim_prompt": True,
    }
    if prior_module_approvals is not None:
        kwargs["prior_module_approvals"] = prior_module_approvals
    if domain_scope_fingerprint is not None:
        kwargs["domain_scope_fingerprint"] = domain_scope_fingerprint
    if ctx.repo is not None:
        kwargs["repo"] = ctx.repo
    return _facade_attr('build_owner_review_prompt', _default_build_owner_review_prompt)(ctx.tmpdir, owner_id, ctx.owners_cfg, **kwargs)

def collect_pr_worker_sessions(approval_prs: Sequence[Any], *, review_evidence_re: re.Pattern[str]) -> List[str]:
    sessions: List[str] = []
    for pr in approval_prs:
        for cbody in pr.comments or []:
            for m_ev in review_evidence_re.finditer(cbody or ""):
                try:
                    ev_obj = json.loads(m_ev.group(1))
                except json.JSONDecodeError:
                    continue
                if isinstance(ev_obj, dict):
                    ws = str(ev_obj.get("worker_session") or "").strip()
                    if ws:
                        sessions.append(ws)
    return sessions

def _expand_approval_session_ids(approvals: Sequence[Any]) -> List[str]:
    seen: List[str] = []
    for ap in approvals:
        for raw_sid in (getattr(ap, "session_id", ""), *(getattr(ap, "reused_session_ids", ()) or ())):
            sid = str(raw_sid or "").strip()
            if sid and sid not in seen:
                seen.append(sid)
    return seen

def _record_approval_diag(
    diagnostics: List[Dict[str, Any]], *, round_num: int, source: str, stage: str, owner: str,
    session_id: Optional[str], phase: str, reason: str, verdict: str = VERDICT_UNKNOWN,
    verdict_classification: str = VERDICT_CLASSIFICATION_BUG, is_bug: bool = True, bug_code: Optional[str] = None,
) -> None:
    diag = {
        "round": round_num, "source": source, "stage": stage, "owner": owner, "session_id": session_id,
        "phase": phase, "reason": reason, "verdict": verdict, "verdict_classification": verdict_classification,
        "is_bug": bool(is_bug), "bug_code": (bug_code or "").strip() or classify_unknown_bug_code(reason),
    }
    diagnostics.append(diag)
    print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)

def _append_diag_dict(diagnostics: List[Dict[str, Any]], diag: Optional[Dict[str, Any]]) -> None:
    if diag is not None:
        diagnostics.append(diag)
        print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)

def collect_cmd_owner_approvals(
    ctx: OwnerGateRoundContext, *, chatgpt_eval_cmd: str, session_db: Optional[str],
    pr_worker_sessions: Sequence[str], approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_max_workers: int | None, owner_retry_attempts: int, owner_retry_delay_seconds: float,
    fallback_eval_cmd: Optional[str], sleep_fn: Callable[[float], None],
    dispatch_stage1_fn: Callable[..., Sequence[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]] = dispatch_stage1_module_owners,
    eval_owner_fn: Callable[..., Tuple[Optional[Any], Optional[Dict[str, Any]]]] = eval_owner_via_cmd,
    use_canonical_receipt_reuse: bool = False,
) -> List[Any]:
    if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
        raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha
    eval_argv = shlex.split(chatgpt_eval_cmd)
    collected: List[Any] = []
    stage1_ok = True
    raw_diff_entries = _facade_attr('collect_git_raw_diff_entries', _default_collect_git_raw_diff_entries)(ctx.tmpdir, ctx.main_sha, ctx.last_good_sha) if ctx.impacted_module_owners else {}
    stage1_scope_fps = {
        oid: (
            None if raw_diff_entries is None else _facade_attr('compute_owner_domain_scope_fingerprint', _default_compute_owner_domain_scope_fingerprint)(
                ctx.tmpdir, oid, ctx.owners_cfg, base_sha=ctx.main_sha, release_sha=ctx.last_good_sha,
                changed_files=ctx.changed_files, repo=ctx.repo, raw_diff_entries=raw_diff_entries,
            )
        )
        for oid in ctx.impacted_module_owners
    }
    module_prompts = [
        (oid, _facade_attr('build_round_owner_prompt', build_round_owner_prompt)(ctx, oid, domain_scope_fingerprint=stage1_scope_fps.get(oid)))
        for oid in ctx.impacted_module_owners
    ]
    stage1_extra: Dict[str, Any] = {}
    if ctx.pr_head_shas:
        stage1_extra.update({
            "repo_root": ctx.tmpdir, "owners_cfg": ctx.owners_cfg, "pr_head_shas": ctx.pr_head_shas,
            "expected_pr_numbers": ctx.accepted, "batch_raw_diff_entries": raw_diff_entries,
        })
    stage1_results = dispatch_stage1_fn(
        owner_prompts=module_prompts, eval_argv=eval_argv, round_num=ctx.round_num,
        last_good_sha=ctx.last_good_sha, session_db=session_db, base_forbidden_sessions=list(pr_worker_sessions),
        verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        owner_max_workers=resolve_owner_max_workers(owner_max_workers), owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds, fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn, use_canonical_receipt_reuse=use_canonical_receipt_reuse,
        base_sha=ctx.main_sha, domain_scope_fingerprints=stage1_scope_fps,
        chief_owner=ctx.chief_owner, repo=ctx.repo, **stage1_extra,
    )
    for _oid, parsed, diag in stage1_results:
        _append_diag_dict(approval_diagnostics, diag)
        if parsed is not None:
            collected.append(parsed)
        if parsed is None or parsed.verdict != "APPROVE":
            stage1_ok = False
    if stage1_ok:
        chief_prompt = _facade_attr('build_round_owner_prompt', build_round_owner_prompt)(ctx, ctx.chief_owner, prior_module_approvals=collected)
        parsed_chief, diag_chief = eval_owner_fn(
            eval_argv=eval_argv, prompt=chief_prompt, owner_id=ctx.chief_owner, stage="chief",
            round_num=ctx.round_num, last_good_sha=ctx.last_good_sha, session_db=session_db,
            forbidden_sessions=[*pr_worker_sessions, *_expand_approval_session_ids(collected)],
            verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            owner_retry_attempts=owner_retry_attempts, owner_retry_delay_seconds=owner_retry_delay_seconds,
            fallback_eval_cmd=fallback_eval_cmd, sleep_fn=sleep_fn,
            use_canonical_receipt_reuse=use_canonical_receipt_reuse, repo=ctx.repo,
        )
        _append_diag_dict(approval_diagnostics, diag_chief)
        if parsed_chief is not None:
            collected.append(parsed_chief)
    return collected

def fetch_issue_comments(gh: Any, repo: str, approval_issue: int) -> List[Dict[str, Any]]:
    raw_payload = json.loads(
        gh._run_with_transient_retry(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]
        )
    )
    if not isinstance(raw_payload, list):
        return []
    comments: List[Dict[str, Any]] = []
    for item in raw_payload:
        entries = item if isinstance(item, list) else [item]
        comments.extend(c for c in entries if isinstance(c, dict))
    return comments

def _is_issue_comment_for_other_target(
    body: str, *, owner_id: str, last_good_sha: str, bug_code: str,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> bool:
    raw = body or ""
    block_re = approval_block_re_for_tag(expected_approval_tag)
    blocks = list(block_re.finditer(strip_non_authoritative_markdown(raw)))
    fenced_scan = scan_authoritative_fenced_approvals(raw, expected_approval_tag=expected_approval_tag)
    fenced_sources = list(fenced_scan.closed_inners)
    if fenced_scan.trailing is not None and fenced_scan.trailing.inner not in fenced_sources:
        fenced_sources.append(fenced_scan.trailing.inner)
    for inner in fenced_sources:
        blocks.extend(block_re.finditer(inner))
    if any(block_targets_owner_sha(m.group("body"), expected_owner=owner_id, expected_sha=last_good_sha) for m in blocks):
        return False
    return True

def verify_issue_owner_comments(
    raw_comments: Sequence[Dict[str, Any]], *, owner_id: str, stage: str, round_num: int,
    last_good_sha: str, session_db: str, expected_prompt_sha: str,
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    approval_diagnostics: List[Dict[str, Any]], expected_prompt: str = "",
) -> List[OwnerApproval]:
    verified: List[OwnerApproval] = []
    unknown_candidates: List[OwnerApproval] = []
    require_eq = prompt_requires_eleven_questions(expected_prompt)
    expected_tag = resolve_expected_approval_tag(prompt=expected_prompt)
    for comment in raw_comments:
        body = str(comment.get("body") or "")
        parsed, parse_reason = parse_owner_approval_tristate(
            body, expected_owner=owner_id, expected_sha=last_good_sha,
            require_eleven_questions=require_eq, ignore_other_target_blocks=True,
            allow_trailing_fenced_approval=True,
            expected_approval_tag=expected_tag,
        )
        if parsed.is_bug or parsed.verdict == VERDICT_UNKNOWN:
            bug_code = (parsed.bug_code or "").strip()
            if not _is_issue_comment_for_other_target(
                body, owner_id=owner_id, last_good_sha=last_good_sha, bug_code=bug_code,
                expected_approval_tag=expected_tag,
            ):
                _record_approval_diag(
                    approval_diagnostics, round_num=round_num, source="approval_issue", stage=stage,
                    owner=owner_id, session_id=parsed.session_id or None, phase="parse",
                    reason=parse_reason, bug_code=bug_code or None,
                )
                unknown_candidates.append(parsed)
            continue
        ok_os, verify_reason = verify_owner_session_fn(
            Path(session_db), parsed.session_id, last_good_sha, expected_owner=owner_id,
            expected_approval=parsed, comment_body=body, expected_prompt_sha256=expected_prompt_sha,
        )
        if ok_os:
            verified.append(parsed)
        else:
            _record_approval_diag(
                approval_diagnostics, round_num=round_num, source="approval_issue", stage=stage,
                owner=owner_id, session_id=parsed.session_id, phase="sqlite_verify",
                reason=verify_reason, bug_code="binding_protocol_error",
            )
            unknown_candidates.append(OwnerApproval(
                owner=owner_id.upper(), release_sha=last_good_sha, session_id=parsed.session_id,
                verdict=VERDICT_UNKNOWN, rejected_prs=(), summary=verify_reason, batch_block=False,
                verdict_classification=VERDICT_CLASSIFICATION_BUG, bug_code="binding_protocol_error",
            ))
    return verified + unknown_candidates

def collect_issue_owner_approvals(
    ctx: OwnerGateRoundContext, *, gh: Any, repo: str, approval_issue: int,
    session_db: Optional[str], approval_diagnostics: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
) -> List[OwnerApproval]:
    if not session_db or not Path(session_db).is_file():
        raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
    raw_comments = fetch_issue_comments(gh, repo, approval_issue)
    collected: List[OwnerApproval] = []
    stage1_collected: List[OwnerApproval] = []
    stage1_ok = True
    for oid in ctx.impacted_module_owners:
        owner_prompt = _facade_attr('build_round_owner_prompt', build_round_owner_prompt)(ctx, oid)
        oid_approvals = verify_issue_owner_comments(
            raw_comments, owner_id=oid, stage="module", round_num=ctx.round_num,
            last_good_sha=ctx.last_good_sha, session_db=session_db,
            expected_prompt_sha=hashlib.sha256(owner_prompt.encode("utf-8")).hexdigest(),
            verify_owner_session_fn=verify_owner_session_fn, approval_diagnostics=approval_diagnostics,
            expected_prompt=owner_prompt,
        )
        collected.extend(oid_approvals)
        if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
            stage1_ok = False
            continue
        seen_sids: set[str] = set()
        for ap in oid_approvals:
            if ap.session_id not in seen_sids:
                seen_sids.add(ap.session_id)
                stage1_collected.append(ap)
    if stage1_ok:
        chief_prompt = _facade_attr('build_round_owner_prompt', build_round_owner_prompt)(ctx, ctx.chief_owner, prior_module_approvals=stage1_collected)
        collected.extend(verify_issue_owner_comments(
            raw_comments, owner_id=ctx.chief_owner, stage="chief", round_num=ctx.round_num,
            last_good_sha=ctx.last_good_sha, session_db=session_db,
            expected_prompt_sha=hashlib.sha256(chief_prompt.encode("utf-8")).hexdigest(),
            verify_owner_session_fn=verify_owner_session_fn, approval_diagnostics=approval_diagnostics,
            expected_prompt=chief_prompt,
        ))
    return collected

def _eject_rejected_and_rebuild_staging(
    gh: Any, *, tmpdir: str, integration_base_sha: str, last_good_sha: str, today_branch: str,
    staging_branch: str, integrated_prs: Sequence[CandidatePR], surviving_prs: List[CandidatePR],
    accepted: List[int], active_required: Sequence[str], timeout_per_pr: int,
    approval_decision: ApprovalGateDecision, push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]], ejected: List[Dict[str, Any]],
) -> Tuple[str, List[CandidatePR], List[int], bool]:
    if getattr(approval_decision, "is_bug", False) or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == VERDICT_UNKNOWN:
        return last_good_sha, surviving_prs, accepted, False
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
        return last_good_sha, surviving_prs, accepted, False
    for bad_pr_num in sorted(rejected_set):
        gh.eject_pr(bad_pr_num, f"Rejected by A-I Release Approval Gate: {approval_decision.reason}")
        ejected.append({"number": bad_pr_num, "reason": approval_decision.reason})
    remaining_surviving = [p for p in surviving_prs if p.number not in rejected_set]
    next_accepted = [p.number for p in [*integrated_prs, *remaining_surviving]]
    rebuilt_sha, rebuild_ok = _sync_staging_branch(
        gh, tmpdir, integration_base_sha, today_branch, staging_branch, remaining_surviving, push_staging_fn,
    )
    if not rebuild_ok:
        return rebuilt_sha, [], [p.number for p in integrated_prs], False
    if not remaining_surviving:
        return rebuilt_sha, remaining_surviving, next_accepted, True
    ci_ok, _ = wait_for_checks_fn(gh.get_check_runs, rebuilt_sha, required=active_required, timeout_seconds=timeout_per_pr)
    if not ci_ok:
        reset_sha, _ = _sync_staging_branch(gh, tmpdir, integration_base_sha, today_branch, staging_branch, [], push_staging_fn)
        return reset_sha, [], [p.number for p in integrated_prs], False
    return rebuilt_sha, remaining_surviving, next_accepted, True

def run_owner_approval_gate(
    gh: Any, repo: str, tmpdir: str, main_sha: str, integration_base_sha: str, last_good_sha: str,
    today_branch: str, staging_branch: str, integrated_prs: List[CandidatePR], surviving_prs: List[CandidatePR],
    active_required: Sequence[str], *, timeout_per_pr: int, chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int], session_db: Optional[str], push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]], ejected: List[Dict[str, Any]],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]] = verify_owner_session_in_sqlite,
    find_verified_owner_session_fn: Callable[..., Optional[OwnerApproval]] = find_verified_owner_session_in_sqlite,
    owner_max_workers: int | None = None, owner_retry_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0, fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep, preserve_target_sha: bool = False, partial_batch: bool = False,
) -> Tuple[str, List[int], Optional[ApprovalGateDecision], List[Dict[str, Any]], List[str], str]:
    """Run Phase 1C canonical A-I owner approval gate with reject -> eject -> rebuild -> re-verify loop."""
    accepted: List[int] = []
    approval_decision: Optional[ApprovalGateDecision] = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"

    owners_cfg = _facade_attr('load_release_owners_from_git', _default_load_release_owners_from_git)(Path(tmpdir), main_sha)
    src_release_branch = today_branch if partial_batch else None
    max_approval_rounds = max(1, len(surviving_prs) + 1)
    for _round in range(max_approval_rounds):
        if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
            break
        approval_prs = [*integrated_prs, *surviving_prs]
        accepted = [p.number for p in approval_prs]
        raw_changed = gh._run(
            ["git", "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "--ignore-submodules=none", "--no-ext-diff", "-z", f"{main_sha}..{last_good_sha}"],
            cwd=tmpdir,
        )
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = gh._run(
            ["git", "-c", "core.quotePath=false", "diff", "--stat", "--ignore-submodules=none", "--no-ext-diff", f"{main_sha}..{last_good_sha}"],
            cwd=tmpdir,
        )
        impacted_module_owners, chief_owner = _facade_attr('resolve_impacted_owners', _default_resolve_impacted_owners)(changed_files, owners_cfg)
        orphan_paths = find_orphan_paths(changed_files, owners_cfg)
        if orphan_paths:
            preview = ", ".join(orphan_paths[:20])
            suffix = f" (+{len(orphan_paths) - 20} more)" if len(orphan_paths) > 20 else ""
            orphan_event = {
                "round": _round + 1, "phase": "orphan_fallback", "chief_owner": chief_owner,
                "release_sha": last_good_sha, "orphan_count": len(orphan_paths), "orphan_paths": orphan_paths[:20],
                "reason": f"Unmapped orphan path(s) ({len(orphan_paths)}) safely routed to Chief Owner {chief_owner} for full review: {preview}{suffix}",
            }
            print(f"[release-train] orphan fallback: {json.dumps(orphan_event, ensure_ascii=False)}", file=sys.stderr)
        round_ctx = OwnerGateRoundContext(
            tmpdir=Path(tmpdir), main_sha=main_sha, staging_branch=staging_branch, last_good_sha=last_good_sha,
            round_num=_round + 1, owners_cfg=owners_cfg, accepted=accepted,
            integrated_pr_nums=[p.number for p in integrated_prs], changed_files=changed_files,
            diff_summary=diff_summary, impacted_module_owners=impacted_module_owners, chief_owner=chief_owner,
            baseline_only=not surviving_prs and bool(integrated_prs), partial_batch=partial_batch,
            source_release_branch=src_release_branch, repo=repo,
            pr_head_shas={p.number: p.head_sha for p in approval_prs if getattr(p, "head_sha", None)},
        )
        pr_worker_sessions = collect_pr_worker_sessions(approval_prs, review_evidence_re=REVIEW_EVIDENCE_RE)
        collected: List[OwnerApproval] = []
        if chatgpt_eval_cmd:
            collected.extend(collect_cmd_owner_approvals(
                round_ctx, chatgpt_eval_cmd=chatgpt_eval_cmd, session_db=session_db,
                pr_worker_sessions=pr_worker_sessions, approval_diagnostics=approval_diagnostics,
                verify_owner_session_fn=verify_owner_session_fn,
                find_verified_owner_session_fn=find_verified_owner_session_fn,
                owner_max_workers=resolve_owner_max_workers(owner_max_workers), owner_retry_attempts=owner_retry_attempts,
                owner_retry_delay_seconds=owner_retry_delay_seconds, fallback_eval_cmd=fallback_eval_cmd,
                sleep_fn=sleep_fn,
                use_canonical_receipt_reuse=(find_verified_owner_session_fn is find_verified_owner_session_in_sqlite),
            ))
        if approval_issue is not None:
            collected.extend(collect_issue_owner_approvals(
                round_ctx, gh=gh, repo=repo, approval_issue=approval_issue, session_db=session_db,
                approval_diagnostics=approval_diagnostics, verify_owner_session_fn=verify_owner_session_fn,
            ))
        approval_decision = _facade_attr('verify_all_owner_approvals', _default_verify_all_owner_approvals)(
            impacted_module_owners, chief_owner, collected,
            expected_sha=last_good_sha, forbidden_sessions=pr_worker_sessions,
            expected_approval_tag=MAIN_PROMOTION_APPROVAL_TAG,
        )
        if approval_decision.approved or preserve_target_sha:
            break
        last_good_sha, surviving_prs, accepted, should_continue = _eject_rejected_and_rebuild_staging(
            gh, tmpdir=tmpdir, integration_base_sha=integration_base_sha, last_good_sha=last_good_sha,
            today_branch=today_branch, staging_branch=staging_branch, integrated_prs=integrated_prs,
            surviving_prs=surviving_prs, accepted=accepted, active_required=active_required,
            timeout_per_pr=timeout_per_pr, approval_decision=approval_decision,
            push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn, ejected=ejected,
        )
        if not should_continue:
            break
    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
