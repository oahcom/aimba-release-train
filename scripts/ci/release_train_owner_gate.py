"""Staging batch integration (Phase 1A/1B) and canonical A-I owner approval gate (Phase 1C)."""
from __future__ import annotations

import json
import re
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
from release_train_owner_gate_collectors import (
    OwnerGateRoundContext,
    collect_cmd_owner_approvals,
    collect_issue_owner_approvals,
    collect_pr_worker_sessions,
)
from release_train_promotion_isolation import SubsetProbeCache, run_bisect_probe
from release_train_git_utils import _is_git_ancestor, cherry_pick_replay_commits, resolve_open_pr_replay_commits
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


def _rehearse_replay_commits(
    gh: Any, tmpdir: str, r_shas: Sequence[str], last_good_sha: str,
    fallback_base_sha: Optional[str], today_rehearsal_ref: str, *, defer_today_only: bool = False,
) -> str:
    """Rehearse r_shas onto last_good_sha, fallback_base_sha, or ahead-only today_rehearsal_ref."""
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
    """Phase 1A: fetch PR heads, check TOCTOU, and rehearse atomic linear cherry-picks."""
    rehearsed_prs: List[CandidatePR] = []
    replay_shas: Dict[int, List[str]] = {}
    effective_today = ""
    today_rehearsal_ref = ""
    if eligible and today_branch:
        ls_today = gh._git_remote(
            ["ls-remote", "--heads", "origin", f"refs/heads/{today_branch}"],
            cwd=tmpdir,
        )
        if ls_today.strip():
            gh._git_remote(
                ["fetch", "--no-tags", "origin", f"+refs/heads/{today_branch}:refs/remotes/origin/{today_branch}"],
                cwd=tmpdir,
            )
            effective_today = today_branch
            cand_today_ref = f"refs/remotes/origin/{today_branch}"
            ancestor_ref = backlog_ancestor_sha or last_good_sha
            if _is_git_ancestor(tmpdir, ancestor_ref, cand_today_ref) is True:
                today_rehearsal_ref = cand_today_ref
    for pr in eligible:
        gh._git_remote(["fetch", "origin", f"pull/{pr.number}/head:pr-{pr.number}"], cwd=tmpdir)
        pr_sha = gh._run(["git", "rev-parse", f"pr-{pr.number}"], cwd=tmpdir).strip()
        if pr_sha != pr.head_sha:
            gh.eject_pr(pr.number, f"PR HEAD moved after check verification ({pr.head_sha[:9]} -> {pr_sha[:9]})")
            ejected.append({"number": pr.number, "reason": "head_moved"})
            continue
        r_shas, r_err = resolve_open_pr_replay_commits(
            tmpdir, f"pr-{pr.number}", last_good_sha,
            pr_number=pr.number, subject=pr.title, today_branch=effective_today,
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
    gh: Any,
    tmpdir: str,
    batch_base: str,
    subset: Sequence[CandidatePR],
    replay_shas: Dict[int, List[str]],
) -> Tuple[bool, List[str]]:
    """Reset to batch_base and cherry-pick subset sequentially; reset cleanly on conflict."""
    gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
    for item in subset:
        if not cherry_pick_replay_commits(tmpdir, replay_shas.get(item.number, ())):
            gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
            return False, [f"merge conflict on PR #{item.number}"]
    return True, []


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
    defer_ci_to_promotion: bool = False,
    rehearsal_base_sha: Optional[str] = None,
    backlog_ancestor_sha: Optional[str] = None,
) -> Tuple[str, List[CandidatePR]]:
    """Run Phase 1A (pre-merge rehearsal) and Phase 1B (speculative batch integration + bisect).

    When ``defer_ci_to_promotion=True``, Phase 1A rehearses open PRs against
    ``rehearsal_base_sha`` (clean ``main``) and defers staging CI pushes/bisect to
    ``promote_decoupled_batch`` (which runs local manifest prescreening first so
    un-prescreened integrated commits cannot falsely eject clean open PRs).
    """
    surviving_prs: List[CandidatePR] = []
    rehearsed_prs, replay_shas = _rehearse_open_prs(
        gh, tmpdir, eligible, today_branch,
        (rehearsal_base_sha or last_good_sha) if defer_ci_to_promotion else last_good_sha,
        ejected,
        fallback_base_sha=last_good_sha if defer_ci_to_promotion else None,
        backlog_ancestor_sha=backlog_ancestor_sha,
        defer_today_only=not defer_ci_to_promotion,
    )
    if defer_ci_to_promotion:
        gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
        return last_good_sha, rehearsed_prs

    # Phase 1B: Speculative batch integration + fallback bisect on temporary staging branch
    step = max(1, batch_size)
    for idx in range(0, len(rehearsed_prs), step):
        chunk = rehearsed_prs[idx : idx + step]
        batch_base = last_good_sha
        last_pushed_sha = ""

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

        ok_items, bad_items, probe_cache = run_bisect_probe(
            chunk,
            probe_subset=_probe_staging_subset,
            subset_key=lambda subset: tuple(p.number for p in subset),
            bisect_fn=bisect_batch_fn,
        )
        for bad_pr, reasons in bad_items:
            reason_str = "; ".join(reasons) or "failed release checks"
            gh.eject_pr(bad_pr.number, reason_str)
            ejected.append({"number": bad_pr.number, "reason": reason_str})

        if ok_items:
            ok_key = tuple(p.number for p in ok_items)
            cached_sha = probe_cache.get(ok_key)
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
                        gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr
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
    verdict: str = ra.VERDICT_UNKNOWN,
    verdict_classification: str = ra.VERDICT_CLASSIFICATION_BUG,
    is_bug: bool = True,
    bug_code: Optional[str] = None,
) -> None:
    diag = {
        "round": round_num,
        "source": source,
        "stage": stage,
        "owner": owner,
        "session_id": session_id,
        "phase": phase,
        "reason": reason,
        "verdict": verdict,
        "verdict_classification": verdict_classification,
        "is_bug": bool(is_bug),
        "bug_code": (bug_code or "").strip() or ra.classify_unknown_bug_code(reason),
    }
    diagnostics.append(diag)
    print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _append_diag_dict(diagnostics: List[Dict[str, Any]], diag: Optional[Dict[str, Any]]) -> None:
    if diag is not None:
        diagnostics.append(diag)
        print(f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}", file=sys.stderr)


def _eject_rejected_and_rebuild_staging(
    gh: Any,
    *,
    tmpdir: str,
    integration_base_sha: str,
    last_good_sha: str,
    today_branch: str,
    staging_branch: str,
    integrated_prs: Sequence[CandidatePR],
    surviving_prs: List[CandidatePR],
    accepted: List[int],
    active_required: Sequence[str],
    timeout_per_pr: int,
    approval_decision: ra.ApprovalGateDecision,
    push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    ejected: List[Dict[str, Any]],
) -> Tuple[str, List[CandidatePR], List[int], bool]:
    """Eject rejected surviving PRs, rebuild staging atomically, and re-verify required CI."""
    if (
        getattr(approval_decision, "is_bug", False)
        or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == ra.VERDICT_UNKNOWN
    ):
        # System/protocol BUG (verdict=UNKNOWN): fail-closed without ejecting PR authors.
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
    # Atomically sync local + remote staging (including empty surviving_prs) and verify remote SHA
    rebuilt_sha, rebuild_ok = _sync_staging_branch(
        gh, tmpdir, integration_base_sha, today_branch, staging_branch, remaining_surviving, push_staging_fn
    )
    if not rebuild_ok:
        return rebuilt_sha, [], [p.number for p in integrated_prs], False
    if not remaining_surviving:
        return rebuilt_sha, remaining_surviving, next_accepted, True
    ci_ok, _ci_bad = wait_for_checks_fn(
        gh.get_check_runs, rebuilt_sha, required=active_required, timeout_seconds=timeout_per_pr
    )
    if not ci_ok:
        reset_sha, _ = _sync_staging_branch(
            gh, tmpdir, integration_base_sha, today_branch, staging_branch, [], push_staging_fn
        )
        return reset_sha, [], [p.number for p in integrated_prs], False
    return rebuilt_sha, remaining_surviving, next_accepted, True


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
        raw_changed = gh._run(
            ["git", "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "--ignore-submodules=none", "--no-ext-diff", "-z", f"{main_sha}..{last_good_sha}"],
            cwd=tmpdir,
        )
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = gh._run(
            ["git", "-c", "core.quotePath=false", "diff", "--stat", "--ignore-submodules=none", "--no-ext-diff", f"{main_sha}..{last_good_sha}"],
            cwd=tmpdir,
        )
        impacted_module_owners, chief_owner = ra.resolve_impacted_owners(changed_files, owners_cfg)
        orphan_paths = ra.find_orphan_paths(changed_files, owners_cfg)
        if orphan_paths:
            preview = ", ".join(orphan_paths[:20])
            suffix = f" (+{len(orphan_paths) - 20} more)" if len(orphan_paths) > 20 else ""
            orphan_event = {
                "round": _round + 1,
                "phase": "orphan_fallback",
                "chief_owner": chief_owner,
                "release_sha": last_good_sha,
                "orphan_count": len(orphan_paths),
                "orphan_paths": orphan_paths[:20],
                "reason": (
                    f"Unmapped orphan path(s) ({len(orphan_paths)}) safely routed to Chief Owner "
                    f"{chief_owner} for full review: {preview}{suffix}"
                ),
            }
            print(
                f"[release-train] orphan fallback: {json.dumps(orphan_event, ensure_ascii=False)}",
                file=sys.stderr,
            )
        round_ctx = OwnerGateRoundContext(
            tmpdir=Path(tmpdir),
            main_sha=main_sha,
            staging_branch=staging_branch,
            last_good_sha=last_good_sha,
            round_num=_round + 1,
            owners_cfg=owners_cfg,
            accepted=accepted,
            integrated_pr_nums=[p.number for p in integrated_prs],
            changed_files=changed_files,
            diff_summary=diff_summary,
            impacted_module_owners=impacted_module_owners,
            chief_owner=chief_owner,
            baseline_only=not surviving_prs and bool(integrated_prs),
            partial_batch=partial_batch,
            source_release_branch=src_release_branch,
            repo=repo,
            pr_head_shas={p.number: p.head_sha for p in approval_prs if getattr(p, "head_sha", None)},
        )
        pr_worker_sessions = collect_pr_worker_sessions(approval_prs, review_evidence_re=REVIEW_EVIDENCE_RE)

        collected: List[ra.OwnerApproval] = []
        if chatgpt_eval_cmd:
            collected.extend(
                collect_cmd_owner_approvals(
                    round_ctx,
                    chatgpt_eval_cmd=chatgpt_eval_cmd,
                    session_db=session_db,
                    pr_worker_sessions=pr_worker_sessions,
                    approval_diagnostics=approval_diagnostics,
                    verify_owner_session_fn=verify_owner_session_fn,
                    find_verified_owner_session_fn=find_verified_owner_session_fn,
                    owner_max_workers=owner_max_workers,
                    owner_retry_attempts=owner_retry_attempts,
                    owner_retry_delay_seconds=owner_retry_delay_seconds,
                    fallback_eval_cmd=fallback_eval_cmd,
                    sleep_fn=sleep_fn,
                    ra_mod=ra,
                    dispatch_stage1_fn=dispatch_stage1_module_owners,
                    eval_owner_fn=eval_owner_via_cmd,
                    append_diag_fn=_append_diag_dict,
                    use_canonical_receipt_reuse=(
                        find_verified_owner_session_fn is find_verified_owner_session_in_sqlite
                    ),
                )
            )

        if approval_issue is not None:
            collected.extend(
                collect_issue_owner_approvals(
                    round_ctx,
                    gh=gh,
                    repo=repo,
                    approval_issue=approval_issue,
                    session_db=session_db,
                    approval_diagnostics=approval_diagnostics,
                    verify_owner_session_fn=verify_owner_session_fn,
                    ra_mod=ra,
                    record_diag_fn=_record_approval_diag,
                )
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
        last_good_sha, surviving_prs, accepted, should_continue = _eject_rejected_and_rebuild_staging(
            gh,
            tmpdir=tmpdir,
            integration_base_sha=integration_base_sha,
            last_good_sha=last_good_sha,
            today_branch=today_branch,
            staging_branch=staging_branch,
            integrated_prs=integrated_prs,
            surviving_prs=surviving_prs,
            accepted=accepted,
            active_required=active_required,
            timeout_per_pr=timeout_per_pr,
            approval_decision=approval_decision,
            push_staging_fn=push_staging_fn,
            wait_for_checks_fn=wait_for_checks_fn,
            ejected=ejected,
        )
        if not should_continue:
            break

    return last_good_sha, accepted, approval_decision, approval_diagnostics, impacted_module_owners, chief_owner
