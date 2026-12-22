#!/usr/bin/env python3
"""PR Owner Gate, Staging Integration Batches, and Canonical A-I Release Approval Gate.

Consolidates:
- Scan priority ordering (P0 hotfix, in-flight run=1/2, retroactive attestation, ready-for-release)
- Stale-head passed/auto_bypassed receipt handling
- Staging lease push/delete, Phase 1A/1B staging integration batches, and Phase 1C A-I Owner approval gate
- Initial-PR-only automatic Owner review gate (hard 2-run cap, bounded concurrency, admission budget, auto-squash-merge)
"""
from __future__ import annotations

import concurrent.futures
import functools
import hashlib
try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
import inspect
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

sys.modules.setdefault("pr_owner_gate", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.pr_owner_gate", sys.modules[__name__])

from scripts.ci import pr_preflight_cli
from scripts.ci._release_train_auto_merge import (
    apply_auto_squash_merge_for_action, is_auto_squash_merge_enabled, resolve_max_auto_merges_per_cycle,
)
from scripts.ci._release_train_diff_fingerprint import (
    MAX_OWNER_GATE_RUNS, RECEIPT_RE as _RECEIPT_RE, build_owner_gate_receipt_comment as _build_receipt_comment,
    evaluate_passed_receipt_inheritance, handle_stale_passed_or_bypassed_receipt, parse_trusted_receipts,
    pr_diff_fingerprint_matches, resolve_post_cap_diff_fingerprint as _resolve_post_cap_diff_fingerprint,
    resolve_pr_diff_fingerprint,
)
from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci.owner_gate_receipt_sig import maybe_sign_owner_gate_receipt
from scripts.ci.owner_gate_state import (
    DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS, DEFAULT_MIN_DISPATCH_BUDGET_SECONDS, DEFAULT_OWNER_MAX_WORKERS,
    DEFAULT_OWNER_RETRY_ATTEMPTS, MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT, P0_HOTFIX_LABEL, RETRY_LABEL,
    OwnerReviewOutcome, OwnerReviewProtocolBugError, PRGateAction, PreDispatchBudgetExhaustedError,
    SharedAbortController, TransientOwnerReviewError, _OPEN_PRS_GRAPHQL_QUERY, _READY_FOR_RELEASE_LABEL,
    _TRANSIENT_DISPATCH_ERROR_RE, _SubmitStaggerGate, _comment_author_login, _effective_run_dt, _entry_run_int,
    _is_transient_owner_review_error, _make_transient_rollback_action, _make_unexpected_error_action,
    _needs_live_dispatch, _normalize_graphql_pr, _parse_iso_utc, _pr_has_conflict,
    _prepare_github_write_fn as _prepare_github_write_fn_impl, _safe_remove_retry_label, _safe_rerun_pr_gate,
    _validate_outcome_for_receipt, dispatch_stage1_module_owners, eval_owner_via_cmd, has_explicit_retry_trigger,
    is_eligible_release_pr, is_owner_gate_polling_enabled,
    is_transient_dispatch_result as _is_transient_dispatch_result,
    mark_attempt_outcome_with_lock, release_reserved_attempt_on_transient_error_with_lock,
    release_reserved_attempt_with_lock, resolve_max_concurrent_prs, resolve_max_in_flight_dispatches,
    resolve_max_prs_per_cycle, resolve_owner_gate_dispatch_timeout, resolve_owner_max_workers, resolve_submit_stagger_seconds,
    resolve_time_budget_seconds, resolve_trusted_logins,
    run_github_write_with_retry as _run_github_write_with_retry, strip_markdown_non_prose,
    try_reserve_attempt_with_lock, verify_trusted_p0_hotfix_actor,
)
from scripts.ci.owner_scope_roster import (find_orphan_paths, load_release_owners_from_git, resolve_impacted_owners)
from scripts.ci.owner_verdict import (
    APPROVAL_BLOCK_RE, BUG_CODE_EXPLICIT_UNKNOWN_VERDICT, MAIN_PROMOTION_APPROVAL_TAG, VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED,
    VERDICT_CLASSIFICATION_BUG, VERDICT_CLASSIFICATION_BUSINESS_REJECT, VERDICT_REJECT, VERDICT_UNKNOWN,
    ApprovalGateDecision, OwnerApproval, approval_block_re_for_tag, block_targets_owner_sha, build_owner_review_prompt,
    build_unknown_bug_diagnostic, classify_unknown_bug_code, classify_verdict, parse_owner_approval,
    parse_owner_approval_tristate, resolve_expected_approval_tag, scan_authoritative_fenced_approvals,
    strip_non_authoritative_markdown, verify_all_owner_approvals,
)
from scripts.ci.release_train_drift_gate import (collect_git_raw_diff_entries, compute_owner_domain_scope_fingerprint)
from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
from scripts.ci.release_train_evidence import (
    REVIEW_EVIDENCE_RE, find_verified_owner_session_in_sqlite, verify_owner_session_in_sqlite,
)
from scripts.ci.release_train_git_utils import (
    _HEX40_RE, _is_git_ancestor, cherry_pick_replay_commits, managed_repo_lock, resolve_open_pr_replay_commits,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.gh_transient_retry import RateLimitExceededError
from scripts.ci.release_train_promotion_isolation import run_bisect_probe
from scripts.ci.release_train_selection import BLOCKING_LABELS, CandidatePR, bisect_batch

READY_FOR_RELEASE_LABEL = _READY_FOR_RELEASE_LABEL
PR_GATE_WORKFLOW_NAME = "pr-gate.yml"

# ---------------------------------------------------------------------------
# 1. Scan Priority Ordering (Tail-Starvation Prevention)
# ---------------------------------------------------------------------------

TIER_P0_HOTFIX = -3
TIER_IN_FLIGHT_RUN1_READY = -2
TIER_RETROACTIVE_ATTESTATION = -1
TIER_READY_FOR_RELEASE = 0
TIER_REGULAR = 1
TIER_BLOCKED_OR_CONFLICTED = 2

def load_attempt_state_readonly(path: Path | None) -> Mapping[str, Any]:
    if path is None:
        return {}
    try:
        if not path.exists():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError, ValueError):
        return {}

def _extract_embedded_comments(pr: Mapping[str, Any]) -> Sequence[Mapping[str, Any]]:
    for key in ("recentComments", "comments"):
        raw = pr.get(key)
        if isinstance(raw, Mapping) and isinstance(raw.get("nodes"), list):
            return [c for c in raw["nodes"] if isinstance(c, Mapping)]
        if isinstance(raw, (list, tuple)):
            return [c for c in raw if isinstance(c, Mapping)]
    return ()

def _trusted_run1_status_from_comments(
    comments: Sequence[Mapping[str, Any]], *, head_sha: str, trusted_logins: frozenset[str],
) -> bool | None:
    if not comments or not trusted_logins:
        return None
    saw_for_head = has_run2_or_more = False
    latest_run1_status: str | None = None
    for comment in comments:
        if _comment_author_login(comment) not in trusted_logins:
            continue
        cleaned = strip_markdown_non_prose(str(comment.get("body") or ""))
        for m in _RECEIPT_RE.finditer(cleaned):
            if m.group("head").lower() != head_sha:
                continue
            saw_for_head = True
            run_no = int(m.group("run"))
            if run_no >= 2:
                has_run2_or_more = True
            elif run_no == 1:
                latest_run1_status = m.group("status")
    if not saw_for_head:
        return None
    return False if has_run2_or_more else (latest_run1_status in ("passed", "auto_bypassed"))

def is_in_flight_run1_pr(
    pr: Mapping[str, Any], *, repo: str = "", trusted_logins: frozenset[str] = frozenset(),
    attempt_state: Mapping[str, Any] | None = None,
) -> bool:
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return False
    comment_signal = _trusted_run1_status_from_comments(
        _extract_embedded_comments(pr), head_sha=head_sha, trusted_logins=trusted_logins,
    )
    if comment_signal is not None:
        return comment_signal
    if not attempt_state or not repo:
        return False
    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        return False
    if pr_number <= 0:
        return False
    entries = attempt_state.get(f"{repo.lower()}#{pr_number}")
    if not isinstance(entries, list):
        return False
    has_run1 = False
    for entry in entries:
        if not isinstance(entry, Mapping) or str(entry.get("head") or "").strip().lower() != head_sha:
            continue
        run_no = _entry_run_int(entry.get("run"))
        if run_no >= 2:
            return False
        if run_no == 1:
            if str(entry.get("status") or "").strip().lower() == "changes_requested":
                return False
            has_run1 = True
    return has_run1

def pr_scan_priority_key(
    pr: Mapping[str, Any], *, repo: str = "", trusted_logins: frozenset[str] = frozenset(),
    attempt_state: Mapping[str, Any] | None = None,
    hotfix_verifier_fn: Optional[Callable[[str, int, str, frozenset[str]], tuple[bool, str]]] = None,
    hotfix_label: str = P0_HOTFIX_LABEL, hotfix_enabled: bool = True,
) -> tuple[int, int]:
    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        pr_number = 0
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if _pr_has_conflict(pr) or any(lb.lower() in labels for lb in BLOCKING_LABELS):
        return (TIER_BLOCKED_OR_CONFLICTED, pr_number)
    is_draft = bool(pr.get("isDraft") or pr.get("draft"))
    target_hotfix_label = (hotfix_label or P0_HOTFIX_LABEL).strip().lower()
    if hotfix_enabled and not is_draft and target_hotfix_label and target_hotfix_label in labels:
        if hotfix_verifier_fn is not None:
            try:
                verified, reason = hotfix_verifier_fn(repo, pr_number, hotfix_label, trusted_logins)
            except Exception as exc:
                if isinstance(exc, RateLimitExceededError):
                    raise
                verified, reason = False, "p0_hotfix_denied_api_error"
            if verified:
                return (TIER_P0_HOTFIX, pr_number)
            print(f"[priority] {reason or 'p0_hotfix_denied'} repo={repo} pr=#{pr_number}", file=sys.stderr)
    has_ready_label = _READY_FOR_RELEASE_LABEL in labels
    if not is_draft and has_ready_label and is_in_flight_run1_pr(
        pr, repo=repo, trusted_logins=trusted_logins, attempt_state=attempt_state,
    ):
        return (TIER_IN_FLIGHT_RUN1_READY, pr_number)
    if not is_draft and parse_retroactive_attestation_commits(pr.get("body")):
        return (TIER_RETROACTIVE_ATTESTATION, pr_number)
    if has_ready_label:
        return (TIER_READY_FOR_RELEASE, pr_number)
    return (TIER_REGULAR, pr_number)

def sort_eligible_prs_for_owner_gate(
    prs: Sequence[Mapping[str, Any]], *, repo: str = "", trusted_logins: frozenset[str] = frozenset(),
    attempt_state_path: Path | None = None,
    hotfix_verifier_fn: Optional[Callable[[str, int, str, frozenset[str]], tuple[bool, str]]] = None,
    hotfix_label: str = P0_HOTFIX_LABEL, hotfix_enabled: bool = True,
) -> list[Mapping[str, Any]]:
    attempt_state = load_attempt_state_readonly(attempt_state_path)
    return sorted(
        prs,
        key=lambda pr: pr_scan_priority_key(
            pr, repo=repo, trusted_logins=trusted_logins, attempt_state=attempt_state,
            hotfix_verifier_fn=hotfix_verifier_fn, hotfix_label=hotfix_label, hotfix_enabled=hotfix_enabled,
        ),
    )

# ---------------------------------------------------------------------------
# 2. Stale-Head Receipt Handling
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# 3. Staging Lease Operations & Phase 1A/1B Integration Batches
# ---------------------------------------------------------------------------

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

        ok_items, bad_items, probe_cache = run_bisect_probe(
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

# ---------------------------------------------------------------------------
# 4. Phase 1C Canonical A-I Release Approval Gate & Collectors
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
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
    return build_owner_review_prompt(ctx.tmpdir, owner_id, ctx.owners_cfg, **kwargs)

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
    raw_diff_entries = collect_git_raw_diff_entries(ctx.tmpdir, ctx.main_sha, ctx.last_good_sha) if ctx.impacted_module_owners else {}
    stage1_scope_fps = {
        oid: (
            None if raw_diff_entries is None else compute_owner_domain_scope_fingerprint(
                ctx.tmpdir, oid, ctx.owners_cfg, base_sha=ctx.main_sha, release_sha=ctx.last_good_sha,
                changed_files=ctx.changed_files, repo=ctx.repo, raw_diff_entries=raw_diff_entries,
            )
        )
        for oid in ctx.impacted_module_owners
    }
    module_prompts = [
        (oid, build_round_owner_prompt(ctx, oid, domain_scope_fingerprint=stage1_scope_fps.get(oid)))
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
        chief_prompt = build_round_owner_prompt(ctx, ctx.chief_owner, prior_module_approvals=collected)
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
        owner_prompt = build_round_owner_prompt(ctx, oid)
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
        chief_prompt = build_round_owner_prompt(ctx, ctx.chief_owner, prior_module_approvals=stage1_collected)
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

    owners_cfg = load_release_owners_from_git(Path(tmpdir), main_sha)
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
        impacted_module_owners, chief_owner = resolve_impacted_owners(changed_files, owners_cfg)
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
        approval_decision = verify_all_owner_approvals(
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

# ---------------------------------------------------------------------------
# 5. Initial-PR-Only Automatic Owner Review Gate (2-Run Cap & Scanner)
# ---------------------------------------------------------------------------

class _CapReachedInterrupt(InterruptedError):
    """Internal signal used when concurrent workers hit per-cycle dispatch cap."""

_DETERMINISTIC_PROTOCOL_BUG_CODES = frozenset({
    "missing_approval_block", "invalid_verdict_token", "binding_protocol_error",
    "malformed_approval_block", "conflicting_verdict_declaration", "eleven_questions_protocol_error",
    BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
})
_NON_DETERMINISTIC_TRANSPORT_BUG_CODES = frozenset({"dispatch_protocol_error"})

def _has_deterministic_protocol_bug_code(res: Mapping[str, Any]) -> bool:
    raw_code = str(res.get("bug_code") or "").strip().lower()
    if raw_code in _NON_DETERMINISTIC_TRANSPORT_BUG_CODES:
        return False
    reason = str(res.get("validation_reason") or "")
    structured = None if raw_code in ("", "unknown_protocol_bug") else raw_code
    return classify_unknown_bug_code(reason, structured_code=structured) in _DETERMINISTIC_PROTOCOL_BUG_CODES

def _is_transient_dispatch_failure(res: Mapping[str, Any]) -> bool:
    if res.get("returncode") == 0:
        if _has_deterministic_protocol_bug_code(res):
            return False
        if _is_transient_dispatch_result(res):
            return True
        raw_code = str(res.get("bug_code") or "").strip().lower()
        return raw_code in _NON_DETERMINISTIC_TRANSPORT_BUG_CODES and bool(
            _TRANSIENT_DISPATCH_ERROR_RE.search(str(res.get("validation_reason") or ""))
        )
    return _is_transient_dispatch_result(res)

def _check_dispatch_session_uniqueness(
    pr_number: int, head_sha: str, key: str, res: Mapping[str, Any], seen_sessions: dict[str, str],
) -> dict[str, Any] | None:
    owner_label = str(res.get("owner") or (key[6:] if key.startswith("owner_") else key)).strip().upper()
    sid = str(res.get("verified_conversation_id") or "").strip()
    if not sid:
        return None
    prev_owner = seen_sessions.get(sid)
    if prev_owner is not None and prev_owner != owner_label:
        return build_unknown_bug_diagnostic(
            owner=owner_label, pr_number=pr_number, session_id=sid, release_sha=head_sha,
            phase="pr_owner_gate_dispatch", bug_code="binding_protocol_error",
            reason=f"Owner {owner_label} reused verified_conversation_id {sid!r} already used by Owner {prev_owner}",
        )
    seen_sessions[sid] = owner_label
    return None

def _evaluate_dispatch_results(
    pr_number: int, head_sha: str, results: Mapping[str, Mapping[str, Any]],
) -> OwnerReviewOutcome:
    if not results:
        msg = f"PR #{pr_number}: empty dispatch results"
        diag = build_unknown_bug_diagnostic(
            owner="", pr_number=pr_number, release_sha=head_sha,
            phase="pr_owner_gate_dispatch", reason=msg, bug_code="dispatch_protocol_error",
        )
        raise OwnerReviewProtocolBugError(msg, pr_number=pr_number, bug_diagnostics=(diag,), bug_code="dispatch_protocol_error")
    failed_entries: list[tuple[str, Mapping[str, Any], str]] = []
    protocol_bug_diagnostics: list[dict[str, Any]] = []
    reject_summaries: list[str] = []
    seen_sessions: dict[str, str] = {}

    def _add_bug_diag(owner_label: str, session_id: Any, reason: str, bug_code: Any) -> None:
        protocol_bug_diagnostics.append(build_unknown_bug_diagnostic(
            owner=owner_label, pr_number=pr_number, session_id=str(session_id) if session_id else None,
            release_sha=head_sha, phase="pr_owner_gate_dispatch", reason=reason, bug_code=str(bug_code or "").strip() or None,
        ))

    for key, res in results.items():
        owner_label = str(res.get("owner") or (key[6:] if key.startswith("owner_") else key)).strip().upper()
        session_id, raw_verdict = res.get("verified_conversation_id"), res.get("verdict")
        canon_verdict, _cls, verdict_is_bug = classify_verdict(raw_verdict)
        rc = res.get("returncode")
        if rc != 0 or not bool(res.get("validation_ok")):
            stderr_excerpt = " ".join(str(res.get("stderr") or "").split())[:240]
            detail = str(res.get("validation_reason") or rc)
            if stderr_excerpt:
                detail = f"{detail} | stderr={stderr_excerpt}"
            failed_entries.append((key, res, f"{key}: {detail}"))
            if rc == 0 and not _is_transient_dispatch_failure(res):
                _add_bug_diag(owner_label, session_id, str(res.get("validation_reason") or f"invalid/unknown verdict {raw_verdict!r}"), res.get("bug_code"))
        elif res.get("is_bug") is True or verdict_is_bug:
            _add_bug_diag(owner_label, session_id, str(res.get("validation_reason") or f"invalid/unknown verdict {raw_verdict!r}"), res.get("bug_code"))
        else:
            dup_diag = _check_dispatch_session_uniqueness(pr_number, head_sha, key, res, seen_sessions)
            if dup_diag is not None:
                protocol_bug_diagnostics.append(dup_diag)
            elif canon_verdict == VERDICT_REJECT:
                reject_summaries.append(f"{key}: REJECT ({res.get('summary') or res.get('validation_reason') or ''})")
            elif canon_verdict != VERDICT_APPROVE:
                _add_bug_diag(owner_label, session_id, f"non-APPROVE verdict {raw_verdict!r}", res.get("bug_code"))

    if failed_entries:
        all_transient = all(_is_transient_dispatch_failure(res) for _, res, _ in failed_entries)
        joined = "; ".join(d for _, _, d in failed_entries)
        if all_transient and not (reject_summaries or protocol_bug_diagnostics):
            raise TransientOwnerReviewError(f"PR #{pr_number} dispatch failed: {joined}")
        if not protocol_bug_diagnostics:
            raise RuntimeError(f"PR #{pr_number} dispatch failed: {joined}")
    if protocol_bug_diagnostics:
        parts = [f"{d['owner'] or 'UNKNOWN'}[{d['bug_code']}]: {d['reason']}" for d in protocol_bug_diagnostics]
        raise OwnerReviewProtocolBugError(
            f"PR #{pr_number} owner review protocol BUG (verdict=UNKNOWN): {'; '.join(parts)}",
            pr_number=pr_number, bug_diagnostics=protocol_bug_diagnostics, bug_code=protocol_bug_diagnostics[0]["bug_code"],
        )
    if pr_preflight_cli._dispatch_succeeded(results):
        return OwnerReviewOutcome(status="passed", summary="All impacted Owners approved.", verdict=VERDICT_APPROVE, verdict_classification=VERDICT_CLASSIFICATION_APPROVED)
    if reject_summaries:
        return OwnerReviewOutcome(status="changes_requested", summary="; ".join(reject_summaries)[:600], verdict=VERDICT_REJECT, verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT)
    fallback_msg = f"PR #{pr_number}: owner review did not succeed without explicit REJECT (verdict=UNKNOWN)"
    fallback_diag = build_unknown_bug_diagnostic(owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate_dispatch", reason=fallback_msg, bug_code="unknown_protocol_bug")
    raise OwnerReviewProtocolBugError(fallback_msg, pr_number=pr_number, bug_diagnostics=(fallback_diag,), bug_code="unknown_protocol_bug")

def _gh_json(args: Sequence[str], *, timeout: int | float = 30) -> Any:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        stderr = proc.stderr.strip()[:300]
        msg = f"gh {' '.join(args[:4])} failed (rc={proc.returncode}): {stderr}"
        if _TRANSIENT_DISPATCH_ERROR_RE.search(stderr):
            raise TransientOwnerReviewError(msg)
        raise RuntimeError(msg)
    try:
        return json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh {' '.join(args[:4])} returned invalid JSON: {exc}") from exc

def _gh_api_paginate_list(endpoint: str, *, timeout: int | float = 45) -> list[dict[str, Any]]:
    data = _gh_json(["api", "--paginate", "--slurp", endpoint], timeout=timeout)
    out: list[dict[str, Any]] = []
    for page in (data if isinstance(data, list) else ()):
        if isinstance(page, list):
            out.extend(item for item in page if isinstance(item, dict))
        elif isinstance(page, dict):
            out.append(page)
    return out

def _default_list_open_prs(repo: str, active_release_branch: str | None) -> list[dict[str, Any]]:
    if "/" not in repo:
        raise ValueError(f"Invalid repo format (expected owner/name): {repo!r}")
    owner, name = repo.split("/", 1)
    args = ["api", "graphql", "--paginate", "--slurp", "-F", f"owner={owner}", "-F", f"name={name}", "-f", f"query={_OPEN_PRS_GRAPHQL_QUERY}"]
    if active_release_branch:
        args.extend(["-F", f"baseRefName={active_release_branch}"])
    pages = _gh_json(args, timeout=45)
    out: list[dict[str, Any]] = []
    for page in (pages if isinstance(pages, list) else ()):
        if not isinstance(page, Mapping):
            continue
        prs_conn = (((page.get("data") or {}).get("repository") or {}).get("pullRequests") or {})
        nodes = prs_conn.get("nodes") if isinstance(prs_conn, Mapping) else None
        for node in (nodes if isinstance(nodes, list) else ()):
            if isinstance(node, Mapping):
                out.append(_normalize_graphql_pr(node))
    return out

def _default_get_pr_comments(
    repo: str, pr_number: int, *, timeout: int | float | None = None, attempts: int | None = None,
) -> list[dict[str, Any]]:
    _ = attempts
    return _gh_api_paginate_list(f"repos/{repo}/issues/{pr_number}/comments?per_page=100", timeout=45 if timeout is None else timeout)

def _default_post_pr_comment(
    repo: str, pr_number: int, body: str, *, abort_event: threading.Event | None = None,
) -> None:
    proc = _run_github_write_with_retry(
        ["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body],
        timeout=30, run_fn=subprocess.run, abort_event=abort_event,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip()[:300]
        msg = f"gh pr comment #{pr_number} failed (rc={proc.returncode}): {err}"
        if _TRANSIENT_DISPATCH_ERROR_RE.search(err):
            raise TransientOwnerReviewError(msg)
        raise RuntimeError(msg)

def _default_remove_retry_label(repo: str, pr_number: int, *, abort_event: threading.Event | None = None) -> None:
    proc = _run_github_write_with_retry(
        ["gh", "pr", "edit", str(pr_number), "--repo", repo, "--remove-label", RETRY_LABEL],
        timeout=20, run_fn=subprocess.run, abort_event=abort_event,
    )
    if proc.returncode != 0:
        print(f"[owner-gate] INFO: remove label {RETRY_LABEL} on PR #{pr_number} rc={proc.returncode}", file=sys.stderr)

def _default_rerun_failed_pr_gate(
    repo: str, head_sha: str, *, only_before_created_at: str | None = None,
    abort_event: threading.Event | None = None,
) -> int:
    data = _gh_json([
        "run", "list", "--repo", repo, "--workflow", PR_GATE_WORKFLOW_NAME,
        "--commit", head_sha, "--json", "databaseId,conclusion,status,createdAt,startedAt",
    ])
    runs = [item for item in (data if isinstance(data, list) else ()) if isinstance(item, dict) and item.get("databaseId")]
    if not runs:
        return 0
    runs.sort(key=lambda r: (str(r.get("startedAt") or r.get("createdAt") or ""), int(r.get("databaseId") or 0)), reverse=True)
    latest = runs[0]
    if str(latest.get("conclusion") or "").lower() != "failure":
        return 0
    if only_before_created_at is not None:
        run_dt, receipt_dt = _effective_run_dt(latest), _parse_iso_utc(only_before_created_at)
        if run_dt is None or receipt_dt is None or run_dt >= receipt_dt:
            return 0
    proc = _run_github_write_with_retry(
        ["gh", "run", "rerun", str(latest["databaseId"]), "--repo", repo, "--failed"],
        timeout=30, run_fn=subprocess.run, abort_event=abort_event,
    )
    return 1 if proc.returncode == 0 else 0

def _default_run_owner_review(
    repo: str, pr: Mapping[str, Any], *, eval_cmd: str, repo_root: Path,
    stop_requested_fn: Callable[[], bool] | None = None, session_db: Path | str | None = None,
    dispatch_semaphore: Any = None, submit_stagger_fn: Callable[[], None] | None = None,
    cycle_deadline: float | None = None, min_dispatch_budget_seconds: float = 0.0,
    clock_fn: Callable[[], float] = time.monotonic, shutdown_deadline_fn: Callable[[], float | None] | None = None,
    abort_grace_seconds: float | None = None,
) -> OwnerReviewOutcome:
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before owner review")
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for owner gate dispatch")
    pr_number = int(pr["number"])
    base_sha = str(pr.get("baseRefOid") or "").strip().lower()
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not (_HEX40_RE.fullmatch(base_sha) and _HEX40_RE.fullmatch(head_sha)):
        raise RuntimeError(f"PR #{pr_number} missing 40-hex base/head SHA")

    last_prep_truncated = False

    def _prep_timeout(default_timeout: float) -> float:
        nonlocal last_prep_truncated
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError("stop requested during owner review preparation")
        if cycle_deadline is None:
            last_prep_truncated = False
            return float(default_timeout)
        rem = cycle_deadline - clock_fn()
        if rem <= 0.0:
            last_prep_truncated = True
            raise PreDispatchBudgetExhaustedError(f"PR #{pr_number}: cycle deadline reached during owner review preparation")
        last_prep_truncated = rem < float(default_timeout)
        return min(float(default_timeout), rem)

    git_env = build_github_git_env()
    try:
        with managed_repo_lock(repo_root, timeout_seconds=_prep_timeout(60.0)):
            fetch = subprocess.run(
                ["git", "fetch", "origin", "main", base_sha, f"refs/pull/{pr_number}/head"],
                cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(60.0), check=False, env=git_env,
            )
            if fetch.returncode != 0:
                fetch = subprocess.run(
                    ["git", "fetch", "origin", "main", base_sha, head_sha],
                    cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(60.0), check=False, env=git_env,
                )
            if fetch.returncode != 0:
                fetch_err = fetch.stderr.strip()[:250]
                msg = f"PR #{pr_number} git fetch failed: {fetch_err}"
                if _TRANSIENT_DISPATCH_ERROR_RE.search(fetch_err):
                    raise TransientOwnerReviewError(msg)
                raise RuntimeError(msg)
            main_res = subprocess.run(
                ["git", "rev-parse", "--verify", "origin/main^{commit}"],
                cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(15.0), check=False, env=git_env,
            )
            main_sha = (main_res.stdout or "").strip().lower()
            if main_res.returncode != 0 or not _HEX40_RE.fullmatch(main_sha):
                raise RuntimeError(f"PR #{pr_number} unable to resolve origin/main SHA in {repo_root}")
            files = _gh_api_paginate_list(f"repos/{repo}/pulls/{pr_number}/files?per_page=100", timeout=_prep_timeout(45.0))
            changed_files = [str(f["filename"]) for f in files if f.get("filename")]
            _prep_timeout(1.0)
            last_prep_truncated = False
            diff_summary = ""
            if changed_files:
                diff_summary = pr_preflight_cli._git_diff_stat(
                    repo_root,
                    base_sha,
                    head_sha,
                    resolved=True,
                    deadline_monotonic=cycle_deadline,
                    clock_fn=clock_fn,
                )
            plan_kw: dict[str, Any] = {
                "repo": repo, "repo_root": repo_root, "pr_number": pr_number, "base_sha": base_sha, "head_sha": head_sha,
                "changed_files": changed_files, "pr_title": str(pr.get("title") or ""),
                "release_branch": str(pr.get("baseRefName") or "release/preflight"), "layer": "2",
                "diff_summary": diff_summary,
                "deadline_monotonic": cycle_deadline,
            }
            if clock_fn is not time.monotonic:
                plan_kw["clock_fn"] = clock_fn
            plan = pr_preflight_cli.build_preflight_plan(**plan_kw)
    except PreDispatchBudgetExhaustedError:
        raise
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        if cycle_deadline is not None and (clock_fn() >= cycle_deadline or last_prep_truncated):
            raise PreDispatchBudgetExhaustedError(f"PR #{pr_number}: cycle deadline reached during owner review preparation: {exc}") from exc
        raise
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before owner review dispatch")
    if not plan.get("prompts"):
        return OwnerReviewOutcome(
            status="passed", summary="No impacted owners require Layer-2 review.",
            verdict=VERDICT_APPROVE, verdict_classification=VERDICT_CLASSIFICATION_APPROVED,
        )
    resolved_session_db = session_db if session_db is not None else pr_preflight_cli._resolve_default_session_db()
    reusable_receipts = pr_preflight_cli.check_reusable_owner_receipts(plan, session_db=resolved_session_db)
    needs_live = _needs_live_dispatch(plan, reusable_receipts)
    effective_timeout: int | float = resolve_owner_gate_dispatch_timeout()
    if cycle_deadline is not None and needs_live:
        remaining_budget = cycle_deadline - clock_fn()
        if remaining_budget <= max(0.0, float(min_dispatch_budget_seconds)):
            raise PreDispatchBudgetExhaustedError(
                f"PR #{pr_number}: remaining cycle budget ({remaining_budget:.1f}s) below safe floor "
                f"({max(0.0, float(min_dispatch_budget_seconds)):.1f}s)"
            )
        effective_timeout = min(float(effective_timeout), remaining_budget)
    kw: dict[str, Any] = {"eval_cmd": eval_cmd, "expected_main_sha": main_sha, "timeout_seconds": effective_timeout}
    if stop_requested_fn is not None:
        kw["stop_requested_fn"] = stop_requested_fn
    optional_kw = {
        "reusable_receipts": reusable_receipts, "dispatch_semaphore": dispatch_semaphore, "submit_stagger_fn": submit_stagger_fn,
        "deadline_monotonic": cycle_deadline if needs_live else None,
        "min_dispatch_budget_seconds": min_dispatch_budget_seconds if needs_live else 0.0,
        "clock_fn": clock_fn, "shutdown_deadline_fn": shutdown_deadline_fn, "grace_seconds": abort_grace_seconds,
    }
    try:
        dispatch_params = inspect.signature(pr_preflight_cli.dispatch_preflight_prompts).parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in dispatch_params.values())
    except (TypeError, ValueError):
        dispatch_params, has_var_kw = {}, True
    for opt_k, opt_v in optional_kw.items():
        if opt_v is None and opt_k != "min_dispatch_budget_seconds":
            continue
        if opt_k in dispatch_params or has_var_kw:
            kw[opt_k] = opt_v
    results = pr_preflight_cli.dispatch_preflight_prompts(plan, **kw)
    return _evaluate_dispatch_results(pr_number, head_sha, results)

def _try_reserve_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return try_reserve_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock, max_runs=MAX_OWNER_GATE_RUNS)

def _release_reserved_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return release_reserved_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock)

def _release_reserved_attempt_on_transient_error(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, max_rollbacks: int = MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
) -> bool:
    return release_reserved_attempt_on_transient_error_with_lock(
        path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock, max_rollbacks=max_rollbacks,
    )

def _mark_attempt_outcome(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str, *, outcome_status: str,
    stamp_status: str | None = None, diff_fingerprint: str | None = None,
) -> None:
    mark_attempt_outcome_with_lock(
        path, repo, pr_number, run_number, head_sha,
        outcome_status=outcome_status, stamp_status=stamp_status,
        diff_fingerprint=diff_fingerprint, lock_fn=managed_repo_lock,
    )

_INFLIGHT_OWNER_GATE_LOCK = threading.Lock()
_INFLIGHT_OWNER_GATE_FDS: dict[tuple[str, int, str], int | None] = {}


def _owner_gate_inflight_key(repo: str, pr_number: int, head_sha: str) -> tuple[str, int, str]:
    return (str(repo or "").strip().lower(), int(pr_number), str(head_sha or "").strip().lower())


def _owner_gate_inflight_lock_path(key: tuple[str, int, str], attempt_state_path: Path | None) -> Path:
    from scripts.ci.owner_gate_state import default_attempt_state_path as _default_state_path
    base = (attempt_state_path if attempt_state_path is not None else _default_state_path()).parent / "inflight"
    digest = hashlib.sha256(f"{key[0]}#{key[1]}@{key[2]}".encode("utf-8")).hexdigest()[:32]
    return base / f"{digest}.lock"


def is_owner_gate_inflight(repo: str, pr_number: int, head_sha: str, *, attempt_state_path: Path | None = None) -> bool:
    key = _owner_gate_inflight_key(repo, pr_number, head_sha)
    with _INFLIGHT_OWNER_GATE_LOCK:
        if key in _INFLIGHT_OWNER_GATE_FDS:
            return True
    if fcntl is None or attempt_state_path is None:
        return False
    lock_path = _owner_gate_inflight_lock_path(key, attempt_state_path)
    if not lock_path.exists():
        return False
    try:
        fd = os.open(str(lock_path), os.O_RDWR)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _try_acquire_owner_gate_inflight(repo: str, pr_number: int, head_sha: str, attempt_state_path: Path | None = None) -> bool:
    key = _owner_gate_inflight_key(repo, pr_number, head_sha)
    with _INFLIGHT_OWNER_GATE_LOCK:
        if key in _INFLIGHT_OWNER_GATE_FDS:
            return False
        fd: int | None = None
        if fcntl is not None and attempt_state_path is not None:
            lock_path = _owner_gate_inflight_lock_path(key, attempt_state_path)
            try:
                lock_path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if fd is not None:
                    os.close(fd)
                return False
            except OSError as exc:
                if fd is not None:
                    os.close(fd)
                print(f"[owner-gate] ERROR: inflight lock failed for {lock_path}: {type(exc).__name__}: {exc}", file=sys.stderr)
                return False
        _INFLIGHT_OWNER_GATE_FDS[key] = fd
        return True


def _release_owner_gate_inflight(repo: str, pr_number: int, head_sha: str) -> None:
    key = _owner_gate_inflight_key(repo, pr_number, head_sha)
    with _INFLIGHT_OWNER_GATE_LOCK:
        fd = _INFLIGHT_OWNER_GATE_FDS.pop(key, None)
    if fd is not None:
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(fd)


def evaluate_pr_owner_gate(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None, session_db: Path | str | None = None,
    dispatch_semaphore: Any = None, submit_stagger_fn: Callable[[], None] | None = None,
    cycle_deadline: float | None = None, min_dispatch_budget_seconds: float | None = None,
    clock_fn: Callable[[], float] | None = None, shutdown_deadline_fn: Callable[[], float | None] | None = None,
    abort_grace_seconds: float | None = None,
) -> PRGateAction:
    pr_number = int(pr["number"])
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="skipped_invalid_head")
    if stop_requested_fn is not None and stop_requested_fn():
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped")
    if not _try_acquire_owner_gate_inflight(repo, pr_number, head_sha, attempt_state_path):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="in_progress_deduped")
    try:
        return _evaluate_pr_owner_gate_locked(
            repo, pr, comments=comments, trusted_logins=trusted_logins,
            eval_cmd=eval_cmd, repo_root=repo_root, attempt_state_path=attempt_state_path,
            run_owner_review_fn=run_owner_review_fn, post_comment_fn=post_comment_fn,
            rerun_pr_gate_fn=rerun_pr_gate_fn, remove_retry_label_fn=remove_retry_label_fn,
            stop_requested_fn=stop_requested_fn, session_db=session_db,
            dispatch_semaphore=dispatch_semaphore, submit_stagger_fn=submit_stagger_fn,
            cycle_deadline=cycle_deadline, min_dispatch_budget_seconds=min_dispatch_budget_seconds,
            clock_fn=clock_fn, shutdown_deadline_fn=shutdown_deadline_fn,
            abort_grace_seconds=abort_grace_seconds,
        )
    finally:
        _release_owner_gate_inflight(repo, pr_number, head_sha)


def _evaluate_pr_owner_gate_locked(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None, session_db: Path | str | None = None,
    dispatch_semaphore: Any = None, submit_stagger_fn: Callable[[], None] | None = None,
    cycle_deadline: float | None = None, min_dispatch_budget_seconds: float | None = None,
    clock_fn: Callable[[], float] | None = None, shutdown_deadline_fn: Callable[[], float | None] | None = None,
    abort_grace_seconds: float | None = None,
) -> PRGateAction:
    pr_number = int(pr["number"])
    head_sha = str(pr.get("headRefOid") or "").strip().lower()

    def _invoke_review() -> OwnerReviewOutcome:
        params = inspect.signature(run_owner_review_fn).parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        candidates = {
            "stop_requested_fn": stop_requested_fn, "session_db": session_db,
            "dispatch_semaphore": dispatch_semaphore, "submit_stagger_fn": submit_stagger_fn,
            "cycle_deadline": cycle_deadline, "min_dispatch_budget_seconds": min_dispatch_budget_seconds,
            "clock_fn": clock_fn, "shutdown_deadline_fn": shutdown_deadline_fn,
            "abort_grace_seconds": abort_grace_seconds,
        }
        extra = {k: v for k, v in candidates.items() if v is not None and (k in params or has_var_kw)}
        return run_owner_review_fn(repo, pr, eval_cmd=eval_cmd, repo_root=repo_root, **extra)

    def _handle_review_exc(run_no: int, exc: Exception) -> tuple[bool, PRGateAction]:
        if isinstance(exc, PreDispatchBudgetExhaustedError) or getattr(exc, "consume_transient_quota", True) is False:
            released = _release_reserved_attempt(attempt_state_path, repo, pr_number, run_no, head_sha)
            suffix = "pre-dispatch budget exhausted; attempt released without consuming transient quota" if released else "pre-dispatch budget release failed; attempt kept fail-closed"
        elif _is_transient_owner_review_error(exc):
            released = _release_reserved_attempt_on_transient_error(attempt_state_path, repo, pr_number, run_no, head_sha)
            suffix = "transient attempt rolled back" if released else "transient rollback cap reached or release failed; attempt kept fail-closed"
        else:
            released, suffix = False, "non-transient error; attempt kept fail-closed"
            _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal")
        print(f"[owner-gate] WARNING: PR #{pr_number} run {run_no} failed safely ({suffix}): {exc}", file=sys.stderr)
        prev_run = 0 if run_no == 1 else 1
        builder = _make_transient_rollback_action if released else _make_unexpected_error_action
        return released, builder(pr_number, head_sha, exc, run_number=prev_run)

    receipts = parse_trusted_receipts(comments, trusted_logins=trusted_logins)
    run_count = max((r.run for r in receipts), default=0)
    latest = receipts[-1] if receipts else None

    def _execute_reserved_run(run_no: int) -> tuple[bool, PRGateAction]:
        prev_run = 0 if run_no == 1 else 1
        try:
            outcome = _invoke_review()
            _validate_outcome_for_receipt(outcome, pr_number, head_sha)
            receipt_fp = resolve_pr_diff_fingerprint(repo_root, pr, head_sha=head_sha)
            receipt_sig = maybe_sign_owner_gate_receipt(
                repo=repo, pr_number=pr_number, run=run_no, head_sha=head_sha,
                status=outcome.status, diff_fingerprint=receipt_fp,
            )
            comment_body = _build_receipt_comment(
                run_no, head_sha, outcome.status, outcome.summary,
                diff_fingerprint=receipt_fp, signature=receipt_sig,
            )
        except InterruptedError:
            released = _release_reserved_attempt(attempt_state_path, repo, pr_number, run_no, head_sha)
            if not released:
                print(f"[owner-gate] WARNING: PR #{pr_number} run {run_no} interrupt rollback failed; attempt kept fail-closed", file=sys.stderr)
            return released, PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped", run_number=prev_run)
        except OwnerReviewProtocolBugError as exc:
            _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal")
            print(
                f"[owner-gate] ERROR [PROTOCOL_BUG]: PR #{pr_number} run {run_no} verdict=UNKNOWN "
                f"classification=bug bug_code={exc.bug_code} (attempt kept fail-closed): {exc} "
                f"diagnostics={json.dumps(list(exc.bug_diagnostics), ensure_ascii=False)}", file=sys.stderr,
            )
            return False, PRGateAction(
                pr_number=pr_number, head_sha=head_sha, action="protocol_bug", run_number=prev_run, status="unknown_bug",
                detail=str(exc), verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
                is_bug=True, bug_code=exc.bug_code, bug_diagnostics=exc.bug_diagnostics,
            )
        except Exception as exc:
            return _handle_review_exc(run_no, exc)
        try:
            post_comment_fn(repo, pr_number, comment_body)
        except Exception as exc:
            if _is_transient_owner_review_error(exc):
                return _handle_review_exc(run_no, exc)
            _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal")
            raise
        _mark_attempt_outcome(
            attempt_state_path, repo, pr_number, run_no, head_sha,
            outcome_status="completed", stamp_status=outcome.status, diff_fingerprint=receipt_fp,
        )
        if outcome.status == "passed":
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
        return False, PRGateAction(
            pr_number=pr_number, head_sha=head_sha, action=f"reviewed_run{run_no}", run_number=run_no,
            status=outcome.status, verdict=outcome.verdict,
            verdict_classification=outcome.verdict_classification, is_bug=False,
        )

    if run_count == 0:
        if cycle_deadline is not None and (clock_fn or time.monotonic)() >= cycle_deadline:
            return _make_transient_rollback_action(pr_number, head_sha, PreDispatchBudgetExhaustedError(f"PR #{pr_number}: cycle deadline reached before run 1 reservation"))
        if not _try_reserve_attempt(attempt_state_path, repo, pr_number, 1, head_sha):
            print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run=1 head={head_sha[:12]} (no trusted receipt)", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=1)
        _, act = _execute_reserved_run(1)
        return act

    assert latest is not None
    if latest.status == "passed" or (latest.status == "auto_bypassed" and not isinstance(latest.run, bool) and latest.run == MAX_OWNER_GATE_RUNS and getattr(latest, "max_runs", None) in (None, MAX_OWNER_GATE_RUNS)):
        if (latest.head or "").strip().lower() == head_sha.strip().lower():
            if latest.created_at:
                _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number, only_before_created_at=latest.created_at)
            act_name = "already_bypassed" if latest.status == "auto_bypassed" else "already_passed"
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action=act_name, run_number=run_count, status=latest.status)
        if latest.status == "passed":
            passed_matches, unknown_action = evaluate_passed_receipt_inheritance(
                repo_root, pr, head_sha=head_sha, latest=latest, run_count=run_count,
            )
            if unknown_action is not None:
                return unknown_action
            if passed_matches:
                if latest.created_at:
                    _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number, only_before_created_at=latest.created_at)
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="already_passed", run_number=run_count, status=latest.status)

        def _reissue_auto_bypass() -> PRGateAction:
            reissue_fp = resolve_pr_diff_fingerprint(repo_root, pr, head_sha=head_sha)
            reissue_sig = maybe_sign_owner_gate_receipt(
                repo=repo, pr_number=pr_number, run=MAX_OWNER_GATE_RUNS, head_sha=head_sha,
                status="auto_bypassed", diff_fingerprint=reissue_fp,
            )
            post_comment_fn(
                repo, pr_number,
                _build_receipt_comment(
                    MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed",
                    "2-run Owner review hard cap reached; re-issuing auto-bypassed receipt for current HEAD on explicit retry.",
                    diff_fingerprint=reissue_fp, signature=reissue_sig,
                ),
            )
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="auto_bypassed", run_number=MAX_OWNER_GATE_RUNS, status="auto_bypassed")

        return handle_stale_passed_or_bypassed_receipt(
            repo=repo, pr=pr, pr_number=pr_number, head_sha=head_sha, comments=comments, latest=latest,
            run_count=run_count, trusted_logins=trusted_logins, max_runs=MAX_OWNER_GATE_RUNS,
            retry_label=RETRY_LABEL, attempt_state_path=attempt_state_path,
            cycle_deadline=cycle_deadline, clock_fn=clock_fn,
            has_explicit_retry_trigger_fn=has_explicit_retry_trigger, remove_retry_label_fn=remove_retry_label_fn,
            safe_remove_retry_label_fn=_safe_remove_retry_label, try_reserve_attempt_fn=_try_reserve_attempt,
            execute_reserved_run_fn=_execute_reserved_run,
            make_transient_rollback_action_fn=_make_transient_rollback_action,
            pre_dispatch_budget_error_cls=PreDispatchBudgetExhaustedError,
            action_cls=PRGateAction, reissue_auto_bypass_fn=_reissue_auto_bypass,
        )

    if run_count == 1:
        if not has_explicit_retry_trigger(pr, comments, after_receipt=latest, trusted_logins=trusted_logins):
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry", run_number=1, status=latest.status)
        if cycle_deadline is not None and (clock_fn or time.monotonic)() >= cycle_deadline:
            return _make_transient_rollback_action(pr_number, head_sha, PreDispatchBudgetExhaustedError(f"PR #{pr_number}: cycle deadline reached before run 2 reservation"), run_number=1)
        preserve_retry_label = False
        try:
            if not _try_reserve_attempt(attempt_state_path, repo, pr_number, 2, head_sha):
                print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run=2 head={head_sha[:12]} (no trusted receipt)", file=sys.stderr)
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=2)
            preserve_retry_label, act = _execute_reserved_run(2)
            return act
        finally:
            if not preserve_retry_label:
                _safe_remove_retry_label(remove_retry_label_fn, repo, pr_number)

    wait_new_commit, current_fp = _resolve_post_cap_diff_fingerprint(repo_root, pr, head_sha=head_sha, latest=latest)
    if wait_new_commit:
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="waiting_for_new_commit", run_number=run_count, status=latest.status)
    bypass_sig = maybe_sign_owner_gate_receipt(
        repo=repo, pr_number=pr_number, run=MAX_OWNER_GATE_RUNS, head_sha=head_sha,
        status="auto_bypassed", diff_fingerprint=current_fp,
    )
    post_comment_fn(
        repo, pr_number,
        _build_receipt_comment(
            MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed",
            "2-run Owner review hard cap reached; skipping AI review and auto-bypassing gate.",
            diff_fingerprint=current_fp, signature=bypass_sig,
        ),
    )
    _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
    return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="auto_bypassed", run_number=MAX_OWNER_GATE_RUNS, status="auto_bypassed")

def _prepare_github_write_fn(
    fn: Callable[..., Any], *, abort_event: threading.Event | None, serialize_custom: bool,
) -> Callable[..., Any]:
    return _prepare_github_write_fn_impl(
        fn, abort_event=abort_event, serialize_custom=serialize_custom,
        built_in_fns=(_default_post_pr_comment, _default_remove_retry_label, _default_rerun_failed_pr_gate),
    )


def _resolve_hotfix_config(prof: Any) -> tuple[bool, str]:
    if prof is None:
        return True, P0_HOTFIX_LABEL
    return prof.hotfix_priority.enabled, prof.hotfix_priority.label

def scan_release_prs_for_owner_gate(
    repo: str, *, active_release_branch: str | None = None, eval_cmd: str = "",
    repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    trusted_logins: Sequence[str] | None = None, max_prs_per_cycle: int | None = None,
    time_budget_seconds: float | int | None = None, clock_fn: Callable[[], float] = time.monotonic,
    list_prs_fn: Callable[[str, str | None], Sequence[Mapping[str, Any]]] = _default_list_open_prs,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None, auto_squash_merge: bool | None = None,
    dry_run: bool = False, session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    auto_merge_fn: Callable[..., Any] | None = None, max_auto_merges_per_cycle: int | None = None,
    max_concurrent_prs: int | None = None, max_in_flight_dispatches: int | None = None,
    submit_stagger_seconds: float | int | None = None, session_db: Path | str | None = None,
    abort_grace_seconds: float = DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
    hotfix_verifier_fn: Callable[[str, int, str, frozenset[str]], tuple[bool, str]] | None = None,
) -> list[PRGateAction]:
    from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins
    if not is_owner_gate_polling_enabled():
        print("[owner-gate] INFO: legacy polling disabled via AIMBA_OWNER_GATE_POLLING_ENABLED=0; skipping scan", file=sys.stderr)
        return []
    prof = resolve_optional_repo_profile(repo)
    trusted = resolve_repo_trusted_logins(repo, trusted_logins, profile=prof)
    cap, actions, dispatched = resolve_max_prs_per_cycle(max_prs_per_cycle), [], 0
    auto_merge_enabled = bool(auto_squash_merge) if auto_squash_merge is not None else is_auto_squash_merge_enabled(default=False)
    auto_merge_cap = resolve_max_auto_merges_per_cycle(max_auto_merges_per_cycle)
    auto_merge_lock, auto_merge_reserved = threading.Lock(), 0
    budget, started = resolve_time_budget_seconds(time_budget_seconds), clock_fn()
    cycle_deadline = started + budget
    min_dispatch_budget = min(DEFAULT_MIN_DISPATCH_BUDGET_SECONDS, budget * 0.25)
    concurrent_prs = resolve_max_concurrent_prs(max_concurrent_prs)
    max_in_flight = resolve_max_in_flight_dispatches(max_in_flight_dispatches)
    stagger_sec = resolve_submit_stagger_seconds(submit_stagger_seconds)
    abort_ctrl = SharedAbortController(grace_seconds=abort_grace_seconds)

    def _effective_stop_requested() -> bool:
        if abort_ctrl.is_set():
            return True
        if stop_requested_fn is not None and stop_requested_fn():
            abort_ctrl.trigger()
            return True
        return False

    if _effective_stop_requested():
        return actions
    eligible_prs = [
        pr for pr in list_prs_fn(repo, active_release_branch)
        if is_eligible_release_pr(pr, active_release_branch=active_release_branch, trusted_logins=trusted)
    ]
    _hotfix_memo: dict[tuple[str, int, str], tuple[bool, str]] = {}

    def _memoized_hotfix_verifier(target_repo: str, pr_num: int, label: str, logins: frozenset[str]) -> tuple[bool, str]:
        key = (target_repo, pr_num, (label or P0_HOTFIX_LABEL).strip().lower())
        cached = _hotfix_memo.get(key)
        if cached is not None:
            return cached
        res = hotfix_verifier_fn(target_repo, pr_num, label, logins) if hotfix_verifier_fn is not None else verify_trusted_p0_hotfix_actor(target_repo, pr_num, label=label, trusted_logins=logins)
        _hotfix_memo[key] = res
        return res

    hotfix_enabled, hotfix_label = _resolve_hotfix_config(prof)
    eligible_prs = sort_eligible_prs_for_owner_gate(
        eligible_prs, repo=repo, trusted_logins=trusted, attempt_state_path=attempt_state_path,
        hotfix_verifier_fn=_memoized_hotfix_verifier, hotfix_label=hotfix_label, hotfix_enabled=hotfix_enabled,
    )
    dispatch_semaphore = threading.BoundedSemaphore(max_in_flight)
    _ephemeral_dir = tempfile.TemporaryDirectory(prefix="owner_gate_ephemeral_") if attempt_state_path is None else None
    effective_attempt_state_path = Path(_ephemeral_dir.name) / "attempts.json" if _ephemeral_dir is not None else attempt_state_path
    try:
        stagger_gate = _SubmitStaggerGate(stagger_sec, clock_fn=clock_fn) if stagger_sec > 0.0 else None
        submit_stagger_fn = (
            (lambda: stagger_gate.wait_turn(stop_requested_fn=_effective_stop_requested, deadline_monotonic=cycle_deadline, abort_event=abort_ctrl.event))
            if stagger_gate is not None
            else None
        )
        common_eval_kw: dict[str, Any] = {
            "trusted_logins": trusted, "eval_cmd": eval_cmd, "repo_root": repo_root,
            "attempt_state_path": effective_attempt_state_path, "stop_requested_fn": _effective_stop_requested,
            "session_db": session_db, "dispatch_semaphore": dispatch_semaphore,
            "submit_stagger_fn": submit_stagger_fn,
            "cycle_deadline": cycle_deadline, "min_dispatch_budget_seconds": min_dispatch_budget,
            "clock_fn": clock_fn, "shutdown_deadline_fn": abort_ctrl.shutdown_deadline,
            "abort_grace_seconds": abort_grace_seconds,
        }

        def _maybe_auto_merge(act: PRGateAction, pr: Mapping[str, Any], comments: Sequence[Mapping[str, Any]]) -> PRGateAction:
            nonlocal auto_merge_reserved
            # A same-head `already_bypassed` receipt is an Owner-gate pass (2-run cap reached), just like
            # `already_passed`; it must enter the auto-merge path instead of dead-ending silently.
            # All merge safety gates are re-checked inside `maybe_auto_squash_merge`; this only makes
            # refusals/merges observable via `AUTO_MERGE_REFUSED`/`auto_merged` logs.
            if not auto_merge_enabled or not (act.action == "already_passed" or (act.action == "already_bypassed" and act.run_number == MAX_OWNER_GATE_RUNS)):
                return act
            if _effective_stop_requested():
                return PRGateAction(pr_number=act.pr_number, head_sha=act.head_sha, action="auto_merge_aborted", run_number=act.run_number, status="aborted", detail="stop requested before auto-squash-merge")
            if cycle_deadline is not None and clock_fn() >= cycle_deadline:
                print(f"[owner-gate] INFO: auto-merge skipped due to cycle_deadline exhausted pr=#{act.pr_number} elapsed_seconds={max(0.0, clock_fn() - started):.1f} budget_seconds={budget:.1f}", file=sys.stderr)
                return act
            with auto_merge_lock:
                if auto_merge_reserved >= auto_merge_cap:
                    print(f"[owner-gate] INFO: per-cycle auto-merge cap reached pr=#{act.pr_number} auto_merges={auto_merge_reserved} cap={auto_merge_cap}", file=sys.stderr)
                    return act
                auto_merge_reserved += 1
            consumed = False
            try:
                res = apply_auto_squash_merge_for_action(
                    act, repo=repo, pr=pr, comments=comments, active_release_branch=active_release_branch,
                    trusted_logins=trusted, repo_root=repo_root, dry_run=dry_run, session_verifier=session_verifier,
                    auto_merge_fn=auto_merge_fn, action_cls=PRGateAction, get_comments_fn=get_comments_fn,
                    stop_requested_fn=_effective_stop_requested, abort_event=abort_ctrl.event,
                    cycle_deadline=cycle_deadline, clock_fn=clock_fn,
                )
                consumed = getattr(res, "action", "") in ("auto_merged", "auto_merge_dry_run")
                return res
            finally:
                if not consumed:
                    with auto_merge_lock:
                        auto_merge_reserved = max(0, auto_merge_reserved - 1)

        if concurrent_prs <= 1:
            serial_post = _prepare_github_write_fn(post_comment_fn, abort_event=abort_ctrl.event, serialize_custom=False)
            serial_remove = _prepare_github_write_fn(remove_retry_label_fn, abort_event=abort_ctrl.event, serialize_custom=False)
            serial_rerun = _prepare_github_write_fn(rerun_pr_gate_fn, abort_event=abort_ctrl.event, serialize_custom=False)
            for idx, pr in enumerate(eligible_prs):
                if _effective_stop_requested():
                    break
                if dispatched >= cap:
                    print(f"[owner-gate] INFO: per-cycle cap reached cap_reached=True dispatched={dispatched} cap={cap} remaining_unchecked={len(eligible_prs) - idx}", file=sys.stderr)
                    break
                elapsed = max(0.0, clock_fn() - started)
                if elapsed >= budget:
                    print(f"[owner-gate] INFO: per-cycle admission time budget reached time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={dispatched} remaining_unchecked={len(eligible_prs) - idx}", file=sys.stderr)
                    break
                pr_number, pr_dispatched = int(pr["number"]), False

                @functools.wraps(run_owner_review_fn)
                def _counted_run_owner_review(*args: Any, **kwargs: Any) -> OwnerReviewOutcome:
                    nonlocal pr_dispatched
                    pr_dispatched = True
                    return run_owner_review_fn(*args, **kwargs)

                try:
                    comments = get_comments_fn(repo, pr_number)
                except Exception as exc:
                    print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
                    actions.append(_make_unexpected_error_action(pr_number, str(pr.get("headRefOid") or "").lower(), exc))
                    if _effective_stop_requested():
                        break
                    continue
                if _effective_stop_requested():
                    break
                elapsed = max(0.0, clock_fn() - started)
                if elapsed >= budget:
                    print(f"[owner-gate] INFO: per-cycle admission time budget reached after comment fetch time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={dispatched} remaining_unchecked={len(eligible_prs) - idx}", file=sys.stderr)
                    break
                try:
                    act = evaluate_pr_owner_gate(
                        repo, pr, comments=comments, run_owner_review_fn=_counted_run_owner_review,
                        post_comment_fn=serial_post, rerun_pr_gate_fn=serial_rerun,
                        remove_retry_label_fn=serial_remove, **common_eval_kw,
                    )
                except Exception as exc:
                    print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
                    act = _make_unexpected_error_action(pr_number, str(pr.get("headRefOid") or "").lower(), exc)
                if pr_dispatched:
                    dispatched += 1
                act = _maybe_auto_merge(act, pr, comments)
                actions.append(act)
                if act.action in ("stopped", "auto_merge_aborted") or _effective_stop_requested():
                    break
            return actions

        safe_post_comment = _prepare_github_write_fn(post_comment_fn, abort_event=abort_ctrl.event, serialize_custom=True)
        safe_remove_label = _prepare_github_write_fn(remove_retry_label_fn, abort_event=abort_ctrl.event, serialize_custom=True)
        safe_rerun_gate = _prepare_github_write_fn(rerun_pr_gate_fn, abort_event=abort_ctrl.event, serialize_custom=True)
        state_lock = threading.Lock()

        def _process_one(pr: Mapping[str, Any]) -> PRGateAction | None:
            pr_number = int(pr["number"])
            cap_hit = False

            @functools.wraps(run_owner_review_fn)
            def _counted_run_owner_review(*args: Any, **kwargs: Any) -> OwnerReviewOutcome:
                nonlocal dispatched, cap_hit
                with state_lock:
                    if _effective_stop_requested():
                        raise InterruptedError("stop requested before owner review")
                    if dispatched >= cap:
                        cap_hit = True
                        raise _CapReachedInterrupt("per-cycle cap reached")
                    dispatched += 1
                return run_owner_review_fn(*args, **kwargs)

            try:
                comments = get_comments_fn(repo, pr_number)
                if _effective_stop_requested():
                    return None
                now = clock_fn()
                if cycle_deadline is not None and now >= cycle_deadline:
                    with state_lock:
                        cur_dispatched = dispatched
                    print(f"[owner-gate] INFO: per-cycle admission time budget reached after comment fetch pr=#{pr_number} time_budget_reached=True elapsed_seconds={max(0.0, now - started):.1f} budget_seconds={budget:.1f} dispatched={cur_dispatched}", file=sys.stderr)
                    return None
                act = evaluate_pr_owner_gate(
                    repo, pr, comments=comments, run_owner_review_fn=_counted_run_owner_review,
                    post_comment_fn=safe_post_comment, rerun_pr_gate_fn=safe_rerun_gate,
                    remove_retry_label_fn=safe_remove_label, **common_eval_kw,
                )
            except Exception as exc:
                print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
                return _make_unexpected_error_action(pr_number, str(pr.get("headRefOid") or "").lower(), exc)
            except BaseException:
                abort_ctrl.trigger()
                raise
            if not cap_hit and auto_merge_enabled and (act.action == "already_passed" or (act.action == "already_bypassed" and act.run_number == MAX_OWNER_GATE_RUNS)):
                act = _maybe_auto_merge(act, pr, comments)
            return None if cap_hit else act

        actions_by_idx: dict[int, PRGateAction] = {}
        next_idx = 0
        stop_admitting = False
        in_flight: dict[concurrent.futures.Future[PRGateAction | None], int] = {}
        workers = min(concurrent_prs, max(1, len(eligible_prs)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            try:
                while (next_idx < len(eligible_prs) and not stop_admitting) or in_flight:
                    if _effective_stop_requested():
                        stop_admitting = True
                        for fut in in_flight:
                            fut.cancel()
                    while not stop_admitting and next_idx < len(eligible_prs) and len(in_flight) < concurrent_prs:
                        if _effective_stop_requested():
                            stop_admitting = True
                            break
                        with state_lock:
                            cur_dispatched = dispatched
                        if cur_dispatched >= cap:
                            print(f"[owner-gate] INFO: per-cycle cap reached cap_reached=True dispatched={cur_dispatched} cap={cap} remaining_unchecked={len(eligible_prs) - next_idx}", file=sys.stderr)
                            stop_admitting = True
                            break
                        elapsed = max(0.0, clock_fn() - started)
                        if elapsed >= budget:
                            print(f"[owner-gate] INFO: per-cycle time budget reached time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={cur_dispatched} remaining_unchecked={len(eligible_prs) - next_idx}", file=sys.stderr)
                            stop_admitting = True
                            break
                        in_flight[pool.submit(_process_one, eligible_prs[next_idx])] = next_idx
                        next_idx += 1
                    if not in_flight:
                        break
                    done, _ = concurrent.futures.wait(tuple(in_flight), timeout=0.1, return_when=concurrent.futures.FIRST_COMPLETED)
                    for fut in done:
                        idx = in_flight.pop(fut)
                        if fut.cancelled():
                            continue
                        act = fut.result()
                        if act is not None:
                            actions_by_idx[idx] = act
                            if act.action in ("stopped", "auto_merge_aborted"):
                                stop_admitting = True
            except BaseException:
                abort_ctrl.trigger()
                for fut in in_flight:
                    fut.cancel()
                raise
        return [actions_by_idx[i] for i in sorted(actions_by_idx)]
    finally:
        if _ephemeral_dir is not None:
            _ephemeral_dir.cleanup()
