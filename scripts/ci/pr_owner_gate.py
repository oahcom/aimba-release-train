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
import datetime as dt
import functools
import hashlib
try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
import dataclasses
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
from scripts.ci._release_train_auto_merge_helpers import (
    compute_evidence_anchor_ts, has_non_failing_pr_gate_rollup, is_stale_rerun_enabled,
    resolve_latest_valid_review_evidence_created_at,
)
from scripts.ci._release_train_diff_fingerprint import (
    MAX_OWNER_GATE_RUNS, RECEIPT_RE as _RECEIPT_RE, build_owner_gate_receipt_comment as _build_receipt_comment,
    evaluate_passed_receipt_inheritance, handle_stale_passed_or_bypassed_receipt, parse_trusted_receipts,
    pr_diff_fingerprint_matches, resolve_post_cap_diff_fingerprint as _resolve_post_cap_diff_fingerprint,
    resolve_pr_diff_fingerprint,
)
from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci.owner_gate_receipt_sig import maybe_sign_owner_gate_receipt
from scripts.ci.release_train_signal_guard import RunCancelledError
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


from scripts.ci._pr_owner_gate_dispatch import (
    PR_GATE_WORKFLOW_NAME,
    READY_FOR_RELEASE_LABEL,
    TIER_BLOCKED_OR_CONFLICTED,
    TIER_IN_FLIGHT_RUN1_READY,
    TIER_P0_HOTFIX,
    TIER_READY_FOR_RELEASE,
    TIER_REGULAR,
    TIER_RETROACTIVE_ATTESTATION,
    _CapReachedInterrupt,
    _DETERMINISTIC_PROTOCOL_BUG_CODES,
    _INFLIGHT_OWNER_GATE_FDS,
    _INFLIGHT_OWNER_GATE_LOCK,
    _NON_DETERMINISTIC_TRANSPORT_BUG_CODES,
    _check_dispatch_session_uniqueness,
    _default_get_pr_comments,
    _default_list_open_prs,
    _default_post_pr_comment,
    _default_remove_retry_label,
    _default_rerun_failed_pr_gate,
    _default_run_owner_review,
    _evaluate_dispatch_results,
    _extract_embedded_comments,
    _gh_api_paginate_list,
    _gh_json,
    _has_deterministic_protocol_bug_code,
    _is_transient_dispatch_failure,
    _mark_attempt_outcome,
    _owner_gate_inflight_key,
    _owner_gate_inflight_lock_path,
    _release_owner_gate_inflight,
    _release_reserved_attempt,
    _release_reserved_attempt_on_transient_error,
    _trusted_run1_status_from_comments,
    _try_acquire_owner_gate_inflight,
    _try_reserve_attempt,
    cleanup_stale_inflight_locks,
    is_in_flight_run1_pr,
    is_owner_gate_inflight,
    load_attempt_state_readonly,
    pr_scan_priority_key,
    sort_eligible_prs_for_owner_gate,
)
from scripts.ci._pr_owner_gate_release_approval import (
    OwnerGateRoundContext,
    _append_diag_dict,
    _apply_replay_subset,
    _eject_rejected_and_rebuild_staging,
    _expand_approval_session_ids,
    _is_issue_comment_for_other_target,
    _parse_ls_remote_branch_sha,
    _record_approval_diag,
    _rehearse_open_prs,
    _rehearse_replay_commits,
    _sync_staging_branch,
    build_round_owner_prompt,
    collect_cmd_owner_approvals,
    collect_issue_owner_approvals,
    collect_pr_worker_sessions,
    delete_staging_with_lease,
    fetch_issue_comments,
    push_staging_with_lease,
    run_owner_approval_gate,
    run_staging_integration_batches,
    verify_issue_owner_comments,
)


_INTERNAL_CODE_ERROR_TYPES = (NameError, ImportError, AttributeError, SyntaxError)


def _rollback_or_mark_attempt_on_error(
    attempt_state_path: Path,
    repo: str,
    pr_number: int,
    run_no: int,
    head_sha: str,
    exc: Exception,
    *,
    stage: str = "review",
) -> tuple[bool, str]:
    if isinstance(exc, PreDispatchBudgetExhaustedError) or getattr(exc, "consume_transient_quota", True) is False:
        released = _release_reserved_attempt(attempt_state_path, repo, pr_number, run_no, head_sha)
        return released, ("pre-dispatch budget exhausted; attempt released without consuming transient quota" if released else "pre-dispatch budget release failed; attempt kept fail-closed")
    if isinstance(exc, _INTERNAL_CODE_ERROR_TYPES):
        released = _release_reserved_attempt_on_transient_error(attempt_state_path, repo, pr_number, run_no, head_sha)
        print(f"[owner-gate] ERROR [INTERNAL_CODE_ERROR]: PR #{pr_number} run {run_no} {stage} {type(exc).__name__}: {exc}", file=sys.stderr)
        return released, ("internal code error rolled back (bounded)" if released else "internal code error rollback cap reached; attempt kept fail-closed")
    if _is_transient_owner_review_error(exc):
        released = _release_reserved_attempt_on_transient_error(attempt_state_path, repo, pr_number, run_no, head_sha)
        return released, ("transient attempt rolled back" if released else "transient rollback cap reached or release failed; attempt kept fail-closed")
    _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal")
    return False, "non-transient error; attempt kept fail-closed"


def evaluate_pr_owner_gate(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None, session_db: Path | str | None = None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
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
        from scripts.ci._eval_concurrency_pool import EVAL_SLOTS_DB_PATH_ENV, acquire_eval_slot, is_eval_slot_held_by_thread, resolve_eval_pool_config
        raw_pool = (os.environ.get(EVAL_SLOTS_DB_PATH_ENV) or "").strip()
        if raw_pool:
            pcfg = resolve_eval_pool_config()
            if not is_eval_slot_held_by_thread(pcfg.db_path, repo):
                with acquire_eval_slot(repo, owner_label=f"pr#{pr_number}", config=pcfg, stop_requested_fn=stop_requested_fn) as eval_lease:
                    eff_stop = (lambda: bool(stop_requested_fn()) or eval_lease.lease_lost.is_set()) if stop_requested_fn is not None else eval_lease.lease_lost.is_set
                    return _evaluate_pr_owner_gate_locked(
                        repo, pr, comments=comments, trusted_logins=trusted_logins,
                        eval_cmd=eval_cmd, repo_root=repo_root, attempt_state_path=attempt_state_path,
                        run_owner_review_fn=run_owner_review_fn, post_comment_fn=post_comment_fn,
                        rerun_pr_gate_fn=rerun_pr_gate_fn, remove_retry_label_fn=remove_retry_label_fn,
                        stop_requested_fn=eff_stop, session_db=session_db, session_verifier=session_verifier,
                        dispatch_semaphore=dispatch_semaphore, submit_stagger_fn=submit_stagger_fn,
                        cycle_deadline=cycle_deadline, min_dispatch_budget_seconds=min_dispatch_budget_seconds,
                        clock_fn=clock_fn, shutdown_deadline_fn=shutdown_deadline_fn,
                        abort_grace_seconds=abort_grace_seconds,
                    )
        return _evaluate_pr_owner_gate_locked(
            repo, pr, comments=comments, trusted_logins=trusted_logins,
            eval_cmd=eval_cmd, repo_root=repo_root, attempt_state_path=attempt_state_path,
            run_owner_review_fn=run_owner_review_fn, post_comment_fn=post_comment_fn,
            rerun_pr_gate_fn=rerun_pr_gate_fn, remove_retry_label_fn=remove_retry_label_fn,
            stop_requested_fn=stop_requested_fn, session_db=session_db, session_verifier=session_verifier,
            dispatch_semaphore=dispatch_semaphore, submit_stagger_fn=submit_stagger_fn,
            cycle_deadline=cycle_deadline, min_dispatch_budget_seconds=min_dispatch_budget_seconds,
            clock_fn=clock_fn, shutdown_deadline_fn=shutdown_deadline_fn,
            abort_grace_seconds=abort_grace_seconds,
        )
    finally:
        _release_owner_gate_inflight(repo, pr_number, head_sha)


def _maybe_rerun_stale_pr_gate_for_receipt(
    rerun_pr_gate_fn: Callable[..., int], repo: str, pr: Mapping[str, Any], *,
    comments: Sequence[Mapping[str, Any]], head_sha: str, pr_number: int,
    receipt_created_at: str | None, repo_root: Path, attempt_state_path: Path | None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    session_db: Path | str | None = None,
) -> int:
    if not is_stale_rerun_enabled():
        return 0
    if has_non_failing_pr_gate_rollup(pr):
        return 0
    base_sha = str(pr.get("baseRefOid") or "").strip().lower() or None
    latest_ev_ts = resolve_latest_valid_review_evidence_created_at(
        comments, head_sha, repo=repo, pr_number=pr_number, repo_root=repo_root,
        base_sha=base_sha, session_verifier=session_verifier, session_db=session_db,
    )
    anchor_ts = compute_evidence_anchor_ts(receipt_created_at, latest_ev_ts)
    if not anchor_ts:
        return 0
    return _safe_rerun_pr_gate(
        rerun_pr_gate_fn, repo, head_sha, pr_number,
        only_before_created_at=anchor_ts, attempt_state_path=attempt_state_path,
    )


def _preserve_stale_reruns(res: PRGateAction, original: PRGateAction) -> PRGateAction:
    if original.stale_reruns and not getattr(res, "stale_reruns", 0):
        return dataclasses.replace(res, stale_reruns=original.stale_reruns)
    return res


def _evaluate_pr_owner_gate_locked(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None, session_db: Path | str | None = None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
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
        released, suffix = _rollback_or_mark_attempt_on_error(attempt_state_path, repo, pr_number, run_no, head_sha, exc, stage="review")
        print(f"[owner-gate] WARNING: PR #{pr_number} run {run_no} failed safely ({suffix}): {exc}", file=sys.stderr)
        prev_run = 0 if run_no == 1 else 1
        if released and isinstance(exc, _INTERNAL_CODE_ERROR_TYPES):
            act = _make_unexpected_error_action(pr_number, head_sha, exc, run_number=prev_run)
            return released, dataclasses.replace(act, status="internal_code_error_rolled_back")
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
        except (InterruptedError, RunCancelledError):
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
            _rollback_or_mark_attempt_on_error(attempt_state_path, repo, pr_number, run_no, head_sha, exc, stage="post_comment")
            raise
        _mark_attempt_outcome(
            attempt_state_path, repo, pr_number, run_no, head_sha,
            outcome_status="completed", stamp_status=outcome.status, diff_fingerprint=receipt_fp,
        )
        if outcome.status == "passed":
            receipt_ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            reruns = _maybe_rerun_stale_pr_gate_for_receipt(
                rerun_pr_gate_fn, repo, pr, comments=comments, head_sha=head_sha, pr_number=pr_number,
                receipt_created_at=receipt_ts, repo_root=repo_root,
                attempt_state_path=attempt_state_path, session_verifier=session_verifier, session_db=session_db,
            )
        else:
            reruns = 0
        return False, PRGateAction(
            pr_number=pr_number, head_sha=head_sha, action=f"reviewed_run{run_no}", run_number=run_no,
            status=outcome.status, verdict=outcome.verdict,
            verdict_classification=outcome.verdict_classification, is_bug=False, stale_reruns=reruns,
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
            reruns = _maybe_rerun_stale_pr_gate_for_receipt(
                rerun_pr_gate_fn, repo, pr, comments=comments, head_sha=head_sha, pr_number=pr_number,
                receipt_created_at=latest.created_at, repo_root=repo_root,
                attempt_state_path=attempt_state_path, session_verifier=session_verifier, session_db=session_db,
            )
            act_name = "already_bypassed" if latest.status == "auto_bypassed" else "already_passed"
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action=act_name, run_number=run_count, status=latest.status, stale_reruns=reruns)
        if latest.status == "passed":
            passed_matches, unknown_action = evaluate_passed_receipt_inheritance(
                repo_root, pr, head_sha=head_sha, latest=latest, run_count=run_count,
            )
            if unknown_action is not None:
                return unknown_action
            if passed_matches:
                reruns = _maybe_rerun_stale_pr_gate_for_receipt(
                    rerun_pr_gate_fn, repo, pr, comments=comments, head_sha=head_sha, pr_number=pr_number,
                    receipt_created_at=latest.created_at, repo_root=repo_root,
                    attempt_state_path=attempt_state_path, session_verifier=session_verifier, session_db=session_db,
                )
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="already_passed", run_number=run_count, status=latest.status, stale_reruns=reruns)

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
    ref_update_lock_path: Path | str | None = None,
) -> list[PRGateAction]:
    from scripts.ci.release_train_locking import resolve_optional_repo_profile, resolve_repo_trusted_logins
    cleanup_stale_inflight_locks(attempt_state_path)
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
            "session_db": session_db, "session_verifier": session_verifier, "dispatch_semaphore": dispatch_semaphore,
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
                    cycle_deadline=cycle_deadline, clock_fn=clock_fn, ref_update_lock_path=ref_update_lock_path,
                )
                consumed = getattr(res, "action", "") in ("auto_merged", "auto_merge_dry_run")
                return _preserve_stale_reruns(res, act)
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
