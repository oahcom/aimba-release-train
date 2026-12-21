#!/usr/bin/env python3
"""Daily 22:00 CST Release Train for oahcom/AiMemoryBrainArchitecture.

Closes #2691 (vYYYY.MM.DD Tag + GitHub Release notes + main lock),
#2697 (machine-verifiable 2/2 independent review evidence), and
#2698 (batch speculative merge + automatic bisect on batch failure).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import inspect
import json
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

# Singleton module guard: keep `release_train` and `scripts.ci.release_train` aliased
# to the exact same module object so monkeypatches and lazy imports never split state.
_THIS_MODULE = sys.modules[__name__]
if __name__ in ("scripts.ci.release_train", "__main__"):
    sys.modules.setdefault("release_train", _THIS_MODULE)
if __name__ in ("release_train", "__main__"):
    sys.modules.setdefault("scripts.ci.release_train", _THIS_MODULE)

BLOCKED_EXIT_CODE, CANCELLED_EXIT_CODE = 2, 143


def _load_classify_retry_outcome() -> Callable[..., Tuple[str, int, str]]:
    """Load classify_retry_outcome under both package and direct-script sys.path modes."""
    try:
        from scripts.ci.release_train_turbo import classify_retry_outcome
    except ImportError:
        from release_train_turbo import classify_retry_outcome  # type: ignore[no-redef]
    return classify_retry_outcome


from gh_transient_retry import (
    RateLimitExceededError, check_github_rate_limit_budget, enrich_pr_via_rest,
    enrich_pr_with_rest_fallback, is_not_found_error, resolve_pr_number_by_commit_sha,
    run_git_clone_with_retry, run_with_transient_retry,
)
import owner_verdict as ra
from release_train_evidence import (
    DEFAULT_SESSION_DB, HEX_SHA_RE, REVIEW_EVIDENCE_RE, UUID_SESSION_RE,
    _GLOBAL_CONFLICT_RE, _HTML_TAG_RE, _LEADING_VERDICT_TOKEN_RE, _NARRATIVE_CONFLICT_RE,
    _NARRATIVE_SUMMARY_KV_LINE_RE, _PROMPT_EXPLICIT_OWNER_RE, _REVIEW_PROMPT_INTENT_RE,
    _STANDALONE_VERDICT_TOKENS, _VERDICT_JSON_RE, _VERDICT_KV_LINE_RE,
    _normalize_verdict_value, _owner_prompt_matches, _resolve_verified_raw_reply,
    _strip_markdown_code, find_verified_owner_session_in_sqlite, make_sqlite_session_verifier,
    parse_strict_final_verdict, verify_owner_session_in_sqlite, verify_review_evidence,
)
from release_train_check_runs import fetch_check_runs
from release_train_github import GitHubCLI, wait_for_required_checks
from release_train_integration import (
    IntegrationAuditBlockedError,
    _invoke_audit_integrated_commits,
    audit_integrated_commits,
    build_integration_protection_payload,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    eject_replay_failures,
    fetch_release_branch,
    initialize_staging_branch,
    retarget_open_prs,
    retarget_rollover_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)
from release_train_locking import (
    DEFAULT_LOCK_FILE, MAX_LOCK_HOLD_SECONDS, _acquire_flock_with_retry, _clear_tx_checkpoint,
    _emergency_revert_tag_impl, _ensure_branch_locks_impl, _may_unlock_unpromoted_release,
    _validate_checkpoint_for_watchdog, _load_tx_checkpoint, _open_lock_file, _read_lock_hold_age,
    _tx_checkpoint_path, _write_lock_metadata, _write_tx_checkpoint,
    execute_phase2_promotion_with_toctou, recover_phase2_checkpoint, resolve_optional_repo_profile,
)
from pr_owner_gate import (
    delete_staging_with_lease, push_staging_with_lease,
    run_owner_approval_gate, run_staging_integration_batches,
)
from release_train_phase2 import BranchSelection, converge_diverged_today_branch, resolve_target_release_branch, run_phase2_promotion
from release_train_promotion_isolation import CIQueueTimeoutError
from release_train_promotion_entry import promote_approved_candidates, run_decoupled_promotion_with_owner_gate
from release_train_preflight import (
    audit_and_clean_stale_staging_branches, managed_temp_workspace, release_flock_safely, run_startup_preflight,
)
from chatgpt_eval_dispatch import _resolve_baseline_digest_path, _verify_baseline_digest
from release_train_selection import (
    BLOCKING_LABELS, CST, CandidatePR, EJECTED_LABEL, READY_LABEL, REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID,
    _emit_integration_diagnostics_impl, audit_and_replay_integration_branch, bisect_batch,
    daily_release_branches, daily_release_tag, evaluate_checks, format_release_notes,
    load_required_checks, resolve_max_commits, resolve_min_commits,
    resolve_tail_drain_seconds, select_eligible_prs,
)
from _release_train_batch_floor import evaluate_batch_floor
from release_train_stages import (
    ApprovalStageResult, IntegrationAuditContext, RehearsalContext, TrainRunConfig,
    build_dry_run_result, prepare_staging_workspace, stage_preflight_and_branch, stage_promotion_and_rotation,
)
from release_train_signal_guard import RunCancelledError, format_cancelled_run_payload
from _release_train_promotion_split_helpers import CleanupWAL, enter_cycle_signal_guard_and_gc, resolve_pending_cleanup_dir, resolve_promotion_batch_size; from repo_profile import FORBIDDEN_AUTO_MERGE_REPOS

def _get_release_train_status() -> Any:
    """Lazy singleton import of release_train_status to avoid circular imports during module load."""
    existing = sys.modules.get("release_train_status") or sys.modules.get("scripts.ci.release_train_status")
    if existing is not None:
        sys.modules.setdefault("release_train_status", existing)
        sys.modules.setdefault("scripts.ci.release_train_status", existing)
        return existing
    import release_train_status as _rts

    sys.modules.setdefault("scripts.ci.release_train_status", _rts)
    return _rts

def __getattr__(name: str) -> Any:
    if name == "release_train_status":
        return _get_release_train_status()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def _emit_integration_diagnostics(
    gh: Any,
    verified_integrated: Sequence[Dict[str, Any]],
    today_branch: str,
) -> Dict[str, Dict[str, Any]]:
    """Emit best-effort, read-only diagnostics without changing release eligibility."""
    return _emit_integration_diagnostics_impl(
        gh,
        verified_integrated,
        today_branch,
        diagnose_superseded_fn=diagnose_superseded_integrations,
        diagnose_nonstandard_fn=diagnose_nonstandard_pr_bases,
    )

def _parse_release_date(value: str) -> date:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise argparse.ArgumentTypeError("release date must be YYYY-MM-DD and not in the future")
    try:
        parsed = date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("release date must be YYYY-MM-DD and not in the future") from exc
    if parsed > datetime.now(CST).date():
        raise argparse.ArgumentTypeError("release date must be YYYY-MM-DD and not in the future")
    return parsed

def run_release_train(
    repo: str,
    *,
    dry_run: bool = False,
    lock_file: str = DEFAULT_LOCK_FILE,
    timeout_per_pr: int = 2700,
    batch_size: int = 4,
    require_review_evidence: bool = True,
    chatgpt_eval_cmd: Optional[str] = None,
    approval_issue: Optional[int] = None,
    session_db: Optional[str] = DEFAULT_SESSION_DB,
    status_file: Optional[str] = None,
    release_date: Optional[date] = None,
    max_commits: Optional[int] = None,
    min_commits: Optional[int] = None,
) -> Dict[str, Any]:
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS: raise RuntimeError(f"forbidden repo: {repo}")
    if release_date is not None and release_date > datetime.now(CST).date():
        raise ValueError("release_date cannot be in the future (CST)")
    prof = resolve_optional_repo_profile(repo)
    if prof is not None and prof.enabled is not True:
        raise RuntimeError(f"repo profile disabled: {repo}")
    if prof is not None and prof.merge_strategy.mode == "single_pr_squash":
        raise RuntimeError(f"single_pr_squash repo must use run_single_pr_squash: {repo}")
    effective_max_commits = resolve_max_commits(max_commits)
    effective_min_commits = resolve_min_commits(effective_max_commits, min_commits)
    tail_drain_seconds = resolve_tail_drain_seconds()
    rts = _get_release_train_status()
    lock_path = Path(lock_file)
    lock_fd = _open_lock_file(lock_path)
    with (
        os.fdopen(lock_fd, "r+", encoding="utf-8") as lf,
        contextlib.ExitStack() as release_guard,
        rts.train_status_scope(
            lock_file, dry_run=dry_run, status_file=status_file
        ) as _train_status,
    ):
        _acquire_flock_with_retry(
            lf.fileno(), lock_file=lock_file, timeout_seconds=30.0
        )
        release_guard.callback(release_flock_safely, lf.fileno())
        _write_lock_metadata(lf.fileno())
        _train_status.reconcile_stale()
        if not dry_run: enter_cycle_signal_guard_and_gc(release_guard, lock_path, batch_size, repo=repo)

        config = TrainRunConfig(
            repo=repo, dry_run=dry_run, lock_path=lock_path, timeout_per_pr=timeout_per_pr,
            batch_size=batch_size, require_review_evidence=require_review_evidence,
            chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
            session_db=session_db, effective_max_commits=effective_max_commits,
        )
        preflight, unlock_guard = stage_preflight_and_branch(
            config, release_date=release_date, train_status=_train_status,
            release_guard=release_guard, rt=_THIS_MODULE,
        )
        gh, branch_sel, today_branch, next_branch, target_now, tag_base = (
            preflight.gh, preflight.branch_sel, preflight.today_branch, preflight.next_branch,
            preflight.target_now, preflight.tag_base,
        )
        today_branch_exists, sess_verifier, integration_sess_verifier = (
            preflight.today_branch_exists, preflight.sess_verifier, preflight.integration_sess_verifier,
        )
        eligible, skipped = list(preflight.eligible), list(preflight.skipped)
        if dry_run:
            return build_dry_run_result(preflight, rt=_THIS_MODULE)

        pending_tx = _load_tx_checkpoint(lock_path)
        if pending_tx is not None:
            unlock_guard.mark_promotion_started()
            return recover_phase2_checkpoint(
                gh, repo, pending_tx, lock_path, _train_status,
                load_required_checks_fn=load_required_checks,
                run_phase2_promotion_fn=run_phase2_promotion, retarget_open_prs_fn=retarget_open_prs,
                write_tx_checkpoint_fn=_write_tx_checkpoint, clear_tx_checkpoint_fn=_clear_tx_checkpoint,
            )

        # Enforce freeze on main before starting.
        gh.set_branch_lock("main", True)

        ejected: List[Dict[str, Any]] = []
        blocking_ancestors_payload, ejection_reasons_by_sha = [], {}
        with managed_temp_workspace(prefix="aimba-release-train-", wal=CleanupWAL(resolve_pending_cleanup_dir(lock_file=lock_path))) as tmpdir, contextlib.ExitStack() as staging_guard:
            main_sha, active_required, staging_branch, staging_lease = prepare_staging_workspace(
                preflight, tmpdir=tmpdir, unlock_guard=unlock_guard, staging_guard=staging_guard, rt=_THIS_MODULE,
            )
            integration_base_sha = main_sha
            _push_staging_branch = staging_lease.push
            integrated_prs: List[CandidatePR] = []
            batch_state: Dict[str, Any] = {}
            integrated_commit_shas: Dict[int, str] = {}
            isolate_unverified = (
                require_review_evidence
                and (os.environ.get("AIMBA_ISOLATE_UNVERIFIED_INTEGRATED") or "").strip().lower() in ("1", "true", "yes")
            )
            defer_ci_to_promotion = (
                require_review_evidence
                and (os.environ.get("AIMBA_DEFER_PHASE0_CI") or "").strip().lower() in ("1", "true", "yes")
            )
            partial_convergence_refs: List[str] = []
            if today_branch_exists:
                integration_base_sha, integrated_prs = audit_and_replay_integration_branch(
                    gh, repo, tmpdir, main_sha, today_branch, staging_branch, active_required,
                    timeout_per_pr=timeout_per_pr,
                    integration_sess_verifier=integration_sess_verifier,
                    ejected=ejected,
                    push_staging_fn=_push_staging_branch,
                    fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=_invoke_audit_integrated_commits,
                    emit_diagnostics_fn=_emit_integration_diagnostics,
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=eject_replay_failures,
                    resolve_pr_number_by_commit_sha_fn=lambda r, sha, run_fn, **kw: resolve_pr_number_by_commit_sha(
                        r, sha, run_fn,
                        rate_limit_query_fn=kw.pop("rate_limit_query_fn", lambda: json.loads(gh._run(["gh", "api", "rate_limit"]))),
                        **kw,
                    ),
                    wait_for_checks_fn=wait_for_required_checks, verify_review_evidence_fn=verify_review_evidence,
                    max_commits=effective_max_commits, batch_state=batch_state,
                    integrated_commit_shas_out=integrated_commit_shas, isolate_unverified=isolate_unverified,
                    defer_ci_to_promotion=defer_ci_to_promotion, has_candidate_prs=bool(eligible),
                    lock_file=lock_path, convergence_ref_out=partial_convergence_refs,
                )
            partial_batch = bool(batch_state.get("partial_batch"))
            prefix_truncated = bool(
                batch_state["prefix_truncated"] if "prefix_truncated" in batch_state else partial_batch
            )
            last_good_sha = integration_base_sha
            gh._run(["git", "checkout", "-B", staging_branch, last_good_sha], cwd=tmpdir)
            audit_ctx = IntegrationAuditContext(
                tmpdir, main_sha, integration_base_sha, staging_branch, active_required,
                tuple(integrated_prs), partial_batch, dict(integrated_commit_shas),
            )

            try:
                if batch_state.get("cap_starved"):
                    raise IntegrationAuditBlockedError([], message=f"Fail-Closed cap_starved: head atomic unit exceeds max_commits={effective_max_commits} ({len(batch_state.get('cap_deferred_commits') or ())} deferred commits)")
                defer_phase1b_kw = {"defer_ci_to_promotion": True, "rehearsal_base_sha": main_sha} if defer_ci_to_promotion else {}
                last_good_sha, surviving_prs = run_staging_integration_batches(
                    gh, tmpdir, [] if prefix_truncated else eligible, today_branch, last_good_sha, active_required,
                    batch_size=batch_size, timeout_per_pr=timeout_per_pr,
                    push_staging_fn=_push_staging_branch,
                    wait_for_checks_fn=wait_for_required_checks,
                    ejected=ejected, bisect_batch_fn=bisect_batch, backlog_ancestor_sha=main_sha,
                    **defer_phase1b_kw,
                )
                if not (integrated_prs or surviving_prs):
                    if (deferred_unverified := batch_state.get("deferred_unverified_commits")):
                        raise IntegrationAuditBlockedError(deferred_unverified)
                rehearsal_ctx = RehearsalContext(last_good_sha, tuple(surviving_prs))
                _mark_promotion_started = unlock_guard.mark_promotion_started
                phase2_meta: Dict[str, Any] = {}
                latest_today_ts = None
                if today_branch_exists:
                    try:
                        _ts_raw = gh._run(["git", "log", "-1", "--format=%ct", f"origin/{today_branch}"], cwd=tmpdir).strip()
                        if _ts_raw.isdigit():
                            latest_today_ts = int(_ts_raw)
                    except Exception:
                        latest_today_ts = None
                _remaining_elig = [p for p in eligible if p not in surviving_prs] if prefix_truncated else []
                _skipped_open = [{"number": n, "reason": r} for n, r in skipped]
                floor_decision = evaluate_batch_floor(
                    effective_max_commits=effective_max_commits,
                    effective_min_commits=effective_min_commits,
                    integrated_prs=integrated_prs,
                    surviving_prs=surviving_prs,
                    candidate_prs=eligible,
                    remaining_eligible_prs=_remaining_elig,
                    skipped_open_prs=_skipped_open,
                    open_pr_count_on_today_branch=len(_remaining_elig) + len(_skipped_open),
                    latest_commit_timestamp=latest_today_ts,
                    tail_drain_seconds=tail_drain_seconds,
                    cap_deferred=bool(batch_state.get("cap_deferred_commits")),
                    has_unscanned_commits=bool(batch_state.get("prefix_truncated")),
                    blocked_commits=batch_state.get("deferred_issue_bundle_commits") or (),
                    isolated_commits=batch_state.get("deferred_unverified_commits") or (),
                    ejected_commits=ejected,
                )
                print(
                    f"[release-train] event=batch_floor_decision reason={floor_decision.reason} "
                    f"allow={floor_decision.allow_promotion} net={floor_decision.net_effective_commits} "
                    f"min={floor_decision.effective_min_commits} max={floor_decision.effective_max_commits}",
                    file=sys.stderr, flush=True,
                )
                if not floor_decision.allow_promotion:
                    accepted, approval_decision, approval_diagnostics = [], None, []
                    impacted_module_owners, chief_owner, release_tag, promoted = [], None, None, False
                    promotion = type("_DeferredPromotion", (), {
                        "promoted": False, "release_tag": None,
                        "today_branch_converged": False, "issue_close_summary": {},
                    })()
                elif require_review_evidence:
                    preverified_sha = integration_base_sha if (integrated_prs and not defer_ci_to_promotion) else ""
                    aligned_conv_ref = partial_convergence_refs[0] if (partial_convergence_refs and partial_batch and not surviving_prs) else None
                    (
                        last_good_sha, accepted, approval_decision, approval_diagnostics,
                        impacted_module_owners, chief_owner, release_tag, promoted,
                    ) = run_decoupled_promotion_with_owner_gate(
                        gh, repo=repo, repo_dir=tmpdir, lock_path=lock_path, today_branch=today_branch,
                        staging_branch=staging_branch, tag_base=tag_base, main_sha=main_sha,
                        last_good_sha=last_good_sha, integrated_prs=integrated_prs, surviving_prs=surviving_prs,
                        active_required=active_required, timeout_per_pr=timeout_per_pr, batch_size=batch_size,
                        target_now=target_now, chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
                        session_db=session_db, ejected=ejected, push_staging_fn=_push_staging_branch,
                        skipped=skipped, partial_batch=partial_batch,
                        integrated_commit_shas=integrated_commit_shas,
                        preverified_ci_shas=(preverified_sha,) if preverified_sha else (),
                        convergence_ref_override=aligned_conv_ref, phase2_meta_out=phase2_meta,
                        wait_for_checks_fn=wait_for_required_checks, verify_review_evidence_fn=verify_review_evidence,
                        session_verifier=sess_verifier, verify_owner_session_fn=verify_owner_session_in_sqlite,
                        run_owner_approval_gate_fn=run_owner_approval_gate, on_promotion_started=_mark_promotion_started,
                        write_tx_checkpoint_fn=_write_tx_checkpoint, clear_tx_checkpoint_fn=_clear_tx_checkpoint,
                        run_phase2_promotion_fn=run_phase2_promotion, promote_fn=promote_approved_candidates,
                    )
                else:
                    (
                        last_good_sha, accepted, approval_decision,
                        approval_diagnostics, impacted_module_owners, chief_owner,
                    ) = run_owner_approval_gate(
                        gh, repo, tmpdir, main_sha, integration_base_sha, last_good_sha,
                        today_branch, staging_branch, integrated_prs, surviving_prs,
                        active_required, timeout_per_pr=timeout_per_pr,
                        chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
                        session_db=session_db, push_staging_fn=_push_staging_branch,
                        wait_for_checks_fn=wait_for_required_checks, ejected=ejected,
                        verify_owner_session_fn=verify_owner_session_in_sqlite, partial_batch=partial_batch,
                    )
                    release_tag, promoted = None, False
                if floor_decision.allow_promotion:
                    approval = ApprovalStageResult(
                        last_good_sha, tuple(accepted), approval_decision, tuple(approval_diagnostics),
                        tuple(impacted_module_owners), chief_owner, bool(promoted), release_tag,
                        today_branch_converged=(False if branch_sel.selection_status == "branch_missing" else bool(phase2_meta.get("today_branch_converged", False))),
                        issue_close_summary=dict(phase2_meta.get("issue_close_summary") or {}),
                    )
                    promotion = stage_promotion_and_rotation(
                        preflight, audit_ctx, approval,
                        on_promotion_started=unlock_guard.mark_promotion_started,
                        ejected=ejected, rt=_THIS_MODULE,
                    )
                    unlock_guard.promoted = promotion.promoted
            finally:
                staging_guard.close()

            if not promotion.promoted and preflight.today_branch_exists:
                if ejected:
                    from release_train_convergence import safe_collect_blocking_ancestors_for_summary
                    blocking_ancestors_payload, ejection_reasons_by_sha = safe_collect_blocking_ancestors_for_summary(
                        gh, repo, tmpdir, main_sha, today_branch, ejected, lambda sha: resolve_pr_number_by_commit_sha(repo, sha, gh._run, rate_limit_query_fn=lambda: json.loads(gh._run(["gh", "api", "rate_limit"]))),
                    )
                converge_diverged_today_branch(gh, tmpdir, today_branch, main_sha)
                # Normal unpromoted exit: propagate unlock failure loudly; exception unwind uses release_guard.
                unlock_guard.unlock_if_unpromoted(propagate_errors=True)

        promoted, release_tag = promotion.promoted, promotion.release_tag
        if not floor_decision.allow_promotion:
            run_state, is_blocked, blocking_reason = "waiting_for_batch_fill", True, floor_decision.reason
        else:
            run_state, is_blocked, blocking_reason = rts.classify_execute_outcome(
                promoted=promoted, main_sha=main_sha, last_good_sha=last_good_sha,
                approval_decision=approval_decision, ejected=ejected,
            )
        classify_retry_outcome = _load_classify_retry_outcome()
        retry_class, retry_after_seconds, blocker_kind = classify_retry_outcome(
            status=run_state,
            promoted=promoted,
            main_before=main_sha,
            main_after=last_good_sha if promoted else main_sha,
            partial_batch=partial_batch,
            ejected=ejected,
            blocking_reason=blocking_reason,
            has_tx_checkpoint=rts.tx_checkpoint_path_for_lock(lock_file).exists() if lock_file else False,
            wait_seconds=floor_decision.retry_after_seconds if not floor_decision.allow_promotion else None,
        )
        result = {
            "mode": "execute",
            "status": run_state,
            "blocked": is_blocked,
            "blocking_reason": blocking_reason,
            "retry_class": retry_class,
            "retry_after_seconds": retry_after_seconds,
            "blocker_kind": blocker_kind,
            "repo": repo,
            "today_branch": today_branch,
            "next_branch": next_branch,
            "branch_selection_status": branch_sel.selection_status,
            "carryover_from": branch_sel.carryover_from,
            "release_tag": release_tag,
            "main_before": main_sha,
            "main_after": last_good_sha if promoted else main_sha,
            "candidate_release_sha": last_good_sha,
            "promoted": promoted,
            "today_branch_converged": (False if branch_sel.selection_status == "branch_missing" else bool(getattr(promotion, "today_branch_converged", False))),
            "issue_close_summary": dict(getattr(promotion, "issue_close_summary", None) or {}),
            "max_commits": effective_max_commits,
            "min_commits": effective_min_commits,
            "batch_admission_reason": floor_decision.reason,
            "net_effective_commits": floor_decision.net_effective_commits,
            **({"batch_floor_diagnostics": floor_decision.blocker_summary} if floor_decision.blocker_summary else {}),
            "partial_batch": partial_batch,
            "impacted_module_owners": impacted_module_owners,
            "chief_owner": chief_owner,
            **ra.approval_decision_result_fields(approval_decision),
            "approval_diagnostics": approval_diagnostics,
            "accepted_prs": accepted,
            "ejected_prs": ejected,
            "blocking_ancestors": blocking_ancestors_payload,
            "ejection_reasons_by_sha": ejection_reasons_by_sha,
            "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
        }
        _train_status.mark_finished(
            state=run_state,
            phase="blocked" if is_blocked else "completed",
            target_sha=last_good_sha if promoted else main_sha,
            accepted_prs=accepted,
            ejected_prs=ejected,
            error=blocking_reason,
        )
        return result

def ensure_branch_locks(
    repo: str,
    *,
    now: Optional[datetime] = None,
    lock_file: Optional[str] = None,
    sync_active_branches: bool = True,
) -> Dict[str, Any]:
    """Declarative reconciler with shared flock mutex and Fail-Loud error reporting."""
    return _ensure_branch_locks_impl(
        repo,
        now=now,
        lock_file=lock_file,
        sync_active_branches=sync_active_branches,
        github_cli_cls=GitHubCLI,
        load_required_checks_fn=load_required_checks,
        daily_release_branches_fn=daily_release_branches,
        daily_release_tag_fn=daily_release_tag,
        should_keep_locked_fn=should_keep_release_branch_locked,
        sync_release_branch_fn=sync_release_branch_to_main,
        open_lock_file_fn=_open_lock_file, write_lock_metadata_fn=_write_lock_metadata,
        read_lock_hold_age_fn=_read_lock_hold_age, max_lock_hold_seconds=MAX_LOCK_HOLD_SECONDS,
        load_tx_checkpoint_fn=_load_tx_checkpoint, validate_checkpoint_fn=_validate_checkpoint_for_watchdog,
    )

def emergency_revert_tag(
    repo: str,
    tag: str,
    *,
    lock_file: str = DEFAULT_LOCK_FILE,
    timeout_seconds: int = 2700,
) -> Dict[str, Any]:
    """Forward-revert a released tag without rewriting main history."""
    return _emergency_revert_tag_impl(
        repo,
        tag,
        lock_file=lock_file,
        timeout_seconds=timeout_seconds,
        github_cli_cls=GitHubCLI,
        load_required_checks_fn=load_required_checks,
        wait_for_required_checks_fn=wait_for_required_checks,
    )

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run daily AIMBA release train (release/YYYY-MM-DD -> main)")
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--status-file", default=None, help="Optional public release train status JSON")
    parser.add_argument("--ensure-locks", action="store_true", help="Watchdog mode: enforce lock_branch=true on main and release/*")
    parser.add_argument("--release-date", type=_parse_release_date, default=None, metavar="YYYY-MM-DD", help="Explicit CST release day for safe catch-up (default: today)")
    parser.add_argument("--revert-tag", default=None, help="Emergency forward-revert a released tag (e.g. v2026.12.04) without rewriting main")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--circuit-breaker-path", default=None, help="Optional circuit breaker path override for single_pr_squash mode")
    parser.add_argument("--timeout-per-pr", type=int, default=None)
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--max-commits", type=int, default=None, help="Max commits per batch (0=unlimited; env AIMBA_MAX_COMMITS_PER_BATCH)")
    parser.add_argument("--min-commits", type=int, default=None, help="Min net effective commits per batch (0=disable; default=max-commits when >1; env AIMBA_MIN_COMMITS_PER_BATCH)")
    parser.add_argument("--allow-missing-review-evidence", action="store_true", help="Diagnostic/emergency opt-out from 2/2 AIMBA_REVIEW_EVIDENCE hard gate")
    parser.add_argument("--require-review-evidence", action="store_true", default=True, help="Enforce strict 3-session AIMBA_REVIEW_EVIDENCE hard gate (default: enabled)")
    parser.add_argument("--chatgpt-eval-cmd", default=None, help="Stateless command reading Owner prompt on stdin and printing ChatGPT response on stdout")
    parser.add_argument("--approval-issue", type=int, default=None, help="GitHub Issue number containing AIMBA_RELEASE_APPROVAL comments")
    parser.add_argument("--session-db", default=DEFAULT_SESSION_DB, help="Read-only path to so-mcp work-items.sqlite3 (mandatory in strict mode)")
    args = parser.parse_args(argv)
    if args.repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS: print(json.dumps({"error": f"forbidden repo: {args.repo}"}), file=sys.stderr); return 1
    if args.ensure_locks:
        raw_argv = sys.argv[1:] if argv is None else list(argv)
        prof = None if any(a == "--lock-file" or a.startswith("--lock-file=") for a in raw_argv) else resolve_optional_repo_profile(args.repo)
        lf = prof.state_isolation.lock_file if prof else args.lock_file
        print(json.dumps(ensure_branch_locks(args.repo, lock_file=lf), ensure_ascii=False, indent=2))
        return 0
    effective_timeout = args.timeout_per_pr
    if effective_timeout is None:
        raw_to = (os.environ.get("AIMBA_CI_TIMEOUT_SECONDS") or "").strip()
        effective_timeout = int(raw_to) if raw_to.isdigit() and int(raw_to) >= 60 else 2700
    if args.revert_tag:
        print(json.dumps(emergency_revert_tag(args.repo, args.revert_tag, lock_file=args.lock_file, timeout_seconds=effective_timeout), ensure_ascii=False, indent=2))
        return 0
    prof = resolve_optional_repo_profile(args.repo)
    if prof is not None and prof.enabled is not True:
        raise RuntimeError(f"repo profile disabled: {args.repo}")
    try:
        if prof is not None and prof.merge_strategy.mode == "single_pr_squash":
            from release_train_single_pr import run_single_pr_squash
            raw_argv = sys.argv[1:] if argv is None else list(argv)
            lf = args.lock_file if any(a == "--lock-file" or a.startswith("--lock-file=") for a in raw_argv) else prof.state_isolation.lock_file
            print(json.dumps(run_single_pr_squash(args.repo, dry_run=args.dry_run, lock_file=lf, circuit_breaker_path=args.circuit_breaker_path, session_db=args.session_db), ensure_ascii=False, indent=2))
            return 0
        effective_batch_size = resolve_promotion_batch_size(args.batch_size)
        check_github_rate_limit_budget(GitHubCLI(args.repo, dry_run=args.dry_run)._run)
        summary = run_release_train(
            args.repo, dry_run=args.dry_run, lock_file=args.lock_file,
            timeout_per_pr=effective_timeout, batch_size=effective_batch_size,
            require_review_evidence=not bool(args.allow_missing_review_evidence),
            chatgpt_eval_cmd=args.chatgpt_eval_cmd, approval_issue=args.approval_issue,
            session_db=args.session_db, status_file=args.status_file,
            release_date=args.release_date, max_commits=resolve_max_commits(args.max_commits), min_commits=args.min_commits,
        )
    except IntegrationAuditBlockedError as exc:
        classify_retry_outcome = _load_classify_retry_outcome()
        retry_class, retry_after_seconds, blocker_kind = classify_retry_outcome(
            status="blocked", promoted=False, error_type="IntegrationAuditBlockedError", blocking_reason=str(exc),
        )
        print(json.dumps({
            "mode": "execute", "repo": args.repo, "status": "blocked", "blocked": True,
            "promoted": False, "blocking_reason": str(exc), "unverified_commits": exc.unverified_commits,
            "retry_class": retry_class, "retry_after_seconds": retry_after_seconds, "blocker_kind": blocker_kind,
        }, ensure_ascii=False, indent=2))
        return BLOCKED_EXIT_CODE
    except CIQueueTimeoutError as exc:
        classify_retry_outcome = _load_classify_retry_outcome()
        retry_class, retry_after_seconds, blocker_kind = classify_retry_outcome(
            status="blocked", promoted=False, error_type="CIQueueTimeoutError", blocking_reason=str(exc),
        )
        print(json.dumps({
            "mode": "dry_run" if args.dry_run else "execute", "repo": args.repo, "status": "blocked",
            "blocked": True, "promoted": False, "error_type": "CIQueueTimeoutError",
            "blocking_reason": str(exc), "retry_class": retry_class,
            "retry_after_seconds": retry_after_seconds, "blocker_kind": blocker_kind,
        }, ensure_ascii=False, indent=2))
        return BLOCKED_EXIT_CODE
    except RateLimitExceededError as exc:
        classify_retry_outcome = _load_classify_retry_outcome()
        retry_class, retry_after_seconds, blocker_kind = classify_retry_outcome(
            status="blocked", promoted=False, error_type="RateLimitExceededError",
            blocking_reason=str(exc), wait_seconds=exc.wait_seconds,
        )
        print(json.dumps({
            "mode": "dry_run" if args.dry_run else "execute",
            "repo": args.repo,
            "status": "blocked",
            "blocked": True,
            "promoted": False,
            "error_type": "RateLimitExceededError",
            "blocking_reason": str(exc),
            "resource": exc.resource,
            "remaining": exc.remaining,
            "reset_epoch": exc.reset_epoch,
            "wait_seconds": exc.wait_seconds,
            "max_wait_seconds": exc.max_wait_seconds,
            "is_secondary": exc.is_secondary,
            "retry_class": retry_class,
            "retry_after_seconds": retry_after_seconds,
            "blocker_kind": blocker_kind,
        }, ensure_ascii=False, indent=2))
        return BLOCKED_EXIT_CODE
    except RunCancelledError as exc:
        print(json.dumps(format_cancelled_run_payload(args.repo, dry_run=args.dry_run, reason=str(exc)), ensure_ascii=False, indent=2))
        return CANCELLED_EXIT_CODE
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not args.dry_run and summary.get("blocked"):
        return BLOCKED_EXIT_CODE
    return 1 if not args.dry_run and _get_release_train_status().is_non_success_state(summary.get("status")) else 0

if __name__ == "__main__":
    raise SystemExit(main())
