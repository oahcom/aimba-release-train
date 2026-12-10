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

from gh_transient_retry import (
    check_github_rate_limit_budget, enrich_pr_via_rest, enrich_pr_with_rest_fallback,
    is_not_found_error, resolve_pr_number_by_commit_sha, run_git_clone_with_retry, run_with_transient_retry,
)
import release_approval as ra
from release_train_evidence import (
    DEFAULT_SESSION_DB,
    HEX_SHA_RE,
    REVIEW_EVIDENCE_RE,
    UUID_SESSION_RE,
    _GLOBAL_CONFLICT_RE,
    _HTML_TAG_RE,
    _LEADING_VERDICT_TOKEN_RE,
    _NARRATIVE_CONFLICT_RE,
    _NARRATIVE_SUMMARY_KV_LINE_RE,
    _PROMPT_EXPLICIT_OWNER_RE,
    _REVIEW_PROMPT_INTENT_RE,
    _STANDALONE_VERDICT_TOKENS,
    _VERDICT_JSON_RE,
    _VERDICT_KV_LINE_RE,
    _normalize_verdict_value,
    _owner_prompt_matches,
    _resolve_verified_raw_reply,
    _strip_markdown_code,
    find_verified_owner_session_in_sqlite,
    make_sqlite_session_verifier,
    parse_strict_final_verdict,
    verify_owner_session_in_sqlite,
    verify_review_evidence,
)
from release_train_check_runs import fetch_check_runs
from release_train_drift_gate import run_startup_drift_gate
from release_train_github import GitHubCLI, wait_for_required_checks
from release_train_integration import (
    _invoke_audit_integrated_commits,
    audit_integrated_commits,
    build_integration_protection_payload,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    eject_replay_failures,
    fetch_release_branch,
    initialize_staging_branch,
    retarget_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)
from release_train_locking import (
    DEFAULT_LOCK_FILE, MAX_LOCK_HOLD_SECONDS, _acquire_flock_with_retry, _clear_tx_checkpoint,
    _emergency_revert_tag_impl, _ensure_branch_locks_impl, _may_unlock_unpromoted_release,
    _validate_checkpoint_for_watchdog, _load_tx_checkpoint, _open_lock_file, _read_lock_hold_age,
    _tx_checkpoint_path, _write_lock_metadata, _write_tx_checkpoint,
    execute_phase2_promotion_with_toctou, recover_phase2_checkpoint,
)
from release_train_orchestration import (
    ReleaseGuardState,
    TrainRunContext,
    build_dry_run_summary,
    build_execute_result,
    cleanup_staging_branch,
    clone_main_for_staging,
    resolve_integration_session_verifier,
    resolve_review_session_verifier,
    run_owner_gate_and_promotion,
    unlock_today_branch_if_unpromoted,
)
from release_train_owner_gate import (
    delete_staging_with_lease, push_staging_with_lease,
    run_owner_approval_gate, run_staging_integration_batches,
)
from release_train_phase2 import BranchSelection, resolve_target_release_branch, run_phase2_promotion
from release_train_promotion_entry import promote_approved_candidates, run_decoupled_promotion_with_owner_gate
from chatgpt_eval_dispatch import _resolve_baseline_digest_path, _verify_baseline_digest
from release_train_selection import (
    BLOCKING_LABELS, CST, CandidatePR, EJECTED_LABEL, READY_LABEL, REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID,
    _emit_integration_diagnostics_impl, audit_and_replay_integration_branch, bisect_batch,
    daily_release_branches, daily_release_tag, evaluate_checks, format_release_notes,
    load_required_checks, resolve_max_commits, select_eligible_prs,
)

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


def _audit_integration_stage(
    gh: Any,
    ctx: TrainRunContext,
    tmpdir: str,
    main_sha: str,
    staging_branch: str,
    active_required: Sequence[str],
    *,
    timeout_per_pr: int,
    integration_sess_verifier: Optional[Callable[[str, str], Tuple[bool, str]]],
    ejected: List[Dict[str, Any]],
    push_staging_fn: Callable[[], None],
    max_commits: int = 0,
    batch_state: Optional[Dict[str, Any]] = None,
    integrated_commit_shas_out: Optional[Dict[int, str]] = None,
) -> Tuple[str, List[CandidatePR]]:
    if not ctx.today_branch_exists:
        return main_sha, []
    return audit_and_replay_integration_branch(
        gh, ctx.repo, tmpdir, main_sha, ctx.today_branch, staging_branch, active_required,
        timeout_per_pr=timeout_per_pr,
        integration_sess_verifier=integration_sess_verifier,
        ejected=ejected,
        push_staging_fn=push_staging_fn,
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
        wait_for_checks_fn=wait_for_required_checks,
        verify_review_evidence_fn=verify_review_evidence,
        max_commits=max_commits,
        batch_state=batch_state,
        integrated_commit_shas_out=integrated_commit_shas_out,
    )


def _execute_staging_and_promotion(
    gh: Any,
    ctx: TrainRunContext,
    guard_state: ReleaseGuardState,
    eligible: Sequence[CandidatePR],
    skipped: Sequence[Tuple[int, str]],
    *,
    integration_sess_verifier: Optional[Callable[[str, str], Tuple[bool, str]]],
    sess_verifier: Any,
    require_review_evidence: bool,
    target_now: datetime,
    timeout_per_pr: int,
    batch_size: int,
    effective_max_commits: int = 0,
    chatgpt_eval_cmd: Optional[str],
    approval_issue: Optional[int],
    session_db: Optional[str],
    train_status: Any,
) -> Dict[str, Any]:
    gh.set_branch_lock("main", True)
    accepted: List[int] = []
    ejected: List[Dict[str, Any]] = []
    release_tag: Optional[str] = None
    with tempfile.TemporaryDirectory(prefix="aimba-release-train-") as tmpdir, contextlib.ExitStack() as staging_guard:
        active_required, main_sha = clone_main_for_staging(
            gh, ctx.repo, tmpdir, load_required_checks_fn=load_required_checks
        )
        guard_state.active_required_for_unlock = active_required
        staging_branch = ctx.today_branch.replace("release/", "release-staging/", 1)
        staging_state: Dict[str, Any] = {"pushed": False, "lease_sha": None}

        def _push_staging_branch() -> None:
            staging_state["lease_sha"] = push_staging_with_lease(
                gh, tmpdir, staging_branch, staging_state["lease_sha"]
            )
            staging_state["pushed"] = True

        staging_guard.callback(
            lambda: cleanup_staging_branch(
                gh, tmpdir, staging_branch, staging_state["pushed"],
                staging_lease_sha=staging_state["lease_sha"],
                delete_staging_fn=delete_staging_with_lease,
            )
        )
        batch_state: Dict[str, Any] = {}
        integrated_commit_shas: Dict[int, str] = {}
        integration_base_sha, integrated_prs = _audit_integration_stage(
            gh, ctx, tmpdir, main_sha, staging_branch, active_required,
            timeout_per_pr=timeout_per_pr, integration_sess_verifier=integration_sess_verifier,
            ejected=ejected, push_staging_fn=_push_staging_branch,
            max_commits=effective_max_commits, batch_state=batch_state,
            integrated_commit_shas_out=integrated_commit_shas,
        )
        partial_batch = bool(batch_state.get("partial_batch"))
        last_good_sha = integration_base_sha
        gh._run(["git", "checkout", "-B", staging_branch, last_good_sha], cwd=tmpdir)
        approval_decision: Optional[ra.ApprovalGateDecision] = None
        approval_diagnostics: List[Dict[str, Any]] = []
        impacted_module_owners: List[str] = []
        chief_owner = "A"
        try:
            last_good_sha, surviving_prs = run_staging_integration_batches(
                gh, tmpdir, [] if partial_batch else eligible, ctx.today_branch, last_good_sha, active_required,
                batch_size=batch_size, timeout_per_pr=timeout_per_pr,
                push_staging_fn=_push_staging_branch, wait_for_checks_fn=wait_for_required_checks,
                ejected=ejected, bisect_batch_fn=bisect_batch,
            )
            (
                last_good_sha, accepted, approval_decision, approval_diagnostics,
                impacted_module_owners, chief_owner, release_tag,
            ) = run_owner_gate_and_promotion(
                gh, ctx, guard_state, tmpdir,
                main_sha=main_sha, integration_base_sha=integration_base_sha,
                last_good_sha=last_good_sha, staging_branch=staging_branch,
                integrated_prs=integrated_prs, surviving_prs=surviving_prs,
                active_required=active_required, timeout_per_pr=timeout_per_pr,
                batch_size=batch_size, target_now=target_now,
                chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
                session_db=session_db, ejected=ejected, skipped=skipped,
                partial_batch=partial_batch, integrated_commit_shas=integrated_commit_shas,
                require_review_evidence=require_review_evidence, sess_verifier=sess_verifier,
                push_staging_fn=_push_staging_branch,
                wait_for_checks_fn=wait_for_required_checks,
                verify_review_evidence_fn=verify_review_evidence,
                verify_owner_session_fn=verify_owner_session_in_sqlite,
                run_owner_approval_gate_fn=run_owner_approval_gate,
                run_decoupled_promotion_fn=run_decoupled_promotion_with_owner_gate,
                promote_fn=promote_approved_candidates,
                execute_phase2_fn=execute_phase2_promotion_with_toctou,
                format_release_notes_fn=format_release_notes,
                run_phase2_promotion_fn=run_phase2_promotion,
                retarget_open_prs_fn=retarget_open_prs,
                write_tx_checkpoint_fn=_write_tx_checkpoint,
                clear_tx_checkpoint_fn=_clear_tx_checkpoint,
            )
        finally:
            staging_guard.close()

        if not guard_state.promoted and ctx.today_branch_exists:
            unlock_today_branch_if_unpromoted(
                gh, ctx, guard_state, propagate_errors=True,
                tx_checkpoint_path_fn=_tx_checkpoint_path,
                may_unlock_fn=_may_unlock_unpromoted_release,
                load_required_checks_fn=load_required_checks,
            )

    result = build_execute_result(
        ctx, main_sha=main_sha, last_good_sha=last_good_sha, promoted=guard_state.promoted,
        release_tag=release_tag, impacted_module_owners=impacted_module_owners, chief_owner=chief_owner,
        max_commits=effective_max_commits, partial_batch=partial_batch,
        approval_decision=approval_decision, approval_diagnostics=approval_diagnostics,
        accepted=accepted, ejected=ejected, skipped=skipped,
    )
    train_status.mark_finished(
        state="promoted" if guard_state.promoted else "idle",
        phase="completed",
        target_sha=last_good_sha if guard_state.promoted else main_sha,
        accepted_prs=accepted,
        ejected_prs=ejected,
    )
    return result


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
) -> Dict[str, Any]:
    if release_date is not None and release_date > datetime.now(CST).date():
        raise ValueError("release_date cannot be in the future (CST)")
    effective_max_commits = resolve_max_commits(max_commits)
    rts = _get_release_train_status()
    lock_path = Path(lock_file)
    lock_fd = _open_lock_file(lock_path)
    with (
        os.fdopen(lock_fd, "r+", encoding="utf-8") as lf,
        rts.train_status_scope(lock_file, dry_run=dry_run, status_file=status_file) as _train_status,
        contextlib.ExitStack() as release_guard,
    ):
        _acquire_flock_with_retry(lf.fileno(), lock_file=lock_file, timeout_seconds=30.0)
        _write_lock_metadata(lf.fileno())

        gh = GitHubCLI(repo, dry_run=dry_run)
        sess_verifier = resolve_review_session_verifier(
            repo, session_db, require_review_evidence=require_review_evidence,
            dry_run=dry_run, chatgpt_eval_cmd=chatgpt_eval_cmd,
            approval_issue=approval_issue, make_verifier_fn=make_sqlite_session_verifier,
        )
        if not dry_run and chatgpt_eval_cmd:
            digest_env = dict(os.environ)
            digest_rc = _verify_baseline_digest(digest_env, require_expected_sha=False)
            if digest_rc != 0:
                raise RuntimeError(
                    f"Fail-Closed preflight: baseline_digest contract check failed "
                    f"(exit_code={digest_rc}, path={_resolve_baseline_digest_path(digest_env)})"
                )
        branch_sel = resolve_target_release_branch(
            gh, release_date=release_date, now=datetime.now(CST),
            daily_release_branches_fn=daily_release_branches,
        )
        target_date = branch_sel.target_date
        target_now = datetime.combine(target_date, datetime.min.time(), tzinfo=CST)
        today_branch, next_branch = branch_sel.today_branch, branch_sel.next_branch
        _train_status.mark_running(today_branch=today_branch, next_branch=next_branch)
        tag_base = daily_release_tag(target_now)
        today_branch_exists = branch_sel.today_branch_exists
        ctx = TrainRunContext(
            repo=repo, dry_run=dry_run, lock_path=lock_path, target_date=target_date,
            today_branch=today_branch, next_branch=next_branch, tag_base=tag_base,
            today_branch_exists=today_branch_exists,
            branch_selection_status=branch_sel.selection_status,
            carryover_from=branch_sel.carryover_from,
        )
        guard_state = ReleaseGuardState()
        integration_sess_verifier = sess_verifier
        if today_branch_exists:
            integration_sess_verifier = resolve_integration_session_verifier(
                repo, session_db, make_verifier_fn=make_sqlite_session_verifier
            )
            if not dry_run:
                guard_state.active_required_for_unlock = load_required_checks()
                release_guard.callback(
                    lambda: unlock_today_branch_if_unpromoted(
                        gh, ctx, guard_state, propagate_errors=False,
                        tx_checkpoint_path_fn=_tx_checkpoint_path,
                        may_unlock_fn=_may_unlock_unpromoted_release,
                        load_required_checks_fn=load_required_checks,
                    )
                )
                gh.reconcile_integration_release_protection(today_branch, guard_state.active_required_for_unlock, locked=True)

        prs = gh.list_ready_prs(today_branch=today_branch if today_branch_exists else None)
        eligible, skipped = select_eligible_prs(prs, require_review_evidence=require_review_evidence, session_verifier=sess_verifier)
        if dry_run:
            return build_dry_run_summary(
                ctx, eligible, skipped, batch_size=batch_size,
                max_commits=effective_max_commits,
                require_review_evidence=require_review_evidence,
                sess_verifier=sess_verifier, verify_review_evidence_fn=verify_review_evidence,
            )

        run_startup_drift_gate(chatgpt_eval_cmd=chatgpt_eval_cmd)
        pending_tx = _load_tx_checkpoint(lock_path)
        if pending_tx is not None:
            guard_state.promotion_started = True
            return recover_phase2_checkpoint(
                gh, repo, pending_tx, lock_path, _train_status,
                load_required_checks_fn=load_required_checks,
                run_phase2_promotion_fn=run_phase2_promotion, retarget_open_prs_fn=retarget_open_prs,
                write_tx_checkpoint_fn=_write_tx_checkpoint, clear_tx_checkpoint_fn=_clear_tx_checkpoint,
            )

        return _execute_staging_and_promotion(
            gh, ctx, guard_state, eligible, skipped,
            integration_sess_verifier=integration_sess_verifier,
            sess_verifier=sess_verifier,
            require_review_evidence=require_review_evidence,
            target_now=target_now,
            timeout_per_pr=timeout_per_pr, batch_size=batch_size,
            effective_max_commits=effective_max_commits,
            chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
            session_db=session_db, train_status=_train_status,
        )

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
    parser.add_argument("--preflight", action="store_true", help="Read-only release train and PR boarding preflight")
    parser.add_argument("--pr", type=int, default=None, help="PR number to inspect during preflight")
    parser.add_argument("--status-file", default=None, help="Optional public release train status JSON")
    parser.add_argument("--ensure-locks", action="store_true", help="Watchdog mode: enforce lock_branch=true on main and release/*")
    parser.add_argument(
        "--release-date", type=_parse_release_date, default=None, metavar="YYYY-MM-DD",
        help="Explicit CST release day for safe catch-up (default: today)",
    )
    parser.add_argument("--revert-tag", default=None, help="Emergency forward-revert a released tag (e.g. v2026.12.04) without rewriting main")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--timeout-per-pr", type=int, default=2700)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--max-commits", type=int, default=None, help="Max commits per batch (0=unlimited; env AIMBA_MAX_COMMITS_PER_BATCH)")
    parser.add_argument("--allow-missing-review-evidence", action="store_true", help="Diagnostic/emergency opt-out from 2/2 AIMBA_REVIEW_EVIDENCE hard gate")
    parser.add_argument("--require-review-evidence", action="store_true", default=True, help="Enforce strict 3-session AIMBA_REVIEW_EVIDENCE hard gate (default: enabled)")
    parser.add_argument("--chatgpt-eval-cmd", default=None, help="Stateless command reading Owner prompt on stdin and printing ChatGPT response on stdout")
    parser.add_argument("--approval-issue", type=int, default=None, help="GitHub Issue number containing AIMBA_RELEASE_APPROVAL comments")
    parser.add_argument("--session-db", default=DEFAULT_SESSION_DB, help="Read-only path to so-mcp work-items.sqlite3 (mandatory in strict mode)")
    args = parser.parse_args(argv)
    if args.preflight:
        rts = _get_release_train_status()
        try:
            result = rts.run_preflight(
                args.repo, pr_number=args.pr,
                lock_file=args.lock_file, status_file=args.status_file,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return int(args.pr is not None and not result.get("eligible", False))
        except Exception as exc:
            print(json.dumps(
                {"error": rts._safe_error(str(exc))},
                ensure_ascii=False,
                indent=2,
            ))
            return 1
    if args.ensure_locks:
        print(json.dumps(ensure_branch_locks(args.repo, lock_file=args.lock_file), ensure_ascii=False, indent=2))
        return 0
    if args.revert_tag:
        print(json.dumps(emergency_revert_tag(args.repo, args.revert_tag, lock_file=args.lock_file, timeout_seconds=args.timeout_per_pr), ensure_ascii=False, indent=2))
        return 0
    check_github_rate_limit_budget(GitHubCLI(args.repo, dry_run=args.dry_run)._run)
    summary = run_release_train(
        args.repo,
        dry_run=args.dry_run,
        lock_file=args.lock_file,
        timeout_per_pr=args.timeout_per_pr,
        batch_size=args.batch_size,
        require_review_evidence=not bool(args.allow_missing_review_evidence),
        chatgpt_eval_cmd=args.chatgpt_eval_cmd,
        approval_issue=args.approval_issue,
        session_db=args.session_db,
        status_file=args.status_file,
        release_date=args.release_date,
        max_commits=resolve_max_commits(args.max_commits),
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
