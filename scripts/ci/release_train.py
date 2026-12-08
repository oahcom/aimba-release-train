#!/usr/bin/env python3
"""Daily 22:00 CST Release Train for oahcom/AiMemoryBrainArchitecture.

Closes #2691 (vYYYY.MM.DD Tag + GitHub Release notes + main lock),
#2697 (machine-verifiable 2/2 independent review evidence), and
#2698 (batch speculative merge + automatic bisect on batch failure).
"""
from __future__ import annotations

import argparse, contextlib, fcntl, inspect, json, os, subprocess, sys, tempfile, time  # noqa: F401
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path: sys.path.insert(0, _CI_DIR)

# Singleton module guard: keep `release_train` and `scripts.ci.release_train` aliased
# to the exact same module object so monkeypatches and lazy imports never split state.
_THIS_MODULE = sys.modules[__name__]
if __name__ in ("scripts.ci.release_train", "__main__"):
    sys.modules.setdefault("release_train", _THIS_MODULE)
if __name__ in ("release_train", "__main__"):
    sys.modules.setdefault("scripts.ci.release_train", _THIS_MODULE)

from gh_transient_retry import check_github_rate_limit_budget, resolve_pr_number_by_commit_sha
import release_approval as ra
from release_train_evidence import (
    DEFAULT_SESSION_DB, REVIEW_EVIDENCE_RE, _resolve_verified_raw_reply, _strip_markdown_code,
    make_sqlite_session_verifier, parse_strict_final_verdict, verify_owner_session_in_sqlite, verify_review_evidence,
)
from release_train_github import GitHubCLI, wait_for_required_checks
from release_train_integration import (
    audit_integrated_commits, diagnose_nonstandard_pr_bases, diagnose_superseded_integrations, eject_replay_failures,
    fetch_release_branch, initialize_staging_branch, retarget_open_prs, should_keep_release_branch_locked,
    sync_release_branch_to_main,
)
from release_train_locking import (
    DEFAULT_LOCK_FILE, _acquire_flock_with_retry, _clear_tx_checkpoint, _emergency_revert_tag_impl,
    _ensure_branch_locks_impl, _load_tx_checkpoint, _open_lock_file, _read_lock_hold_age,
    _tx_checkpoint_path as _locking_tx_checkpoint_path, _write_lock_metadata, _write_tx_checkpoint, execute_phase2_promotion_with_toctou,
    recover_phase2_checkpoint,
)
from release_train_owner_gate import run_owner_approval_gate, run_staging_integration_batches
from release_train_phase2 import run_phase2_promotion
_tx_checkpoint_path = _locking_tx_checkpoint_path

from release_train_selection import (
    _invoke_audit_integrated_commits, BLOCKING_LABELS, CandidatePR, EJECTED_LABEL, READY_LABEL,
    REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID, _emit_integration_diagnostics_impl, audit_and_replay_integration_branch,
    bisect_batch, daily_release_branches, daily_release_tag, evaluate_checks,
    format_release_notes, load_required_checks, select_eligible_prs,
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
    gh: Any, verified_integrated: Sequence[Dict[str, Any]], today_branch: str,
    *, repo_dir: Optional[str] = None, target_ref: Optional[str] = None,
    fetch_commit: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Emit best-effort, read-only diagnostics without changing release eligibility."""
    return _emit_integration_diagnostics_impl(
        gh, verified_integrated, today_branch,
        diagnose_superseded_fn=diagnose_superseded_integrations,
        diagnose_nonstandard_fn=diagnose_nonstandard_pr_bases,
        repo_dir=repo_dir, target_ref=target_ref, fetch_commit=fetch_commit,
    )

def _resolve_pr_number_by_commit_sha(
    repo: str, commit_sha: str, run_fn: Callable[..., str], *, use_cache: bool = True,
) -> Optional[int]:
    """Resolve commit provenance with the shared rate-limit budget probe."""
    return resolve_pr_number_by_commit_sha(
        repo, commit_sha, run_fn, use_cache=use_cache,
        rate_limit_query_fn=lambda: json.loads(run_fn(["gh", "api", "rate_limit"])),
    )

def _init_session_verifier(
    repo: str, *, require_review_evidence: bool, dry_run: bool,
    chatgpt_eval_cmd: Optional[str], approval_issue: Optional[int], session_db: Optional[str],
) -> Any:
    if require_review_evidence:
        if not session_db or not str(session_db).strip():
            raise RuntimeError("Strict release mode requires --session-db (Fail-Closed: cannot skip SQLite provenance verification)")
        db_p = Path(session_db)
        if not db_p.is_file():
            raise RuntimeError(f"Strict release mode session provenance DB missing at {db_p} (Fail-Closed)")
        return make_sqlite_session_verifier(db_p, repo=repo)
    if not dry_run and (chatgpt_eval_cmd or approval_issue is not None):
        if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
            raise RuntimeError("Owner approval gate requires a readable --session-db for SQLite provenance (Fail-Closed)")
    return make_sqlite_session_verifier(Path(session_db), repo=repo) if (session_db and Path(session_db).is_file()) else None

def _build_dry_run_summary(
    repo: str, today_branch: str, next_branch: str, tag_base: str, batch_size: int,
    require_review_evidence: bool, eligible: Sequence[CandidatePR],
    skipped: Sequence[tuple[int, str]], sess_verifier: Any,
) -> Dict[str, Any]:
    advisory_warnings: List[Dict[str, Any]] = []
    for p in eligible:
        ok_rev, rev_reason = verify_review_evidence(p.comments, p.head_sha, session_verifier=sess_verifier, pr_number=p.number, repo=repo)
        if not ok_rev:
            advisory_warnings.append({"number": p.number, "warning": rev_reason})
    return {
        "mode": "dry_run", "repo": repo, "today_branch": today_branch, "next_branch": next_branch,
        "tag": tag_base, "batch_size": batch_size, "require_review_evidence": require_review_evidence,
        "scanned_bases": ["main", today_branch],
        "eligible_prs": [{"number": p.number, "base": p.base_branch, "title": p.title} for p in eligible],
        "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
        "review_evidence_warnings": advisory_warnings,
    }

def _clone_release_workspace(gh: Any, repo: str, tmpdir: str) -> tuple[str, Sequence[str]]:
    repo_url = f"https://github.com/{repo}.git"
    ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
    clone_args = ["clone", "--no-tags", "--single-branch", "--branch", "main"]
    if ref_repo and Path(ref_repo).exists():
        clone_args.extend(["--reference-if-able", ref_repo])
    gh._git_remote([*clone_args, repo_url, tmpdir])
    gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
    gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
    active_required = load_required_checks(Path(tmpdir))
    gh.reconcile_main_protection(active_required, locked=True)
    main_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
    return main_sha, active_required

def _execute_release_workspace(
    gh: Any, repo: str, lock_path: Path, *, today_branch: str, next_branch: str, tag_base: str,
    today_branch_exists: bool, eligible: Sequence[CandidatePR], skipped: Sequence[tuple[int, str]],
    timeout_per_pr: int, batch_size: int, chatgpt_eval_cmd: Optional[str], approval_issue: Optional[int],
    session_db: Optional[str], integration_sess_verifier: Any,
    on_active_required: Callable[[Sequence[str]], None], on_promotion_started: Callable[[], None],
    on_promoted: Callable[[], None], unlock_today_branch: Callable[..., None],
) -> Dict[str, Any]:
    accepted: List[int] = []
    ejected: List[Dict[str, Any]] = []
    release_tag: Optional[str] = None
    promoted = False
    approval_decision: Optional[ra.ApprovalGateDecision] = None
    approval_diagnostics: List[Dict[str, Any]] = []
    impacted_module_owners: List[str] = []
    chief_owner = "A"

    with tempfile.TemporaryDirectory(prefix="aimba-release-train-") as tmpdir, contextlib.ExitStack() as staging_guard:
        main_sha, active_required = _clone_release_workspace(gh, repo, tmpdir)
        on_active_required(active_required)
        integration_base_sha = main_sha
        staging_branch = today_branch.replace("release/", "release-staging/", 1)
        staging_pushed = False

        def _push_staging_branch() -> None:
            nonlocal staging_pushed
            gh._git_remote(["push", "--force", "origin", f"{staging_branch}:refs/heads/{staging_branch}"], cwd=tmpdir)
            staging_pushed = True

        def _cleanup_staging_branch() -> None:
            if not staging_pushed:
                return
            try:
                gh._git_remote(["push", "origin", f":refs/heads/{staging_branch}"], cwd=tmpdir, timeout=30)
            except Exception as exc:
                print(f"WARNING: failed to delete staging branch {staging_branch}: {type(exc).__name__}: {exc}", file=sys.stderr)

        staging_guard.callback(_cleanup_staging_branch)
        integrated_prs: List[CandidatePR] = []
        if today_branch_exists:
            integration_base_sha, integrated_prs = audit_and_replay_integration_branch(
                gh, repo, tmpdir, main_sha, today_branch, staging_branch, active_required,
                timeout_per_pr=timeout_per_pr, integration_sess_verifier=integration_sess_verifier,
                ejected=ejected, push_staging_fn=_push_staging_branch, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits, emit_diagnostics_fn=_emit_integration_diagnostics,
                initialize_staging_branch_fn=initialize_staging_branch, eject_replay_failures_fn=eject_replay_failures,
                resolve_pr_number_by_commit_sha_fn=_resolve_pr_number_by_commit_sha,
                wait_for_checks_fn=wait_for_required_checks, verify_review_evidence_fn=verify_review_evidence,
            )
        last_good_sha = integration_base_sha
        gh._run(["git", "checkout", "-B", staging_branch, last_good_sha], cwd=tmpdir)

        try:
            last_good_sha, surviving_prs = run_staging_integration_batches(
                gh, tmpdir, eligible, today_branch, last_good_sha, active_required,
                batch_size=batch_size, timeout_per_pr=timeout_per_pr,
                push_staging_fn=_push_staging_branch,
                wait_for_checks_fn=wait_for_required_checks,
                ejected=ejected, bisect_batch_fn=bisect_batch,
            )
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
                verify_owner_session_fn=verify_owner_session_in_sqlite,
            )
            if approval_decision is not None and approval_decision.approved and last_good_sha != main_sha:
                release_tag = execute_phase2_promotion_with_toctou(
                    gh, repo, tmpdir, lock_path,
                    tag_base=tag_base, today_branch=today_branch, next_branch=next_branch,
                    main_sha=main_sha, last_good_sha=last_good_sha,
                    accepted=accepted, ejected=ejected, skipped=skipped,
                    approval_decision=approval_decision, active_required=active_required,
                    on_promotion_started=on_promotion_started,
                    format_release_notes_fn=format_release_notes,
                    run_phase2_promotion_fn=run_phase2_promotion,
                    retarget_open_prs_fn=retarget_open_prs,
                )
                promoted = True
                on_promoted()
        finally:
            staging_guard.close()

        if not promoted and today_branch_exists:
            unlock_today_branch(propagate_errors=True)

    return {
        "mode": "execute", "repo": repo, "today_branch": today_branch, "next_branch": next_branch,
        "release_tag": release_tag, "main_before": main_sha,
        "main_after": last_good_sha if promoted else main_sha,
        "candidate_release_sha": last_good_sha, "promoted": promoted,
        "impacted_module_owners": impacted_module_owners, "chief_owner": chief_owner,
        "approval_status": approval_decision.reason if approval_decision else "no_changes",
        "approval_diagnostics": approval_diagnostics, "accepted_prs": accepted,
        "ejected_prs": ejected, "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
    }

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
) -> Dict[str, Any]:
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

        today_branch, next_branch = daily_release_branches()
        _train_status.mark_running(today_branch=today_branch, next_branch=next_branch)
        tag_base = daily_release_tag()
        gh = GitHubCLI(repo, dry_run=dry_run)
        sess_verifier = _init_session_verifier(
            repo, require_review_evidence=require_review_evidence, dry_run=dry_run,
            chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue, session_db=session_db,
        )
        today_branch_exists = gh.branch_exists(today_branch)
        integration_sess_verifier = sess_verifier
        state = {"promoted": False, "promotion_started": False, "unlocked": False, "required": None}

        def _unlock_today_branch_if_unpromoted(*, propagate_errors: bool = False) -> None:
            if state["unlocked"] or state["promoted"] or state["promotion_started"] or dry_run:
                return
            if _locking_tx_checkpoint_path(lock_path).exists():
                return
            try:
                if not gh.tag_exists(tag_base):
                    unlock_required = state["required"] if state["required"] is not None else load_required_checks()
                    gh.reconcile_integration_release_protection(today_branch, unlock_required, locked=False)
                state["unlocked"] = True
            except Exception as unlock_exc:
                print(f"CRITICAL: failed to unlock {today_branch} during cleanup: {unlock_exc}", file=sys.stderr)
                if propagate_errors:
                    state["unlocked"] = True
                    raise

        if today_branch_exists:
            if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
                raise RuntimeError("Auditing pre-integrated release commits requires --session-db; the strict 2/2 evidence gate cannot be bypassed")
            integration_sess_verifier = make_sqlite_session_verifier(Path(session_db), repo=repo)
            if not dry_run:
                state["required"] = load_required_checks()
                release_guard.callback(_unlock_today_branch_if_unpromoted)
                gh.reconcile_integration_release_protection(today_branch, state["required"], locked=True)

        prs = gh.list_ready_prs(today_branch=today_branch if today_branch_exists else None)
        eligible, skipped = select_eligible_prs(prs, require_review_evidence=require_review_evidence, session_verifier=sess_verifier)
        if dry_run:
            return _build_dry_run_summary(
                repo, today_branch, next_branch, tag_base, batch_size,
                require_review_evidence, eligible, skipped, sess_verifier,
            )

        pending_tx = _load_tx_checkpoint(lock_path)
        if pending_tx is not None:
            state["promotion_started"] = True
            return recover_phase2_checkpoint(
                gh, repo, pending_tx, lock_path, _train_status,
                load_required_checks_fn=load_required_checks,
                run_phase2_promotion_fn=run_phase2_promotion,
                retarget_open_prs_fn=retarget_open_prs,
            )

        gh.set_branch_lock("main", True)
        result = _execute_release_workspace(
            gh, repo, lock_path,
            today_branch=today_branch, next_branch=next_branch, tag_base=tag_base,
            today_branch_exists=today_branch_exists, eligible=eligible, skipped=skipped,
            timeout_per_pr=timeout_per_pr, batch_size=batch_size,
            chatgpt_eval_cmd=chatgpt_eval_cmd, approval_issue=approval_issue,
            session_db=session_db, integration_sess_verifier=integration_sess_verifier,
            on_active_required=lambda req: state.__setitem__("required", req),
            on_promotion_started=lambda: state.__setitem__("promotion_started", True),
            on_promoted=lambda: state.__setitem__("promoted", True),
            unlock_today_branch=_unlock_today_branch_if_unpromoted,
        )
        _train_status.mark_finished(
            state="promoted" if result["promoted"] else "idle",
            phase="completed",
            target_sha=result["main_after"],
            accepted_prs=result["accepted_prs"],
            ejected_prs=result["ejected_prs"],
        )
        return result

def ensure_branch_locks(
    repo: str, *, now: Optional[datetime] = None, lock_file: Optional[str] = None, sync_active_branches: bool = True,
) -> Dict[str, Any]:
    """Declarative reconciler with shared flock mutex and Fail-Loud error reporting."""
    return _ensure_branch_locks_impl(
        repo, now=now, lock_file=lock_file, sync_active_branches=sync_active_branches,
        github_cli_cls=GitHubCLI, load_required_checks_fn=load_required_checks,
        daily_release_branches_fn=daily_release_branches, daily_release_tag_fn=daily_release_tag,
        should_keep_locked_fn=should_keep_release_branch_locked,
        sync_release_branch_fn=sync_release_branch_to_main,
    )

def emergency_revert_tag(
    repo: str, tag: str, *, lock_file: str = DEFAULT_LOCK_FILE, timeout_seconds: int = 2700,
) -> Dict[str, Any]:
    """Forward-revert a released tag without rewriting main history."""
    return _emergency_revert_tag_impl(
        repo, tag, lock_file=lock_file, timeout_seconds=timeout_seconds,
        github_cli_cls=GitHubCLI, load_required_checks_fn=load_required_checks,
        wait_for_required_checks_fn=wait_for_required_checks,
        acquire_flock_fn=_acquire_flock_with_retry,
    )

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run daily AIMBA release train (release/YYYY-MM-DD -> main)")
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--preflight", action="store_true", help="Read-only release train and PR boarding preflight")
    parser.add_argument("--pr", type=int, default=None, help="PR number to inspect during preflight")
    parser.add_argument("--status-file", default=None, help="Optional public release train status JSON")
    parser.add_argument("--ensure-locks", action="store_true", help="Watchdog mode: enforce lock_branch=true on main and release/*")
    parser.add_argument("--revert-tag", default=None, help="Emergency forward-revert a released tag (e.g. v2026.12.04) without rewriting main")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--timeout-per-pr", type=int, default=2700)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--allow-missing-review-evidence", action="store_true", help="Diagnostic/emergency opt-out from 2/2 AIMBA_REVIEW_EVIDENCE hard gate")
    parser.add_argument("--require-review-evidence", action="store_true", default=True, help="Enforce strict 3-session AIMBA_REVIEW_EVIDENCE hard gate (default: enabled)")
    parser.add_argument("--chatgpt-eval-cmd", default=None, help="Stateless command reading Owner prompt on stdin and printing ChatGPT response on stdout")
    parser.add_argument("--approval-issue", type=int, default=None, help="GitHub Issue number containing AIMBA_RELEASE_APPROVAL comments")
    parser.add_argument("--session-db", default=DEFAULT_SESSION_DB, help="Read-only path to so-mcp work-items.sqlite3 (mandatory in strict mode)")
    args = parser.parse_args(argv)
    if args.preflight:
        rts = _get_release_train_status()
        try:
            result = rts.run_preflight(args.repo, pr_number=args.pr, lock_file=args.lock_file, status_file=args.status_file)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return int(args.pr is not None and not result.get("eligible", False))
        except Exception as exc:
            print(json.dumps({"error": rts._safe_error(str(exc))}, ensure_ascii=False, indent=2))
            return 1
    if args.ensure_locks:
        print(json.dumps(ensure_branch_locks(args.repo, lock_file=args.lock_file), ensure_ascii=False, indent=2))
        return 0
    if args.revert_tag:
        print(json.dumps(emergency_revert_tag(args.repo, args.revert_tag, lock_file=args.lock_file, timeout_seconds=args.timeout_per_pr), ensure_ascii=False, indent=2))
        return 0
    check_github_rate_limit_budget(GitHubCLI(args.repo, dry_run=args.dry_run)._run)
    summary = run_release_train(
        args.repo, dry_run=args.dry_run, lock_file=args.lock_file,
        timeout_per_pr=args.timeout_per_pr, batch_size=args.batch_size,
        require_review_evidence=not bool(args.allow_missing_review_evidence),
        chatgpt_eval_cmd=args.chatgpt_eval_cmd, approval_issue=args.approval_issue,
        session_db=args.session_db, status_file=args.status_file,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
