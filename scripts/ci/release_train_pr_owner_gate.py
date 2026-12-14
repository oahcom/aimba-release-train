#!/usr/bin/env python3
"""Initial-PR-only automatic Owner review gate for active release/* PRs.

Enforces the hard 2-run Owner review cap on open, non-draft PRs targeting `release/YYYY-MM-DD`:
- Run 1: automatic once on initial PR creation.
- Run 2: ONLY on explicit retry (`/owner-review` comment or `owner-review-retry` label) after
  Run 1 returned `changes_requested` (never on ordinary `synchronize` pushes).
- Cap (>= 2): strictly 0 AI calls; on new commit after `changes_requested`, posts
  `status=auto_bypassed` and reruns failed `pr-gate.yml` runs; never spams once `auto_bypassed`.
- Steady-state (`already_passed`/`already_bypassed`): ONLY compensates a failed `pr-gate.yml`
  run created strictly BEFORE the latest receipt timestamp (zero infinite rerun loops).
"""
from __future__ import annotations

import concurrent.futures, functools, inspect, json, os, re, subprocess, sys, threading, time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("release_train_pr_owner_gate", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_pr_owner_gate", sys.modules[__name__])

from scripts.ci import pr_preflight_cli
from scripts.ci.release_approval import (
    VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, VERDICT_CLASSIFICATION_BUG,
    VERDICT_CLASSIFICATION_BUSINESS_REJECT, VERDICT_REJECT, VERDICT_UNKNOWN,
    build_unknown_bug_diagnostic, classify_unknown_bug_code, classify_verdict,
)
from scripts.ci._release_train_auto_merge import (
    DEFAULT_MAX_AUTO_MERGES_PER_CYCLE,
    MAX_ALLOWED_AUTO_MERGES_PER_CYCLE,
    MAX_AUTO_MERGES_PER_CYCLE_ENV,
    apply_auto_squash_merge_for_action,
    is_auto_squash_merge_enabled,
    resolve_max_auto_merges_per_cycle,
)
from scripts.ci._release_train_integration_helpers import (
    _is_valid_release_branch_date,
)
from scripts.ci.release_train_git_utils import _HEX40_RE, managed_repo_lock
from scripts.ci._release_train_owner_gate_concurrency import (
    DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS, DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES,
    DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS, PreDispatchBudgetExhaustedError,
    SharedAbortController, _GITHUB_WRITE_LOCK, _SubmitStaggerGate,
    _prepare_github_write_fn as _prepare_github_write_fn_impl, _wrap_serialized_write,
    is_github_write_rate_limit_error, run_github_write_with_retry as _run_github_write_with_retry,
)
from scripts.ci._release_train_pr_owner_gate_gh import (
    _effective_run_dt, _safe_remove_retry_label, _safe_rerun_pr_gate,
)
from scripts.ci._release_train_owner_gate_state import (
    DEFAULT_ATTEMPT_STATE_FILENAME, DEFAULT_MAX_CONCURRENT_PRS, DEFAULT_MAX_IN_FLIGHT_DISPATCHES,
    DEFAULT_MAX_PRS_PER_CYCLE, DEFAULT_MIN_DISPATCH_BUDGET_SECONDS,
    DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS, DEFAULT_SUBMIT_STAGGER_SECONDS,
    DEFAULT_TIME_BUDGET_SECONDS, MAX_ALLOWED_CONCURRENT_PRS, MAX_ALLOWED_IN_FLIGHT_DISPATCHES,
    MAX_ALLOWED_PRS_PER_CYCLE, MAX_ALLOWED_SUBMIT_STAGGER_SECONDS, MAX_ALLOWED_TIME_BUDGET_SECONDS,
    MAX_CONCURRENT_PRS_ENV, MAX_IN_FLIGHT_DISPATCHES_ENV, MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS,
    MAX_PRS_PER_CYCLE_ENV, MAX_TRANSIENT_RETRIES, MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
    SUBMIT_STAGGER_SECONDS_ENV, TIME_BUDGET_SECONDS_ENV, OwnerGateReceipt, OwnerReviewOutcome,
    OwnerReviewProtocolBugError, PRGateAction, TransientOwnerReviewError, _OPEN_PRS_GRAPHQL_QUERY,
    _comment_author_login, _entry_run_int, _is_transient_owner_review_error,
    _make_transient_rollback_action,
    _make_unexpected_error_action, _needs_live_dispatch, _normalize_graphql_pr, _normalize_rest_pr,
    _parse_iso_utc, _pr_has_conflict, _pr_scan_priority, _save_attempt_state_atomic,
    _validate_outcome_for_receipt, default_attempt_state_path,
    is_transient_dispatch_result as _is_transient_dispatch_result,
    mark_attempt_outcome_with_lock,
    release_reserved_attempt_on_transient_error_with_lock, release_reserved_attempt_with_lock,
    resolve_max_concurrent_prs, resolve_max_in_flight_dispatches, resolve_max_prs_per_cycle,
    resolve_owner_gate_dispatch_timeout, resolve_submit_stagger_seconds,
    resolve_time_budget_seconds, strip_markdown_non_prose, try_reserve_attempt_with_lock,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci._release_train_pr_owner_gate_gh import RELEASE_BRANCH_RE

DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
RETRY_LABEL = "owner-review-retry"
READY_FOR_RELEASE_LABEL = "ready-for-release"
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")
MAX_OWNER_GATE_RUNS = 2
PR_GATE_WORKFLOW_NAME = "pr-gate.yml"
RECEIPT_RE = re.compile(
    r"(?m)^[ \t]*<!--\s*aimba-owner-gate:\s*run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-fA-F]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed)\s*-->[ \t]*$"
)


class _CapReachedInterrupt(InterruptedError):
    """Internal signal used when concurrent workers hit per-cycle dispatch cap."""


_TRANSIENT_DISPATCH_ERROR_RE = re.compile(
    r"(?:timeout|timed\s+out|outcome_unknown|rate[_ -]?limit|cooldown|connection|"
    r"econnreset|econnrefused|socket\s+hang\s+up|could\s+not\s+resolve\s+host|"
    r"\bhttp(?:/\d(?:\.\d)?)?\s*(?:error\s*)?(?:408|429|502|503|504)\b|"
    r"\bstatus(?:[ _-]?code)?\s*[:=]?\s*(?:408|429|502|503|504)\b|"
    r"\breturned\s+error\s*:\s*(?:408|429|502|503|504)\b|"
    r"\b408\s*:?\s*request\s+timeout\b|\b429\s*:?\s*too\s+many\s+requests\b|"
    r"\b502\s*:?\s*bad\s+gateway\b|\b503\s*:?\s*service\s+unavailable\b|"
    r"\b504\s*:?\s*gateway\s+timeout\b)",
    re.IGNORECASE,
)


def resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra


def format_owner_gate_receipt(run: int, head_sha: str, status: str) -> str:
    norm_head = head_sha.strip().lower()
    if not _HEX40_RE.fullmatch(norm_head):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")
    if status not in ("passed", "changes_requested", "auto_bypassed"):
        raise ValueError(f"Invalid owner gate status: {status!r}")
    if run < 1 or run > MAX_OWNER_GATE_RUNS:
        raise ValueError(f"Invalid owner gate run number: {run}")
    return f"<!-- aimba-owner-gate: run={run}/2 head={norm_head} status={status} -->"


def is_eligible_release_pr(
    pr: Mapping[str, Any],
    *,
    active_release_branch: str | None = None,
    trusted_logins: frozenset[str] | None = None,
) -> bool:
    if bool(pr.get("isDraft") or pr.get("draft")):
        return False
    base_ref = str(pr.get("baseRefName") or "").strip()
    if not RELEASE_BRANCH_RE.fullmatch(base_ref) or not _is_valid_release_branch_date(base_ref):
        return False
    if active_release_branch and base_ref != active_release_branch:
        return False
    head_ref = str(pr.get("headRefName") or "").strip()
    m_sync = SYNC_BRANCH_RE.fullmatch(head_ref)
    if not bool(pr.get("isCrossRepository")) and m_sync and _is_valid_release_branch_date(f"release/{m_sync.group(1)}"):
        trusted = trusted_logins if trusted_logins is not None else resolve_trusted_logins()
        if _comment_author_login(pr) in trusted:
            return False
    return True


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]], *, trusted_logins: frozenset[str],
) -> list[OwnerGateReceipt]:
    receipts: list[OwnerGateReceipt] = []
    for idx, comment in enumerate(comments):
        if _comment_author_login(comment) not in trusted_logins:
            continue
        cleaned = strip_markdown_non_prose(str(comment.get("body") or ""))
        for m in RECEIPT_RE.finditer(cleaned):
            receipts.append(OwnerGateReceipt(
                run=int(m.group("run")), head=m.group("head").lower(), status=m.group("status"),
                created_at=str(comment.get("createdAt") or comment.get("created_at") or ""),
                author=_comment_author_login(comment), comment_index=idx,
            ))
    return receipts


def has_explicit_retry_trigger(
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    *,
    after_receipt: OwnerGateReceipt,
    trusted_logins: frozenset[str],
) -> bool:
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if RETRY_LABEL in labels:
        return True
    pr_author = _comment_author_login(pr)
    for idx, comment in enumerate(comments):
        if idx <= after_receipt.comment_index:
            continue
        login = _comment_author_login(comment)
        if not (login in trusted_logins or (pr_author and login == pr_author)):
            continue
        if RETRY_COMMAND_RE.search(strip_markdown_non_prose(str(comment.get("body") or ""))):
            return True
    return False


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
    args = [
        "api", "graphql", "--paginate", "--slurp",
        "-F", f"owner={owner}",
        "-F", f"name={name}",
        "-f", f"query={_OPEN_PRS_GRAPHQL_QUERY}",
    ]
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
    repo: str,
    pr_number: int,
    *,
    timeout: int | float | None = None,
    attempts: int | None = None,
) -> list[dict[str, Any]]:
    _ = attempts  # Single-shot _gh_api_paginate_list never sleeps or retries.
    eff_timeout = 45 if timeout is None else timeout
    return _gh_api_paginate_list(f"repos/{repo}/issues/{pr_number}/comments?per_page=100", timeout=eff_timeout)


def _default_post_pr_comment(
    repo: str, pr_number: int, body: str, *, abort_event: threading.Event | None = None,
) -> None:
    proc = _run_github_write_with_retry(
        ["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body],
        timeout=30, run_fn=subprocess.run, abort_event=abort_event,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr comment #{pr_number} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_remove_retry_label(
    repo: str, pr_number: int, *, abort_event: threading.Event | None = None,
) -> None:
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
    stop_requested_fn: Callable[[], bool] | None = None,
    session_db: Path | str | None = None,
    dispatch_semaphore: Any = None,
    submit_stagger_fn: Callable[[], None] | None = None,
    cycle_deadline: float | None = None,
    min_dispatch_budget_seconds: float = 0.0,
    clock_fn: Callable[[], float] = time.monotonic,
    shutdown_deadline_fn: Callable[[], float | None] | None = None,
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
        lock_timeout = _prep_timeout(60.0)
        with managed_repo_lock(repo_root, timeout_seconds=lock_timeout):
            fetch_timeout = _prep_timeout(60.0)
            fetch = subprocess.run(
                ["git", "fetch", "origin", "main", base_sha, f"refs/pull/{pr_number}/head"],
                cwd=str(repo_root), capture_output=True, text=True, timeout=fetch_timeout, check=False, env=git_env,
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
            plan_kw: dict[str, Any] = {
                "repo": repo, "repo_root": repo_root, "pr_number": pr_number, "base_sha": base_sha, "head_sha": head_sha,
                "changed_files": changed_files, "pr_title": str(pr.get("title") or ""),
                "release_branch": str(pr.get("baseRefName") or "release/preflight"), "layer": "2",
                "deadline_monotonic": cycle_deadline,
            }
            if clock_fn is not time.monotonic:
                plan_kw["clock_fn"] = clock_fn
            plan = pr_preflight_cli.build_preflight_plan(**plan_kw)
    except PreDispatchBudgetExhaustedError:
        raise
    except (TimeoutError, subprocess.TimeoutExpired) as exc:
        if cycle_deadline is not None and (clock_fn() >= cycle_deadline or last_prep_truncated):
            raise PreDispatchBudgetExhaustedError(
                f"PR #{pr_number}: cycle deadline reached during owner review preparation: {exc}"
            ) from exc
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

    def _add_bug_diag(owner_label: str, session_id: Any, reason: str, bug_code: Any) -> None:
        protocol_bug_diagnostics.append(
            build_unknown_bug_diagnostic(
                owner=owner_label, pr_number=pr_number,
                session_id=str(session_id) if session_id else None,
                release_sha=head_sha, phase="pr_owner_gate_dispatch",
                reason=reason, bug_code=str(bug_code or "").strip() or None,
            )
        )

    for key, res in results.items():
        owner_label = str(res.get("owner") or (key[6:] if key.startswith("owner_") else key)).strip().upper()
        session_id = res.get("verified_conversation_id")
        raw_verdict = res.get("verdict")
        canon_verdict, _cls, verdict_is_bug = classify_verdict(raw_verdict)
        rc = res.get("returncode")
        val_ok = bool(res.get("validation_ok"))
        is_failed = rc != 0 or not val_ok
        if is_failed:
            stderr_excerpt = " ".join(str(res.get("stderr") or "").split())[:240]
            detail = str(res.get("validation_reason") or rc)
            if stderr_excerpt:
                detail = f"{detail} | stderr={stderr_excerpt}"
            failed_entries.append((key, res, f"{key}: {detail}"))
            if rc == 0 and not _is_transient_dispatch_result(res):
                _add_bug_diag(
                    owner_label, session_id,
                    str(res.get("validation_reason") or f"invalid/unknown verdict {raw_verdict!r}"),
                    res.get("bug_code"),
                )
        elif res.get("is_bug") is True or verdict_is_bug:
            _add_bug_diag(
                owner_label, session_id,
                str(res.get("validation_reason") or f"invalid/unknown verdict {raw_verdict!r}"),
                res.get("bug_code"),
            )
        elif canon_verdict == VERDICT_REJECT:
            reject_summaries.append(f"{key}: REJECT ({res.get('summary') or res.get('validation_reason') or ''})")
        elif canon_verdict != VERDICT_APPROVE:
            _add_bug_diag(owner_label, session_id, f"non-APPROVE verdict {raw_verdict!r}", res.get("bug_code"))

    has_business_reject = bool(reject_summaries or protocol_bug_diagnostics)
    if failed_entries:
        all_transient = all(_is_transient_dispatch_result(res) for _, res, _ in failed_entries)
        joined = "; ".join(d for _, _, d in failed_entries)
        if all_transient and not has_business_reject:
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
        return OwnerReviewOutcome(
            status="passed", summary="All impacted Owners approved.",
            verdict=VERDICT_APPROVE, verdict_classification=VERDICT_CLASSIFICATION_APPROVED,
        )
    if reject_summaries:
        return OwnerReviewOutcome(
            status="changes_requested", summary="; ".join(reject_summaries)[:600],
            verdict=VERDICT_REJECT, verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT,
        )
    fallback_msg = f"PR #{pr_number}: owner review did not succeed without explicit REJECT (verdict=UNKNOWN)"
    fallback_diag = build_unknown_bug_diagnostic(
        owner="", pr_number=pr_number, release_sha=head_sha,
        phase="pr_owner_gate_dispatch", reason=fallback_msg, bug_code="unknown_protocol_bug",
    )
    raise OwnerReviewProtocolBugError(
        fallback_msg, pr_number=pr_number, bug_diagnostics=(fallback_diag,), bug_code="unknown_protocol_bug",
    )


def _build_receipt_comment(run: int, head_sha: str, status: str, summary: str) -> str:
    receipt = format_owner_gate_receipt(run, head_sha, status)
    titles = {
        "passed": f"### AIMBA Owner Gate — Passed (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "changes_requested": f"### AIMBA Owner Gate — Changes Requested (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "auto_bypassed": f"### AIMBA Owner Gate — Auto-Bypassed (Cap {MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS} Reached)",
    }
    detail = f"\n\n{summary.strip()}" if summary and summary.strip() else ""
    return f"{receipt}\n{titles[status]}\n- Head: `{head_sha[:12]}`{detail}\n"


def _try_reserve_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return try_reserve_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock, max_runs=MAX_OWNER_GATE_RUNS)


def _release_reserved_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return release_reserved_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock)


def _release_reserved_attempt_on_transient_error(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, max_rollbacks: int = MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
) -> bool:
    return release_reserved_attempt_on_transient_error_with_lock(
        path, repo, pr_number, run_number, head_sha,
        lock_fn=managed_repo_lock, max_rollbacks=max_rollbacks,
    )


def _mark_attempt_outcome(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str, *, outcome_status: str,
) -> None:
    mark_attempt_outcome_with_lock(
        path, repo, pr_number, run_number, head_sha, outcome_status=outcome_status, lock_fn=managed_repo_lock,
    )


def evaluate_pr_owner_gate(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None,
    session_db: Path | str | None = None,
    dispatch_semaphore: Any = None,
    submit_stagger_fn: Callable[[], None] | None = None,
    cycle_deadline: float | None = None,
    min_dispatch_budget_seconds: float | None = None,
    clock_fn: Callable[[], float] | None = None,
    shutdown_deadline_fn: Callable[[], float | None] | None = None,
    abort_grace_seconds: float | None = None,
) -> PRGateAction:
    pr_number = int(pr["number"])
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="skipped_invalid_head")
    if stop_requested_fn is not None and stop_requested_fn():
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped")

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
            comment_body = _build_receipt_comment(run_no, head_sha, outcome.status, outcome.summary)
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
                f"diagnostics={json.dumps(list(exc.bug_diagnostics), ensure_ascii=False)}",
                file=sys.stderr,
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
        except Exception:
            _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="failed_terminal")
            raise
        _mark_attempt_outcome(attempt_state_path, repo, pr_number, run_no, head_sha, outcome_status="completed")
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
    if latest.status in ("passed", "auto_bypassed"):
        if latest.head == head_sha:
            if latest.created_at:
                _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number, only_before_created_at=latest.created_at)
            act = "already_bypassed" if latest.status == "auto_bypassed" else "already_passed"
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action=act, run_number=run_count, status=latest.status)
        has_retry_label = any(
            str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower() == RETRY_LABEL
            for lbl in (pr.get("labels") or ())
        )
        if latest.status == "auto_bypassed":
            if has_retry_label:
                _safe_remove_retry_label(remove_retry_label_fn, repo, pr_number)
            print(
                f"[owner-gate] INFO [STALE_HEAD_ALREADY_BYPASSED]: pr=#{pr_number} "
                f"head={head_sha[:12]} receipt_head={latest.head[:12]} "
                f"(terminal auto_bypassed; 0 AI calls)",
                file=sys.stderr,
            )
            return PRGateAction(
                pr_number=pr_number, head_sha=head_sha, action="already_bypassed",
                run_number=run_count, status=latest.status,
                detail=f"terminal auto_bypassed receipt on {latest.head[:12]}",
            )
        if run_count >= MAX_OWNER_GATE_RUNS:
            if has_retry_label:
                _safe_remove_retry_label(remove_retry_label_fn, repo, pr_number)
            print(
                f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run_count={run_count} "
                f"head={head_sha[:12]} (cap reached on stale passed head; fail-closed)",
                file=sys.stderr,
            )
            return PRGateAction(
                pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded",
                run_number=run_count,
                detail=f"{MAX_OWNER_GATE_RUNS}-run Owner review hard cap reached; fail-closed on stale head {head_sha[:12]}",
            )
        if not has_explicit_retry_trigger(pr, comments, after_receipt=latest, trusted_logins=trusted_logins):
            print(
                f"[owner-gate] INFO [STALE_HEAD_AWAITING_RETRY]: pr=#{pr_number} "
                f"head={head_sha[:12]} receipt_head={latest.head[:12]} receipt_status={latest.status} "
                f"(skipping without explicit retry trigger)",
                file=sys.stderr,
            )
            return PRGateAction(
                pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry",
                run_number=run_count, status=latest.status,
                detail=f"latest {latest.status} receipt is for stale head {latest.head[:12]}; awaiting explicit retry",
            )
        next_run = run_count + 1
        if cycle_deadline is not None and (clock_fn or time.monotonic)() >= cycle_deadline:
            return _make_transient_rollback_action(
                pr_number, head_sha,
                PreDispatchBudgetExhaustedError(f"PR #{pr_number}: cycle deadline reached before run {next_run} reservation"),
                run_number=run_count,
            )
        if not _try_reserve_attempt(attempt_state_path, repo, pr_number, next_run, head_sha):
            print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run={next_run} head={head_sha[:12]} (stale head retry)", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=next_run)
        preserve_retry_label = True
        try:
            preserve_retry_label, act = _execute_reserved_run(next_run)
            return act
        finally:
            if not preserve_retry_label and has_retry_label:
                _safe_remove_retry_label(remove_retry_label_fn, repo, pr_number)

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

    if head_sha == latest.head:
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="waiting_for_new_commit", run_number=run_count, status=latest.status)
    post_comment_fn(
        repo, pr_number,
        _build_receipt_comment(MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed", "2-run Owner review hard cap reached; skipping AI review and auto-bypassing gate."),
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


def scan_release_prs_for_owner_gate(
    repo: str, *, active_release_branch: str | None = None, eval_cmd: str = "",
    repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    trusted_logins: Sequence[str] | None = None, max_prs_per_cycle: int | None = None,
    time_budget_seconds: float | int | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    list_prs_fn: Callable[[str, str | None], Sequence[Mapping[str, Any]]] = _default_list_open_prs,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None,
    auto_squash_merge: bool | None = None,
    dry_run: bool = False,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    auto_merge_fn: Callable[..., Any] | None = None,
    max_auto_merges_per_cycle: int | None = None,
    max_concurrent_prs: int | None = None,
    max_in_flight_dispatches: int | None = None,
    submit_stagger_seconds: float | int | None = None,
    session_db: Path | str | None = None,
    abort_grace_seconds: float = DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
) -> list[PRGateAction]:
    trusted, cap, actions, dispatched = resolve_trusted_logins(trusted_logins), resolve_max_prs_per_cycle(max_prs_per_cycle), [], 0
    auto_merge_enabled = (
        bool(auto_squash_merge)
        if auto_squash_merge is not None
        else is_auto_squash_merge_enabled(default=False)
    )
    auto_merge_cap = resolve_max_auto_merges_per_cycle(max_auto_merges_per_cycle)
    auto_merge_lock = threading.Lock()
    auto_merge_reserved = 0
    # `time_budget_seconds` is a per-cycle admission time budget for starting new reviews
    # (checked before fetching comments and re-checked before dispatching `evaluate_pr_owner_gate`);
    # it does not hard-kill an in-flight review.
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
    from scripts.ci._release_train_owner_gate_scan_priority import sort_eligible_prs_for_owner_gate
    eligible_prs = sort_eligible_prs_for_owner_gate(
        eligible_prs, repo=repo, trusted_logins=trusted, attempt_state_path=attempt_state_path,
    )
    dispatch_semaphore = threading.BoundedSemaphore(max_in_flight)
    common_eval_kw: dict[str, Any] = {
        "trusted_logins": trusted, "eval_cmd": eval_cmd, "repo_root": repo_root,
        "attempt_state_path": attempt_state_path, "stop_requested_fn": _effective_stop_requested,
        "session_db": session_db, "dispatch_semaphore": dispatch_semaphore,
        "cycle_deadline": cycle_deadline, "min_dispatch_budget_seconds": min_dispatch_budget,
        "clock_fn": clock_fn, "shutdown_deadline_fn": abort_ctrl.shutdown_deadline,
        "abort_grace_seconds": abort_grace_seconds,
    }
    def _maybe_auto_merge(act: PRGateAction, pr: Mapping[str, Any], comments: Sequence[Mapping[str, Any]]) -> PRGateAction:
        nonlocal auto_merge_reserved
        if act.action != "already_passed" or not auto_merge_enabled:
            return act
        if _effective_stop_requested():
            return PRGateAction(
                pr_number=act.pr_number,
                head_sha=act.head_sha,
                action="auto_merge_aborted",
                run_number=act.run_number,
                status="aborted",
                detail="stop requested before auto-squash-merge",
            )
        if cycle_deadline is not None and clock_fn() >= cycle_deadline:
            elapsed = max(0.0, clock_fn() - started)
            print(
                f"[owner-gate] INFO: auto-merge skipped due to cycle_deadline exhausted "
                f"pr=#{act.pr_number} elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f}",
                file=sys.stderr,
            )
            return act
        with auto_merge_lock:
            if auto_merge_reserved >= auto_merge_cap:
                print(
                    f"[owner-gate] INFO: per-cycle auto-merge cap reached "
                    f"pr=#{act.pr_number} auto_merges={auto_merge_reserved} cap={auto_merge_cap}",
                    file=sys.stderr,
                )
                return act
            auto_merge_reserved += 1
        consumed = False
        try:
            res = apply_auto_squash_merge_for_action(
                act, repo=repo, pr=pr, comments=comments, active_release_branch=active_release_branch,
                trusted_logins=trusted, repo_root=repo_root, dry_run=dry_run, session_verifier=session_verifier,
                auto_merge_fn=auto_merge_fn, action_cls=PRGateAction,
                get_comments_fn=get_comments_fn,
                stop_requested_fn=_effective_stop_requested,
                abort_event=abort_ctrl.event,
                cycle_deadline=cycle_deadline,
                clock_fn=clock_fn,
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
                remaining_unchecked = len(eligible_prs) - idx
                print(f"[owner-gate] INFO: per-cycle cap reached cap_reached=True dispatched={dispatched} cap={cap} remaining_unchecked={remaining_unchecked}", file=sys.stderr)
                break
            elapsed = max(0.0, clock_fn() - started)
            if elapsed >= budget:
                remaining_unchecked = len(eligible_prs) - idx
                print(f"[owner-gate] INFO: per-cycle admission time budget reached time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={dispatched} remaining_unchecked={remaining_unchecked}", file=sys.stderr)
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
                remaining_unchecked = len(eligible_prs) - idx
                print(f"[owner-gate] INFO: per-cycle admission time budget reached after comment fetch time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={dispatched} remaining_unchecked={remaining_unchecked}", file=sys.stderr)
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

    stagger_gate = _SubmitStaggerGate(stagger_sec, clock_fn=clock_fn) if stagger_sec > 0.0 else None
    submit_stagger_fn = (
        (lambda: stagger_gate.wait_turn(stop_requested_fn=_effective_stop_requested, deadline_monotonic=cycle_deadline, abort_event=abort_ctrl.event))
        if stagger_gate is not None
        else None
    )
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
                elapsed = max(0.0, now - started)
                with state_lock:
                    cur_dispatched = dispatched
                print(f"[owner-gate] INFO: per-cycle admission time budget reached after comment fetch pr=#{pr_number} time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={cur_dispatched}", file=sys.stderr)
                return None
            act = evaluate_pr_owner_gate(
                repo, pr, comments=comments, run_owner_review_fn=_counted_run_owner_review,
                post_comment_fn=safe_post_comment, rerun_pr_gate_fn=safe_rerun_gate,
                remove_retry_label_fn=safe_remove_label, submit_stagger_fn=submit_stagger_fn,
                **common_eval_kw,
            )
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
            return _make_unexpected_error_action(pr_number, str(pr.get("headRefOid") or "").lower(), exc)
        except BaseException:
            abort_ctrl.trigger()
            raise
        if not cap_hit and act.action == "already_passed" and auto_merge_enabled:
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
                        remaining_unchecked = len(eligible_prs) - next_idx
                        print(f"[owner-gate] INFO: per-cycle cap reached cap_reached=True dispatched={cur_dispatched} cap={cap} remaining_unchecked={remaining_unchecked}", file=sys.stderr)
                        stop_admitting = True
                        break
                    elapsed = max(0.0, clock_fn() - started)
                    if elapsed >= budget:
                        remaining_unchecked = len(eligible_prs) - next_idx
                        print(f"[owner-gate] INFO: per-cycle time budget reached time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} dispatched={cur_dispatched} remaining_unchecked={remaining_unchecked}", file=sys.stderr)
                        stop_admitting = True
                        break
                    in_flight[pool.submit(_process_one, eligible_prs[next_idx])] = next_idx
                    next_idx += 1
                if not in_flight:
                    break
                done, _ = concurrent.futures.wait(
                    tuple(in_flight), timeout=0.1, return_when=concurrent.futures.FIRST_COMPLETED,
                )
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
