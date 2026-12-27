"""PR Owner Gate priority sorting, GitHub/owner dispatch helpers, and inflight flock coordination."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import shlex
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from scripts.ci import pr_preflight_cli
from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci._release_train_turbo_helpers import wait_for_baseline_digest
from scripts.ci._release_train_turbo_runtime import (
    DEFAULT_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS,
    DEFAULT_TURBO_DIGEST_POLL_INTERVAL_SECONDS,
    DEFAULT_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS,
    TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV,
    TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV,
    TURBO_DIGEST_WAIT_TIMEOUT_SECONDS_ENV,
    parse_clamped_env,
)
from scripts.ci.gh_transient_retry import RateLimitExceededError
from scripts.ci._release_train_diff_fingerprint import (
    MAX_OWNER_GATE_RUNS, RECEIPT_RE as _RECEIPT_RE,
    parse_trusted_receipts,
    resolve_pr_diff_fingerprint,
)
from scripts.ci.owner_gate_state import (
    DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
    DEFAULT_OWNER_MAX_WORKERS,
    DEFAULT_OWNER_RETRY_ATTEMPTS,
    BaselineDigestDriftError,
    resolve_max_transient_rollbacks_per_attempt,
    P0_HOTFIX_LABEL,
    RETRY_LABEL,
    OwnerReviewOutcome,
    OwnerReviewProtocolBugError,
    PreDispatchBudgetExhaustedError,
    TransientOwnerReviewError,
    _OPEN_PRS_GRAPHQL_QUERY,
    _READY_FOR_RELEASE_LABEL,
    _TRANSIENT_DISPATCH_ERROR_RE,
    _comment_author_login,
    _effective_run_dt,
    _entry_run_int,
    _needs_live_dispatch,
    _normalize_graphql_pr,
    _parse_iso_utc,
    _pr_has_conflict,
    dispatch_stage1_module_owners,
    eval_owner_via_cmd,
    has_explicit_retry_trigger,
    is_transient_dispatch_result as _is_transient_dispatch_result,
    mark_attempt_outcome_with_lock,
    release_reserved_attempt_on_transient_error_with_lock,
    release_reserved_attempt_with_lock,
    resolve_owner_gate_dispatch_timeout,
    resolve_owner_max_workers, run_github_write_with_retry as _run_github_write_with_retry, strip_markdown_non_prose,
    try_reserve_attempt_with_lock,
)
from scripts.ci.owner_scope_roster import (
    load_release_owners_from_git as _default_load_release_owners_from_git,
    resolve_impacted_owners as _default_resolve_impacted_owners,
)
from scripts.ci.owner_verdict import (
    BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
    VERDICT_APPROVE,
    VERDICT_CLASSIFICATION_APPROVED,
    VERDICT_CLASSIFICATION_BUG,
    VERDICT_CLASSIFICATION_BUSINESS_REJECT,
    VERDICT_REJECT,
    VERDICT_UNKNOWN,
    build_owner_review_prompt as _default_build_owner_review_prompt,
    build_unknown_bug_diagnostic,
    classify_unknown_bug_code,
    classify_verdict,
    parse_owner_approval_tristate,
)
from scripts.ci.release_train_git_utils import _HEX40_RE, managed_repo_lock
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.release_train_selection import BLOCKING_LABELS
from scripts.ci._pr_owner_gate_release_approval import (
    _append_diag_dict,
    _expand_approval_session_ids,
    _record_approval_diag,
    collect_pr_worker_sessions,
)


def _facade_attr(name: str, default: Any) -> Any:
    mod = sys.modules.get("scripts.ci.pr_owner_gate") or sys.modules.get("pr_owner_gate")
    return getattr(mod, name, default) if mod is not None else default


def _resolve_baseline_digest_wait_settings() -> tuple[int, float, int]:
    """Resolve Owner Gate digest wait parameters with warning + bounded fallback/clamping."""
    timeout_seconds = int(parse_clamped_env(
        TURBO_DIGEST_WAIT_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS,
        min_value=1,
        max_value=3600,
        as_int=True,
        log_prefix="[owner-gate]",
    ))
    poll_interval_seconds = float(parse_clamped_env(
        TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV,
        DEFAULT_TURBO_DIGEST_POLL_INTERVAL_SECONDS,
        min_value=0.05,
        max_value=300.0,
        log_prefix="[owner-gate]",
    ))
    max_age_seconds = int(parse_clamped_env(
        TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV,
        DEFAULT_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS,
        min_value=60,
        max_value=86400,
        as_int=True,
        log_prefix="[owner-gate]",
    ))
    return timeout_seconds, poll_interval_seconds, max_age_seconds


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

def _excerpt_stderr(raw: Any, limit: int = 240) -> str:
    text = " ".join(str(raw or "").split())
    return text if len(text) <= limit else f"{text[:100]} ... {text[-(limit - 105):]}"

def _format_reject_summary(reject_summaries: Sequence[str], *, max_chars: int = 48000) -> str:
    if not reject_summaries or max_chars <= 0:
        return ""
    sep, suffix = "; ", " ... [truncated]"
    joined = sep.join(reject_summaries)
    if len(joined) <= max_chars:
        return joined
    if len(sep) * (len(reject_summaries) - 1) >= max_chars:
        return joined[:max_chars]
    rem, out = max(0, max_chars - len(sep) * (len(reject_summaries) - 1)), [""] * len(reject_summaries)
    for idx_pos, (orig_idx, item) in enumerate(sorted(enumerate(reject_summaries), key=lambda x: len(x[1]))):
        share = rem // (len(reject_summaries) - idx_pos)
        if len(item) <= share:
            out[orig_idx] = item
        elif share > len(suffix):
            out[orig_idx] = f"{item[: share - len(suffix)]}{suffix}"
        else:
            out[orig_idx] = f"{item[: share - 3]}..." if share >= 4 else "." * share
        rem -= len(out[orig_idx])
    return sep.join(out)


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
            stderr_excerpt = _excerpt_stderr(res.get("stderr"))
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
        return OwnerReviewOutcome(status="changes_requested", summary=_format_reject_summary(reject_summaries), verdict=VERDICT_REJECT, verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT)
    fallback_msg = f"PR #{pr_number}: owner review did not succeed without explicit REJECT (verdict=UNKNOWN)"
    fallback_diag = build_unknown_bug_diagnostic(owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate_dispatch", reason=fallback_msg, bug_code="unknown_protocol_bug")
    raise OwnerReviewProtocolBugError(fallback_msg, pr_number=pr_number, bug_diagnostics=(fallback_diag,), bug_code="unknown_protocol_bug")

def _gh_json(args: Sequence[str], *, timeout: int | float = 30) -> Any:
    proc = _facade_attr('subprocess', subprocess).run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)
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
    data = _facade_attr('_gh_json', _gh_json)(["api", "--paginate", "--slurp", endpoint], timeout=timeout)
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
    pages = _facade_attr('_gh_json', _gh_json)(args, timeout=45)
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
    return _facade_attr('_gh_api_paginate_list', _gh_api_paginate_list)(f"repos/{repo}/issues/{pr_number}/comments?per_page=100", timeout=45 if timeout is None else timeout)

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
    pr_number: int | None = None, attempt_state_path: Path | None = None,
    max_per_head: int | None = None,
) -> int:
    from scripts.ci._release_train_auto_merge_helpers import run_stale_pr_gate_rerun

    return run_stale_pr_gate_rerun(
        repo, head_sha, workflow_name=PR_GATE_WORKFLOW_NAME,
        gh_json_fn=_facade_attr("_gh_json", _gh_json),
        write_fn=_run_github_write_with_retry, run_fn=subprocess.run,
        lock_fn=managed_repo_lock, only_before_created_at=only_before_created_at,
        abort_event=abort_event, pr_number=pr_number,
        attempt_state_path=attempt_state_path, max_per_head=max_per_head,
    )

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
            fetch = _facade_attr('subprocess', subprocess).run(
                ["git", "fetch", "origin", "main", base_sha, f"refs/pull/{pr_number}/head"],
                cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(60.0), check=False, env=git_env,
            )
            if fetch.returncode != 0:
                fetch = _facade_attr('subprocess', subprocess).run(
                    ["git", "fetch", "origin", "main", base_sha, head_sha],
                    cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(60.0), check=False, env=git_env,
                )
            if fetch.returncode != 0:
                fetch_err = fetch.stderr.strip()[:250]
                msg = f"PR #{pr_number} git fetch failed: {fetch_err}"
                if _TRANSIENT_DISPATCH_ERROR_RE.search(fetch_err):
                    raise TransientOwnerReviewError(msg)
                raise RuntimeError(msg)
            main_res = _facade_attr('subprocess', subprocess).run(
                ["git", "rev-parse", "--verify", "origin/main^{commit}"],
                cwd=str(repo_root), capture_output=True, text=True, timeout=_prep_timeout(15.0), check=False, env=git_env,
            )
            main_sha = (main_res.stdout or "").strip().lower()
            if main_res.returncode != 0 or not _HEX40_RE.fullmatch(main_sha):
                raise RuntimeError(f"PR #{pr_number} unable to resolve origin/main SHA in {repo_root}")
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError("stop requested before baseline digest preflight")
        digest_path = Path((os.environ.get("AIMBA_BASELINE_DIGEST_PATH") or "/var/lib/aimba/baseline_digest.md").strip())
        configured_wait_timeout, poll_interval, max_age = _resolve_baseline_digest_wait_settings()
        wait_timeout = configured_wait_timeout
        if cycle_deadline is not None:
            wait_timeout = min(configured_wait_timeout, max(0, int(cycle_deadline - clock_fn())))
        digest_result = wait_for_baseline_digest(
            digest_path,
            expected_main_sha=main_sha,
            timeout_seconds=wait_timeout,
            poll_interval_seconds=poll_interval,
            max_age_seconds=max_age,
            stop_requested_fn=stop_requested_fn or (lambda: False),
        )
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError("stop requested during baseline digest preflight")
        if not digest_result.ready:
            raise BaselineDigestDriftError(
                expected_sha=main_sha,
                observed_sha=digest_result.head_sha,
                reason=digest_result.reason,
                wait_timeout_seconds=wait_timeout,
            )
        with managed_repo_lock(repo_root, timeout_seconds=_prep_timeout(60.0)):
            files = _facade_attr('_gh_api_paginate_list', _gh_api_paginate_list)(f"repos/{repo}/pulls/{pr_number}/files?per_page=100", timeout=_prep_timeout(45.0))
            changed_files = [str(f["filename"]) for f in files if f.get("filename")]
            _prep_timeout(1.0)
            last_prep_truncated = False
            diff_summary = ""
            if changed_files:
                diff_summary = pr_preflight_cli._git_diff_stat(
                    repo_root, base_sha, head_sha, resolved=True,
                    deadline_monotonic=cycle_deadline, clock_fn=clock_fn,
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
    *, max_rollbacks: int | None = None,
) -> bool:
    effective_max_rollbacks = resolve_max_transient_rollbacks_per_attempt() if max_rollbacks is None else max_rollbacks
    return release_reserved_attempt_on_transient_error_with_lock(
        path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock, max_rollbacks=effective_max_rollbacks,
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
_LAST_INFLIGHT_GC_MONOTONIC: dict[Path, float] = {}
_INFLIGHT_LOCK_MAX_RETRIES = 4


def _owner_gate_inflight_key(repo: str, pr_number: int, head_sha: str) -> tuple[str, int, str]:
    return (str(repo or "").strip().lower(), int(pr_number), str(head_sha or "").strip().lower())


def _owner_gate_inflight_dir(attempt_state_path: Path | None) -> Path:
    from scripts.ci.owner_gate_state import default_attempt_state_path as _default_state_path
    return (attempt_state_path if attempt_state_path is not None else _default_state_path()).parent / "inflight"


def _owner_gate_inflight_lock_path(key: tuple[str, int, str], attempt_state_path: Path | None) -> Path:
    base = _owner_gate_inflight_dir(attempt_state_path)
    digest = hashlib.sha256(f"{key[0]}#{key[1]}@{key[2]}".encode("utf-8")).hexdigest()[:32]
    return base / f"{digest}.lock"


def _fd_matches_path_inode(fd: int, lock_path: Path) -> bool:
    try:
        st_fd = os.fstat(fd)
        st_path = os.stat(lock_path)
    except OSError:
        return False
    return (st_fd.st_dev, st_fd.st_ino) == (st_path.st_dev, st_path.st_ino)


def is_owner_gate_inflight(
    repo: str, pr_number: int, head_sha: str, *, attempt_state_path: Path | None = None,
) -> bool:
    key = _owner_gate_inflight_key(repo, pr_number, head_sha)
    with _INFLIGHT_OWNER_GATE_LOCK:
        if key in _INFLIGHT_OWNER_GATE_FDS:
            return True
    if fcntl is None or attempt_state_path is None:
        return False
    lock_path = _owner_gate_inflight_lock_path(key, attempt_state_path)
    for _ in range(_INFLIGHT_LOCK_MAX_RETRIES):
        if not lock_path.exists():
            return False
        try:
            fd = os.open(str(lock_path), os.O_RDWR)
        except OSError:
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            same_inode = _fd_matches_path_inode(fd, lock_path)
            fcntl.flock(fd, fcntl.LOCK_UN)
            if same_inode:
                return False
        except BlockingIOError:
            return True
        except OSError:
            return False
        finally:
            os.close(fd)
    return False


def _try_acquire_owner_gate_inflight(
    repo: str, pr_number: int, head_sha: str, attempt_state_path: Path | None = None,
) -> bool:
    key = _owner_gate_inflight_key(repo, pr_number, head_sha)
    with _INFLIGHT_OWNER_GATE_LOCK:
        if key in _INFLIGHT_OWNER_GATE_FDS:
            return False
        fd: int | None = None
        if fcntl is not None and attempt_state_path is not None:
            lock_path = _owner_gate_inflight_lock_path(key, attempt_state_path)
            try:
                lock_path.parent.mkdir(parents=True, exist_ok=True)
                for _ in range(_INFLIGHT_LOCK_MAX_RETRIES):
                    cand_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
                    try:
                        fcntl.flock(cand_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BaseException:
                        os.close(cand_fd)
                        raise
                    if _fd_matches_path_inode(cand_fd, lock_path):
                        fd = cand_fd
                        break
                    try:
                        fcntl.flock(cand_fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(cand_fd)
                if fd is None:
                    return False
            except BlockingIOError:
                return False
            except OSError as exc:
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


def cleanup_stale_inflight_locks(
    attempt_state_path: Path | None,
    *,
    max_age_seconds: float = 86400.0,
    min_interval_seconds: float = 600.0,
    now_wall: float | None = None,
    now_mono: float | None = None,
) -> int:
    """Best-effort GC for unlocked inflight lock files older than max_age_seconds."""
    if fcntl is None or attempt_state_path is None:
        return 0
    inflight_dir = _owner_gate_inflight_dir(attempt_state_path)
    mono = time.monotonic() if now_mono is None else float(now_mono)
    with _INFLIGHT_OWNER_GATE_LOCK:
        last = _LAST_INFLIGHT_GC_MONOTONIC.get(inflight_dir)
        if min_interval_seconds > 0 and last is not None and (mono - last) < min_interval_seconds:
            return 0
        _LAST_INFLIGHT_GC_MONOTONIC[inflight_dir] = mono
    if not inflight_dir.is_dir():
        return 0
    wall = time.time() if now_wall is None else float(now_wall)
    removed = 0
    try:
        entries = list(inflight_dir.glob("*.lock"))
    except OSError:
        return 0
    for lock_path in entries:
        fd: int | None = None
        try:
            st = lock_path.stat()
            if (wall - st.st_mtime) < max_age_seconds:
                continue
            fd = os.open(str(lock_path), os.O_RDWR)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                if _fd_matches_path_inode(fd, lock_path):
                    st_locked = os.fstat(fd)
                    if (wall - st_locked.st_mtime) >= max_age_seconds:
                        os.unlink(lock_path)
                        removed += 1
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        except (BlockingIOError, FileNotFoundError, OSError):
            continue
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    return removed
