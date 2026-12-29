"""Fail-Closed head-SHA-pinned auto-squash-merge with strict %B preservation."""
from __future__ import annotations

import contextlib
import inspect
import json
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from scripts.ci._release_train_auto_merge_helpers import (
    AUTO_MERGE_GH_MERGE_TIMEOUT_ENV,
    AUTO_MERGE_GH_READ_RETRIES_ENV,
    AUTO_MERGE_GH_READ_TIMEOUT_ENV,
    AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV,
    AUTO_MERGE_UNKNOWN_RETRIES_ENV,
    AUTO_SQUASH_MERGE_ENV,
    DEFAULT_GH_READ_TIMEOUT_SECONDS,
    DEFAULT_MAX_AUTO_MERGES_PER_CYCLE,
    DEFAULT_UNKNOWN_BACKOFF_SECONDS,
    DEFAULT_UNKNOWN_RETRIES,
    MAX_ALLOWED_AUTO_MERGES_PER_CYCLE,
    MAX_AUTO_MERGES_PER_CYCLE_ENV,
    MAX_GH_MERGE_TIMEOUT_SECONDS,
    MAX_GH_READ_RETRIES,
    MAX_GH_READ_TIMEOUT_SECONDS,
    MAX_UNKNOWN_BACKOFF_SECONDS,
    MAX_UNKNOWN_RETRIES,
    _compute_locked_probe_timeout,
    _fetch_pr_with_locked_unknown_retry,
    _invoke_locked_probe,
    _locked_remaining_timeout,
    _is_aborted,
    _should_retry_unknown_mergeable,
    _sleep_for_unknown_retry,
    resolve_default_session_verifier,
    resolve_gh_merge_timeout_seconds,
    resolve_gh_read_retries,
    resolve_gh_read_timeout_seconds,
    resolve_max_auto_merges_per_cycle,
    resolve_unknown_backoff_seconds,
    resolve_unknown_retries,
)

from scripts.ci._release_train_integration_helpers import (
    _FENCED_CODE_RE,
    _INLINE_CODE_RE,
    _RETROACTIVE_ATTESTATION_MARKER_RE,
    _is_valid_release_branch_date,
    parse_retroactive_attestation_commits,
)
from scripts.ci.owner_gate_state import _GITHUB_WRITE_LOCK, RELEASE_BRANCH_RE, _normalize_graphql_pr
from scripts.ci.release_train_phase2 import RefUpdateLockBusyError, narrow_ref_update_lock_for_merge
from scripts.ci._release_train_diff_fingerprint import (
    MAX_OWNER_GATE_RUNS,
    check_pr_receipt_inheritance,
    parse_trusted_receipts,
)
from scripts.ci.gh_transient_retry import (
    is_rate_limit_error,
    is_transient_error,
    run_with_transient_retry,
)
from scripts.ci.release_train_evidence import (
    DEFAULT_SESSION_DB,
    make_sqlite_session_verifier,
    verify_review_evidence,
)
from scripts.ci.release_train_git_utils import _HEX40_RE
from scripts.ci.release_train_selection import (
    BLOCKING_LABELS,
    READY_LABEL,
    evaluate_checks,
    load_required_checks,
    resolve_selection_commit_timestamp,
)

_LIVE_PR_JSON_FIELDS = (
    "number,title,body,state,isDraft,mergeable,mergeStateStatus,"
    "baseRefName,baseRefOid,headRefOid,createdAt,isCrossRepository,labels,reviewDecision"
)
_EXTRA_TRANSIENT_RE = re.compile(r"(?:cooldown|socket\s+hang\s+up|\b408\b)", re.IGNORECASE)
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_ACTION_STATUS_MAP: dict[str, str] = {
    "merged": "auto_merged",
    "dry_run": "auto_merge_dry_run",
    "aborted": "auto_merge_aborted",
    "attestation_abort": "auto_merge_attestation_abort",
    "refused": "auto_merge_refused",
}


@dataclass(frozen=True)
class AutoMergeResult:
    pr_number: int
    head_sha: str
    status: str  # "merged" | "dry_run" | "disabled" | "refused" | "attestation_abort" | "aborted" | "skipped" | "transient_error" | "merge_failed" | "error"
    merged: bool = False
    reason: str = ""
    command: tuple[str, ...] = ()


def is_auto_squash_merge_enabled(
    env: Mapping[str, str] | None = None,
    *,
    default: bool = True,
) -> bool:
    """Return whether auto-squash-merge is enabled via env toggle (Fail-Closed on invalid values)."""
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(
        AUTO_SQUASH_MERGE_ENV,
        default=default,
        env=env,
        on_invalid="false",
        log_prefix="[auto-merge]",
    )


def _is_transient_error(exc: BaseException | str) -> bool:
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, ConnectionError)):
        return True
    if getattr(exc, "transient", False) is True:
        return True
    err = exc if isinstance(exc, BaseException) else RuntimeError(str(exc))
    return is_transient_error(err) or is_rate_limit_error(err) or bool(_EXTRA_TRANSIENT_RE.search(str(exc)))


def _has_retroactive_attestation_marker(text: str) -> bool:
    if not isinstance(text, str) or "aimba-retroactive-attestation" not in text.lower():
        return False
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", text))
    return _RETROACTIVE_ATTESTATION_MARKER_RE.search(cleaned) is not None


def _run_gh_json_read(
    cmd: Sequence[str],
    *,
    label: str,
    empty_json: str = "[]",
    timeout: int | float | None = None,
    attempts: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> Any:
    """Execute a GitHub CLI JSON read probe; attempts == 1 runs single-shot without retry sleep."""
    eff_attempts = 1 if attempts == 1 else resolve_gh_read_retries(attempts, env=env)
    if (
        eff_attempts == 1
        and timeout is not None
        and not isinstance(timeout, bool)
        and isinstance(timeout, (int, float))
        and timeout > 0
    ):
        eff_timeout: int | float = min(float(timeout), float(MAX_GH_READ_TIMEOUT_SECONDS))
    else:
        eff_timeout = resolve_gh_read_timeout_seconds(timeout if isinstance(timeout, int) else None, env=env)

    def _fetch() -> Any:
        proc = subprocess.run(
            list(cmd), capture_output=True, text=True, timeout=eff_timeout, check=False,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()[:300]
            raise RuntimeError(f"{label} failed (rc={proc.returncode}): {stderr}")
        try:
            return json.loads(proc.stdout or empty_json)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"{label} returned invalid JSON: {exc}") from exc

    if eff_attempts <= 1:
        return _fetch()
    return run_with_transient_retry(_fetch, attempts=eff_attempts)


def _default_get_pr(
    repo: str,
    pr_number: int,
    *,
    timeout: int | float | None = None,
    attempts: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fetch fresh single-PR state from GitHub before merge to close TOCTOU windows."""
    raw = _run_gh_json_read(
        ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", _LIVE_PR_JSON_FIELDS],
        label=f"gh pr view #{pr_number}", empty_json="{}", timeout=timeout, attempts=attempts, env=env,
    )
    if not isinstance(raw, Mapping):
        raise RuntimeError(f"gh pr view #{pr_number} returned non-object JSON")
    return _normalize_graphql_pr(raw)


def _default_get_pr_comments(
    repo: str,
    pr_number: int,
    *,
    timeout: int | float | None = None,
    attempts: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Fetch live PR issue comments from GitHub (single-shot without retry sleep when attempts == 1)."""
    pages = _run_gh_json_read(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_number}/comments?per_page=100"],
        label=f"gh api comments #{pr_number}", timeout=timeout, attempts=attempts, env=env,
    )
    out: list[dict[str, Any]] = []
    for page in (pages if isinstance(pages, list) else ()):
        if isinstance(page, list):
            out.extend(item for item in page if isinstance(item, dict))
        elif isinstance(page, dict):
            out.append(page)
    return out


def _default_get_check_runs(
    repo: str,
    head_sha: str,
    *,
    timeout: int | None = None,
    attempts: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    pages = _run_gh_json_read(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"],
        label=f"gh api check-runs for {head_sha[:12]}", timeout=timeout, attempts=attempts, env=env,
    )
    out: list[dict[str, Any]] = []
    for page in (pages if isinstance(pages, list) else ()):
        if isinstance(page, Mapping) and isinstance(page.get("check_runs"), list):
            out.extend(item for item in page["check_runs"] if isinstance(item, dict))
    return out


def _default_run_merge(
    cmd: Sequence[str],
    *,
    input_text: str | None = None,
    timeout: int | None = None,
    env: Mapping[str, Any] | None = None,
) -> subprocess.CompletedProcess[str]:
    eff_timeout = resolve_gh_merge_timeout_seconds(timeout, env=env)
    return subprocess.run(
        list(cmd),
        input=input_text,
        capture_output=True,
        text=True,
        timeout=eff_timeout,
        check=False,
    )


def _extract_comment_bodies(comments: Sequence[Any]) -> list[str]:
    bodies: list[str] = []
    for item in comments or ():
        if isinstance(item, Mapping):
            bodies.append(str(item.get("body") or ""))
        elif isinstance(item, str):
            bodies.append(item)
    return bodies


def _refuse(pr_number: int, head_sha: str, reason: str) -> AutoMergeResult:
    print(
        f"[owner-gate] INFO [AUTO_MERGE_REFUSED]: pr=#{pr_number} head={head_sha[:12]} reason={reason}",
        file=sys.stderr,
    )
    return AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status="refused", reason=reason)


def _validate_live_pr_state(
    pr: Mapping[str, Any],
    *,
    expected_pr_number: int,
    expected_head_sha: str,
    active_release_branch: str | None,
) -> str | None:
    if pr.get("number") is not None:
        try:
            live_num = int(pr["number"])
        except (TypeError, ValueError):
            return f"live PR number invalid: {pr.get('number')!r}"
        if live_num != expected_pr_number:
            return f"live PR number mismatch: got #{live_num}, expected #{expected_pr_number}"

    state = str(pr.get("state") or "").strip().upper()
    if state != "OPEN":
        return f"PR state is {state!r}, expected 'OPEN'"

    live_head = str(pr.get("headRefOid") or "").strip().lower()
    if live_head != expected_head_sha:
        return f"headRefOid drifted: live={live_head[:12]!r}, expected={expected_head_sha[:12]!r}"

    if bool(pr.get("isCrossRepository")):
        return "cross-repository PR is not eligible for auto-squash-merge"

    if bool(pr.get("isDraft") or pr.get("draft")):
        return "PR is draft"

    base_ref = str(pr.get("baseRefName") or "").strip()
    active_ref = str(active_release_branch or "").strip()
    if not active_ref or not RELEASE_BRANCH_RE.fullmatch(active_ref) or not _is_valid_release_branch_date(active_ref):
        return f"invalid or missing active_release_branch: {active_ref!r}"
    if base_ref != active_ref:
        return f"baseRefName {base_ref!r} does not match active release branch {active_ref!r}"

    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    blocking = sorted(lb for lb in BLOCKING_LABELS if lb.lower() in labels)
    if blocking:
        return f"blocked by label(s): {', '.join(blocking)}"

    if READY_LABEL.lower() not in labels:
        return f"missing required label {READY_LABEL!r}"

    mergeable = pr.get("mergeable")
    mergeable_ok = (mergeable is True) or (isinstance(mergeable, str) and mergeable.strip().upper() == "MERGEABLE")
    if not mergeable_ok:
        return f"PR is not MERGEABLE (mergeable={mergeable!r})"

    review_decision = str(pr.get("reviewDecision") or "").strip().upper()
    if review_decision == "CHANGES_REQUESTED":
        return "PR reviewDecision is 'CHANGES_REQUESTED'"

    merge_state = str(pr.get("mergeStateStatus") or pr.get("mergeable_state") or "").strip().upper()
    if merge_state != "CLEAN":
        return f"PR mergeStateStatus is {merge_state!r}, expected 'CLEAN'"

    raw_created_at = str(pr.get("createdAt") or pr.get("created_at") or "").strip()
    if not raw_created_at:
        return "missing createdAt timestamp (Fail-Closed: cannot evaluate Schema V2 cutoff)"

    return None


def _prepare_and_validate_merge_body(
    pr_number: int,
    head_sha: str,
    pr: Mapping[str, Any],
    *,
    subject: str = "",
    body_builder_fn: Callable[[Mapping[str, Any], str], str] | None = None,
) -> tuple[str | None, str | None]:
    """Return (merge_body, abort_reason). Aborts Fail-Closed with [ATTESTATION_ABORT] on attestation loss/corruption."""
    def _abort(reason: str, expected: Sequence[str] = (), actual: Sequence[str] = ()) -> tuple[None, str]:
        print(
            f"[owner-gate] ERROR [ATTESTATION_ABORT]: PR #{pr_number} head={head_sha[:12]} "
            f"reason={reason} expected={list(expected)} actual={list(actual)}",
            file=sys.stderr,
        )
        return None, reason

    if _has_retroactive_attestation_marker(subject):
        return _abort("commit subject contains disallowed aimba-retroactive-attestation marker")

    pr_body = str(pr.get("body") or "")
    has_marker = _has_retroactive_attestation_marker(pr_body)
    expected_attested = parse_retroactive_attestation_commits(pr_body) if has_marker else frozenset()
    if has_marker and not expected_attested:
        return _abort("PR body contains malformed/invalid aimba-retroactive-attestation block")

    merge_body = body_builder_fn(pr, pr_body) if body_builder_fn is not None else pr_body
    if not isinstance(merge_body, str):
        return _abort("merge body builder returned non-string body", sorted(expected_attested))

    full_commit_message = f"{subject}\n\n{merge_body}"
    full_has_marker = _has_retroactive_attestation_marker(full_commit_message)
    actual_attested = parse_retroactive_attestation_commits(full_commit_message)
    if has_marker:
        if not actual_attested or actual_attested != expected_attested:
            reason = (
                "pre-merge %B (subject+body) retroactive attestation mismatch or loss "
                f"(expected {len(expected_attested)} SHA(s), got {len(actual_attested)})"
            )
            return _abort(reason, sorted(expected_attested), sorted(actual_attested))
    elif full_has_marker or actual_attested:
        return _abort(
            "pre-merge %B (subject+body) contains unexpected aimba-retroactive-attestation marker",
            (),
            sorted(actual_attested),
        )
    from _release_train_combine_commit import validate_auto_merge_combine_and_supersedes
    guard_err = validate_auto_merge_combine_and_supersedes(
        pr, subject=subject, pr_body=pr_body, merge_body=merge_body, expected_attested=expected_attested,
    )
    if guard_err:
        return _abort(guard_err, sorted(expected_attested), sorted(actual_attested))
    return merge_body, None


def _fetch_and_validate_pr_snapshot(
    repo: str,
    pr_number: int,
    head_sha: str,
    *,
    active_release_branch: str | None,
    get_pr_fn: Callable[..., Mapping[str, Any]],
    body_builder_fn: Callable[[Mapping[str, Any], str], str] | None = None,
    locked_timeout: float | None = None,
    expected_title: str | None = None,
    expected_body: str | None = None,
    expected_merge_body: str | None = None,
    prepare_body: bool = True,
    command: tuple[str, ...] = (),
    stop_requested_fn: Callable[[], bool] | None = None,
    abort_event: threading.Event | None = None,
    cycle_deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    env: Mapping[str, Any] | None = None,
) -> tuple[Mapping[str, Any] | None, str, str, str | None, AutoMergeResult | None]:
    """Fetch and validate PR state, optional drift checks, and %B attestation preservation."""
    is_locked = locked_timeout is not None
    stage = "pre-merge locked PR refresh" if is_locked else "live PR refresh"
    prefix = "pre-merge locked recheck failed: " if is_locked else ""
    try:
        if is_locked:
            fetched, abort_reason = _fetch_pr_with_locked_unknown_retry(
                get_pr_fn, repo, pr_number, expected_head_sha=head_sha, locked_timeout=locked_timeout,
                env=env, stop_requested_fn=stop_requested_fn, abort_event=abort_event,
                cycle_deadline=cycle_deadline, clock_fn=clock_fn, sleep_fn=sleep_fn,
            )
            if abort_reason is not None:
                return None, "", "", None, AutoMergeResult(pr_number, head_sha, "aborted", False, abort_reason, command)
        else:
            fetched = get_pr_fn(repo, pr_number)
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(f"[owner-gate] WARNING: PR #{pr_number} {stage} failed ({status}): {exc}", file=sys.stderr)
        return None, "", "", None, AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status=status,
            reason=f"{stage} failed: {exc}",
            command=command,
        )
    if not isinstance(fetched, Mapping):
        return None, "", "", None, _refuse(pr_number, head_sha, f"{stage} returned non-mapping payload")
    state_err = _validate_live_pr_state(
        fetched,
        expected_pr_number=pr_number,
        expected_head_sha=head_sha,
        active_release_branch=active_release_branch,
    )
    if state_err is not None:
        return None, "", "", None, _refuse(pr_number, head_sha, f"{prefix}{state_err}")
    if not prepare_body:
        return fetched, "", "", None, None
    raw_title = " ".join(str(fetched.get("title") or "").splitlines()).strip()
    if not raw_title:
        return None, "", "", None, _refuse(pr_number, head_sha, f"{prefix}PR title is empty")
    subject = f"{raw_title} (#{pr_number})"
    fetched_body = str(fetched.get("body") or "")
    if expected_title is not None and raw_title != expected_title:
        if not _has_retroactive_attestation_marker(subject):
            return None, "", "", None, _refuse(
                pr_number, head_sha, f"{prefix}PR title drifted between preflight and merge"
            )
    if expected_body is not None and fetched_body != expected_body:
        has_malformed = _has_retroactive_attestation_marker(fetched_body) and not parse_retroactive_attestation_commits(
            fetched_body
        )
        if not has_malformed:
            return None, "", "", None, _refuse(
                pr_number, head_sha, f"{prefix}PR body drifted between preflight and merge"
            )
    merge_body, abort_reason = _prepare_and_validate_merge_body(
        pr_number, head_sha, fetched, subject=subject, body_builder_fn=body_builder_fn
    )
    if abort_reason is not None or merge_body is None:
        default_msg = "pre-merge locked attestation pre-validation failed" if is_locked else "attestation pre-validation failed"
        return None, "", "", None, AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="attestation_abort",
            reason=abort_reason or default_msg,
        )
    if expected_merge_body is not None and merge_body != expected_merge_body:
        return None, "", "", None, _refuse(
            pr_number, head_sha, f"{prefix}PR body drifted between preflight and merge"
        )
    return fetched, raw_title, subject, merge_body, None


def _is_valid_auto_bypass_receipt(receipt: Any) -> bool:
    """Return True iff `receipt` is an `auto_bypassed` receipt at the exact 2-run hard cap."""
    if getattr(receipt, "status", None) != "auto_bypassed":
        return False
    run = getattr(receipt, "run", None)
    if isinstance(run, bool) or run != MAX_OWNER_GATE_RUNS:
        return False
    max_runs = getattr(receipt, "max_runs", None)
    if max_runs is not None and (isinstance(max_runs, bool) or max_runs != MAX_OWNER_GATE_RUNS):
        return False
    return True


def _fetch_and_verify_live_comments(
    repo: str,
    pr_number: int,
    head_sha: str,
    *,
    trusted_logins: frozenset[str],
    get_comments_fn: Callable[..., Sequence[Mapping[str, Any]]] | None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    commit_ts: str | None = None,
    verify_evidence: bool = False,
    locked_timeout: float | None = None,
    command: tuple[str, ...] = (),
    repo_root: Path | None = None,
    base_sha: str | None = None,
) -> tuple[list[Mapping[str, Any]] | None, AutoMergeResult | None]:
    """Fetch live comments Fail-Closed, validate Mapping items, receipts, and optionally V2 evidence."""
    is_locked = locked_timeout is not None
    locked_deadline = (time.monotonic() + float(locked_timeout)) if is_locked else None
    stage = "pre-merge locked comments refresh" if is_locked else "live comments refresh"
    prefix = "pre-merge locked recheck failed: " if is_locked else ""
    if get_comments_fn is None:
        return None, _refuse(pr_number, head_sha, f"{prefix}missing get_comments_fn (Fail-Closed)")
    try:
        refreshed = (
            _invoke_locked_probe(get_comments_fn, repo, pr_number, timeout=locked_timeout)
            if is_locked
            else get_comments_fn(repo, pr_number)
        )
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(f"[owner-gate] WARNING: PR #{pr_number} {stage} failed ({status}): {exc}", file=sys.stderr)
        return None, AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status=status,
            reason=f"{stage} failed: {exc}",
            command=command,
        )
    if not isinstance(refreshed, Sequence) or isinstance(refreshed, (str, bytes)):
        return None, _refuse(pr_number, head_sha, f"{stage} returned non-sequence payload")
    items = list(refreshed)
    if any(not isinstance(item, Mapping) for item in items):
        return None, _refuse(pr_number, head_sha, f"{stage} returned non-mapping comment item")

    receipts = parse_trusted_receipts(items, trusted_logins=trusted_logins)
    if not receipts:
        return None, _refuse(pr_number, head_sha, f"{prefix}missing trusted aimba-owner-gate receipt")
    latest_receipt = receipts[-1]
    receipt_matches = latest_receipt.head == head_sha
    if not receipt_matches and latest_receipt.status == "passed" and latest_receipt.fp and repo_root is not None and base_sha:
        rem = _locked_remaining_timeout(locked_deadline)
        if rem == 0.0:
            return None, AutoMergeResult(pr_number, head_sha, "transient_error", False, f"{prefix}locked timeout budget exhausted before diff fingerprint verification", command)
        inh_kw: dict[str, Any] = {"timeout": rem} if rem is not None else {}
        inh_state, inh_reason = check_pr_receipt_inheritance(repo_root, base_sha=base_sha, head_sha=head_sha, receipt_head=latest_receipt.head, receipt_fp=latest_receipt.fp, pr_number=pr_number, **inh_kw)
        if inh_state == "unknown":
            return None, AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status="transient_error", reason=f"{prefix}diff fingerprint verification unknown: {inh_reason}", command=command)
        receipt_matches = inh_state == "matched"
    # Trusted receipt must be a gate pass for this head: `passed` (exact head, or inherited past
    # diff fingerprint when unchanged) or exact-head `auto_bypassed` at `run == MAX_OWNER_GATE_RUNS`
    # (2-run cap reached; never inherited across heads). Everything else fails closed.
    receipt_allows_merge = (
        latest_receipt.status == "passed" or _is_valid_auto_bypass_receipt(latest_receipt)
    )
    if not receipt_allows_merge or not receipt_matches:
        receipt_max_runs = getattr(latest_receipt, "max_runs", None)
        max_runs_label = MAX_OWNER_GATE_RUNS if receipt_max_runs is None else receipt_max_runs
        return None, _refuse(
            pr_number,
            head_sha,
            f"{prefix}latest trusted owner-gate receipt is status={latest_receipt.status!r} "
            f"run={latest_receipt.run}/{max_runs_label} "
            f"head={latest_receipt.head[:12]} "
            f"(expected passed for {head_sha[:12]} or exact-head auto_bypassed at "
            f"run={MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS})",
        )
    if verify_evidence:
        rem = _locked_remaining_timeout(locked_deadline)
        if rem == 0.0:
            return None, AutoMergeResult(pr_number, head_sha, "transient_error", False, f"{prefix}locked timeout budget exhausted before AIMBA_REVIEW_EVIDENCE verification", command)
        ev_kw: dict[str, Any] = {"timeout": rem} if rem is not None else {}
        ev_ok, ev_reason = verify_review_evidence(_extract_comment_bodies(items), head_sha, session_verifier=session_verifier, pr_number=pr_number, repo=repo, commit_timestamp=commit_ts, repo_root=repo_root, base_sha=base_sha, **ev_kw)
        if not ev_ok:
            if ev_reason.startswith("git_fingerprint_unknown:"):
                return None, AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status="transient_error", reason=f"{prefix}AIMBA_REVIEW_EVIDENCE unknown: {ev_reason}", command=command)
            return None, _refuse(pr_number, head_sha, f"{prefix}AIMBA_REVIEW_EVIDENCE invalid: {ev_reason}")
    return items, None


def _check_stop_or_deadline(
    pr_number: int,
    head_sha: str,
    stage: str,
    *,
    stop_requested_fn: Callable[[], bool] | None,
    abort_event: threading.Event | None,
    cycle_deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    check_deadline: bool = True,
    command: tuple[str, ...] = (),
) -> AutoMergeResult | None:
    if _is_aborted(stop_requested_fn, abort_event):
        return AutoMergeResult(pr_number, head_sha, "aborted", False, f"stop requested {stage}", command)
    if check_deadline and cycle_deadline is not None and clock_fn() >= cycle_deadline:
        return AutoMergeResult(pr_number, head_sha, "skipped", False, f"cycle_deadline exhausted {stage}", command)
    return None


def _invoke_run_merge_fn(run_merge_fn: Callable[..., Any], cmd: tuple[str, ...], merge_body: str) -> Any:
    sig = inspect.signature(run_merge_fn)
    accepts_input = "input_text" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )
    return run_merge_fn(cmd, input_text=merge_body) if accepts_input else run_merge_fn(cmd)


def _gov_fail_result(pr_number: int, head_sha: str, reason: str, command: tuple[str, ...] = ()) -> AutoMergeResult:
    return AutoMergeResult(pr_number, head_sha, "transient_error", False, reason, command) if reason.startswith("governance_path_unknown:") else AutoMergeResult(pr_number, head_sha, "refused", False, reason, command)

def _locked_recheck_comments_and_governance(
    repo: str, pr_number: int, locked_base_sha: str, head_sha: str, *,
    trusted_logins: frozenset[str], get_comments_fn: Callable[..., Sequence[Mapping[str, Any]]],
    get_pr_files_fn: Callable[..., Sequence[Mapping[str, Any]]] | None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]],
    commit_ts: str, locked_timeout: float, command: tuple[str, ...], repo_root: Path | None,
    stop_requested_fn: Callable[[], bool] | None = None, abort_event: threading.Event | None = None,
    cycle_deadline: float | None = None, clock_fn: Callable[[], float] = time.monotonic,
) -> AutoMergeResult | None:
    from scripts.ci._single_pr_owner_gate import check_auto_merge_governance_paths
    dl = clock_fn() + float(locked_timeout)
    _, err = _fetch_and_verify_live_comments(repo, pr_number, head_sha, trusted_logins=trusted_logins, get_comments_fn=get_comments_fn, session_verifier=session_verifier, commit_ts=commit_ts, verify_evidence=True, locked_timeout=locked_timeout, command=command, repo_root=repo_root, base_sha=locked_base_sha)
    if err is not None:
        return err
    stop_res = _check_stop_or_deadline(pr_number, head_sha, "after pre-merge locked comments refresh", stop_requested_fn=stop_requested_fn, abort_event=abort_event, cycle_deadline=cycle_deadline, clock_fn=clock_fn, command=command)
    if stop_res is not None:
        return stop_res
    if (rem := dl - clock_fn()) <= 0.0:
        return AutoMergeResult(pr_number, head_sha, "transient_error", False, "governance_path_unknown:locked_timeout_exhausted", command)
    ok_gov, gov_reason = check_auto_merge_governance_paths(repo, pr_number, locked_base_sha, head_sha, repo_root=repo_root, get_pr_files_fn=get_pr_files_fn, timeout=rem)
    return None if ok_gov else _gov_fail_result(pr_number, head_sha, gov_reason, command)

def maybe_auto_squash_merge(
    repo: str,
    pr: Mapping[str, Any],
    *,
    comments: Sequence[Mapping[str, Any]],
    active_release_branch: str | None,
    trusted_logins: frozenset[str],
    repo_root: Path | None = None,
    required_checks: Sequence[str] | None = None,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    get_pr_fn: Callable[..., Mapping[str, Any]] = _default_get_pr,
    get_comments_fn: Callable[..., Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    get_check_runs_fn: Callable[[str, str], Sequence[Mapping[str, Any]]] = _default_get_check_runs,
    get_pr_files_fn: Callable[..., Sequence[Mapping[str, Any]]] | None = None,
    run_merge_fn: Callable[..., Any] = _default_run_merge,
    body_builder_fn: Callable[[Mapping[str, Any], str], str] | None = None,
    stop_requested_fn: Callable[[], bool] | None = None,
    abort_event: threading.Event | None = None,
    write_lock: Any = _GITHUB_WRITE_LOCK,
    cycle_deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    ref_update_lock_path: Path | str | None = None,
) -> AutoMergeResult:
    """Execute Fail-Closed head-SHA-pinned non-admin squash merge when ALL live gates pass."""
    _ = comments  # Fail-Closed: always refresh live comments via get_comments_fn.
    try:
        pr_number = int(pr["number"])
    except (KeyError, TypeError, ValueError):
        return _refuse(0, "", "invalid PR number")
    if pr_number <= 0:
        return _refuse(pr_number, "", "invalid PR number")

    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return _refuse(pr_number, head_sha, "invalid 40-hex head_sha")

    stop_res = _check_stop_or_deadline(
        pr_number, head_sha, "before auto-squash-merge preflight",
        stop_requested_fn=stop_requested_fn, abort_event=abort_event,
        cycle_deadline=cycle_deadline, clock_fn=clock_fn,
    )
    if stop_res is not None:
        return stop_res

    if not is_auto_squash_merge_enabled(env, default=True):
        return AutoMergeResult(pr_number, head_sha, "disabled", False, f"disabled by {AUTO_SQUASH_MERGE_ENV}")

    if session_verifier is None:
        return _refuse(pr_number, head_sha, "missing_session_verifier: SQLite/Gemini provenance verifier is required (Fail-Closed)")

    unknown_retries = resolve_unknown_retries(env=env)
    unknown_backoff = resolve_unknown_backoff_seconds(env=env)
    live_pr: Mapping[str, Any] | None = None
    for attempt in range(unknown_retries + 1):
        try:
            fetched_pr = get_pr_fn(repo, pr_number)
        except Exception as exc:
            status = "transient_error" if _is_transient_error(exc) else "error"
            print(
                f"[owner-gate] WARNING: PR #{pr_number} live PR refresh failed ({status}): {exc}",
                file=sys.stderr,
            )
            return AutoMergeResult(
                pr_number=pr_number,
                head_sha=head_sha,
                status=status,
                reason=f"live PR refresh failed: {exc}",
            )
        if not isinstance(fetched_pr, Mapping):
            return _refuse(pr_number, head_sha, "live PR refresh returned non-mapping payload")
        live_pr = fetched_pr
        if not _should_retry_unknown_mergeable(live_pr, expected_head_sha=head_sha):
            break
        if attempt >= unknown_retries:
            break
        delay = min(MAX_UNKNOWN_BACKOFF_SECONDS, unknown_backoff * (attempt + 1))
        print(
            f"[owner-gate] INFO: PR #{pr_number} mergeable={live_pr.get('mergeable')!r}; "
            f"retrying ({attempt + 1}/{unknown_retries}) after {delay:.2f}s backoff",
            file=sys.stderr,
        )
        abort_reason = _sleep_for_unknown_retry(
            delay,
            stop_requested_fn=stop_requested_fn,
            abort_event=abort_event,
            cycle_deadline=cycle_deadline,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
        )
        if abort_reason is not None:
            return AutoMergeResult(
                pr_number=pr_number,
                head_sha=head_sha,
                status="aborted",
                merged=False,
                reason=abort_reason,
            )

    assert live_pr is not None

    pre_err = _validate_live_pr_state(
        live_pr,
        expected_pr_number=pr_number,
        expected_head_sha=head_sha,
        active_release_branch=active_release_branch,
    )
    if pre_err is not None:
        return _refuse(pr_number, head_sha, pre_err)

    stop_res = _check_stop_or_deadline(
        pr_number, head_sha, "after live PR refresh",
        stop_requested_fn=stop_requested_fn, abort_event=abort_event, check_deadline=False,
    )
    if stop_res is not None:
        return stop_res

    base_sha = str(live_pr.get("baseRefOid") or pr.get("baseRefOid") or "").strip().lower()
    effective_comments, comments_err = _fetch_and_verify_live_comments(
        repo, pr_number, head_sha, trusted_logins=trusted_logins, get_comments_fn=get_comments_fn, verify_evidence=False,
        repo_root=repo_root, base_sha=base_sha,
    )
    if comments_err is not None or effective_comments is None:
        return comments_err or _refuse(pr_number, head_sha, "live comments refresh failed")

    try:
        from scripts.ci.release_train_locking import _load_checks_with_repo_root, resolve_optional_repo_profile
        _p = resolve_optional_repo_profile(repo)
        req_checks = tuple(required_checks) if required_checks is not None else tuple(_load_checks_with_repo_root(load_required_checks, repo_root, _p, _p.default_branch if _p else "main"))
    except Exception as exc:
        return _refuse(pr_number, head_sha, f"failed to load required checks: {exc}")
    if not req_checks:
        return _refuse(pr_number, head_sha, "empty required checks configuration")

    try:
        check_runs = list(get_check_runs_fn(repo, head_sha))
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(f"[owner-gate] WARNING: PR #{pr_number} auto-merge check-runs fetch failed ({status}): {exc}", file=sys.stderr)
        return AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status=status, reason=str(exc))

    try:
        check_status, check_details = evaluate_checks(check_runs, required=req_checks)
    except Exception as exc:
        return _refuse(pr_number, head_sha, f"check-run evaluation error: {exc}")
    if check_status != "SUCCESS":
        return _refuse(pr_number, head_sha, f"required checks not SUCCESS ({check_status}): {', '.join(check_details)}")

    stop_res = _check_stop_or_deadline(
        pr_number, head_sha, "before review evidence verification",
        stop_requested_fn=stop_requested_fn, abort_event=abort_event, check_deadline=False,
    )
    if stop_res is not None:
        return stop_res

    raw_created_at = str(live_pr.get("createdAt") or live_pr.get("created_at") or "").strip()
    commit_ts = resolve_selection_commit_timestamp(raw_created_at)
    if not commit_ts:
        return _refuse(pr_number, head_sha, "missing createdAt timestamp (Fail-Closed: cannot evaluate Schema V2 cutoff)")
    ev_ok, ev_reason = verify_review_evidence(
        _extract_comment_bodies(effective_comments), head_sha,
        session_verifier=session_verifier, pr_number=pr_number, repo=repo, commit_timestamp=commit_ts,
        repo_root=repo_root, base_sha=base_sha,
    )
    if not ev_ok:
        if ev_reason.startswith("git_fingerprint_unknown:"):
            return AutoMergeResult(pr_number, head_sha, "transient_error", False, f"AIMBA_REVIEW_EVIDENCE unknown: {ev_reason}")
        return _refuse(pr_number, head_sha, f"AIMBA_REVIEW_EVIDENCE invalid: {ev_reason}")

    raw_title = " ".join(str(live_pr.get("title") or "").splitlines()).strip()
    if not raw_title:
        return _refuse(pr_number, head_sha, "PR title is empty")
    subject = f"{raw_title} (#{pr_number})"
    live_body = str(live_pr.get("body") or "")

    from scripts.ci._single_pr_owner_gate import auto_merge_gov_and_body_gate
    merge_body, early_res = auto_merge_gov_and_body_gate(
        repo, pr_number, base_sha, head_sha, live_pr,
        subject=subject, repo_root=repo_root, get_pr_files_fn=get_pr_files_fn,
        body_builder_fn=body_builder_fn, cycle_deadline=cycle_deadline, clock_fn=clock_fn,
        prepare_body_fn=_prepare_and_validate_merge_body,
        result_cls=AutoMergeResult, gov_fail_fn=_gov_fail_result,
    )
    if early_res is not None:
        return early_res
    assert merge_body is not None

    cmd = (
        "gh", "pr", "merge", str(pr_number), "--repo", repo,
        "--squash", "--match-head-commit", head_sha, "--subject", subject, "--body-file", "-",
    )
    if dry_run:
        return AutoMergeResult(pr_number, head_sha, "dry_run", False, "all gates passed (dry_run)", cmd)

    stop_res = _check_stop_or_deadline(
        pr_number, head_sha, "before acquiring GitHub write lock",
        stop_requested_fn=stop_requested_fn, abort_event=abort_event,
        cycle_deadline=cycle_deadline, clock_fn=clock_fn, command=cmd,
    )
    if stop_res is not None:
        return stop_res

    lock_ctx = write_lock if write_lock is not None else contextlib.nullcontext()
    try:
        with lock_ctx:
            stop_res = _check_stop_or_deadline(
                pr_number, head_sha, "after acquiring GitHub write lock",
                stop_requested_fn=stop_requested_fn, abort_event=abort_event, check_deadline=False, command=cmd,
            )
            if stop_res is not None:
                return stop_res
            pr_probe_timeout = _compute_locked_probe_timeout(cycle_deadline, clock_fn)
            if pr_probe_timeout is None:
                return AutoMergeResult(pr_number, head_sha, "skipped", False, "cycle_deadline exhausted after acquiring GitHub write lock", cmd)
            locked_pr, _, _, locked_merge_body, locked_pr_err = _fetch_and_validate_pr_snapshot(
                repo, pr_number, head_sha, active_release_branch=active_release_branch,
                get_pr_fn=get_pr_fn, body_builder_fn=body_builder_fn, locked_timeout=pr_probe_timeout,
                expected_title=raw_title, expected_body=live_body, expected_merge_body=merge_body,
                prepare_body=True, command=cmd,
                stop_requested_fn=stop_requested_fn, abort_event=abort_event,
                cycle_deadline=cycle_deadline, clock_fn=clock_fn, sleep_fn=sleep_fn, env=env,
            )
            if locked_pr_err is not None or locked_pr is None or locked_merge_body is None:
                return locked_pr_err or _refuse(pr_number, head_sha, "pre-merge locked PR refresh failed")
            locked_base_sha = str(locked_pr.get("baseRefOid") or "").strip().lower()
            stop_res = _check_stop_or_deadline(
                pr_number, head_sha, "after pre-merge locked PR refresh",
                stop_requested_fn=stop_requested_fn, abort_event=abort_event, check_deadline=False, command=cmd,
            )
            if stop_res is not None:
                return stop_res
            comments_probe_timeout = _compute_locked_probe_timeout(cycle_deadline, clock_fn)
            if comments_probe_timeout is None:
                return AutoMergeResult(pr_number, head_sha, "skipped", False, "cycle_deadline exhausted after pre-merge locked PR refresh", cmd)
            locked_recheck_err = _locked_recheck_comments_and_governance(
                repo, pr_number, locked_base_sha, head_sha, trusted_logins=trusted_logins,
                get_comments_fn=get_comments_fn, get_pr_files_fn=get_pr_files_fn,
                session_verifier=session_verifier, commit_ts=commit_ts,
                locked_timeout=comments_probe_timeout, command=cmd, repo_root=repo_root,
                stop_requested_fn=stop_requested_fn, abort_event=abort_event,
                cycle_deadline=cycle_deadline, clock_fn=clock_fn,
            )
            if locked_recheck_err is not None:
                return locked_recheck_err
            stop_res = _check_stop_or_deadline(
                pr_number, head_sha, "after pre-merge locked comments refresh",
                stop_requested_fn=stop_requested_fn, abort_event=abort_event,
                cycle_deadline=cycle_deadline, clock_fn=clock_fn, command=cmd,
            )
            if stop_res is not None:
                return stop_res
            with narrow_ref_update_lock_for_merge(repo, ref_update_lock_path=ref_update_lock_path, env=env, is_default_merge_fn=(run_merge_fn is _default_run_merge)):
                proc = _invoke_run_merge_fn(run_merge_fn, cmd, locked_merge_body)
    except RefUpdateLockBusyError as exc:
        print(f"[owner-gate] INFO: PR #{pr_number} auto-merge skipped skip_reason=ref_update_lock_busy detail={exc}", file=sys.stderr)
        return AutoMergeResult(pr_number, head_sha, "skipped", False, f"skip_reason=ref_update_lock_busy ({exc})", cmd)
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(f"[owner-gate] WARNING: PR #{pr_number} auto-merge execution failed ({status}): {exc}", file=sys.stderr)
        return AutoMergeResult(pr_number, head_sha, status, False, str(exc), cmd)

    rc = int(getattr(proc, "returncode", 1))
    if rc == 0:
        return AutoMergeResult(pr_number, head_sha, "merged", True, "merged", cmd)

    stderr = str(getattr(proc, "stderr", "") or "").strip()[:300]
    status = "transient_error" if (rc == 124 or _is_transient_error(stderr)) else "merge_failed"
    print(f"[owner-gate] WARNING: PR #{pr_number} gh pr merge failed (status={status}, rc={rc}): {stderr}", file=sys.stderr)
    return AutoMergeResult(pr_number, head_sha, status, False, f"gh pr merge failed (rc={rc}): {stderr}", cmd)


def apply_auto_squash_merge_for_action(
    act: Any,
    *,
    repo: str,
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    active_release_branch: str | None,
    trusted_logins: frozenset[str],
    repo_root: Path,
    dry_run: bool = False,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    auto_merge_fn: Callable[..., Any] | None = None,
    get_comments_fn: Callable[..., Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    get_pr_files_fn: Callable[..., Sequence[Mapping[str, Any]]] | None = None,
    action_cls: Callable[..., Any],
    stop_requested_fn: Callable[[], bool] | None = None,
    abort_event: threading.Event | None = None,
    cycle_deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    ref_update_lock_path: Path | str | None = None,
) -> Any:
    """Invoke auto-squash-merge for an `already_passed`/`already_bypassed` PRGateAction with fault isolation."""
    if _is_aborted(stop_requested_fn, abort_event):
        return action_cls(
            pr_number=act.pr_number, head_sha=act.head_sha, action="auto_merge_aborted",
            run_number=act.run_number, status="aborted", detail="stop requested before auto-squash-merge",
        )
    if cycle_deadline is not None and clock_fn() >= cycle_deadline:
        return act
    merge_fn = auto_merge_fn or maybe_auto_squash_merge
    call_kwargs: dict[str, Any] = {
        "comments": comments,
        "active_release_branch": active_release_branch,
        "trusted_logins": trusted_logins,
        "repo_root": repo_root,
        "dry_run": dry_run,
        "session_verifier": session_verifier,
    }
    try:
        sig = inspect.signature(merge_fn)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        for opt_key, opt_val in (
            ("stop_requested_fn", stop_requested_fn),
            ("abort_event", abort_event),
            ("cycle_deadline", cycle_deadline),
            ("clock_fn", clock_fn),
            ("get_comments_fn", get_comments_fn),
            ("get_pr_files_fn", get_pr_files_fn),
            ("ref_update_lock_path", ref_update_lock_path),
        ):
            if opt_val is not None and (has_var_kw or opt_key in sig.parameters):
                call_kwargs[opt_key] = opt_val
    except (TypeError, ValueError):
        pass
    try:
        merge_res = merge_fn(repo, pr, **call_kwargs)
    except Exception as exc:
        print(
            f"[owner-gate] WARNING: PR #{act.pr_number} auto-squash-merge unexpected error: {exc}",
            file=sys.stderr,
        )
        return act
    m_status = str(getattr(merge_res, "status", "") or "")
    m_reason = str(getattr(merge_res, "reason", "") or "")
    mapped_status = "merged" if (getattr(merge_res, "merged", False) or m_status == "merged") else m_status
    mapped_action = _ACTION_STATUS_MAP.get(mapped_status)
    if mapped_action is not None:
        return action_cls(
            pr_number=act.pr_number, head_sha=act.head_sha, action=mapped_action,
            run_number=act.run_number, status=mapped_status, detail=m_reason,
        )
    return act
