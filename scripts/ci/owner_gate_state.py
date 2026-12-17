#!/usr/bin/env python3
"""Owner Gate state, concurrency, GitHub normalization, Dual-DB reuse, and dispatch.

Consolidates GitHub PR/markdown helpers, concurrency/rate-limit primitives,
atomic attempt-state lock machine, unified Gemini + ChatGPT (chatgpt_jobs)
dual-DB canonical/domain/per-PR receipt reuse, and ChatGPT/so-mcp + Stage 1
parallel owner evaluation dispatch.
"""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import inspect
import importlib
import json
import math
import os
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

sys.modules.setdefault("owner_gate_state", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.owner_gate_state", sys.modules[__name__])

from scripts.ci._release_train_auto_merge_helpers import _resolve_bounded_int
from scripts.ci.owner_scope_roster import collect_disjoint_pr_owner_scopes
from scripts.ci.owner_verdict import (
    OwnerApproval, VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, VERDICT_CLASSIFICATION_BUG,
    VERDICT_CLASSIFICATION_BUSINESS_REJECT, VERDICT_REJECT, VERDICT_UNKNOWN, build_unknown_bug_diagnostic,
    classify_unknown_bug_code, classify_verdict, parse_owner_approval, parse_owner_approval_tristate,
)
from scripts.ci.release_train_common import (
    make_outcome_unknown_retry_resolver as _make_outcome_unknown_retry_resolver,
)
from scripts.ci.release_train_drift_gate import normalize_repo_id
from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
from scripts.ci._release_train_http_deadline import _SAFE_FAILOVER_RUNTIME_RE

# ---------------------------------------------------------------------------
# 1. GitHub PR Normalization, Markdown Stripping & Trusted Actor Verification
# ---------------------------------------------------------------------------

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_BQ_LINE_RE = re.compile(r"^[ ]{0,3}>")
_BQ_PREFIX_RE = re.compile(r"^(?:[ ]{0,3}>[ \t]?)+")
_BQ_BREAK_RE = re.compile(
    r"^[ ]{0,3}(?:#{1,6}(?:[ \t]|$)|(?:`{3,}|~{3,})|(?:[*][ \t]*){3,}$"
    r"|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$|(?:[-*+]|1[.)])[ \t]+)"
)
_NONPARA_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]+|$)|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$)")

RETRY_LABEL = "owner-review-retry"
P0_HOTFIX_LABEL = "priority:p0-hotfix"
_READY_FOR_RELEASE_LABEL = "ready-for-release"
RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")

_TRANSIENT_DISPATCH_ERROR_RE = re.compile(
    r"(?:timeout|timed\s+out|outcome_unknown|rate[_ -]?limit|cooldown|connection|"
    r"econnreset|econnrefused|socket\s+hang\s+up|could\s+not\s+resolve\s+host|"
    r"\bhttp(?:/\d(?:\.\d)?)?\s*(?:error\s*)?(?:408|429|502|503|504)\b|"
    r"\bstatus(?:[ _-]?code)?\s*[:=]?\s*(?:408|429|502|503|504)\b|"
    r"\breturned\s+error\s*:\s*(?:408|429|502|503|504)\b|"
    r"\b408\s*:?\s*request\s+timeout\b|\b429\s*:?\s*too\s+many\s+requests\b|"
    r"\b502\s*:?\s*bad\s+gateway\b|\b503\s*:?\s*service\s+unavailable\b|"
    r"\b504\s*:?\s*gateway\s+timeout\b)", re.IGNORECASE,
)

_OPEN_PRS_GRAPHQL_QUERY = """
query($owner: String!, $name: String!, $baseRefName: String, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(
      states: OPEN
      baseRefName: $baseRefName
      orderBy: {field: CREATED_AT, direction: DESC}
      first: 100
      after: $endCursor
    ) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        title
        body
        state
        createdAt
        baseRefName
        baseRefOid
        headRefName
        headRefOid
        isDraft
        isCrossRepository
        mergeable
        mergeStateStatus
        author { login }
        labels(first: 50) { nodes { name } }
      }
    }
  }
}
""".strip()

def strip_markdown_non_prose(text: str) -> str:
    """Strip fenced/indented code blocks and blockquotes (aligned 1:1 with AIMBA markdown_strip.py)."""
    kept: list[str] = []
    fence: tuple[str, int] | None = None
    bq_fence: tuple[str, int] | None = None
    para = indented = in_blockquote = False
    for line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if fence is not None:
            m = _FENCE_CLOSE_RE.fullmatch(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                para, fence = False, None
            continue
        if _BQ_LINE_RE.match(line):
            rem = _BQ_PREFIX_RE.sub("", line)
            if bq_fence is not None:
                m = _FENCE_CLOSE_RE.fullmatch(rem)
                if m and m.group(1)[0] == bq_fence[0] and len(m.group(1)) >= bq_fence[1]:
                    bq_fence = None
                in_blockquote = False
            else:
                op = _FENCE_OPEN_RE.match(rem)
                if op and (op.group(1)[0] == "~" or "`" not in op.group(2)):
                    bq_fence, in_blockquote = (op.group(1)[0], len(op.group(1))), False
                else:
                    in_blockquote = bool(rem.strip(" \t"))
            para, indented = False, False
            continue
        bq_fence = None
        if in_blockquote:
            if not line.strip(" \t") or _BQ_BREAK_RE.match(line):
                in_blockquote = False
            else:
                continue
        opened = _FENCE_OPEN_RE.match(line)
        if opened and (opened.group(1)[0] == "~" or "`" not in opened.group(2)):
            fence = (opened.group(1)[0], len(opened.group(1)))
            continue
        is_blank = not line.strip(" \t")
        exp = line.expandtabs(4)
        cols = len(exp) - len(exp.lstrip(" "))
        if indented and (is_blank or cols >= 4):
            if is_blank:
                kept.append("")
            continue
        indented = False
        if cols >= 4 and not para:
            indented = True
            continue
        para = not (is_blank or bool(_NONPARA_RE.match(line)))
        kept.append(line)
    return "\n".join(kept)

def _normalize_rest_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    base_repo = (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), Mapping) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), Mapping) else ""
    head_repo_missing_fork = "repo" in head and head.get("repo") is None and bool(base_repo)
    return {
        "number": raw.get("number"), "title": raw.get("title") or "", "body": raw.get("body") or "",
        "state": str(raw.get("state") or "OPEN").strip().upper(),
        "createdAt": str(raw.get("created_at") or raw.get("createdAt") or "").strip(),
        "baseRefName": base.get("ref") or raw.get("baseRefName") or "",
        "baseRefOid": base.get("sha") or raw.get("baseRefOid") or "",
        "headRefName": head.get("ref") or raw.get("headRefName") or "",
        "headRefOid": head.get("sha") or raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("draft") or raw.get("isDraft")),
        "isCrossRepository": (
            bool(raw.get("isCrossRepository"))
            or head_repo_missing_fork
            or bool(base_repo and head_repo and str(base_repo).lower() != str(head_repo).lower())
        ),
        "author": raw.get("user") or raw.get("author") or {}, "labels": raw.get("labels") or [],
        "mergeable": raw.get("mergeable"),
        "mergeable_state": raw.get("mergeable_state") or raw.get("mergeStateStatus") or "",
    }

def _normalize_graphql_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    raw_labels = raw.get("labels")
    if isinstance(raw_labels, Mapping) and isinstance(raw_labels.get("nodes"), list):
        labels = [n for n in raw_labels["nodes"] if isinstance(n, Mapping)]
    elif isinstance(raw_labels, list):
        labels = raw_labels
    else:
        labels = []
    merge_state = str(raw.get("mergeStateStatus") or raw.get("mergeable_state") or "")
    return {
        "number": raw.get("number"), "title": raw.get("title") or "", "body": raw.get("body") or "",
        "state": str(raw.get("state") or "OPEN").strip().upper(),
        "createdAt": str(raw.get("createdAt") or raw.get("created_at") or "").strip(),
        "baseRefName": raw.get("baseRefName") or "", "baseRefOid": raw.get("baseRefOid") or "",
        "headRefName": raw.get("headRefName") or "", "headRefOid": raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("isDraft")), "isCrossRepository": bool(raw.get("isCrossRepository")),
        "author": raw.get("author") if isinstance(raw.get("author"), Mapping) else {}, "labels": labels,
        "mergeable": raw.get("mergeable"), "mergeable_state": merge_state, "mergeStateStatus": merge_state,
    }

def _parse_iso_utc(ts: str) -> dt.datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=dt.timezone.utc) if parsed.tzinfo is None else parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None

def _effective_run_dt(run: Mapping[str, Any]) -> dt.datetime | None:
    return _parse_iso_utc(str(run.get("startedAt") or "")) or _parse_iso_utc(str(run.get("createdAt") or ""))

def _safe_rerun_pr_gate(
    rerun_fn: Callable[..., int], repo: str, head_sha: str, pr_number: int,
    *, only_before_created_at: str | None = None,
) -> int:
    try:
        sig = inspect.signature(rerun_fn)
        if "only_before_created_at" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            return int(rerun_fn(repo, head_sha, only_before_created_at=only_before_created_at))
        if only_before_created_at is not None:
            return 0
        return int(rerun_fn(repo, head_sha))
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} pr-gate rerun failed safely: {exc}", file=sys.stderr)
        return 0

def _safe_remove_retry_label(remove_retry_label_fn: Callable[[str, int], None], repo: str, pr_number: int) -> None:
    try:
        remove_retry_label_fn(repo, pr_number)
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} remove retry label failed safely: {exc}", file=sys.stderr)

def resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra

def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()

def is_eligible_release_pr(
    pr: Mapping[str, Any], *, active_release_branch: str | None = None,
    trusted_logins: frozenset[str] | None = None,
) -> bool:
    from scripts.ci._release_train_integration_helpers import _is_valid_release_branch_date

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

def has_explicit_retry_trigger(
    pr: Mapping[str, Any], comments: Sequence[Mapping[str, Any]], *, after_receipt: Any,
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

def _default_fetch_issue_events_page(repo: str, pr_number: int, page: int) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/issues/{pr_number}/events?per_page=100&page={page}"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api events failed rc={proc.returncode}")
    data = json.loads(proc.stdout or "[]")
    if not isinstance(data, list):
        raise ValueError("gh api events returned non-list JSON")
    return data

def _control_flow_exception_types() -> Tuple[type[BaseException], ...]:
    """Collect RunCancelledError/RateLimitExceededError across package and bare imports."""
    types: List[type[BaseException]] = []
    for mod_name, attr in (
        ("scripts.ci.release_train_signal_guard", "RunCancelledError"),
        ("release_train_signal_guard", "RunCancelledError"),
        ("scripts.ci.gh_transient_retry", "RateLimitExceededError"),
        ("gh_transient_retry", "RateLimitExceededError"),
    ):
        mod = sys.modules.get(mod_name)
        if mod is None:
            try:
                mod = importlib.import_module(mod_name)
            except ImportError:
                continue
        cls = getattr(mod, attr, None)
        if isinstance(cls, type) and issubclass(cls, BaseException) and cls not in types:
            types.append(cls)
    return tuple(types)


def verify_trusted_p0_hotfix_actor(
    repo: str, pr_number: int, *, label: str = P0_HOTFIX_LABEL, trusted_logins: frozenset[str],
    fetch_events_fn: Optional[Callable[..., Any]] = None, max_pages: int = 10,
) -> tuple[bool, str]:
    """Fail-closed check that the latest `labeled` event for `label` came from a trusted actor."""
    if max_pages < 1:
        return False, "p0_hotfix_denied_pagination_limit"
    fetcher = fetch_events_fn if fetch_events_fn is not None else _default_fetch_issue_events_page
    all_events: list[Any] = []
    reached_end = False
    try:
        for page in range(1, max_pages + 1):
            raw_page = fetcher(repo, pr_number, page)
            page_events = json.loads(raw_page) if isinstance(raw_page, str) else raw_page
            if not isinstance(page_events, list):
                return False, "p0_hotfix_denied_api_error"
            all_events.extend(page_events)
            if len(page_events) < 100:
                reached_end = True
                break
    except Exception as exc:
        if isinstance(exc, _control_flow_exception_types()):
            raise
        return False, "p0_hotfix_denied_api_error"
    if not reached_end:
        return False, "p0_hotfix_denied_pagination_limit"

    target_label = (label or P0_HOTFIX_LABEL).strip().lower()
    last_labeled: Mapping[str, Any] | None = None
    for ev in all_events:
        if not isinstance(ev, Mapping) or str(ev.get("event") or "").strip().lower() != "labeled":
            continue
        lbl = ev.get("label")
        lbl_name = str(lbl.get("name") or "").strip().lower() if isinstance(lbl, Mapping) else ""
        if lbl_name == target_label:
            last_labeled = ev
    if last_labeled is None:
        return False, "p0_hotfix_denied_missing_event"
    actor = last_labeled.get("actor")
    actor_login = str(actor.get("login") or "").strip().lower() if isinstance(actor, Mapping) else ""
    trusted_norm = {str(u).strip().lower() for u in (trusted_logins or ()) if str(u).strip()}
    if actor_login and actor_login in trusted_norm:
        return True, "p0_hotfix_verified"
    return False, "p0_hotfix_denied_untrusted_actor"

# ---------------------------------------------------------------------------
# 2. Concurrency Primitives & Serialized GitHub Write Helpers
# ---------------------------------------------------------------------------

DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS = 10.0
DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES = 2
DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS = 1.0

_GH_WRITE_429_RE = re.compile(
    r"(?:\bhttp\s*(?:error\s*)?429\b|\bstatus(?:_code)?\s*[:=]?\s*429\b|\b429\s+too\s+many\s+requests\b)",
    re.IGNORECASE,
)
_GH_WRITE_RATE_LIMIT_MARKER_RE = re.compile(
    r"(?:secondary\s+rate\s+limit|api\s+rate\s+limit\s+exceeded|\brate\s+limit\s+exceeded\b"
    r"|abuse\s+detection|\bretry-after\b|x-ratelimit-remaining\s*:\s*0\b)", re.IGNORECASE,
)
_GITHUB_WRITE_LOCK = threading.RLock()

class PreDispatchBudgetExhaustedError(TimeoutError):
    """Pre-dispatch cycle budget exhaustion; releases attempt without consuming transient retry quota."""
    transient = True
    consume_transient_quota = False

class SharedAbortController:
    """Coordinates abort_event and a single shared absolute SIGTERM->SIGKILL deadline across workers."""

    def __init__(
        self, *, grace_seconds: float = DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.event = threading.Event()
        self._grace = max(0.05, float(grace_seconds))
        self._clock = clock_fn
        self._lock = threading.Lock()
        self._shutdown_deadline: float | None = None

    def trigger(self) -> None:
        with self._lock:
            if self._shutdown_deadline is None:
                self._shutdown_deadline = self._clock() + self._grace
            self.event.set()

    def is_set(self) -> bool:
        return self.event.is_set()

    def shutdown_deadline(self) -> float | None:
        with self._lock:
            return self._shutdown_deadline

class _SubmitStaggerGate:
    """Thread-safe stagger gate: reserves next_submit_at in short lock, waits outside lock."""

    def __init__(
        self, interval_seconds: float, *, clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._interval = max(0.0, float(interval_seconds))
        self._clock = clock_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._next_allowed: float | None = None

    def wait_turn(
        self, *, stop_requested_fn: Callable[[], bool] | None = None, deadline_monotonic: float | None = None,
        abort_event: threading.Event | None = None,
    ) -> None:
        if self._interval <= 0.0:
            return
        with self._lock:
            now = self._clock()
            target = now if (self._next_allowed is None or now >= self._next_allowed) else self._next_allowed
            self._next_allowed = target + self._interval
        while True:
            if (abort_event is not None and abort_event.is_set()) or (
                stop_requested_fn is not None and stop_requested_fn()
            ):
                raise InterruptedError("stop requested during submit stagger wait")
            now = self._clock()
            if deadline_monotonic is not None and now >= deadline_monotonic:
                raise PreDispatchBudgetExhaustedError("cycle deadline reached during submit stagger wait")
            remaining = target - now
            if remaining <= 0.0:
                return
            if deadline_monotonic is not None and target >= deadline_monotonic:
                raise PreDispatchBudgetExhaustedError("cycle deadline would be exceeded by submit stagger wait")
            wait_slice = min(remaining, 0.1)
            if abort_event is not None:
                if abort_event.wait(timeout=wait_slice):
                    raise InterruptedError("stop requested during submit stagger wait")
            else:
                self._sleep(wait_slice)

def is_github_write_rate_limit_error(stderr: str, stdout: str = "") -> bool:
    """Return True ONLY for HTTP 429 or rate-limit 403 (never auth/permission 403)."""
    combined = f"{stderr or ''}\n{stdout or ''}"
    return bool(_GH_WRITE_429_RE.search(combined) or _GH_WRITE_RATE_LIMIT_MARKER_RE.search(combined))

def run_github_write_with_retry(
    cmd: Sequence[str], *, timeout: int = 30, max_retries: int = DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES,
    base_delay_seconds: float = DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    abort_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """Serialize GitHub writes under lock; sleep OUTSIDE lock with bounded retry on rate-limit 403/429."""
    retries = max(0, int(max_retries))
    runner = subprocess.run if run_fn is None else run_fn
    attempt = 0
    while True:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested before GitHub write")
        with _GITHUB_WRITE_LOCK:
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("stop requested while waiting for GitHub write lock")
            proc = runner(list(cmd), capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode == 0 or attempt >= retries:
            return proc
        if not is_github_write_rate_limit_error(proc.stderr or "", proc.stdout or ""):
            return proc
        attempt += 1
        delay = max(0.0, float(base_delay_seconds)) * attempt
        if delay > 0.0:
            if abort_event is not None:
                if abort_event.wait(timeout=delay):
                    raise InterruptedError("stop requested during GitHub write rate-limit backoff")
            else:
                sleep_fn(delay)

def _wrap_serialized_write(
    fn: Callable[..., Any], *, abort_event: threading.Event | None = None,
) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested before serialized GitHub write")
        with _GITHUB_WRITE_LOCK:
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("stop requested while waiting for GitHub write lock")
            return fn(*args, **kwargs)
    return _wrapped

def _prepare_github_write_fn(
    fn: Callable[..., Any], *, abort_event: threading.Event | None, serialize_custom: bool,
    built_in_fns: Sequence[Callable[..., Any]] = (),
) -> Callable[..., Any]:
    """Pass abort_event to built-in write helpers WITHOUT outer lock re-entry; serialize custom callbacks only."""
    if fn in built_in_fns:
        @functools.wraps(fn)
        def _with_abort(*args: Any, **kwargs: Any) -> Any:
            kwargs.setdefault("abort_event", abort_event)
            return fn(*args, **kwargs)
        return _with_abort
    return _wrap_serialized_write(fn, abort_event=abort_event) if serialize_custom else fn

# ---------------------------------------------------------------------------
# 3. ChatGPT / so-mcp Subprocess Dispatch & Bounded Retry
# ---------------------------------------------------------------------------

_DISPATCH_SESSION_RE = re.compile(
    r"verified_conversation_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.IGNORECASE,
)

DEFAULT_OWNER_RETRY_ATTEMPTS = 3

_OWNER_NON_TRANSIENT_ERROR_RE = re.compile(
    r"(?:verified_conversation_id"
    r"|\b(?:authentication|unauthorized|forbidden|permission\s+denied|permissionerror"
    r"|operation\s+not\s+permitted|invalid_token|http\s*(?:400|401|403|404|422)"
    r"|401\s+unauthorized|403\s+forbidden|422\s+unprocessable"
    r"|x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority"
    r"|syntaxerror|syntax\s+error|invalid\s+syntax|importerror|modulenotfounderror"
    r"|filenotfounderror|valueerror|typeerror|keyerror|attributeerror|nameerror|assertionerror)\b)", re.IGNORECASE,
)
_OWNER_TRANSIENT_ERROR_RE = re.compile(
    r"(?:\b(?:http\s*(?:error\s*)?5\d{2}|50[0234]\s*:?\s*(?:internal\s+server\s+error|bad\s+gateway|service\s+unavailable|gateway\s+timeout)"
    r"|http\s*(?:error\s*)?429|429\s+too\s+many\s+requests|status(?:_code)?\s*[:=]?\s*429|too\s+many\s+requests|rate[ -]?limit(?:ed|ing|\s+exceeded)?"
    r"|resource_exhausted|too\s+many\s+tasks|gemini_task_limit"
    r"|timed?\s*out|timeout|deadline\s+exceeded|outcome_unknown"
    r"|connection\s+(?:reset|refused|aborted|closed)|broken\s+pipe|network\s+(?:is\s+)?unreachable"
    r"|could\s+not\s+resolve\s+host|temporary\s+failure\s+in\s+name\s+resolution|remote\s+end\s+hung\s+up"
    r"|gnutls|tls\s+(?:handshake|connection)|remote\s+error:\s*tls:|bad\s+record\s+mac|goaway|stream\s+error)\b"
    r"|(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.]))", re.IGNORECASE,
)
_EXPLICIT_NON_RETRYABLE_RE = re.compile(r'(?:"retryable"\s*:\s*false\b|\bretryable\s*=\s*false\b)', re.IGNORECASE)
_EXPLICIT_RETRYABLE_TRUE_RE = re.compile(r'(?:"retryable"\s*:\s*true\b|\bretryable\s*=\s*true\b)', re.IGNORECASE)
_STRUCTURED_SO_MCP_CODE_RE = re.compile(
    r'"code"\s*:\s*"(?:RESOURCE_EXHAUSTED|DEPENDENCY_UNAVAILABLE)"', re.IGNORECASE
)

_resolve_outcome_unknown_retries = _make_outcome_unknown_retry_resolver(
    env_var="AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES", default=2, max_retries=5, allow_blank_default=False,
    accepts_env=False,
)

def _is_transient_outcome_unknown(stderr: str) -> bool:
    text = stderr or ""
    lowered = text.lower()
    fatal_markers = (
        "authentication", "unauthorized", "forbidden", "permission denied",
        "permissionerror", "operation not permitted", "invalid_token",
        "http 401", "http 403", "syntaxerror", "syntax error", "invalid syntax",
        "importerror", "filenotfounderror", "valueerror",
    )
    if any(marker in lowered for marker in fatal_markers):
        return False
    return re.search(r"\boutcome_unknown\b", text, re.IGNORECASE) is not None

def _resolve_owner_eval_timeout(explicit_timeout: int | None) -> int:
    if explicit_timeout is not None:
        if isinstance(explicit_timeout, bool) or not isinstance(explicit_timeout, int) or explicit_timeout < 60:
            raise ValueError("Owner evaluation timeout must be an integer of at least 60 seconds")
        return explicit_timeout
    raw_timeout = os.environ.get("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS")
    if raw_timeout is None:
        return 2400
    try:
        timeout = int(raw_timeout.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds") from exc
    if timeout < 60:
        raise ValueError("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds")
    return timeout

def dispatch_chatgpt_owner_eval_with_session(
    eval_cmd: Sequence[str], prompt: str, *, timeout_seconds: int | None = None, require_session_id: bool = True,
    max_outcome_unknown_retries: int | None = None, retry_delay_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke stateless ChatGPT/so-mcp eval command and require verified_conversation_id on stderr (Fail-Closed)."""
    resolved_timeout = _resolve_owner_eval_timeout(timeout_seconds)
    retries = _resolve_outcome_unknown_retries(max_outcome_unknown_retries)
    attempt = 0
    while True:
        attempt += 1
        try:
            proc = subprocess.run(
                list(eval_cmd), input=prompt, capture_output=True, text=True, timeout=resolved_timeout, check=True,
            )
            break
        except subprocess.CalledProcessError as exc:
            stderr = str(exc.stderr or "")
            detail = "\n".join(part.strip() for part in (exc.stderr, exc.stdout) if part and part.strip())[:800]
            if _is_transient_outcome_unknown(stderr):
                if attempt <= retries:
                    if retry_delay_seconds > 0:
                        sleep_fn(retry_delay_seconds * attempt)
                    continue
                raise RuntimeError(f"Dispatcher OUTCOME_UNKNOWN after {attempt} attempts: {detail}") from exc
            raise RuntimeError(f"Dispatcher exited with status {exc.returncode}: {detail}") from exc

    m = _DISPATCH_SESSION_RE.search(proc.stderr or "")
    sid = m.group(1) if m else ""
    if require_session_id and not sid:
        raise RuntimeError("Dispatcher did not emit verified_conversation_id on stderr (Fail-Closed)")
    return proc.stdout, sid

def dispatch_chatgpt_owner_eval(eval_cmd: Sequence[str], prompt: str, *, timeout_seconds: int | None = None) -> str:
    """Invoke an external stateless ChatGPT/so-mcp evaluation command via stdin/stdout."""
    out, _ = dispatch_chatgpt_owner_eval_with_session(
        eval_cmd, prompt, timeout_seconds=timeout_seconds, require_session_id=False
    )
    return out

def _is_retryable_owner_eval_error(exc: BaseException) -> bool:
    """Return True only for explicit transient network/timeout/rate-limit/5xx/EOF or retryable so-mcp errors."""
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return True
    if not isinstance(exc, RuntimeError):
        return False
    msg = str(exc)
    if _OWNER_NON_TRANSIENT_ERROR_RE.search(msg) or _EXPLICIT_NON_RETRYABLE_RE.search(msg):
        return False
    if _STRUCTURED_SO_MCP_CODE_RE.search(msg) or re.search(r"\bdependency_unavailable\b", msg, re.IGNORECASE):
        return _EXPLICIT_RETRYABLE_TRUE_RE.search(msg) is not None
    return _OWNER_TRANSIENT_ERROR_RE.search(msg) is not None

def _call_owner_eval_single_attempt(eval_argv: Sequence[str], prompt: str) -> tuple[str, str]:
    """Invoke dispatch_chatgpt_owner_eval_with_session with inner OUTCOME_UNKNOWN retries disabled."""
    fn = dispatch_chatgpt_owner_eval_with_session
    target = getattr(fn, "side_effect", None)
    sig_target = target if callable(target) else fn
    try:
        params = inspect.signature(sig_target).parameters
        accepts_retries = "max_outcome_unknown_retries" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_retries = True
    if accepts_retries:
        return fn(eval_argv, prompt, require_session_id=True, max_outcome_unknown_retries=0)
    return fn(eval_argv, prompt, require_session_id=True)

def dispatch_owner_eval_with_retry(
    eval_argv: Sequence[str], prompt: str, *, max_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    fallback_eval_cmd: str | None = None, retry_delay_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke primary owner dispatcher with bounded in-step retries and optional fallback."""
    attempts = max(1, max_attempts)
    last_exc: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return _call_owner_eval_single_attempt(eval_argv, prompt)
        except (RuntimeError, subprocess.TimeoutExpired, TimeoutError) as exc:
            if not _is_retryable_owner_eval_error(exc):
                raise
            last_exc = exc
            if attempt < attempts and retry_delay_seconds > 0:
                sleep_fn(retry_delay_seconds * attempt)
    fb_raw = (
        fallback_eval_cmd
        if fallback_eval_cmd is not None
        else os.environ.get("AIMBA_OWNER_FALLBACK_DISPATCHER_CMD", "")
    ).strip()
    if fb_raw:
        return _call_owner_eval_single_attempt(shlex.split(fb_raw), prompt)
    assert last_exc is not None
    raise last_exc

# ---------------------------------------------------------------------------
# 4. Config Resolvers, Attempt State Machine & Outcome Dataclasses
# ---------------------------------------------------------------------------

DEFAULT_ATTEMPT_STATE_FILENAME = "pr_owner_gate_attempts.json"
DEFAULT_MAX_PRS_PER_CYCLE = 2
MAX_ALLOWED_PRS_PER_CYCLE = 50
MAX_PRS_PER_CYCLE_ENV = "AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE"
DEFAULT_TIME_BUDGET_SECONDS = 180
MAX_ALLOWED_TIME_BUDGET_SECONDS = 3600
TIME_BUDGET_SECONDS_ENV = "AIMBA_OWNER_GATE_TIME_BUDGET_SECONDS"
DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS = 7200
MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS = 86400
MAX_TRANSIENT_RETRIES = 1
MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT = MAX_TRANSIENT_RETRIES
TRANSIENT_ROLLBACKS_STATE_KEY = "_transient_rollbacks"
ATTEMPT_META_STATE_KEY = "_attempt_meta"
STALE_RECOVERIES_STATE_KEY = "_stale_recoveries"
STALE_ATTEMPT_TTL_SECONDS_ENV = "AIMBA_OWNER_GATE_STALE_ATTEMPT_TTL_SECONDS"
MIN_STALE_ATTEMPT_TTL_SECONDS = 60
DEFAULT_STALE_ATTEMPT_TTL_SECONDS = 1800
MAX_STALE_ATTEMPT_TTL_SECONDS = 86400
MAX_STALE_RECOVERIES_ENV = "AIMBA_OWNER_GATE_MAX_STALE_RECOVERIES"
MIN_STALE_RECOVERIES = 0
DEFAULT_STALE_RECOVERIES = 2
MAX_ALLOWED_STALE_RECOVERIES = 3
DEFAULT_MAX_CONCURRENT_PRS = 1
MAX_ALLOWED_CONCURRENT_PRS = 16
MAX_CONCURRENT_PRS_ENV = "AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS"
DEFAULT_MAX_IN_FLIGHT_DISPATCHES = 2
MAX_ALLOWED_IN_FLIGHT_DISPATCHES = 16
MAX_IN_FLIGHT_DISPATCHES_ENV = "AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES"
DEFAULT_SUBMIT_STAGGER_SECONDS = 4.0
MAX_ALLOWED_SUBMIT_STAGGER_SECONDS = 30.0
SUBMIT_STAGGER_SECONDS_ENV = "AIMBA_OWNER_GATE_SUBMIT_STAGGER_SECONDS"
DEFAULT_MIN_DISPATCH_BUDGET_SECONDS = 5.0
VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK = "transient_rollback"

_BENIGN_STALE_DIGEST_RE = re.compile(r"stale\s+baseline\s+digest", re.IGNORECASE)
_BENIGN_SHA_DRIFT_RE = re.compile(
    r"baseline\s+head_sha\s+invalid/mismatch\s*\(\s*[0-9a-f]{7,40}\s*!=\s*[0-9a-f]{7,40}\s*\)", re.IGNORECASE,
)
_NON_TRANSIENT_DISPATCH_EXTRA_RE = re.compile(
    r"(?:\boutcome_unknown\s+after\s+\d+\s+attempts?\b|\bafter\s+\d+\s+attempt(?:\(s\)|s)?\s+due\s+to\s+outcome_unknown\b"
    r"|\brequest_changes\b|\bmissing/empty\s+baseline\s+digest\b"
    r"|\binvalid\s+baseline\s+digest\s+json\b|\binvalid\s+aimba_baseline_max_age_seconds\b"
    r"|\bcorrupt\b|\bbad\s+credentials\b|\bresource\s+not\s+accessible\b)", re.IGNORECASE,
)
_TRANSIENT_DISPATCH_EXTRA_RE = re.compile(
    r"(?:\bhttp\s*(?:error\s*)?(?:429|503)\b|\bstatus(?:_code)?\s*[:=]?\s*(?:429|503)\b"
    r"|\b503\s*:?\s*service\s+unavailable\b|\b429\s*:?\s*too\s+many\s+requests\b"
    r"|\bgemini_clients_busy\b|\bconnection(?:error|refusederror|reseterror|abortederror)\b)", re.IGNORECASE,
)

class TransientOwnerReviewError(RuntimeError):
    """Transient dispatch failure eligible for bounded attempt reservation rollback."""
    transient = True

def is_transient_dispatch_result(res: Mapping[str, Any]) -> bool:
    rc = res.get("returncode")
    stderr, stdout = str(res.get("stderr") or ""), str(res.get("stdout") or "")
    reason, detail = str(res.get("validation_reason") or ""), str(res.get("detail") or "")
    combined = "\n".join(p for p in (stderr, reason, detail) if p).strip()
    drift_combined = "\n".join(p for p in (stderr, stdout, reason, detail) if p).strip()
    if str(res.get("verdict") or "").strip().upper() in ("REJECT", "REQUEST_CHANGES"):
        return False
    is_fatal = bool(
        combined and (
            _OWNER_NON_TRANSIENT_ERROR_RE.search(combined)
            or _EXPLICIT_NON_RETRYABLE_RE.search(combined)
            or _NON_TRANSIENT_DISPATCH_EXTRA_RE.search(combined)
        )
    )
    if isinstance(rc, int) and not isinstance(rc, bool):
        if rc == 0:
            if res.get("validation_ok") or is_fatal:
                return False
            return re.search(r"\boutcome_unknown\b", reason, re.IGNORECASE) is not None
        if rc in (4, 6):
            return False
        if rc in (5, 7):
            pat = _BENIGN_STALE_DIGEST_RE if rc == 5 else _BENIGN_SHA_DRIFT_RE
            return (
                pat.search(drift_combined) is not None
                and _OWNER_NON_TRANSIENT_ERROR_RE.search(drift_combined) is None
                and _NON_TRANSIENT_DISPATCH_EXTRA_RE.search(drift_combined) is None
            )
        if rc == 124:
            return not is_fatal
    if not combined or is_fatal:
        return False
    if _STRUCTURED_SO_MCP_CODE_RE.search(combined):
        return _EXPLICIT_RETRYABLE_TRUE_RE.search(combined) is not None
    return bool(
        _OWNER_TRANSIENT_ERROR_RE.search(combined)
        or _SAFE_FAILOVER_RUNTIME_RE.search(combined)
        or _TRANSIENT_DISPATCH_EXTRA_RE.search(combined)
    )

def default_attempt_state_path() -> Path:
    state_dir = (os.environ.get("AIMBA_STATE_DIR") or "/var/lib/aimba-release-train").strip() or "/var/lib/aimba-release-train"
    return Path(state_dir) / DEFAULT_ATTEMPT_STATE_FILENAME

def _warn_gate(msg: str) -> None:
    print(f"[owner-gate] WARNING: {msg}", file=sys.stderr)

def resolve_max_prs_per_cycle(max_prs_per_cycle: int | None = None) -> int:
    if max_prs_per_cycle is not None:
        if isinstance(max_prs_per_cycle, bool) or not isinstance(max_prs_per_cycle, int) or not (0 < max_prs_per_cycle <= MAX_ALLOWED_PRS_PER_CYCLE):
            _warn_gate(f"invalid max_prs_per_cycle={max_prs_per_cycle!r}; falling back to {DEFAULT_MAX_PRS_PER_CYCLE}")
            return DEFAULT_MAX_PRS_PER_CYCLE
        return max_prs_per_cycle
    raw = os.environ.get(MAX_PRS_PER_CYCLE_ENV)
    if raw is None or not raw.strip():
        return DEFAULT_MAX_PRS_PER_CYCLE
    try:
        parsed = int(raw.strip())
    except ValueError:
        _warn_gate(f"invalid {MAX_PRS_PER_CYCLE_ENV}={raw!r}; falling back to {DEFAULT_MAX_PRS_PER_CYCLE}")
        return DEFAULT_MAX_PRS_PER_CYCLE
    if not (0 < parsed <= MAX_ALLOWED_PRS_PER_CYCLE):
        _warn_gate(f"out-of-range {MAX_PRS_PER_CYCLE_ENV}={raw!r}; falling back to {DEFAULT_MAX_PRS_PER_CYCLE}")
        return DEFAULT_MAX_PRS_PER_CYCLE
    return parsed

def _resolve_bounded_float(
    explicit: float | int | None, *, env_var: str, param_name: str, default: float, min_inclusive: bool,
    max_allowed: float, clamp_max: bool, env: Mapping[str, Any] | None = None,
) -> float:
    def _below_min(v: float) -> bool:
        return v < 0.0 if min_inclusive else v <= 0.0

    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, (int, float)):
            _warn_gate(f"invalid {param_name}={explicit!r}; falling back to {default}")
            return float(default)
        try:
            val = float(explicit)
        except OverflowError:
            _warn_gate(f"invalid {param_name}={explicit!r}; falling back to {default}")
            return float(default)
        if not math.isfinite(val) or _below_min(val) or (not clamp_max and val > max_allowed):
            _warn_gate(f"invalid {param_name}={explicit!r}; falling back to {default}")
            return float(default)
        if clamp_max and val > max_allowed:
            _warn_gate(f"clamping {param_name}={val} to {max_allowed}")
            return float(max_allowed)
        return val
    raw = (os.environ if env is None else env).get(env_var)
    if raw is None or (isinstance(raw, str) and not raw.strip()) or isinstance(raw, bool):
        return float(default)
    try:
        parsed = float(str(raw).strip())
    except (TypeError, ValueError, OverflowError):
        _warn_gate(f"invalid {env_var}={raw!r}; falling back to {default}")
        return float(default)
    if not math.isfinite(parsed) or _below_min(parsed) or (not clamp_max and parsed > max_allowed):
        _warn_gate(f"out-of-range {env_var}={raw!r}; falling back to {default}")
        return float(default)
    if clamp_max and parsed > max_allowed:
        _warn_gate(f"clamping {env_var}={parsed} to {max_allowed}")
        return float(max_allowed)
    return parsed

def resolve_time_budget_seconds(time_budget_seconds: float | int | None = None) -> float:
    return _resolve_bounded_float(
        time_budget_seconds, env_var=TIME_BUDGET_SECONDS_ENV, param_name="time_budget_seconds",
        default=float(DEFAULT_TIME_BUDGET_SECONDS), min_inclusive=False,
        max_allowed=float(MAX_ALLOWED_TIME_BUDGET_SECONDS), clamp_max=False,
    )

def resolve_submit_stagger_seconds(
    submit_stagger_seconds: float | int | None = None, *, env: Mapping[str, Any] | None = None,
) -> float:
    return _resolve_bounded_float(
        submit_stagger_seconds, env_var=SUBMIT_STAGGER_SECONDS_ENV, param_name="submit_stagger_seconds",
        default=float(DEFAULT_SUBMIT_STAGGER_SECONDS), min_inclusive=True,
        max_allowed=float(MAX_ALLOWED_SUBMIT_STAGGER_SECONDS), clamp_max=True, env=env,
    )

def resolve_owner_gate_dispatch_timeout(env: Mapping[str, Any] | None = None) -> int:
    raw = (os.environ if env is None else env).get("AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS")
    if isinstance(raw, bool) or not isinstance(raw, str):
        return DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS
    try:
        val = int(raw.strip())
    except ValueError:
        return DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS
    return val if 0 < val <= MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS else DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS

def _resolve_clamped_positive_int(
    explicit: int | None, *, env_var: str, default: int, max_allowed: int, env: Mapping[str, Any] | None = None,
) -> int:
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit <= 0:
            _warn_gate(f"invalid {env_var} override={explicit!r}; falling back to {default}")
            return default
        if explicit > max_allowed:
            _warn_gate(f"clamping {env_var} override={explicit} to {max_allowed}")
            return max_allowed
        return explicit
    raw = (os.environ if env is None else env).get(env_var)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        _warn_gate(f"invalid {env_var}={raw!r}; falling back to {default}")
        return default
    try:
        parsed = int(str(raw).strip())
    except ValueError:
        _warn_gate(f"invalid {env_var}={raw!r}; falling back to {default}")
        return default
    if parsed <= 0:
        _warn_gate(f"out-of-range {env_var}={raw!r}; falling back to {default}")
        return default
    if parsed > max_allowed:
        _warn_gate(f"clamping {env_var}={parsed} to {max_allowed}")
        return max_allowed
    return parsed

def resolve_max_concurrent_prs(max_concurrent_prs: int | None = None, *, env: Mapping[str, Any] | None = None) -> int:
    return _resolve_clamped_positive_int(
        max_concurrent_prs, env_var=MAX_CONCURRENT_PRS_ENV, default=DEFAULT_MAX_CONCURRENT_PRS,
        max_allowed=MAX_ALLOWED_CONCURRENT_PRS, env=env,
    )

def resolve_max_in_flight_dispatches(max_in_flight_dispatches: int | None = None, *, env: Mapping[str, Any] | None = None) -> int:
    return _resolve_clamped_positive_int(
        max_in_flight_dispatches, env_var=MAX_IN_FLIGHT_DISPATCHES_ENV, default=DEFAULT_MAX_IN_FLIGHT_DISPATCHES,
        max_allowed=MAX_ALLOWED_IN_FLIGHT_DISPATCHES, env=env,
    )

def resolve_stale_attempt_ttl_seconds(ttl: int | None = None, *, env: Mapping[str, Any] | None = None) -> int:
    return _resolve_bounded_int(
        ttl, env_var=STALE_ATTEMPT_TTL_SECONDS_ENV, default=DEFAULT_STALE_ATTEMPT_TTL_SECONDS,
        min_value=MIN_STALE_ATTEMPT_TTL_SECONDS, max_value=MAX_STALE_ATTEMPT_TTL_SECONDS, env=env,
    )

def resolve_max_stale_recoveries(cap: int | None = None, *, env: Mapping[str, Any] | None = None) -> int:
    return _resolve_bounded_int(
        cap, env_var=MAX_STALE_RECOVERIES_ENV, default=DEFAULT_STALE_RECOVERIES,
        min_value=MIN_STALE_RECOVERIES, max_value=MAX_ALLOWED_STALE_RECOVERIES, env=env,
    )

def _entry_run_int(val: Any) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0

def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False

def _save_attempt_state_atomic(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

def try_reserve_attempt_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any], max_runs: int, now_fn: Callable[[], float] = time.time,
    pid_fn: Callable[[], int] = os.getpid, is_pid_alive_fn: Callable[[int], bool] = _is_pid_alive,
    env: Mapping[str, Any] | None = None,
) -> bool:
    """Atomically check-and-reserve an attempt under bounded lock; fail-closed (False) on timeout/corrupt state."""
    if path is None:
        return False
    head_lc = head_sha.strip().lower()
    if not head_lc:
        _warn_gate(f"empty head_sha for {repo}#{pr_number} (fail-closed)")
        return False
    stale_ttl = resolve_stale_attempt_ttl_seconds(env=env)
    max_stale_recoveries = resolve_max_stale_recoveries(env=env)
    try:
        with lock_fn(path, timeout_seconds=15.0):
            state: dict[str, Any] = {}
            if path.exists():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    _warn_gate(f"corrupt attempt state {path} (fail-closed): {exc}")
                    return False
                if not isinstance(raw, dict):
                    _warn_gate(f"invalid attempt state root in {path} (fail-closed)")
                    return False
                state = raw
            key = f"{repo.lower()}#{pr_number}"
            rb_key = f"{key}:{run_number}:{head_lc}"
            raw_entries = state.get(key)
            if raw_entries is not None and not isinstance(raw_entries, list):
                _warn_gate(f"invalid attempt entries for {key} in {path} (fail-closed)")
                return False
            entries: list[Any] = list(raw_entries) if isinstance(raw_entries, list) else []
            meta_map: dict[str, Any] = dict(state.get(ATTEMPT_META_STATE_KEY)) if isinstance(state.get(ATTEMPT_META_STATE_KEY), dict) else {}
            sr_map: dict[str, int] = dict(state.get(STALE_RECOVERIES_STATE_KEY)) if isinstance(state.get(STALE_RECOVERIES_STATE_KEY), dict) else {}
            for e in entries:
                if not isinstance(e, Mapping) or not isinstance(e.get("head"), str) or not e.get("head").strip():
                    _warn_gate(f"invalid attempt entry for {key} in {path} (fail-closed)")
                    return False
            now_ts, cur_pid = float(now_fn()), int(pid_fn())
            already_same = any(
                _entry_run_int(e.get("run")) == run_number and str(e["head"]).strip().lower() == head_lc
                for e in entries
            )
            if already_same:
                meta = meta_map.get(rb_key)
                if isinstance(meta, Mapping) and meta.get("status") in ("completed", "failed_terminal"):
                    print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} status={meta.get('status')} pid={meta.get('pid')} (fail-closed)", file=sys.stderr)
                    return False
                stale_reason: str | None = None
                if not isinstance(meta, Mapping):
                    stale_reason = "legacy_missing_metadata"
                else:
                    rec_pid = _entry_run_int(meta.get("pid"))
                    try:
                        rec_at = float(meta.get("reserved_at"))
                    except (TypeError, ValueError):
                        rec_at = 0.0
                    if rec_pid > 0 and rec_pid != cur_pid and not is_pid_alive_fn(rec_pid):
                        stale_reason = f"dead_pid:{rec_pid}"
                    elif rec_at <= 0.0 or (now_ts - rec_at) >= stale_ttl:
                        age = max(0.0, now_ts - rec_at) if rec_at > 0.0 else float(stale_ttl)
                        stale_reason = f"ttl_expired:{age:.0f}s>={stale_ttl}s"
                if stale_reason is None:
                    print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} active_in_flight pid={meta.get('pid') if isinstance(meta, Mapping) else None} (fail-closed)", file=sys.stderr)
                    return False
                raw_prior_sr = sr_map.get(rb_key, 0)
                prior_sr = raw_prior_sr if (isinstance(raw_prior_sr, int) and not isinstance(raw_prior_sr, bool) and raw_prior_sr >= 0) else max_stale_recoveries
                if prior_sr >= max_stale_recoveries:
                    _warn_gate(f"[ATTEMPT_ALREADY_RECORDED]: {rb_key} stale recovery cap reached ({prior_sr}/{max_stale_recoveries}, reason={stale_reason}); keeping fail-closed")
                    return False
                sr_map[rb_key] = prior_sr + 1
                meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
                state[STALE_RECOVERIES_STATE_KEY] = sr_map
                state[ATTEMPT_META_STATE_KEY] = meta_map
                _save_attempt_state_atomic(path, state)
                _warn_gate(f"recovering stale attempt {rb_key} (reason={stale_reason}, recovery={prior_sr + 1}/{max_stale_recoveries})")
                return True
            same_head = [e for e in entries if str(e["head"]).strip().lower() == head_lc]
            if len(same_head) >= max_runs:
                print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} max_runs={max_runs} reached ({len(same_head)}/{len(entries)} entries for head {head_lc}, fail-closed)", file=sys.stderr)
                return False
            max_total_per_pr = max(max_runs * 10, 20)
            if len(entries) >= max_total_per_pr:
                _warn_gate(f"[ATTEMPT_ALREADY_RECORDED]: {rb_key} per-PR total cap reached ({len(entries)}/{max_total_per_pr}, fail-closed)")
                return False
            entries.append({"run": run_number, "head": head_lc})
            state[key] = entries
            meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
            state[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(path, state)
            return True
    except TimeoutError as exc:
        _warn_gate(f"attempt state lock timeout for {path} (fail-closed): {exc}")
        return False

def mark_attempt_outcome_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, outcome_status: str, lock_fn: Callable[..., Any], now_fn: Callable[[], float] = time.time,
) -> None:
    """Record terminal attempt outcome ('completed' | 'failed_terminal') in _attempt_meta."""
    head_lc = head_sha.strip().lower()
    if path is None or not path.exists() or not head_lc:
        return
    rb_key = f"{repo.lower()}#{pr_number}:{run_number}:{head_lc}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            meta_map: dict[str, Any] = dict(raw.get(ATTEMPT_META_STATE_KEY)) if isinstance(raw.get(ATTEMPT_META_STATE_KEY), dict) else {}
            cur = dict(meta_map.get(rb_key)) if isinstance(meta_map.get(rb_key), Mapping) else {}
            cur["status"] = outcome_status
            cur["finished_at"] = float(now_fn())
            meta_map[rb_key] = cur
            raw[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(path, raw)
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        _warn_gate(f"failed to mark attempt outcome for {rb_key}: {exc}")

def _remove_attempt_entry(raw: dict[str, Any], key: str, rb_key: str, run_number: int, head_lc: str) -> bool:
    entries = raw.get(key)
    if not isinstance(entries, list):
        return False
    kept = [
        e for e in entries
        if not (isinstance(e, Mapping) and _entry_run_int(e.get("run")) == run_number and str(e.get("head") or "").strip().lower() == head_lc)
    ]
    if len(kept) == len(entries):
        return False
    if kept:
        raw[key] = kept
    else:
        raw.pop(key, None)
    raw_meta = raw.get(ATTEMPT_META_STATE_KEY)
    if isinstance(raw_meta, dict) and rb_key in raw_meta:
        raw_meta.pop(rb_key, None)
        if not raw_meta:
            raw.pop(ATTEMPT_META_STATE_KEY, None)
    return True

def release_reserved_attempt_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str, *, lock_fn: Callable[..., Any],
) -> bool:
    """Atomically roll back a freshly reserved attempt under bounded lock on interruption."""
    if path is None or not path.exists():
        return False
    head_lc, key = head_sha.strip().lower(), f"{repo.lower()}#{pr_number}"
    if not head_lc:
        return False
    rb_key = f"{key}:{run_number}:{head_lc}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return False
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or not _remove_attempt_entry(raw, key, rb_key, run_number, head_lc):
                return False
            _save_attempt_state_atomic(path, raw)
            return True
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        _warn_gate(f"release attempt {key} run {run_number} failed: {exc}")
        return False

def release_reserved_attempt_on_transient_error_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any], max_rollbacks: int = MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
) -> bool:
    """Atomically roll back a reserved attempt on transient error up to max_rollbacks; fail-closed once cap reached."""
    if max_rollbacks <= 0 or path is None or not path.exists():
        return False
    head_lc = head_sha.strip().lower()
    if not head_lc:
        return False
    key = f"{repo.lower()}#{pr_number}"
    rb_key = f"{key}:{run_number}:{head_lc}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return False
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return False
            raw_rb = raw.get(TRANSIENT_ROLLBACKS_STATE_KEY)
            if raw_rb is not None and not isinstance(raw_rb, dict):
                _warn_gate(f"invalid {TRANSIENT_ROLLBACKS_STATE_KEY} in {path} (fail-closed)")
                return False
            rb_map: dict[str, int] = dict(raw_rb) if isinstance(raw_rb, dict) else {}
            raw_prior = rb_map.get(rb_key, 0)
            if not isinstance(raw_prior, int) or isinstance(raw_prior, bool) or raw_prior < 0:
                return False
            if raw_prior >= max_rollbacks:
                _warn_gate(f"transient rollback cap reached for {rb_key} ({raw_prior}/{max_rollbacks}); keeping attempt reservation fail-closed")
                return False
            if not _remove_attempt_entry(raw, key, rb_key, run_number, head_lc):
                return False
            rb_map[rb_key] = raw_prior + 1
            raw[TRANSIENT_ROLLBACKS_STATE_KEY] = rb_map
            _save_attempt_state_atomic(path, raw)
            return True
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        _warn_gate(f"transient rollback for {rb_key} failed (fail-closed): {exc}")
        return False

def _pr_has_conflict(pr: Mapping[str, Any]) -> bool:
    mergeable = pr.get("mergeable")
    if mergeable is False:
        return True
    if isinstance(mergeable, str) and mergeable.strip().upper() == "CONFLICTING":
        return True
    state = str(pr.get("mergeable_state") or pr.get("mergeStateStatus") or "").strip().lower()
    return state in ("dirty", "conflicting")

def _is_transient_owner_review_error(exc: BaseException) -> bool:
    return (
        isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, ConnectionError))
        or getattr(exc, "transient", False) is True
    )

def _pr_scan_priority(pr: Mapping[str, Any]) -> tuple[int, int]:
    from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
    from scripts.ci.release_train_selection import BLOCKING_LABELS

    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        pr_number = 0
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if _pr_has_conflict(pr) or any(lb.lower() in labels for lb in BLOCKING_LABELS):
        return (2, pr_number)
    is_draft = bool(pr.get("isDraft") or pr.get("draft"))
    if not is_draft and parse_retroactive_attestation_commits(pr.get("body")):
        return (-1, pr_number)
    if _READY_FOR_RELEASE_LABEL in labels:
        return (0, pr_number)
    return (1, pr_number)

@dataclass(frozen=True)
class OwnerGateReceipt:
    run: int
    head: str
    status: str
    created_at: str = ""
    author: str = ""
    comment_index: int = -1
    fp: str = ""

class OwnerReviewProtocolBugError(RuntimeError):
    """Raised fail-closed when an Owner review produces verdict=UNKNOWN (system/protocol/parser bug)."""

    def __init__(
        self, message: str, *, pr_number: int, bug_diagnostics: Sequence[Mapping[str, Any]] = (),
        bug_code: str = "unknown_protocol_bug",
    ) -> None:
        super().__init__(message)
        self.pr_number = pr_number
        self.verdict = VERDICT_UNKNOWN
        self.verdict_classification = VERDICT_CLASSIFICATION_BUG
        self.is_bug = True
        self.bug_code = (bug_code or "").strip() or "unknown_protocol_bug"
        self.bug_diagnostics: tuple[dict[str, Any], ...] = tuple(dict(d) for d in bug_diagnostics)

@dataclass(frozen=True)
class OwnerReviewOutcome:
    status: str
    summary: str = ""
    verdict: str = ""
    verdict_classification: str = ""
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        raw_verdict = self.verdict
        if not raw_verdict:
            if self.status == "passed":
                raw_verdict = VERDICT_APPROVE
            elif self.status == "changes_requested":
                raw_verdict = VERDICT_REJECT
            else:
                raw_verdict = VERDICT_UNKNOWN
        norm_verdict, norm_cls, _ = classify_verdict(raw_verdict)
        object.__setattr__(self, "verdict", norm_verdict)
        if not self.verdict_classification or norm_verdict == VERDICT_UNKNOWN:
            object.__setattr__(self, "verdict_classification", norm_cls)

    @property
    def is_bug(self) -> bool:
        return (
            self.verdict == VERDICT_UNKNOWN
            or self.verdict_classification == VERDICT_CLASSIFICATION_BUG
            or bool(self.bug_diagnostics)
        )

@dataclass(frozen=True)
class PRGateAction:
    pr_number: int
    head_sha: str
    action: str
    run_number: int = 0
    status: str = ""
    detail: str = ""
    verdict: str = ""
    verdict_classification: str = ""
    is_bug: bool = False
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

def _needs_live_dispatch(plan: Mapping[str, Any], reusable_receipts: Mapping[str, Mapping[str, Any]] | None) -> bool:
    chief_owner = str(plan.get("chief_owner") or "A").strip().upper()
    for key, entry in (plan.get("prompts") or {}).items():
        if "owner" not in entry or not isinstance(reusable_receipts, Mapping):
            return True
        oid = str(entry["owner"]).strip().upper()
        is_chief = bool(entry.get("is_chief_owner")) or oid == chief_owner
        reused = reusable_receipts.get(key)
        if not (
            not is_chief
            and isinstance(reused, Mapping)
            and reused.get("reusable") is True
            and str(reused.get("verdict") or "").strip().upper() == "APPROVE"
            and str(reused.get("session_id") or "").strip()
        ):
            return True
    return False

def _validate_outcome_for_receipt(outcome: OwnerReviewOutcome, pr_number: int, head_sha: str) -> None:
    if outcome.status == "unknown_bug" or outcome.is_bug:
        if outcome.status not in ("unknown_bug", "passed", "changes_requested"):
            raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
        diags = outcome.bug_diagnostics or (
            build_unknown_bug_diagnostic(
                owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate",
                reason=outcome.summary or "Owner review returned verdict=UNKNOWN",
                bug_code=outcome.bug_code or None,
            ),
        )
        raise OwnerReviewProtocolBugError(
            outcome.summary or f"PR #{pr_number} owner review returned verdict=UNKNOWN (bug)",
            pr_number=pr_number, bug_diagnostics=diags, bug_code=outcome.bug_code or diags[0]["bug_code"],
        )
    if outcome.status not in ("passed", "changes_requested"):
        raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
    expected_pair = (
        (VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED)
        if outcome.status == "passed"
        else (VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT)
    )
    if (outcome.verdict, outcome.verdict_classification) != expected_pair:
        reason = (
            f"PR #{pr_number} owner review outcome mismatch: status={outcome.status!r} "
            f"requires verdict={expected_pair[0]!r}/classification={expected_pair[1]!r}, "
            f"got verdict={outcome.verdict!r}/classification={outcome.verdict_classification!r}"
        )
        diags = (
            build_unknown_bug_diagnostic(
                owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate",
                reason=reason, bug_code="outcome_verdict_mismatch",
            ),
        )
        raise OwnerReviewProtocolBugError(reason, pr_number=pr_number, bug_diagnostics=diags, bug_code="outcome_verdict_mismatch")

def _make_unexpected_error_action(
    pr_number: int, head_sha: str, exc: Exception, *, run_number: int = 0,
) -> PRGateAction:
    bug_code = classify_unknown_bug_code(str(exc))
    diag = build_unknown_bug_diagnostic(
        owner="", pr_number=pr_number, release_sha=head_sha,
        phase="pr_owner_gate", reason=str(exc), bug_code=bug_code,
    )
    return PRGateAction(
        pr_number=pr_number, head_sha=head_sha, action="error", run_number=run_number, detail=str(exc),
        verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
        is_bug=True, bug_code=bug_code, bug_diagnostics=(diag,),
    )

def _make_transient_rollback_action(
    pr_number: int, head_sha: str, exc: Exception, *, run_number: int = 0,
) -> PRGateAction:
    return PRGateAction(
        pr_number=pr_number, head_sha=head_sha, action="error", run_number=run_number,
        status="transient_rolled_back", detail=str(exc),
        verdict="", verdict_classification=VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK, is_bug=False,
    )

# ---------------------------------------------------------------------------
# 5. Dual-DB (Gemini + ChatGPT chatgpt_jobs) Canonical / Scope / Per-PR Reuse
# ---------------------------------------------------------------------------

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OWNER_ID_RE = re.compile(r"^[A-Z]$")
EPHEMERAL_STAGING_BRANCH_RE = re.compile(r"\brelease-staging/split-(\d{4}-\d{2}-\d{2})-[0-9a-f]{6,16}\b")
_TARGET_REPO_MENTION_RE = re.compile(r"(?im)^\s*[-*]?\s*(?:target\s+repository|目标仓库)\b")
_TARGET_REPO_RE = re.compile(r"^-\s*(?:Target Repository:|目标仓库：)\s*`([^`\n]+)`$", re.MULTILINE)
_EXACT_DIFF_RANGE_RE = re.compile(
    r"^-\s*(?:Exact Diff Range \(`base\.\.head`\):|精确 Diff 范围（`base\.\.head`）：)\s*`([0-9a-f]{40})\.\.([0-9a-f]{40})`$",
    re.MULTILINE,
)
_CANDIDATE_HEAD_SHA_RE = re.compile(
    r"^-\s*(?:Candidate HEAD SHA \(must match verbatim\)"
    r"|PR Candidate HEAD SHA \(bind `release_sha` verbatim to this PR head commit; this is the unmerged PR branch HEAD, NOT the current tip of `[^`\n]+` — do NOT reject because `[^`\n]+` has moved ahead\)"
    r"|候选 HEAD SHA（必须原样匹配）"
    r"|PR 候选 HEAD SHA（将 `release_sha` 原样绑定至此未合入 PR 提交，切勿因 `[^`\n]+` 已向前推进而拒收）)[:：]\s*`([0-9a-f]{40})`$",
    re.MULTILINE,
)
_DOMAIN_SCOPE_FP_RE = re.compile(
    r"^-\s*(?:Domain Scope Fingerprint \(`base\.\.head`\):|领域范围指纹（`base\.\.head`）：)\s*`([0-9a-f]{64})`$",
    re.MULTILINE,
)
_STAGE1_HEADER_ANCHOR = "# MODULE OWNER RELEASE GATE"
_CORE_FOOTER_ANCHOR = "## Anti-Bias & Independent Verification"
_TRUNCATION_NOTICE_ANCHOR = "## Prompt Budget Truncation Notice"
DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS = 86400.0
_VerdictRecord = Tuple[str, OwnerApproval, Optional[float], int]
_ScopeMatchSpec = Tuple[str, str, str, bool]

def canonicalize_owner_prompt_for_reuse(prompt: str) -> str:
    """Normalize ONLY ephemeral random split-staging branch suffixes for exact-SHA restart reuse."""
    return EPHEMERAL_STAGING_BRANCH_RE.sub(r"release-staging/split-\1-<ephemeral>", prompt or "")

def canonical_prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(canonicalize_owner_prompt_for_reuse(prompt).encode("utf-8")).hexdigest()

def prompt_core_spec_sha256(prompt: str, *, release_sha: str) -> Optional[str]:
    """Hash immutable Stage 1 prompt core spec (mission + global contract + owner baseline + normalized protocol/contract)."""
    text = prompt or ""
    r_sha = (release_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(r_sha) or _TRUNCATION_NOTICE_ANCHOR in text or "[PROMPT_BUDGET_TRUNCATED:" in text:
        return None
    c_idx = text.find("\n## 候选范围与变更\n")
    r_idx = text.rfind("\n## 架构红线与领域职责\n")
    if c_idx >= 0 and r_idx > c_idx:
        prefix, tail = text[:c_idx].rstrip("\n"), text[r_idx + 1:]
    else:
        h_idx, f_idx = text.rfind(_STAGE1_HEADER_ANCHOR), text.rfind(_CORE_FOOTER_ANCHOR)
        if h_idx < 0 or f_idx <= h_idx:
            return None
        prefix, tail = text[:h_idx], text[f_idx:]
    norm_footer = canonicalize_owner_prompt_for_reuse(tail).replace(r_sha, "<release_sha>")
    return hashlib.sha256(f"{prefix}\n---\n{norm_footer}".encode("utf-8")).hexdigest()

def _extract_domain_scope_binding(prompt_text: str) -> Optional[Tuple[str, str, str]]:
    text = prompt_text or ""
    diff_m = _EXACT_DIFF_RANGE_RE.findall(text)
    head_m = _CANDIDATE_HEAD_SHA_RE.findall(text)
    fp_m = _DOMAIN_SCOPE_FP_RE.findall(text)
    if len(diff_m) != 1 or len(head_m) != 1 or len(fp_m) != 1:
        return None
    b_sha, r_sha = diff_m[0][0].lower(), diff_m[0][1].lower()
    if head_m[0].lower() != r_sha:
        return None
    return b_sha, r_sha, fp_m[0].lower()

def _extract_target_repo(prompt_text: str) -> Tuple[Optional[str], bool]:
    text = prompt_text or ""
    mention_count = len(_TARGET_REPO_MENTION_RE.findall(text))
    if mention_count == 0:
        return None, True
    matches = _TARGET_REPO_RE.findall(text)
    if mention_count != len(matches) or len(matches) != 1:
        return None, False
    norm = normalize_repo_id(matches[0])
    return (norm, True) if norm is not None else (None, False)

def _match_prompt_for_reuse(
    prompt_text: str, *, oid: str, release_sha: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool], scope_match: Optional[_ScopeMatchSpec],
    expected_repo: Optional[str] = None,
) -> Optional[str]:
    if not owner_prompt_matcher(prompt_text, oid):
        return None
    cand_repo, cand_repo_ok = _extract_target_repo(prompt_text)
    if not cand_repo_ok or cand_repo != expected_repo:
        return None
    if scope_match is None:
        return release_sha if (release_sha in prompt_text and canonical_prompt_sha256(prompt_text) == canon_sha) else None
    base_sha, fp, core_sha, req_eq = scope_match
    if fp not in prompt_text:
        return None
    binding = _extract_domain_scope_binding(prompt_text)
    if binding is None or binding[0] != base_sha or binding[2] != fp:
        return None
    if prompt_requires_eleven_questions(prompt_text) != req_eq:
        return None
    if prompt_core_spec_sha256(prompt_text, release_sha=binding[1]) != core_sha:
        return None
    return binding[1]

def _parse_utc_timestamp(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.timestamp() if parsed.tzinfo is not None else None

def _is_reject_blocking_approve(rej: _VerdictRecord, app: _VerdictRecord) -> bool:
    """Fail-Closed: block reuse on same-DB newer/concurrent/clock-skewed REJECT or any cross-DB REJECT."""
    rej_src, _rej_ap, rej_ts, rej_rowid = rej
    app_src, _app_ap, app_ts, app_rowid = app
    return rej_src != app_src or rej_rowid > app_rowid or (rej_ts is not None and app_ts is not None and rej_ts >= app_ts)

def _scan_gemini_receipts_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    scope_match: Optional[_ScopeMatchSpec] = None, expected_repo: Optional[str] = None,
) -> Tuple[List[_VerdictRecord], bool]:
    from scripts.ci.release_train_receipt_ledger import (
        _check_receipts_trust_boundary, _read_verified_archive, receipts_db_path_for,
    )

    r_db = receipts_db_path_for(session_db)
    if not r_db.exists():
        return [], False
    if not _check_receipts_trust_boundary(session_db, r_db)[0]:
        return [], True
    base_uid = session_db.stat().st_uid
    records: List[_VerdictRecord] = []
    needle = scope_match[1] if scope_match is not None else release_sha
    if not needle:
        return [], False
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            rows = con.execute(
                "SELECT rowid,session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,created_at "
                "FROM gemini_owner_receipts WHERE instr(prompt_text, ?) > 0 ORDER BY rowid DESC", (needle,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for rowid, sid, prompt_text, prompt_sha, reply_sha, archive_path, archive_sha, created_at in rows:
        norm_prompt_sha = str(prompt_sha or "").strip().lower()
        if (
            not isinstance(prompt_text, str)
            or not prompt_text
            or not _HEX64_RE.fullmatch(norm_prompt_sha)
            or hashlib.sha256(prompt_text.encode("utf-8")).hexdigest() != norm_prompt_sha
        ):
            return [], True
        matched_sha = _match_prompt_for_reuse(
            prompt_text, oid=oid, release_sha=release_sha, canon_sha=canon_sha,
            owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
        )
        if matched_sha is None:
            continue
        if not reply_sha or reply_sha != archive_sha:
            return [], True
        reply_text, _ = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
        if reply_text is None:
            return [], True
        parsed, _ = parse_owner_approval(
            reply_text, expected_owner=oid, expected_sha=matched_sha, expected_session_id=sid,
            require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        )
        if parsed is not None:
            records.append(("gemini", parsed, _parse_utc_timestamp(created_at), int(rowid)))
    return records, False

def _parse_chatgpt_job_payload(op: str, raw_args: Any, raw_res: Any) -> Optional[Tuple[str, dict[str, Any]]]:
    try:
        args_obj, res_obj = json.loads(raw_args or "{}"), json.loads(raw_res or "{}")
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    if not (isinstance(args_obj, dict) and isinstance(res_obj, dict)):
        return None
    prompt_text = str(args_obj.get("prompt") or "")
    if op == "session.create" and prompt_text.strip().lower() in ("", "ping"):
        return None
    return prompt_text, res_obj

def _evaluate_chatgpt_job_row(
    row: Tuple[Any, ...], *, session_db: Path, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool], verify_fn: Callable[..., Tuple[bool, str]],
    scope_match: Optional[_ScopeMatchSpec], expected_repo: Optional[str],
    uuid_session_re: re.Pattern[str], resolve_raw_reply_fn: Callable[..., Tuple[Optional[str], str]],
) -> Tuple[Optional[_VerdictRecord], bool]:
    rowid, op, raw_sid, _status, raw_args, raw_res, ts_raw = row
    parsed_payload = _parse_chatgpt_job_payload(op, raw_args, raw_res)
    if parsed_payload is None:
        return None, False
    prompt_text, res_obj = parsed_payload
    matched_sha = _match_prompt_for_reuse(
        prompt_text, oid=oid, release_sha=release_sha, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
    )
    if matched_sha is None:
        return None, False
    sid = str(raw_sid or "").strip()
    r_sha = str(res_obj.get("reply_sha256") or res_obj.get("archive_sha256") or "").strip()
    if not uuid_session_re.match(sid) or res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable") or not r_sha:
        return None, False
    reply_text, _ = resolve_raw_reply_fn(db_path=session_db, role="owner", sid=sid, expected_sha256=r_sha, res_obj=res_obj, evidence={})
    if reply_text is None:
        return None, True
    parsed, _ = parse_owner_approval(
        reply_text, expected_owner=oid, expected_sha=matched_sha, expected_session_id=sid,
        require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
    )
    if parsed is None:
        return None, False
    if parsed.verdict == "APPROVE" and not verify_fn(
        session_db, sid, matched_sha, expected_owner=oid, expected_approval=parsed,
        comment_body=reply_text, expected_prompt_sha256=None,
    )[0]:
        return None, False
    return ("chatgpt", parsed, _parse_utc_timestamp(ts_raw), int(rowid)), False

def _scan_chatgpt_jobs_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    scope_match: Optional[_ScopeMatchSpec] = None, expected_repo: Optional[str] = None,
) -> Tuple[List[_VerdictRecord], bool]:
    from scripts.ci.release_train_evidence import (
        UUID_SESSION_RE,
        _resolve_verified_raw_reply,
        verify_owner_session_in_sqlite,
    )

    if not session_db.is_file() or session_db.stat().st_size == 0:
        return [], False
    verify_fn = verify_owner_session_fn or verify_owner_session_in_sqlite
    needle = scope_match[1] if scope_match is not None else release_sha
    if not needle:
        return [], False
    records: List[_VerdictRecord] = []
    try:
        con = sqlite3.connect(f"file:{session_db}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chatgpt_jobs'").fetchone():
                return [], False
            cols = {str(r[1]) for r in con.execute("PRAGMA table_info(chatgpt_jobs)").fetchall()}
            ts_parts = [f"NULLIF({c}, '')" for c in ("completed_at", "updated_at", "created_at") if c in cols]
            ts_expr = f"COALESCE({', '.join(ts_parts)}, NULL)" if ts_parts else "NULL"
            rows = con.execute(
                f"SELECT rowid,operation,conversation_id,status,arguments_json,result_json,{ts_expr} "
                "FROM chatgpt_jobs WHERE operation IN ('session.send','session.create') "
                "AND status = 'succeeded' AND instr(arguments_json, ?) > 0 ORDER BY rowid DESC", (needle,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for row in rows:
        rec, blocked = _evaluate_chatgpt_job_row(
            row, session_db=session_db, release_sha=release_sha, oid=oid, canon_sha=canon_sha,
            owner_prompt_matcher=owner_prompt_matcher, verify_fn=verify_fn, scope_match=scope_match,
            expected_repo=expected_repo, uuid_session_re=UUID_SESSION_RE, resolve_raw_reply_fn=_resolve_verified_raw_reply,
        )
        if blocked:
            return [], True
        if rec is not None:
            records.append(rec)
    return records, False

def _select_unblocked_approve(
    all_records: Sequence[_VerdictRecord], forbidden: set[str], *,
    max_age_seconds: Optional[float] = None, now_ts: Optional[float] = None,
) -> Tuple[Optional[_VerdictRecord], bool]:
    rejects = [rec for rec in all_records if rec[1].verdict == "REJECT"]
    if max_age_seconds is not None and not (math.isfinite(max_age_seconds) and max_age_seconds >= 0.0):
        return None, bool(rejects)
    eff_now = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(eff_now):
        return None, bool(rejects)
    approves = [
        rec for rec in all_records
        if rec[1].verdict == "APPROVE" and rec[1].session_id.lower() not in forbidden
        and (max_age_seconds is None or (rec[2] is not None and math.isfinite(rec[2]) and 0.0 <= (eff_now - rec[2]) <= max_age_seconds))
    ]
    if not approves:
        return None, bool(rejects)
    approves.sort(key=lambda r: (r[2] is not None, r[2] if r[2] is not None else -1.0, r[3]), reverse=True)
    best = approves[0]
    if any(_is_reject_blocking_approve(rej, best) for rej in rejects):
        return None, True
    return best, bool(rejects)

def _scan_dual_db(
    session_db: Path, *, r_sha: str, oid: str, canon_sha: str, owner_prompt_matcher: Callable[[str, str], bool],
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]],
    scope_match: Optional[_ScopeMatchSpec], expected_repo: Optional[str],
) -> Optional[List[_VerdictRecord]]:
    gem_recs, gem_blocked = _scan_gemini_receipts_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
    )
    if gem_blocked:
        return None
    gpt_recs, gpt_blocked = _scan_chatgpt_jobs_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, verify_owner_session_fn=verify_owner_session_fn,
        scope_match=scope_match, expected_repo=expected_repo,
    )
    return None if gpt_blocked else [*gem_recs, *gpt_recs]

def _find_domain_scope_approval(
    session_db: Path, *, oid: str, r_sha: str, b_sha: str, fp: str, canon_sha: str,
    expected_prompt: str, owner_prompt_matcher: Callable[[str, str], bool],
    forbidden: set[str], verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]],
    max_age_seconds: Optional[float], now_ts: Optional[float], expected_repo: Optional[str] = None,
    require_prompt_fp_match: bool = True,
) -> Tuple[Optional[Tuple[OwnerApproval, str]], bool]:
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX64_RE.fullmatch(fp)):
        return None, False
    core_sha = prompt_core_spec_sha256(expected_prompt, release_sha=r_sha)
    binding = _extract_domain_scope_binding(expected_prompt)
    if core_sha is None or binding is None or binding[0] != b_sha or binding[1] != r_sha or (require_prompt_fp_match and binding[2] != fp):
        return None, False
    scope_match: _ScopeMatchSpec = (b_sha, fp, core_sha, prompt_requires_eleven_questions(expected_prompt))
    all_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=scope_match, expected_repo=expected_repo,
    )
    if all_recs is None:
        return None, True
    best_scope, had_reject = _select_unblocked_approve(all_recs, forbidden, max_age_seconds=max_age_seconds, now_ts=now_ts)
    if best_scope is None:
        return None, had_reject
    orig = best_scope[1]
    rebound = OwnerApproval(
        owner=orig.owner, release_sha=r_sha, session_id=orig.session_id,
        verdict=orig.verdict, rejected_prs=orig.rejected_prs, batch_block=orig.batch_block,
        summary=f"[reused domain_scope_fingerprint={fp[:12]} from {orig.release_sha[:12]}] {orig.summary}",
    )
    return (rebound, f"domain_scope_fingerprint:{fp[:12]}:from:{orig.release_sha[:12]}"), had_reject

def _validate_reuse_lookup_inputs(
    session_db: Path, *, expected_owner: str, release_sha: str, expected_prompt: str, repo: Optional[str],
) -> Optional[Tuple[str, str, Optional[str]]]:
    oid, r_sha = (expected_owner or "").strip().upper(), (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(r_sha) and session_db and session_db.exists()):
        return None
    norm_repo = normalize_repo_id(repo) if repo is not None else None
    if repo is not None and norm_repo is None:
        return None
    prompt_repo, prompt_repo_ok = _extract_target_repo(expected_prompt)
    if not prompt_repo_ok or (norm_repo is not None and prompt_repo != norm_repo):
        return None
    return oid, r_sha, (norm_repo if norm_repo is not None else prompt_repo)

def find_reusable_owner_approval_in_receipts(
    session_db: Path, *, release_sha: str, expected_owner: str, expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None, domain_scope_fingerprint: Optional[str] = None, chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None, repo: Optional[str] = None,
) -> Optional[Tuple[OwnerApproval, str]]:
    """Fail-Closed unified dual-DB lookup of exact-SHA or Stage 1 domain-scope Owner APPROVE."""
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo = validated
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
    )
    if exact_recs is None:
        return None
    best_exact, had_exact_reject = _select_unblocked_approve(exact_recs, forbidden)
    if best_exact is not None:
        return best_exact[1], "canonical_exact_sha"
    if had_exact_reject or not domain_scope_fingerprint or not base_sha or oid == (chief_owner or "A").strip().upper():
        return None
    return _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=base_sha.strip().lower(), fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
    )[0]

def _collect_approval_session_ids(approval: Any) -> List[str]:
    raw_sids = (getattr(approval, "session_id", ""), *(getattr(approval, "reused_session_ids", ()) or ()))
    return list(dict.fromkeys(str(s).strip() for s in raw_sids if s and str(s).strip()))

def find_per_pr_owner_scope_approval_in_receipts(
    session_db: Path, *, release_sha: str, expected_owner: str, expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None, domain_scope_fingerprint: Optional[str] = None, chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None, repo: Optional[str] = None,
    repo_root: Optional[Path] = None, owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None, expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Optional[Tuple[OwnerApproval, str]]:
    """Fail-Closed conjunctive per-PR Stage 1 Owner reuse after whole-domain fingerprint miss."""
    if not (base_sha and domain_scope_fingerprint and pr_head_shas and repo_root is not None and owners_cfg is not None):
        return None
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo = validated
    if oid == (chief_owner or "A").strip().upper():
        return None
    b_sha = base_sha.strip().lower()
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
    )
    if exact_recs is None or _select_unblocked_approve(exact_recs, forbidden)[1]:
        return None
    _dom_hit, had_dom_reject = _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
    )
    if had_dom_reject:
        return None
    impacted = collect_disjoint_pr_owner_scopes(
        Path(repo_root), owner_id=oid, owners_cfg=owners_cfg, base_sha=b_sha, release_sha=r_sha,
        pr_head_shas=pr_head_shas, expected_pr_numbers=expected_pr_numbers, repo=effective_repo,
        batch_raw_diff_entries=batch_raw_diff_entries, pr_raw_diff_cache=pr_raw_diff_cache,
    )
    if impacted is None:
        return None
    used_sessions = set(forbidden)
    matched: List[Tuple[int, str, OwnerApproval]] = []
    for pr_num, _h_sha, pr_fp in impacted:
        pr_hit, _ = _find_domain_scope_approval(
            session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=pr_fp, canon_sha=canon_sha,
            expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
            forbidden=used_sessions, verify_owner_session_fn=verify_owner_session_fn,
            max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
            require_prompt_fp_match=False,
        )
        if pr_hit is None:
            return None
        ap = pr_hit[0]
        used_sessions.add(ap.session_id.lower())
        matched.append((pr_num, pr_fp, ap))
    pr_tags = ",".join(f"#{n}@{fp[:12]}({ap.session_id})" for n, fp, ap in matched)
    primary = matched[0][2]
    rebound = OwnerApproval(
        owner=primary.owner, release_sha=r_sha, session_id=primary.session_id,
        verdict=primary.verdict, rejected_prs=primary.rejected_prs, batch_block=primary.batch_block,
        summary=f"[reused per_pr_owner_scope_fingerprint:{pr_tags}] {primary.summary}",
        reused_session_ids=tuple(ap.session_id for _, _, ap in matched),
    )
    return rebound, f"per_pr_owner_scope_fingerprint:{pr_tags}"

# ---------------------------------------------------------------------------
# 6. Stage 1 Parallel Owner Evaluation Dispatch & Reuse Orchestration
# ---------------------------------------------------------------------------

DEFAULT_OWNER_MAX_WORKERS = 4

def _lookup_reusable_owner_approval(
    *, session_db: str, last_good_sha: str, owner_id: str, prompt: str, prompt_sha: str,
    forbidden_sessions: Sequence[str], verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]], use_canonical_receipt_reuse: bool,
    base_sha: Optional[str] = None, domain_scope_fingerprint: Optional[str] = None, chief_owner: str = "A",
    repo: Optional[str] = None, repo_root: Optional[Path] = None, owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None, expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Tuple[Optional[Any], str]:
    from scripts.ci.release_train_evidence import _owner_prompt_matches

    if use_canonical_receipt_reuse:
        hit = find_reusable_owner_approval_in_receipts(
            Path(session_db), release_sha=last_good_sha, expected_owner=owner_id, expected_prompt=prompt,
            owner_prompt_matcher=_owner_prompt_matches, forbidden_sessions=list(forbidden_sessions),
            verify_owner_session_fn=verify_owner_session_fn, base_sha=base_sha,
            domain_scope_fingerprint=domain_scope_fingerprint, chief_owner=chief_owner, repo=repo,
        )
        if hit is not None:
            return hit[0], hit[1]
        per_pr_hit = find_per_pr_owner_scope_approval_in_receipts(
            Path(session_db), release_sha=last_good_sha, expected_owner=owner_id, expected_prompt=prompt,
            owner_prompt_matcher=_owner_prompt_matches, forbidden_sessions=list(forbidden_sessions),
            verify_owner_session_fn=verify_owner_session_fn, base_sha=base_sha,
            domain_scope_fingerprint=domain_scope_fingerprint, chief_owner=chief_owner, repo=repo,
            repo_root=repo_root, owners_cfg=owners_cfg, pr_head_shas=pr_head_shas,
            expected_pr_numbers=expected_pr_numbers, batch_raw_diff_entries=batch_raw_diff_entries,
            pr_raw_diff_cache=pr_raw_diff_cache,
        )
        return (per_pr_hit[0], per_pr_hit[1]) if per_pr_hit is not None else (None, "")
    reused = find_verified_owner_session_fn(
        Path(session_db), last_good_sha, expected_owner=owner_id, expected_prompt_sha256=prompt_sha,
        forbidden_sessions=list(forbidden_sessions), verify_owner_session_fn=verify_owner_session_fn,
    )
    return (reused, "sqlite_exact") if reused is not None else (None, "")

def _try_reuse_owner_approval(**kwargs: Any) -> Optional[Any]:
    reused, reuse_via = _lookup_reusable_owner_approval(**kwargs)
    if reused is not None and reused.verdict == "APPROVE":
        base_sha, fp = kwargs.get("base_sha"), kwargs.get("domain_scope_fingerprint")
        fp_tag = f", base={base_sha[:12]}, fp={fp[:12]}" if (base_sha and fp) else ""
        print(
            f"[release-train] reused verified Owner {kwargs['owner_id']} APPROVE from SQLite ({reuse_via}, "
            f"sha={kwargs['last_good_sha'][:12]}{fp_tag}, session={reused.session_id})", file=sys.stderr,
        )
        return reused
    return None

def _partition_stage1_owners(
    *, owner_prompts: Sequence[Tuple[str, str]], last_good_sha: str, session_db: str,
    base_forbidden_sessions: Sequence[str], verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]], use_canonical_receipt_reuse: bool,
    base_sha: Optional[str] = None, domain_scope_fingerprints: Optional[Mapping[str, Optional[str]]] = None,
    chief_owner: str = "A", repo: Optional[str] = None, repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None, pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
) -> Tuple[Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]], List[Tuple[str, str, str]]]:
    results: Dict[str, Tuple[Optional[Any], Optional[Dict[str, Any]]]] = {}
    active_forbidden = list(base_forbidden_sessions)
    pending: List[Tuple[str, str, str]] = []
    scope_fps = domain_scope_fingerprints or {}
    pr_raw_diff_cache: Dict[str, Optional[Dict[str, Any]]] = {}
    for oid, prompt in owner_prompts:
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        reused = _try_reuse_owner_approval(
            session_db=session_db, last_good_sha=last_good_sha, owner_id=oid, prompt=prompt, prompt_sha=prompt_sha,
            forbidden_sessions=active_forbidden, verify_owner_session_fn=verify_owner_session_fn,
            find_verified_owner_session_fn=find_verified_owner_session_fn,
            use_canonical_receipt_reuse=use_canonical_receipt_reuse, base_sha=base_sha,
            domain_scope_fingerprint=scope_fps.get(oid), chief_owner=chief_owner, repo=repo,
            repo_root=repo_root, owners_cfg=owners_cfg, pr_head_shas=pr_head_shas,
            expected_pr_numbers=expected_pr_numbers, batch_raw_diff_entries=batch_raw_diff_entries,
            pr_raw_diff_cache=pr_raw_diff_cache,
        )
        if reused is not None:
            results[oid] = (reused, None)
            active_forbidden.extend(_collect_approval_session_ids(reused))
        else:
            pending.append((oid, prompt, prompt_sha))
    return results, pending

def _build_dispatch_bug_diag(
    *, round_num: int, stage: str, owner_id: str, session_id: str, phase: str, reason: str, bug_code: str,
) -> Dict[str, Any]:
    return {
        "round": round_num, "source": "chatgpt_eval_cmd", "stage": stage, "owner": owner_id,
        "session_id": session_id, "phase": phase, "reason": reason,
        "verdict": VERDICT_UNKNOWN, "verdict_classification": VERDICT_CLASSIFICATION_BUG,
        "is_bug": True, "bug_code": bug_code,
    }

def _dispatch_and_verify_owner(
    *, eval_argv: Sequence[str], prompt: str, prompt_sha: str, owner_id: str, stage: str,
    round_num: int, last_good_sha: str, session_db: str, verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    owner_retry_attempts: int, owner_retry_delay_seconds: float,
    fallback_eval_cmd: Optional[str], sleep_fn: Callable[[float], None],
    dispatch_fn: Optional[Callable[..., Tuple[str, str]]] = None,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Dispatch, parse, and SQLite-verify one owner evaluation (thread-safe, Fail-Closed)."""
    fn = dispatch_fn or dispatch_owner_eval_with_retry
    raw_reply, dispatched_sid = fn(
        eval_argv, prompt, max_attempts=owner_retry_attempts,
        fallback_eval_cmd=fallback_eval_cmd, retry_delay_seconds=owner_retry_delay_seconds, sleep_fn=sleep_fn,
    )
    parse_kw: Dict[str, Any] = {
        "expected_owner": owner_id, "expected_sha": last_good_sha,
        "expected_session_id": dispatched_sid, "require_expected_session_id": True,
    }
    if prompt_requires_eleven_questions(prompt):
        parse_kw["require_eleven_questions"] = True
    parsed, parse_reason = parse_owner_approval_tristate(raw_reply, **parse_kw)
    if parsed.is_bug or parsed.verdict == VERDICT_UNKNOWN:
        bug_code = (parsed.bug_code or "").strip() or classify_unknown_bug_code(parse_reason)
        return parsed, _build_dispatch_bug_diag(
            round_num=round_num, stage=stage, owner_id=owner_id, session_id=dispatched_sid,
            phase="parse", reason=parse_reason, bug_code=bug_code,
        )
    ok_os, verify_reason = verify_owner_session_fn(
        Path(session_db), dispatched_sid, last_good_sha, expected_owner=owner_id,
        expected_approval=parsed, comment_body=raw_reply, expected_prompt_sha256=prompt_sha,
    )
    if ok_os:
        return parsed, None
    verify_diag = _build_dispatch_bug_diag(
        round_num=round_num, stage=stage, owner_id=owner_id, session_id=dispatched_sid,
        phase="sqlite_verify", reason=verify_reason, bug_code="binding_protocol_error",
    )
    unknown_verify = OwnerApproval(
        owner=str(owner_id or "").strip().upper(), release_sha=str(last_good_sha or "").strip(),
        session_id=str(dispatched_sid or "").strip(), verdict=VERDICT_UNKNOWN, rejected_prs=(),
        summary=verify_reason, batch_block=False, verdict_classification=VERDICT_CLASSIFICATION_BUG,
        bug_code="binding_protocol_error",
    )
    return unknown_verify, verify_diag

def eval_owner_via_cmd(
    *, eval_argv: Sequence[str], prompt: str, owner_id: str, stage: str, round_num: int,
    last_good_sha: str, session_db: str, forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_retry_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0, fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep, use_canonical_receipt_reuse: bool = False,
    repo: Optional[str] = None, dispatch_fn: Optional[Callable[..., Tuple[str, str]]] = None,
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    """Reuse verified SQLite/receipt APPROVE if present, otherwise dispatch with bounded retry."""
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    reused = _try_reuse_owner_approval(
        session_db=session_db, last_good_sha=last_good_sha, owner_id=owner_id, prompt=prompt, prompt_sha=prompt_sha,
        forbidden_sessions=forbidden_sessions, verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse, repo=repo,
    )
    if reused is not None:
        return reused, None
    return _dispatch_and_verify_owner(
        eval_argv=eval_argv, prompt=prompt, prompt_sha=prompt_sha, owner_id=owner_id, stage=stage,
        round_num=round_num, last_good_sha=last_good_sha, session_db=session_db,
        verify_owner_session_fn=verify_owner_session_fn, owner_retry_attempts=owner_retry_attempts,
        owner_retry_delay_seconds=owner_retry_delay_seconds, fallback_eval_cmd=fallback_eval_cmd,
        sleep_fn=sleep_fn, dispatch_fn=dispatch_fn,
    )

def dispatch_stage1_module_owners(
    *, owner_prompts: Sequence[Tuple[str, str]], eval_argv: Sequence[str], round_num: int,
    last_good_sha: str, session_db: str, base_forbidden_sessions: Sequence[str],
    verify_owner_session_fn: Callable[..., Tuple[bool, str]],
    find_verified_owner_session_fn: Callable[..., Optional[Any]],
    owner_max_workers: int = DEFAULT_OWNER_MAX_WORKERS, owner_retry_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    owner_retry_delay_seconds: float = 2.0, fallback_eval_cmd: Optional[str] = None,
    sleep_fn: Callable[[float], None] = time.sleep, use_canonical_receipt_reuse: bool = False,
    base_sha: Optional[str] = None, domain_scope_fingerprints: Optional[Mapping[str, Optional[str]]] = None,
    chief_owner: str = "A", repo: Optional[str] = None, repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None, pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    dispatch_fn: Optional[Callable[..., Tuple[str, str]]] = None,
) -> List[Tuple[str, Optional[Any], Optional[Dict[str, Any]]]]:
    """Check SQLite/receipt resume sequentially, then dispatch remaining Stage 1 owners concurrently."""
    results, pending = _partition_stage1_owners(
        owner_prompts=owner_prompts, last_good_sha=last_good_sha, session_db=session_db,
        base_forbidden_sessions=base_forbidden_sessions, verify_owner_session_fn=verify_owner_session_fn,
        find_verified_owner_session_fn=find_verified_owner_session_fn,
        use_canonical_receipt_reuse=use_canonical_receipt_reuse, base_sha=base_sha,
        domain_scope_fingerprints=domain_scope_fingerprints, chief_owner=chief_owner, repo=repo,
        repo_root=repo_root, owners_cfg=owners_cfg, pr_head_shas=pr_head_shas,
        expected_pr_numbers=expected_pr_numbers, batch_raw_diff_entries=batch_raw_diff_entries,
    )
    abort_event = threading.Event()
    dispatch_one = partial(
        _dispatch_and_verify_owner, eval_argv=eval_argv, stage="module", round_num=round_num,
        last_good_sha=last_good_sha, session_db=session_db, verify_owner_session_fn=verify_owner_session_fn,
        owner_retry_attempts=owner_retry_attempts, owner_retry_delay_seconds=owner_retry_delay_seconds,
        fallback_eval_cmd=fallback_eval_cmd, sleep_fn=sleep_fn, dispatch_fn=dispatch_fn,
    )

    def _run_one(oid: str, prompt: str, p_sha: str) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
        if abort_event.is_set():
            return None, None
        try:
            return dispatch_one(owner_id=oid, prompt=prompt, prompt_sha=p_sha)
        except BaseException:
            abort_event.set()
            raise

    if len(pending) > 1 and owner_max_workers > 1:
        workers = min(owner_max_workers, len(pending))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fut_to_oid = {pool.submit(_run_one, oid, prompt, p_sha): oid for oid, prompt, p_sha in pending}
            first_err: Optional[Exception] = None
            all_futs = tuple(fut_to_oid)
            try:
                for fut in as_completed(fut_to_oid):
                    if fut.cancelled():
                        continue
                    try:
                        results[fut_to_oid[fut]] = fut.result()
                    except Exception as exc:
                        abort_event.set()
                        if first_err is None:
                            first_err = exc
                            for f in all_futs:
                                if f is not fut:
                                    f.cancel()
            except BaseException:
                abort_event.set()
                for f in all_futs:
                    f.cancel()
                raise
        if first_err is not None:
            raise first_err
    else:
        for oid, prompt, p_sha in pending:
            results[oid] = _run_one(oid, prompt, p_sha)

    return [(oid, results[oid][0], results[oid][1]) for oid, _ in owner_prompts]
