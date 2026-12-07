#!/usr/bin/env python3
"""Bounded transient-retry helpers for read-only GitHub CLI and git network calls."""
from __future__ import annotations

import inspect
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Sequence, TypeVar

T = TypeVar("T")

_TRANSIENT_PATTERNS = (
    re.compile(r"\bhttp\s*(?:502|503|504)\b", re.IGNORECASE),
    re.compile(r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b", re.IGNORECASE),
    re.compile(r"\b503\s+service\s+unavailable\b", re.IGNORECASE),
    re.compile(r"\b504\s+gateway\s+timeout\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s:\"'])(?:unexpected\s+)?eof(?:\s|$|[\"',.])", re.IGNORECASE),
    re.compile(r"\b(?:connection\s+reset(?:\s+by\s+peer)?|connection\s+refused|broken\s+pipe)\b", re.IGNORECASE),
    re.compile(r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b", re.IGNORECASE),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\s+(?:error|reset|closed)|remote\s+error:\s*tls:|bad\s+record\s+mac)\b", re.IGNORECASE),
)

_RATE_LIMIT_INDICATORS = re.compile(
    r"\b(?:rate[ -]?limit|too\s+many\s+requests|abuse\s+detection)\b",
    re.IGNORECASE,
)

_NON_TRANSIENT_CERT_ERROR = re.compile(
    r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b",
    re.IGNORECASE,
)

_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(
    r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable)\b",
    re.IGNORECASE,
)

_NON_404_HTTP_STATUS = re.compile(r"\bhttp\s*(?!404\b)[45]\d{2}\b", re.IGNORECASE)

_NOT_FOUND_PATTERNS = (
    re.compile(r"\bhttp\s*404\b", re.IGNORECASE),
    re.compile(r"\b404\s+not\s+found\b", re.IGNORECASE),
    re.compile(r"\bnot\s+found\b", re.IGNORECASE),
)

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config",
    "--depth", "--filter", "--jobs", "-j", "--reference",
    "--reference-if-able", "--separate-git-dir", "--template", "-u", "--upload-pack",
})


def is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network, gateway, or GitHub rate-limit failures."""
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message):
        return False
    if _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    if re.search(r"\bhttp\s*403\b", message, re.IGNORECASE):
        return bool(_RATE_LIMIT_INDICATORS.search(message))
    if _RATE_LIMIT_INDICATORS.search(message):
        return True
    return any(pat.search(message) for pat in _TRANSIENT_PATTERNS)


def is_not_found_error(message: str) -> bool:
    """Return True only when an error string indicates 404/Not Found without 5xx/4xx/transient errors."""
    text = (message or "").strip()
    if not text:
        return False
    if _NON_404_HTTP_STATUS.search(text) or is_transient_error(RuntimeError(text)):
        return False
    return any(pat.search(text) for pat in _NOT_FOUND_PATTERNS)


def run_with_transient_retry(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
) -> T:
    """Execute operation with bounded exponential backoff + jitter on transient errors."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if not is_transient_error(exc) or attempt + 1 >= attempts:
                raise
            base_delay = backoff_seconds * (2 ** attempt)
            jitter = base_delay * jitter_ratio * max(0.0, min(1.0, float(rand_fn()))) if jitter_ratio > 0 else 0.0
            sleep_fn(base_delay + jitter)
    raise AssertionError("unreachable retry loop")


def _find_clone_dest_index(subargs: Sequence[str]) -> int | None:
    positional_indices: list[int] = []
    skip_next = False
    for idx in range(1, len(subargs)):
        arg = subargs[idx]
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            positional_indices.extend(range(idx + 1, len(subargs)))
            break
        if arg.startswith("-"):
            if "=" not in arg and arg in _CLONE_FLAGS_WITH_VALUE:
                skip_next = True
            continue
        positional_indices.append(idx)
    return positional_indices[-1] if len(positional_indices) >= 2 else None


def _extract_clone_dest(subargs: Sequence[str]) -> Path | None:
    idx = _find_clone_dest_index(subargs)
    return Path(subargs[idx]) if idx is not None else None


def _invoke_clone(operation: Callable[..., T], subargs: Sequence[str]) -> T:
    if len(inspect.signature(operation).parameters) >= 1:
        return operation(subargs)
    return operation()


def run_git_clone_with_retry(
    subargs: Sequence[str],
    operation: Callable[..., T],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Retry transient git clone failures in an exclusive staging dir and atomically replace dest."""
    dest_idx = _find_clone_dest_index(subargs)
    if dest_idx is None:
        return _invoke_clone(operation, subargs)
    dest = Path(subargs[dest_idx])
    if dest.is_symlink():
        return _invoke_clone(operation, subargs)
    existed_before = dest.exists()
    was_empty_before = existed_before and dest.is_dir() and not any(dest.iterdir())
    if (existed_before and not was_empty_before) or not dest.parent.is_dir():
        return _invoke_clone(operation, subargs)

    def _attempt() -> T:
        staging_dir = Path(tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        staging_subargs = list(subargs)
        staging_subargs[dest_idx] = str(staging_dir)
        try:
            result = _invoke_clone(operation, staging_subargs)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            os.replace(staging_dir, dest)
            return result
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=False)

    return run_with_transient_retry(
        _attempt,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
    )


def _collect_paginated_items(payload: Any, key: str, *, label: str) -> list[Any]:
    if isinstance(payload, dict):
        pages: list[Any] = [payload]
    elif isinstance(payload, list):
        pages = payload
    else:
        raise ValueError(f"Malformed REST {label} response")
    items: list[Any] = []
    for page in pages:
        if not isinstance(page, dict):
            raise ValueError(f"Malformed REST {label} page")
        raw = page.get(key, [])
        if not isinstance(raw, list):
            raise ValueError(f"Malformed REST {label} {key} list")
        items.extend(raw)
    return items


def enrich_pr_via_rest(
    repo: str,
    pr_number: int,
    run_fn: Callable[[Sequence[str]], str],
) -> Dict[str, Any]:
    """Fetch PR enrichment through single-attempt REST calls after transient GraphQL failure."""
    pull = json.loads(run_fn(["gh", "api", f"repos/{repo}/pulls/{pr_number}"]))
    head_sha = str(((pull.get("head") or {}).get("sha")) or "").strip()
    if not head_sha:
        raise ValueError(f"REST PR response for #{pr_number} has no head SHA")
    check_runs_payload = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100",
    ]))
    check_runs = _collect_paginated_items(check_runs_payload, "check_runs", label=f"check-runs for #{pr_number}")
    statuses_payload = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/commits/{head_sha}/status?per_page=100",
    ]))
    statuses = _collect_paginated_items(statuses_payload, "statuses", label=f"status for #{pr_number}")
    pages = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
    ]))
    rollup = [
        {"name": check.get("name"), "conclusion": check.get("conclusion"), "state": check.get("status")}
        for check in check_runs
    ]
    rollup.extend(
        {"context": status.get("context"), "state": status.get("state")}
        for status in statuses
    )
    if not isinstance(pages, list):
        raise ValueError(f"Malformed REST comments response for PR #{pr_number}")
    comments = [
        comment
        for page in pages
        for comment in (page if isinstance(page, list) else [page])
    ]
    return {
        "headRefOid": head_sha,
        "statusCheckRollup": rollup,
        "comments": [{"body": comment.get("body") or ""} for comment in comments],
    }


def enrich_pr_with_rest_fallback(
    graphql_fn: Callable[[], str],
    rest_fallback_fn: Callable[[], Dict[str, Any]],
) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on transient errors."""
    try:
        return json.loads(graphql_fn())
    except Exception as original_exc:
        if not is_transient_error(original_exc):
            raise
        try:
            return rest_fallback_fn()
        except Exception:
            raise original_exc
