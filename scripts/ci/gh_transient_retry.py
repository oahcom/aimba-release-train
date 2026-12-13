#!/usr/bin/env python3
"""Bounded transient-retry, rate-limit recovery, and SHA->PR cache helpers."""
from __future__ import annotations

import json
import math
import random
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, Sequence, TypeVar

_gh_mod = sys.modules.setdefault("gh_transient_retry", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.gh_transient_retry") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.gh_transient_retry"] = _gh_mod
    if not hasattr(_scripts_ci_pkg, "gh_transient_retry"):
        _scripts_ci_pkg.gh_transient_retry = sys.modules["scripts.ci.gh_transient_retry"]

try:
    from .gh_transient_retry_helpers import (
        RateLimitExceededError, _CLONE_FLAGS_WITH_VALUE, _RateLimitRetryContext,
        _collect_paginated_items, _compute_backoff_delay, _default_log,
        _env_float, _env_int, _extract_clone_dest, _extract_reset_from_rate_limit_payload,
        _find_clone_dest_index, _finite_non_negative, _flatten_commit_pulls_payload,
        _format_reset_utc, _handle_rate_limit_error, _invoke_clone,
        _match_merged_pr_numbers, _parse_rate_limit_buckets, _parse_reset_from_msg,
        _parse_retry_after_date, _parse_unsigned_int_token, _raise_rl,
        _require_finite_non_negative_float, _require_non_negative_int,
        _safe_float, _safe_now, _safe_unit_rand,
        enrich_pr_via_rest, run_git_clone_with_retry,
    )
except ImportError:
    from gh_transient_retry_helpers import (  # type: ignore[no-redef]
        RateLimitExceededError, _CLONE_FLAGS_WITH_VALUE, _RateLimitRetryContext,
        _collect_paginated_items, _compute_backoff_delay, _default_log,
        _env_float, _env_int, _extract_clone_dest, _extract_reset_from_rate_limit_payload,
        _find_clone_dest_index, _finite_non_negative, _flatten_commit_pulls_payload,
        _format_reset_utc, _handle_rate_limit_error, _invoke_clone,
        _match_merged_pr_numbers, _parse_rate_limit_buckets, _parse_reset_from_msg,
        _parse_retry_after_date, _parse_unsigned_int_token, _raise_rl,
        _require_finite_non_negative_float, _require_non_negative_int,
        _safe_float, _safe_now, _safe_unit_rand,
        enrich_pr_via_rest, run_git_clone_with_retry,
    )

T = TypeVar("T")

DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS = 120.0
DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS = 2.0
DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS = 15.0
DEFAULT_TRANSIENT_BACKOFF_SECONDS = 0.5
DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS = 300.0
DEFAULT_TRANSIENT_JITTER_RATIO = 0.25
DEFAULT_MIN_CORE_REMAINING = 100
DEFAULT_MIN_GRAPHQL_REMAINING = 50

_TRANSIENT_PATTERNS = (
    re.compile(r"\bhttp\s*(?:502|503|504)\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b", re.IGNORECASE),
    re.compile(r"\b503\s+service\s+unavailable\b", re.IGNORECASE),
    re.compile(r"\b504\s+gateway\s+timeout\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.])", re.IGNORECASE),
    re.compile(r"\b(?:connection\s+reset(?:\s+by\s+peer)?|connection\s+refused|broken\s+pipe)\b", re.IGNORECASE),
    re.compile(r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b", re.IGNORECASE),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\b|remote\s+error:\s*tls:|bad\s+record\s+mac|could\s+not\s+resolve\s+host)\b", re.IGNORECASE),
    re.compile(r"\bunexpected\s+end\s+of\s+(?:json\s+input|stream)\b", re.IGNORECASE),
)

_RATE_LIMIT_PATTERNS = (
    re.compile(r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b", re.IGNORECASE),
    re.compile(r"\b(?:api\s+)?rate[ -]?limit(?:ed|\s+(?:already\s+)?exceeded)\b", re.IGNORECASE),
    re.compile(r"\bsecondary\s+rate[ -]?limit\b", re.IGNORECASE),
    re.compile(r"\babuse\s+detection\b", re.IGNORECASE),
    re.compile(r"\bx-ratelimit-remaining\s*[:=]\s*0\b", re.IGNORECASE),
)

_SECONDARY_RATE_LIMIT_RE = re.compile(
    r"\b(?:secondary\s+rate[ -]?limit|abuse\s+detection)\b",
    re.IGNORECASE,
)

_PRIMARY_RATE_LIMIT_RE = re.compile(
    r"(?:\bapi\s+rate[ -]?limit\s+(?:already\s+)?exceeded\b|\bx-ratelimit-remaining\s*[:=]\s*0\b)",
    re.IGNORECASE,
)

_RETRY_AFTER_RE = re.compile(r"\bretry-after\s*[:=]\s*([^\r\n;]+)", re.IGNORECASE)
_RESET_EPOCH_RE = re.compile(r"\bx-ratelimit-reset\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)
_REMAINING_RE = re.compile(r"\bx-ratelimit-remaining\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)

_NON_TRANSIENT_CERT_ERROR = re.compile(
    r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b",
    re.IGNORECASE,
)

_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(
    r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable"
    r"|returned\s+error:\s*403|permission\s+to|non-fast-forward|stale\s+info|protected\s+branch)\b",
    re.IGNORECASE,
)

_NON_404_HTTP_STATUS = re.compile(r"\bhttp\s*(?!404\b)[45]\d{2}\b", re.IGNORECASE)

_NOT_FOUND_PATTERNS = (
    re.compile(r"\bhttp\s*404\b", re.IGNORECASE),
    re.compile(r"\b404\s+not\s+found\b", re.IGNORECASE),
    re.compile(r"\bnot\s+found\b", re.IGNORECASE),
)

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_COMMIT_PR_CACHE: Dict[tuple[str, str], int | None] = {}
_COMMIT_PR_CACHE_STATS: Dict[str, int] = {"hits": 0, "misses": 0}


def clear_commit_pr_cache() -> None:
    """Clear the process-local (repo, commit_sha) -> PR number cache and stats."""
    _COMMIT_PR_CACHE.clear()
    _COMMIT_PR_CACHE_STATS["hits"] = 0
    _COMMIT_PR_CACHE_STATS["misses"] = 0


def get_commit_pr_cache_stats() -> Dict[str, int]:
    """Return a snapshot of process-local SHA->PR cache hits, misses, and size."""
    return {
        "hits": _COMMIT_PR_CACHE_STATS["hits"],
        "misses": _COMMIT_PR_CACHE_STATS["misses"],
        "size": len(_COMMIT_PR_CACHE),
    }


def is_rate_limit_error(exc: BaseException) -> bool:
    """Return True when exc represents GitHub primary/secondary rate limiting (403/429)."""
    if isinstance(exc, RateLimitExceededError):
        return True
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message):
        return False
    if _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    return any(pat.search(message) for pat in _RATE_LIMIT_PATTERNS)


def is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network/gateway/timeout errors (excludes rate-limit)."""
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    if is_rate_limit_error(exc):
        return False
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message):
        return False
    if _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    if re.search(r"\bhttp\s*403\b", message, re.IGNORECASE):
        return False
    return any(pat.search(message) for pat in _TRANSIENT_PATTERNS)


def is_not_found_error(message: str) -> bool:
    """Return True only when an error string indicates 404/Not Found without 5xx/4xx/transient errors."""
    text = (message or "").strip()
    if not text:
        return False
    err = RuntimeError(text)
    if _NON_404_HTTP_STATUS.search(text) or is_transient_error(err) or is_rate_limit_error(err):
        return False
    return any(pat.search(text) for pat in _NOT_FOUND_PATTERNS)


def parse_rate_limit_info(
    exc: BaseException,
    *,
    clock_fn: Callable[[], float] = time.time,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
) -> Dict[str, Any]:
    """Extract rate-limit metadata (remaining, reset_epoch, wait_seconds) from an error."""
    if isinstance(exc, RateLimitExceededError):
        return {
            "resource": exc.resource,
            "remaining": exc.remaining,
            "reset_epoch": exc.reset_epoch,
            "wait_seconds": exc.wait_seconds,
            "is_primary": not exc.is_secondary,
            "is_secondary": exc.is_secondary,
        }

    message = str(exc)
    now = _safe_now(clock_fn)
    reset_buf = _finite_non_negative(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    is_secondary = bool(_SECONDARY_RATE_LIMIT_RE.search(message))
    is_primary = bool(_PRIMARY_RATE_LIMIT_RE.search(message)) and not is_secondary
    resource = "graphql" if "graphql" in message.lower() else "core"

    remaining: int | None = None
    rem_match = _REMAINING_RE.search(message)
    if rem_match:
        remaining = _parse_unsigned_int_token(rem_match.group(1))
        if remaining == 0 and not is_secondary:
            is_primary = True

    reset_epoch: int | None = None
    wait_seconds: float | None = None

    retry_match = _RETRY_AFTER_RE.search(message)
    if retry_match:
        raw_retry = retry_match.group(1).strip()
        try:
            parsed_retry = float(raw_retry)
            if math.isfinite(parsed_retry):
                wait_seconds = max(0.0, parsed_retry)
                total_epoch = now + wait_seconds
                reset_epoch = int(total_epoch) if math.isfinite(total_epoch) else None
        except (ValueError, OverflowError):
            reset_epoch, wait_seconds = _parse_retry_after_date(raw_retry, now, reset_buf)

    if wait_seconds is None:
        reset_epoch, wait_seconds = _parse_reset_from_msg(_RESET_EPOCH_RE, message, now, reset_buf)

    return {
        "resource": resource,
        "remaining": remaining,
        "reset_epoch": reset_epoch,
        "wait_seconds": wait_seconds,
        "is_primary": is_primary,
        "is_secondary": is_secondary,
    }


def check_github_rate_limit_budget(
    run_fn: Callable[[Sequence[str]], str],
    *,
    min_core_remaining: int | None = None,
    min_graphql_remaining: int | None = None,
    max_wait_seconds: float | None = None,
    reset_buffer_seconds: float | None = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time,
    log_fn: Callable[[str], None] | None = None,
) -> Dict[str, Any]:
    """Pre-flight check of GitHub `/rate_limit` core and graphql quota budgets.

    When remaining quota is below threshold:
      - waits until `reset + reset_buffer_seconds` if within `max_wait_seconds`
        and re-verifies once;
      - otherwise fails fast with `RateLimitExceededError` and logs an alert.
    """
    min_core = (
        _env_int("AIMBA_MIN_CORE_RATE_LIMIT", DEFAULT_MIN_CORE_REMAINING)
        if min_core_remaining is None
        else _require_non_negative_int(min_core_remaining, "min_core_remaining")
    )
    min_graphql = (
        _env_int("AIMBA_MIN_GRAPHQL_RATE_LIMIT", DEFAULT_MIN_GRAPHQL_REMAINING)
        if min_graphql_remaining is None
        else _require_non_negative_int(min_graphql_remaining, "min_graphql_remaining")
    )
    max_wait = (
        _env_float("AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS)
        if max_wait_seconds is None
        else _require_finite_non_negative_float(max_wait_seconds, "max_wait_seconds")
    )
    reset_buf = (
        DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS
        if reset_buffer_seconds is None
        else _require_finite_non_negative_float(reset_buffer_seconds, "reset_buffer_seconds")
    )
    emit = log_fn or _default_log

    def _query_buckets() -> tuple[Dict[str, int], Dict[str, int]]:
        raw = run_with_transient_retry(
            lambda: run_fn(["gh", "api", "rate_limit"]),
            attempts=3,
            sleep_fn=sleep_fn,
            clock_fn=clock_fn,
            log_fn=emit,
        )
        return _parse_rate_limit_buckets(raw)

    def _find_deficits(core: Dict[str, int], graphql: Dict[str, int]) -> list[tuple[str, Dict[str, int], int]]:
        deficits: list[tuple[str, Dict[str, int], int]] = []
        if core["remaining"] < min_core:
            deficits.append(("core", core, min_core))
        if graphql["remaining"] < min_graphql:
            deficits.append(("graphql", graphql, min_graphql))
        return deficits

    core, graphql = _query_buckets()
    deficits = _find_deficits(core, graphql)
    if not deficits:
        return {"ok": True, "waited_seconds": 0.0, "core": core, "graphql": graphql}

    worst_name, worst_bucket, worst_min = max(deficits, key=lambda item: item[1]["reset"])
    reset_epoch = worst_bucket["reset"]
    wait_seconds = max(0.0, reset_epoch - _safe_now(clock_fn)) + reset_buf
    reset_utc = _format_reset_utc(reset_epoch)

    if wait_seconds <= max_wait:
        emit(
            f"[rate-limit] preflight budget low ({worst_name}={worst_bucket['remaining']}<{worst_min}, "
            f"core={core['remaining']}, graphql={graphql['remaining']}); "
            f"waiting {wait_seconds:.1f}s until reset={reset_utc} (decision=wait)"
        )
        sleep_fn(wait_seconds)
        core_after, graphql_after = _query_buckets()
        remaining_deficits = _find_deficits(core_after, graphql_after)
        if not remaining_deficits:
            return {
                "ok": True,
                "waited_seconds": wait_seconds,
                "core": core_after,
                "graphql": graphql_after,
            }
        still_name, still_bucket, still_min = max(remaining_deficits, key=lambda item: item[1]["reset"])
        still_reset = still_bucket["reset"]
        still_utc = _format_reset_utc(still_reset)
        msg = (
            f"GitHub API rate-limit budget still insufficient after waiting {wait_seconds:.1f}s "
            f"({still_name}={still_bucket['remaining']}<{still_min}, reset={still_utc})"
        )
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
        raise RateLimitExceededError(
            msg,
            resource=still_name,
            remaining=still_bucket["remaining"],
            reset_epoch=still_reset,
            wait_seconds=wait_seconds,
            max_wait_seconds=max_wait,
        )

    msg = (
        f"GitHub API rate-limit budget exhausted ({worst_name}={worst_bucket['remaining']}<{worst_min}, "
        f"core={core['remaining']}, graphql={graphql['remaining']}); "
        f"reset={reset_utc} wait={wait_seconds:.1f}s exceeds max_wait={max_wait:.1f}s"
    )
    emit(f"[rate-limit] {msg} (decision=fail_fast)")
    raise RateLimitExceededError(
        msg,
        resource=worst_name,
        remaining=worst_bucket["remaining"],
        reset_epoch=reset_epoch,
        wait_seconds=wait_seconds,
        max_wait_seconds=max_wait,
    )


def run_with_transient_retry(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: float = DEFAULT_TRANSIENT_BACKOFF_SECONDS,
    jitter_ratio: float = DEFAULT_TRANSIENT_JITTER_RATIO,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
    max_rate_limit_wait_seconds: float | None = None,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    secondary_backoff_seconds: float | None = None,
    clock_fn: Callable[[], float] = time.time,
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> T:
    """Execute operation with separated transient-network and reset-aware rate-limit handling."""
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1 or attempts > 100:
        raise ValueError("attempts must be an int in [1, 100]")
    backoff = _finite_non_negative(backoff_seconds, DEFAULT_TRANSIENT_BACKOFF_SECONDS)
    jitter_r = _finite_non_negative(jitter_ratio, DEFAULT_TRANSIENT_JITTER_RATIO)
    reset_buf = _finite_non_negative(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    max_rl_wait = (
        _env_float("AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS)
        if max_rate_limit_wait_seconds is None
        else _finite_non_negative(max_rate_limit_wait_seconds, DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS)
    )
    sec_backoff = (
        _env_float("AIMBA_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS", DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS)
        if secondary_backoff_seconds is None
        else _finite_non_negative(secondary_backoff_seconds, DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS)
    )
    emit = log_fn or _default_log
    rl_ctx = _RateLimitRetryContext(
        max_wait_seconds=max_rl_wait,
        secondary_backoff_seconds=sec_backoff,
        jitter_ratio=jitter_r,
        reset_buffer_seconds=reset_buf,
        max_transient_backoff_seconds=DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
        clock_fn=clock_fn,
        rand_fn=rand_fn,
        sleep_fn=sleep_fn,
        rate_limit_query_fn=rate_limit_query_fn,
        emit_fn=emit,
        parse_info_fn=parse_rate_limit_info,
        extract_reset_fn=_extract_reset_from_rate_limit_payload,
    )
    total_rl_wait = 0.0

    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if is_rate_limit_error(exc):
                total_rl_wait = _handle_rate_limit_error(
                    exc,
                    attempt=attempt,
                    attempts=attempts,
                    total_wait_seconds=total_rl_wait,
                    ctx=rl_ctx,
                )
                continue

            if not is_transient_error(exc) or attempt + 1 >= attempts:
                raise
            delay = _compute_backoff_delay(
                backoff, attempt, jitter_r, rand_fn,
                cap_seconds=DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
            )
            sleep_fn(delay)
    raise AssertionError("unreachable retry loop")


def enrich_pr_with_rest_fallback(
    graphql_fn: Callable[[], str],
    rest_fallback_fn: Callable[[], Dict[str, Any]],
) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on transient errors.

    Rate-limit errors are re-raised immediately without triggering 4x REST calls.
    """
    try:
        return json.loads(graphql_fn())
    except Exception as original_exc:
        if is_rate_limit_error(original_exc) or not is_transient_error(original_exc):
            raise
        try:
            return rest_fallback_fn()
        except Exception:
            raise original_exc


def resolve_pr_number_by_commit_sha(
    repo: str,
    commit_sha: str,
    run_fn: Callable[[Sequence[str]], str],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
    use_cache: bool = True,
    cache: Dict[tuple[str, str], int | None] | None = None,
    max_rate_limit_wait_seconds: float | None = None,
    clock_fn: Callable[[], float] = time.time,
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> int | None:
    """Resolve the unique merged PR whose merge_commit_sha matches commit_sha.

    Uses paginated GitHub REST `/repos/{repo}/commits/{sha}/pulls` with bounded
    transient retry and process-local `(repo.lower(), sha.lower())` caching.
    """
    repo_clean = str(repo or "").strip()
    if not _REPO_RE.fullmatch(repo_clean) or any(part in (".", "..") for part in repo_clean.split("/")):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    sha_clean = str(commit_sha or "").strip()
    if not _HEX40_RE.fullmatch(sha_clean):
        raise ValueError(f"Invalid commit SHA: {commit_sha!r}")

    target_sha = sha_clean.lower()
    cache_key = (repo_clean.lower(), target_sha)
    active_cache = cache if cache is not None else (_COMMIT_PR_CACHE if use_cache else None)
    if active_cache is not None and cache_key in active_cache:
        if cache is None:
            _COMMIT_PR_CACHE_STATS["hits"] += 1
        return active_cache[cache_key]

    cmd = [
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo_clean}/commits/{sha_clean}/pulls?per_page=100",
    ]
    raw = run_with_transient_retry(
        lambda: run_fn(cmd),
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
        rand_fn=rand_fn,
        max_rate_limit_wait_seconds=max_rate_limit_wait_seconds,
        clock_fn=clock_fn,
        rate_limit_query_fn=rate_limit_query_fn,
        log_fn=log_fn,
    )
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed commit-pulls JSON for {sha_clean}: {exc}") from exc
    resolved = _match_merged_pr_numbers(
        _flatten_commit_pulls_payload(payload, commit_sha=sha_clean),
        target_sha,
        sha_clean,
    )
    if active_cache is not None:
        active_cache[cache_key] = resolved
        if cache is None:
            _COMMIT_PR_CACHE_STATS["misses"] += 1
    return resolved
