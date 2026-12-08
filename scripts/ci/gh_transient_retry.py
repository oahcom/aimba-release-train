#!/usr/bin/env python3
"""Bounded transient-retry, rate-limit recovery, and SHA->PR cache helpers."""
from __future__ import annotations

import json
import random
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, Sequence, TypeVar

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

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

from gh_rate_limit import (
    DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
    DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_MIN_CORE_REMAINING,
    DEFAULT_MIN_GRAPHQL_REMAINING,
    DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_JITTER_RATIO,
    RateLimitExceededError,
    _NON_404_HTTP_STATUS,
    _NON_TRANSIENT_AUTH_OR_VALIDATION,
    _NON_TRANSIENT_CERT_ERROR,
    _NOT_FOUND_PATTERNS,
    _PRIMARY_RATE_LIMIT_RE,
    _RATE_LIMIT_PATTERNS,
    _REMAINING_RE,
    _RESET_EPOCH_RE,
    _RETRY_AFTER_RE,
    _SECONDARY_RATE_LIMIT_RE,
    _TRANSIENT_PATTERNS,
    _compute_backoff_delay,
    _default_log,
    _env_float,
    _env_int,
    _extract_reset_from_rate_limit_payload,
    _finite_non_negative,
    _format_reset_utc,
    _parse_unsigned_int_token,
    _require_finite_non_negative_float,
    _require_non_negative_int,
    _safe_now,
    _safe_unit_rand,
    is_not_found_error,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_info,
)
from gh_rest_helpers import (
    _CLONE_FLAGS_WITH_VALUE,
    _COMMIT_PR_CACHE,
    _COMMIT_PR_CACHE_STATS,
    _HEX40_RE,
    _REPO_RE,
    _collect_paginated_items,
    _extract_clone_dest,
    _find_clone_dest_index,
    _flatten_commit_pulls_payload,
    _invoke_clone,
    clear_commit_pr_cache,
    enrich_pr_via_rest,
    enrich_pr_with_rest_fallback as _enrich_pr_with_rest_fallback_impl,
    get_commit_pr_cache_stats,
    resolve_pr_number_by_commit_sha_impl,
    run_git_clone_with_retry_impl,
)

T = TypeVar("T")


def _parse_rate_limit_buckets(raw: str) -> tuple[Dict[str, int], Dict[str, int]]:
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed /rate_limit JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("resources"), dict):
        raise ValueError("Malformed /rate_limit payload: missing resources object")
    resources = payload["resources"]
    parsed: Dict[str, Dict[str, int]] = {}
    for key in ("core", "graphql"):
        bucket = resources.get(key)
        if not isinstance(bucket, dict):
            raise ValueError(f"Malformed /rate_limit payload: missing resources.{key}")
        rem = bucket.get("remaining")
        lim = bucket.get("limit", 0)
        rst = bucket.get("reset")
        if (
            not isinstance(rem, int) or isinstance(rem, bool)
            or not isinstance(lim, int) or isinstance(lim, bool)
            or not isinstance(rst, int) or isinstance(rst, bool)
        ):
            raise ValueError(f"Malformed /rate_limit payload: invalid integer fields in resources.{key}")
        parsed[key] = {"remaining": rem, "limit": lim, "reset": rst}
    return parsed["core"], parsed["graphql"]


def _find_rate_limit_deficits(
    core: Dict[str, int],
    graphql: Dict[str, int],
    *,
    min_core: int,
    min_graphql: int,
) -> list[tuple[str, Dict[str, int], int]]:
    deficits: list[tuple[str, Dict[str, int], int]] = []
    if core["remaining"] < min_core:
        deficits.append(("core", core, min_core))
    if graphql["remaining"] < min_graphql:
        deficits.append(("graphql", graphql, min_graphql))
    return deficits


def _raise_budget_exceeded(
    msg: str,
    *,
    resource: str,
    bucket: Dict[str, int],
    wait_seconds: float,
    max_wait: float,
    emit: Callable[[str], None],
) -> None:
    emit(f"[rate-limit] {msg} (decision=fail_fast)")
    raise RateLimitExceededError(
        msg,
        resource=resource,
        remaining=bucket["remaining"],
        reset_epoch=bucket["reset"],
        wait_seconds=wait_seconds,
        max_wait_seconds=max_wait,
    )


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
    """Pre-flight check of GitHub `/rate_limit` core and graphql quota budgets."""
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

    core, graphql = _query_buckets()
    deficits = _find_rate_limit_deficits(core, graphql, min_core=min_core, min_graphql=min_graphql)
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
        remaining_deficits = _find_rate_limit_deficits(
            core_after, graphql_after, min_core=min_core, min_graphql=min_graphql
        )
        if not remaining_deficits:
            return {"ok": True, "waited_seconds": wait_seconds, "core": core_after, "graphql": graphql_after}
        still_name, still_bucket, still_min = max(remaining_deficits, key=lambda item: item[1]["reset"])
        still_utc = _format_reset_utc(still_bucket["reset"])
        msg = (
            f"GitHub API rate-limit budget still insufficient after waiting {wait_seconds:.1f}s "
            f"({still_name}={still_bucket['remaining']}<{still_min}, reset={still_utc})"
        )
        _raise_budget_exceeded(
            msg, resource=still_name, bucket=still_bucket, wait_seconds=wait_seconds, max_wait=max_wait, emit=emit
        )

    msg = (
        f"GitHub API rate-limit budget exhausted ({worst_name}={worst_bucket['remaining']}<{worst_min}, "
        f"core={core['remaining']}, graphql={graphql['remaining']}); "
        f"reset={reset_utc} wait={wait_seconds:.1f}s exceeds max_wait={max_wait:.1f}s"
    )
    _raise_budget_exceeded(
        msg, resource=worst_name, bucket=worst_bucket, wait_seconds=wait_seconds, max_wait=max_wait, emit=emit
    )
    raise AssertionError("unreachable")


def _resolve_rate_limit_wait(
    exc: Exception,
    *,
    clock_fn: Callable[[], float],
    reset_buf: float,
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None,
) -> tuple[str, int | None, int | None, float | None, bool, bool]:
    info = parse_rate_limit_info(exc, clock_fn=clock_fn, reset_buffer_seconds=reset_buf)
    wait_seconds: float | None = info["wait_seconds"]
    reset_epoch: int | None = info["reset_epoch"]
    remaining: int | None = info["remaining"]
    resource: str = info["resource"]
    is_primary: bool = info["is_primary"]
    is_secondary: bool = info["is_secondary"]

    if wait_seconds is None and is_primary and rate_limit_query_fn is not None:
        try:
            payload = rate_limit_query_fn()
            resource, remaining, reset_epoch, wait_seconds = _extract_reset_from_rate_limit_payload(
                payload,
                preferred_resource=resource,
                clock_fn=clock_fn,
                reset_buffer_seconds=reset_buf,
            )
        except Exception:
            pass
    return resource, remaining, reset_epoch, wait_seconds, is_primary, is_secondary


def _handle_known_rate_limit_wait(
    exc: Exception,
    *,
    resource: str,
    remaining: int | None,
    reset_epoch: int | None,
    wait_seconds: float,
    is_secondary: bool,
    total_rl_wait: float,
    max_rl_wait: float,
    attempt: int,
    attempts: int,
    emit: Callable[[str], None],
    sleep_fn: Callable[[float], None],
) -> float:
    reset_utc = _format_reset_utc(reset_epoch)
    if total_rl_wait + wait_seconds > max_rl_wait:
        msg = (
            f"GitHub API rate limit exceeded ({resource}, remaining={remaining}); "
            f"reset={reset_utc} wait={wait_seconds:.1f}s "
            f"(cumulative={total_rl_wait + wait_seconds:.1f}s) > max_wait={max_rl_wait:.1f}s: {exc}"
        )
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
        raise RateLimitExceededError(
            msg,
            resource=resource,
            remaining=remaining,
            reset_epoch=reset_epoch,
            wait_seconds=total_rl_wait + wait_seconds,
            max_wait_seconds=max_rl_wait,
            is_secondary=is_secondary,
        ) from exc
    if attempt + 1 >= attempts:
        raise RateLimitExceededError(
            f"GitHub API rate limit persisted after {attempts} attempts ({resource}, reset={reset_utc}): {exc}",
            resource=resource,
            remaining=remaining,
            reset_epoch=reset_epoch,
            wait_seconds=wait_seconds,
            max_wait_seconds=max_rl_wait,
            is_secondary=is_secondary,
        ) from exc
    total_rl_wait += wait_seconds
    emit(
        f"[rate-limit] {resource} limited (remaining={remaining}); "
        f"waiting {wait_seconds:.1f}s (total_wait={total_rl_wait:.1f}s/{max_rl_wait:.1f}s) "
        f"until reset={reset_utc} (attempt={attempt + 1}/{attempts}, decision=wait)"
    )
    sleep_fn(wait_seconds)
    return total_rl_wait


def _handle_rate_limit_exception(
    exc: Exception,
    *,
    attempt: int,
    attempts: int,
    total_rl_wait: float,
    max_rl_wait: float,
    sec_backoff: float,
    jitter_r: float,
    rand_fn: Callable[[], float],
    clock_fn: Callable[[], float],
    reset_buf: float,
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None,
    emit: Callable[[str], None],
    sleep_fn: Callable[[float], None],
) -> float:
    if isinstance(exc, RateLimitExceededError):
        raise exc
    resource, remaining, reset_epoch, wait_seconds, is_primary, is_secondary = _resolve_rate_limit_wait(
        exc, clock_fn=clock_fn, reset_buf=reset_buf, rate_limit_query_fn=rate_limit_query_fn
    )
    if wait_seconds is not None:
        return _handle_known_rate_limit_wait(
            exc,
            resource=resource,
            remaining=remaining,
            reset_epoch=reset_epoch,
            wait_seconds=wait_seconds,
            is_secondary=is_secondary,
            total_rl_wait=total_rl_wait,
            max_rl_wait=max_rl_wait,
            attempt=attempt,
            attempts=attempts,
            emit=emit,
            sleep_fn=sleep_fn,
        )
    if is_primary:
        msg = (
            f"GitHub API primary rate limit exhausted ({resource}, remaining={remaining}, "
            f"reset=unknown); failing fast instead of blind short retry: {exc}"
        )
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
        raise RateLimitExceededError(
            msg,
            resource=resource,
            remaining=remaining,
            reset_epoch=None,
            wait_seconds=None,
            max_wait_seconds=max_rl_wait,
            is_secondary=False,
        ) from exc
    if attempt + 1 >= attempts:
        raise exc
    delay = _compute_backoff_delay(
        sec_backoff, attempt, jitter_r, rand_fn,
        cap_seconds=max(max_rl_wait + 1.0, DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS),
    )
    if total_rl_wait + delay > max_rl_wait:
        raise RateLimitExceededError(
            f"GitHub API secondary rate limit backoff {delay:.1f}s "
            f"(cumulative={total_rl_wait + delay:.1f}s) > max_wait={max_rl_wait:.1f}s: {exc}",
            resource=resource,
            remaining=remaining,
            reset_epoch=reset_epoch,
            wait_seconds=total_rl_wait + delay,
            max_wait_seconds=max_rl_wait,
            is_secondary=True,
        ) from exc
    total_rl_wait += delay
    emit(
        f"[rate-limit] secondary rate limit ({resource}); "
        f"backing off {delay:.1f}s (total_wait={total_rl_wait:.1f}s/{max_rl_wait:.1f}s, "
        f"attempt={attempt + 1}/{attempts}, decision=wait)"
    )
    sleep_fn(delay)
    return total_rl_wait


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
    total_rl_wait = 0.0

    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if is_rate_limit_error(exc):
                total_rl_wait = _handle_rate_limit_exception(
                    exc,
                    attempt=attempt,
                    attempts=attempts,
                    total_rl_wait=total_rl_wait,
                    max_rl_wait=max_rl_wait,
                    sec_backoff=sec_backoff,
                    jitter_r=jitter_r,
                    rand_fn=rand_fn,
                    clock_fn=clock_fn,
                    reset_buf=reset_buf,
                    rate_limit_query_fn=rate_limit_query_fn,
                    emit=emit,
                    sleep_fn=sleep_fn,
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
    return run_git_clone_with_retry_impl(
        subargs,
        operation,
        retry_fn=run_with_transient_retry,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
    )


def enrich_pr_with_rest_fallback(
    graphql_fn: Callable[[], str],
    rest_fallback_fn: Callable[[], Dict[str, Any]],
) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on transient errors."""
    return _enrich_pr_with_rest_fallback_impl(
        graphql_fn,
        rest_fallback_fn,
        is_rate_limit_error_fn=is_rate_limit_error,
        is_transient_error_fn=is_transient_error,
    )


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
    """Resolve the unique merged PR whose merge_commit_sha matches commit_sha."""
    return resolve_pr_number_by_commit_sha_impl(
        repo,
        commit_sha,
        run_fn,
        retry_fn=run_with_transient_retry,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
        rand_fn=rand_fn,
        use_cache=use_cache,
        cache=cache,
        max_rate_limit_wait_seconds=max_rate_limit_wait_seconds,
        clock_fn=clock_fn,
        rate_limit_query_fn=rate_limit_query_fn,
        log_fn=log_fn,
    )
