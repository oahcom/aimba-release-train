#!/usr/bin/env python3
"""Core rate-limit, backoff, validation, and git-clone retry helpers."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import inspect
import json
import math
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Sequence

_helper_mod = sys.modules.setdefault("gh_transient_retry_helpers", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.gh_transient_retry_helpers") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.gh_transient_retry_helpers"] = _helper_mod
    if not hasattr(_scripts_ci_pkg, "gh_transient_retry_helpers"):
        _scripts_ci_pkg.gh_transient_retry_helpers = sys.modules["scripts.ci.gh_transient_retry_helpers"]

_DEFAULT_RESET_BUFFER_FALLBACK = 2.0

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--filter",
    "--jobs", "-j", "--reference", "--reference-if-able", "--separate-git-dir",
    "--template", "-u", "--upload-pack",
})


class RateLimitExceededError(RuntimeError):
    """Structured error raised when GitHub API rate-limit wait exceeds safe budget."""

    def __init__(
        self,
        message: str,
        *,
        resource: str = "unknown",
        remaining: int | None = None,
        reset_epoch: int | None = None,
        wait_seconds: float | None = None,
        max_wait_seconds: float | None = None,
        is_secondary: bool = False,
    ) -> None:
        super().__init__(message)
        self.resource = resource
        self.remaining = remaining
        self.reset_epoch = reset_epoch
        self.wait_seconds = wait_seconds
        self.max_wait_seconds = max_wait_seconds
        self.is_secondary = is_secondary


@dataclass(frozen=True)
class _RateLimitRetryContext:
    """Typed context for rate-limit retry handling inside run_with_transient_retry."""

    max_wait_seconds: float
    secondary_backoff_seconds: float
    jitter_ratio: float
    reset_buffer_seconds: float
    max_transient_backoff_seconds: float
    clock_fn: Callable[[], float]
    rand_fn: Callable[[], float]
    sleep_fn: Callable[[float], None]
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None
    emit_fn: Callable[[str], None]
    parse_info_fn: Callable[..., Dict[str, Any]]
    extract_reset_fn: Callable[..., tuple[str, int | None, int | None, float | None]]


def _env_float(name: str, default: float) -> float:
    try:
        v = float(os.environ.get(name, "").strip())
        return v if math.isfinite(v) and v >= 0.0 else default
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        v = int(os.environ.get(name, "").strip())
        return v if v >= 0 else default
    except ValueError:
        return default


def _finite_non_negative(val: Any, default: float) -> float:
    try:
        v = -1.0 if isinstance(val, bool) else float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return v if math.isfinite(v) and v >= 0.0 else default


def _parse_unsigned_int_token(raw: str) -> int | None:
    return int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 20 else None


def _require_non_negative_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return val


def _require_finite_non_negative_float(val: Any, name: str) -> float:
    msg = f"{name} must be a finite non-negative number"
    try:
        v = float(val) if not isinstance(val, bool) and isinstance(val, (int, float)) else -1.0
    except OverflowError as exc:
        raise ValueError(msg) from exc
    if not math.isfinite(v) or v < 0.0:
        raise ValueError(msg)
    return v


def _safe_float(fn: Callable[[], Any]) -> float | None:
    try:
        raw = fn()
        v = None if isinstance(raw, bool) else float(raw)
    except Exception:
        return None
    return v if v is not None and math.isfinite(v) else None


def _safe_now(fn: Callable[[], float]) -> float:
    v = _safe_float(fn)
    return time.time() if v is None else v


def _safe_unit_rand(fn: Callable[[], float]) -> float:
    v = _safe_float(fn)
    return 0.0 if v is None else max(0.0, min(1.0, v))


def _compute_backoff_delay(
    base_s: float,
    attempt: int,
    jit: float,
    rand_fn: Callable[[], float],
    *,
    cap_seconds: float,
) -> float:
    if base_s <= 0.0:
        return 0.0
    attempt = 0 if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0 else attempt
    if attempt >= 64:
        return cap_seconds
    try:
        b = base_s * (2 ** attempt)
        d = b + (b * jit * _safe_unit_rand(rand_fn) if jit > 0 else 0.0)
    except OverflowError:
        return cap_seconds
    return min(d, cap_seconds) if math.isfinite(d) else cap_seconds


def _format_reset_utc(ep: int | None) -> str:
    if ep is None or isinstance(ep, bool) or ep <= 0:
        return "unknown"
    try:
        return datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "epoch:overflow" if isinstance(ep, int) and ep.bit_length() > 64 else f"epoch:{ep}"


def _default_log(msg: str) -> None:
    print(msg, file=sys.stderr)


def _parse_retry_after_date(raw: str, now: float, buf: float) -> tuple[int | None, float | None]:
    try:
        dt = parsedate_to_datetime(raw)
        ts = (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt).timestamp()
    except Exception:
        return None, None
    return (int(ts), max(0.0, int(ts) - now) + buf) if math.isfinite(ts) else (None, None)


def _parse_reset_from_msg(
    pat: Any, msg: str, now: float, buf: float,
) -> tuple[int | None, float | None]:
    m = pat.search(msg)
    pr = _parse_unsigned_int_token(m.group(1)) if m else None
    if pr is None:
        return None, None
    try:
        return pr, max(0.0, pr - now) + buf
    except OverflowError:
        return None, None


def _extract_reset_from_rate_limit_payload(
    payload: Any,
    *,
    preferred_resource: str,
    clock_fn: Callable[[], float],
    reset_buffer_seconds: float,
) -> tuple[str, int | None, int | None, float | None]:
    if not isinstance(payload, dict):
        return preferred_resource, None, None, None
    resources = payload.get("resources")
    if not isinstance(resources, dict):
        return preferred_resource, None, None, None
    reset_buf = _finite_non_negative(reset_buffer_seconds, _DEFAULT_RESET_BUFFER_FALLBACK)
    order = [preferred_resource, "graphql" if preferred_resource == "core" else "core"]
    for name in order:
        bucket = resources.get(name)
        if not isinstance(bucket, dict):
            continue
        remaining = bucket.get("remaining")
        if not (isinstance(remaining, int) and not isinstance(remaining, bool) and remaining == 0):
            continue
        reset = bucket.get("reset")
        if isinstance(reset, int) and not isinstance(reset, bool) and reset > 0:
            wait = max(0.0, reset - _safe_now(clock_fn)) + reset_buf
            return name, remaining, reset, wait
        return name, remaining, None, None
    return preferred_resource, None, None, None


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


def _raise_rl(
    msg: str,
    info: Dict[str, Any],
    ws: float | None,
    mw: float,
    exc: BaseException,
    emit: Callable[[str], None] | None = None,
    sec: bool | None = None,
    rst: Any = ...,
) -> None:
    if emit is not None:
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
    raise RateLimitExceededError(
        msg,
        resource=info["resource"],
        remaining=info["remaining"],
        reset_epoch=info["reset_epoch"] if rst is ... else rst,
        wait_seconds=ws,
        max_wait_seconds=mw,
        is_secondary=info["is_secondary"] if sec is None else sec,
    ) from exc


def _resolve_rate_limit_info(exc: BaseException, ctx: _RateLimitRetryContext) -> Dict[str, Any]:
    info = ctx.parse_info_fn(
        exc,
        clock_fn=ctx.clock_fn,
        reset_buffer_seconds=ctx.reset_buffer_seconds,
    )
    if info["wait_seconds"] is None and info["is_primary"] and ctx.rate_limit_query_fn is not None:
        try:
            res, rem, rst, wait = ctx.extract_reset_fn(
                ctx.rate_limit_query_fn(),
                preferred_resource=info["resource"],
                clock_fn=ctx.clock_fn,
                reset_buffer_seconds=ctx.reset_buffer_seconds,
            )
            return {**info, "resource": res, "remaining": rem, "reset_epoch": rst, "wait_seconds": wait}
        except Exception:
            return info
    return info


def _wait_or_fail_known_reset(
    exc: BaseException,
    *,
    info: Dict[str, Any],
    wait_seconds: float,
    total_wait_seconds: float,
    attempt: int,
    attempts: int,
    reset_utc: str,
    attempt_tag: str,
    ctx: _RateLimitRetryContext,
) -> float:
    resource = info["resource"]
    remaining = info["remaining"]
    max_wait = ctx.max_wait_seconds
    if total_wait_seconds + wait_seconds > max_wait:
        _raise_rl(
            f"GitHub API rate limit exceeded ({resource}, remaining={remaining}); "
            f"reset={reset_utc} wait={wait_seconds:.1f}s "
            f"(cumulative={total_wait_seconds + wait_seconds:.1f}s) > max_wait={max_wait:.1f}s: {exc}",
            info, total_wait_seconds + wait_seconds, max_wait, exc, ctx.emit_fn,
        )
    if attempt + 1 >= attempts:
        _raise_rl(
            f"GitHub API rate limit persisted after {attempts} attempts ({resource}, reset={reset_utc}): {exc}",
            info, wait_seconds, max_wait, exc,
        )
    total_wait_seconds += wait_seconds
    ctx.emit_fn(
        f"[rate-limit] {resource} limited (remaining={remaining}); waiting {wait_seconds:.1f}s "
        f"(total_wait={total_wait_seconds:.1f}s/{max_wait:.1f}s) until reset={reset_utc} ({attempt_tag}"
    )
    ctx.sleep_fn(wait_seconds)
    return total_wait_seconds


def _handle_rate_limit_error(
    exc: BaseException,
    *,
    attempt: int,
    attempts: int,
    total_wait_seconds: float,
    ctx: _RateLimitRetryContext,
) -> float:
    if isinstance(exc, RateLimitExceededError):
        raise exc
    info = _resolve_rate_limit_info(exc, ctx)
    wait_seconds = info["wait_seconds"]
    resource = info["resource"]
    remaining = info["remaining"]
    reset_utc = _format_reset_utc(info["reset_epoch"])
    max_wait = ctx.max_wait_seconds
    attempt_tag = f"attempt={attempt + 1}/{attempts}, decision=wait)"

    if wait_seconds is not None:
        return _wait_or_fail_known_reset(
            exc,
            info=info,
            wait_seconds=wait_seconds,
            total_wait_seconds=total_wait_seconds,
            attempt=attempt,
            attempts=attempts,
            reset_utc=reset_utc,
            attempt_tag=attempt_tag,
            ctx=ctx,
        )
    if info["is_primary"]:
        _raise_rl(
            f"GitHub API primary rate limit exhausted ({resource}, remaining={remaining}, reset=unknown); "
            f"failing fast instead of blind short retry: {exc}",
            info, None, max_wait, exc, ctx.emit_fn, False, None,
        )
    if attempt + 1 >= attempts:
        raise exc
    delay = _compute_backoff_delay(
        ctx.secondary_backoff_seconds,
        attempt,
        ctx.jitter_ratio,
        ctx.rand_fn,
        cap_seconds=max(max_wait + 1.0, ctx.max_transient_backoff_seconds),
    )
    if total_wait_seconds + delay > max_wait:
        _raise_rl(
            f"GitHub API secondary rate limit backoff {delay:.1f}s "
            f"(cumulative={total_wait_seconds + delay:.1f}s) > max_wait={max_wait:.1f}s: {exc}",
            info, total_wait_seconds + delay, max_wait, exc, sec=True,
        )
    total_wait_seconds += delay
    ctx.emit_fn(
        f"[rate-limit] secondary rate limit ({resource}); backing off {delay:.1f}s "
        f"(total_wait={total_wait_seconds:.1f}s/{max_wait:.1f}s, {attempt_tag}"
    )
    ctx.sleep_fn(delay)
    return total_wait_seconds


def _find_clone_dest_index(args: Any) -> int | None:
    pos: list[int] = []
    skip = False
    for i in range(1, len(args)):
        a = args[i]
        if skip:
            skip = False
            continue
        if a == "--":
            pos.extend(range(i + 1, len(args)))
            break
        if a.startswith("-"):
            skip = "=" not in a and a in _CLONE_FLAGS_WITH_VALUE
            continue
        pos.append(i)
    return pos[-1] if len(pos) >= 2 else None


def _extract_clone_dest(args: Any) -> Path | None:
    i = _find_clone_dest_index(args)
    return Path(args[i]) if i is not None else None


def _invoke_clone(op: Callable[..., Any], args: Any) -> Any:
    return op(args) if len(inspect.signature(op).parameters) >= 1 else op()


def _resolve_run_with_transient_retry() -> Callable[..., Any]:
    gh = sys.modules.get("gh_transient_retry") or sys.modules.get("scripts.ci.gh_transient_retry")
    if gh is None:
        try:
            from . import gh_transient_retry as gh
        except ImportError:
            import gh_transient_retry as gh  # type: ignore[no-redef]
    return gh.run_with_transient_retry


def run_git_clone_with_retry(
    subargs: Any,
    operation: Callable[..., Any],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    retry_fn: Callable[..., Any] | None = None,
) -> Any:
    """Retry transient git clone failures in an exclusive staging dir and atomically replace dest."""
    i = _find_clone_dest_index(subargs)
    dest = Path(subargs[i]) if i is not None else None
    if dest is None or dest.is_symlink() or (dest.exists() and not (dest.is_dir() and not any(dest.iterdir()))) or not dest.parent.is_dir():
        return _invoke_clone(operation, subargs)

    def _attempt() -> Any:
        stg = Path(tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        args = list(subargs)
        args[i] = str(stg)
        try:
            res = _invoke_clone(operation, args)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            os.replace(stg, dest)
            return res
        finally:
            if stg.exists():
                shutil.rmtree(stg, ignore_errors=False)

    runner = retry_fn if retry_fn is not None else _resolve_run_with_transient_retry()
    return runner(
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
        "body": pull.get("body") or "",
        "statusCheckRollup": rollup,
        "comments": [{"body": comment.get("body") or ""} for comment in comments],
    }


def _flatten_commit_pulls_payload(payload: Any, *, commit_sha: str) -> list[Dict[str, Any]]:
    """Flatten single-page or --slurp paginated commit-pulls JSON strictly."""
    if not isinstance(payload, list):
        raise ValueError(f"Malformed commit-pulls response for {commit_sha}: expected list")
    if not payload:
        return []
    if all(isinstance(page, list) for page in payload):
        items = [entry for page in payload for entry in page]
        if any(not isinstance(entry, dict) for entry in items):
            raise ValueError(f"Malformed commit-pulls entry for {commit_sha}: expected object")
        return items
    if all(isinstance(entry, dict) for entry in payload):
        return list(payload)
    raise ValueError(f"Malformed commit-pulls response for {commit_sha}: mixed or invalid elements")


def _match_merged_pr_numbers(entries: list[Dict[str, Any]], target: str, sha: str) -> int | None:
    matched: set[int] = set()
    for pr in entries:
        ma, ms = pr.get("merged_at"), pr.get("merge_commit_sha")
        if not isinstance(ma, str) or not ma.strip() or not isinstance(ms, str) or ms.strip().lower() != target:
            continue
        n = pr.get("number")
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            raise ValueError(f"Invalid merged PR number for commit {sha}: {n!r}")
        matched.add(n)
    if len(matched) > 1:
        raise ValueError(f"Ambiguous merged PRs for commit {sha}: {sorted(matched)}")
    return next(iter(matched)) if matched else None
