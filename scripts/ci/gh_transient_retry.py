#!/usr/bin/env python3
"""Bounded transient-retry, unified GitHub rate-limit guard, and REST fallback helpers."""
from __future__ import annotations

import inspect, json, math, os, random, re, shutil, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, TypeVar

T = TypeVar("T")

DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS = 90.0
DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS = 1.0
DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS = 15.0
DEFAULT_TRANSIENT_BACKOFF_SECONDS = 0.5
DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS = 300.0
DEFAULT_TRANSIENT_JITTER_RATIO = 0.25
DEFAULT_MIN_CORE_REMAINING = 100
DEFAULT_MIN_GRAPHQL_REMAINING = 50

_TRANSIENT_PATTERNS = (
    re.compile(r"\bhttp\s*(?:502|503|504)\b", re.IGNORECASE),
    re.compile(r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b|\b503\s+service\s+unavailable\b|\b504\s+gateway\s+timeout\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.])", re.IGNORECASE),
    re.compile(r"\b(?:connection\s+reset(?:\s+by\s+peer)?|connection\s+refused|broken\s+pipe)\b", re.IGNORECASE),
    re.compile(r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b", re.IGNORECASE),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\s+(?:error|reset|closed)|remote\s+error:\s*tls:|bad\s+record\s+mac)\b", re.IGNORECASE),
)
_RATE_LIMIT_INDICATORS = re.compile(
    r"\b(?:http\s*429|429\s+too\s+many\s+requests|too\s+many\s+requests|"
    r"(?:api\s+)?rate[ -]?limit(?:ed|\s+(?:already\s+)?exceeded)|"
    r"secondary\s+rate[ -]?limit|abuse\s+detection|x-ratelimit-remaining\s*[:=]\s*0)\b",
    re.IGNORECASE,
)
_SECONDARY_RATE_LIMIT_RE = re.compile(r"\b(?:secondary\s+rate[ -]?limit|abuse\s+detection|http\s*429|429\s+too\s+many\s+requests|too\s+many\s+requests)\b", re.IGNORECASE)
_RETRY_AFTER_RE = re.compile(r"(?:^|[\r\n,;(\s])retry-after\s*[:=]\s*([^\r\n;)]+)", re.IGNORECASE)
_RATELIMIT_REMAINING_RE = re.compile(r"(?:^|[\r\n,;(\s])x-ratelimit-remaining\s*[:=]\s*(\d+)\b", re.IGNORECASE)
_RATELIMIT_RESET_RE = re.compile(r"(?:^|[\r\n,;(\s])x-ratelimit-reset\s*[:=]\s*(\d+)\b", re.IGNORECASE)
_RATELIMIT_RESOURCE_RE = re.compile(r"(?:^|[\r\n,;(\s])x-ratelimit-resource\s*[:=]\s*([A-Za-z0-9_-]+)\b", re.IGNORECASE)
_NON_TRANSIENT_CERT_ERROR = re.compile(r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b", re.IGNORECASE)
_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable)\b", re.IGNORECASE)
_NON_404_HTTP_STATUS = re.compile(r"\bhttp\s*(?!404\b)[45]\d{2}\b", re.IGNORECASE)
_NOT_FOUND_PATTERNS = (
    re.compile(r"\bhttp\s*404\b|\b404\s+not\s+found\b|\bnot\s+found\b", re.IGNORECASE),
)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--filter",
    "--jobs", "-j", "--reference", "--reference-if-able", "--separate-git-dir",
    "--template", "-u", "--upload-pack",
})
_COMMIT_PR_CACHE: Dict[Tuple[str, str], Optional[int]] = {}
_COMMIT_PR_CACHE_STATS: Dict[str, int] = {"hits": 0, "misses": 0}

class RateLimitExhaustedError(RuntimeError):
    """Structured error raised when GitHub API rate-limit wait exceeds safe budget."""

    def __init__(
        self, message: str, *, retry_after_seconds: Optional[float] = None,
        wait_seconds: Optional[float] = None, max_wait_seconds: Optional[float] = None,
        reset_epoch: Optional[int] = None, remaining: Optional[int] = None,
        resource: Optional[str] = None, is_secondary: bool = False,
    ) -> None:
        super().__init__(message)
        resolved = retry_after_seconds if retry_after_seconds is not None else wait_seconds
        self.retry_after_seconds = resolved
        self.wait_seconds = resolved
        self.max_wait_seconds = max_wait_seconds
        self.reset_epoch = reset_epoch
        self.remaining = remaining
        self.resource = resource
        self.is_secondary = is_secondary


RateLimitExceededError = RateLimitExhaustedError

def _parse_non_negative_float(value: Any, default: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return parsed if math.isfinite(parsed) and parsed >= 0.0 else default

def _parse_non_negative_int(value: Any, default: Optional[int] = None) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value if value >= 0 else default

def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    return _parse_non_negative_float(raw, default) if raw else default

def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
        return parsed if parsed >= 0 else default
    except ValueError:
        return default

def _format_reset_utc(reset_epoch: Optional[int]) -> str:
    if reset_epoch is None or reset_epoch <= 0:
        return "unknown"
    try:
        return datetime.fromtimestamp(reset_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return f"epoch:{reset_epoch}"

def clear_commit_pr_cache() -> None:
    """Clear process-local (repo, commit_sha) -> PR number cache and stats."""
    _COMMIT_PR_CACHE.clear()
    _COMMIT_PR_CACHE_STATS["hits"] = 0
    _COMMIT_PR_CACHE_STATS["misses"] = 0

def get_commit_pr_cache_stats() -> Dict[str, int]:
    """Return hit/miss/size counters for the commit SHA -> PR cache."""
    return {"hits": _COMMIT_PR_CACHE_STATS["hits"], "misses": _COMMIT_PR_CACHE_STATS["misses"], "size": len(_COMMIT_PR_CACHE)}

def is_rate_limit_error(exc: BaseException) -> bool:
    """Return True when exc represents a GitHub 403/429 primary or secondary rate-limit error."""
    if isinstance(exc, RateLimitExhaustedError):
        return True
    msg = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(msg) or _NON_TRANSIENT_AUTH_OR_VALIDATION.search(msg):
        return False
    return bool(_RATE_LIMIT_INDICATORS.search(msg))

def is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network, gateway, or GitHub rate-limit failures."""
    if isinstance(exc, RateLimitExhaustedError):
        return False
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    msg = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(msg) or _NON_TRANSIENT_AUTH_OR_VALIDATION.search(msg):
        return False
    if re.search(r"\bhttp\s*403\b", msg, re.IGNORECASE):
        return bool(_RATE_LIMIT_INDICATORS.search(msg))
    return bool(_RATE_LIMIT_INDICATORS.search(msg)) or any(pat.search(msg) for pat in _TRANSIENT_PATTERNS)

def is_not_found_error(message: str) -> bool:
    """Return True only when an error string indicates 404/Not Found without other HTTP/transient errors."""
    text = (message or "").strip()
    if not text or _NON_404_HTTP_STATUS.search(text) or is_transient_error(RuntimeError(text)):
        return False
    return any(pat.search(text) for pat in _NOT_FOUND_PATTERNS)

def parse_rate_limit_hints(message: str, *, now_epoch: Optional[float] = None) -> Dict[str, Any]:
    """Parse Retry-After and X-RateLimit-* hints from an error message or header dump."""
    text = str(message or "")
    now = _parse_non_negative_float(time.time() if now_epoch is None else now_epoch, time.time())
    retry_after: Optional[float] = None
    m_retry = _RETRY_AFTER_RE.search(text)
    if m_retry:
        raw = m_retry.group(1).strip()
        m_num = re.match(r"^(\d+(?:\.\d+)?)\b", raw)
        if m_num:
            retry_after = _parse_non_negative_float(m_num.group(1), 0.0)
        else:
            try:
                dt = parsedate_to_datetime(raw)
                if dt is not None:
                    dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
                    retry_after = max(0.0, dt.timestamp() - now)
            except (TypeError, ValueError, OverflowError):
                retry_after = None
    m_rem, m_rst, m_res = _RATELIMIT_REMAINING_RE.search(text), _RATELIMIT_RESET_RE.search(text), _RATELIMIT_RESOURCE_RE.search(text)
    return {
        "retry_after_seconds": retry_after,
        "remaining": int(m_rem.group(1)) if m_rem else None,
        "reset_epoch": int(m_rst.group(1)) if m_rst else None,
        "resource": m_res.group(1).strip().lower() if m_res else None,
        "is_secondary": bool(_SECONDARY_RATE_LIMIT_RE.search(text)),
    }


parse_rate_limit_info = parse_rate_limit_hints

def _extract_bucket(payload: Any, resource: str) -> Optional[Dict[str, Any]]:
    if not isinstance(payload, Mapping):
        return None
    resources = payload.get("resources")
    bucket = resources.get(resource) if isinstance(resources, Mapping) else payload
    if not isinstance(bucket, Mapping):
        return None
    remaining = _parse_non_negative_int(bucket.get("remaining"))
    reset_epoch = _parse_non_negative_int(bucket.get("reset_epoch", bucket.get("reset")))
    if remaining is None or reset_epoch is None:
        return None
    return {"resource": resource, "remaining": remaining, "reset_epoch": reset_epoch, "limit": _parse_non_negative_int(bucket.get("limit"))}

def probe_github_rate_limit(run_fn: Callable[[Sequence[str]], str], *, resource: str = "core") -> Optional[Dict[str, Any]]:
    """Query the free GitHub /rate_limit endpoint (0 quota cost) for remaining/reset."""
    try:
        return _extract_bucket(json.loads(run_fn(["gh", "api", "rate_limit"])), resource)
    except Exception:
        return None

def _enforce_budget_wait(
    snap: Dict[str, Any], threshold: int, *, now: float, max_wait: float,
    buffer_s: float, sleep_fn: Callable[[float], None], log_fn: Optional[Callable[[str], None]] = None,
) -> None:
    wait = max(0.0, float(snap["reset_epoch"]) - now) + max(0.0, buffer_s)
    if wait > max_wait:
        raise RateLimitExhaustedError(
            f"GitHub {snap['resource']} rate-limit budget too low (remaining={snap['remaining']} < {threshold}); "
            f"reset at {_format_reset_utc(snap['reset_epoch'])} in {wait:.1f}s exceeds max_wait_seconds={max_wait:.1f}s",
            retry_after_seconds=wait, max_wait_seconds=max_wait,
            reset_epoch=snap["reset_epoch"], remaining=snap["remaining"], resource=snap["resource"], is_secondary=False,
        )
    if wait > 0:
        if log_fn:
            log_fn(f"[gh-rate-limit] {snap['resource']} remaining={snap['remaining']} < {threshold}; waiting {wait:.1f}s")
        sleep_fn(wait)

def check_rate_limit_budget(
    run_fn: Callable[[Sequence[str]], str], *, resource: str = "core",
    min_remaining: int = DEFAULT_MIN_CORE_REMAINING, max_wait_seconds: float = DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep, now_fn: Callable[[], float] = time.time,
) -> Optional[Dict[str, Any]]:
    """Guard a single GitHub API resource bucket against exhausted quota."""
    if min_remaining < 0:
        raise ValueError("min_remaining must be >= 0")
    snap = probe_github_rate_limit(run_fn, resource=resource)
    if snap is not None and snap["remaining"] < min_remaining:
        now = _parse_non_negative_float(now_fn(), time.time())
        _enforce_budget_wait(snap, min_remaining, now=now, max_wait=max_wait_seconds, buffer_s=reset_buffer_seconds, sleep_fn=sleep_fn)
        snap = probe_github_rate_limit(run_fn, resource=resource)
        if snap is None or snap["remaining"] < min_remaining:
            rem = snap["remaining"] if snap is not None else None
            raise RateLimitExhaustedError(
                f"GitHub {resource} rate-limit budget did not recover after wait (remaining={rem} < {min_remaining})",
                remaining=rem, resource=resource, is_secondary=False,
            )
    return snap

def check_github_rate_limit_budget(
    run_fn: Callable[[Sequence[str]], str], *, min_core_remaining: Optional[int] = None,
    min_graphql_remaining: Optional[int] = None, max_wait_seconds: Optional[float] = None,
    reset_buffer_seconds: Optional[float] = None, sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time, log_fn: Optional[Callable[[str], None]] = None,
) -> Dict[str, Dict[str, Any]]:
    """Fail-closed preflight check on both core and graphql GitHub rate-limit budgets (0 quota cost)."""
    min_core = _env_int("AIMBA_GH_MIN_CORE_REMAINING", DEFAULT_MIN_CORE_REMAINING) if min_core_remaining is None else min_core_remaining
    min_gql = _env_int("AIMBA_GH_MIN_GRAPHQL_REMAINING", DEFAULT_MIN_GRAPHQL_REMAINING) if min_graphql_remaining is None else min_graphql_remaining
    cap = _env_float("AIMBA_GH_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS) if max_wait_seconds is None else max_wait_seconds
    buf = _env_float("AIMBA_GH_RATE_LIMIT_RESET_BUFFER_SECONDS", DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS) if reset_buffer_seconds is None else reset_buffer_seconds
    logger = log_fn or (lambda msg: print(msg, file=sys.stderr))

    def _fetch_required_buckets() -> Dict[str, Dict[str, Any]]:
        raw = run_with_transient_retry(lambda: run_fn(["gh", "api", "rate_limit"]), attempts=2, sleep_fn=sleep_fn, clock_fn=clock_fn)
        payload = json.loads(raw)
        snaps: Dict[str, Dict[str, Any]] = {}
        for res_name in ("core", "graphql"):
            snap = _extract_bucket(payload, res_name)
            if snap is None:
                raise ValueError(f"Malformed /rate_limit response: missing {res_name} bucket")
            snaps[res_name] = snap
        return snaps

    snapshots = _fetch_required_buckets()
    worst: Optional[Tuple[float, Dict[str, Any], int]] = None
    now = _parse_non_negative_float(clock_fn(), time.time())
    for res_name, threshold in (("core", min_core), ("graphql", min_gql)):
        snap = snapshots[res_name]
        if snap["remaining"] < threshold:
            wait = max(0.0, float(snap["reset_epoch"]) - now) + max(0.0, buf)
            if worst is None or wait > worst[0]:
                worst = (wait, snap, threshold)
    if worst is not None:
        _enforce_budget_wait(worst[1], worst[2], now=now, max_wait=cap, buffer_s=buf, sleep_fn=sleep_fn, log_fn=logger)
        snapshots = _fetch_required_buckets()
        for res_name, threshold in (("core", min_core), ("graphql", min_gql)):
            if snapshots[res_name]["remaining"] < threshold:
                raise RateLimitExhaustedError(
                    f"GitHub {res_name} rate-limit budget remained low after wait (remaining={snapshots[res_name]['remaining']} < {threshold})",
                    reset_epoch=snapshots[res_name]["reset_epoch"], remaining=snapshots[res_name]["remaining"], resource=res_name, is_secondary=False,
                )
    return snapshots

def _compute_backoff_delay(
    base_seconds: float, attempt: int, jitter_ratio: float, rand_fn: Callable[[], float],
    *, cap_seconds: float = DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
) -> float:
    if base_seconds <= 0.0:
        return 0.0
    base_delay = min(base_seconds * (2 ** min(max(attempt, 0), 30)), cap_seconds)
    rand_val = max(0.0, min(1.0, _parse_non_negative_float(rand_fn(), 0.0)))
    jitter = base_delay * jitter_ratio * rand_val if jitter_ratio > 0.0 else 0.0
    return min(base_delay + jitter, cap_seconds)

def _resolve_rate_limit_wait(
    exc: BaseException, attempt: int, *, now_epoch: float, jitter_ratio: float,
    rand_fn: Callable[[], float], secondary_backoff: float, reset_buffer: float,
    probe_fn: Optional[Callable[[], Any]],
) -> Tuple[Optional[float], Dict[str, Any]]:
    hints = parse_rate_limit_hints(str(exc), now_epoch=now_epoch)
    retry_after, reset_epoch = hints["retry_after_seconds"], hints["reset_epoch"]
    remaining, resource, is_secondary = hints["remaining"], hints["resource"], bool(hints["is_secondary"])
    if not is_secondary and retry_after is None and reset_epoch is None and probe_fn is not None:
        try:
            probed = probe_fn()
        except Exception:
            probed = None
        if isinstance(probed, Mapping):
            target = _extract_bucket(probed, resource or "core") or _extract_bucket(probed, "graphql")
            if target is not None:
                remaining, reset_epoch, resource = target["remaining"], target["reset_epoch"], target["resource"]
    required_wait: Optional[float] = None
    if retry_after is not None:
        required_wait = retry_after
    elif reset_epoch is not None and (remaining is None or remaining <= 0):
        required_wait = max(0.0, float(reset_epoch) - now_epoch) + reset_buffer
    elif is_secondary and secondary_backoff > 0.0:
        required_wait = _compute_backoff_delay(secondary_backoff, attempt, jitter_ratio, rand_fn)
    return required_wait, {"reset_epoch": reset_epoch, "remaining": remaining, "resource": resource, "is_secondary": is_secondary}

def run_with_transient_retry(
    operation: Callable[[], T], *, attempts: int = 3,
    backoff_seconds: float = DEFAULT_TRANSIENT_BACKOFF_SECONDS, jitter_ratio: float = DEFAULT_TRANSIENT_JITTER_RATIO,
    sleep_fn: Optional[Callable[[float], None]] = None, rand_fn: Optional[Callable[[], float]] = None,
    rate_limit_max_wait_seconds: float = DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
    secondary_rate_limit_backoff_seconds: float = DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    rate_limit_probe: Optional[Callable[[], Any]] = None, rate_limit_query_fn: Optional[Callable[[], Any]] = None,
    now_fn: Optional[Callable[[], float]] = None, clock_fn: Optional[Callable[[], float]] = None,
) -> T:
    """Execute operation with bounded exponential backoff + jitter and reset-aware rate-limit guard."""
    if attempts < 1 or rate_limit_max_wait_seconds < 0 or secondary_rate_limit_backoff_seconds < 0:
        raise ValueError("attempts must be >= 1 and wait/backoff bounds must be >= 0")
    safe_backoff = _parse_non_negative_float(backoff_seconds, DEFAULT_TRANSIENT_BACKOFF_SECONDS)
    safe_jitter = _parse_non_negative_float(jitter_ratio, DEFAULT_TRANSIENT_JITTER_RATIO)
    safe_buffer = _parse_non_negative_float(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    sleep_cb, rand_cb = sleep_fn or time.sleep, rand_fn or random.random
    clock, probe, cumulative_rl_wait = clock_fn or now_fn or time.time, rate_limit_probe or rate_limit_query_fn, 0.0

    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if isinstance(exc, RateLimitExhaustedError) or not is_transient_error(exc):
                raise
            delay = _compute_backoff_delay(safe_backoff, attempt, safe_jitter, rand_cb)
            if is_rate_limit_error(exc):
                now_epoch = _parse_non_negative_float(clock(), time.time())
                req_wait, meta = _resolve_rate_limit_wait(
                    exc, attempt, now_epoch=now_epoch, jitter_ratio=safe_jitter, rand_fn=rand_cb,
                    secondary_backoff=secondary_rate_limit_backoff_seconds, reset_buffer=safe_buffer, probe_fn=probe,
                )
                if req_wait is None and not meta.get("is_secondary") and probe is None:
                    raise RateLimitExhaustedError(
                        f"GitHub API primary rate limit exhausted without a safe reset time: {exc}",
                        max_wait_seconds=rate_limit_max_wait_seconds, **meta,
                    ) from exc
                eff_wait = max(delay, req_wait) if req_wait is not None else delay
                if req_wait is not None and (cumulative_rl_wait + req_wait) > rate_limit_max_wait_seconds:
                    raise RateLimitExhaustedError(
                        f"GitHub API rate limit wait ({cumulative_rl_wait + req_wait:.1f}s) exceeds cap ({rate_limit_max_wait_seconds:.1f}s): {exc}",
                        retry_after_seconds=req_wait, max_wait_seconds=rate_limit_max_wait_seconds, **meta,
                    ) from exc
                if attempt + 1 >= attempts:
                    raise RateLimitExhaustedError(
                        f"GitHub API rate limit persisted after {attempts} attempt(s): {exc}",
                        retry_after_seconds=req_wait, max_wait_seconds=rate_limit_max_wait_seconds, **meta,
                    ) from exc
                if (cumulative_rl_wait + eff_wait) > rate_limit_max_wait_seconds:
                    raise RateLimitExhaustedError(
                        f"GitHub API cumulative rate-limit wait ({cumulative_rl_wait + eff_wait:.1f}s) exceeds cap ({rate_limit_max_wait_seconds:.1f}s): {exc}",
                        retry_after_seconds=eff_wait, max_wait_seconds=rate_limit_max_wait_seconds, **meta,
                    ) from exc
                cumulative_rl_wait += eff_wait
                sleep_cb(eff_wait)
                continue
            if attempt + 1 >= attempts:
                raise
            sleep_cb(delay)
    raise AssertionError("unreachable retry loop")

def _find_clone_dest_index(subargs: Sequence[str]) -> int | None:
    positional: list[int] = []
    skip_next = False
    for idx in range(1, len(subargs)):
        arg = subargs[idx]
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            positional.extend(range(idx + 1, len(subargs)))
            break
        if arg in _CLONE_FLAGS_WITH_VALUE:
            skip_next = True
            continue
        if not arg.startswith("-"):
            positional.append(idx)
    return positional[1] if len(positional) >= 2 else None

def _invoke_clone(operation: Callable[..., T], subargs: Sequence[str]) -> T:
    try:
        parameters = inspect.signature(operation).parameters.values()
    except (TypeError, ValueError):
        return operation(subargs)
    accepts_positional = any(
        parameter.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD,
                           inspect.Parameter.VAR_POSITIONAL)
        for parameter in parameters
    )
    return operation(subargs) if accepts_positional else operation()

def run_git_clone_with_retry(
    subargs: Sequence[str], operation: Callable[..., T], *, attempts: int = 3,
    backoff_seconds: float = 0.5, jitter_ratio: float = 0.25, sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Retry transient git clone failures in an exclusive staging dir and atomically replace dest."""
    dest_idx = _find_clone_dest_index(subargs)
    if dest_idx is None:
        return _invoke_clone(operation, subargs)
    dest = Path(subargs[dest_idx])
    if dest.is_symlink() or not dest.parent.is_dir():
        return _invoke_clone(operation, subargs)
    if dest.exists() and not (dest.is_dir() and not any(dest.iterdir())):
        return _invoke_clone(operation, subargs)

    def _attempt() -> T:
        staging_dir = Path(tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        staged = list(subargs)
        staged[dest_idx] = str(staging_dir)
        try:
            result = _invoke_clone(operation, staged)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            os.replace(staging_dir, dest)
            return result
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=False)

    return run_with_transient_retry(_attempt, attempts=attempts, backoff_seconds=backoff_seconds, jitter_ratio=jitter_ratio, sleep_fn=sleep_fn)

def _collect_paginated_items(payload: Any, key: str, *, label: str) -> list[Any]:
    pages = [payload] if isinstance(payload, dict) else payload if isinstance(payload, list) else None
    if pages is None:
        raise ValueError(f"Malformed REST {label} response")
    items: list[Any] = []
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get(key, []), list):
            raise ValueError(f"Malformed REST {label} page")
        items.extend(page.get(key, []))
    return items

def enrich_pr_via_rest(repo: str, pr_number: int, run_fn: Callable[[Sequence[str]], str]) -> Dict[str, Any]:
    """Fetch PR enrichment through single-attempt REST calls after transient GraphQL failure."""
    pull = json.loads(run_fn(["gh", "api", f"repos/{repo}/pulls/{pr_number}"]))
    head_sha = str(((pull.get("head") or {}).get("sha")) or "").strip()
    if not head_sha:
        raise ValueError(f"REST PR response for #{pr_number} has no head SHA")
    check_runs = _collect_paginated_items(
        json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"])),
        "check_runs", label=f"check-runs for #{pr_number}",
    )
    statuses = _collect_paginated_items(
        json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/status?per_page=100"])),
        "statuses", label=f"status for #{pr_number}",
    )
    pages = json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_number}/comments?per_page=100"]))
    if not isinstance(pages, list):
        raise ValueError(f"Malformed REST comments response for PR #{pr_number}")
    rollup = [{"name": c.get("name"), "conclusion": c.get("conclusion"), "state": c.get("status")} for c in check_runs]
    rollup.extend({"context": s.get("context"), "state": s.get("state")} for s in statuses)
    comments = [c for page in pages for c in (page if isinstance(page, list) else [page])]
    return {"headRefOid": head_sha, "statusCheckRollup": rollup, "comments": [{"body": c.get("body") or ""} for c in comments]}

def enrich_pr_with_rest_fallback(graphql_fn: Callable[[], str], rest_fallback_fn: Callable[[], Dict[str, Any]]) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on non-amplifying transient errors."""
    try:
        return json.loads(graphql_fn())
    except Exception as original_exc:
        allow_rest = is_transient_error(original_exc) or (
            isinstance(original_exc, RateLimitExhaustedError)
            and original_exc.resource != "core"
            and not original_exc.is_secondary
        )
        if not allow_rest:
            raise
        try:
            return rest_fallback_fn()
        except Exception:
            raise original_exc

def _flatten_commit_pulls_payload(payload: Any, *, commit_sha: str) -> list[Dict[str, Any]]:
    if not isinstance(payload, list):
        raise ValueError(f"Malformed commit-pulls response for {commit_sha}: expected list")
    if not payload:
        return []
    if all(isinstance(page, list) for page in payload):
        items = [entry for page in payload for entry in page]
        if not all(isinstance(entry, dict) for entry in items):
            raise ValueError(f"Malformed commit-pulls entry for {commit_sha}: expected object")
        return items
    if all(isinstance(entry, dict) for entry in payload):
        return list(payload)
    raise ValueError(f"Malformed commit-pulls response for {commit_sha}: mixed or invalid elements")

def resolve_pr_number_by_commit_sha(
    repo: str, commit_sha: str, run_fn: Callable[[Sequence[str]], str], *, attempts: int = 3,
    backoff_seconds: float = 0.5, jitter_ratio: float = 0.25, sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random, use_cache: bool = True,
    cache: Optional[Dict[Tuple[str, str], Optional[int]]] = None,
    max_rate_limit_wait_seconds: Optional[float] = None, clock_fn: Callable[[], float] = time.time,
    rate_limit_query_fn: Optional[Callable[[], Any]] = None, log_fn: Optional[Callable[[str], None]] = None,
) -> Optional[int]:
    """Resolve the unique merged PR for a commit SHA, caching valid hits and misses."""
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

    cmd = ["gh", "api", "--paginate", "--slurp", f"repos/{repo_clean}/commits/{sha_clean}/pulls?per_page=100"]
    retry_kwargs: Dict[str, Any] = {
        "attempts": attempts, "backoff_seconds": backoff_seconds, "jitter_ratio": jitter_ratio,
        "sleep_fn": sleep_fn, "rand_fn": rand_fn, "clock_fn": clock_fn,
        "rate_limit_query_fn": rate_limit_query_fn, "reset_buffer_seconds": 2.0,
    }
    if max_rate_limit_wait_seconds is not None:
        retry_kwargs["rate_limit_max_wait_seconds"] = max_rate_limit_wait_seconds
    raw = run_with_transient_retry(lambda: run_fn(cmd), **retry_kwargs)
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed commit-pulls JSON for {sha_clean}: {exc}") from exc

    matched_numbers: set[int] = set()
    for pr in _flatten_commit_pulls_payload(payload, commit_sha=sha_clean):
        merged_at, merge_commit_sha = pr.get("merged_at"), pr.get("merge_commit_sha")
        if not (isinstance(merged_at, str) and merged_at.strip() and isinstance(merge_commit_sha, str) and merge_commit_sha.strip().lower() == target_sha):
            continue
        number = pr.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            raise ValueError(f"Invalid merged PR number for commit {sha_clean}: {number!r}")
        matched_numbers.add(number)

    if len(matched_numbers) > 1:
        raise ValueError(f"Ambiguous merged PRs for commit {sha_clean}: {sorted(matched_numbers)}")
    resolved = next(iter(matched_numbers)) if matched_numbers else None
    if active_cache is not None:
        active_cache[cache_key] = resolved
        if cache is None:
            _COMMIT_PR_CACHE_STATS["misses"] += 1
    return resolved
