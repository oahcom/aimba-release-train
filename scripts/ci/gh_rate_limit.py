"""Rate-limit error classification, header parsing, and numeric/backoff helpers (Issue #10 Stage 4B)."""
from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Dict

_mod = sys.modules.setdefault("gh_rate_limit", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.gh_rate_limit") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.gh_rate_limit"] = _mod
    if not hasattr(_scripts_ci_pkg, "gh_rate_limit"):
        _scripts_ci_pkg.gh_rate_limit = sys.modules["scripts.ci.gh_rate_limit"]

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
    re.compile(
        r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\b|remote\s+error:\s*tls:|bad\s+record\s+mac|could\s+not\s+resolve\s+host)\b",
        re.IGNORECASE,
    ),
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


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
        return val if math.isfinite(val) and val >= 0.0 else default
    except ValueError:
        return default


def _finite_non_negative(value: float, default: float) -> float:
    if isinstance(value, bool):
        return default
    try:
        val = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return val if math.isfinite(val) and val >= 0.0 else default


def _parse_unsigned_int_token(raw: str) -> int | None:
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 20):
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _require_non_negative_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return value


def _require_finite_non_negative_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite non-negative number")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite non-negative number") from exc
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number")
    return val


def _safe_now(clock_fn: Callable[[], float]) -> float:
    try:
        raw = clock_fn()
        if isinstance(raw, bool):
            return time.time()
        now = float(raw)
    except Exception:
        return time.time()
    return now if math.isfinite(now) else time.time()


def _safe_unit_rand(rand_fn: Callable[[], float]) -> float:
    try:
        raw = rand_fn()
        if isinstance(raw, bool):
            return 0.0
        val = float(raw)
    except Exception:
        return 0.0
    return max(0.0, min(1.0, val)) if math.isfinite(val) else 0.0


def _compute_backoff_delay(
    base_seconds: float,
    attempt: int,
    jitter_ratio: float,
    rand_fn: Callable[[], float],
    *,
    cap_seconds: float,
) -> float:
    if base_seconds <= 0.0:
        return 0.0
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0:
        attempt = 0
    elif attempt >= 64:
        return cap_seconds
    try:
        base_delay = base_seconds * (2 ** attempt)
        jitter = base_delay * jitter_ratio * _safe_unit_rand(rand_fn) if jitter_ratio > 0 else 0.0
        delay = base_delay + jitter
    except OverflowError:
        return cap_seconds
    if not math.isfinite(delay):
        return cap_seconds
    return min(delay, cap_seconds)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val >= 0 else default
    except ValueError:
        return default


def _format_reset_utc(reset_epoch: int | None) -> str:
    if reset_epoch is None or isinstance(reset_epoch, bool) or reset_epoch <= 0:
        return "unknown"
    try:
        return datetime.fromtimestamp(reset_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        if isinstance(reset_epoch, int) and reset_epoch.bit_length() > 64:
            return "epoch:overflow"
        return f"epoch:{reset_epoch}"


def _default_log(message: str) -> None:
    print(message, file=sys.stderr)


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


def _parse_retry_after_header(
    raw_retry: str,
    now: float,
    reset_buf: float,
) -> tuple[int | None, float | None]:
    try:
        parsed_retry = float(raw_retry)
        if math.isfinite(parsed_retry):
            wait_seconds = max(0.0, parsed_retry)
            total_epoch = now + wait_seconds
            reset_epoch = int(total_epoch) if math.isfinite(total_epoch) else None
            return reset_epoch, wait_seconds
        return None, None
    except (ValueError, OverflowError):
        pass
    try:
        parsed_dt = parsedate_to_datetime(raw_retry)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
        ts = parsed_dt.timestamp()
        if math.isfinite(ts):
            reset_epoch = int(ts)
            return reset_epoch, max(0.0, reset_epoch - now) + reset_buf
    except Exception:
        pass
    return None, None


def _parse_reset_epoch_header(
    message: str,
    now: float,
    reset_buf: float,
) -> tuple[int | None, float | None]:
    reset_match = _RESET_EPOCH_RE.search(message)
    if not reset_match:
        return None, None
    parsed_reset = _parse_unsigned_int_token(reset_match.group(1))
    if parsed_reset is None:
        return None, None
    try:
        return parsed_reset, max(0.0, parsed_reset - now) + reset_buf
    except OverflowError:
        return None, None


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
        reset_epoch, wait_seconds = _parse_retry_after_header(retry_match.group(1).strip(), now, reset_buf)
    if wait_seconds is None:
        reset_epoch, wait_seconds = _parse_reset_epoch_header(message, now, reset_buf)

    return {
        "resource": resource,
        "remaining": remaining,
        "reset_epoch": reset_epoch,
        "wait_seconds": wait_seconds,
        "is_primary": is_primary,
        "is_secondary": is_secondary,
    }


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
    reset_buf = _finite_non_negative(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    order = [preferred_resource, "graphql" if preferred_resource == "core" else "core"]
    for name in order:
        bucket = resources.get(name)
        if not isinstance(bucket, dict):
            continue
        remaining = bucket.get("remaining")
        reset = bucket.get("reset")
        if isinstance(remaining, int) and not isinstance(remaining, bool) and remaining == 0:
            if isinstance(reset, int) and not isinstance(reset, bool) and reset > 0:
                wait = max(0.0, reset - _safe_now(clock_fn)) + reset_buf
                return name, remaining, reset, wait
            return name, remaining, None, None
    return preferred_resource, None, None, None
