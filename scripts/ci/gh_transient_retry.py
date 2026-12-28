#!/usr/bin/env python3
"""Bounded transient-retry, rate-limit recovery, clone, REST fallback, and SHA->PR cache."""
from __future__ import annotations

from datetime import datetime as _datetime, timezone as _timezone
from email.utils import parsedate_to_datetime as _parsedate_to_datetime
import contextlib, inspect as _inspect, json, math, os as _os, random, re, shutil, subprocess, sys, tempfile as _tempfile, threading, time
from pathlib import Path as _Path
from typing import Any, Callable, Dict, Mapping, Sequence, TypeVar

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

T = TypeVar("T")
DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS = 120.0, 2.0
DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS, DEFAULT_TRANSIENT_BACKOFF_SECONDS = 15.0, 0.5
DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS, DEFAULT_TRANSIENT_JITTER_RATIO = 300.0, 0.25
DEFAULT_MIN_CORE_REMAINING, DEFAULT_MIN_GRAPHQL_REMAINING = 100, 50

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--filter",
    "--jobs", "-j", "--reference", "--reference-if-able", "--separate-git-dir", "--template", "-u", "--upload-pack",
})
_TRANSIENT_PATTERNS = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\bhttp\s*(?:500|502|503|504|520|522|524)\b", r"\b500\s+internal\s+server\s+error\b",
    r"\b502\s+bad\s+gateway\b", r"\b503\s+service\s+unavailable\b",
    r"\b504\s+gateway\s+timeout\b", r"(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.;)])",
    r"\b(?:connection\s+(?:reset(?:\s+by\s+peer)?|refused|gone)|broken\s+pipe)\b",
    r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b",
    r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b",
    r"\b(?:gnutls|tls\s+handshake|tls\s+connection\b|remote\s+error:\s*tls:|bad\s+record\s+mac|recv\s+failure|could\s+not\s+resolve\s+host)\b",
    r"\b(?:no\s+such\s+host|temporary\s+failure\s+in\s+name\s+resolution|proxyconnect\s+tcp|network\s+is\s+unreachable|no\s+route\s+to\s+host)\b",
    r"\b(?:remotedisconnected|connectionabortederror|connectionrefusederror|connectionreseterror|connectionerror|proxyerror|timeouterror|timeoutexpired|brokenpipeerror)\b",
    r"\bunexpected\s+end\s+of\s+(?:json\s+input|stream)\b",
))
_RATE_LIMIT_PATTERNS = tuple(re.compile(p, re.IGNORECASE) for p in (
    r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b",
    r"\b(?:api\s+)?rate[ -]?limit(?:ed|\s+(?:already\s+)?exceeded)\b",
    r"\bsecondary\s+rate[ -]?limit\b", r"\babuse\s+detection\b", r"\bx-ratelimit-remaining\s*[:=]\s*0\b",
))
_SECONDARY_RATE_LIMIT_RE = re.compile(r"\b(?:secondary\s+rate[ -]?limit|abuse\s+detection)\b", re.IGNORECASE)
_PRIMARY_RATE_LIMIT_RE = re.compile(r"(?:\bapi\s+rate[ -]?limit\s+(?:already\s+)?exceeded\b|\bx-ratelimit-remaining\s*[:=]\s*0\b)", re.IGNORECASE)
_RETRY_AFTER_RE = re.compile(r"\bretry-after\s*[:=]\s*([^\r\n;]+)", re.IGNORECASE)
_RESET_EPOCH_RE = re.compile(r"\bx-ratelimit-reset\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)
_REMAINING_RE = re.compile(r"\bx-ratelimit-remaining\s*[:=]\s*([^\s,;]+)", re.IGNORECASE)
_NON_TRANSIENT_CERT_ERROR = re.compile(r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b", re.IGNORECASE)
_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(
    r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable"
    r"|permission\s+to|non-fast-forward|stale\s+info|protected\s+branch)\b", re.IGNORECASE,
)
_NON_404_HTTP_STATUS = re.compile(r"\bhttp\s*(?!404\b)[45]\d{2}\b", re.IGNORECASE)
_NOT_FOUND_PATTERNS = tuple(re.compile(p, re.IGNORECASE) for p in (r"\bhttp\s*404\b", r"\b404\s+not\s+found\b", r"\bnot\s+found\b"))
_HTTP_403_RE = re.compile(r"\b(?:http\s*403|returned\s+error:\s*403)\b", re.IGNORECASE)
_HEX40_RE, _REPO_RE = re.compile(r"^[0-9a-fA-F]{40}$"), re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_COMMIT_PR_CACHE: Dict[tuple[str, str], int | None] = {}
_COMMIT_PR_CACHE_STATS: Dict[str, int] = {"hits": 0, "misses": 0}

class RateLimitExceededError(RuntimeError):
    """Structured error raised when GitHub API rate-limit wait exceeds safe budget."""
    def __init__(
        self, message: str, *, resource: str = "unknown", remaining: int | None = None,
        reset_epoch: int | None = None, wait_seconds: float | None = None,
        max_wait_seconds: float | None = None, is_secondary: bool = False,
    ) -> None:
        super().__init__(message)
        self.resource, self.remaining, self.reset_epoch = resource, remaining, reset_epoch
        self.wait_seconds, self.max_wait_seconds, self.is_secondary = wait_seconds, max_wait_seconds, is_secondary

def _env_float(name: str, default: float) -> float:
    try:
        v = float(_os.environ.get(name, "").strip())
        return v if math.isfinite(v) and v >= 0.0 else default
    except ValueError:
        return default
def _env_int(name: str, default: int) -> int:
    try:
        v = int(_os.environ.get(name, "").strip())
        return v if v >= 0 else default
    except ValueError:
        return default
def _finite_non_negative(val: Any, default: float) -> float:
    try:
        v = -1.0 if isinstance(val, bool) else float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    return v if math.isfinite(v) and v >= 0.0 else default
def _parse_uint20(raw: str) -> int | None:
    return int(raw) if raw.isascii() and raw.isdigit() and len(raw) <= 20 else None

def _req_non_neg(val: Any, name: str, *, as_float: bool = False) -> Any:
    if not as_float:
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"{name} must be a non-negative int")
        return val
    try:
        v = float(val) if not isinstance(val, bool) and isinstance(val, (int, float)) else -1.0
    except OverflowError as exc:
        raise ValueError(f"{name} must be a finite non-negative number") from exc
    if not math.isfinite(v) or v < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number")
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

def _compute_backoff_delay(base_s: float, attempt: int, jit: float, rand_fn: Callable[[], float], *, cap_seconds: float) -> float:
    if base_s <= 0.0:
        return 0.0
    attempt = 0 if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0 else attempt
    if attempt >= 64:
        return cap_seconds
    try:
        b, rv = base_s * (2 ** attempt), _safe_float(rand_fn)
        d = b + (b * jit * (0.0 if rv is None else max(0.0, min(1.0, rv))) if jit > 0 else 0.0)
    except OverflowError:
        return cap_seconds
    return min(d, cap_seconds) if math.isfinite(d) else cap_seconds

def _format_reset_utc(ep: int | None) -> str:
    if ep is None or isinstance(ep, bool) or ep <= 0:
        return "unknown"
    try:
        return _datetime.fromtimestamp(ep, tz=_timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "epoch:overflow" if isinstance(ep, int) and ep.bit_length() > 64 else f"epoch:{ep}"

def _default_log(msg: str) -> None:
    print(msg, file=sys.stderr)
def clear_commit_pr_cache() -> None:
    _COMMIT_PR_CACHE.clear()
    _COMMIT_PR_CACHE_STATS["hits"] = _COMMIT_PR_CACHE_STATS["misses"] = 0
def get_commit_pr_cache_stats() -> Dict[str, int]:
    return {"hits": _COMMIT_PR_CACHE_STATS["hits"], "misses": _COMMIT_PR_CACHE_STATS["misses"], "size": len(_COMMIT_PR_CACHE)}
def is_rate_limit_error(exc: BaseException) -> bool:
    if isinstance(exc, RateLimitExceededError):
        return True
    msg = str(exc)
    return not (_NON_TRANSIENT_CERT_ERROR.search(msg) or _NON_TRANSIENT_AUTH_OR_VALIDATION.search(msg)) and any(p.search(msg) for p in _RATE_LIMIT_PATTERNS)

_TRANSIENT_EXCEPTION_TYPES = (TimeoutError, subprocess.TimeoutExpired, ConnectionError)
_PHASE0_ABORT_TLS = threading.local()
def _is_permanent_http_or_cert_error(text: str) -> bool:
    return bool(_NON_TRANSIENT_CERT_ERROR.search(text) or _NON_TRANSIENT_AUTH_OR_VALIDATION.search(text) or _HTTP_403_RE.search(text))
def is_transient_error(exc: BaseException) -> bool:
    if isinstance(exc, _TRANSIENT_EXCEPTION_TYPES):
        return True
    if is_rate_limit_error(exc):
        return False
    msg = str(exc)
    if _is_permanent_http_or_cert_error(msg):
        return False
    return any(p.search(msg) for p in _TRANSIENT_PATTERNS)

class _TransientPhase0Abort(BaseException):
    """Internal BaseException escaping nested except-Exception blocks during Phase 0 audit."""
    def __init__(self, cause: BaseException) -> None:
        self.cause = cause
def _is_phase0_abort_active() -> bool:
    return getattr(_PHASE0_ABORT_TLS, "depth", 0) > 0 and not getattr(_PHASE0_ABORT_TLS, "paused", 0)
def _raise_or_escape_transient(exc: BaseException) -> Any:
    if _is_phase0_abort_active() and (isinstance(exc, RateLimitExceededError) or is_rate_limit_error(exc) or is_transient_error(exc)):
        raise _TransientPhase0Abort(exc) from exc
    raise exc

@contextlib.contextmanager
def fail_closed_on_transient_errors(translate_fn: Callable[[BaseException], BaseException] | None = None):
    """Abort Phase 0 O(1) on exhausted transient/rate-limit transport errors."""
    _PHASE0_ABORT_TLS.depth = getattr(_PHASE0_ABORT_TLS, "depth", 0) + 1
    try:
        yield
    except _TransientPhase0Abort as abort:
        cause = abort.cause
        if isinstance(cause, RateLimitExceededError):
            raise cause from None
        raise (translate_fn(cause) if translate_fn is not None else cause) from cause
    finally:
        _PHASE0_ABORT_TLS.depth = max(0, getattr(_PHASE0_ABORT_TLS, "depth", 1) - 1)

@contextlib.contextmanager
def pause_transient_fail_closed():
    """Temporarily suspend Phase 0 abort for best-effort diagnostics or REST fallbacks."""
    _PHASE0_ABORT_TLS.paused = getattr(_PHASE0_ABORT_TLS, "paused", 0) + 1
    try:
        yield
    finally:
        _PHASE0_ABORT_TLS.paused = max(0, getattr(_PHASE0_ABORT_TLS, "paused", 1) - 1)

def is_transient_audit_record(item: Any) -> bool:
    if not isinstance(item, Mapping) or item.get("structural_skip") or item.get("blocked_attestor"):
        return False
    mve, reason = str(item.get("metadata_validation_error") or "").strip(), str(item.get("reason") or "").strip()
    texts = tuple(t for t in (mve, reason if reason.lower().startswith("audit error:") else "") if t)
    if not texts:
        return False
    if item.get("transient") is True:
        return not any(_is_permanent_http_or_cert_error(t) and not is_rate_limit_error(RuntimeError(t)) for t in texts)
    return any(is_rate_limit_error(RuntimeError(t)) or is_transient_error(RuntimeError(t)) for t in texts)

def is_not_found_error(message: str) -> bool:
    text = (message or "").strip()
    if not text:
        return False
    err = RuntimeError(text)
    if _NON_404_HTTP_STATUS.search(text) or is_transient_error(err) or is_rate_limit_error(err):
        return False
    return any(p.search(text) for p in _NOT_FOUND_PATTERNS)

def parse_rate_limit_info(
    exc: BaseException, *, clock_fn: Callable[[], float] = time.time,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
) -> Dict[str, Any]:
    if isinstance(exc, RateLimitExceededError):
        return {"resource": exc.resource, "remaining": exc.remaining, "reset_epoch": exc.reset_epoch, "wait_seconds": exc.wait_seconds, "is_primary": not exc.is_secondary, "is_secondary": exc.is_secondary}
    msg, now = str(exc), _safe_now(clock_fn)
    buf = _finite_non_negative(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    is_sec = bool(_SECONDARY_RATE_LIMIT_RE.search(msg))
    is_pri = bool(_PRIMARY_RATE_LIMIT_RE.search(msg)) and not is_sec
    resource = "graphql" if "graphql" in msg.lower() else "core"
    rem_m = _REMAINING_RE.search(msg)
    remaining = _parse_uint20(rem_m.group(1)) if rem_m else None
    if remaining == 0 and not is_sec:
        is_pri = True
    reset_epoch, wait_seconds = None, None
    retry_m = _RETRY_AFTER_RE.search(msg)
    if retry_m:
        raw_retry = retry_m.group(1).strip()
        try:
            parsed = float(raw_retry)
            if math.isfinite(parsed):
                wait_seconds = max(0.0, parsed)
                total = now + wait_seconds
                reset_epoch = int(total) if math.isfinite(total) else None
        except (ValueError, OverflowError):
            try:
                dt = _parsedate_to_datetime(raw_retry)
                ts = (dt.replace(tzinfo=_timezone.utc) if dt.tzinfo is None else dt).timestamp()
                if math.isfinite(ts):
                    reset_epoch, wait_seconds = int(ts), max(0.0, int(ts) - now) + buf
            except Exception:
                pass
    if wait_seconds is None:
        rst_m = _RESET_EPOCH_RE.search(msg)
        pr = _parse_uint20(rst_m.group(1)) if rst_m else None
        if pr is not None:
            try:
                reset_epoch, wait_seconds = pr, max(0.0, pr - now) + buf
            except OverflowError:
                pass
    return {"resource": resource, "remaining": remaining, "reset_epoch": reset_epoch, "wait_seconds": wait_seconds, "is_primary": is_pri, "is_secondary": is_sec}

def _extract_reset_from_payload(payload: Any, preferred: str, clock_fn: Callable[[], float], buf: float) -> tuple[str, int | None, int | None, float | None]:
    resources = payload.get("resources") if isinstance(payload, dict) else None
    if not isinstance(resources, dict):
        return preferred, None, None, None
    for name in (preferred, "graphql" if preferred == "core" else "core"):
        bkt = resources.get(name)
        if not isinstance(bkt, dict):
            continue
        rem, rst = bkt.get("remaining"), bkt.get("reset")
        if not (isinstance(rem, int) and not isinstance(rem, bool) and rem == 0):
            continue
        if isinstance(rst, int) and not isinstance(rst, bool) and rst > 0:
            return name, rem, rst, max(0.0, rst - _safe_now(clock_fn)) + buf
        return name, rem, None, None
    return preferred, None, None, None

def _raise_rl(msg: str, info: Dict[str, Any], ws: float | None, mw: float, exc: BaseException, emit: Callable[[str], None] | None = None, sec: bool | None = None, rst: Any = ...) -> None:
    if emit is not None:
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
    err = RateLimitExceededError(
        msg, resource=info["resource"], remaining=info["remaining"],
        reset_epoch=info["reset_epoch"] if rst is ... else rst, wait_seconds=ws, max_wait_seconds=mw,
        is_secondary=info["is_secondary"] if sec is None else sec,
    )
    err.__cause__ = exc
    _raise_or_escape_transient(err)

def check_github_rate_limit_budget(
    run_fn: Callable[[Sequence[str]], str], *, min_core_remaining: int | None = None,
    min_graphql_remaining: int | None = None, max_wait_seconds: float | None = None,
    reset_buffer_seconds: float | None = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep, clock_fn: Callable[[], float] = time.time,
    log_fn: Callable[[str], None] | None = None,
) -> Dict[str, Any]:
    min_core = _env_int("AIMBA_MIN_CORE_RATE_LIMIT", DEFAULT_MIN_CORE_REMAINING) if min_core_remaining is None else _req_non_neg(min_core_remaining, "min_core_remaining")
    min_gql = _env_int("AIMBA_MIN_GRAPHQL_RATE_LIMIT", DEFAULT_MIN_GRAPHQL_REMAINING) if min_graphql_remaining is None else _req_non_neg(min_graphql_remaining, "min_graphql_remaining")
    max_wait = _env_float("AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS) if max_wait_seconds is None else _req_non_neg(max_wait_seconds, "max_wait_seconds", as_float=True)
    reset_buf = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS if reset_buffer_seconds is None else _req_non_neg(reset_buffer_seconds, "reset_buffer_seconds", as_float=True)
    emit = log_fn or _default_log

    def _query() -> tuple[Dict[str, int], Dict[str, int]]:
        raw = run_with_transient_retry(lambda: run_fn(["gh", "api", "rate_limit"]), attempts=3, sleep_fn=sleep_fn, clock_fn=clock_fn, log_fn=emit)
        try:
            payload = json.loads(raw)
        except Exception as exc:
            raise ValueError(f"Malformed /rate_limit JSON: {exc}") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("resources"), dict):
            raise ValueError("Malformed /rate_limit payload: missing resources object")
        parsed: Dict[str, Dict[str, int]] = {}
        for k in ("core", "graphql"):
            bkt = payload["resources"].get(k)
            if not isinstance(bkt, dict):
                raise ValueError(f"Malformed /rate_limit payload: missing resources.{k}")
            rem, lim, rst = bkt.get("remaining"), bkt.get("limit", 0), bkt.get("reset")
            if any(not isinstance(v, int) or isinstance(v, bool) for v in (rem, lim, rst)):
                raise ValueError(f"Malformed /rate_limit payload: invalid integer fields in resources.{k}")
            parsed[k] = {"remaining": rem, "limit": lim, "reset": rst}
        return parsed["core"], parsed["graphql"]

    _deficits = lambda c, g: [x for x in (("core", c, min_core), ("graphql", g, min_gql)) if x[1]["remaining"] < x[2]]
    core, gql = _query()
    defs = _deficits(core, gql)
    if not defs:
        return {"ok": True, "waited_seconds": 0.0, "core": core, "graphql": gql}
    w_name, w_bkt, w_min = max(defs, key=lambda x: x[1]["reset"])
    rst_ep = w_bkt["reset"]
    wait_s, rst_utc = max(0.0, rst_ep - _safe_now(clock_fn)) + reset_buf, _format_reset_utc(rst_ep)
    if wait_s <= max_wait:
        emit(f"[rate-limit] preflight budget low ({w_name}={w_bkt['remaining']}<{w_min}, core={core['remaining']}, graphql={gql['remaining']}); waiting {wait_s:.1f}s until reset={rst_utc} (decision=wait)")
        sleep_fn(wait_s)
        c2, g2 = _query()
        rem_defs = _deficits(c2, g2)
        if not rem_defs:
            return {"ok": True, "waited_seconds": wait_s, "core": c2, "graphql": g2}
        s_name, s_bkt, s_min = max(rem_defs, key=lambda x: x[1]["reset"])
        msg = f"GitHub API rate-limit budget still insufficient after waiting {wait_s:.1f}s ({s_name}={s_bkt['remaining']}<{s_min}, reset={_format_reset_utc(s_bkt['reset'])})"
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
        raise RateLimitExceededError(msg, resource=s_name, remaining=s_bkt["remaining"], reset_epoch=s_bkt["reset"], wait_seconds=wait_s, max_wait_seconds=max_wait)
    msg = f"GitHub API rate-limit budget exhausted ({w_name}={w_bkt['remaining']}<{w_min}, core={core['remaining']}, graphql={gql['remaining']}); reset={rst_utc} wait={wait_s:.1f}s exceeds max_wait={max_wait:.1f}s"
    emit(f"[rate-limit] {msg} (decision=fail_fast)")
    raise RateLimitExceededError(msg, resource=w_name, remaining=w_bkt["remaining"], reset_epoch=rst_ep, wait_seconds=wait_s, max_wait_seconds=max_wait)

def run_with_transient_retry(
    operation: Callable[[], T], *, attempts: int = 3, backoff_seconds: float = DEFAULT_TRANSIENT_BACKOFF_SECONDS,
    jitter_ratio: float = DEFAULT_TRANSIENT_JITTER_RATIO, sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random, max_rate_limit_wait_seconds: float | None = None,
    reset_buffer_seconds: float = DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS, secondary_backoff_seconds: float | None = None,
    clock_fn: Callable[[], float] = time.time, rate_limit_query_fn: Callable[[], Dict[str, Any]] | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> T:
    if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1 or attempts > 100:
        raise ValueError("attempts must be an int in [1, 100]")
    backoff, jitter_r = _finite_non_negative(backoff_seconds, DEFAULT_TRANSIENT_BACKOFF_SECONDS), _finite_non_negative(jitter_ratio, DEFAULT_TRANSIENT_JITTER_RATIO)
    reset_buf = _finite_non_negative(reset_buffer_seconds, DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
    max_rl = _env_float("AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS) if max_rate_limit_wait_seconds is None else _finite_non_negative(max_rate_limit_wait_seconds, DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS)
    sec_bo = _env_float("AIMBA_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS", DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS) if secondary_backoff_seconds is None else _finite_non_negative(secondary_backoff_seconds, DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS)
    emit, total_rl_wait = (log_fn or _default_log), 0.0
    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if is_rate_limit_error(exc):
                if isinstance(exc, RateLimitExceededError):
                    _raise_or_escape_transient(exc)
                info = parse_rate_limit_info(exc, clock_fn=clock_fn, reset_buffer_seconds=reset_buf)
                if info["wait_seconds"] is None and info["is_primary"] and rate_limit_query_fn is not None:
                    try:
                        res, rem, rst, w = _extract_reset_from_payload(rate_limit_query_fn(), info["resource"], clock_fn, reset_buf)
                        info = {**info, "resource": res, "remaining": rem, "reset_epoch": rst, "wait_seconds": w}
                    except Exception:
                        pass
                ws, res, rem, rst_utc = info["wait_seconds"], info["resource"], info["remaining"], _format_reset_utc(info["reset_epoch"])
                tag = f"attempt={attempt + 1}/{attempts}, decision=wait)"
                if ws is not None:
                    if total_rl_wait + ws > max_rl:
                        _raise_rl(f"GitHub API rate limit exceeded ({res}, remaining={rem}); reset={rst_utc} wait={ws:.1f}s (cumulative={total_rl_wait + ws:.1f}s) > max_wait={max_rl:.1f}s: {exc}", info, total_rl_wait + ws, max_rl, exc, emit)
                    if attempt + 1 >= attempts:
                        _raise_rl(f"GitHub API rate limit persisted after {attempts} attempts ({res}, reset={rst_utc}): {exc}", info, ws, max_rl, exc)
                    total_rl_wait += ws
                    emit(f"[rate-limit] {res} limited (remaining={rem}); waiting {ws:.1f}s (total_wait={total_rl_wait:.1f}s/{max_rl:.1f}s) until reset={rst_utc} ({tag}")
                    sleep_fn(ws)
                    continue
                if info["is_primary"]:
                    _raise_rl(f"GitHub API primary rate limit exhausted ({res}, remaining={rem}, reset=unknown); failing fast instead of blind short retry: {exc}", info, None, max_rl, exc, emit, False, None)
                if attempt + 1 >= attempts:
                    _raise_or_escape_transient(exc)
                delay = _compute_backoff_delay(sec_bo, attempt, jitter_r, rand_fn, cap_seconds=max(max_rl + 1.0, DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS))
                if total_rl_wait + delay > max_rl:
                    _raise_rl(f"GitHub API secondary rate limit backoff {delay:.1f}s (cumulative={total_rl_wait + delay:.1f}s) > max_wait={max_rl:.1f}s: {exc}", info, total_rl_wait + delay, max_rl, exc, sec=True)
                total_rl_wait += delay
                emit(f"[rate-limit] secondary rate limit ({res}); backing off {delay:.1f}s (total_wait={total_rl_wait:.1f}s/{max_rl:.1f}s, {tag}")
                sleep_fn(delay)
                continue
            if not is_transient_error(exc) or attempt + 1 >= attempts:
                _raise_or_escape_transient(exc)
            sleep_fn(_compute_backoff_delay(backoff, attempt, jitter_r, rand_fn, cap_seconds=DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS))
    raise AssertionError("unreachable retry loop")

def run_git_clone_with_retry(
    subargs: Any, operation: Callable[..., Any], *, attempts: int = 3, backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25, sleep_fn: Callable[[float], None] = time.sleep, retry_fn: Callable[..., Any] | None = None,
) -> Any:
    pos, skip = [], False
    for idx in range(1, len(subargs)):
        a = subargs[idx]
        if skip:
            skip = False
        elif a == "--":
            pos.extend(range(idx + 1, len(subargs)))
            break
        elif a.startswith("-"):
            skip = "=" not in a and a in _CLONE_FLAGS_WITH_VALUE
        else:
            pos.append(idx)
    i = pos[-1] if len(pos) >= 2 else None
    dest = _Path(subargs[i]) if i is not None else None
    invoke = lambda args: operation(args) if len(_inspect.signature(operation).parameters) >= 1 else operation()
    if dest is None or dest.is_symlink() or (dest.exists() and not (dest.is_dir() and not any(dest.iterdir()))) or not dest.parent.is_dir():
        return invoke(subargs)
    def _attempt() -> Any:
        stg = _Path(_tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        args = list(subargs)
        args[i] = str(stg)
        try:
            res = invoke(args)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            _os.replace(stg, dest)
            return res
        finally:
            if stg.exists():
                shutil.rmtree(stg, ignore_errors=False)
    return (retry_fn if retry_fn is not None else run_with_transient_retry)(_attempt, attempts=attempts, backoff_seconds=backoff_seconds, jitter_ratio=jitter_ratio, sleep_fn=sleep_fn)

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
    pull = json.loads(run_fn(["gh", "api", f"repos/{repo}/pulls/{pr_number}"]))
    head_sha = str(((pull.get("head") or {}).get("sha")) or "").strip()
    if not head_sha:
        raise ValueError(f"REST PR response for #{pr_number} has no head SHA")
    check_runs = _collect_paginated_items(json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"])), "check_runs", label=f"check-runs for #{pr_number}")
    statuses = _collect_paginated_items(json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/status?per_page=100"])), "statuses", label=f"status for #{pr_number}")
    pages = json.loads(run_fn(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_number}/comments?per_page=100"]))
    if not isinstance(pages, list):
        raise ValueError(f"Malformed REST comments response for PR #{pr_number}")
    rollup = [{"name": c.get("name"), "conclusion": c.get("conclusion"), "state": c.get("status")} for c in check_runs] + [{"context": s.get("context"), "state": s.get("state")} for s in statuses]
    comments = [c for page in pages for c in (page if isinstance(page, list) else [page])]
    return {"headRefOid": head_sha, "body": pull.get("body") or "", "statusCheckRollup": rollup, "comments": [{"body": c.get("body") or ""} for c in comments]}

def enrich_pr_with_rest_fallback(graphql_fn: Callable[[], str], rest_fallback_fn: Callable[[], Dict[str, Any]]) -> Any:
    try:
        with pause_transient_fail_closed():
            return json.loads(graphql_fn())
    except Exception as original_exc:
        if is_rate_limit_error(original_exc) or not is_transient_error(original_exc):
            _raise_or_escape_transient(original_exc)
        try:
            return rest_fallback_fn()
        except Exception as rest_exc:
            if isinstance(rest_exc, RuntimeError) and _is_permanent_http_or_cert_error(str(rest_exc)) and not is_rate_limit_error(rest_exc):
                raise
            _raise_or_escape_transient(original_exc)

def resolve_pr_number_by_commit_sha(
    repo: str, commit_sha: str, run_fn: Callable[[Sequence[str]], str], *, attempts: int = 3,
    backoff_seconds: float = 0.5, jitter_ratio: float = 0.25, sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random, use_cache: bool = True,
    cache: Dict[tuple[str, str], int | None] | None = None, max_rate_limit_wait_seconds: float | None = None,
    clock_fn: Callable[[], float] = time.time, rate_limit_query_fn: Callable[[], Dict[str, Any]] | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> int | None:
    repo_clean, sha_clean = str(repo or "").strip(), str(commit_sha or "").strip()
    if not _REPO_RE.fullmatch(repo_clean) or any(part in (".", "..") for part in repo_clean.split("/")):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    if not _HEX40_RE.fullmatch(sha_clean):
        raise ValueError(f"Invalid commit SHA: {commit_sha!r}")
    target_sha, cache_key = sha_clean.lower(), (repo_clean.lower(), sha_clean.lower())
    active_cache = cache if cache is not None else (_COMMIT_PR_CACHE if use_cache else None)
    if active_cache is not None and cache_key in active_cache:
        if cache is None:
            _COMMIT_PR_CACHE_STATS["hits"] += 1
        return active_cache[cache_key]
    cmd = ["gh", "api", "--paginate", "--slurp", f"repos/{repo_clean}/commits/{sha_clean}/pulls?per_page=100"]
    raw = run_with_transient_retry(
        lambda: run_fn(cmd), attempts=attempts, backoff_seconds=backoff_seconds, jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn, rand_fn=rand_fn, max_rate_limit_wait_seconds=max_rate_limit_wait_seconds,
        clock_fn=clock_fn, rate_limit_query_fn=rate_limit_query_fn, log_fn=log_fn,
    )
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed commit-pulls JSON for {sha_clean}: {exc}") from exc
    if not isinstance(payload, list):
        raise ValueError(f"Malformed commit-pulls response for {sha_clean}: expected list")
    if not payload:
        entries: list[Dict[str, Any]] = []
    elif all(isinstance(page, list) for page in payload):
        entries = [e for page in payload for e in page]
        if any(not isinstance(e, dict) for e in entries):
            raise ValueError(f"Malformed commit-pulls entry for {sha_clean}: expected object")
    elif all(isinstance(e, dict) for e in payload):
        entries = list(payload)
    else:
        raise ValueError(f"Malformed commit-pulls response for {sha_clean}: mixed or invalid elements")
    matched: set[int] = set()
    mismatched: set[int] = set()
    for pr in entries:
        ma, ms = pr.get("merged_at"), pr.get("merge_commit_sha")
        if not isinstance(ma, str) or not ma.strip():
            continue
        n = pr.get("number")
        if not isinstance(ms, str) or ms.strip().lower() != target_sha:
            mismatched.add(n if isinstance(n, int) and not isinstance(n, bool) and n > 0 else -1)
            continue
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            raise ValueError(f"Invalid merged PR number for commit {sha_clean}: {n!r}")
        matched.add(n)
    if len(matched) > 1:
        raise ValueError(f"Ambiguous merged PRs for commit {sha_clean}: {sorted(matched)}")
    if not matched and mismatched:
        raise ValueError(
            f"Ambiguous merged PRs with mismatched merge_commit_sha for commit {sha_clean}: {sorted(mismatched)}"
        )
    resolved = next(iter(matched)) if matched else None
    if active_cache is not None:
        active_cache[cache_key] = resolved
        if cache is None:
            _COMMIT_PR_CACHE_STATS["misses"] += 1
    return resolved
