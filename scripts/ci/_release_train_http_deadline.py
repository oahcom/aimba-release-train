"""Wall-clock deadline HTTP response reading and safe failover classification helpers."""
from __future__ import annotations

import inspect
import io
import json
import re
import socket
import sys
import time
import urllib.error
from typing import Any, Callable, Mapping, Optional

sys.modules.setdefault("_release_train_http_deadline", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_http_deadline", sys.modules[__name__])

_MAX_HTTP_ERROR_BODY_BYTES = 4096
_SAFE_502_ERROR_CODES = frozenset((
    "EXTENSION_DISCONNECTED", "SEND_BUTTON_NOT_READY", "TAB_NOT_FOUND",
    "GEMINI_CLIENTS_BUSY", "GEMINI_TASK_LIMIT", "GEMINI_ERROR_BANNER", "GEMINI_NO_HEALTHY_SLOTS",
))
_SAFE_503_ERROR_CODES = frozenset(("GEMINI_CLIENTS_BUSY", "GEMINI_NO_HEALTHY_SLOTS"))
_SAFE_FAILOVER_RUNTIME_RE = re.compile(
    r"(?:\b(?:http\s*(?:error\s*)?(?:429|503)|503\s*:?\s*service\s+unavailable"
    r"|connection\s+(?:refused|reset|aborted)|too\s+many\s+tasks|resource_exhausted"
    r"|extension_disconnected|send_button_not_ready|tab_not_found"
    r"|gemini_clients_busy|gemini_task_limit|gemini_error_banner|gemini_no_healthy_slots)\b)",
    re.IGNORECASE,
)
_TIMEOUT_TEXT_RE = re.compile(
    r"\b(?:timed?\s*out|timeout|deadline\s+exceeded|gemini_reply_timeout|bridge_action_timeout)\b",
    re.IGNORECASE,
)


def _set_response_socket_timeout(resp: Any, timeout: float) -> bool:
    fp = getattr(resp, "fp", None)
    for candidate in (
        getattr(getattr(fp, "raw", None), "_sock", None),
        getattr(getattr(getattr(fp, "fp", None), "raw", None), "_sock", None),
        getattr(fp, "_sock", None),
        getattr(resp, "_sock", None),
    ):
        if candidate is not None and hasattr(candidate, "settimeout"):
            try:
                candidate.settimeout(timeout)
                return True
            except OSError as exc:
                raise TimeoutError(f"Failed to enforce Gemini bridge socket timeout: {exc}") from exc
    if fp is not None and not isinstance(fp, (io.BytesIO, io.StringIO)):
        raise TimeoutError("Gemini bridge response has fp but no underlying socket for deadline enforcement")
    return False


def _read_response_with_deadline(
    resp: Any,
    *,
    deadline_monotonic: Optional[float],
    clock_fn: Callable[[], float],
    max_bytes: Optional[int] = None,
) -> bytes:
    if deadline_monotonic is None:
        return resp.read() if max_bytes is None else resp.read(max_bytes)
    read_fn = getattr(resp, "read1", None) or getattr(getattr(resp, "fp", None), "read1", None) or resp.read
    accepts_size = True
    try:
        accepts_size = bool(inspect.signature(read_fn).parameters)
    except (TypeError, ValueError):
        accepts_size = True
    chunks: list[bytes] = []
    total = 0

    def _abort_timeout() -> None:
        try:
            resp.close()
        except Exception:
            pass
        raise TimeoutError("Gemini bridge response read exceeded wall-clock deadline")

    def _resp_is_closed() -> bool:
        return any(callable(getattr(t, "isclosed", None)) and t.isclosed() for t in (resp, getattr(resp, "fp", None)))

    while True:
        if _resp_is_closed():
            break
        remaining = deadline_monotonic - clock_fn()
        if remaining <= 0.0:
            _abort_timeout()
        try:
            _set_response_socket_timeout(resp, remaining)
        except TimeoutError:
            _abort_timeout()
        to_read = 65536 if max_bytes is None else max(1, min(65536, max_bytes - total))
        try:
            chunk = read_fn(to_read) if accepts_size else read_fn()
        except (TimeoutError, socket.timeout):
            _abort_timeout()
        if clock_fn() > deadline_monotonic:
            _abort_timeout()
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8", errors="replace")
        if max_bytes is not None and total + len(chunk) > max_bytes:
            chunk = chunk[: max_bytes - total]
        chunks.append(chunk)
        total += len(chunk)
        if not accepts_size or (max_bytes is not None and total >= max_bytes):
            break
    return b"".join(chunks)


def _read_http_error_body(
    exc: urllib.error.HTTPError,
    max_bytes: int = _MAX_HTTP_ERROR_BODY_BYTES,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str:
    """Read and cache a bounded (<=4KB) HTTP error body safely (compatible with mocked fp=None)."""
    cached = getattr(exc, "_aimba_error_body", None)
    if isinstance(cached, str):
        return cached
    body = ""
    if getattr(exc, "fp", None) is not None:
        try:
            raw = (
                _read_response_with_deadline(
                    exc, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, max_bytes=max_bytes,
                )
                if deadline_monotonic is not None
                else exc.read(max_bytes)
            )
            if isinstance(raw, bytes):
                body = raw.decode("utf-8", errors="replace")
            elif isinstance(raw, str):
                body = raw[:max_bytes]
        except (TimeoutError, socket.timeout):
            raise
        except Exception:
            body = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
    try:
        setattr(exc, "_aimba_error_body", body)
    except Exception:
        pass
    return body


def _has_safe_502_error_code(body: str) -> bool:
    """Return True ONLY when a 502 JSON body carries an exact allowlisted structured errorCode/code."""
    text = (body or "").strip()
    if not text:
        return False
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        # Allow exact structured errorCode/code extraction ONLY when a JSON object was truncated at our 4KB read cap.
        if len(body or "") >= _MAX_HTTP_ERROR_BODY_BYTES and text.startswith("{"):
            code_m = re.search(r'(?:^|[{,])\s*"(?:errorCode|code)"\s*:\s*"([A-Za-z0-9_]+)"', text)
            if code_m:
                return code_m.group(1).strip().upper() in _SAFE_502_ERROR_CODES
        return False
    if not isinstance(parsed, Mapping):
        return False
    for key in ("errorCode", "code"):
        val = parsed.get(key)
        if isinstance(val, str):
            raw_code = val.strip().upper()
            if raw_code:
                return raw_code in _SAFE_502_ERROR_CODES
    return False


def _extract_strict_top_level_error_code(body: str) -> str:
    """Extract top-level JSON errorCode/code strictly (no truncated regex fallback, no nested lookup)."""
    text = (body or "").strip()
    if not text:
        return ""
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return ""
    if not isinstance(parsed, dict):
        return ""
    for key in ("errorCode", "code"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
    return ""


def _is_gemini_clients_busy_error(exc: BaseException) -> bool:
    """Return True ONLY on HTTP 503 whose strict top-level JSON sets errorCode/code == GEMINI_CLIENTS_BUSY."""
    if not isinstance(exc, urllib.error.HTTPError) or exc.code != 503:
        return False
    body = _read_http_error_body(exc)
    if not (body or "").strip() or _TIMEOUT_TEXT_RE.search(f"{exc}\n{body}"):
        return False
    return _extract_strict_top_level_error_code(body) == "GEMINI_CLIENTS_BUSY"


def _is_safe_failover_exception(exc: BaseException) -> bool:
    """Return True ONLY on definite pre-dispatch / explicit refusal (never timeout or ambiguous 502/503)."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return False
    if isinstance(exc, urllib.error.HTTPError):
        body = _read_http_error_body(exc)
        combined = f"{exc}\n{body}" if body else str(exc)
        if exc.code == 504 or _TIMEOUT_TEXT_RE.search(combined):
            return False
        if exc.code == 429:
            return True
        if exc.code == 503:
            return _extract_strict_top_level_error_code(body) in _SAFE_503_ERROR_CODES
        if exc.code == 502:
            return _has_safe_502_error_code(body)
        return False
    if isinstance(exc, urllib.error.URLError):
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return False
        if _TIMEOUT_TEXT_RE.search(f"{exc}\n{exc.reason}"):
            return False
        return isinstance(exc.reason, OSError)
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return True
    if isinstance(exc, RuntimeError):
        msg = str(exc)
        if _TIMEOUT_TEXT_RE.search(msg):
            return False
        return _SAFE_FAILOVER_RUNTIME_RE.search(msg) is not None
    return False
