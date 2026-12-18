"""Wall-clock deadline HTTP response reading and safe failover classification helpers."""
from __future__ import annotations

import errno
import inspect
import io
import ipaddress
import json
import math
import re
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

sys.modules.setdefault("_release_train_http_deadline", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_http_deadline", sys.modules[__name__])


class GeminiBridgeUnavailableError(RuntimeError):
    """Raised when Gemini bridge has no healthy nodes or exhausts safe-failover transient retries."""

_MAX_HTTP_ERROR_BODY_BYTES = 4096
_SAFE_502_ERROR_CODES = frozenset((
    "EXTENSION_DISCONNECTED", "SEND_BUTTON_NOT_READY", "TAB_NOT_FOUND",
    "GEMINI_CLIENTS_BUSY", "GEMINI_TASK_LIMIT", "GEMINI_ERROR_BANNER", "GEMINI_NO_HEALTHY_SLOTS",
))
_SAFE_503_ERROR_CODES = frozenset(("GEMINI_CLIENTS_BUSY", "GEMINI_NO_HEALTHY_SLOTS"))
_SAFE_FAILOVER_RUNTIME_RE = re.compile(
    r"(?:\b(?:http\s*(?:error\s*)?429"
    r"|connection\s+refused|too\s+many\s+tasks|resource_exhausted"
    r"|extension_disconnected|send_button_not_ready|tab_not_found"
    r"|gemini_clients_busy|gemini_task_limit|gemini_error_banner|gemini_no_healthy_slots)\b)",
    re.IGNORECASE,
)
_PRE_CONNECT_ERRNOS = frozenset(
    code
    for name in (
        "ECONNREFUSED",
        "EADDRNOTAVAIL",
    )
    if (code := getattr(errno, name, None)) is not None
)
_TIMEOUT_TEXT_RE = re.compile(
    r"\b(?:timed?\s*out|timeout|deadline\s+exceeded|gemini_reply_timeout|bridge_action_timeout)\b",
    re.IGNORECASE,
)
DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3394,http://127.0.0.1:3393"
DEFAULT_GEMINI_TIMEOUT_MS = 420_000
MAX_GEMINI_FAILOVER_BUDGET_MS = 840_000
DEFAULT_GEMINI_BUSY_RETRIES = 2
MAX_GEMINI_BUSY_RETRIES = 5
DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS = 15.0
MAX_GEMINI_BUSY_BACKOFF_SECONDS = 120.0
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CHAT_URL_ID_RE = re.compile(r"/app/([0-9a-f]+)", re.IGNORECASE)
_BRIDGE_LOCK = threading.Lock()
_LOCAL_IN_FLIGHT: Dict[str, int] = {}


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


def _is_provably_pre_connect_oserror(exc: Any) -> bool:
    """Return True ONLY for OS/socket errors that prove TCP connect never completed."""
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return False
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return False
    if isinstance(exc, ssl.SSLError):
        return False
    if isinstance(exc, (ConnectionRefusedError, socket.gaierror, socket.herror)):
        return True
    if isinstance(exc, OSError):
        return getattr(exc, "errno", None) in _PRE_CONNECT_ERRNOS
    return False


def _is_safe_failover_exception(exc: BaseException) -> bool:
    """Return True ONLY on definite pre-dispatch / explicit refusal (never timeout, mid-stream reset, or ambiguous 502/503)."""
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
        return _is_provably_pre_connect_oserror(exc.reason)
    if _is_provably_pre_connect_oserror(exc):
        return True
    if isinstance(exc, RuntimeError):
        msg = str(exc)
        if _TIMEOUT_TEXT_RE.search(msg):
            return False
        # A bare 503 status does not prove the non-idempotent /send was rejected
        # before dispatch. Require an explicit pre-dispatch 503 error code.
        if re.search(r"\b(?:http\s*(?:error\s*)?503|503\s*:?\s*service\s+unavailable)\b", msg, re.IGNORECASE):
            if not any(re.search(rf"\b{re.escape(code)}\b", msg, re.IGNORECASE) for code in _SAFE_503_ERROR_CODES):
                return False
        return _SAFE_FAILOVER_RUNTIME_RE.search(msg) is not None
    return False


def _is_loopback_host(host: Optional[str]) -> bool:
    clean = (host or "").strip().lower().strip("[]")
    if not clean:
        return False
    if clean in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def parse_gemini_bridge_urls(env: Mapping[str, str]) -> List[str]:
    raw = (
        env.get("AIMBA_GEMINI_BRIDGE_URLS")
        or env.get("GEMINI_BRIDGE_URLS")
        or env.get("GEMINI_BRIDGE_URL")
        or DEFAULT_GEMINI_BRIDGE_URLS
    )
    entries = [p.strip().rstrip("/") for p in str(raw).split(",") if p.strip()]
    if not entries:
        raise RuntimeError("No Gemini bridge URLs configured")
    urls: List[str] = []
    seen: Set[str] = set()
    for entry in entries:
        u = urllib.parse.urlparse(entry)
        if (
            u.scheme != "http"
            or not _is_loopback_host(u.hostname)
            or not u.port
            or u.path not in ("", "/")
            or u.query
            or u.fragment
            or u.username
            or u.password
        ):
            raise RuntimeError(
                f"Fail-Closed: Gemini bridge URL must be loopback http://<host>:<port>: {entry!r}"
            )
        norm = f"http://{u.hostname}:{u.port}"
        if norm not in seen:
            seen.add(norm)
            urls.append(norm)
    return urls


def resolve_gemini_timeout_ms(env: Mapping[str, str]) -> int:
    raw = (
        env.get("AIMBA_GEMINI_SEND_TIMEOUT_MS")
        or env.get("GEMINI_BRIDGE_SEND_TIMEOUT_MS")
        or str(DEFAULT_GEMINI_TIMEOUT_MS)
    ).strip()
    val = int(raw) if raw.isdigit() else DEFAULT_GEMINI_TIMEOUT_MS
    return max(30_000, min(val, MAX_GEMINI_FAILOVER_BUDGET_MS))


def resolve_gemini_busy_retries(env: Mapping[str, str]) -> int:
    raw = str(env.get("AIMBA_GEMINI_BUSY_RETRIES") or "").strip()
    try:
        return max(0, min(int(raw), MAX_GEMINI_BUSY_RETRIES)) if raw else DEFAULT_GEMINI_BUSY_RETRIES
    except ValueError:
        return DEFAULT_GEMINI_BUSY_RETRIES


def resolve_gemini_busy_backoff_seconds(env: Mapping[str, str]) -> float:
    raw = str(env.get("AIMBA_GEMINI_BUSY_BACKOFF_SECONDS") or "").strip()
    try:
        val = float(raw) if raw else DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    except ValueError:
        return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    if not math.isfinite(val) or val < 0.0:
        return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    return min(val, MAX_GEMINI_BUSY_BACKOFF_SECONDS)


def _node_key_for_info(info: Mapping[str, Any]) -> str:
    return str(info.get("instanceId") or "").strip() or str(info["url"])


def _score_bridge_node(info: Mapping[str, Any], local_in_flight: int) -> Tuple[bool, int, int]:
    eff_in = int(info.get("inFlight") or 0) + local_in_flight
    eff_idle = max(0, int(info.get("idleClients") or 0) - local_in_flight)
    return (eff_idle > 0, eff_idle, -eff_in)


def _collect_unique_healthy_bridges(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    healthy: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for u in urls:
        info = probe_fn(u)
        if info is None:
            continue
        inst = str(info.get("instanceId") or "").strip()
        if inst and inst in seen:
            continue
        if inst:
            seen.add(inst)
        healthy.append(dict(info))
    if not healthy:
        raise GeminiBridgeUnavailableError("HTTP 503 Service Unavailable: No healthy Gemini bridge node available")
    return healthy


def _rank_healthy_gemini_bridges(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]],
) -> List[str]:
    healthy = _collect_unique_healthy_bridges(urls, probe_fn=probe_fn)
    with _BRIDGE_LOCK:
        healthy.sort(
            key=lambda x: _score_bridge_node(x, _LOCAL_IN_FLIGHT.get(_node_key_for_info(x), 0)),
            reverse=True,
        )
    return [str(item["url"]) for item in healthy]


def _reserve_next_healthy_node(
    healthy_nodes: Sequence[Mapping[str, Any]],
    tried_keys: Set[str],
) -> Optional[Tuple[str, str]]:
    with _BRIDGE_LOCK:
        rem = [info for info in healthy_nodes if _node_key_for_info(info) not in tried_keys]
        if not rem:
            return None
        best = max(
            rem,
            key=lambda x: _score_bridge_node(x, _LOCAL_IN_FLIGHT.get(_node_key_for_info(x), 0)),
        )
        key = _node_key_for_info(best)
        tried_keys.add(key)
        _LOCAL_IN_FLIGHT[key] = _LOCAL_IN_FLIGHT.get(key, 0) + 1
        return str(best["url"]), key


def _release_node_slot(node_key: str) -> None:
    with _BRIDGE_LOCK:
        cur = _LOCAL_IN_FLIGHT.get(node_key, 0)
        if cur <= 1:
            _LOCAL_IN_FLIGHT.pop(node_key, None)
        else:
            _LOCAL_IN_FLIGHT[node_key] = cur - 1


def _sanitize_gemini_model(raw_model: Any, default: str) -> str:
    first = next((ln.strip() for ln in str(raw_model or "").splitlines() if ln.strip()), "")
    return re.sub(r"\s*keyboard_arrow_down\s*$", "", first, flags=re.IGNORECASE).strip() or default


def _extract_bridge_chat_id(payload: Mapping[str, Any]) -> str:
    cid = str(payload.get("chatId") or "").strip()
    if cid:
        return cid
    m = _CHAT_URL_ID_RE.search(str(payload.get("url") or "").strip())
    return m.group(1) if m else ""


def _build_send_kwargs(
    send_fn: Callable[..., Any],
    prompt: str,
    model: str,
    mode: str,
    timeout_ms: int,
    rem_ms: int,
    deadline: float,
    clock_fn: Callable[[], float],
) -> Dict[str, Any]:
    kw: Dict[str, Any] = {
        "prompt": prompt,
        "model": model,
        "mode": mode,
        "timeout_ms": min(timeout_ms, rem_ms),
    }
    try:
        params = inspect.signature(send_fn).parameters
        has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if "socket_timeout_seconds" in params or has_kw:
            kw["socket_timeout_seconds"] = rem_ms / 1000.0
        if "deadline_monotonic" in params or has_kw:
            kw["deadline_monotonic"] = deadline
        if clock_fn is not time.monotonic and ("clock_fn" in params or has_kw):
            kw["clock_fn"] = clock_fn
    except (TypeError, ValueError):
        pass
    return kw


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def probe_gemini_bridge_health(
    url: str,
    *,
    timeout: float = 2.5,
    opener_fn: Callable[[], urllib.request.OpenerDirector] = _no_proxy_opener,
) -> Optional[Dict[str, Any]]:
    try:
        with opener_fn().open(urllib.request.Request(f"{url}/health", method="GET"), timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(data, dict) or not data.get("ok") or not data.get("extensionConnected"):
        return None
    live = int(data.get("liveClients") or data.get("clients") or 0)
    if live <= 0:
        return None
    return {
        "url": url,
        "instanceId": str(data.get("instanceId") or "").strip(),
        "liveClients": live,
        "idleClients": int(data["idleClients"]) if data.get("idleClients") is not None else live,
        "inFlight": int(data.get("inFlight") or 0),
    }


def post_gemini_bridge_send(
    url: str,
    *,
    prompt: str,
    model: str = "Neon",
    mode: str = "task",
    timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
    socket_timeout_seconds: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
    opener_fn: Callable[[], urllib.request.OpenerDirector] = _no_proxy_opener,
) -> Dict[str, Any]:
    eff_to = (timeout_ms / 1000.0) + 30.0
    if socket_timeout_seconds is not None:
        if float(socket_timeout_seconds) <= 0.0:
            raise TimeoutError("Gemini bridge socket timeout budget exhausted")
        eff_to = min(eff_to, float(socket_timeout_seconds))
    abs_dl = float(deadline_monotonic) if deadline_monotonic is not None else None
    if abs_dl is not None:
        rem = abs_dl - clock_fn()
        if rem <= 0.0:
            raise TimeoutError("Gemini bridge wall-clock deadline exhausted before send")
        eff_to = min(eff_to, rem)
    body = json.dumps(
        {"prompt": prompt, "mode": mode, "model": model, "newChat": True, "timeoutMs": timeout_ms},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(f"{url}/send", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with opener_fn().open(req, timeout=eff_to) as resp:
            status = getattr(resp, "status", 200)
            raw = _read_response_with_deadline(resp, deadline_monotonic=abs_dl, clock_fn=clock_fn).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        _read_http_error_body(exc, deadline_monotonic=abs_dl, clock_fn=clock_fn)
        raise
    if status != 200:
        raise RuntimeError(f"Gemini bridge /send returned HTTP {status}")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not payload.get("ok") or not str(payload.get("reply") or "").strip():
        if isinstance(payload, dict):
            parts = (
                str(payload.get("errorCode") or payload.get("code") or "").strip(),
                str(payload.get("error") or "").strip(),
            )
            detail = ": ".join(p for p in parts if p) or "empty reply"
        else:
            detail = "malformed"
        raise RuntimeError(f"Gemini bridge /send failed or empty reply: {detail}")
    return payload


def _dispatch_gemini_bridge_loop(
    *,
    healthy_nodes: Sequence[Mapping[str, Any]],
    prompt: str,
    model: str,
    mode: str,
    session_id: str,
    timeout_ms: int,
    busy_retries: int,
    backoff_base: float,
    max_failover_budget_ms: Optional[int] = None,
    send_fn: Callable[..., Dict[str, Any]],
    transient_check_fn: Callable[..., Optional[str]],
    clock_fn: Callable[[], float],
    sleep_fn: Callable[[float], None],
    jitter_fn: Callable[[float, float], float],
    abort_event: Optional[threading.Event],
) -> Tuple[str, Dict[str, Any], str]:
    budget_ms = MAX_GEMINI_FAILOVER_BUDGET_MS if max_failover_budget_ms is None else max_failover_budget_ms
    deadline = clock_fn() + (budget_ms / 1000.0)
    budget_msg = f"failover wall-clock budget ({budget_ms}ms) exhausted"
    chosen = ""
    payload: Optional[Dict[str, Any]] = None
    reply = ""
    errors: List[str] = []
    tried_keys: Set[str] = set()
    busy_round = 0
    round_attempts = 0
    round_all_busy = True
    while True:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested during Gemini bridge dispatch")
        rem_ms = int((deadline - clock_fn()) * 1000.0)
        if rem_ms < 5_000:
            errors.append(budget_msg)
            break
        reserved = _reserve_next_healthy_node(healthy_nodes, tried_keys)
        if reserved is None:
            if not (round_attempts > 0 and round_all_busy and busy_round < busy_retries):
                break
            rem_sec = deadline - clock_fn()
            if rem_sec <= 5.0:
                errors.append(budget_msg)
                break
            if backoff_base > 0.0:
                jitter = max(0.5, min(1.5, float(jitter_fn(0.75, 1.25))))
                sleep_sec = min(backoff_base * (busy_round + 1) * jitter, max(0.0, rem_sec - 5.0))
            else:
                sleep_sec = 0.0
            busy_round += 1
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("stop requested before Gemini bridge 503 backoff")
            if sleep_sec > 0.0:
                if abort_event is not None and abort_event.wait(timeout=sleep_sec):
                    raise InterruptedError("stop requested during Gemini bridge 503 backoff")
                if abort_event is None:
                    sleep_fn(sleep_sec)
            if (deadline - clock_fn()) <= 5.0:
                errors.append(budget_msg)
                break
            tried_keys.clear()
            round_attempts = 0
            round_all_busy = True
            continue
        candidate_url, node_key = reserved
        try:
            try:
                send_kw = _build_send_kwargs(send_fn, prompt, model, mode, timeout_ms, rem_ms, deadline, clock_fn)
                cand_payload = send_fn(candidate_url, **send_kw)
            except Exception as exc:
                err_body = _read_http_error_body(exc) if isinstance(exc, urllib.error.HTTPError) else ""
                preview = " ".join(err_body.split())[:240]
                detail = f"{exc} | body={preview}" if preview else str(exc)
                if not _is_safe_failover_exception(exc):
                    is_to = (
                        isinstance(exc, (TimeoutError, socket.timeout))
                        or (isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, (TimeoutError, socket.timeout)))
                        or (isinstance(exc, urllib.error.HTTPError) and exc.code == 504)
                        or _TIMEOUT_TEXT_RE.search(f"{exc}\n{err_body}") is not None
                    )
                    msg = (
                        f"request timeout on {candidate_url} (aborted failover to prevent duplicate submission)"
                        if is_to
                        else f"non-failover error on {candidate_url}"
                    )
                    raise RuntimeError(f"Gemini bridge {msg}: {type(exc).__name__}: {detail}") from exc
                round_attempts += 1
                round_all_busy = round_all_busy and _is_gemini_clients_busy_error(exc)
                errors.append(f"{candidate_url}: {type(exc).__name__}: {detail}")
                continue
            cand_reply = str(cand_payload["reply"])
            bad = transient_check_fn(cand_reply, prompt=prompt, expected_session_id=session_id)
            if bad is not None:
                round_attempts += 1
                round_all_busy = False
                errors.append(f"{candidate_url}: {bad}")
                continue
            chosen = candidate_url
            payload = cand_payload
            reply = cand_reply
            break
        finally:
            _release_node_slot(node_key)
    if payload is None:
        raise GeminiBridgeUnavailableError(
            "Gemini bridge transient failure across all healthy nodes (HTTP 503 Service Unavailable): "
            + "; ".join(errors)
        )
    return chosen, payload, reply
