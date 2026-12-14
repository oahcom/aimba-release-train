"""Fail-Closed HA Gemini Neon bridge dispatch and private immutable receipt ledger."""
from __future__ import annotations

import hashlib
import inspect
import io
import ipaddress
import json
import math
import os
import random
import re
import socket
import sqlite3
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_eleven_questions import prompt_requires_eleven_questions

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3391,http://127.0.0.1:3392,http://127.0.0.1:3393"
DEFAULT_GEMINI_TIMEOUT_MS = 420_000
MAX_GEMINI_FAILOVER_BUDGET_MS = 840_000
DEFAULT_GEMINI_BUSY_RETRIES = 2
MAX_GEMINI_BUSY_RETRIES = 5
DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS = 15.0
MAX_GEMINI_BUSY_BACKOFF_SECONDS = 120.0
RECEIPTS_SUBDIR = "aimba-gemini-receipts"
RECEIPTS_DB_NAME = "receipts.sqlite3"
ARCHIVES_DIR_NAME = "archives"
PR_REVIEW_RECEIPTS_TABLE = "gemini_pr_review_receipts"

_BRIDGE_LOCK = threading.Lock()
_LOCAL_IN_FLIGHT: Dict[str, int] = {}
_DB_INIT_LOCK = threading.Lock()
_INITIALIZED_RECEIPTS_DBS: Set[Tuple[str, int]] = set()

_GEMINI_TRANSIENT_REPLY_RES = (
    re.compile(r"too\s+many\s+tasks\s+running", re.IGNORECASE),
    re.compile(r"please\s+wait\s+for\s+some\s+to\s+complete", re.IGNORECASE),
    re.compile(r"reached\s+your\s+(?:task|usage|message)\s+limit", re.IGNORECASE),
    re.compile(r"something\s+went\s+wrong.*try\s+again", re.IGNORECASE | re.DOTALL),
    re.compile(r"\b(?:gemini_task_limit|resource_exhausted)\b", re.IGNORECASE),
)
_PROMPT_APPROVAL_OWNER_RE = re.compile(
    r"(?:^\s*owner\s*:\s*([A-K])\b|^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-K])\b)",
    re.IGNORECASE | re.MULTILINE,
)
_PROMPT_APPROVAL_SHA_RE = re.compile(
    r"(?:^\s*release_sha\s*:\s*`?([0-9a-fA-F]{40})`?\b|Candidate\s+HEAD\s+SHA[^`\n]*`([0-9a-fA-F]{40})`)",
    re.IGNORECASE | re.MULTILINE,
)
_MAX_HTTP_ERROR_BODY_BYTES = 4096
_SAFE_502_ERROR_CODES = frozenset((
    "EXTENSION_DISCONNECTED", "SEND_BUTTON_NOT_READY", "TAB_NOT_FOUND",
    "GEMINI_CLIENTS_BUSY", "GEMINI_TASK_LIMIT", "GEMINI_ERROR_BANNER",
))
_SAFE_FAILOVER_RUNTIME_RE = re.compile(
    r"(?:\b(?:http\s*(?:error\s*)?(?:429|503)|503\s*:?\s*service\s+unavailable"
    r"|connection\s+(?:refused|reset|aborted)|too\s+many\s+tasks|resource_exhausted"
    r"|extension_disconnected|send_button_not_ready|tab_not_found"
    r"|gemini_clients_busy|gemini_task_limit|gemini_error_banner)\b)",
    re.IGNORECASE,
)
_TIMEOUT_TEXT_RE = re.compile(
    r"\b(?:timed?\s*out|timeout|deadline\s+exceeded|gemini_reply_timeout|bridge_action_timeout)\b",
    re.IGNORECASE,
)
_CHAT_URL_ID_RE = re.compile(r"/app/([0-9a-f]+)", re.IGNORECASE)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    clean = host.strip().lower().strip("[]")
    if clean in _LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def parse_gemini_bridge_urls(env: Mapping[str, str]) -> List[str]:
    """Parse and strictly validate loopback-only HTTP Gemini bridge URLs (Fail-Closed)."""
    raw = env.get("AIMBA_GEMINI_BRIDGE_URLS") or env.get("GEMINI_BRIDGE_URLS") or env.get("GEMINI_BRIDGE_URL") or DEFAULT_GEMINI_BRIDGE_URLS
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
            raise RuntimeError(f"Fail-Closed: Gemini bridge URL must be loopback http://<host>:<port>: {entry!r}")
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
    ms = int(raw) if raw.isdigit() else DEFAULT_GEMINI_TIMEOUT_MS
    return max(30_000, min(ms, MAX_GEMINI_FAILOVER_BUDGET_MS))


def resolve_gemini_busy_retries(env: Mapping[str, str]) -> int:
    raw = env.get("AIMBA_GEMINI_BUSY_RETRIES")
    if raw is None or not str(raw).strip():
        return DEFAULT_GEMINI_BUSY_RETRIES
    try:
        val = int(str(raw).strip())
    except ValueError:
        return DEFAULT_GEMINI_BUSY_RETRIES
    return max(0, min(val, MAX_GEMINI_BUSY_RETRIES))


def resolve_gemini_busy_backoff_seconds(env: Mapping[str, str]) -> float:
    raw = env.get("AIMBA_GEMINI_BUSY_BACKOFF_SECONDS")
    if raw is None or not str(raw).strip():
        return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    try:
        val = float(str(raw).strip())
    except ValueError:
        return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    if not math.isfinite(val) or val < 0.0:
        return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    return min(val, MAX_GEMINI_BUSY_BACKOFF_SECONDS)


def probe_gemini_bridge_health(url: str, *, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    try:
        with _no_proxy_opener().open(urllib.request.Request(f"{url}/health", method="GET"), timeout=timeout) as resp:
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
    idle = int(data["idleClients"]) if data.get("idleClients") is not None else live
    return {
        "url": url,
        "instanceId": str(data.get("instanceId") or "").strip(),
        "liveClients": live,
        "idleClients": idle,
        "inFlight": int(data.get("inFlight") or 0),
    }


def _node_key_for_info(info: Mapping[str, Any]) -> str:
    inst = str(info.get("instanceId") or "").strip()
    return inst or str(info["url"])


def _collect_unique_healthy_bridges(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
) -> List[Dict[str, Any]]:
    healthy: List[Dict[str, Any]] = []
    seen_instances: Set[str] = set()
    for u in urls:
        info = probe_fn(u)
        if info is None:
            continue
        inst = str(info.get("instanceId") or "").strip()
        if inst:
            if inst in seen_instances:
                continue
            seen_instances.add(inst)
        healthy.append(dict(info))
    if not healthy:
        raise RuntimeError("HTTP 503 Service Unavailable: No healthy Gemini bridge node available")
    return healthy


def _score_bridge_node(info: Mapping[str, Any], local_in_flight: int) -> Tuple[bool, int, int]:
    remote_in_flight = int(info.get("inFlight") or 0)
    remote_idle = int(info.get("idleClients") or 0)
    eff_in_flight = remote_in_flight + local_in_flight
    eff_idle = max(0, remote_idle - local_in_flight)
    return (eff_idle > 0, eff_idle, -eff_in_flight)


def _rank_healthy_gemini_bridges(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
) -> List[str]:
    healthy = _collect_unique_healthy_bridges(urls, probe_fn=probe_fn)
    with _BRIDGE_LOCK:
        healthy.sort(
            key=lambda x: _score_bridge_node(x, _LOCAL_IN_FLIGHT.get(_node_key_for_info(x), 0)),
            reverse=True,
        )
    return [str(item["url"]) for item in healthy]


def select_healthy_gemini_bridge(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
) -> str:
    return _rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)[0]


def _reserve_next_healthy_node(
    healthy_nodes: Sequence[Mapping[str, Any]],
    tried_keys: Set[str],
) -> Optional[Tuple[str, str]]:
    """Atomically choose the least-loaded untried node and reserve a local in-flight slot."""
    with _BRIDGE_LOCK:
        remaining = [info for info in healthy_nodes if _node_key_for_info(info) not in tried_keys]
        if not remaining:
            return None
        best = max(
            remaining,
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


def _extract_expected_approval_target(prompt: str) -> Tuple[Optional[str], Optional[str]]:
    text = prompt or ""
    idx = text.rfind("AIMBA_RELEASE_APPROVAL:")
    tail = text[idx:] if idx >= 0 else text
    owner_m = _PROMPT_APPROVAL_OWNER_RE.search(tail) or _PROMPT_APPROVAL_OWNER_RE.search(text)
    sha_m = _PROMPT_APPROVAL_SHA_RE.search(tail) or _PROMPT_APPROVAL_SHA_RE.search(text)
    owner = (owner_m.group(1) or owner_m.group(2)).upper() if owner_m else None
    sha = (sha_m.group(1) or sha_m.group(2)).lower() if sha_m else None
    return owner, sha


def detect_transient_gemini_bridge_reply(
    reply: str,
    *,
    prompt: str = "",
    expected_session_id: Optional[str] = None,
) -> Optional[str]:
    """Detect transient Gemini limit/error banners or invalid/incomplete approval replies before persisting."""
    text = (reply or "").strip()
    if not text:
        return "empty Gemini bridge reply"
    for pat in _GEMINI_TRANSIENT_REPLY_RES:
        if pat.search(text):
            return f"Gemini bridge rate/task limit reply ({pat.pattern})"
    if "AIMBA_RELEASE_APPROVAL:" in (prompt or ""):
        exp_owner, exp_sha = _extract_expected_approval_target(prompt)
        if exp_owner and exp_sha:
            temp_sid = (expected_session_id or str(uuid.uuid4())).strip()
            parsed, parse_reason = ra.parse_owner_approval(
                text,
                expected_owner=exp_owner,
                expected_sha=exp_sha,
                expected_session_id=temp_sid,
                require_expected_session_id=True,
                require_eleven_questions=prompt_requires_eleven_questions(prompt),
            )
            if parsed is None:
                return f"Gemini bridge reply rejected by structured approval guard ({parse_reason})"
        else:
            auth_text = ra.strip_non_authoritative_markdown(text)
            if not ra.APPROVAL_BLOCK_RE.search(auth_text):
                tf = ra._TRAILING_FENCED_APPROVAL_RE.search(text)
                if tf is None or not ra.APPROVAL_BLOCK_RE.search(tf.group("inner")):
                    return "Gemini bridge returned incomplete reply missing authoritative AIMBA_RELEASE_APPROVAL block"
    return None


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
                _read_response_with_deadline(exc, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, max_bytes=max_bytes)
                if deadline_monotonic is not None else exc.read(max_bytes)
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
            return _is_gemini_clients_busy_error(exc)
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


def _is_gemini_clients_busy_error(exc: BaseException) -> bool:
    """Return True ONLY on HTTP 503 whose JSON body explicitly sets errorCode/code == GEMINI_CLIENTS_BUSY."""
    if not isinstance(exc, urllib.error.HTTPError) or exc.code != 503:
        return False
    body = _read_http_error_body(exc)
    text = (body or "").strip()
    if not text or _TIMEOUT_TEXT_RE.search(f"{exc}\n{text}"):
        return False
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return False
    if not isinstance(parsed, dict):
        return False
    for key in ("errorCode", "code"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().upper() == "GEMINI_CLIENTS_BUSY"
    return False


def _sanitize_gemini_model(raw_model: Any, default: str) -> str:
    first_line = next((ln.strip() for ln in str(raw_model or "").splitlines() if ln.strip()), "")
    cleaned = re.sub(r"\s*keyboard_arrow_down\s*$", "", first_line, flags=re.IGNORECASE).strip()
    return cleaned or default


def _extract_bridge_chat_id(payload: Mapping[str, Any]) -> str:
    direct = str(payload.get("chatId") or "").strip()
    if direct:
        return direct
    m = _CHAT_URL_ID_RE.search(str(payload.get("url") or "").strip())
    return m.group(1) if m else ""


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
) -> Dict[str, Any]:
    default_socket_timeout = (timeout_ms / 1000.0) + 30.0
    effective_socket_timeout = default_socket_timeout
    if socket_timeout_seconds is not None:
        if float(socket_timeout_seconds) <= 0.0:
            raise TimeoutError("Gemini bridge socket timeout budget exhausted")
        effective_socket_timeout = min(effective_socket_timeout, float(socket_timeout_seconds))
    abs_deadline = float(deadline_monotonic) if deadline_monotonic is not None else None
    if abs_deadline is not None:
        remaining = abs_deadline - clock_fn()
        if remaining <= 0.0:
            raise TimeoutError("Gemini bridge wall-clock deadline exhausted before send")
        effective_socket_timeout = min(effective_socket_timeout, remaining)
    body = json.dumps(
        {"prompt": prompt, "mode": mode, "model": model, "newChat": True, "timeoutMs": timeout_ms},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(f"{url}/send", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with _no_proxy_opener().open(req, timeout=effective_socket_timeout) as resp:
            status = getattr(resp, "status", 200)
            raw = _read_response_with_deadline(
                resp, deadline_monotonic=abs_deadline, clock_fn=clock_fn,
            ).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        _read_http_error_body(exc, deadline_monotonic=abs_deadline, clock_fn=clock_fn)
        raise
    if status != 200:
        raise RuntimeError(f"Gemini bridge /send returned HTTP {status}")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not payload.get("ok") or not str(payload.get("reply") or "").strip():
        detail = "malformed"
        if isinstance(payload, dict):
            code = str(payload.get("errorCode") or payload.get("code") or "").strip()
            err = str(payload.get("error") or "").strip()
            detail = ": ".join(p for p in (code, err) if p) or "empty reply"
        raise RuntimeError(f"Gemini bridge /send failed or empty reply: {detail}")
    return payload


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
    resp: Any, *, deadline_monotonic: Optional[float], clock_fn: Callable[[], float], max_bytes: Optional[int] = None,
) -> bytes:
    if deadline_monotonic is None:
        return resp.read() if max_bytes is None else resp.read(max_bytes)
    read_fn = getattr(resp, "read1", None) or getattr(getattr(resp, "fp", None), "read1", None) or resp.read
    accepts_size = True
    try:
        accepts_size = bool(inspect.signature(read_fn).parameters)
    except (TypeError, ValueError):
        accepts_size = True
    chunks, total = [], 0
    def _abort_timeout() -> None:
        try: resp.close()
        except Exception: pass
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


def receipts_db_path_for(session_db: Path) -> Path:
    return session_db.parent / RECEIPTS_SUBDIR / RECEIPTS_DB_NAME


def _write_immutable_archive(archives_dir: Path, session_id: str, reply: str) -> Tuple[str, str, int]:
    archives_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(archives_dir, 0o700)
    raw = reply.encode("utf-8")
    sha = hashlib.sha256(raw).hexdigest()
    final_name = f"reply-{session_id}.md"
    tmp_name = f".reply-{session_id}.{uuid.uuid4().hex}.tmp"
    dir_fd = os.open(str(archives_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp_name, final_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return str(archives_dir / final_name), sha, len(raw)


def _ensure_private_mode(path: Path, target_mode: int) -> None:
    st = path.lstat()
    if stat.S_IMODE(st.st_mode) != target_mode:
        os.chmod(path, target_mode)


def _init_receipts_db(db_file: Path) -> sqlite3.Connection:
    with _DB_INIT_LOCK:
        if db_file.parent.is_symlink():
            raise OSError(f"gemini receipts directory must not be a symlink: {db_file.parent}")
        if db_file.is_symlink():
            raise OSError(f"gemini receipts DB must not be a symlink: {db_file}")
        db_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved = str(db_file.resolve())
        st_ino = db_file.lstat().st_ino if db_file.is_file() else -1
        already_ready = st_ino >= 0 and (resolved, st_ino) in _INITIALIZED_RECEIPTS_DBS
        if not already_ready:
            _ensure_private_mode(db_file.parent, 0o700)
            open_flags = os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(db_file), open_flags, 0o600)
            os.close(fd)
        con = sqlite3.connect(str(db_file), timeout=15.0)
        try:
            con.execute("PRAGMA busy_timeout=15000")
            if not already_ready:
                con.execute("PRAGMA journal_mode=WAL")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS gemini_owner_receipts (
                    session_id TEXT PRIMARY KEY NOT NULL, prompt_text TEXT NOT NULL, prompt_sha256 TEXT NOT NULL,
                    reply_sha256 TEXT NOT NULL, archive_path TEXT NOT NULL, archive_sha256 TEXT NOT NULL,
                    archive_size INTEGER NOT NULL CHECK(archive_size > 0), provider TEXT NOT NULL DEFAULT 'gemini',
                    model TEXT NOT NULL, mode TEXT NOT NULL, bridge_url TEXT NOT NULL,
                    bridge_chat_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
                )"""
                )
                con.execute("CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_immutable BEFORE UPDATE ON gemini_owner_receipts BEGIN SELECT RAISE(ABORT, 'gemini receipt is immutable'); END")
                con.execute("CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_no_delete BEFORE DELETE ON gemini_owner_receipts BEGIN SELECT RAISE(ABORT, 'gemini receipt cannot be deleted'); END")
                con.execute(
                    """CREATE TABLE IF NOT EXISTS gemini_pr_review_receipts (
                    review_id TEXT PRIMARY KEY NOT NULL, repo TEXT NOT NULL, pr_number INTEGER NOT NULL CHECK(pr_number > 0),
                    head_sha TEXT NOT NULL, reviewer_slot TEXT NOT NULL CHECK(reviewer_slot IN ('reviewer_1', 'reviewer_2')),
                    prompt TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, reply TEXT NOT NULL,
                    reply_sha256 TEXT NOT NULL, created_at TEXT NOT NULL, receipt_hmac TEXT NOT NULL
                )"""
                )
                con.execute("CREATE TRIGGER IF NOT EXISTS trg_gemini_pr_review_receipts_immutable BEFORE UPDATE ON gemini_pr_review_receipts BEGIN SELECT RAISE(ABORT, 'gemini pr review receipt is immutable'); END")
                con.execute("CREATE TRIGGER IF NOT EXISTS trg_gemini_pr_review_receipts_no_delete BEFORE DELETE ON gemini_pr_review_receipts BEGIN SELECT RAISE(ABORT, 'gemini pr review receipt cannot be deleted'); END")
                con.commit()
                _ensure_private_mode(db_file, 0o600)
                _INITIALIZED_RECEIPTS_DBS.add((resolved, db_file.lstat().st_ino))
        except Exception:
            con.close()
            raise
        return con


def dispatch_gemini_bridge_with_receipt(
    prompt: str,
    *,
    session_db: Path,
    env: Mapping[str, str],
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
    send_fn: Callable[..., Dict[str, Any]] = post_gemini_bridge_send,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    jitter_fn: Callable[[float, float], float] = random.uniform,
    abort_event: Optional[threading.Event] = None,
) -> Tuple[str, str, str]:
    """Dispatch single-turn Gemini Neon prompt via HA bridge with bounded failover & immutable receipt."""
    urls = parse_gemini_bridge_urls(env)
    healthy_nodes = _collect_unique_healthy_bridges(urls, probe_fn=probe_fn)
    timeout_ms = resolve_gemini_timeout_ms(env)
    busy_retries = resolve_gemini_busy_retries(env)
    busy_backoff_base = resolve_gemini_busy_backoff_seconds(env)
    model = (env.get("AIMBA_GEMINI_MODEL") or "Neon").strip() or "Neon"
    mode = (env.get("AIMBA_GEMINI_MODE") or "task").strip() or "task"
    session_id = str(uuid.uuid4())
    deadline = clock_fn() + (MAX_GEMINI_FAILOVER_BUDGET_MS / 1000.0)

    chosen = ""
    payload: Optional[Dict[str, Any]] = None
    reply = ""
    errors: List[str] = []
    tried_keys: Set[str] = set()
    busy_round = 0
    round_attempt_count = 0
    round_all_busy = True

    while True:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested during Gemini bridge dispatch")
        remaining_ms = int((deadline - clock_fn()) * 1000.0)
        if remaining_ms < 5_000:
            errors.append(f"failover wall-clock budget ({MAX_GEMINI_FAILOVER_BUDGET_MS}ms) exhausted")
            break
        reserved = _reserve_next_healthy_node(healthy_nodes, tried_keys)
        if reserved is None:
            if round_attempt_count > 0 and round_all_busy and busy_round < busy_retries:
                remaining_sec = deadline - clock_fn()
                if remaining_sec <= 5.0:
                    errors.append(f"failover wall-clock budget ({MAX_GEMINI_FAILOVER_BUDGET_MS}ms) exhausted")
                    break
                if busy_backoff_base > 0.0:
                    jitter_factor = max(0.5, min(1.5, float(jitter_fn(0.75, 1.25))))
                    raw_delay = busy_backoff_base * (busy_round + 1) * jitter_factor
                    sleep_sec = min(raw_delay, max(0.0, remaining_sec - 5.0))
                else:
                    sleep_sec = 0.0
                busy_round += 1
                if abort_event is not None and abort_event.is_set():
                    raise InterruptedError("stop requested before Gemini bridge 503 backoff")
                if sleep_sec > 0.0:
                    if abort_event is not None:
                        if abort_event.wait(timeout=sleep_sec):
                            raise InterruptedError("stop requested during Gemini bridge 503 backoff")
                    else:
                        sleep_fn(sleep_sec)
                if (deadline - clock_fn()) <= 5.0:
                    errors.append(f"failover wall-clock budget ({MAX_GEMINI_FAILOVER_BUDGET_MS}ms) exhausted")
                    break
                tried_keys.clear()
                round_attempt_count = 0
                round_all_busy = True
                continue
            break
        candidate_url, node_key = reserved
        attempt_timeout_ms = min(timeout_ms, remaining_ms)
        try:
            try:
                send_kw: Dict[str, Any] = {
                    "prompt": prompt, "model": model, "mode": mode, "timeout_ms": attempt_timeout_ms,
                }
                try:
                    send_params = inspect.signature(send_fn).parameters
                    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in send_params.values())
                    if "socket_timeout_seconds" in send_params or has_var_kw:
                        send_kw["socket_timeout_seconds"] = remaining_ms / 1000.0
                    if "deadline_monotonic" in send_params or has_var_kw:
                        send_kw["deadline_monotonic"] = deadline
                    if clock_fn is not time.monotonic and ("clock_fn" in send_params or has_var_kw):
                        send_kw["clock_fn"] = clock_fn
                except (TypeError, ValueError):
                    pass
                cand_payload = send_fn(candidate_url, **send_kw)
            except Exception as exc:
                err_body = _read_http_error_body(exc) if isinstance(exc, urllib.error.HTTPError) else ""
                body_preview = " ".join(err_body.split())[:240]
                err_detail = f"{exc} | body={body_preview}" if body_preview else str(exc)
                if not _is_safe_failover_exception(exc):
                    is_timeout = (
                        isinstance(exc, (TimeoutError, socket.timeout))
                        or (isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, (TimeoutError, socket.timeout)))
                        or (isinstance(exc, urllib.error.HTTPError) and exc.code == 504)
                        or _TIMEOUT_TEXT_RE.search(f"{exc}\n{err_body}") is not None
                    )
                    if is_timeout:
                        raise RuntimeError(
                            f"Gemini bridge request timeout on {candidate_url} "
                            f"(aborted failover to prevent duplicate submission): {type(exc).__name__}: {err_detail}"
                        ) from exc
                    raise RuntimeError(
                        f"Gemini bridge non-failover error on {candidate_url}: {type(exc).__name__}: {err_detail}"
                    ) from exc
                round_attempt_count += 1
                if not _is_gemini_clients_busy_error(exc):
                    round_all_busy = False
                errors.append(f"{candidate_url}: {type(exc).__name__}: {err_detail}")
                continue
            cand_reply = str(cand_payload["reply"])
            bad_reason = detect_transient_gemini_bridge_reply(
                cand_reply, prompt=prompt, expected_session_id=session_id
            )
            if bad_reason is not None:
                round_attempt_count += 1
                round_all_busy = False
                errors.append(f"{candidate_url}: {bad_reason}")
                continue
            chosen = candidate_url
            payload = cand_payload
            reply = cand_reply
            break
        finally:
            _release_node_slot(node_key)

    if payload is None:
        raise RuntimeError(
            "Gemini bridge transient failure across all healthy nodes (HTTP 503 Service Unavailable): "
            + "; ".join(errors)
        )

    r_db = receipts_db_path_for(session_db)
    archives_dir = r_db.parent / ARCHIVES_DIR_NAME
    archive_path, reply_sha, archive_size = _write_immutable_archive(archives_dir, session_id, reply)
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    created_at = _now_iso()
    con: Optional[sqlite3.Connection] = None
    try:
        con = _init_receipts_db(r_db)
        con.execute(
            """INSERT INTO gemini_owner_receipts
               (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                provider,model,mode,bridge_url,bridge_chat_id,created_at)
               VALUES(?,?,?,?,?,?,?,'gemini',?,?,?,?,?)""",
            (
                session_id, prompt, prompt_sha, reply_sha, archive_path, reply_sha, archive_size,
                _sanitize_gemini_model(payload.get("model"), model), str(payload.get("mode") or mode),
                chosen, _extract_bridge_chat_id(payload), created_at,
            ),
        )
        con.commit()
    except Exception:
        try:
            os.unlink(archive_path)
        except OSError as unlink_exc:
            print(f"WARNING: failed to clean orphan Gemini archive {archive_path}: {unlink_exc}", file=sys.stderr)
        raise
    finally:
        if con is not None:
            con.close()
    return session_id, "gemini", reply


def _check_receipts_trust_boundary(
    session_db: Path,
    r_db: Path,
    *,
    allow_missing: bool = False,
) -> Tuple[bool, str]:
    if r_db.parent.is_symlink():
        return False, f"gemini receipts directory must not be a symlink: {r_db.parent}"
    if r_db.is_symlink():
        return False, f"gemini receipts DB must not be a symlink: {r_db}"
    try:
        base_st = session_db.stat()
    except OSError as exc:
        return False, f"gemini receipts stat error: {exc}"
    for target, expect_dir, label in (
        (r_db.parent, True, "directory"),
        (r_db, False, "DB"),
    ):
        try:
            st = target.lstat()
        except FileNotFoundError:
            if allow_missing:
                continue
            return False, f"gemini receipts DB absent at {r_db}"
        except OSError as exc:
            return False, f"gemini receipts stat error: {exc}"
        if (expect_dir and not stat.S_ISDIR(st.st_mode)) or (not expect_dir and not stat.S_ISREG(st.st_mode)):
            return False, f"gemini receipts {label} has invalid file type: {target}"
        if st.st_uid != base_st.st_uid:
            return False, "gemini receipts UID mismatch against session_db authority"
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return False, "gemini receipts directory/DB permissions must be private (0700/0600)"
    return True, "ok"


def _read_verified_archive(r_db: Path, archive_path: str, expected_sha: str, expected_uid: int) -> Tuple[Optional[str], str]:
    try:
        ap = Path(archive_path).resolve(strict=True)
        archives_root = (r_db.parent / ARCHIVES_DIR_NAME).resolve(strict=True)
        ap.relative_to(archives_root)
        st = ap.stat()
        if st.st_uid != expected_uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return None, "gemini archive ownership/mode violates private boundary"
        raw = ap.read_bytes()
    except Exception as exc:
        return None, f"gemini archive unavailable: {exc}"
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        return None, "gemini archive SHA256 tampered"
    return raw.decode("utf-8", errors="replace"), "gemini_archive"


def verify_gemini_owner_session_in_receipts(
    session_db: Path,
    session_id: str,
    release_sha: str,
    *,
    expected_owner: str,
    expected_approval: ra.OwnerApproval,
    owner_prompt_matcher: Callable[[str, str], bool],
    expected_prompt_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    """Fail-Closed read-only verification of a Gemini Neon Owner receipt."""
    r_db = receipts_db_path_for(session_db)
    ok_tb, tb_reason = _check_receipts_trust_boundary(session_db, r_db)
    if not ok_tb:
        return False, tb_reason
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            row = con.execute(
                "SELECT prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256 "
                "FROM gemini_owner_receipts WHERE session_id=?",
                (session_id,),
            ).fetchone()
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"gemini receipts DB read error: {exc}"
    if row is None:
        return False, f"owner session {session_id} not found in gemini receipts"
    prompt_text, prompt_sha, reply_sha, archive_path, archive_sha = row
    if release_sha not in prompt_text:
        return False, f"gemini owner session {session_id} prompt not bound to {release_sha[:12]}"
    if not owner_prompt_matcher(prompt_text, expected_owner):
        return False, f"gemini owner session {session_id} prompt not bound to Owner {expected_owner}"
    actual_psha = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
    if actual_psha != prompt_sha or (expected_prompt_sha256 and actual_psha != expected_prompt_sha256):
        return False, f"gemini owner session {session_id} prompt SHA256 mismatch"
    if not reply_sha or reply_sha != archive_sha:
        return False, f"gemini owner session {session_id} reply/archive SHA256 mismatch"
    reply_text, src_or_err = _read_verified_archive(r_db, archive_path, reply_sha, session_db.stat().st_uid)
    if reply_text is None:
        return False, src_or_err
    real_approval, parse_reason = ra.parse_owner_approval(
        reply_text, expected_owner=expected_owner, expected_sha=release_sha,
        expected_session_id=session_id, require_expected_session_id=True,
        require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
    )
    if real_approval is None:
        return False, f"gemini owner session {session_id} approval parse failed: {parse_reason}"
    if (
        real_approval.owner != expected_approval.owner
        or real_approval.release_sha != expected_approval.release_sha
        or real_approval.session_id != expected_approval.session_id
        or real_approval.verdict != expected_approval.verdict
        or real_approval.rejected_prs != expected_approval.rejected_prs
    ):
        return False, f"gemini owner session {session_id} real reply disagrees with declared approval"
    return True, "ok"


def find_verified_gemini_owner_session_in_receipts(
    session_db: Path,
    release_sha: str,
    *,
    expected_owner: str,
    expected_prompt_sha256: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    forbidden_sessions: Sequence[str] = (),
) -> Optional[ra.OwnerApproval]:
    """Read-only Fail-Closed lookup of latest verified Gemini Owner APPROVE receipt (poison-pill safe)."""
    r_db = receipts_db_path_for(session_db)
    ok_tb, _ = _check_receipts_trust_boundary(session_db, r_db)
    if not ok_tb:
        return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute(
                "SELECT session_id,prompt_text,reply_sha256,archive_path,archive_sha256 "
                "FROM gemini_owner_receipts WHERE prompt_sha256=? ORDER BY rowid DESC",
                (expected_prompt_sha256,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return None
    base_uid = session_db.stat().st_uid
    for sid, prompt_text, reply_sha, archive_path, archive_sha in rows:
        if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner):
            continue
        if not reply_sha or reply_sha != archive_sha:
            return None
        reply_text, _ = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
        if reply_text is None:
            return None
        parsed, _ = ra.parse_owner_approval(
            reply_text, expected_owner=expected_owner, expected_sha=release_sha,
            expected_session_id=sid, require_expected_session_id=True,
            require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        )
        if parsed is None:
            continue
        if parsed.verdict != "APPROVE":
            return None
        if sid.lower() in forbidden:
            continue
        return parsed
    return None
