"""Fail-Closed HA Gemini Neon bridge dispatch and private immutable receipt ledger."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import stat
import sys
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_owner_state import (
    ensure_owner_scope_index_schema,
    record_owner_scope_index_row,
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3391,http://127.0.0.1:3392"
DEFAULT_GEMINI_TIMEOUT_MS = 840_000
RECEIPTS_SUBDIR = "aimba-gemini-receipts"
RECEIPTS_DB_NAME = "receipts.sqlite3"
ARCHIVES_DIR_NAME = "archives"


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


def parse_gemini_bridge_urls(env: Dict[str, str]) -> List[str]:
    """Parse and strictly validate loopback-only HTTP Gemini bridge URLs (Fail-Closed)."""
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
    seen = set()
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


def resolve_gemini_timeout_ms(env: Dict[str, str]) -> int:
    raw = (
        env.get("AIMBA_GEMINI_SEND_TIMEOUT_MS")
        or env.get("GEMINI_BRIDGE_SEND_TIMEOUT_MS")
        or str(DEFAULT_GEMINI_TIMEOUT_MS)
    ).strip()
    ms = int(raw) if raw.isdigit() else DEFAULT_GEMINI_TIMEOUT_MS
    return max(30_000, min(ms, 900_000))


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
    return {"url": url, "liveClients": live, "idleClients": idle, "inFlight": int(data.get("inFlight") or 0)}


_GEMINI_TRANSIENT_REPLY_RES = (
    re.compile(r"too\s+many\s+tasks\s+running", re.IGNORECASE),
    re.compile(r"please\s+wait\s+for\s+some\s+to\s+complete", re.IGNORECASE),
    re.compile(r"reached\s+your\s+(?:task|usage|message)\s+limit", re.IGNORECASE),
    re.compile(r"something\s+went\s+wrong.*try\s+again", re.IGNORECASE | re.DOTALL),
)
_GEMINI_SIDEBAR_SCRAPE_TAIL_RE = re.compile(r"(?:^|\n)Gemini\s*(?:说|said)\s*$", re.IGNORECASE)


def _rank_healthy_gemini_bridges(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
) -> List[str]:
    healthy = [info for u in urls if (info := probe_fn(u)) is not None]
    if not healthy:
        raise RuntimeError("No healthy Gemini bridge node available")
    healthy.sort(key=lambda x: (x["idleClients"] > 0, x["idleClients"], -x["inFlight"]), reverse=True)
    return [str(item["url"]) for item in healthy]


def select_healthy_gemini_bridge(
    urls: Sequence[str],
    *,
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
) -> str:
    return _rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)[0]


def detect_transient_gemini_bridge_reply(reply: str, *, prompt: str = "") -> Optional[str]:
    """Detect transient Gemini UI limit/error banners or sidebar scrapes before persisting receipts."""
    text = (reply or "").strip()
    if not text:
        return "empty Gemini bridge reply"
    for pat in _GEMINI_TRANSIENT_REPLY_RES:
        if pat.search(text):
            return f"Gemini bridge rate/task limit reply ({pat.pattern})"
    expects_approval_block = "AIMBA_RELEASE_APPROVAL:" in (prompt or "")
    if expects_approval_block and "AIMBA_RELEASE_APPROVAL:" not in text:
        if _GEMINI_SIDEBAR_SCRAPE_TAIL_RE.search(text):
            return "Gemini bridge returned incomplete sidebar/UI scrape without AIMBA_RELEASE_APPROVAL block"
    return None


def post_gemini_bridge_send(
    url: str, *, prompt: str, model: str = "Neon", mode: str = "task", timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
) -> Dict[str, Any]:
    body = json.dumps(
        {"prompt": prompt, "mode": mode, "model": model, "newChat": True, "timeoutMs": timeout_ms},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(f"{url}/send", data=body, headers={"Content-Type": "application/json"}, method="POST")
    with _no_proxy_opener().open(req, timeout=(timeout_ms / 1000.0) + 30.0) as resp:
        status = getattr(resp, "status", 200)
        raw = resp.read().decode("utf-8", errors="replace")
    if status != 200:
        raise RuntimeError(f"Gemini bridge /send returned HTTP {status}")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not payload.get("ok") or not str(payload.get("reply") or "").strip():
        raise RuntimeError(f"Gemini bridge /send failed or empty reply: {payload.get('error') if isinstance(payload, dict) else 'malformed'}")
    return payload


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


def _init_receipts_db(db_file: Path) -> sqlite3.Connection:
    db_file.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(db_file.parent, 0o700)
    con = sqlite3.connect(str(db_file), timeout=15.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=15000")
    con.execute(
        """CREATE TABLE IF NOT EXISTS gemini_owner_receipts (
            session_id TEXT PRIMARY KEY NOT NULL,
            prompt_text TEXT NOT NULL,
            prompt_sha256 TEXT NOT NULL,
            reply_sha256 TEXT NOT NULL,
            archive_path TEXT NOT NULL,
            archive_sha256 TEXT NOT NULL,
            archive_size INTEGER NOT NULL CHECK(archive_size > 0),
            provider TEXT NOT NULL DEFAULT 'gemini',
            model TEXT NOT NULL,
            mode TEXT NOT NULL,
            bridge_url TEXT NOT NULL,
            bridge_chat_id TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )"""
    )
    con.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_immutable "
        "BEFORE UPDATE ON gemini_owner_receipts "
        "BEGIN SELECT RAISE(ABORT, 'gemini receipt is immutable'); END"
    )
    con.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_no_delete "
        "BEFORE DELETE ON gemini_owner_receipts "
        "BEGIN SELECT RAISE(ABORT, 'gemini receipt cannot be deleted'); END"
    )
    ensure_owner_scope_index_schema(con)
    con.commit()
    try:
        os.chmod(db_file, 0o600)
    except OSError:
        pass
    return con


def dispatch_gemini_bridge_with_receipt(
    prompt: str,
    *,
    session_db: Path,
    env: Dict[str, str],
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
    send_fn: Callable[..., Dict[str, Any]] = post_gemini_bridge_send,
) -> Tuple[str, str, str]:
    """Dispatch single-turn Gemini Neon prompt via HA bridge with multi-node failover & receipt."""
    urls = parse_gemini_bridge_urls(env)
    ranked_urls = _rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)
    timeout_ms = resolve_gemini_timeout_ms(env)
    model = (env.get("AIMBA_GEMINI_MODEL") or "Neon").strip() or "Neon"
    mode = (env.get("AIMBA_GEMINI_MODE") or "task").strip() or "task"
    chosen = ""
    payload: Optional[Dict[str, Any]] = None
    reply = ""
    errors: List[str] = []
    for candidate_url in ranked_urls:
        try:
            cand_payload = send_fn(
                candidate_url, prompt=prompt, model=model, mode=mode, timeout_ms=timeout_ms
            )
            cand_reply = str(cand_payload["reply"])
            bad_reason = detect_transient_gemini_bridge_reply(cand_reply, prompt=prompt)
            if bad_reason is not None:
                errors.append(f"{candidate_url}: {bad_reason}")
                continue
            chosen = candidate_url
            payload = cand_payload
            reply = cand_reply
            break
        except Exception as exc:
            errors.append(f"{candidate_url}: {type(exc).__name__}: {exc}")
            continue
    if payload is None:
        raise RuntimeError(
            "Gemini bridge transient failure across all healthy nodes (503 retryable): "
            + "; ".join(errors)
        )
    session_id = str(uuid.uuid4())
    r_db = receipts_db_path_for(session_db)
    archives_dir = r_db.parent / ARCHIVES_DIR_NAME
    archive_path, reply_sha, archive_size = _write_immutable_archive(archives_dir, session_id, reply)
    prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    con = _init_receipts_db(r_db)
    created_at = _now_iso()
    try:
        con.execute(
            """INSERT INTO gemini_owner_receipts
               (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                provider,model,mode,bridge_url,bridge_chat_id,created_at)
               VALUES(?,?,?,?,?,?,?,'gemini',?,?,?,?,?)""",
            (
                session_id, prompt, prompt_sha, reply_sha, archive_path, reply_sha, archive_size,
                str(payload.get("model") or model), str(payload.get("mode") or mode),
                chosen, str(payload.get("chatId") or "").strip(), created_at,
            ),
        )
        record_owner_scope_index_row(
            con,
            session_id=session_id,
            prompt=prompt,
            reply=reply,
            env=env,
            created_at=created_at,
        )
        con.commit()
    finally:
        con.close()
    return session_id, "gemini", reply


def _check_receipts_trust_boundary(session_db: Path, r_db: Path) -> Tuple[bool, str]:
    if not r_db.is_file():
        return False, f"gemini receipts DB absent at {r_db}"
    try:
        base_st = session_db.stat()
        dir_st = r_db.parent.stat()
        db_st = r_db.stat()
    except OSError as exc:
        return False, f"gemini receipts stat error: {exc}"
    if dir_st.st_uid != base_st.st_uid or db_st.st_uid != base_st.st_uid:
        return False, "gemini receipts UID mismatch against session_db authority"
    if (stat.S_IMODE(dir_st.st_mode) & 0o077) != 0 or (stat.S_IMODE(db_st.st_mode) & 0o077) != 0:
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
    """Read-only Fail-Closed lookup of latest verified Gemini Owner APPROVE receipt."""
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
        )
        if parsed is None or parsed.verdict != "APPROVE":
            return None
        if sid.lower() in forbidden:
            continue
        return parsed
    return None
