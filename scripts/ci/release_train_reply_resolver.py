"""Verifiable raw ChatGPT reply resolution from archive, JSONL, SQLite snapshot, or inline evidence."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_mod = sys.modules.setdefault("release_train_reply_resolver", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_reply_resolver") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_reply_resolver"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_reply_resolver"):
        _scripts_ci_pkg.release_train_reply_resolver = sys.modules["scripts.ci.release_train_reply_resolver"]


def _resolve_reply_from_archive(role: str, sid: str, expected_sha256: str, res_obj: Dict[str, Any]) -> Tuple[bool, Optional[str], str]:
    archive_path = str(res_obj.get("archive_path") or "").strip()
    if not archive_path:
        return False, None, ""
    ap = Path(archive_path)
    if not ap.is_file():
        return True, None, f"{role} {sid} archive_path missing: {archive_path}"
    try:
        reply_bytes = ap.read_bytes()
    except OSError as exc:
        return True, None, f"{role} {sid} archive read error: {exc}"
    if hashlib.sha256(reply_bytes).hexdigest() != expected_sha256:
        return True, None, f"{role} {sid} archive SHA256 tampered"
    return True, reply_bytes.decode("utf-8", errors="replace"), "archive_path"


def _resolve_reply_from_jsonl(db_path: Path, role: str, sid: str, expected_sha256: str) -> Optional[str]:
    conv_log = db_path.parent / "chatgpt-session-ops" / "logs" / "conversations" / f"{sid}.jsonl"
    if not conv_log.is_file():
        return None
    try:
        lines = conv_log.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    for line in lines:
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return None
        candidate = entry.get("reply") if isinstance(entry, dict) else None
        if isinstance(candidate, str) and candidate and hashlib.sha256(candidate.encode("utf-8")).hexdigest() == expected_sha256:
            print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_jsonl (sha256={expected_sha256[:12]})", file=sys.stderr)
            return candidate
    return None


def _resolve_reply_from_snapshot(db_path: Path, role: str, sid: str, expected_sha256: str) -> Optional[str]:
    if not db_path.is_file():
        return None
    try:
        snap_con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            snap_row = snap_con.execute(
                "SELECT messages_json FROM chatgpt_conversation_snapshots WHERE conversation_id = ? LIMIT 1",
                (sid,),
            ).fetchone()
        finally:
            snap_con.close()
        msgs = json.loads(snap_row[0]) if (snap_row and snap_row[0]) else None
    except (sqlite3.Error, json.JSONDecodeError):
        return None
    if not isinstance(msgs, list):
        return None
    for msg in reversed(msgs):
        if not isinstance(msg, dict) or str(msg.get("role") or "").lower() != "assistant":
            continue
        candidate = msg.get("content")
        if isinstance(candidate, str) and candidate and hashlib.sha256(candidate.encode("utf-8")).hexdigest() == expected_sha256:
            print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_snapshot (sha256={expected_sha256[:12]})", file=sys.stderr)
            return candidate
    return None


def _resolve_reply_from_inline(role: str, sid: str, expected_sha256: str, evidence: Dict[str, str]) -> Tuple[bool, Optional[str], str]:
    inline_reply = evidence.get(f"{role}_reply")
    if not isinstance(inline_reply, str) or not inline_reply:
        return False, None, ""
    if hashlib.sha256(inline_reply.encode("utf-8")).hexdigest() != expected_sha256:
        return True, None, f"{role} {sid} inline reply SHA256 mismatch against so-mcp receipt"
    print(f"WARNING: {role} {sid} raw reply resolved via fallback=inline_evidence (sha256={expected_sha256[:12]})", file=sys.stderr)
    return True, inline_reply, "inline_evidence"


def _resolve_verified_raw_reply(
    *,
    db_path: Path,
    role: str,
    sid: str,
    expected_sha256: str,
    res_obj: Dict[str, Any],
    evidence: Dict[str, str],
) -> Tuple[Optional[str], str]:
    """Resolve raw reply text from a verifiable source and require exact SHA256 match (Fail-Closed)."""
    handled, text, src_or_err = _resolve_reply_from_archive(role, sid, expected_sha256, res_obj)
    if handled:
        return text, src_or_err
    text = _resolve_reply_from_jsonl(db_path, role, sid, expected_sha256)
    if text is not None:
        return text, "conversation_jsonl"
    text = _resolve_reply_from_snapshot(db_path, role, sid, expected_sha256)
    if text is not None:
        return text, "conversation_snapshot"
    handled, text, src_or_err = _resolve_reply_from_inline(role, sid, expected_sha256, evidence)
    if handled:
        return text, src_or_err
    return None, f"{role} {sid} missing verifiable raw reply text for reply_sha256 {expected_sha256[:12]}"
