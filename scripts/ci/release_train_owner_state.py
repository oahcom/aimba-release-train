"""Fail-Closed exact-target_sha canonical Owner restart reuse with Unified Dual-DB Latest-Verdict Guard."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_eleven_questions import prompt_requires_eleven_questions

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_OWNER_ID_RE = re.compile(r"^[A-Z]$")
EPHEMERAL_STAGING_BRANCH_RE = re.compile(r"\brelease-staging/split-(\d{4}-\d{2}-\d{2})-[0-9a-f]{6,16}\b")
_VerdictRecord = Tuple[str, ra.OwnerApproval, Optional[float], int]


def canonicalize_owner_prompt_for_reuse(prompt: str) -> str:
    """Normalize ONLY ephemeral random split-staging branch suffixes for exact-SHA restart reuse."""
    return EPHEMERAL_STAGING_BRANCH_RE.sub(r"release-staging/split-\1-<ephemeral>", prompt or "")


def canonical_prompt_sha256(prompt: str) -> str:
    """Return SHA-256 of ``prompt`` with ephemeral staging-branch random suffixes normalized."""
    return hashlib.sha256(canonicalize_owner_prompt_for_reuse(prompt).encode("utf-8")).hexdigest()


def _parse_utc_timestamp(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.timestamp() if dt.tzinfo is not None else None


def _is_reject_blocking_approve(rej: _VerdictRecord, app: _VerdictRecord) -> bool:
    """Fail-Closed: block reuse if REJECT is newer, concurrent, or timestamp-incomparable across DBs."""
    rej_src, _rej_ap, rej_ts, rej_rowid = rej
    app_src, _app_ap, app_ts, app_rowid = app
    if rej_src == app_src:
        if rej_ts is not None and app_ts is not None and rej_ts != app_ts:
            return rej_ts > app_ts
        return rej_rowid > app_rowid
    if rej_ts is None or app_ts is None:
        return True
    return rej_ts >= app_ts


def _scan_gemini_receipts_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str, owner_prompt_matcher: Callable[[str, str], bool],
) -> Tuple[List[_VerdictRecord], bool]:
    from release_train_gemini_receipts import _check_receipts_trust_boundary, _read_verified_archive, receipts_db_path_for

    r_db = receipts_db_path_for(session_db)
    if not r_db.exists():
        return [], False
    if not _check_receipts_trust_boundary(session_db, r_db)[0]:
        return [], True
    base_uid = session_db.stat().st_uid
    records: List[_VerdictRecord] = []
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            rows = con.execute(
                "SELECT rowid,session_id,prompt_text,reply_sha256,archive_path,archive_sha256,created_at "
                "FROM gemini_owner_receipts WHERE instr(prompt_text, ?) > 0 ORDER BY rowid DESC",
                (release_sha,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for rowid, sid, prompt_text, reply_sha, archive_path, archive_sha, created_at in rows:
        if not owner_prompt_matcher(prompt_text, oid) or canonical_prompt_sha256(prompt_text) != canon_sha:
            continue
        if not reply_sha or reply_sha != archive_sha:
            return [], True
        reply_text, _ = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
        if reply_text is None:
            return [], True
        parsed, _ = ra.parse_owner_approval(
            reply_text, expected_owner=oid, expected_sha=release_sha,
            expected_session_id=sid, require_expected_session_id=True,
            require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        )
        if parsed is not None:  # Poison-pill safe: ignore unparseable UNKNOWN transport-error rows
            records.append(("gemini", parsed, _parse_utc_timestamp(created_at), int(rowid)))
    return records, False


def _scan_chatgpt_jobs_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
) -> Tuple[List[_VerdictRecord], bool]:
    from release_train_evidence import _resolve_verified_raw_reply, verify_owner_session_in_sqlite
    from release_train_evidence_schema import UUID_SESSION_RE

    if not session_db.is_file() or session_db.stat().st_size == 0:
        return [], False
    verify_fn = verify_owner_session_fn or verify_owner_session_in_sqlite
    records: List[_VerdictRecord] = []
    try:
        con = sqlite3.connect(f"file:{session_db}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chatgpt_jobs'").fetchone():
                return [], False
            cols = {str(r[1]) for r in con.execute("PRAGMA table_info(chatgpt_jobs)").fetchall()}
            ts_cols = [c for c in ("completed_at", "updated_at", "created_at") if c in cols]
            ts_expr = f"COALESCE({', '.join(f"NULLIF({c}, '')" for c in ts_cols)})" if ts_cols else "NULL"
            rows = con.execute(
                f"SELECT rowid,operation,conversation_id,status,arguments_json,result_json,{ts_expr} "
                "FROM chatgpt_jobs "
                "WHERE status = 'succeeded' "
                "AND operation IN ('session.send','session.create') "
                "AND instr(arguments_json, ?) > 0 "
                "ORDER BY rowid DESC",
                (release_sha,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for rowid, op, raw_sid, status, raw_args, raw_res, ts_raw in rows:
        if status != "succeeded":
            continue
        try:
            args_obj, res_obj = json.loads(raw_args or "{}"), json.loads(raw_res or "{}")
        except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
            continue
        if not (isinstance(args_obj, dict) and isinstance(res_obj, dict)):
            continue
        prompt_text = str(args_obj.get("prompt") or "")
        if op == "session.create" and prompt_text.strip().lower() in ("", "ping"):
            continue
        if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, oid) or canonical_prompt_sha256(prompt_text) != canon_sha:
            continue
        sid = str(raw_sid or "").strip()
        r_sha = str(res_obj.get("reply_sha256") or res_obj.get("archive_sha256") or "").strip()
        if not UUID_SESSION_RE.match(sid) or res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable") or not r_sha:
            continue
        reply_text, _src_or_err = _resolve_verified_raw_reply(
            db_path=session_db, role="owner", sid=sid, expected_sha256=r_sha, res_obj=res_obj, evidence={},
        )
        if reply_text is None:
            return [], True
        parsed, _ = ra.parse_owner_approval(
            reply_text, expected_owner=oid, expected_sha=release_sha,
            expected_session_id=sid, require_expected_session_id=True,
            require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        )
        if parsed is None:
            continue
        if parsed.verdict == "APPROVE" and not verify_fn(
            session_db, sid, release_sha, expected_owner=oid,
            expected_approval=parsed, comment_body=reply_text, expected_prompt_sha256=None,
        )[0]:
            continue
        records.append(("chatgpt", parsed, _parse_utc_timestamp(ts_raw), int(rowid)))
    return records, False


def find_reusable_owner_approval_in_receipts(
    session_db: Path, *, release_sha: str, expected_owner: str, expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
) -> Optional[Tuple[ra.OwnerApproval, str]]:
    """Fail-Closed unified dual-DB lookup of reusable exact-target_sha Owner APPROVE."""
    oid, r_sha = (expected_owner or "").strip().upper(), (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(r_sha) and session_db and session_db.exists()):
        return None
    canon_sha = canonical_prompt_sha256(expected_prompt)
    gem_recs, gem_blocked = _scan_gemini_receipts_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
    )
    if gem_blocked:
        return None
    gpt_recs, gpt_blocked = _scan_chatgpt_jobs_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, verify_owner_session_fn=verify_owner_session_fn,
    )
    if gpt_blocked:
        return None
    all_records = [*gem_recs, *gpt_recs]
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    rejects = [rec for rec in all_records if rec[1].verdict == "REJECT"]
    approves = [rec for rec in all_records if rec[1].verdict == "APPROVE" and rec[1].session_id.lower() not in forbidden]
    if not approves:
        return None
    approves.sort(key=lambda r: (r[2] is not None, r[2] if r[2] is not None else -1.0, r[3]), reverse=True)
    best = approves[0]
    if any(_is_reject_blocking_approve(rej, best) for rej in rejects):
        return None
    return best[1], "canonical_exact_sha"
