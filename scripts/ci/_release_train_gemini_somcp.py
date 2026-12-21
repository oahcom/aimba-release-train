"""Fail-Closed so-mcp SQLite provenance extraction for Gemini PR review sessions."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple


def gemini_somcp_candidate_ids(sid: str) -> Tuple[str, ...]:
    """Return ordered candidate conversation_ids (exact/lower + colon/hyphen alias) for so-mcp lookup."""
    raw = str(sid or "").strip()
    if not raw:
        return ()
    cands: List[str] = []
    for val in (raw, raw.lower()):
        if val not in cands:
            cands.append(val)
    low = raw.lower()
    if low.startswith(("gemini:", "gemini-")):
        alt = ("gemini-" if low.startswith("gemini:") else "gemini:") + raw[7:]
        for val in (alt, alt.lower()):
            if val not in cands:
                cands.append(val)
    return tuple(cands)


def _parse_json_dict(raw: Any) -> Optional[Dict[str, Any]]:
    try:
        obj = json.loads(raw) if raw not in (None, "", b"") else None
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def is_gemini_somcp_session(
    matched_cid: str,
    cs_rows: Sequence[Tuple[Any, Any, Any]],
    turn_res_obj: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Return True iff the matched so-mcp session is genuinely a Gemini session."""
    if str(matched_cid or "").strip().lower().startswith("gemini:"):
        return True
    for _st, raw_args, raw_res in cs_rows:
        for blob in (raw_args, raw_res):
            obj = _parse_json_dict(blob)
            if obj is not None and str(obj.get("provider") or "").strip().lower() == "gemini":
                return True
    return bool(turn_res_obj and str(turn_res_obj.get("provider") or "").strip().lower() == "gemini")


def verify_somcp_turn_provenance(
    ledger: Any,
    con: sqlite3.Connection,
    db_path: Path,
    *,
    role: str,
    sid: str,
    storage_sid: str,
    prompt_text: str,
    res_obj: Dict[str, Any],
    pr_number: Optional[int],
    repo: Optional[str],
    supersedes_commits: Sequence[str],
    combine_with_commits: Sequence[str],
    expected_prompt_sha256: str,
    expected_reply_sha256: str,
    inline_reply: str,
    strict_verdict_fn: Callable[[str], Tuple[bool, str]],
    enforce_expected_reply_sha256: bool = False,
) -> Tuple[Optional[Dict[str, str]], str]:
    """Run all Fail-Closed prompt, digest, raw-reply, and strict-verdict checks on a matched turn."""
    ok_p, p_err = ledger.validate_reviewer_prompt_bindings(
        prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo,
    )
    if not ok_p:
        return None, p_err
    ok_s, s_err = ledger.validate_supersedes_prompt_bindings(
        prompt_text, supersedes_commits, role=role, sid=sid,
    )
    if not ok_s:
        return None, s_err
    ok_c, c_err = ledger.validate_combine_prompt_bindings(
        prompt_text, combine_with_commits, role=role, sid=sid,
    )
    if not ok_c:
        return None, c_err
    actual_p_sha, r_sha, d_err = ledger.validate_reviewer_receipt_digests(
        prompt_text, res_obj, role=role, sid=sid,
        expected_prompt_sha256=expected_prompt_sha256,
        expected_reply_sha256=expected_reply_sha256,
        enforce_expected_reply_sha256=enforce_expected_reply_sha256,
    )
    if actual_p_sha is None or r_sha is None:
        return None, d_err
    reply_text, src_or_err = ledger._resolve_verified_raw_reply(
        db_path=db_path, role=role, sid=storage_sid, expected_sha256=r_sha, res_obj=res_obj,
        evidence={f"{role}_reply": inline_reply} if inline_reply else {}, con=con,
    )
    if reply_text is None:
        return None, src_or_err
    ok_v, v_err = strict_verdict_fn(reply_text)
    if not ok_v:
        return None, f"{role} {sid} strict verdict check failed: {v_err}"
    return {
        "session_id": sid,
        "prompt_sha256": actual_p_sha,
        "reply_sha256": r_sha,
        "reply": reply_text,
    }, "ok"


def extract_gemini_reviewer_receipt_from_somcp(
    ledger: Any,
    con: sqlite3.Connection,
    db_path: Path,
    *,
    role: str,
    sid: str,
    head_sha: str,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
    supersedes_commits: Sequence[str] = (),
    combine_with_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None,
    expected_prompt_sha256: str = "",
    expected_reply_sha256: str = "",
    inline_reply: str = "",
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
) -> Tuple[bool, Optional[Dict[str, str]], str]:
    """Verify a Gemini PR reviewer against so-mcp chatgpt_jobs (single-turn create or create+send).

    Returns ``(found_in_somcp, receipt_or_none, reason)``. When ``found_in_somcp`` is False,
    no succeeded ``session.create`` row exists for any candidate ID and callers may fall back
    to the HMAC ``receipts.sqlite3`` ledger. When ``found_in_somcp`` is True, failures are
    Fail-Closed and callers MUST NOT fall back.
    """
    _ = integration_commit_sha
    verdict_fn = ledger.parse_strict_final_verdict if strict_verdict_fn is None else strict_verdict_fn
    if verdict_fn is None or not callable(verdict_fn):
        return True, None, f"{role} {sid} strict_verdict_fn is required (Fail-Closed)"
    has_table = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='chatgpt_jobs'"
    ).fetchone()
    if has_table is None:
        return False, None, "no_chatgpt_jobs_table"
    cands = gemini_somcp_candidate_ids(sid)
    if not cands:
        return False, None, "empty_sid"
    placeholders = ",".join("?" for _ in cands)
    q_cr = (
        "SELECT conversation_id, status, arguments_json, result_json FROM chatgpt_jobs "
        f"WHERE conversation_id IN ({placeholders}) AND operation = 'session.create' "
        "AND status = 'succeeded' ORDER BY rowid DESC"
    )
    cs_all = con.execute(q_cr, cands).fetchall()
    if not cs_all:
        return False, None, "not_found_in_somcp"
    matched_cid = str(cs_all[0][0])
    cs_rows = [(st, a, r) for cid, st, a, r in cs_all if str(cid) == matched_cid]
    q_cnt = "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'"
    total_sends = int((con.execute(q_cnt, (matched_cid,)).fetchone() or [0])[0])
    turn_rows = ledger.extract_single_turn_gemini_create_row(cs_rows, total_sends)
    if turn_rows is None:
        q_sd = (
            "SELECT arguments_json, result_json FROM chatgpt_jobs "
            "WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' "
            "ORDER BY rowid DESC"
        )
        turn_rows = con.execute(q_sd, (matched_cid,)).fetchall()
    if not turn_rows:
        return True, None, f"{role} {sid} has no succeeded session.send or durable single-turn session.create in so-mcp"
    prompt_text, res_obj = ledger.find_sha_bound_send_turn(turn_rows, head_sha)
    if res_obj is None or prompt_text is None:
        return True, None, f"{role} {sid} has no succeeded turn prompt bound to head {head_sha[:12]}"
    if not is_gemini_somcp_session(matched_cid, cs_rows, res_obj):
        return True, None, f"{role} {sid} so-mcp session {matched_cid} is not a Gemini session"
    rec, err = verify_somcp_turn_provenance(
        ledger, con, db_path, role=role, sid=sid, storage_sid=matched_cid,
        prompt_text=prompt_text, res_obj=res_obj, pr_number=pr_number, repo=repo,
        supersedes_commits=supersedes_commits, combine_with_commits=combine_with_commits,
        expected_prompt_sha256=expected_prompt_sha256,
        expected_reply_sha256=expected_reply_sha256,
        inline_reply=inline_reply, strict_verdict_fn=verdict_fn,
        enforce_expected_reply_sha256=True,
    )
    return True, rec, err
