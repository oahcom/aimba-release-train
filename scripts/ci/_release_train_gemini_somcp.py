"""Fail-Closed so-mcp SQLite provenance extraction for Gemini PR review sessions."""
from __future__ import annotations

import hashlib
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


def _res_indicates_gemini(obj: Optional[Mapping[str, Any]]) -> bool:
    if not isinstance(obj, Mapping):
        return False
    return (
        str(obj.get("provider") or "").strip().lower() == "gemini"
        or str(obj.get("account") or "").strip().lower() == "gemini"
        or str(obj.get("resolved_account") or "").strip().lower() == "gemini"
    )


def is_gemini_somcp_session(
    matched_cid: str,
    cs_rows: Sequence[Tuple[Any, ...]],
    turn_res_obj: Optional[Mapping[str, Any]] = None,
    resolved_accounts: Sequence[Any] = (),
) -> bool:
    """Return True iff execution-side so-mcp evidence proves a Gemini session."""
    if str(matched_cid or "").strip().lower().startswith("gemini:"):
        return True
    for acct in resolved_accounts:
        if str(acct or "").strip().lower() == "gemini":
            return True
    for row in cs_rows:
        raw_res = row[2] if len(row) > 2 else None
        if _res_indicates_gemini(_parse_json_dict(raw_res)):
            return True
        if len(row) > 3 and str(row[3] or "").strip().lower() == "gemini":
            return True
    return _res_indicates_gemini(turn_res_obj)


def _load_verified_gemini_envelope(
    ledger: Any,
    *,
    role: str,
    sid: str,
    res_obj: Mapping[str, Any],
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Read and SHA256-verify a Gemini JSON-envelope archive file."""
    archive_path = str(res_obj.get("archive_path") or "").strip()
    if not archive_path:
        return None, f"{role} {sid} missing archive_path in Gemini so-mcp receipt"
    archive_sha = str(res_obj.get("archive_sha256") or "").strip().lower()
    if not ledger.SHA256_HEX_RE.fullmatch(archive_sha):
        return None, f"{role} {sid} missing or invalid archive_sha256 in Gemini so-mcp receipt"
    ap = Path(archive_path)
    if not ap.is_file():
        return None, f"{role} {sid} archive_path missing: {archive_path}"
    try:
        raw_bytes = ap.read_bytes()
    except OSError as exc:
        return None, f"{role} {sid} archive read error: {exc}"
    if hashlib.sha256(raw_bytes).hexdigest() != archive_sha:
        return None, f"{role} {sid} archive_sha256 tampered"
    raw_size = res_obj.get("archive_size")
    if raw_size is not None and (isinstance(raw_size, bool) or not isinstance(raw_size, int) or len(raw_bytes) != raw_size):
        return None, f"{role} {sid} archive_size mismatch"
    envelope = _parse_json_dict(raw_bytes)
    if envelope is None:
        return None, f"{role} {sid} invalid Gemini JSON-envelope archive"
    return envelope, "ok"


def _verify_gemini_json_envelope(
    ledger: Any,
    *,
    role: str,
    sid: str,
    storage_sid: str,
    prompt_text: str,
    res_obj: Mapping[str, Any],
    expected_reply_sha256: str,
    enforce_expected_reply_sha256: bool,
) -> Tuple[Optional[str], Optional[str], str]:
    """Verify a real so-mcp Gemini JSON-envelope archive (Schema A). Returns (reply_text, reply_sha256, err)."""
    envelope, load_err = _load_verified_gemini_envelope(ledger, role=role, sid=sid, res_obj=res_obj)
    if envelope is None:
        return None, None, load_err
    env_cid = str(envelope.get("conversation_id") or "").strip().lower()
    valid_cids = {c.lower() for c in gemini_somcp_candidate_ids(sid)} | {
        c.lower() for c in gemini_somcp_candidate_ids(storage_sid)
    }
    if not env_cid or env_cid not in valid_cids:
        return None, None, f"{role} {sid} archive envelope conversation_id mismatch ({env_cid!r})"
    if "prompt" in envelope and envelope.get("prompt") is not None:
        env_prompt = envelope.get("prompt")
        if not isinstance(env_prompt, str) or env_prompt != prompt_text:
            return None, None, f"{role} {sid} archive envelope prompt mismatch"
    reply_text = envelope.get("reply")
    if not isinstance(reply_text, str) or not reply_text.strip():
        return None, None, f"{role} {sid} archive envelope missing non-empty reply"
    r_sha = ledger.sha256_text(reply_text)
    res_reply_sha = str(res_obj.get("reply_sha256") or "").strip().lower()
    if res_reply_sha and r_sha != res_reply_sha:
        return None, None, f"{role} {sid} reply_sha256 mismatch against archive envelope reply"
    exp_r_sha = str(expected_reply_sha256 or "").strip().lower()
    if enforce_expected_reply_sha256 and exp_r_sha and r_sha != exp_r_sha:
        return None, None, f"{role} {sid} expected_reply_sha256 mismatch"
    return reply_text, r_sha, "ok"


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
    allow_gemini_json_envelope: bool = False,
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
    if allow_gemini_json_envelope:
        if res_obj.get("receipt_durable") is False:
            return None, f"{role} {sid} latest reply receipt_durable is False (Fail-Closed)"
        if "reply_state" in res_obj and res_obj.get("reply_state") is not None and res_obj.get("reply_state") != "captured":
            return None, f"{role} {sid} latest reply_state is {res_obj.get('reply_state')!r}, expected 'captured'"
        actual_p_sha = ledger.sha256_text(prompt_text)
        if expected_prompt_sha256 and actual_p_sha != expected_prompt_sha256.strip().lower():
            return None, f"{role} {sid} prompt_sha256 mismatch"
        archive_path = str(res_obj.get("archive_path") or "").strip()
        has_schema_b = (
            res_obj.get("reply_state") == "captured"
            and bool(res_obj.get("receipt_durable"))
            and bool(str(res_obj.get("reply_sha256") or "").strip())
        )
        if (not has_schema_b) or archive_path.lower().endswith(".json"):
            reply_text, r_sha, env_err = _verify_gemini_json_envelope(
                ledger, role=role, sid=sid, storage_sid=storage_sid,
                prompt_text=prompt_text, res_obj=res_obj,
                expected_reply_sha256=expected_reply_sha256,
                enforce_expected_reply_sha256=enforce_expected_reply_sha256,
            )
            if reply_text is None or r_sha is None:
                return None, env_err
            ok_v, v_err = strict_verdict_fn(reply_text)
            if not ok_v:
                return None, f"{role} {sid} strict verdict check failed: {v_err}"
            return {
                "session_id": sid, "prompt_sha256": actual_p_sha,
                "reply_sha256": r_sha, "reply": reply_text,
            }, "ok"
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
    tbl_row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='chatgpt_jobs'"
    ).fetchone()
    if tbl_row is None:
        return False, None, "no_chatgpt_jobs_table"
    acct_col = "resolved_account" if "resolved_account" in str(tbl_row[0] or "").lower() else "NULL"
    cands = gemini_somcp_candidate_ids(sid)
    if not cands:
        return False, None, "empty_sid"
    placeholders = ",".join("?" for _ in cands)
    q_cr = (
        f"SELECT conversation_id, status, arguments_json, result_json, {acct_col} FROM chatgpt_jobs "
        f"WHERE conversation_id IN ({placeholders}) AND operation = 'session.create' "
        "AND status = 'succeeded' ORDER BY rowid DESC"
    )
    cs_all = con.execute(q_cr, cands).fetchall()
    if not cs_all:
        return False, None, "not_found_in_somcp"
    matched_cid = str(cs_all[0][0])
    cs_rows = [(st, a, r) for cid, st, a, r, _acct in cs_all if str(cid) == matched_cid]
    resolved_accts: List[Any] = [acct for cid, _st, _a, _r, acct in cs_all if str(cid) == matched_cid]
    q_cnt = "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'"
    total_sends = int((con.execute(q_cnt, (matched_cid,)).fetchone() or [0])[0])
    turn_rows = ledger.extract_single_turn_gemini_create_row(cs_rows, total_sends)
    if turn_rows is None:
        q_sd = (
            f"SELECT arguments_json, result_json, {acct_col} FROM chatgpt_jobs "
            "WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' "
            "ORDER BY rowid DESC"
        )
        sd_all = con.execute(q_sd, (matched_cid,)).fetchall()
        turn_rows = [(a, r) for a, r, _acct in sd_all]
        resolved_accts.extend(acct for _a, _r, acct in sd_all)
    if not turn_rows:
        return True, None, f"{role} {sid} has no succeeded session.send or durable single-turn session.create in so-mcp"
    prompt_text, res_obj = ledger.find_sha_bound_send_turn(turn_rows, head_sha)
    if res_obj is None or prompt_text is None:
        return True, None, f"{role} {sid} has no succeeded turn prompt bound to head {head_sha[:12]}"
    if not is_gemini_somcp_session(matched_cid, cs_rows, res_obj, resolved_accounts=resolved_accts):
        return True, None, f"{role} {sid} so-mcp session {matched_cid} is not a Gemini session"
    rec, err = verify_somcp_turn_provenance(
        ledger, con, db_path, role=role, sid=sid, storage_sid=matched_cid,
        prompt_text=prompt_text, res_obj=res_obj, pr_number=pr_number, repo=repo,
        supersedes_commits=supersedes_commits, combine_with_commits=combine_with_commits,
        expected_prompt_sha256=expected_prompt_sha256,
        expected_reply_sha256=expected_reply_sha256,
        inline_reply=inline_reply, strict_verdict_fn=verdict_fn,
        enforce_expected_reply_sha256=True,
        allow_gemini_json_envelope=True,
    )
    return True, rec, err
