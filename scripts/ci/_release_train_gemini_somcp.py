"""Fail-Closed so-mcp SQLite provenance extraction for Gemini PR review sessions."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

MAX_GEMINI_ARCHIVE_BYTES = 64 * 1024 * 1024  # 64 MiB
_SOMCP_BASELINE_PREFIX_RE = re.compile(
    r"\A<!-- (?:AIMBA_BASELINE_DIGEST|SO_MCP_GLOBAL_BASELINE|SO_MCP_REPO_BASELINE): [^\r\n>]+ -->\r?\n"
)
_SOMCP_BASELINE_SEPARATOR = "\n\n---\n\n"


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


def _validate_gemini_archive_path(
    db_path: Path,
    archive_path: str,
    *,
    role: str,
    sid: str,
) -> Tuple[Optional[Path], str]:
    """Verify archive_path is a non-symlink path strictly contained in db_path.parent/gemini_archives."""
    ap = Path(archive_path)
    if not ap.is_absolute() or ".." in ap.parts:
        return None, f"{role} {sid} archive_path violates containment: {archive_path}"
    try:
        db_parent = db_path.parent.resolve(strict=True)
    except OSError as exc:
        return None, f"{role} {sid} db_path parent unresolvable: {exc}"
    archives_dir = db_parent / "gemini_archives"
    try:
        dir_st = archives_dir.lstat()
    except OSError as exc:
        return None, f"{role} {sid} gemini_archives directory unavailable: {exc}"
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return None, f"{role} {sid} gemini_archives must be a non-symlink directory"
    raw_archives_dir = db_path.parent / "gemini_archives"
    cur = ap
    reached_root = False
    while True:
        if cur == archives_dir or cur == raw_archives_dir:
            reached_root = True
            break
        try:
            cst = cur.lstat()
        except OSError as exc:
            return None, f"{role} {sid} archive_path missing: {exc}"
        if stat.S_ISLNK(cst.st_mode):
            return None, f"{role} {sid} symlink rejected in archive_path: {archive_path}"
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    if not reached_root:
        return None, f"{role} {sid} archive_path outside gemini_archives: {archive_path}"
    try:
        resolved = ap.resolve(strict=True)
        resolved.relative_to(db_parent)
        rel = resolved.relative_to(archives_dir)
    except (OSError, ValueError):
        return None, f"{role} {sid} archive_path escapes db_path.parent/gemini_archives: {archive_path}"
    if not rel.parts:
        return None, f"{role} {sid} archive_path must reference a file inside gemini_archives"
    return ap, "ok"


def _read_bounded_nofollow_file(
    ap: Path,
    raw_size: Any,
    *,
    role: str,
    sid: str,
) -> Tuple[Optional[bytes], str]:
    """Open archive with O_NOFOLLOW, validate S_ISREG and size bounds before reading."""
    if raw_size is not None and (
        isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0 or raw_size > MAX_GEMINI_ARCHIVE_BYTES
    ):
        return None, f"{role} {sid} archive_size mismatch"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(ap), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, f"{role} {sid} symlink rejected on archive open: {ap}"
        return None, f"{role} {sid} archive read error: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"{role} {sid} archive_path is not a regular file"
        if st.st_size > MAX_GEMINI_ARCHIVE_BYTES:
            return None, f"{role} {sid} archive exceeds {MAX_GEMINI_ARCHIVE_BYTES} bytes limit"
        if raw_size is not None and st.st_size != raw_size:
            return None, f"{role} {sid} archive_size mismatch"
        buf = bytearray()
        while len(buf) <= MAX_GEMINI_ARCHIVE_BYTES:
            chunk = os.read(fd, min(65536, MAX_GEMINI_ARCHIVE_BYTES + 1 - len(buf)))
            if not chunk:
                break
            buf.extend(chunk)
        if len(buf) > MAX_GEMINI_ARCHIVE_BYTES:
            return None, f"{role} {sid} archive read exceeded {MAX_GEMINI_ARCHIVE_BYTES} bytes limit"
        if raw_size is not None and len(buf) != raw_size:
            return None, f"{role} {sid} archive_size mismatch"
        return bytes(buf), "ok"
    except OSError as exc:
        return None, f"{role} {sid} archive read error: {exc}"
    finally:
        os.close(fd)


def _load_verified_gemini_envelope(
    ledger: Any,
    db_path: Path,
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
    ap, path_err = _validate_gemini_archive_path(db_path, archive_path, role=role, sid=sid)
    if ap is None:
        return None, path_err
    raw_bytes, read_err = _read_bounded_nofollow_file(ap, res_obj.get("archive_size"), role=role, sid=sid)
    if raw_bytes is None:
        return None, read_err
    if hashlib.sha256(raw_bytes).hexdigest() != archive_sha:
        return None, f"{role} {sid} archive_sha256 tampered"
    envelope = _parse_json_dict(raw_bytes)
    if envelope is None:
        return None, f"{role} {sid} invalid Gemini JSON-envelope archive"
    return envelope, "ok"


def _envelope_prompt_matches(envelope: Mapping[str, Any], env_prompt: str, prompt_text: str) -> bool:
    """Accept exact prompt match or so-mcp Turn-1 baseline-prefixed prompt on session.create only."""
    if env_prompt == prompt_text:
        return True
    if envelope.get("operation") != "session.create":
        return False
    if not _SOMCP_BASELINE_PREFIX_RE.match(env_prompt):
        return False
    suffix = f"{_SOMCP_BASELINE_SEPARATOR}{prompt_text}"
    return len(env_prompt) > len(suffix) and env_prompt.endswith(suffix)


def _verify_gemini_json_envelope(
    ledger: Any,
    db_path: Path,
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
    envelope, load_err = _load_verified_gemini_envelope(ledger, db_path, role=role, sid=sid, res_obj=res_obj)
    if envelope is None:
        return None, None, load_err
    env_cid = str(envelope.get("conversation_id") or "").strip().lower()
    valid_cids = {c.lower() for c in gemini_somcp_candidate_ids(sid)} | {
        c.lower() for c in gemini_somcp_candidate_ids(storage_sid)
    }
    if not env_cid or env_cid not in valid_cids:
        return None, None, f"{role} {sid} archive envelope conversation_id mismatch ({env_cid!r})"
    env_prompt = envelope.get("prompt")
    if not isinstance(env_prompt, str) or not env_prompt.strip():
        return None, None, f"{role} {sid} archive envelope missing non-empty prompt"
    if not _envelope_prompt_matches(envelope, env_prompt, prompt_text):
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


def _try_verify_gemini_envelope_turn(
    ledger: Any,
    db_path: Path,
    *,
    role: str,
    sid: str,
    storage_sid: str,
    prompt_text: str,
    res_obj: Mapping[str, Any],
    expected_prompt_sha256: str,
    expected_reply_sha256: str,
    strict_verdict_fn: Callable[[str], Tuple[bool, str]],
    enforce_expected_reply_sha256: bool,
) -> Tuple[bool, Optional[Dict[str, str]], str]:
    """Handle Gemini JSON-envelope (Schema A) turn verification. Returns (handled, receipt_or_none, err)."""
    if "receipt_durable" in res_obj and res_obj.get("receipt_durable") is not True:
        return (
            True,
            None,
            f"{role} {sid} latest reply receipt_durable is {res_obj.get('receipt_durable')!r}, expected True (Fail-Closed)",
        )
    if "reply_state" in res_obj and res_obj.get("reply_state") is not None and res_obj.get("reply_state") != "captured":
        return True, None, f"{role} {sid} latest reply_state is {res_obj.get('reply_state')!r}, expected 'captured'"
    actual_p_sha = ledger.sha256_text(prompt_text)
    if expected_prompt_sha256 and actual_p_sha != expected_prompt_sha256.strip().lower():
        return True, None, f"{role} {sid} prompt_sha256 mismatch"
    archive_path = str(res_obj.get("archive_path") or "").strip()
    has_schema_b = (
        res_obj.get("reply_state") == "captured"
        and res_obj.get("receipt_durable") is True
        and bool(str(res_obj.get("reply_sha256") or "").strip())
    )
    if has_schema_b and not archive_path.lower().endswith(".json"):
        return False, None, "use_schema_b"
    reply_text, r_sha, env_err = _verify_gemini_json_envelope(
        ledger, db_path, role=role, sid=sid, storage_sid=storage_sid,
        prompt_text=prompt_text, res_obj=res_obj,
        expected_reply_sha256=expected_reply_sha256,
        enforce_expected_reply_sha256=enforce_expected_reply_sha256,
    )
    if reply_text is None or r_sha is None:
        return True, None, env_err
    ok_v, v_err = strict_verdict_fn(reply_text)
    if not ok_v:
        return True, None, f"{role} {sid} strict verdict check failed: {v_err}"
    return True, {
        "session_id": sid, "prompt_sha256": actual_p_sha,
        "reply_sha256": r_sha, "reply": reply_text,
    }, "ok"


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
        handled, rec_env, err_env = _try_verify_gemini_envelope_turn(
            ledger, db_path, role=role, sid=sid, storage_sid=storage_sid,
            prompt_text=prompt_text, res_obj=res_obj,
            expected_prompt_sha256=expected_prompt_sha256,
            expected_reply_sha256=expected_reply_sha256,
            strict_verdict_fn=strict_verdict_fn,
            enforce_expected_reply_sha256=enforce_expected_reply_sha256,
        )
        if handled:
            return rec_env, err_env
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
