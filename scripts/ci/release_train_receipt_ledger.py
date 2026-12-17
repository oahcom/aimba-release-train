#!/usr/bin/env python3
"""Fail-Closed HA Gemini bridge dispatch, immutable receipt ledger, and SQLite provenance primitives."""
from __future__ import annotations
import argparse, hashlib, hmac, inspect, json, os, random, re, sqlite3, stat, sys, threading, time, urllib.request, uuid
from collections import OrderedDict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple
sys.modules.setdefault("release_train_receipt_ledger", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_receipt_ledger", sys.modules[__name__])
if __package__:
    from . import release_train_common as _common
    from .release_train_eleven_questions import prompt_requires_eleven_questions
    from . import _release_train_http_deadline as _http
else:
    import release_train_common as _common
    from release_train_eleven_questions import prompt_requires_eleven_questions
    import _release_train_http_deadline as _http

extract_single_turn_gemini_create_row = _common.extract_single_turn_gemini_create_row
parse_strict_final_verdict = _common.parse_strict_final_verdict
_validate_repo_slug = _common.validate_repo_slug
for _src, _names in (
    (_common, ("HEX40_RE", "HEX_SHA_RE", "SHA256_HEX_RE", "UUID_SESSION_RE", "NON_CHATGPT_WORKER_RE", "GEMINI_REVIEWER_RE", "_REPO_NAME_RE", "CHATGPT_REVIEW_PROVIDERS", "GEMINI_REVIEW_PROVIDERS", "ALLOWED_REVIEW_PROVIDERS", "validate_repo_slug", "normalize_review_provider", "is_gemini_review_provider", "resolve_reviewer_providers", "validate_session_ids")),
    (_http, ("DEFAULT_GEMINI_BRIDGE_URLS", "DEFAULT_GEMINI_TIMEOUT_MS", "MAX_GEMINI_FAILOVER_BUDGET_MS", "DEFAULT_GEMINI_BUSY_RETRIES", "MAX_GEMINI_BUSY_RETRIES", "DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS", "MAX_GEMINI_BUSY_BACKOFF_SECONDS", "_BRIDGE_LOCK", "_LOCAL_IN_FLIGHT", "_TIMEOUT_TEXT_RE", "_is_loopback_host", "_is_gemini_clients_busy_error", "_is_safe_failover_exception", "_read_http_error_body", "_read_response_with_deadline", "parse_gemini_bridge_urls", "resolve_gemini_timeout_ms", "resolve_gemini_busy_retries", "resolve_gemini_busy_backoff_seconds", "_node_key_for_info", "_score_bridge_node", "_reserve_next_healthy_node", "_release_node_slot", "_sanitize_gemini_model", "_extract_bridge_chat_id", "_build_send_kwargs")),
):
    globals().update({n: getattr(_src, n) for n in _names})

class _RA:
    """Lazy proxy for owner_verdict (avoids startup cycle via owner_rejection)."""
    def __getattr__(self, k: str) -> Any:
        mod = sys.modules.get("owner_verdict") or sys.modules.get("scripts.ci.owner_verdict")
        if mod is None:
            mod = __import__(f"{__package__}.owner_verdict", fromlist=["owner_verdict"]) if __package__ else __import__("owner_verdict")
        return getattr(mod, k)


ra: Any = _RA()

REVIEW_PROMPT_INTENT_RE = _REVIEW_PROMPT_INTENT_RE = re.compile(r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验", re.I)
_PROMPT_EXPLICIT_OWNER_RE = _PROMPT_APPROVAL_OWNER_RE = re.compile(r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-K])\b|^\s*owner\s*:\s*([A-K])\b)", re.I | re.M)
_OWNER_FIELD_RE = re.compile(r"^(?:Owner\s+)?([A-K])$", re.I)
_PR_REVIEW_SLOTS = frozenset({"reviewer_1", "reviewer_2"})
RECEIPTS_SUBDIR = "aimba-gemini-receipts"
RECEIPTS_DB_NAME = "receipts.sqlite3"
ARCHIVES_DIR_NAME = "archives"
PR_REVIEW_RECEIPTS_TABLE = "gemini_pr_review_receipts"
HMAC_KEY_FILE_ENV = "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE"
DEFAULT_HMAC_KEY_FILE = "/etc/aimba/gemini-receipt-hmac.key"
_ALLOWED_SELF_KEY_MODES = frozenset({0o400, 0o600})
_ALLOWED_ROOT_EUID_KEY_MODES = frozenset({0o400, 0o600, 0o440})
_ALLOWED_ROOT_SHARED_KEY_MODE = 0o440
_MIN_HMAC_KEY_BYTES = 16
_MAX_HMAC_KEY_FILE_BYTES = 4096
_RECEIPT_HMAC_DOMAIN = "aimba-gemini-pr-review-receipt-v1"
_RO_SQLITE_ACTIONS = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION})
_DB_INIT_LOCK = threading.Lock()
_INITIALIZED_RECEIPTS_DBS: Set[Tuple[str, int]] = set()
RECEIPT_VERIFY_CACHE_MAX_ENV, DEFAULT_RECEIPT_VERIFY_CACHE_MAX, MAX_RECEIPT_VERIFY_CACHE_MAX = "AIMBA_RECEIPT_VERIFY_CACHE_MAX", 2048, 16384
_RECEIPT_VERIFY_CACHE_LOCK = threading.Lock()
_RECEIPT_VERIFY_CACHE: "OrderedDict[Tuple[Any, ...], Any]" = OrderedDict()
def _resolve_receipt_verify_cache_max() -> int:
    raw = (os.environ.get(RECEIPT_VERIFY_CACHE_MAX_ENV) or "").strip()
    try:
        val = int(raw) if raw else DEFAULT_RECEIPT_VERIFY_CACHE_MAX
    except ValueError:
        return DEFAULT_RECEIPT_VERIFY_CACHE_MAX
    return max(0, min(MAX_RECEIPT_VERIFY_CACHE_MAX, val))
def _clear_receipt_verify_cache() -> None:
    with _RECEIPT_VERIFY_CACHE_LOCK:
        _RECEIPT_VERIFY_CACHE.clear()
def _path_stat_fp(path: Optional[Path], kind: str = "stat") -> Optional[Tuple[int, ...]]:
    try:
        st = (os.stat(str(path)) if kind == "stat" else os.lstat(str(path))) if path is not None else None
    except OSError:
        return None
    if st is None:
        return None
    base = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid) if kind == "dir" else (base + (st.st_mode, st.st_uid, st.st_gid) if kind == "lstat" else base)
def _sqlite_db_fingerprint(db_path: Path, *, include_mode_owner: bool = False) -> Tuple[Any, ...]:
    s = str(db_path)
    return (s, _path_stat_fp(db_path, "lstat" if include_mode_owner else "stat"), _path_stat_fp(Path(f"{s}-wal")), _path_stat_fp(Path(f"{s}-shm")))
def _sqlite_fp_unchanged_after_ro_open(before: Tuple[Any, ...], after: Tuple[Any, ...]) -> bool:
    return before[0] == after[0] and before[1] == after[1] and (before[2] == after[2] or (before[2] is None and after[2] is not None and after[2][3] == 0))
def _receipt_cache_get(key: Tuple[Any, ...]) -> Tuple[bool, Any]:
    if _resolve_receipt_verify_cache_max() <= 0:
        return False, None
    with _RECEIPT_VERIFY_CACHE_LOCK:
        if key not in _RECEIPT_VERIFY_CACHE:
            return False, None
        _RECEIPT_VERIFY_CACHE.move_to_end(key)
        val = _RECEIPT_VERIFY_CACHE[key]
        return True, (dict(val) if isinstance(val, dict) else val)
def _receipt_cache_put(key: Tuple[Any, ...], value: Any) -> None:
    if (max_entries := _resolve_receipt_verify_cache_max()) <= 0:
        return
    with _RECEIPT_VERIFY_CACHE_LOCK:
        _RECEIPT_VERIFY_CACHE[key] = dict(value) if isinstance(value, dict) else value
        _RECEIPT_VERIFY_CACHE.move_to_end(key)
        while len(_RECEIPT_VERIFY_CACHE) > max_entries:
            _RECEIPT_VERIFY_CACHE.popitem(last=False)
def _receipt_cache_store_if_stable(ns: str, dbs: Sequence[Tuple[Optional[Path], bool]], before_fps: Sequence[Optional[Tuple[Any, ...]]], tail: Tuple[Any, ...], value: Any) -> None:
    after_fps = tuple(_sqlite_db_fingerprint(p, include_mode_owner=m) if p is not None else None for p, m in dbs)
    if all((b is None and a is None) or (b is not None and a is not None and _sqlite_fp_unchanged_after_ro_open(b, a)) for b, a in zip(before_fps, after_fps)):
        _receipt_cache_put((ns,) + after_fps + tail, value)
_hashable_approval_sig = lambda a: tuple(tuple(x) if isinstance(x, list) else x for x in _approval_sig(a))
_GEMINI_TRANSIENT_REPLY_RES = (
    re.compile(r"too\s+many\s+tasks\s+running", re.I),
    re.compile(r"please\s+wait\s+for\s+some\s+to\s+complete", re.I),
    re.compile(r"reached\s+your\s+(?:task|usage|message)\s+limit", re.I),
    re.compile(r"something\s+went\s+wrong.*try\s+again", re.I | re.S),
    re.compile(r"\b(?:gemini_task_limit|resource_exhausted)\b", re.I),
)
_PROMPT_APPROVAL_SHA_RE = re.compile(r"(?:^\s*release_sha\s*:\s*`?([0-9a-fA-F]{40})`?\b|Candidate\s+HEAD\s+SHA[^`\n]*`([0-9a-fA-F]{40})`)", re.I | re.M)

def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
def _json_dict(raw: Any) -> Optional[Dict[str, Any]]:
    try:
        obj = json.loads(raw) if raw not in (None, "", b"") else None
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    return obj if isinstance(obj, dict) else None
def _readonly_sqlite_authorizer(action: int, *_args: Any) -> int:
    return sqlite3.SQLITE_OK if action in _RO_SQLITE_ACTIONS else sqlite3.SQLITE_DENY
def open_readonly_sqlite(db_path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=timeout)
    try:
        con.set_authorizer(_readonly_sqlite_authorizer)
    except Exception:
        con.close()
        raise
    return con
def owner_prompt_matches(prompt_text: str, expected_owner: str) -> bool:
    if not (oid := (expected_owner or "").strip().upper()):
        return False
    explicit = {(m.group(1) or m.group(2)).upper() for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(prompt_text or "")}
    return (explicit == {oid}) if explicit else bool(re.search(rf"\bOwner\s+{re.escape(oid)}\b", prompt_text or "", re.I))
_approval_sig = lambda a: (a.owner, a.release_sha, a.session_id, a.verdict, a.rejected_prs)
_owner_prompt_matches = owner_prompt_matches
def validate_reviewer_prompt_bindings(prompt_text: str, *, role: str, sid: str, pr_number: Optional[int] = None, repo: Optional[str] = None) -> Tuple[bool, str]:
    if not REVIEW_PROMPT_INTENT_RE.search(prompt_text):
        return False, f"{role} {sid} prompt lacks PR review/audit instructions (Fail-Closed)"
    ev_pr = str(pr_number) if pr_number is not None else ""
    if ev_pr.isdigit() and not re.search(rf"(?:#|\bPR\s*#?|\bpull/){re.escape(ev_pr)}\b", prompt_text, re.I):
        return False, f"{role} {sid} prompt is not bound to PR #{ev_pr}"
    if (target_repo := (repo or "").strip()) and target_repo.lower() not in prompt_text.lower():
        return False, f"{role} {sid} prompt is not bound to repository {target_repo}"
    return True, "ok"
def validate_reviewer_receipt_digests(
    prompt_text: str, res_obj: Mapping[str, Any], *,
    role: str, sid: str, expected_prompt_sha256: str = "", expected_reply_sha256: str = "",
) -> Tuple[Optional[str], Optional[str], str]:
    _ = expected_reply_sha256
    actual_p_sha = sha256_text(prompt_text)
    if expected_prompt_sha256 and actual_p_sha != expected_prompt_sha256.strip().lower():
        return None, None, f"{role} {sid} prompt_sha256 mismatch"
    if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable"):
        return None, None, f"{role} {sid} latest reply is not durably captured"
    r_sha = str(res_obj.get("reply_sha256") or "").strip().lower()
    return (actual_p_sha, r_sha, "ok") if r_sha else (None, None, f"{role} {sid} missing reply_sha256 in durable receipt")
def find_sha_bound_send_turn(send_rows: Sequence[Tuple[Any, Any]], head_sha: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    for raw_args, raw_res in send_rows:
        args_obj, res_obj = _json_dict(raw_args or "{}"), _json_dict(raw_res or "{}")
        if args_obj is not None and res_obj is not None and head_sha in str(args_obj.get("prompt") or ""):
            return str(args_obj.get("prompt") or ""), res_obj
    return None, None
def _read_snapshot_reply(db_path: Path, sid: str, expected_sha256: str, con: Optional[sqlite3.Connection] = None) -> Optional[str]:
    if con is None and not db_path.is_file():
        return None
    try:
        q = "SELECT messages_json FROM chatgpt_conversation_snapshots WHERE conversation_id = ? LIMIT 1"
        if con is not None:
            row = con.execute(q, (sid,)).fetchone()
        else:
            with closing(open_readonly_sqlite(db_path)) as sc:
                row = sc.execute(q, (sid,)).fetchone()
        msgs = json.loads(row[0]) if row and row[0] else None
        if isinstance(msgs, list):
            for msg in reversed(msgs):
                if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "assistant" and isinstance(c := msg.get("content"), str) and c and sha256_text(c) == expected_sha256:
                    return c
    except (sqlite3.Error, json.JSONDecodeError, UnicodeDecodeError, TypeError):
        pass
    return None
def _resolve_verified_raw_reply(
    *, db_path: Path, role: str, sid: str, expected_sha256: str,
    res_obj: Dict[str, Any], evidence: Dict[str, str], con: Optional[sqlite3.Connection] = None,
) -> Tuple[Optional[str], str]:
    if archive_path := str(res_obj.get("archive_path") or "").strip():
        ap = Path(archive_path)
        if not ap.is_file():
            return None, f"{role} {sid} archive_path missing: {archive_path}"
        try:
            reply_bytes = ap.read_bytes()
        except OSError as exc:
            return None, f"{role} {sid} archive read error: {exc}"
        if hashlib.sha256(reply_bytes).hexdigest() != expected_sha256:
            return None, f"{role} {sid} archive SHA256 tampered"
        return reply_bytes.decode("utf-8", errors="replace"), "archive_path"
    if (snap_reply := _read_snapshot_reply(db_path, sid, expected_sha256, con=con)) is not None:
        return snap_reply, "conversation_snapshot"
    conv_log = db_path.parent / "chatgpt-session-ops" / "logs" / "conversations" / f"{sid}.jsonl"
    if conv_log.is_file():
        try:
            for line in conv_log.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.strip() and isinstance(entry := json.loads(line), dict) and isinstance(cand := entry.get("reply"), str) and cand and sha256_text(cand) == expected_sha256:
                    print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_jsonl (sha256={expected_sha256[:12]})", file=sys.stderr)
                    return cand, "conversation_jsonl"
        except (OSError, json.JSONDecodeError):
            pass
    if isinstance(inline_reply := evidence.get(f"{role}_reply"), str) and inline_reply:
        if sha256_text(inline_reply) != expected_sha256:
            return None, f"{role} {sid} inline reply SHA256 mismatch against so-mcp receipt"
        print(f"WARNING: {role} {sid} raw reply resolved via fallback=inline_evidence (sha256={expected_sha256[:12]})", file=sys.stderr)
        return inline_reply, "inline_evidence"
    return None, f"{role} {sid} missing verifiable raw reply text for reply_sha256 {expected_sha256[:12]}"
def _text_hints_sha(lowered: str, sha_lower: str) -> bool:
    return sha_lower in lowered or (len(sha_lower) >= 12 and sha_lower[:12] in lowered) or any(sha_lower.startswith(h) for h in re.findall(r"\b[0-9a-f]{7,39}\b", lowered))
def _valid_row_bound_to_owner(obj: Mapping[str, Any], oid: str, sha: str) -> bool:
    pt, ro = str(obj.get("prompt") or ""), obj.get("owner")
    owners = {(m.group(1) or m.group(2)).upper() for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(pt)}
    if isinstance(ro, str) and (mo := _OWNER_FIELD_RE.match(ro.strip())):
        owners.add(mo.group(1).upper())
    if (oid not in owners) if owners else (not re.search(rf"\bOwner\s+{re.escape(oid)}\b", pt, re.I)):
        return False
    return _text_hints_sha(f"{pt}\n{obj.get('release_sha') or ''}".lower(), sha.lower())
def _corrupt_row_bound_to_owner(raw: str, oid: str, sha: str) -> bool:
    txt = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw or "")
    low, sl = txt.lower(), sha.lower()
    owners = {m.group(1).upper() for m in re.finditer(r"(?:Role\s*:\s*Owner\s+|\\?['\"]?owner\\?['\"]?\s*:\s*\\?['\"]?|\bOwner\s+)([A-K])\b", txt, re.I)}
    hints_target = _text_hints_sha(low, sl)
    if not owners:
        return hints_target
    if oid not in owners:
        return False
    if len(owners) > 1 or hints_target:
        return True
    rk = r"(?:release\s+sha|\\?['\"]?release_sha\\?['\"]?)\s*:"
    bound = {m.group(1).lower() for m in re.finditer(rk + r"\s*\\?['\"]?([0-9a-fA-F]{40})\b", txt, re.I)}
    return len(bound) != 1 or len(re.findall(rk, low)) != 1 or {s.lower() for s in re.findall(r"\b[0-9a-fA-F]{40}\b", txt)} != bound or sl in bound
def _parse_durable_owner_reply(
    con: sqlite3.Connection, db_path: Path, sid: str, release_sha: str,
    expected_owner: str, prompt_text: str, res_obj: Dict[str, Any], comment_body: str = "",
) -> Tuple[Optional[ra.OwnerApproval], Optional[str], str]:
    if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable"):
        return None, None, f"owner session {sid} latest reply not durably captured"
    if not (r_sha := str(res_obj.get("reply_sha256") or res_obj.get("archive_sha256") or "").strip()):
        return None, None, f"owner session {sid} missing reply_sha256 in durable receipt"
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role="owner", sid=sid, expected_sha256=r_sha,
        res_obj=res_obj, evidence={"owner_reply": comment_body} if comment_body else {}, con=con,
    )
    if reply_text is None:
        return None, None, src_or_err
    real, parse_reason = ra.parse_owner_approval(
        reply_text, expected_owner=expected_owner, expected_sha=release_sha, expected_session_id=sid,
        require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
    )
    return (real, reply_text, "ok") if real is not None else (None, None, f"owner session {sid} real reply approval parse failed: {parse_reason}")

def verify_owner_session_in_sqlite(
    db_path: Path, session_id: str, release_sha: str, *, expected_owner: str,
    expected_approval: ra.OwnerApproval, comment_body: str = "", expected_prompt_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    if not UUID_SESSION_RE.match(session_id or ""):
        return False, f"owner session_id {session_id!r} is not a valid UUID"
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    r_db = receipts_db_path_for(db_path)
    owner_dbs = ((db_path, True), (r_db, True))
    owner_fps_b = tuple(_sqlite_db_fingerprint(p, include_mode_owner=m) for p, m in owner_dbs)
    ck_tail = (_path_stat_fp(r_db.parent, "dir"), session_id.strip().lower(), str(release_sha or "").strip().lower(), str(expected_owner or "").strip().upper(), _hashable_approval_sig(expected_approval), str(expected_prompt_sha256 or "").strip().lower(), sha256_text(comment_body or ""))
    if _receipt_cache_get(("owner_session_v1",) + owner_fps_b + ck_tail)[0]:
        return True, "ok"
    try:
        with closing(open_readonly_sqlite(db_path)) as con:
            q_cs = "SELECT status, arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' ORDER BY rowid DESC"
            cs_rows = con.execute(q_cs, (session_id,)).fetchall()
            if not any(r[0] == "succeeded" for r in cs_rows):
                ok_g, r_g = verify_gemini_owner_session_in_receipts(
                    db_path, session_id, release_sha, expected_owner=expected_owner,
                    expected_approval=expected_approval, owner_prompt_matcher=owner_prompt_matches,
                    expected_prompt_sha256=expected_prompt_sha256,
                )
                if ok_g:
                    _receipt_cache_store_if_stable("owner_session_v1", owner_dbs, owner_fps_b, ck_tail, True)
                    return True, "ok"
                return False, f"owner session {session_id} lacks cold-start session.create in so-mcp ({r_g})"
            q_cnt = "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'"
            total_sends = int((con.execute(q_cnt, (session_id,)).fetchone() or [0])[0])
            rows = extract_single_turn_gemini_create_row(cs_rows, total_sends)
            if rows is None:
                for blob in (x for st, a, r in cs_rows if st == "succeeded" for x in (a, r)):
                    if (obj := _json_dict(blob or "{}")) is None:
                        return False, f"owner session {session_id} has corrupt/non-dict session.create record"
                    if str(obj.get("provider") or "").strip().lower() == "gemini":
                        return False, f"owner session {session_id} gemini provider must be single-turn session.create with 0 session.send turns (found {total_sends})"
                if total_sends != 1:
                    return False, f"owner session {session_id} must have exactly 1 cold-start session.send turn (found {total_sends})"
                q_s = "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC"
                rows = con.execute(q_s, (session_id,)).fetchall()
                if len(rows) != 1:
                    return False, f"owner session {session_id} must have exactly 1 succeeded session.send turn (found {len(rows)})"
            latest_prompt, latest_res_obj = find_sha_bound_send_turn(rows, release_sha)
            if latest_res_obj is None or latest_prompt is None:
                return False, f"owner session {session_id} has no session.send bound to {release_sha[:12]}"
            if not owner_prompt_matches(latest_prompt, expected_owner):
                return False, f"owner session {session_id} prompt is not bound to Owner {expected_owner}"
            if expected_prompt_sha256 and sha256_text(latest_prompt) != expected_prompt_sha256:
                return False, f"owner session {session_id} prompt SHA256 mismatch against canonical main_sha prompt"
            real, _, err = _parse_durable_owner_reply(con, db_path, session_id, release_sha, expected_owner, latest_prompt, latest_res_obj, comment_body)
            if real is None:
                return False, err
            if _approval_sig(real) != _approval_sig(expected_approval):
                return False, (
                    f"owner session {session_id} Issue comment does not match real so-mcp reply "
                    f"(comment={expected_approval.verdict}/{expected_approval.rejected_prs} vs real={real.verdict}/{real.rejected_prs})"
                )
        _receipt_cache_store_if_stable("owner_session_v1", owner_dbs, owner_fps_b, ck_tail, True)
        return True, "ok"
    except sqlite3.Error as exc:
        return False, f"owner session DB read error: {exc}"
def find_verified_owner_session_in_sqlite(
    db_path: Path, release_sha: str, *, expected_owner: str, expected_prompt_sha256: str,
    forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Callable[..., Tuple[bool, str]] = verify_owner_session_in_sqlite,
) -> Optional[ra.OwnerApproval]:
    oid, prompt_sha = (expected_owner or "").strip().upper(), (expected_prompt_sha256 or "").strip().lower()
    if not (release_sha and oid and prompt_sha and db_path and db_path.is_file()):
        return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    try:
        with closing(open_readonly_sqlite(db_path)) as con:
            q_owner = (
                "SELECT rowid, operation, conversation_id, status, arguments_json, result_json FROM chatgpt_jobs "
                "WHERE operation IN ('session.send', 'session.create') AND arguments_json IS NOT NULL AND arguments_json != '' "
                "AND (instr(lower(CAST(arguments_json AS TEXT)), ?) > 0 OR instr(lower(CAST(arguments_json AS TEXT)), 'owner') > 0 "
                "OR instr(CAST(arguments_json AS TEXT), char(92) || 'u') > 0) ORDER BY rowid DESC"
            )
            cur = con.execute(q_owner, (release_sha[:7].lower(),))
            for row_id, op, raw_sid, status, raw_args, raw_res in cur:
                if (args_obj := _json_dict(raw_args)) is None:
                    raw_text = (raw_args.decode("utf-8", errors="ignore") if isinstance(raw_args, (bytes, bytearray)) else str(raw_args or "")).replace("\\r\\n", "\n").replace("\\n", "\n")
                    if _corrupt_row_bound_to_owner(raw_text, oid, release_sha):
                        print(f"WARNING: fail-closed corrupt owner {oid} rowid={row_id}", file=sys.stderr)
                        return None
                    print(f"WARNING: skipping corrupt/non-dict arguments_json rowid={row_id}", file=sys.stderr)
                    continue
                prompt_text = str(args_obj.get("prompt") or "")
                is_ping = op == "session.create" and prompt_text.strip().lower() in ("", "ping")
                if is_ping or release_sha not in prompt_text or sha256_text(prompt_text) != prompt_sha or not owner_prompt_matches(prompt_text, oid):
                    if _valid_row_bound_to_owner(args_obj, oid, release_sha):
                        return None
                    continue
                sid = str(raw_sid or "").strip()
                if status != "succeeded" or not UUID_SESSION_RE.match(sid) or (res_obj := _json_dict(raw_res or "{}")) is None:
                    return None
                parsed, reply_text, _ = _parse_durable_owner_reply(con, db_path, sid, release_sha, oid, prompt_text, res_obj)
                if parsed is None or reply_text is None:
                    return None
                ok_os, _ = verify_owner_session_fn(db_path, sid, release_sha, expected_owner=oid, expected_approval=parsed, comment_body=reply_text, expected_prompt_sha256=prompt_sha)
                if not ok_os or parsed.verdict != "APPROVE":
                    return None
                if sid.lower() not in forbidden:
                    return parsed
            return find_verified_gemini_owner_session_in_receipts(
                db_path, release_sha, expected_owner=oid, expected_prompt_sha256=prompt_sha,
                owner_prompt_matcher=owner_prompt_matches, forbidden_sessions=forbidden,
            )
    except (sqlite3.Error, OSError):
        return None

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def _no_proxy_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))
def probe_gemini_bridge_health(url: str, *, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    return _http.probe_gemini_bridge_health(url, timeout=timeout, opener_fn=_no_proxy_opener)
def _collect_unique_healthy_bridges(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> List[Dict[str, Any]]:
    return _http._collect_unique_healthy_bridges(urls, probe_fn=probe_fn)
def _rank_healthy_gemini_bridges(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> List[str]:
    return _http._rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)
def select_healthy_gemini_bridge(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> str:
    return _rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)[0]
def _extract_expected_approval_target(prompt: str) -> Tuple[Optional[str], Optional[str]]:
    tail = prompt[prompt.rfind("AIMBA_RELEASE_APPROVAL:"):] if "AIMBA_RELEASE_APPROVAL:" in (prompt or "") else (prompt or "")
    om, sm = _PROMPT_EXPLICIT_OWNER_RE.search(tail) or _PROMPT_EXPLICIT_OWNER_RE.search(prompt or ""), _PROMPT_APPROVAL_SHA_RE.search(tail) or _PROMPT_APPROVAL_SHA_RE.search(prompt or "")
    return ((om.group(1) or om.group(2)).upper() if om else None), ((sm.group(1) or sm.group(2)).lower() if sm else None)
def detect_transient_gemini_bridge_reply(reply: str, *, prompt: str = "", expected_session_id: Optional[str] = None) -> Optional[str]:
    if not (text := (reply or "").strip()):
        return "empty Gemini bridge reply"
    for pat in _GEMINI_TRANSIENT_REPLY_RES:
        if pat.search(text):
            return f"Gemini bridge rate/task limit reply ({pat.pattern})"
    if "AIMBA_RELEASE_APPROVAL:" in (prompt or ""):
        exp_owner, exp_sha = _extract_expected_approval_target(prompt)
        if exp_owner and exp_sha:
            parsed, parse_reason = ra.parse_owner_approval(
                text, expected_owner=exp_owner, expected_sha=exp_sha,
                expected_session_id=(expected_session_id or str(uuid.uuid4())).strip(),
                require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt),
            )
            if parsed is None:
                return f"Gemini bridge reply rejected by structured approval guard ({parse_reason})"
        elif not ra.APPROVAL_BLOCK_RE.search(ra.strip_non_authoritative_markdown(text)):
            tf = ra._TRAILING_FENCED_APPROVAL_RE.search(text)
            if tf is None or not ra.APPROVAL_BLOCK_RE.search(tf.group("inner")):
                return "Gemini bridge returned incomplete reply missing authoritative AIMBA_RELEASE_APPROVAL block"
    return None

def post_gemini_bridge_send(
    url: str, *, prompt: str, model: str = "Neon", mode: str = "task", timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
    socket_timeout_seconds: Optional[float] = None, deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    return _http.post_gemini_bridge_send(url, prompt=prompt, model=model, mode=mode, timeout_ms=timeout_ms, socket_timeout_seconds=socket_timeout_seconds, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, opener_fn=_no_proxy_opener)
def receipts_db_path_for(session_db: Path) -> Path:
    return session_db.parent / RECEIPTS_SUBDIR / RECEIPTS_DB_NAME
def _write_immutable_archive(archives_dir: Path, session_id: str, reply: str) -> Tuple[str, str, int]:
    archives_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(archives_dir, 0o700)
    raw, final_name, tmp_name = reply.encode("utf-8"), f"reply-{session_id}.md", f".reply-{session_id}.{uuid.uuid4().hex}.tmp"
    dir_fd = os.open(str(archives_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        try:
            view, written = memoryview(raw), 0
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
    return str(archives_dir / final_name), hashlib.sha256(raw).hexdigest(), len(raw)
def _ensure_private_mode(path: Path, target_mode: int) -> None:
    if stat.S_IMODE(path.lstat().st_mode) != target_mode:
        os.chmod(path, target_mode)
def _init_receipts_db(db_file: Path) -> sqlite3.Connection:
    with _DB_INIT_LOCK:
        if db_file.parent.is_symlink() or db_file.is_symlink():
            raise OSError(f"gemini receipts directory/DB must not be a symlink: {db_file}")
        db_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved, st_ino = str(db_file.resolve()), (db_file.lstat().st_ino if db_file.is_file() else -1)
        already_ready = st_ino >= 0 and (resolved, st_ino) in _INITIALIZED_RECEIPTS_DBS
        if not already_ready:
            _ensure_private_mode(db_file.parent, 0o700)
        con = sqlite3.connect(str(db_file), timeout=15.0)
        try:
            con.execute("PRAGMA busy_timeout=15000")
            if not already_ready:
                _ensure_private_mode(db_file, 0o600)
                con.execute("PRAGMA journal_mode=WAL")
                for ddl in (
                    "CREATE TABLE IF NOT EXISTS gemini_owner_receipts (session_id TEXT PRIMARY KEY NOT NULL, prompt_text TEXT NOT NULL, "
                    "prompt_sha256 TEXT NOT NULL, reply_sha256 TEXT NOT NULL, archive_path TEXT NOT NULL, archive_sha256 TEXT NOT NULL, "
                    "archive_size INTEGER NOT NULL CHECK(archive_size > 0), provider TEXT NOT NULL DEFAULT 'gemini', model TEXT NOT NULL, "
                    "mode TEXT NOT NULL, bridge_url TEXT NOT NULL, bridge_chat_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)",
                    "CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_immutable BEFORE UPDATE ON gemini_owner_receipts BEGIN SELECT RAISE(ABORT, 'gemini receipt is immutable'); END",
                    "CREATE TRIGGER IF NOT EXISTS trg_gemini_receipts_no_delete BEFORE DELETE ON gemini_owner_receipts BEGIN SELECT RAISE(ABORT, 'gemini receipt cannot be deleted'); END",
                    "CREATE TABLE IF NOT EXISTS gemini_pr_review_receipts (review_id TEXT PRIMARY KEY NOT NULL, repo TEXT NOT NULL, "
                    "pr_number INTEGER NOT NULL CHECK(pr_number > 0), head_sha TEXT NOT NULL, "
                    "reviewer_slot TEXT NOT NULL CHECK(reviewer_slot IN ('reviewer_1', 'reviewer_2')), prompt TEXT NOT NULL, "
                    "prompt_sha256 TEXT NOT NULL, reply TEXT NOT NULL, reply_sha256 TEXT NOT NULL, created_at TEXT NOT NULL, receipt_hmac TEXT NOT NULL)",
                    "CREATE TRIGGER IF NOT EXISTS trg_gemini_pr_review_receipts_immutable BEFORE UPDATE ON gemini_pr_review_receipts "
                    "BEGIN SELECT RAISE(ABORT, 'gemini pr review receipt is immutable'); END",
                    "CREATE TRIGGER IF NOT EXISTS trg_gemini_pr_review_receipts_no_delete BEFORE DELETE ON gemini_pr_review_receipts "
                    "BEGIN SELECT RAISE(ABORT, 'gemini pr review receipt cannot be deleted'); END",
                ):
                    con.execute(ddl)
                con.commit()
                _ensure_private_mode(db_file, 0o600)
                _INITIALIZED_RECEIPTS_DBS.add((resolved, db_file.lstat().st_ino))
        except Exception:
            con.close()
            raise
        return con

def dispatch_gemini_bridge_with_receipt(
    prompt: str, *, session_db: Path, env: Mapping[str, str],
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
    send_fn: Callable[..., Dict[str, Any]] = post_gemini_bridge_send,
    clock_fn: Callable[[], float] = time.monotonic, sleep_fn: Callable[[float], None] = time.sleep,
    jitter_fn: Callable[[float, float], float] = random.uniform,
    abort_event: Optional[threading.Event] = None,
) -> Tuple[str, str, str]:
    healthy_nodes = _collect_unique_healthy_bridges(parse_gemini_bridge_urls(env), probe_fn=probe_fn)
    model = (env.get("AIMBA_GEMINI_MODEL") or "Neon").strip() or "Neon"
    mode = (env.get("AIMBA_GEMINI_MODE") or "task").strip() or "task"
    session_id = str(uuid.uuid4())
    chosen, payload, reply = _http._dispatch_gemini_bridge_loop(
        healthy_nodes=healthy_nodes, prompt=prompt, model=model, mode=mode, session_id=session_id,
        timeout_ms=resolve_gemini_timeout_ms(env), busy_retries=resolve_gemini_busy_retries(env),
        backoff_base=resolve_gemini_busy_backoff_seconds(env), max_failover_budget_ms=MAX_GEMINI_FAILOVER_BUDGET_MS,
        send_fn=send_fn, transient_check_fn=detect_transient_gemini_bridge_reply,
        clock_fn=clock_fn, sleep_fn=sleep_fn, jitter_fn=jitter_fn, abort_event=abort_event,
    )
    r_db = receipts_db_path_for(session_db)
    archive_path, reply_sha, archive_size = _write_immutable_archive(r_db.parent / ARCHIVES_DIR_NAME, session_id, reply)
    con: Optional[sqlite3.Connection] = None
    try:
        con = _init_receipts_db(r_db)
        q_ins = (
            "INSERT INTO gemini_owner_receipts (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,"
            "archive_size,provider,model,mode,bridge_url,bridge_chat_id,created_at) VALUES(?,?,?,?,?,?,?,'gemini',?,?,?,?,?)"
        )
        con.execute(q_ins, (
            session_id, prompt, sha256_text(prompt), reply_sha, archive_path, reply_sha, archive_size,
            _sanitize_gemini_model(payload.get("model"), model), str(payload.get("mode") or mode),
            chosen, _extract_bridge_chat_id(payload), _now_iso(),
        ))
        con.commit()
    except Exception:
        try:
            os.unlink(archive_path)
        except OSError as exc:
            print(f"WARNING: failed to clean orphan Gemini archive {archive_path}: {exc}", file=sys.stderr)
        raise
    finally:
        if con is not None:
            con.close()
    return session_id, "gemini", reply

def _check_receipts_trust_boundary(session_db: Path, r_db: Path, *, allow_missing: bool = False) -> Tuple[bool, str]:
    if r_db.parent.is_symlink() or r_db.is_symlink():
        return False, f"gemini receipts directory/DB must not be a symlink: {r_db}"
    try:
        base_uid = session_db.stat().st_uid
    except OSError as exc:
        return False, f"gemini receipts stat error: {exc}"
    for target, expect_dir, label in ((r_db.parent, True, "directory"), (r_db, False, "DB")):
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
        if st.st_uid != base_uid:
            return False, "gemini receipts UID mismatch against session_db authority"
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return False, "gemini receipts directory/DB permissions must be private (0700/0600)"
    return True, "ok"
def _read_verified_archive(r_db: Path, archive_path: str, expected_sha: str, expected_uid: int) -> Tuple[Optional[str], str]:
    try:
        ap = Path(archive_path).resolve(strict=True)
        ap.relative_to((r_db.parent / ARCHIVES_DIR_NAME).resolve(strict=True))
        st = ap.stat()
        if st.st_uid != expected_uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return None, "gemini archive ownership/mode violates private boundary"
        raw = ap.read_bytes()
    except Exception as exc:
        return None, f"gemini archive unavailable: {exc}"
    return (raw.decode("utf-8", errors="replace"), "gemini_archive") if hashlib.sha256(raw).hexdigest() == expected_sha else (None, "gemini archive SHA256 tampered")
def _parse_verified_owner_archive(
    r_db: Path, sid: str, release_sha: str, expected_owner: str, prompt_text: str,
    reply_sha: str, archive_path: str, archive_sha: str, base_uid: int,
) -> Tuple[Optional[ra.OwnerApproval], str]:
    if not reply_sha or reply_sha != archive_sha:
        return None, f"gemini owner session {sid} reply/archive SHA256 mismatch"
    reply_text, src_or_err = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
    if reply_text is None:
        return None, src_or_err
    real, parse_reason = ra.parse_owner_approval(
        reply_text, expected_owner=expected_owner, expected_sha=release_sha, expected_session_id=sid,
        require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
    )
    return (real, "ok") if real is not None else (None, f"gemini owner session {sid} approval parse failed: {parse_reason}")
def verify_gemini_owner_session_in_receipts(
    session_db: Path, session_id: str, release_sha: str, *,
    expected_owner: str, expected_approval: ra.OwnerApproval,
    owner_prompt_matcher: Callable[[str, str], bool], expected_prompt_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    r_db = receipts_db_path_for(session_db)
    if not (tb := _check_receipts_trust_boundary(session_db, r_db))[0]:
        return False, tb[1]
    try:
        with closing(open_readonly_sqlite(r_db)) as con:
            row = con.execute("SELECT prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256 FROM gemini_owner_receipts WHERE session_id=?", (session_id,)).fetchone()
    except sqlite3.Error as exc:
        return False, f"gemini receipts DB read error: {exc}"
    if row is None:
        return False, f"owner session {session_id} not found in gemini receipts"
    prompt_text, prompt_sha, reply_sha, archive_path, archive_sha = row
    if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner):
        return False, f"gemini owner session {session_id} prompt not bound to Owner {expected_owner} / {release_sha[:12]}"
    actual_psha = sha256_text(prompt_text)
    if actual_psha != prompt_sha or (expected_prompt_sha256 and actual_psha != expected_prompt_sha256):
        return False, f"gemini owner session {session_id} prompt SHA256 mismatch"
    real, err = _parse_verified_owner_archive(r_db, session_id, release_sha, expected_owner, prompt_text, reply_sha, archive_path, archive_sha, session_db.stat().st_uid)
    if real is None:
        return False, err
    if _approval_sig(real) != _approval_sig(expected_approval):
        return False, f"gemini owner session {session_id} real reply disagrees with declared approval"
    return True, "ok"
def find_verified_gemini_owner_session_in_receipts(
    session_db: Path, release_sha: str, *, expected_owner: str, expected_prompt_sha256: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
) -> Optional[ra.OwnerApproval]:
    r_db = receipts_db_path_for(session_db)
    if not _check_receipts_trust_boundary(session_db, r_db)[0]:
        return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    try:
        with closing(open_readonly_sqlite(r_db)) as con:
            q = "SELECT session_id,prompt_text,reply_sha256,archive_path,archive_sha256 FROM gemini_owner_receipts WHERE prompt_sha256=? ORDER BY rowid DESC"
            rows = con.execute(q, (expected_prompt_sha256,)).fetchall()
    except sqlite3.Error:
        return None
    base_uid = session_db.stat().st_uid
    for sid, prompt_text, reply_sha, archive_path, archive_sha in rows:
        if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner):
            continue
        parsed, err = _parse_verified_owner_archive(r_db, sid, release_sha, expected_owner, prompt_text, reply_sha, archive_path, archive_sha, base_uid)
        if parsed is None:
            if "approval parse failed" in err:
                continue
            return None
        if parsed.verdict != "APPROVE":
            return None
        if sid.lower() not in forbidden:
            return parsed
    return None

def _validate_hmac_key_stat(st: os.stat_result, key_path: Path, *, euid: int, egid: int, supplementary_gids: Optional[Collection[int]] = None) -> Tuple[bool, str]:
    if not stat.S_ISREG(st.st_mode):
        return False, f"gemini receipt HMAC key path must be a regular file: {key_path}"
    mode = stat.S_IMODE(st.st_mode)
    if euid == 0:
        if st.st_uid != 0:
            return False, f"gemini receipt HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0)"
        if mode not in _ALLOWED_ROOT_EUID_KEY_MODES:
            return False, f"gemini receipt HMAC key file {key_path} permissions must be 0400, 0600, or 0440 (got {oct(mode)})"
        return True, "ok"
    if st.st_uid == euid:
        return (True, "ok") if mode in _ALLOWED_SELF_KEY_MODES else (False, f"gemini receipt HMAC key file {key_path} permissions must be 0400 or 0600 (got {oct(mode)})")
    if st.st_uid == 0:
        if st.st_gid not in ({egid} | set(supplementary_gids or ())):
            return False, f"gemini receipt HMAC key file {key_path} group gid {st.st_gid} untrusted (expected {egid})"
        return (True, "ok") if mode == _ALLOWED_ROOT_SHARED_KEY_MODE else (False, f"gemini receipt HMAC key file {key_path} permissions must be 0440 for root-owned shared key (got {oct(mode)})")
    return False, f"gemini receipt HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0 or {euid})"
def load_gemini_receipt_hmac_key(hmac_key_file: Optional[Path] = None) -> Tuple[Optional[bytes], str]:
    key_path = Path((str(hmac_key_file) if hmac_key_file is not None else os.environ.get(HMAC_KEY_FILE_ENV, "").strip()) or DEFAULT_HMAC_KEY_FILE)
    try:
        fd = os.open(str(key_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        return None, f"gemini receipt HMAC key unavailable at {key_path}: {exc}"
    try:
        st = os.fstat(fd)
        if not (ok_st := _validate_hmac_key_stat(st, key_path, euid=os.geteuid(), egid=os.getegid(), supplementary_gids=getattr(os, "getgroups", tuple)()))[0]:
            return None, ok_st[1]
        if st.st_size > _MAX_HMAC_KEY_FILE_BYTES:
            return None, f"gemini receipt HMAC key file {key_path} exceeds maximum size ({_MAX_HMAC_KEY_FILE_BYTES} bytes)"
        chunks, total, limit = [], 0, _MAX_HMAC_KEY_FILE_BYTES + 1
        while total < limit and (chunk := os.read(fd, limit - total)):
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_HMAC_KEY_FILE_BYTES:
            return None, f"gemini receipt HMAC key file {key_path} exceeds maximum size ({_MAX_HMAC_KEY_FILE_BYTES} bytes)"
    except OSError as exc:
        return None, f"gemini receipt HMAC key read error at {key_path}: {exc}"
    finally:
        os.close(fd)
    key_bytes = b"".join(chunks).rstrip(b"\r\n")
    return (key_bytes, "ok") if len(key_bytes) >= _MIN_HMAC_KEY_BYTES else (None, f"gemini receipt HMAC key too short (minimum {_MIN_HMAC_KEY_BYTES} bytes required)")
def compute_gemini_pr_receipt_hmac(*, key: bytes, review_id: str, repo: str, pr_number: int, head_sha: str, reviewer_slot: str, prompt_sha256: str, reply_sha256: str, created_at: str) -> str:
    fields = [
        _RECEIPT_HMAC_DOMAIN, review_id.strip().lower(), repo.strip().lower(), int(pr_number),
        head_sha.strip().lower(), reviewer_slot.strip(), prompt_sha256.strip().lower(),
        reply_sha256.strip().lower(), created_at.strip(),
    ]
    canonical = json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()
def extract_reviewer_receipt_from_sqlite(
    con: sqlite3.Connection, db_path: Path, *, role: str, sid: str, head_sha: str,
    pr_number: Optional[int] = None, repo: Optional[str] = None, supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None, expected_prompt_sha256: str = "", expected_reply_sha256: str = "",
    inline_reply: str = "", strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = parse_strict_final_verdict,
) -> Tuple[Optional[Dict[str, str]], str]:
    _ = supersedes_commits, integration_commit_sha
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        return None, f"{role} {sid} strict_verdict_fn is required (Fail-Closed)"
    q_cr = "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1"
    if not con.execute(q_cr, (sid,)).fetchone():
        return None, f"{role} {sid} lacks cold-start session.create record in so-mcp"
    q_sd = "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC"
    send_rows = con.execute(q_sd, (sid,)).fetchall()
    if not send_rows:
        return None, f"{role} {sid} has no succeeded session.send record in so-mcp"
    prompt_text, res_obj = find_sha_bound_send_turn(send_rows, head_sha)
    if res_obj is None or prompt_text is None:
        return None, f"{role} {sid} has no succeeded session.send prompt bound to head {head_sha[:12]}"
    ok_p, p_err = validate_reviewer_prompt_bindings(prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo)
    if not ok_p:
        return None, p_err
    actual_p_sha, r_sha, d_err = validate_reviewer_receipt_digests(
        prompt_text, res_obj, role=role, sid=sid,
        expected_prompt_sha256=expected_prompt_sha256, expected_reply_sha256=expected_reply_sha256,
    )
    if actual_p_sha is None or r_sha is None:
        return None, d_err
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role=role, sid=sid, expected_sha256=r_sha, res_obj=res_obj,
        evidence={f"{role}_reply": inline_reply} if inline_reply else {}, con=con,
    )
    if reply_text is None:
        return None, src_or_err
    ok_v, v_err = strict_verdict_fn(reply_text)
    if not ok_v:
        return None, f"{role} {sid} strict verdict check failed: {v_err}"
    return {"session_id": sid, "prompt_sha256": actual_p_sha, "reply_sha256": r_sha, "reply": reply_text}, "ok"

def verify_review_sessions_with_providers(
    evidence: Mapping[str, Any], head_sha: str, *, db_path: Path, repo: Optional[str],
    extract_sqlite_fn: Any = extract_reviewer_receipt_from_sqlite,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = parse_strict_final_verdict,
) -> Tuple[bool, str]:
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        return False, "strict_verdict_fn is required (Fail-Closed)"
    worker, rev1, rev2 = (str(evidence.get(k) or "") for k in ("worker_session", "reviewer_1", "reviewer_2"))
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(
        evidence.get("review_provider"), evidence.get("reviewer_1_provider"), evidence.get("reviewer_2_provider"),
    )
    if norm_p is None:
        return False, prov_err
    ok_ids, id_err, worker_is_uuid = validate_session_ids(
        worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2,
    )
    if not ok_ids:
        return False, id_err
    g1, g2 = is_gemini_review_provider(prov1), is_gemini_review_provider(prov2)
    if g1 or g2:
        clean_head = str(head_sha or "").strip().lower()
        decl_sha, decl_v = str(evidence.get("head_sha") or "").strip().lower(), str(evidence.get("verdict") or "").strip().upper()
        if not HEX40_RE.fullmatch(clean_head):
            return False, f"gemini review evidence requires full 40-char hex head_sha, got {head_sha!r}"
        if not decl_sha or decl_sha != clean_head:
            return False, ("gemini review evidence missing required head_sha" if not decl_sha else f"gemini review evidence head_sha {decl_sha[:12]} does not match {clean_head[:12]}")
        if not decl_v or decl_v != "APPROVE_2X":
            return False, ("gemini review evidence missing required verdict" if not decl_v else f"gemini review verdict is {decl_v!r}, expected APPROVE_2X")
        r1_d, r2_d = str(evidence.get("reviewer_1_reply_sha256") or "").strip().lower(), str(evidence.get("reviewer_2_reply_sha256") or "").strip().lower()
        if r1_d and r2_d and r1_d == r2_d:
            return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    if not db_path or not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    ev_pr_raw = str(evidence.get("pr_number") or "").strip()
    target_repo = str(evidence.get("repo") or "").strip() or (repo or "").strip() or None
    int_sha = str(evidence.get("integration_commit_sha") or "").strip() or None
    pr_num = int(ev_pr_raw) if ev_pr_raw.isdigit() else None
    r_db_c: Optional[Path] = receipts_db_path_for(db_path) if (g1 or g2) else None
    rev_dbs: Tuple[Tuple[Optional[Path], bool], ...] = ((db_path, bool(g1 or g2)), (r_db_c, True))
    rev_fps_b: Optional[Tuple[Optional[Tuple[Any, ...]], ...]] = None
    ck_tail: Optional[Tuple[Any, ...]] = None
    if extract_sqlite_fn is extract_reviewer_receipt_from_sqlite and strict_verdict_fn is parse_strict_final_verdict:
        hp = Path(os.environ.get(HMAC_KEY_FILE_ENV, "").strip() or DEFAULT_HMAC_KEY_FILE) if (g1 or g2) else None
        rev_fps_b = tuple(_sqlite_db_fingerprint(p, include_mode_owner=m) if p is not None else None for p, m in rev_dbs)
        ck_tail = (
            _path_stat_fp(r_db_c.parent, "dir") if r_db_c is not None else None,
            (str(hp), _path_stat_fp(hp, "lstat")) if hp is not None else None,
            str(repo or "").strip().lower(), str(target_repo or "").strip().lower(), pr_num, str(head_sha or "").strip().lower(), str(evidence.get("head_sha") or "").strip().lower(),
            str(evidence.get("verdict") or "").strip().upper(), str(int_sha or "").strip().lower(), norm_p, prov1, prov2, worker.strip().lower(), rev1.strip().lower(), rev2.strip().lower(),
            *(str(evidence.get(k) or "").strip().lower() for k in ("reviewer_1_prompt_sha256", "reviewer_1_reply_sha256", "reviewer_2_prompt_sha256", "reviewer_2_reply_sha256")),
            sha256_text(str(evidence.get("reviewer_1_reply") or "")), sha256_text(str(evidence.get("reviewer_2_reply") or "")), tuple(str(c) for c in (evidence.get("supersedes_commits") or ())),
        )
        if _receipt_cache_get(("review_sessions_v1",) + rev_fps_b + ck_tail)[0]:
            return True, "ok"
    con: Optional[sqlite3.Connection] = None
    try:
        if worker_is_uuid or not g1 or not g2:
            con = open_readonly_sqlite(db_path)
        q_w = "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1"
        if worker_is_uuid and con is not None and not con.execute(q_w, (worker,)).fetchone():
            return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
        digests: Dict[str, str] = {}
        for role, sid, is_gem in (("reviewer_1", rev1, g1), ("reviewer_2", rev2, g2)):
            kw = dict(
                role=role, sid=sid, head_sha=head_sha, pr_number=pr_num, repo=target_repo, integration_commit_sha=int_sha,
                expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
                expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(),
                inline_reply=str(evidence.get(f"{role}_reply") or ""),
            )
            if is_gem:
                receipt, reason = verify_gemini_pr_review_receipt(
                    db_path=db_path, strict_verdict_fn=strict_verdict_fn, prompt_binding_fn=validate_reviewer_prompt_bindings, **kw,
                )
            else:
                ext_kw = dict(kw)
                try:
                    params = inspect.signature(extract_sqlite_fn).parameters
                    if "strict_verdict_fn" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
                        ext_kw["strict_verdict_fn"] = strict_verdict_fn
                except (TypeError, ValueError):
                    pass
                receipt, reason = extract_sqlite_fn(con, db_path, supersedes_commits=evidence.get("supersedes_commits") or (), **ext_kw)
            if receipt is None:
                return False, reason
            digests[role] = receipt["reply_sha256"]
        if digests["reviewer_1"] == digests["reviewer_2"]:
            return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    except sqlite3.Error as exc:
        return False, f"session provenance DB read error: {exc}"
    finally:
        if con is not None:
            con.close()
    if ck_tail is not None and rev_fps_b is not None:
        _receipt_cache_store_if_stable("review_sessions_v1", rev_dbs, rev_fps_b, ck_tail, True)
    return True, "ok"
def _validate_pr_target(repo: Optional[str], pr_number: Optional[int], head_sha: str, integration_commit_sha: Optional[str]) -> Tuple[Optional[Tuple[str, int, str, Optional[str]]], str]:
    if not (clean_repo := validate_repo_slug(repo)):
        return None, f"invalid repository {repo!r} (expected owner/name)"
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        return None, f"pr_number must be a positive integer, got {pr_number!r}"
    if not HEX40_RE.fullmatch(clean_head := str(head_sha or "").strip().lower()):
        return None, f"head_sha must be a 40-char hex SHA, got {head_sha!r}"
    clean_int = (str(integration_commit_sha).strip().lower() if isinstance(integration_commit_sha, str) else "") if integration_commit_sha is not None else None
    if clean_int is not None and not HEX40_RE.fullmatch(clean_int):
        return None, f"integration_commit_sha must be a 40-char hex SHA, got {integration_commit_sha!r}"
    return (clean_repo, pr_number, clean_head, clean_int), "ok"
def _prompt_binds_sha(prompt: str, clean_head: str, clean_int: Optional[str]) -> bool:
    return clean_head in prompt.lower() or (clean_int is not None and clean_int in prompt.lower())

def record_gemini_pr_review_receipt(
    *, session_db: Path, review_id: str, repo: str, pr_number: int, head_sha: str, reviewer_slot: str,
    prompt: str, reply: str, integration_commit_sha: Optional[str] = None,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = parse_strict_final_verdict,
    prompt_binding_fn: Optional[Callable[..., Tuple[bool, str]]] = None, hmac_key_file: Optional[Path] = None,
) -> Dict[str, Any]:
    rid, slot = str(review_id or "").strip().lower(), str(reviewer_slot or "").strip()
    if not rid or "`" in rid or not (UUID_SESSION_RE.fullmatch(rid) or GEMINI_REVIEWER_RE.fullmatch(rid)):
        raise ValueError(f"invalid gemini review_id {review_id!r}")
    target, t_err = _validate_pr_target(repo, pr_number, head_sha, integration_commit_sha)
    if target is None:
        raise ValueError(t_err)
    clean_repo, valid_pr, clean_head, clean_int = target
    if slot not in _PR_REVIEW_SLOTS:
        raise ValueError(f"reviewer_slot must be reviewer_1 or reviewer_2, got {reviewer_slot!r}")
    if not isinstance(prompt, str) or not prompt.strip() or not isinstance(reply, str) or not reply.strip():
        raise ValueError("prompt and reply must be non-empty strings")
    if not _prompt_binds_sha(prompt, clean_head, clean_int):
        raise ValueError(f"{slot} {rid} prompt is not bound to head {clean_head[:12]}")
    if not (ok_b := (prompt_binding_fn or validate_reviewer_prompt_bindings)(prompt, role=slot, sid=rid, pr_number=valid_pr, repo=clean_repo))[0]:
        raise ValueError(ok_b[1])
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        raise ValueError("strict_verdict_fn is required")
    if not (ok_v := strict_verdict_fn(reply))[0]:
        raise ValueError(f"{slot} {rid} strict verdict check failed: {ok_v[1]}")
    if not (session_db := Path(session_db)).is_file():
        raise ValueError(f"session provenance DB missing at {session_db}")
    hmac_key, key_err = load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None:
        raise ValueError(key_err)
    prompt_sha, reply_sha, created_at = sha256_text(prompt), sha256_text(reply), _now_iso()
    receipt_hmac = compute_gemini_pr_receipt_hmac(
        key=hmac_key, review_id=rid, repo=clean_repo, pr_number=valid_pr, head_sha=clean_head,
        reviewer_slot=slot, prompt_sha256=prompt_sha, reply_sha256=reply_sha, created_at=created_at,
    )
    r_db = receipts_db_path_for(session_db)
    if not (tb := _check_receipts_trust_boundary(session_db, r_db, allow_missing=True))[0]:
        raise ValueError(tb[1])
    with closing(_init_receipts_db(r_db)) as con:
        q = "INSERT INTO gemini_pr_review_receipts (review_id,repo,pr_number,head_sha,reviewer_slot,prompt,prompt_sha256,reply,reply_sha256,created_at,receipt_hmac) VALUES (?,?,?,?,?,?,?,?,?,?,?)"
        con.execute(q, (rid, clean_repo, valid_pr, clean_head, slot, prompt, prompt_sha, reply, reply_sha, created_at, receipt_hmac))
        con.commit()
    return {
        "review_id": rid, "repo": clean_repo, "pr_number": valid_pr, "head_sha": clean_head, "reviewer_slot": slot,
        "prompt_sha256": prompt_sha, "reply_sha256": reply_sha, "created_at": created_at, "receipt_hmac": receipt_hmac, "receipts_db": str(r_db),
    }

def verify_gemini_pr_review_receipt(
    *, db_path: Path, role: str, sid: str, head_sha: str, pr_number: Optional[int], repo: Optional[str],
    expected_prompt_sha256: str, expected_reply_sha256: str, inline_reply: str, integration_commit_sha: Optional[str] = None,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = parse_strict_final_verdict,
    prompt_binding_fn: Optional[Callable[..., Tuple[bool, str]]] = None, hmac_key_file: Optional[Path] = None,
) -> Tuple[Optional[Dict[str, str]], str]:
    if not (norm_sid := str(sid or "").strip().lower()):
        return None, f"{role} {sid!r} missing review_id for gemini receipt binding"
    target, t_err = _validate_pr_target(repo, pr_number, head_sha, integration_commit_sha)
    if target is None:
        return None, f"{role} {norm_sid} {t_err}"
    clean_repo, valid_pr, clean_head, clean_int = target
    exp_p, raw_exp_r = str(expected_prompt_sha256 or "").strip().lower(), str(expected_reply_sha256 or "").strip().lower()
    if not SHA256_HEX_RE.fullmatch(exp_p) or (raw_exp_r and not SHA256_HEX_RE.fullmatch(raw_exp_r)):
        return None, f"{role} {norm_sid} invalid 64-char hex prompt/reply digest"
    if not isinstance(inline_reply, str) or not inline_reply.strip():
        return None, f"{role} {norm_sid} missing non-empty reply text for gemini review evidence"
    exp_r = raw_exp_r or sha256_text(inline_reply)
    if raw_exp_r and sha256_text(inline_reply) != raw_exp_r:
        return None, f"{role} {norm_sid} reply_sha256 mismatch against inline reply text"
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        return None, f"{role} {norm_sid} strict_verdict_fn is required (Fail-Closed)"
    if not (ok_v := strict_verdict_fn(inline_reply))[0]:
        return None, f"{role} {norm_sid} strict verdict check failed: {ok_v[1]}"
    if not db_path or not db_path.is_file():
        return None, f"session provenance DB missing at {db_path}"
    r_db = receipts_db_path_for(db_path)
    gem_dbs, gem_fps_b, ck_tail = ((r_db, True),), None, None
    if strict_verdict_fn is parse_strict_final_verdict and (prompt_binding_fn is None or prompt_binding_fn is validate_reviewer_prompt_bindings):
        hp = Path((str(hmac_key_file) if hmac_key_file is not None else os.environ.get(HMAC_KEY_FILE_ENV, "").strip()) or DEFAULT_HMAC_KEY_FILE)
        gem_fps_b = (_sqlite_db_fingerprint(r_db, include_mode_owner=True),)
        ck_tail = (_sqlite_db_fingerprint(db_path, include_mode_owner=True), _path_stat_fp(r_db.parent, "dir"), str(hp), _path_stat_fp(hp, "lstat"), role, norm_sid, clean_repo.lower(), valid_pr, clean_head, clean_int, exp_p, exp_r, sha256_text(inline_reply))
        hit, cached_val = _receipt_cache_get(("gemini_pr_review_v1",) + gem_fps_b + ck_tail)
        if hit and isinstance(cached_val, dict):
            return dict(cached_val), "ok"
    if not (tb := _check_receipts_trust_boundary(db_path, r_db))[0]:
        return None, f"{role} {norm_sid} {tb[1]}"
    hmac_key, key_err = load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None:
        return None, f"{role} {norm_sid} {key_err}"
    try:
        with closing(open_readonly_sqlite(r_db)) as con:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (PR_REVIEW_RECEIPTS_TABLE,)).fetchone() is None:
                return None, f"{role} {norm_sid} gemini receipts table missing in {r_db}"
            q = "SELECT repo,pr_number,head_sha,reviewer_slot,prompt,prompt_sha256,reply,reply_sha256,created_at,receipt_hmac FROM gemini_pr_review_receipts WHERE review_id = ?"
            row = con.execute(q, (norm_sid,)).fetchone()
    except sqlite3.Error as exc:
        return None, f"{role} {norm_sid} gemini receipts DB read error: {exc}"
    if row is None:
        return None, f"{role} {norm_sid} not found in trusted gemini receipts DB"
    r_repo, r_pr, r_head, r_slot, r_prompt, r_psha, r_reply, r_rsha, r_created, r_hmac = row
    stored_hmac, created_s = str(r_hmac or "").strip().lower(), str(r_created or "").strip()
    if not created_s or not SHA256_HEX_RE.fullmatch(stored_hmac):
        return None, f"{role} {norm_sid} gemini receipt missing or invalid receipt_hmac"
    if isinstance(r_pr, bool) or not isinstance(r_pr, int):
        return None, f"{role} {norm_sid} gemini receipt pr_number {r_pr!r} does not match {valid_pr}"
    exp_hmac = compute_gemini_pr_receipt_hmac(
        key=hmac_key, review_id=norm_sid, repo=str(r_repo or ""), pr_number=r_pr, head_sha=str(r_head or ""),
        reviewer_slot=str(r_slot or ""), prompt_sha256=str(r_psha or ""), reply_sha256=str(r_rsha or ""), created_at=created_s,
    )
    if not hmac.compare_digest(stored_hmac, exp_hmac):
        return None, f"{role} {norm_sid} gemini receipt_hmac verification failed"
    if str(r_repo or "").strip().lower() != clean_repo.lower() or r_pr != valid_pr or str(r_head or "").strip().lower() != clean_head or str(r_slot or "").strip() != role:
        return None, f"{role} {norm_sid} gemini receipt metadata mismatch (repo={r_repo!r}, pr_number={r_pr!r}, head_sha={str(r_head)[:12]}, reviewer_slot={r_slot!r})"
    prompt_s, reply_s = str(r_prompt or ""), str(r_reply or "")
    if not _prompt_binds_sha(prompt_s, clean_head, clean_int):
        return None, f"{role} {norm_sid} gemini receipt prompt not bound to head {clean_head[:12]}"
    if not (ok_p := (prompt_binding_fn or validate_reviewer_prompt_bindings)(prompt_s, role=role, sid=norm_sid, pr_number=valid_pr, repo=clean_repo))[0]:
        return None, ok_p[1]
    stored_psha, stored_rsha = str(r_psha or "").strip().lower(), str(r_rsha or "").strip().lower()
    if sha256_text(prompt_s) != stored_psha or stored_psha != exp_p:
        return None, f"{role} {norm_sid} gemini receipt prompt_sha256 mismatch"
    if sha256_text(reply_s) != stored_rsha or stored_rsha != exp_r:
        return None, f"{role} {norm_sid} gemini receipt reply_sha256 mismatch"
    if not (ok_rv := strict_verdict_fn(reply_s))[0]:
        return None, f"{role} {norm_sid} gemini receipt strict verdict failed: {ok_rv[1]}"
    result = {"session_id": norm_sid, "prompt_sha256": exp_p, "reply_sha256": exp_r, "reply": reply_s}
    if ck_tail is not None and gem_fps_b is not None:
        _receipt_cache_store_if_stable("gemini_pr_review_v1", gem_dbs, gem_fps_b, ck_tail, result)
    return dict(result), "ok"

def main(
    argv: Optional[Sequence[str]] = None, *, strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = parse_strict_final_verdict,
    prompt_binding_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
) -> int:
    parser = argparse.ArgumentParser(description="Trusted immutable Gemini PR review receipt ledger CLI.")
    rec = parser.add_subparsers(dest="command", required=True).add_parser("record-pr-review")
    for flag, kw in (
        ("--session-db", {"required": True}), ("--review-id", {"required": True}), ("--repo", {"required": True}),
        ("--pr", {"type": int, "required": True, "dest": "pr_number"}), ("--head-sha", {"required": True}),
        ("--reviewer-slot", {"required": True, "choices": ("reviewer_1", "reviewer_2")}),
        ("--prompt-file", {"required": True}), ("--reply-file", {"required": True}),
        ("--integration-commit-sha", {"default": None}), ("--hmac-key-file", {"default": None}),
    ):
        rec.add_argument(flag, **kw)
    args = parser.parse_args(argv)
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        print("ERROR: strict_verdict_fn is required (Fail-Closed)", file=sys.stderr)
        return 1
    try:
        res = record_gemini_pr_review_receipt(
            session_db=Path(args.session_db), review_id=args.review_id, repo=args.repo, pr_number=args.pr_number,
            head_sha=args.head_sha, reviewer_slot=args.reviewer_slot,
            prompt=Path(args.prompt_file).read_text(encoding="utf-8"), reply=Path(args.reply_file).read_text(encoding="utf-8"),
            integration_commit_sha=args.integration_commit_sha, strict_verdict_fn=strict_verdict_fn,
            prompt_binding_fn=prompt_binding_fn or validate_reviewer_prompt_bindings,
            hmac_key_file=Path(args.hmac_key_file) if args.hmac_key_file else None,
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
