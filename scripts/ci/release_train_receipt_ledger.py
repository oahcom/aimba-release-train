#!/usr/bin/env python3
"""Fail-Closed HA Gemini bridge dispatch, immutable receipt ledger, and SQLite provenance primitives."""
from __future__ import annotations
import argparse, hashlib, hmac, inspect, ipaddress, json, math, os, random, re, socket, sqlite3, stat, sys, threading, time, urllib.error, urllib.parse, urllib.request, uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Set, Tuple
sys.modules.setdefault("release_train_receipt_ledger", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_receipt_ledger", sys.modules[__name__])
if __package__:
    from .release_train_common import extract_single_turn_gemini_create_row
    from .release_train_eleven_questions import prompt_requires_eleven_questions
    from ._release_train_http_deadline import _TIMEOUT_TEXT_RE, _is_gemini_clients_busy_error, _is_safe_failover_exception, _read_http_error_body, _read_response_with_deadline
else:
    from release_train_common import extract_single_turn_gemini_create_row
    from release_train_eleven_questions import prompt_requires_eleven_questions
    from _release_train_http_deadline import _TIMEOUT_TEXT_RE, _is_gemini_clients_busy_error, _is_safe_failover_exception, _read_http_error_body, _read_response_with_deadline

class _RA:
    def __getattr__(self, k: str) -> Any:
        m = __import__(f"{__package__}.release_approval", fromlist=["release_approval"]) if __package__ else __import__("release_approval")
        return getattr(m, k)
ra: Any = _RA()

HEX40_RE, HEX_SHA_RE, SHA256_HEX_RE = re.compile(r"^[0-9a-f]{40}$", re.I), re.compile(r"^[0-9a-f]{12,40}$", re.I), re.compile(r"^[0-9a-f]{64}$", re.I)
UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
NON_CHATGPT_WORKER_RE, GEMINI_REVIEWER_RE = re.compile(r"^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$", re.I), re.compile(r"^gemini-[a-z0-9][a-z0-9._-]{2,63}$", re.I)
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?/[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")
REVIEW_PROMPT_INTENT_RE = _REVIEW_PROMPT_INTENT_RE = re.compile(r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验", re.I)
_PROMPT_EXPLICIT_OWNER_RE = _PROMPT_APPROVAL_OWNER_RE = re.compile(r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-K])\b|^\s*owner\s*:\s*([A-K])\b)", re.I | re.M)
_OWNER_FIELD_RE = re.compile(r"^(?:Owner\s+)?([A-K])$", re.I)
CHATGPT_REVIEW_PROVIDERS, GEMINI_REVIEW_PROVIDERS = frozenset({"chatgpt", "so-mcp"}), frozenset({"gemini", "gemini-subagent"})
ALLOWED_REVIEW_PROVIDERS = CHATGPT_REVIEW_PROVIDERS | GEMINI_REVIEW_PROVIDERS
_PR_REVIEW_SLOTS, _LOOPBACK_HOSTS = frozenset({"reviewer_1", "reviewer_2"}), frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_GEMINI_BRIDGE_URLS = "http://127.0.0.1:3394,http://127.0.0.1:3393"
DEFAULT_GEMINI_TIMEOUT_MS, MAX_GEMINI_FAILOVER_BUDGET_MS = 420_000, 840_000
DEFAULT_GEMINI_BUSY_RETRIES, MAX_GEMINI_BUSY_RETRIES = 2, 5
DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS, MAX_GEMINI_BUSY_BACKOFF_SECONDS = 15.0, 120.0
RECEIPTS_SUBDIR, RECEIPTS_DB_NAME, ARCHIVES_DIR_NAME, PR_REVIEW_RECEIPTS_TABLE = "aimba-gemini-receipts", "receipts.sqlite3", "archives", "gemini_pr_review_receipts"
HMAC_KEY_FILE_ENV, DEFAULT_HMAC_KEY_FILE = "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE", "/etc/aimba/gemini-receipt-hmac.key"
_ALLOWED_SELF_KEY_MODES, _ALLOWED_ROOT_EUID_KEY_MODES, _ALLOWED_ROOT_SHARED_KEY_MODE = frozenset({0o400, 0o600}), frozenset({0o400, 0o600, 0o440}), 0o440
_MIN_HMAC_KEY_BYTES, _MAX_HMAC_KEY_FILE_BYTES, _RECEIPT_HMAC_DOMAIN = 16, 4096, "aimba-gemini-pr-review-receipt-v1"
_RO_SQLITE_ACTIONS = frozenset({sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION})
_BRIDGE_LOCK, _DB_INIT_LOCK = threading.Lock(), threading.Lock()
_LOCAL_IN_FLIGHT: Dict[str, int] = {}
_INITIALIZED_RECEIPTS_DBS: Set[Tuple[str, int]] = set()
_GEMINI_TRANSIENT_REPLY_RES = (
    re.compile(r"too\s+many\s+tasks\s+running", re.I), re.compile(r"please\s+wait\s+for\s+some\s+to\s+complete", re.I),
    re.compile(r"reached\s+your\s+(?:task|usage|message)\s+limit", re.I), re.compile(r"something\s+went\s+wrong.*try\s+again", re.I | re.S),
    re.compile(r"\b(?:gemini_task_limit|resource_exhausted)\b", re.I),
)
_PROMPT_APPROVAL_SHA_RE = re.compile(r"(?:^\s*release_sha\s*:\s*`?([0-9a-fA-F]{40})`?\b|Candidate\s+HEAD\s+SHA[^`\n]*`([0-9a-fA-F]{40})`)", re.I | re.M)
_CHAT_URL_ID_RE = re.compile(r"/app/([0-9a-f]+)", re.I)

def sha256_text(text: str) -> str: return hashlib.sha256(text.encode("utf-8")).hexdigest()
def _json_dict(raw: Any) -> Optional[Dict[str, Any]]:
    try: obj = json.loads(raw) if raw not in (None, "", b"") else None
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError): return None
    return obj if isinstance(obj, dict) else None
def validate_repo_slug(repo: Optional[str]) -> Optional[str]:
    cleaned = str(repo or "").strip()
    if not _REPO_NAME_RE.fullmatch(cleaned): return None
    owner, name = cleaned.split("/", 1)
    return None if (".." in owner or ".." in name) else cleaned
_validate_repo_slug = validate_repo_slug
def normalize_review_provider(raw: Any) -> Tuple[Optional[str], str]:
    if raw is None: return "chatgpt", "ok"
    if not isinstance(raw, str): return None, f"invalid review_provider {raw!r}: must be a string"
    if not (cleaned := raw.strip().lower()): return None, "review_provider must not be empty"
    if cleaned in ALLOWED_REVIEW_PROVIDERS: return cleaned, "ok"
    return None, f"unsupported review_provider {raw!r}; expected one of chatgpt, so-mcp, gemini, gemini-subagent"
def is_gemini_review_provider(provider: Optional[str]) -> bool: return str(provider or "").strip().lower() in GEMINI_REVIEW_PROVIDERS
def resolve_reviewer_providers(
    review_provider: Any = None, reviewer_1_provider: Any = None, reviewer_2_provider: Any = None,
) -> Tuple[Optional[str], Optional[str], Optional[str], str]:
    norm_g, g_err = normalize_review_provider(review_provider)
    if norm_g is None: return None, None, None, g_err
    out: List[str] = []
    for field, raw_val in (("reviewer_1_provider", reviewer_1_provider), ("reviewer_2_provider", reviewer_2_provider)):
        if raw_val is None:
            out.append(norm_g)
            continue
        norm_s, s_err = normalize_review_provider(raw_val)
        if norm_s is None: return None, None, None, s_err.replace("review_provider", field)
        out.append(norm_s)
    return norm_g, out[0], out[1], "ok"
def validate_session_ids(
    worker: str, rev1: str, rev2: str, *, review_provider: Optional[str] = None,
    reviewer_1_provider: Optional[str] = None, reviewer_2_provider: Optional[str] = None,
) -> Tuple[bool, str, bool]:
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
    if norm_p is None: return False, prov_err, False
    for role, sid in (("worker_session", worker), ("reviewer_1", rev1), ("reviewer_2", rev2)):
        if "`" in sid: return False, f"{role} {sid!r} must not contain backticks", False
    worker_is_uuid = bool(UUID_SESSION_RE.fullmatch(worker))
    if not worker_is_uuid and not NON_CHATGPT_WORKER_RE.fullmatch(worker):
        return False, f"worker_session {worker!r} is neither a valid UUID nor a valid gemini/opencode session ID", False
    for role, sid, slot_prov in (("reviewer_1", rev1, prov1), ("reviewer_2", rev2, prov2)):
        if is_gemini_review_provider(slot_prov):
            if not (UUID_SESSION_RE.fullmatch(sid) or GEMINI_REVIEWER_RE.fullmatch(sid)):
                return False, f"{role} {sid!r} is neither a valid UUID nor a valid gemini reviewer ID", False
        elif not UUID_SESSION_RE.fullmatch(sid):
            return False, f"{role} {sid!r} is not a valid UUID", False
    if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
        return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct", False
    return True, "ok", worker_is_uuid
def _readonly_sqlite_authorizer(action: int, *_args: Any) -> int: return sqlite3.SQLITE_OK if action in _RO_SQLITE_ACTIONS else sqlite3.SQLITE_DENY
def open_readonly_sqlite(db_path: Path, *, timeout: float = 5.0) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=timeout)
    try:
        con.set_authorizer(_readonly_sqlite_authorizer)
    except Exception:
        con.close()
        raise
    return con
def owner_prompt_matches(prompt_text: str, expected_owner: str) -> bool:
    if not (oid := (expected_owner or "").strip().upper()): return False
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
        if not ap.is_file(): return None, f"{role} {sid} archive_path missing: {archive_path}"
        try: reply_bytes = ap.read_bytes()
        except OSError as exc: return None, f"{role} {sid} archive read error: {exc}"
        if hashlib.sha256(reply_bytes).hexdigest() != expected_sha256: return None, f"{role} {sid} archive SHA256 tampered"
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
        except (OSError, json.JSONDecodeError): pass
    if isinstance(inline_reply := evidence.get(f"{role}_reply"), str) and inline_reply:
        if sha256_text(inline_reply) != expected_sha256: return None, f"{role} {sid} inline reply SHA256 mismatch against so-mcp receipt"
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
    if not db_path.is_file(): return False, f"session provenance DB missing at {db_path}"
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
                return (True, "ok") if ok_g else (False, f"owner session {session_id} lacks cold-start session.create in so-mcp ({r_g})")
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
            if real is None: return False, err
            if _approval_sig(real) != _approval_sig(expected_approval):
                return False, (
                    f"owner session {session_id} Issue comment does not match real so-mcp reply "
                    f"(comment={expected_approval.verdict}/{expected_approval.rejected_prs} vs real={real.verdict}/{real.rejected_prs})"
                )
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

def _now_iso() -> str: return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
def _no_proxy_opener() -> urllib.request.OpenerDirector: return urllib.request.build_opener(urllib.request.ProxyHandler({}))
def _is_loopback_host(host: Optional[str]) -> bool:
    if not (clean := (host or "").strip().lower().strip("[]")): return False
    if clean in _LOOPBACK_HOSTS: return True
    try: return ipaddress.ip_address(clean).is_loopback
    except ValueError: return False
def parse_gemini_bridge_urls(env: Mapping[str, str]) -> List[str]:
    raw = env.get("AIMBA_GEMINI_BRIDGE_URLS") or env.get("GEMINI_BRIDGE_URLS") or env.get("GEMINI_BRIDGE_URL") or DEFAULT_GEMINI_BRIDGE_URLS
    if not (entries := [p.strip().rstrip("/") for p in str(raw).split(",") if p.strip()]):
        raise RuntimeError("No Gemini bridge URLs configured")
    urls, seen = [], set()
    for entry in entries:
        u = urllib.parse.urlparse(entry)
        if u.scheme != "http" or not _is_loopback_host(u.hostname) or not u.port or u.path not in ("", "/") or u.query or u.fragment or u.username or u.password:
            raise RuntimeError(f"Fail-Closed: Gemini bridge URL must be loopback http://<host>:<port>: {entry!r}")
        if (norm := f"http://{u.hostname}:{u.port}") not in seen:
            seen.add(norm)
            urls.append(norm)
    return urls
def resolve_gemini_timeout_ms(env: Mapping[str, str]) -> int:
    raw = (env.get("AIMBA_GEMINI_SEND_TIMEOUT_MS") or env.get("GEMINI_BRIDGE_SEND_TIMEOUT_MS") or str(DEFAULT_GEMINI_TIMEOUT_MS)).strip()
    return max(30_000, min(int(raw) if raw.isdigit() else DEFAULT_GEMINI_TIMEOUT_MS, MAX_GEMINI_FAILOVER_BUDGET_MS))
def resolve_gemini_busy_retries(env: Mapping[str, str]) -> int:
    raw = str(env.get("AIMBA_GEMINI_BUSY_RETRIES") or "").strip()
    try: return max(0, min(int(raw), MAX_GEMINI_BUSY_RETRIES)) if raw else DEFAULT_GEMINI_BUSY_RETRIES
    except ValueError: return DEFAULT_GEMINI_BUSY_RETRIES
def resolve_gemini_busy_backoff_seconds(env: Mapping[str, str]) -> float:
    raw = str(env.get("AIMBA_GEMINI_BUSY_BACKOFF_SECONDS") or "").strip()
    try: val = float(raw) if raw else DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    except ValueError: return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS
    return DEFAULT_GEMINI_BUSY_BACKOFF_SECONDS if (not math.isfinite(val) or val < 0.0) else min(val, MAX_GEMINI_BUSY_BACKOFF_SECONDS)
def probe_gemini_bridge_health(url: str, *, timeout: float = 2.5) -> Optional[Dict[str, Any]]:
    try:
        with _no_proxy_opener().open(urllib.request.Request(f"{url}/health", method="GET"), timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200: return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception: return None
    if not isinstance(data, dict) or not data.get("ok") or not data.get("extensionConnected"): return None
    live = int(data.get("liveClients") or data.get("clients") or 0)
    if live <= 0: return None
    return {
        "url": url, "instanceId": str(data.get("instanceId") or "").strip(), "liveClients": live,
        "idleClients": int(data["idleClients"]) if data.get("idleClients") is not None else live,
        "inFlight": int(data.get("inFlight") or 0),
    }
def _node_key_for_info(info: Mapping[str, Any]) -> str: return str(info.get("instanceId") or "").strip() or str(info["url"])
def _score_bridge_node(info: Mapping[str, Any], local_in_flight: int) -> Tuple[bool, int, int]:
    eff_in, eff_idle = int(info.get("inFlight") or 0) + local_in_flight, max(0, int(info.get("idleClients") or 0) - local_in_flight)
    return (eff_idle > 0, eff_idle, -eff_in)
def _collect_unique_healthy_bridges(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> List[Dict[str, Any]]:
    healthy, seen = [], set()
    for u in urls:
        if (info := probe_fn(u)) is None: continue
        inst = str(info.get("instanceId") or "").strip()
        if inst and inst in seen: continue
        if inst: seen.add(inst)
        healthy.append(dict(info))
    if not healthy: raise RuntimeError("HTTP 503 Service Unavailable: No healthy Gemini bridge node available")
    return healthy
def _rank_healthy_gemini_bridges(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> List[str]:
    healthy = _collect_unique_healthy_bridges(urls, probe_fn=probe_fn)
    with _BRIDGE_LOCK:
        healthy.sort(key=lambda x: _score_bridge_node(x, _LOCAL_IN_FLIGHT.get(_node_key_for_info(x), 0)), reverse=True)
    return [str(item["url"]) for item in healthy]
def select_healthy_gemini_bridge(urls: Sequence[str], *, probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health) -> str:
    return _rank_healthy_gemini_bridges(urls, probe_fn=probe_fn)[0]
def _reserve_next_healthy_node(healthy_nodes: Sequence[Mapping[str, Any]], tried_keys: Set[str]) -> Optional[Tuple[str, str]]:
    with _BRIDGE_LOCK:
        if not (rem := [info for info in healthy_nodes if _node_key_for_info(info) not in tried_keys]):
            return None
        best = max(rem, key=lambda x: _score_bridge_node(x, _LOCAL_IN_FLIGHT.get(_node_key_for_info(x), 0)))
        key = _node_key_for_info(best)
        tried_keys.add(key)
        _LOCAL_IN_FLIGHT[key] = _LOCAL_IN_FLIGHT.get(key, 0) + 1
        return str(best["url"]), key
def _release_node_slot(node_key: str) -> None:
    with _BRIDGE_LOCK:
        cur = _LOCAL_IN_FLIGHT.get(node_key, 0)
        _LOCAL_IN_FLIGHT.pop(node_key, None) if cur <= 1 else _LOCAL_IN_FLIGHT.__setitem__(node_key, cur - 1)
def _extract_expected_approval_target(prompt: str) -> Tuple[Optional[str], Optional[str]]:
    tail = prompt[prompt.rfind("AIMBA_RELEASE_APPROVAL:"):] if "AIMBA_RELEASE_APPROVAL:" in (prompt or "") else (prompt or "")
    om, sm = _PROMPT_EXPLICIT_OWNER_RE.search(tail) or _PROMPT_EXPLICIT_OWNER_RE.search(prompt or ""), _PROMPT_APPROVAL_SHA_RE.search(tail) or _PROMPT_APPROVAL_SHA_RE.search(prompt or "")
    return ((om.group(1) or om.group(2)).upper() if om else None), ((sm.group(1) or sm.group(2)).lower() if sm else None)
def detect_transient_gemini_bridge_reply(reply: str, *, prompt: str = "", expected_session_id: Optional[str] = None) -> Optional[str]:
    if not (text := (reply or "").strip()): return "empty Gemini bridge reply"
    for pat in _GEMINI_TRANSIENT_REPLY_RES:
        if pat.search(text): return f"Gemini bridge rate/task limit reply ({pat.pattern})"
    if "AIMBA_RELEASE_APPROVAL:" in (prompt or ""):
        exp_owner, exp_sha = _extract_expected_approval_target(prompt)
        if exp_owner and exp_sha:
            parsed, parse_reason = ra.parse_owner_approval(
                text, expected_owner=exp_owner, expected_sha=exp_sha,
                expected_session_id=(expected_session_id or str(uuid.uuid4())).strip(),
                require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt),
            )
            if parsed is None: return f"Gemini bridge reply rejected by structured approval guard ({parse_reason})"
        elif not ra.APPROVAL_BLOCK_RE.search(ra.strip_non_authoritative_markdown(text)):
            tf = ra._TRAILING_FENCED_APPROVAL_RE.search(text)
            if tf is None or not ra.APPROVAL_BLOCK_RE.search(tf.group("inner")):
                return "Gemini bridge returned incomplete reply missing authoritative AIMBA_RELEASE_APPROVAL block"
    return None
def _sanitize_gemini_model(raw_model: Any, default: str) -> str:
    first = next((ln.strip() for ln in str(raw_model or "").splitlines() if ln.strip()), "")
    return re.sub(r"\s*keyboard_arrow_down\s*$", "", first, flags=re.I).strip() or default

def _extract_bridge_chat_id(payload: Mapping[str, Any]) -> str:
    if cid := str(payload.get("chatId") or "").strip(): return cid
    m = _CHAT_URL_ID_RE.search(str(payload.get("url") or "").strip())
    return m.group(1) if m else ""

def post_gemini_bridge_send(
    url: str, *, prompt: str, model: str = "Neon", mode: str = "task", timeout_ms: int = DEFAULT_GEMINI_TIMEOUT_MS,
    socket_timeout_seconds: Optional[float] = None, deadline_monotonic: Optional[float] = None, clock_fn: Callable[[], float] = time.monotonic,
) -> Dict[str, Any]:
    eff_to = (timeout_ms / 1000.0) + 30.0
    if socket_timeout_seconds is not None:
        if float(socket_timeout_seconds) <= 0.0: raise TimeoutError("Gemini bridge socket timeout budget exhausted")
        eff_to = min(eff_to, float(socket_timeout_seconds))
    abs_dl = float(deadline_monotonic) if deadline_monotonic is not None else None
    if abs_dl is not None:
        if (rem := abs_dl - clock_fn()) <= 0.0: raise TimeoutError("Gemini bridge wall-clock deadline exhausted before send")
        eff_to = min(eff_to, rem)
    body = json.dumps({"prompt": prompt, "mode": mode, "model": model, "newChat": True, "timeoutMs": timeout_ms}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"{url}/send", data=body, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with _no_proxy_opener().open(req, timeout=eff_to) as resp:
            status, raw = getattr(resp, "status", 200), _read_response_with_deadline(resp, deadline_monotonic=abs_dl, clock_fn=clock_fn).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        _read_http_error_body(exc, deadline_monotonic=abs_dl, clock_fn=clock_fn)
        raise
    if status != 200: raise RuntimeError(f"Gemini bridge /send returned HTTP {status}")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or not payload.get("ok") or not str(payload.get("reply") or "").strip():
        parts = (str(payload.get("errorCode") or payload.get("code") or "").strip(), str(payload.get("error") or "").strip()) if isinstance(payload, dict) else ()
        detail = (": ".join(p for p in parts if p) or "empty reply") if isinstance(payload, dict) else "malformed"
        raise RuntimeError(f"Gemini bridge /send failed or empty reply: {detail}")
    return payload
def receipts_db_path_for(session_db: Path) -> Path: return session_db.parent / RECEIPTS_SUBDIR / RECEIPTS_DB_NAME
def _write_immutable_archive(archives_dir: Path, session_id: str, reply: str) -> Tuple[str, str, int]:
    archives_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(archives_dir, 0o700)
    raw, final_name, tmp_name = reply.encode("utf-8"), f"reply-{session_id}.md", f".reply-{session_id}.{uuid.uuid4().hex}.tmp"
    dir_fd = os.open(str(archives_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
        try:
            view, written = memoryview(raw), 0
            while written < len(view): written += os.write(fd, view[written:])
            os.fsync(fd)
        finally: os.close(fd)
        try: os.link(tmp_name, final_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        finally:
            try: os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError: pass
        os.fsync(dir_fd)
    finally: os.close(dir_fd)
    return str(archives_dir / final_name), hashlib.sha256(raw).hexdigest(), len(raw)
def _ensure_private_mode(path: Path, target_mode: int) -> None:
    if stat.S_IMODE(path.lstat().st_mode) != target_mode: os.chmod(path, target_mode)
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
def _build_send_kwargs(send_fn: Callable[..., Any], prompt: str, model: str, mode: str, timeout_ms: int, rem_ms: int, deadline: float, clock_fn: Callable[[], float]) -> Dict[str, Any]:
    kw: Dict[str, Any] = {"prompt": prompt, "model": model, "mode": mode, "timeout_ms": min(timeout_ms, rem_ms)}
    try:
        params = inspect.signature(send_fn).parameters
        has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if "socket_timeout_seconds" in params or has_kw: kw["socket_timeout_seconds"] = rem_ms / 1000.0
        if "deadline_monotonic" in params or has_kw: kw["deadline_monotonic"] = deadline
        if clock_fn is not time.monotonic and ("clock_fn" in params or has_kw): kw["clock_fn"] = clock_fn
    except (TypeError, ValueError): pass
    return kw

def dispatch_gemini_bridge_with_receipt(
    prompt: str, *, session_db: Path, env: Mapping[str, str],
    probe_fn: Callable[[str], Optional[Dict[str, Any]]] = probe_gemini_bridge_health,
    send_fn: Callable[..., Dict[str, Any]] = post_gemini_bridge_send,
    clock_fn: Callable[[], float] = time.monotonic, sleep_fn: Callable[[float], None] = time.sleep,
    jitter_fn: Callable[[float, float], float] = random.uniform,
    abort_event: Optional[threading.Event] = None,
) -> Tuple[str, str, str]:
    healthy_nodes = _collect_unique_healthy_bridges(parse_gemini_bridge_urls(env), probe_fn=probe_fn)
    timeout_ms, busy_retries, backoff_base = resolve_gemini_timeout_ms(env), resolve_gemini_busy_retries(env), resolve_gemini_busy_backoff_seconds(env)
    model, mode = (env.get("AIMBA_GEMINI_MODEL") or "Neon").strip() or "Neon", (env.get("AIMBA_GEMINI_MODE") or "task").strip() or "task"
    session_id, deadline, budget_msg = str(uuid.uuid4()), clock_fn() + (MAX_GEMINI_FAILOVER_BUDGET_MS / 1000.0), f"failover wall-clock budget ({MAX_GEMINI_FAILOVER_BUDGET_MS}ms) exhausted"
    chosen, payload, reply, errors, tried_keys, busy_round, round_attempts, round_all_busy = "", None, "", [], set(), 0, 0, True
    while True:
        if abort_event is not None and abort_event.is_set(): raise InterruptedError("stop requested during Gemini bridge dispatch")
        if (rem_ms := int((deadline - clock_fn()) * 1000.0)) < 5_000:
            errors.append(budget_msg)
            break
        if (reserved := _reserve_next_healthy_node(healthy_nodes, tried_keys)) is None:
            if not (round_attempts > 0 and round_all_busy and busy_round < busy_retries): break
            if (rem_sec := deadline - clock_fn()) <= 5.0:
                errors.append(budget_msg)
                break
            sleep_sec = min(backoff_base * (busy_round + 1) * max(0.5, min(1.5, float(jitter_fn(0.75, 1.25)))), max(0.0, rem_sec - 5.0)) if backoff_base > 0.0 else 0.0
            busy_round += 1
            if abort_event is not None and abort_event.is_set(): raise InterruptedError("stop requested before Gemini bridge 503 backoff")
            if sleep_sec > 0.0:
                if abort_event is not None and abort_event.wait(timeout=sleep_sec): raise InterruptedError("stop requested during Gemini bridge 503 backoff")
                if abort_event is None: sleep_fn(sleep_sec)
            if (deadline - clock_fn()) <= 5.0:
                errors.append(budget_msg)
                break
            tried_keys.clear()
            round_attempts, round_all_busy = 0, True
            continue
        candidate_url, node_key = reserved
        try:
            try:
                cand_payload = send_fn(candidate_url, **_build_send_kwargs(send_fn, prompt, model, mode, timeout_ms, rem_ms, deadline, clock_fn))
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
                    msg = f"request timeout on {candidate_url} (aborted failover to prevent duplicate submission)" if is_to else f"non-failover error on {candidate_url}"
                    raise RuntimeError(f"Gemini bridge {msg}: {type(exc).__name__}: {detail}") from exc
                round_attempts, round_all_busy = round_attempts + 1, round_all_busy and _is_gemini_clients_busy_error(exc)
                errors.append(f"{candidate_url}: {type(exc).__name__}: {detail}")
                continue
            cand_reply = str(cand_payload["reply"])
            if (bad := detect_transient_gemini_bridge_reply(cand_reply, prompt=prompt, expected_session_id=session_id)) is not None:
                round_attempts, round_all_busy = round_attempts + 1, False
                errors.append(f"{candidate_url}: {bad}")
                continue
            chosen, payload, reply = candidate_url, cand_payload, cand_reply
            break
        finally:
            _release_node_slot(node_key)
    if payload is None:
        raise RuntimeError("Gemini bridge transient failure across all healthy nodes (HTTP 503 Service Unavailable): " + "; ".join(errors))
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
        try: os.unlink(archive_path)
        except OSError as exc: print(f"WARNING: failed to clean orphan Gemini archive {archive_path}: {exc}", file=sys.stderr)
        raise
    finally:
        if con is not None: con.close()
    return session_id, "gemini", reply

def _check_receipts_trust_boundary(session_db: Path, r_db: Path, *, allow_missing: bool = False) -> Tuple[bool, str]:
    if r_db.parent.is_symlink() or r_db.is_symlink(): return False, f"gemini receipts directory/DB must not be a symlink: {r_db}"
    try: base_uid = session_db.stat().st_uid
    except OSError as exc: return False, f"gemini receipts stat error: {exc}"
    for target, expect_dir, label in ((r_db.parent, True, "directory"), (r_db, False, "DB")):
        try: st = target.lstat()
        except FileNotFoundError:
            if allow_missing: continue
            return False, f"gemini receipts DB absent at {r_db}"
        except OSError as exc: return False, f"gemini receipts stat error: {exc}"
        if (expect_dir and not stat.S_ISDIR(st.st_mode)) or (not expect_dir and not stat.S_ISREG(st.st_mode)):
            return False, f"gemini receipts {label} has invalid file type: {target}"
        if st.st_uid != base_uid: return False, "gemini receipts UID mismatch against session_db authority"
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0: return False, "gemini receipts directory/DB permissions must be private (0700/0600)"
    return True, "ok"
def _read_verified_archive(r_db: Path, archive_path: str, expected_sha: str, expected_uid: int) -> Tuple[Optional[str], str]:
    try:
        ap = Path(archive_path).resolve(strict=True)
        ap.relative_to((r_db.parent / ARCHIVES_DIR_NAME).resolve(strict=True))
        st = ap.stat()
        if st.st_uid != expected_uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0: return None, "gemini archive ownership/mode violates private boundary"
        raw = ap.read_bytes()
    except Exception as exc: return None, f"gemini archive unavailable: {exc}"
    return (raw.decode("utf-8", errors="replace"), "gemini_archive") if hashlib.sha256(raw).hexdigest() == expected_sha else (None, "gemini archive SHA256 tampered")
def _parse_verified_owner_archive(
    r_db: Path, sid: str, release_sha: str, expected_owner: str, prompt_text: str,
    reply_sha: str, archive_path: str, archive_sha: str, base_uid: int,
) -> Tuple[Optional[ra.OwnerApproval], str]:
    if not reply_sha or reply_sha != archive_sha: return None, f"gemini owner session {sid} reply/archive SHA256 mismatch"
    reply_text, src_or_err = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
    if reply_text is None: return None, src_or_err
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
    except sqlite3.Error as exc: return False, f"gemini receipts DB read error: {exc}"
    if row is None: return False, f"owner session {session_id} not found in gemini receipts"
    prompt_text, prompt_sha, reply_sha, archive_path, archive_sha = row
    if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner):
        return False, f"gemini owner session {session_id} prompt not bound to Owner {expected_owner} / {release_sha[:12]}"
    actual_psha = sha256_text(prompt_text)
    if actual_psha != prompt_sha or (expected_prompt_sha256 and actual_psha != expected_prompt_sha256):
        return False, f"gemini owner session {session_id} prompt SHA256 mismatch"
    real, err = _parse_verified_owner_archive(r_db, session_id, release_sha, expected_owner, prompt_text, reply_sha, archive_path, archive_sha, session_db.stat().st_uid)
    if real is None: return False, err
    if _approval_sig(real) != _approval_sig(expected_approval):
        return False, f"gemini owner session {session_id} real reply disagrees with declared approval"
    return True, "ok"
def find_verified_gemini_owner_session_in_receipts(
    session_db: Path, release_sha: str, *, expected_owner: str, expected_prompt_sha256: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
) -> Optional[ra.OwnerApproval]:
    r_db = receipts_db_path_for(session_db)
    if not _check_receipts_trust_boundary(session_db, r_db)[0]: return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    try:
        with closing(open_readonly_sqlite(r_db)) as con:
            q = "SELECT session_id,prompt_text,reply_sha256,archive_path,archive_sha256 FROM gemini_owner_receipts WHERE prompt_sha256=? ORDER BY rowid DESC"
            rows = con.execute(q, (expected_prompt_sha256,)).fetchall()
    except sqlite3.Error: return None
    base_uid = session_db.stat().st_uid
    for sid, prompt_text, reply_sha, archive_path, archive_sha in rows:
        if release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner): continue
        parsed, err = _parse_verified_owner_archive(r_db, sid, release_sha, expected_owner, prompt_text, reply_sha, archive_path, archive_sha, base_uid)
        if parsed is None:
            if "approval parse failed" in err: continue
            return None
        if parsed.verdict != "APPROVE": return None
        if sid.lower() not in forbidden: return parsed
    return None

def _validate_hmac_key_stat(st: os.stat_result, key_path: Path, *, euid: int, egid: int, supplementary_gids: Optional[Collection[int]] = None) -> Tuple[bool, str]:
    if not stat.S_ISREG(st.st_mode): return False, f"gemini receipt HMAC key path must be a regular file: {key_path}"
    mode = stat.S_IMODE(st.st_mode)
    if euid == 0:
        if st.st_uid != 0: return False, f"gemini receipt HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0)"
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
    try: fd = os.open(str(key_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc: return None, f"gemini receipt HMAC key unavailable at {key_path}: {exc}"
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
    except OSError as exc: return None, f"gemini receipt HMAC key read error at {key_path}: {exc}"
    finally: os.close(fd)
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
    inline_reply: str = "", strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
) -> Tuple[Optional[Dict[str, str]], str]:
    _ = supersedes_commits, integration_commit_sha
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        return None, f"{role} {sid} strict_verdict_fn is required (Fail-Closed)"
    q_cr = "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1"
    if not con.execute(q_cr, (sid,)).fetchone():
        return None, f"{role} {sid} lacks cold-start session.create record in so-mcp"
    q_sd = "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC"
    send_rows = con.execute(q_sd, (sid,)).fetchall()
    if not send_rows: return None, f"{role} {sid} has no succeeded session.send record in so-mcp"
    prompt_text, res_obj = find_sha_bound_send_turn(send_rows, head_sha)
    if res_obj is None or prompt_text is None:
        return None, f"{role} {sid} has no succeeded session.send prompt bound to head {head_sha[:12]}"
    ok_p, p_err = validate_reviewer_prompt_bindings(prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo)
    if not ok_p: return None, p_err
    actual_p_sha, r_sha, d_err = validate_reviewer_receipt_digests(
        prompt_text, res_obj, role=role, sid=sid,
        expected_prompt_sha256=expected_prompt_sha256, expected_reply_sha256=expected_reply_sha256,
    )
    if actual_p_sha is None or r_sha is None: return None, d_err
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role=role, sid=sid, expected_sha256=r_sha, res_obj=res_obj,
        evidence={f"{role}_reply": inline_reply} if inline_reply else {}, con=con,
    )
    if reply_text is None: return None, src_or_err
    ok_v, v_err = strict_verdict_fn(reply_text)
    if not ok_v: return None, f"{role} {sid} strict verdict check failed: {v_err}"
    return {"session_id": sid, "prompt_sha256": actual_p_sha, "reply_sha256": r_sha, "reply": reply_text}, "ok"

def verify_review_sessions_with_providers(
    evidence: Mapping[str, Any], head_sha: str, *, db_path: Path, repo: Optional[str],
    extract_sqlite_fn: Any = extract_reviewer_receipt_from_sqlite,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
) -> Tuple[bool, str]:
    if strict_verdict_fn is None or not callable(strict_verdict_fn):
        return False, "strict_verdict_fn is required (Fail-Closed)"
    worker, rev1, rev2 = (str(evidence.get(k) or "") for k in ("worker_session", "reviewer_1", "reviewer_2"))
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(
        evidence.get("review_provider"), evidence.get("reviewer_1_provider"), evidence.get("reviewer_2_provider"),
    )
    if norm_p is None: return False, prov_err
    ok_ids, id_err, worker_is_uuid = validate_session_ids(
        worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2,
    )
    if not ok_ids: return False, id_err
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
    if not db_path or not db_path.is_file(): return False, f"session provenance DB missing at {db_path}"
    ev_pr_raw = str(evidence.get("pr_number") or "").strip()
    target_repo = str(evidence.get("repo") or "").strip() or (repo or "").strip() or None
    int_sha = str(evidence.get("integration_commit_sha") or "").strip() or None
    pr_num = int(ev_pr_raw) if ev_pr_raw.isdigit() else None
    con: Optional[sqlite3.Connection] = None
    try:
        if worker_is_uuid or not g1 or not g2: con = open_readonly_sqlite(db_path)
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
                receipt, reason = extract_sqlite_fn(con, db_path, supersedes_commits=evidence.get("supersedes_commits") or (), **kw)
            if receipt is None: return False, reason
            digests[role] = receipt["reply_sha256"]
        if digests["reviewer_1"] == digests["reviewer_2"]:
            return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    except sqlite3.Error as exc:
        return False, f"session provenance DB read error: {exc}"
    finally:
        if con is not None: con.close()
    return True, "ok"
def _validate_pr_target(repo: Optional[str], pr_number: Optional[int], head_sha: str, integration_commit_sha: Optional[str]) -> Tuple[Optional[Tuple[str, int, str, Optional[str]]], str]:
    if not (clean_repo := validate_repo_slug(repo)): return None, f"invalid repository {repo!r} (expected owner/name)"
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0: return None, f"pr_number must be a positive integer, got {pr_number!r}"
    if not HEX40_RE.fullmatch(clean_head := str(head_sha or "").strip().lower()): return None, f"head_sha must be a 40-char hex SHA, got {head_sha!r}"
    clean_int = (str(integration_commit_sha).strip().lower() if isinstance(integration_commit_sha, str) else "") if integration_commit_sha is not None else None
    if clean_int is not None and not HEX40_RE.fullmatch(clean_int): return None, f"integration_commit_sha must be a 40-char hex SHA, got {integration_commit_sha!r}"
    return (clean_repo, pr_number, clean_head, clean_int), "ok"
def _prompt_binds_sha(prompt: str, clean_head: str, clean_int: Optional[str]) -> bool: return clean_head in prompt.lower() or (clean_int is not None and clean_int in prompt.lower())

def record_gemini_pr_review_receipt(
    *, session_db: Path, review_id: str, repo: str, pr_number: int, head_sha: str, reviewer_slot: str,
    prompt: str, reply: str, integration_commit_sha: Optional[str] = None,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
    prompt_binding_fn: Optional[Callable[..., Tuple[bool, str]]] = None, hmac_key_file: Optional[Path] = None,
) -> Dict[str, Any]:
    rid, slot = str(review_id or "").strip().lower(), str(reviewer_slot or "").strip()
    if not rid or "`" in rid or not (UUID_SESSION_RE.fullmatch(rid) or GEMINI_REVIEWER_RE.fullmatch(rid)):
        raise ValueError(f"invalid gemini review_id {review_id!r}")
    target, t_err = _validate_pr_target(repo, pr_number, head_sha, integration_commit_sha)
    if target is None: raise ValueError(t_err)
    clean_repo, valid_pr, clean_head, clean_int = target
    if slot not in _PR_REVIEW_SLOTS: raise ValueError(f"reviewer_slot must be reviewer_1 or reviewer_2, got {reviewer_slot!r}")
    if not isinstance(prompt, str) or not prompt.strip() or not isinstance(reply, str) or not reply.strip():
        raise ValueError("prompt and reply must be non-empty strings")
    if not _prompt_binds_sha(prompt, clean_head, clean_int): raise ValueError(f"{slot} {rid} prompt is not bound to head {clean_head[:12]}")
    if not (ok_b := (prompt_binding_fn or validate_reviewer_prompt_bindings)(prompt, role=slot, sid=rid, pr_number=valid_pr, repo=clean_repo))[0]:
        raise ValueError(ok_b[1])
    if strict_verdict_fn is None or not callable(strict_verdict_fn): raise ValueError("strict_verdict_fn is required")
    if not (ok_v := strict_verdict_fn(reply))[0]: raise ValueError(f"{slot} {rid} strict verdict check failed: {ok_v[1]}")
    if not (session_db := Path(session_db)).is_file(): raise ValueError(f"session provenance DB missing at {session_db}")
    hmac_key, key_err = load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None: raise ValueError(key_err)
    prompt_sha, reply_sha, created_at = sha256_text(prompt), sha256_text(reply), _now_iso()
    receipt_hmac = compute_gemini_pr_receipt_hmac(
        key=hmac_key, review_id=rid, repo=clean_repo, pr_number=valid_pr, head_sha=clean_head,
        reviewer_slot=slot, prompt_sha256=prompt_sha, reply_sha256=reply_sha, created_at=created_at,
    )
    r_db = receipts_db_path_for(session_db)
    if not (tb := _check_receipts_trust_boundary(session_db, r_db, allow_missing=True))[0]: raise ValueError(tb[1])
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
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
    prompt_binding_fn: Optional[Callable[..., Tuple[bool, str]]] = None, hmac_key_file: Optional[Path] = None,
) -> Tuple[Optional[Dict[str, str]], str]:
    if not (norm_sid := str(sid or "").strip().lower()): return None, f"{role} {sid!r} missing review_id for gemini receipt binding"
    target, t_err = _validate_pr_target(repo, pr_number, head_sha, integration_commit_sha)
    if target is None: return None, f"{role} {norm_sid} {t_err}"
    clean_repo, valid_pr, clean_head, clean_int = target
    exp_p, raw_exp_r = str(expected_prompt_sha256 or "").strip().lower(), str(expected_reply_sha256 or "").strip().lower()
    if not SHA256_HEX_RE.fullmatch(exp_p) or (raw_exp_r and not SHA256_HEX_RE.fullmatch(raw_exp_r)):
        return None, f"{role} {norm_sid} invalid 64-char hex prompt/reply digest"
    if not isinstance(inline_reply, str) or not inline_reply.strip():
        return None, f"{role} {norm_sid} missing non-empty reply text for gemini review evidence"
    exp_r = raw_exp_r or sha256_text(inline_reply)
    if raw_exp_r and sha256_text(inline_reply) != raw_exp_r: return None, f"{role} {norm_sid} reply_sha256 mismatch against inline reply text"
    if strict_verdict_fn is None or not callable(strict_verdict_fn): return None, f"{role} {norm_sid} strict_verdict_fn is required (Fail-Closed)"
    if not (ok_v := strict_verdict_fn(inline_reply))[0]: return None, f"{role} {norm_sid} strict verdict check failed: {ok_v[1]}"
    if not db_path or not db_path.is_file(): return None, f"session provenance DB missing at {db_path}"
    r_db = receipts_db_path_for(db_path)
    if not (tb := _check_receipts_trust_boundary(db_path, r_db))[0]: return None, f"{role} {norm_sid} {tb[1]}"
    hmac_key, key_err = load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None: return None, f"{role} {norm_sid} {key_err}"
    try:
        with closing(open_readonly_sqlite(r_db)) as con:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (PR_REVIEW_RECEIPTS_TABLE,)).fetchone() is None:
                return None, f"{role} {norm_sid} gemini receipts table missing in {r_db}"
            q = "SELECT repo,pr_number,head_sha,reviewer_slot,prompt,prompt_sha256,reply,reply_sha256,created_at,receipt_hmac FROM gemini_pr_review_receipts WHERE review_id = ?"
            row = con.execute(q, (norm_sid,)).fetchone()
    except sqlite3.Error as exc: return None, f"{role} {norm_sid} gemini receipts DB read error: {exc}"
    if row is None: return None, f"{role} {norm_sid} not found in trusted gemini receipts DB"
    r_repo, r_pr, r_head, r_slot, r_prompt, r_psha, r_reply, r_rsha, r_created, r_hmac = row
    stored_hmac, created_s = str(r_hmac or "").strip().lower(), str(r_created or "").strip()
    if not created_s or not SHA256_HEX_RE.fullmatch(stored_hmac): return None, f"{role} {norm_sid} gemini receipt missing or invalid receipt_hmac"
    if isinstance(r_pr, bool) or not isinstance(r_pr, int): return None, f"{role} {norm_sid} gemini receipt pr_number {r_pr!r} does not match {valid_pr}"
    exp_hmac = compute_gemini_pr_receipt_hmac(
        key=hmac_key, review_id=norm_sid, repo=str(r_repo or ""), pr_number=r_pr, head_sha=str(r_head or ""),
        reviewer_slot=str(r_slot or ""), prompt_sha256=str(r_psha or ""), reply_sha256=str(r_rsha or ""), created_at=created_s,
    )
    if not hmac.compare_digest(stored_hmac, exp_hmac): return None, f"{role} {norm_sid} gemini receipt_hmac verification failed"
    if str(r_repo or "").strip().lower() != clean_repo.lower() or r_pr != valid_pr or str(r_head or "").strip().lower() != clean_head or str(r_slot or "").strip() != role:
        return None, f"{role} {norm_sid} gemini receipt metadata mismatch (repo={r_repo!r}, pr_number={r_pr!r}, head_sha={str(r_head)[:12]}, reviewer_slot={r_slot!r})"
    prompt_s, reply_s = str(r_prompt or ""), str(r_reply or "")
    if not _prompt_binds_sha(prompt_s, clean_head, clean_int): return None, f"{role} {norm_sid} gemini receipt prompt not bound to head {clean_head[:12]}"
    if not (ok_p := (prompt_binding_fn or validate_reviewer_prompt_bindings)(prompt_s, role=role, sid=norm_sid, pr_number=valid_pr, repo=clean_repo))[0]:
        return None, ok_p[1]
    stored_psha, stored_rsha = str(r_psha or "").strip().lower(), str(r_rsha or "").strip().lower()
    if sha256_text(prompt_s) != stored_psha or stored_psha != exp_p: return None, f"{role} {norm_sid} gemini receipt prompt_sha256 mismatch"
    if sha256_text(reply_s) != stored_rsha or stored_rsha != exp_r: return None, f"{role} {norm_sid} gemini receipt reply_sha256 mismatch"
    if not (ok_rv := strict_verdict_fn(reply_s))[0]: return None, f"{role} {norm_sid} gemini receipt strict verdict failed: {ok_rv[1]}"
    return {"session_id": norm_sid, "prompt_sha256": exp_p, "reply_sha256": exp_r, "reply": reply_s}, "ok"

def main(
    argv: Optional[Sequence[str]] = None, *, strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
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
        print("ERROR: strict_verdict_fn is required (Fail-Closed; use release_train_gemini_pr_receipts CLI)", file=sys.stderr)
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
