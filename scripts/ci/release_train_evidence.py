"""Machine-verifiable review evidence and so-mcp SQLite provenance verification."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_train_eleven_questions import prompt_requires_eleven_questions
from release_train_evidence_schema import (
    ALLOWED_REVIEW_PROVIDERS, CANONICAL_EVIDENCE_FIELDS, CHATGPT_REVIEW_PROVIDERS,
    DEFAULT_SCHEMA_V2_CUTOFF_UTC, EVIDENCE_SCHEMA_V1, EVIDENCE_SCHEMA_V2, GEMINI_REVIEWER_RE,
    GEMINI_REVIEW_PROVIDERS, HEX40_RE, HEX_SHA_RE, LATEST_EVIDENCE_SCHEMA_VERSION,
    NON_CHATGPT_WORKER_RE, REVIEW_PROMPT_INTENT_RE, SCHEMA_CUTOFF_ENV_VAR, SHA256_HEX_RE,
    UUID_SESSION_RE, build_session_verifier_evidence, find_sha_bound_send_turn,
    get_schema_version_cutoffs, is_gemini_review_provider, normalize_review_provider,
    render_review_evidence_marker,
    resolve_required_schema_version, sha256_text, validate_reviewer_prompt_bindings,
    validate_reviewer_receipt_digests, validate_schema_version_and_v2_fields, validate_session_ids,
    verify_gemini_dual_review_evidence,
    _GLOBAL_CONFLICT_RE, _HARD_VETO_RE, _NARRATIVE_CONFLICT_RE,
    _crbo, _evcb, _has_global_conflict, _has_hard_veto, _rsr, _vrbo,
)

REVIEW_EVIDENCE_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->")
DEFAULT_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_markdown_code(text: str) -> str:
    """Strip blockquotes, fenced code blocks, HTML comments, HTML pre/code, and inline backticks in scan order."""
    return ra._strip_non_authoritative_text(text)


_VERDICT_KV_LINE_RE = re.compile(
    r"^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|最终裁决|裁决)[*_\s]*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_NARRATIVE_SUMMARY_KV_LINE_RE = re.compile(
    r"^\s*(?:[#>*_\-\s]*)(?:decision|status|conclusion|recommendation|outcome|结论)[*_\s]*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_LEADING_VERDICT_TOKEN_RE = re.compile(
    r"^(?:(?:APPROVE|REJECT|REJECTED|REQUEST_CHANGES|CHANGES_REQUESTED|ACCEPT_WITH_CHANGES|NEEDS_CHANGES|NOT_APPROVE|NO_APPROVE|BLOCK|BLOCKED|DENY|DENIED|HOLD|DISAPPROVED|FAIL|FAILED)(?=$|[\s*:：,，;；.。!！()（）【】/—–]|_+(?=$|[\s*:：,，;；.。!！()（）【】/—–]))|(?:REJECTED|BLOCKED|FAILED|DENY|DENIED|HOLD|REQUEST_CHANGES|CHANGES_REQUESTED|NOT_APPROVE|NO_APPROVE|DISAPPROVED)-|APPROVE-(?:with|but|if|pending|conditional)\b)",
    re.IGNORECASE,
)
_VERDICT_JSON_RE = re.compile(r'"(?:final[\s_-]+)?verdict"\s*:\s*"([^"]+)"', re.IGNORECASE)
_STANDALONE_VERDICT_TOKENS = frozenset({
    "APPROVE",
    "REJECT",
    "REJECTED",
    "REQUEST_CHANGES",
    "ACCEPT_WITH_CHANGES",
    "CHANGES_REQUESTED",
    "BLOCK",
    "BLOCKED",
    "FAIL",
    "FAILED",
    "DENY",
    "DENIED",
    "HOLD",
    "DISAPPROVED",
    "NOT_APPROVE",
    "NO_APPROVE",
    "NEEDS_CHANGES",
})


def _normalize_verdict_value(raw: str) -> str:
    cleaned = _HTML_TAG_RE.sub("", raw or "").strip()
    cleaned = cleaned.strip("*_`#\"'[]()（）【】 \t")
    cleaned = cleaned.rstrip(".。!！;；,，")
    return cleaned.strip()


def parse_strict_final_verdict(reply_text: str) -> Tuple[bool, str]:
    """Fail-Closed parser: accepts ONLY an explicit, unambiguous final APPROVE verdict with zero global conflicts."""
    if not reply_text or not reply_text.strip():
        return False, "empty review reply"

    stripped_code = _strip_markdown_code(reply_text)
    vcb = _evcb(stripped_code, _VERDICT_JSON_RE, _VERDICT_KV_LINE_RE, _NARRATIVE_SUMMARY_KV_LINE_RE, _LEADING_VERDICT_TOKEN_RE, _STANDALONE_VERDICT_TOKENS, _normalize_verdict_value)
    if _has_hard_veto(stripped_code) or (vcb and _has_global_conflict(vcb)):
        return False, "global negative or conditional verdict phrase detected"

    declarations: List[str] = []
    for m in _VERDICT_JSON_RE.finditer(stripped_code):
        declarations.append(_normalize_verdict_value(m.group(1)))

    for raw_line in stripped_code.splitlines():
        plain_line = _HTML_TAG_RE.sub("", raw_line).strip()
        if not plain_line:
            continue
        kv_match = _VERDICT_KV_LINE_RE.match(plain_line)
        if kv_match:
            if kv_match.group(1).strip("*_ \t") == "":
                continue
            declarations.append(_normalize_verdict_value(kv_match.group(1)))
            continue
        summary_match = _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain_line)
        if summary_match:
            norm_summary = _normalize_verdict_value(summary_match.group(1))
            if (
                norm_summary.upper() in _STANDALONE_VERDICT_TOKENS
                or _LEADING_VERDICT_TOKEN_RE.match(norm_summary)
                or _NARRATIVE_CONFLICT_RE.search(norm_summary)
            ):
                declarations.append(norm_summary)
            continue
        norm_line = _normalize_verdict_value(plain_line)
        if norm_line.upper() in _STANDALONE_VERDICT_TOKENS:
            declarations.append(norm_line.upper())

    if not declarations:
        return False, "no explicit final verdict declaration found"

    for val in declarations:
        if val.upper() != "APPROVE":
            return False, f"non-APPROVE or ambiguous verdict declaration {val!r}"

    return True, "ok"


def _resolve_verified_raw_reply(
    *,
    db_path: Path,
    role: str,
    sid: str,
    expected_sha256: str,
    res_obj: Dict[str, Any],
    evidence: Dict[str, str],
    con: Optional[sqlite3.Connection] = None,
) -> Tuple[Optional[str], str]:
    """Resolve raw reply text from a verifiable source and require exact SHA256 match (Fail-Closed)."""
    archive_path = str(res_obj.get("archive_path") or "").strip()
    if archive_path:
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

    snap_reply = _rsr(db_path, sid, expected_sha256, con=con)
    if snap_reply is not None:
        return snap_reply, "conversation_snapshot"

    conv_log = db_path.parent / "chatgpt-session-ops" / "logs" / "conversations" / f"{sid}.jsonl"
    if conv_log.is_file():
        try:
            for line in conv_log.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    continue
                candidate = entry.get("reply")
                if isinstance(candidate, str) and candidate:
                    if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == expected_sha256:
                        print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_jsonl (sha256={expected_sha256[:12]})", file=sys.stderr)
                        return candidate, "conversation_jsonl"
        except (OSError, json.JSONDecodeError):
            pass

    inline_reply = evidence.get(f"{role}_reply")
    if isinstance(inline_reply, str) and inline_reply:
        if hashlib.sha256(inline_reply.encode("utf-8")).hexdigest() != expected_sha256:
            return None, f"{role} {sid} inline reply SHA256 mismatch against so-mcp receipt"
        print(f"WARNING: {role} {sid} raw reply resolved via fallback=inline_evidence (sha256={expected_sha256[:12]})", file=sys.stderr)
        return inline_reply, "inline_evidence"

    return None, f"{role} {sid} missing verifiable raw reply text for reply_sha256 {expected_sha256[:12]}"


_PROMPT_EXPLICIT_OWNER_RE = re.compile(
    r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-I])\b|^\s*owner\s*:\s*([A-I])\b)",
    re.IGNORECASE | re.MULTILINE,
)


def _owner_prompt_matches(prompt_text: str, expected_owner: str) -> bool:
    """Verify that the so-mcp review prompt is bound to expected_owner (Fail-Closed against cross-owner reuse)."""
    oid = (expected_owner or "").strip().upper()
    if not oid:
        return False
    explicit_targets = {
        (m.group(1) or m.group(2)).upper()
        for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(prompt_text or "")
    }
    if explicit_targets:
        return explicit_targets == {oid}
    return bool(re.search(rf"\bOwner\s+{re.escape(oid)}\b", prompt_text or "", re.IGNORECASE))


def verify_owner_session_in_sqlite(
    db_path: Path,
    session_id: str,
    release_sha: str,
    *,
    expected_owner: str,
    expected_approval: ra.OwnerApproval,
    comment_body: str = "",
    expected_prompt_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    """Read-only end-to-end verification that an Owner approval session in so-mcp matches owner, SHA, reply_sha256, and real approval block."""
    if not UUID_SESSION_RE.match(session_id or ""):
        return False, f"owner session_id {session_id!r} is not a valid UUID"
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    uri = f"file:{db_path}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            cs_rows = con.execute(
                "SELECT status, arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' ORDER BY rowid DESC",
                (session_id,),
            ).fetchall()
            if not any(r[0] == "succeeded" for r in cs_rows):
                from release_train_gemini_receipts import verify_gemini_owner_session_in_receipts
                ok_g, r_g = verify_gemini_owner_session_in_receipts(db_path, session_id, release_sha, expected_owner=expected_owner, expected_approval=expected_approval, owner_prompt_matcher=_owner_prompt_matches, expected_prompt_sha256=expected_prompt_sha256)
                return (True, "ok") if ok_g else (False, f"owner session {session_id} lacks cold-start session.create in so-mcp ({r_g})")
            total_sends_row = con.execute(
                "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'",
                (session_id,),
            ).fetchone()
            total_sends = int(total_sends_row[0]) if total_sends_row else 0
            from release_train_common import extract_single_turn_gemini_create_row
            rows = extract_single_turn_gemini_create_row(cs_rows, total_sends)
            if rows is None:
                for b in (x for st, a, r in cs_rows if st == "succeeded" for x in (a, r)):
                    try: o = json.loads(b or "{}")
                    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
                        return False, f"owner session {session_id} has corrupt/non-dict session.create record"
                    if not isinstance(o, dict): return False, f"owner session {session_id} has corrupt/non-dict session.create record"
                    if str(o.get("provider") or "").strip().lower() == "gemini": return False, f"owner session {session_id} gemini provider must be single-turn session.create with 0 session.send turns (found {total_sends})"
                if total_sends != 1:
                    return False, f"owner session {session_id} must have exactly 1 cold-start session.send turn (found {total_sends})"
                rows = con.execute(
                    "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC",
                    (session_id,),
                ).fetchall()
                if len(rows) != 1:
                    return False, f"owner session {session_id} must have exactly 1 succeeded session.send turn (found {len(rows)})"
            min_sha = release_sha[:12] if len(release_sha) >= 12 else release_sha
            latest_prompt: Optional[str] = None
            latest_res_obj: Optional[Dict[str, Any]] = None
            for raw_args, raw_res in rows:
                try:
                    args_obj = json.loads(raw_args or "{}")
                    res_obj = json.loads(raw_res or "{}")
                except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
                    continue
                if not isinstance(args_obj, dict) or not isinstance(res_obj, dict):
                    continue
                prompt_text = str(args_obj.get("prompt") or "")
                if release_sha in prompt_text:
                    latest_prompt = prompt_text
                    latest_res_obj = res_obj
                    break
            if latest_res_obj is None or latest_prompt is None:
                return False, f"owner session {session_id} has no session.send bound to {min_sha}"
            if not _owner_prompt_matches(latest_prompt, expected_owner):
                return False, f"owner session {session_id} prompt is not bound to Owner {expected_owner}"
            if expected_prompt_sha256:
                actual_p_sha = hashlib.sha256(latest_prompt.encode("utf-8")).hexdigest()
                if actual_p_sha != expected_prompt_sha256:
                    return False, f"owner session {session_id} prompt SHA256 mismatch against canonical main_sha prompt"
            if latest_res_obj.get("reply_state") != "captured" or not latest_res_obj.get("receipt_durable"):
                return False, f"owner session {session_id} latest reply not durably captured"
            r_sha = str(latest_res_obj.get("reply_sha256") or latest_res_obj.get("archive_sha256") or "").strip()
            if not r_sha:
                return False, f"owner session {session_id} missing reply_sha256 in durable receipt"
            reply_text, src_or_err = _resolve_verified_raw_reply(
                db_path=db_path,
                role="owner",
                sid=session_id,
                expected_sha256=r_sha,
                res_obj=latest_res_obj,
                evidence={"owner_reply": comment_body},
                con=con,
            )
            if reply_text is None:
                return False, src_or_err
            real_approval, parse_reason = ra.parse_owner_approval(
                reply_text,
                expected_owner=expected_owner,
                expected_sha=release_sha,
                expected_session_id=session_id,
                require_expected_session_id=True,
                require_eleven_questions=prompt_requires_eleven_questions(latest_prompt),
            )
            if real_approval is None:
                return False, f"owner session {session_id} real reply approval parse failed: {parse_reason}"
            if (
                real_approval.owner != expected_approval.owner
                or real_approval.release_sha != expected_approval.release_sha
                or real_approval.session_id != expected_approval.session_id
                or real_approval.verdict != expected_approval.verdict
                or real_approval.rejected_prs != expected_approval.rejected_prs
            ):
                return (
                    False,
                    f"owner session {session_id} Issue comment does not match real so-mcp reply "
                    f"(comment={expected_approval.verdict}/{expected_approval.rejected_prs} vs "
                    f"real={real_approval.verdict}/{real_approval.rejected_prs})",
                )
            return True, "ok"
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"owner session DB read error: {exc}"


def find_verified_owner_session_in_sqlite(
    db_path: Path,
    release_sha: str,
    *,
    expected_owner: str,
    expected_prompt_sha256: str,
    forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Callable[..., Tuple[bool, str]] = verify_owner_session_in_sqlite,
) -> Optional[ra.OwnerApproval]:
    """Read-only Fail-Closed lookup of the latest verified cold-start Owner APPROVE in so-mcp SQLite."""
    oid = (expected_owner or "").strip().upper()
    prompt_sha = (expected_prompt_sha256 or "").strip().lower()
    if not release_sha or not oid or not prompt_sha or not db_path or not db_path.is_file():
        return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            cur = con.execute(
                "SELECT rowid, operation, conversation_id, status, arguments_json, result_json FROM chatgpt_jobs "
                "WHERE operation IN ('session.send', 'session.create') AND arguments_json IS NOT NULL "
                "AND arguments_json != '' AND (instr(lower(CAST(arguments_json AS TEXT)), ?) > 0 "
                "OR instr(lower(CAST(arguments_json AS TEXT)), 'owner') > 0 OR instr(CAST(arguments_json AS TEXT), char(92) || 'u') > 0) "
                "ORDER BY rowid DESC",
                (release_sha[:7].lower(),),
            )
            for row_id, op, raw_sid, status, raw_args, raw_res in cur:
                try:
                    args_obj = json.loads(raw_args) if raw_args not in (None, "", b"") else None
                except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
                    args_obj = None
                if not isinstance(args_obj, dict):
                    raw_text = (raw_args.decode("utf-8", errors="ignore") if isinstance(raw_args, (bytes, bytearray)) else str(raw_args or "")).replace("\\r\\n", "\n").replace("\\n", "\n")
                    if _crbo(raw_text, oid, release_sha):
                        print(f"WARNING: fail-closed corrupt owner {oid} rowid={row_id}", file=sys.stderr)
                        return None
                    print(f"WARNING: skipping corrupt/non-dict arguments_json rowid={row_id}", file=sys.stderr)
                    continue
                if op == "session.create" and str(args_obj.get("prompt") or "").strip().lower() in ("", "ping"):
                    if _vrbo(args_obj, oid, release_sha): return None
                    continue
                prompt_text = str(args_obj.get("prompt") or "")
                if (
                    release_sha not in prompt_text
                    or hashlib.sha256(prompt_text.encode("utf-8")).hexdigest() != prompt_sha
                    or not _owner_prompt_matches(prompt_text, oid)
                ):
                    if _vrbo(args_obj, oid, release_sha):
                        return None
                    continue
                sid = str(raw_sid or "").strip()
                if status != "succeeded" or not UUID_SESSION_RE.match(sid):
                    return None
                try:
                    res_obj = json.loads(raw_res or "{}")
                except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
                    return None
                if not isinstance(res_obj, dict):
                    return None
                r_sha = str(res_obj.get("reply_sha256") or res_obj.get("archive_sha256") or "").strip()
                if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable") or not r_sha:
                    return None
                reply_text, _ = _resolve_verified_raw_reply(
                    db_path=db_path, role="owner", sid=sid, expected_sha256=r_sha, res_obj=res_obj, evidence={}, con=con,
                )
                if reply_text is None:
                    return None
                parsed, _ = ra.parse_owner_approval(
                    reply_text, expected_owner=oid, expected_sha=release_sha,
                    expected_session_id=sid, require_expected_session_id=True,
                    require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
                )
                if parsed is None:
                    return None
                ok_os, _ = verify_owner_session_fn(
                    db_path, sid, release_sha, expected_owner=oid, expected_approval=parsed,
                    comment_body=reply_text, expected_prompt_sha256=prompt_sha,
                )
                if not ok_os or parsed.verdict != "APPROVE":
                    return None
                if sid.lower() in forbidden:
                    continue
                return parsed
            from release_train_gemini_receipts import find_verified_gemini_owner_session_in_receipts
            return find_verified_gemini_owner_session_in_receipts(db_path, release_sha, expected_owner=oid, expected_prompt_sha256=prompt_sha, owner_prompt_matcher=_owner_prompt_matches, forbidden_sessions=forbidden)
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        return None


_REVIEW_PROMPT_INTENT_RE = REVIEW_PROMPT_INTENT_RE


def extract_reviewer_receipt_from_sqlite(
    con: sqlite3.Connection, db_path: Path, *,
    role: str, sid: str, head_sha: str,
    pr_number: Optional[int] = None, repo: Optional[str] = None,
    supersedes_commits: Sequence[str] = (), integration_commit_sha: Optional[str] = None,
    expected_prompt_sha256: str = "", expected_reply_sha256: str = "", inline_reply: str = "",
) -> Tuple[Optional[Dict[str, str]], str]:
    """Single-source-of-truth read-only reviewer receipt extraction & verification from so-mcp SQLite."""
    min_sha = head_sha[:12] if len(head_sha) >= 12 else head_sha
    if not con.execute(
        "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1",
        (sid,),
    ).fetchone():
        return None, f"{role} {sid} lacks cold-start session.create record in so-mcp"
    send_rows = con.execute(
        "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC",
        (sid,),
    ).fetchall()
    if not send_rows:
        return None, f"{role} {sid} has no succeeded session.send record in so-mcp"
    latest_prompt_text, latest_res_obj = find_sha_bound_send_turn(send_rows, head_sha)
    if latest_res_obj is None or latest_prompt_text is None:
        return None, f"{role} {sid} has no succeeded session.send prompt bound to head {min_sha}"
    ok_prompt, prompt_err = validate_reviewer_prompt_bindings(
        latest_prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo,
    )
    if not ok_prompt:
        return None, prompt_err
    actual_p_sha, r_sha, digest_err = validate_reviewer_receipt_digests(
        latest_prompt_text, latest_res_obj, role=role, sid=sid,
        expected_prompt_sha256=expected_prompt_sha256, expected_reply_sha256=expected_reply_sha256,
    )
    if actual_p_sha is None or r_sha is None:
        return None, digest_err
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role=role, sid=sid, expected_sha256=r_sha,
        res_obj=latest_res_obj, evidence={f"{role}_reply": inline_reply} if inline_reply else {},
        con=con,
    )
    if reply_text is None:
        return None, src_or_err
    ok_verdict, v_reason = parse_strict_final_verdict(reply_text)
    if not ok_verdict:
        return None, f"{role} {sid} strict verdict check failed: {v_reason}"
    return {"session_id": sid, "prompt_sha256": actual_p_sha, "reply_sha256": r_sha, "reply": reply_text}, "ok"


def make_sqlite_session_verifier(
    db_path: Path, *, repo: Optional[str] = None,
) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    """Return a read-only end-to-end provenance verifier against so-mcp SQLite (mode=ro, zero writes)."""
    def _verify(evidence: Dict[str, str], head_sha: str) -> Tuple[bool, str]:
        worker, rev1, rev2 = evidence.get("worker_session", ""), evidence.get("reviewer_1", ""), evidence.get("reviewer_2", "")
        norm_provider, prov_err = normalize_review_provider(evidence.get("review_provider"))
        if norm_provider is None:
            return False, prov_err
        ok_ids, id_reason, worker_is_uuid = validate_session_ids(
            worker, rev1, rev2, review_provider=norm_provider,
        )
        if not ok_ids:
            return False, id_reason
        ev_pr_raw = str(evidence.get("pr_number") or "").strip()
        ev_pr_num = int(ev_pr_raw) if ev_pr_raw.isdigit() else None
        target_repo = str(evidence.get("repo") or "").strip() or (repo or "").strip()
        if is_gemini_review_provider(norm_provider):
            return verify_gemini_dual_review_evidence(
                evidence, head_sha, db_path=db_path, worker=worker, worker_is_uuid=worker_is_uuid,
                rev1=rev1, rev2=rev2, pr_number=ev_pr_num, repo=target_repo or None,
                strict_verdict_fn=parse_strict_final_verdict,
            )
        if not db_path.is_file():
            return False, f"session provenance DB missing at {db_path}"
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            try:
                if worker_is_uuid and not con.execute(
                    "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                    (worker,),
                ).fetchone():
                    return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
                reply_digests: Dict[str, str] = {}
                for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
                    receipt, reason = extract_reviewer_receipt_from_sqlite(
                        con, db_path, role=role, sid=sid, head_sha=head_sha,
                        pr_number=ev_pr_num, repo=target_repo or None,
                        supersedes_commits=evidence.get("supersedes_commits") or (),
                        integration_commit_sha=evidence.get("integration_commit_sha") or None,
                        expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
                        expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(),
                        inline_reply=str(evidence.get(f"{role}_reply") or ""),
                    )
                    if receipt is None:
                        return False, reason
                    reply_digests[role] = receipt["reply_sha256"]
                if reply_digests["reviewer_1"] == reply_digests["reviewer_2"]:
                    return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
            finally:
                con.close()
        except sqlite3.Error as exc:
            return False, f"session provenance DB read error: {exc}"
        return True, "ok"
    return _verify


def verify_review_evidence(
    comments: Sequence[str], head_sha: str, *,
    session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]] = None,
    pr_number: Optional[int] = None, repo: Optional[str] = None,
    integration_commit_sha: Optional[str] = None,
    commit_timestamp: Optional[str] = None,
    min_schema_version: Optional[int] = None,
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Tuple[bool, str]:
    """Verify at least one comment carries valid 2/2 independent review evidence for exact head_sha."""
    required_ver, ver_err = resolve_required_schema_version(
        commit_timestamp=commit_timestamp, min_schema_version=min_schema_version, rule_cutoffs=rule_cutoffs,
    )
    if ver_err is not None or required_ver is None:
        return False, ver_err or "failed to resolve required evidence schema version"
    first_failure: Optional[str] = None
    for body in reversed(comments or []):
        for m in REVIEW_EVIDENCE_RE.finditer(body or ""):
            try:
                obj = json.loads(m.group(1))
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            ev_sha = str(obj.get("head_sha") or "")
            worker = str(obj.get("worker_session") or "").strip()
            rev1 = str(obj.get("reviewer_1") or "").strip()
            rev2 = str(obj.get("reviewer_2") or "").strip()
            verdict = str(obj.get("verdict") or "").strip().upper()
            if not ev_sha or len(ev_sha) < 12 or not HEX_SHA_RE.match(ev_sha):
                first_failure = first_failure or f"invalid or too-short evidence head_sha {ev_sha!r} (minimum 12 hex chars required)"
                continue
            if not (head_sha.startswith(ev_sha) or ev_sha == head_sha):
                continue
            if verdict != "APPROVE_2X":
                first_failure = first_failure or f"review verdict is {verdict!r}, expected APPROVE_2X"
                continue
            if not worker or not rev1 or not rev2:
                first_failure = first_failure or "missing worker_session, reviewer_1, or reviewer_2"
                continue
            if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
                first_failure = first_failure or "worker_session, reviewer_1, and reviewer_2 must all be distinct"
                continue
            norm_provider, prov_err = normalize_review_provider(obj.get("review_provider"))
            if norm_provider is None:
                first_failure = first_failure or prov_err
                continue
            effective_required_ver = required_ver
            if is_gemini_review_provider(norm_provider):
                ok_ids, id_reason, _ = validate_session_ids(
                    worker, rev1, rev2, review_provider=norm_provider,
                )
                if not ok_ids:
                    first_failure = first_failure or id_reason
                    continue
                effective_required_ver = max(required_ver, EVIDENCE_SCHEMA_V2)
            ok_schema, schema_err = validate_schema_version_and_v2_fields(
                obj, head_sha, effective_required_ver, strict_verdict_fn=parse_strict_final_verdict,
            )
            if not ok_schema:
                first_failure = first_failure or schema_err
                continue
            if session_verifier is not None:
                ev_map = build_session_verifier_evidence(
                    obj, worker=worker, rev1=rev1, rev2=rev2, pr_number=pr_number,
                    repo=repo, sup_shas=(), integration_commit_sha=integration_commit_sha,
                )
                ok_s, s_reason = session_verifier(ev_map, head_sha)
                if not ok_s:
                    first_failure = first_failure or f"provenance failed: {s_reason}"
                    continue
            return True, "ok"
    if first_failure is not None:
        return False, first_failure
    return False, f"missing valid AIMBA_REVIEW_EVIDENCE for head {head_sha[:12]}"
