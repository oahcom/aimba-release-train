"""Machine-verifiable review evidence and so-mcp SQLite provenance verification."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra

# Machine-verifiable 2/2 independent review evidence marker in PR comments:
# <!-- AIMBA_REVIEW_EVIDENCE: {"head_sha":"...","worker_session":"...","reviewer_1":"...","reviewer_2":"...","verdict":"APPROVE_2X"} -->
REVIEW_EVIDENCE_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->")

UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$", re.IGNORECASE)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.IGNORECASE)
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
    r"^\s*(?:[#>*_\-\s]*)(?:decision|status|conclusion|结论)[*_\s]*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_LEADING_VERDICT_TOKEN_RE = re.compile(
    r"^(?:(?:APPROVE|REJECT|REJECTED|REQUEST_CHANGES|CHANGES_REQUESTED|ACCEPT_WITH_CHANGES|NEEDS_CHANGES|NOT_APPROVE|NO_APPROVE|BLOCK|BLOCKED|DENY|DENIED|HOLD|DISAPPROVED|FAIL|FAILED)(?=$|[\s*:：,，;；.。!！()（）【】/—–]|_+(?=$|[\s*:：,，;；.。!！()（）【】/—–]))|(?:REJECTED|BLOCKED|FAILED|DENY|DENIED|HOLD|REQUEST_CHANGES|CHANGES_REQUESTED|NOT_APPROVE|NO_APPROVE|DISAPPROVED)-|APPROVE-(?:with|but|if|pending|conditional)\b)",
    re.IGNORECASE,
)
_NARRATIVE_CONFLICT_RE = re.compile(
    r"(?:(?<![A-Za-z])(?:request(?:ing)?[\s_-]+changes|changes[\s_-]+requested|accept[\s_-]+with[\s_-]+changes|needs[\s_-]+changes|not[\s_-]+approve(?:d)?|no[\s_-]+approve|disapprov(?:e|es|ed|ing|al)|conditional(?:ly)?[\s_-]+approv\w*|reject(?:s|ed|ing)?|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because)|(?:do\s+not|don't|cannot|can't)\s+merge|cannot\s+proceed|prohibited)(?=$|[^A-Za-z])|驳回|打回|退回修改|需修改|需要修改|不通过|拒绝|有条件通过|有条件批准|暂不合入|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻)",
    re.IGNORECASE,
)
_VERDICT_JSON_RE = re.compile(r'"(?:final[\s_-]+)?verdict"\s*:\s*"([^"]+)"', re.IGNORECASE)
_GLOBAL_CONFLICT_RE = re.compile(
    r"(?:\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|(?:do\s+not|don't|cannot|can't)\s+merge|accept_with_changes|changes_requested|approval\s+(?:(?:is|was|remains|has\s+been)\s+)?(?:conditional|contingent|subject\s+to|revoked|withdrawn|rescinded)|(?:conditional|revoked|withdrawn|rescinded)\s+approval|conditionally\s+approved|not\s+an\s+unconditional\s+approval|(?:do\s+not|don't|cannot|can't|would\s+not|wouldn't|unable\s+to|not)\s+recommend(?:ing)?\s+approv\w*|recommend\s+against\s+approv\w*|approval\s+is\s+not\s+recommended|oppose\s+approv\w*)\b|不予批准|不能批准|不予通过|拒绝合入|驳回发布|有条件批准|有条件通过|暂不合入)",
    re.IGNORECASE,
)
_STANDALONE_VERDICT_TOKENS = frozenset({
    "APPROVE", "REJECT", "REJECTED", "REQUEST_CHANGES", "ACCEPT_WITH_CHANGES",
    "CHANGES_REQUESTED", "BLOCK", "BLOCKED", "FAIL", "FAILED", "DENY", "DENIED",
    "HOLD", "DISAPPROVED", "NOT_APPROVE", "NO_APPROVE", "NEEDS_CHANGES",
})
_PROMPT_EXPLICIT_OWNER_RE = re.compile(
    r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-I])\b|^\s*owner\s*:\s*([A-I])\b)",
    re.IGNORECASE | re.MULTILINE,
)
_REVIEW_PROMPT_INTENT_RE = re.compile(
    r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验",
    re.IGNORECASE,
)


def _normalize_verdict_value(raw: str) -> str:
    cleaned = _HTML_TAG_RE.sub("", raw or "").strip()
    cleaned = cleaned.strip("*_`#\"'[]()（）【】 \t")
    return cleaned.rstrip(".。!！;；,，").strip()


def _extract_line_verdict(plain_line: str) -> Optional[str]:
    kv_match = _VERDICT_KV_LINE_RE.match(plain_line)
    if kv_match:
        if kv_match.group(1).strip("*_ \t") == "":
            return None
        return _normalize_verdict_value(kv_match.group(1))
    summary_match = _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain_line)
    if summary_match:
        norm_summary = _normalize_verdict_value(summary_match.group(1))
        if (
            norm_summary.upper() in _STANDALONE_VERDICT_TOKENS
            or _LEADING_VERDICT_TOKEN_RE.match(norm_summary)
            or _NARRATIVE_CONFLICT_RE.search(norm_summary)
        ):
            return norm_summary
        return None
    norm_line = _normalize_verdict_value(plain_line)
    if norm_line.upper() in _STANDALONE_VERDICT_TOKENS:
        return norm_line.upper()
    return None


def parse_strict_final_verdict(reply_text: str) -> Tuple[bool, str]:
    """Fail-Closed parser: accepts ONLY an explicit, unambiguous final APPROVE verdict with zero global conflicts."""
    if not reply_text or not reply_text.strip():
        return False, "empty review reply"
    stripped_code = _strip_markdown_code(reply_text)
    if _GLOBAL_CONFLICT_RE.search(stripped_code):
        return False, "global negative or conditional verdict phrase detected"
    declarations: List[str] = [_normalize_verdict_value(m.group(1)) for m in _VERDICT_JSON_RE.finditer(stripped_code)]
    for raw_line in stripped_code.splitlines():
        plain_line = _HTML_TAG_RE.sub("", raw_line).strip()
        if not plain_line:
            continue
        verdict_val = _extract_line_verdict(plain_line)
        if verdict_val is not None:
            declarations.append(verdict_val)
    if not declarations:
        return False, "no explicit final verdict declaration found"
    for val in declarations:
        if val.upper() != "APPROVE":
            return False, f"non-APPROVE or ambiguous verdict declaration {val!r}"
    return True, "ok"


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


def _owner_prompt_matches(prompt_text: str, expected_owner: str) -> bool:
    """Verify that the so-mcp review prompt is bound to expected_owner (Fail-Closed against cross-owner reuse)."""
    oid = (expected_owner or "").strip().upper()
    if not oid:
        return False
    explicit_targets = {(m.group(1) or m.group(2)).upper() for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(prompt_text or "")}
    if explicit_targets:
        return explicit_targets == {oid}
    return bool(re.search(rf"\bOwner\s+{re.escape(oid)}\b", prompt_text or "", re.IGNORECASE))


def _has_cold_start_create(con: sqlite3.Connection, sid: str) -> bool:
    row = con.execute(
        "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1",
        (sid,),
    ).fetchone()
    return row is not None


def _find_latest_sha_bound_send(
    con: sqlite3.Connection, sid: str, target_sha: str
) -> Tuple[Optional[str], Optional[Dict[str, Any]], int]:
    rows = con.execute(
        "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC",
        (sid,),
    ).fetchall()
    for raw_args, raw_res in rows:
        try:
            args_obj = json.loads(raw_args or "{}")
            res_obj = json.loads(raw_res or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(args_obj, dict) or not isinstance(res_obj, dict):
            continue
        prompt_text = str(args_obj.get("prompt") or "")
        if target_sha in prompt_text:
            return prompt_text, res_obj, len(rows)
    return None, None, len(rows)


def _validate_durable_receipt(res_obj: Dict[str, Any], label: str, *, captured_word: str) -> Tuple[Optional[str], str]:
    if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable"):
        return None, f"{label} {captured_word} durably captured"
    r_sha = str(res_obj.get("reply_sha256") or "").strip()
    if not r_sha:
        return None, f"{label} missing reply_sha256 in durable receipt"
    return r_sha, ""


def _verify_owner_session_in_conn(
    con: sqlite3.Connection,
    db_path: Path,
    session_id: str,
    release_sha: str,
    *,
    expected_owner: str,
    expected_approval: ra.OwnerApproval,
    comment_body: str,
    expected_prompt_sha256: Optional[str],
) -> Tuple[bool, str]:
    if not _has_cold_start_create(con, session_id):
        return False, f"owner session {session_id} lacks cold-start session.create in so-mcp"
    total_row = con.execute(
        "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'",
        (session_id,),
    ).fetchone()
    total_sends = int(total_row[0]) if total_row else 0
    if total_sends != 1:
        return False, f"owner session {session_id} must have exactly 1 cold-start session.send turn (found {total_sends})"
    latest_prompt, latest_res_obj, row_count = _find_latest_sha_bound_send(con, session_id, release_sha)
    if row_count != 1:
        return False, f"owner session {session_id} must have exactly 1 succeeded session.send turn (found {row_count})"
    min_sha = release_sha[:12] if len(release_sha) >= 12 else release_sha
    if latest_res_obj is None or latest_prompt is None:
        return False, f"owner session {session_id} has no session.send bound to {min_sha}"
    if not _owner_prompt_matches(latest_prompt, expected_owner):
        return False, f"owner session {session_id} prompt is not bound to Owner {expected_owner}"
    if expected_prompt_sha256 and hashlib.sha256(latest_prompt.encode("utf-8")).hexdigest() != expected_prompt_sha256:
        return False, f"owner session {session_id} prompt SHA256 mismatch against canonical main_sha prompt"
    r_sha, err = _validate_durable_receipt(latest_res_obj, f"owner session {session_id}", captured_word="latest reply not")
    if r_sha is None:
        return False, err
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role="owner", sid=session_id, expected_sha256=r_sha,
        res_obj=latest_res_obj, evidence={"owner_reply": comment_body},
    )
    if reply_text is None:
        return False, src_or_err
    real_approval, parse_reason = ra.parse_owner_approval(
        reply_text, expected_owner=expected_owner, expected_sha=release_sha,
        expected_session_id=session_id, require_expected_session_id=True,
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
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            return _verify_owner_session_in_conn(
                con, db_path, session_id, release_sha,
                expected_owner=expected_owner, expected_approval=expected_approval,
                comment_body=comment_body, expected_prompt_sha256=expected_prompt_sha256,
            )
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"owner session DB read error: {exc}"


def _verify_reviewer_prompt_binding(
    role: str, sid: str, latest_prompt_text: str, evidence: Dict[str, str], repo: Optional[str]
) -> Optional[str]:
    if not _REVIEW_PROMPT_INTENT_RE.search(latest_prompt_text):
        return f"{role} {sid} prompt lacks PR review/audit instructions (Fail-Closed)"
    ev_pr_num = str(evidence.get("pr_number") or "").strip()
    if ev_pr_num.isdigit() and not re.search(rf"(?:#|\bPR\s*#?|\bpull/){re.escape(ev_pr_num)}\b", latest_prompt_text, re.IGNORECASE):
        return f"{role} {sid} prompt is not bound to PR #{ev_pr_num}"
    target_repo = str(evidence.get("repo") or "").strip() or (repo or "").strip()
    if target_repo and target_repo.lower() not in latest_prompt_text.lower():
        return f"{role} {sid} prompt is not bound to repository {target_repo}"
    ev_p_sha = str(evidence.get(f"{role}_prompt_sha256") or "").strip()
    if ev_p_sha and hashlib.sha256(latest_prompt_text.encode("utf-8")).hexdigest() != ev_p_sha:
        return f"{role} {sid} prompt_sha256 mismatch"
    return None


def _verify_single_reviewer(
    con: sqlite3.Connection,
    db_path: Path,
    role: str,
    sid: str,
    head_sha: str,
    evidence: Dict[str, str],
    repo: Optional[str],
) -> Tuple[Optional[str], str]:
    if not _has_cold_start_create(con, sid):
        return None, f"{role} {sid} lacks cold-start session.create record in so-mcp"
    latest_prompt_text, latest_res_obj, row_count = _find_latest_sha_bound_send(con, sid, head_sha)
    if row_count == 0:
        return None, f"{role} {sid} has no succeeded session.send record in so-mcp"
    min_sha = head_sha[:12] if len(head_sha) >= 12 else head_sha
    if latest_res_obj is None or latest_prompt_text is None:
        return None, f"{role} {sid} has no succeeded session.send prompt bound to head {min_sha}"
    bind_err = _verify_reviewer_prompt_binding(role, sid, latest_prompt_text, evidence, repo)
    if bind_err:
        return None, bind_err
    r_sha, err = _validate_durable_receipt(latest_res_obj, f"{role} {sid}", captured_word="latest reply is not")
    if r_sha is None:
        return None, err
    ev_r_sha = str(evidence.get(f"{role}_reply_sha256") or "").strip()
    if ev_r_sha and ev_r_sha != r_sha:
        return None, f"{role} {sid} reply_sha256 mismatch"
    reply_text, src_or_err = _resolve_verified_raw_reply(
        db_path=db_path, role=role, sid=sid, expected_sha256=r_sha,
        res_obj=latest_res_obj, evidence=evidence,
    )
    if reply_text is None:
        return None, src_or_err
    ok_verdict, v_reason = parse_strict_final_verdict(reply_text)
    if not ok_verdict:
        return None, f"{role} {sid} strict verdict check failed: {v_reason}"
    return r_sha, "ok"


def _verify_review_sessions_in_conn(
    con: sqlite3.Connection,
    db_path: Path,
    evidence: Dict[str, str],
    head_sha: str,
    repo: Optional[str],
    worker_is_uuid: bool = True,
) -> Tuple[bool, str]:
    worker = evidence.get("worker_session", "")
    if worker_is_uuid:
        w_row = con.execute(
            "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
            (worker,),
        ).fetchone()
        if not w_row:
            return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
    reply_digests: Dict[str, str] = {}
    for role in ("reviewer_1", "reviewer_2"):
        r_sha, reason = _verify_single_reviewer(con, db_path, role, evidence.get(role, ""), head_sha, evidence, repo)
        if r_sha is None:
            return False, reason
        reply_digests[role] = r_sha
    if reply_digests["reviewer_1"] == reply_digests["reviewer_2"]:
        return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    return True, "ok"


def make_sqlite_session_verifier(
    db_path: Path,
    *,
    repo: Optional[str] = None,
) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    """Return a read-only end-to-end provenance verifier against so-mcp SQLite (mode=ro, zero writes)."""
    def _verify(evidence: Dict[str, str], head_sha: str) -> Tuple[bool, str]:
        worker = evidence.get("worker_session", "")
        rev1 = evidence.get("reviewer_1", "")
        rev2 = evidence.get("reviewer_2", "")
        worker_is_uuid = bool(UUID_SESSION_RE.fullmatch(worker))
        if not worker_is_uuid and not NON_CHATGPT_WORKER_RE.fullmatch(worker):
            return False, (
                f"worker_session {worker!r} is neither a valid UUID nor a valid "
                "gemini/opencode session ID"
            )
        for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
            if not UUID_SESSION_RE.fullmatch(sid):
                return False, f"{role} {sid!r} is not a valid UUID"
        if len({worker, rev1, rev2}) != 3:
            return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct"
        if not db_path.is_file():
            return False, f"session provenance DB missing at {db_path}"
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            try:
                return _verify_review_sessions_in_conn(
                    con, db_path, evidence, head_sha, repo, worker_is_uuid=worker_is_uuid
                )
            finally:
                con.close()
        except sqlite3.Error as exc:
            return False, f"session provenance DB read error: {exc}"

    return _verify


def _build_evidence_map(
    obj: Dict[str, Any],
    worker: str,
    rev1: str,
    rev2: str,
    pr_number: Optional[int],
    repo: Optional[str],
) -> Dict[str, str]:
    ev_map: Dict[str, str] = {
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "pr_number": str(pr_number) if pr_number is not None else "",
        "repo": repo or "",
    }
    for key in (
        "reviewer_1_reply_sha256",
        "reviewer_2_reply_sha256",
        "reviewer_1_prompt_sha256",
        "reviewer_2_prompt_sha256",
    ):
        ev_map[key] = str(obj.get(key) or "").strip()
    for key in ("reviewer_1_reply", "reviewer_2_reply"):
        ev_map[key] = str(obj.get(key) or "")
    return ev_map


def _validate_evidence_obj(
    obj: Dict[str, Any],
    head_sha: str,
    *,
    session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]],
    pr_number: Optional[int],
    repo: Optional[str],
) -> Tuple[str, str]:
    ev_sha = str(obj.get("head_sha") or "")
    worker = str(obj.get("worker_session") or "").strip()
    rev1 = str(obj.get("reviewer_1") or "").strip()
    rev2 = str(obj.get("reviewer_2") or "").strip()
    verdict = str(obj.get("verdict") or "").strip().upper()
    if not ev_sha or len(ev_sha) < 12 or not HEX_SHA_RE.match(ev_sha):
        return "fail", f"invalid or too-short evidence head_sha {ev_sha!r} (minimum 12 hex chars required)"
    if not (head_sha.startswith(ev_sha) or ev_sha == head_sha):
        return "skip", ""
    if verdict != "APPROVE_2X":
        return "fail", f"review verdict is {verdict!r}, expected APPROVE_2X"
    if not worker or not rev1 or not rev2:
        return "fail", "missing worker_session, reviewer_1, or reviewer_2"
    if len({worker, rev1, rev2}) != 3:
        return "fail", "worker_session, reviewer_1, and reviewer_2 must all be distinct"
    if session_verifier is not None:
        ok_s, s_reason = session_verifier(
            _build_evidence_map(obj, worker, rev1, rev2, pr_number, repo), head_sha
        )
        if not ok_s:
            return "fail", f"provenance failed: {s_reason}"
    return "pass", "ok"


def verify_review_evidence(
    comments: Sequence[str],
    head_sha: str,
    *,
    session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]] = None,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify at least one comment carries valid 2/2 independent review evidence for exact head_sha."""
    for body in reversed(comments or []):
        for m in REVIEW_EVIDENCE_RE.finditer(body or ""):
            try:
                obj = json.loads(m.group(1))
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            status, msg = _validate_evidence_obj(
                obj, head_sha, session_verifier=session_verifier, pr_number=pr_number, repo=repo
            )
            if status == "skip":
                continue
            return status == "pass", msg
    return False, f"missing valid AIMBA_REVIEW_EVIDENCE for head {head_sha[:12]}"
