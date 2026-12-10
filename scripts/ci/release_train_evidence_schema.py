"""Canonical AIMBA_REVIEW_EVIDENCE schema, single-source normalizer/hasher, and non-retroactive cutoff policy.

Design Invariants (Fail-Closed):
  - V1 (Baseline Security Floor, IMMUTABLE): exact head_sha (>=12 hex, no padding),
    APPROVE_2X, 3 distinct valid sessions (no backticks or embedded whitespace),
    cold-start session.create + latest SHA-bound session.send, review intent / PR /
    repo / supersedes bindings, durable receipt + SHA256 raw reply verification,
    strict APPROVE verdict, non-duplicate reviewer replies, and exact digest match
    for any declared digest fields. NEVER relaxed for any historical commit.
  - V2 (Canonical 11-Field Strict Format, NON-RETROACTIVE): requires full 40-char
    hex head_sha and all 11 canonical fields (including 64-char prompt/reply SHA256
    digests and inline replies matching reply_sha256). Enforced for commits with
    commit_timestamp >= cutoff or explicit min_schema_version >= 2; never
    retroactively poisons historical pre-cutoff commits already merged into release/*.
  - No self-downgrade: a marker declaring schema_version < required_schema_version
    is rejected Fail-Closed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Pattern, Sequence, Tuple

UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$", re.IGNORECASE)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.IGNORECASE)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)

EVIDENCE_SCHEMA_V1 = 1
EVIDENCE_SCHEMA_V2 = 2
LATEST_EVIDENCE_SCHEMA_VERSION = EVIDENCE_SCHEMA_V2
DEFAULT_SCHEMA_V2_CUTOFF_UTC = "2026-12-10T06:00:00Z"
SCHEMA_CUTOFF_ENV_VAR = "AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF"

CANONICAL_EVIDENCE_FIELDS: Tuple[str, ...] = (
    "head_sha",
    "worker_session",
    "reviewer_1",
    "reviewer_2",
    "verdict",
    "reviewer_1_prompt_sha256",
    "reviewer_2_prompt_sha256",
    "reviewer_1_reply_sha256",
    "reviewer_2_reply_sha256",
    "reviewer_1_reply",
    "reviewer_2_reply",
)
REVIEW_PROMPT_INTENT_RE = re.compile(
    r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验",
    re.IGNORECASE,
)


def sha256_text(text: str) -> str:
    """Single canonical UTF-8 SHA256 hasher shared by publisher and verifier."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_timestamp_field(value: Any) -> str:
    """Normalize an optional metadata timestamp field to a stripped string."""
    return str(value or "").strip()


def validate_session_ids(worker: str, rev1: str, rev2: str) -> Tuple[bool, str, bool]:
    """Validate 3-session format and distinctness (Fail-Closed; rejects backticks and newlines)."""
    for role, sid in (("worker_session", worker), ("reviewer_1", rev1), ("reviewer_2", rev2)):
        if "`" in sid:
            return False, f"{role} {sid!r} must not contain backticks", False
    worker_is_uuid = bool(UUID_SESSION_RE.fullmatch(worker))
    if not worker_is_uuid and not NON_CHATGPT_WORKER_RE.fullmatch(worker):
        return False, (
            f"worker_session {worker!r} is neither a valid UUID nor a valid "
            "gemini/opencode session ID"
        ), False
    for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
        if not UUID_SESSION_RE.fullmatch(sid):
            return False, f"{role} {sid!r} is not a valid UUID", False
    if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
        return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct", False
    return True, "ok", worker_is_uuid


def _parse_utc_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timezone-aware timestamp into UTC (Fail-Closed on naive/invalid)."""
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    iso = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)


def get_schema_version_cutoffs(
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Dict[int, datetime]:
    """Return parsed UTC cutoff timestamps keyed by schema version."""
    if rule_cutoffs is not None:
        raw_map: Mapping[int, str] = rule_cutoffs
    else:
        env_cutoff = os.environ.get(SCHEMA_CUTOFF_ENV_VAR, "").strip()
        raw_map = {EVIDENCE_SCHEMA_V2: env_cutoff or DEFAULT_SCHEMA_V2_CUTOFF_UTC}
    parsed: Dict[int, datetime] = {}
    for ver, raw_ts in raw_map.items():
        if (
            isinstance(ver, bool)
            or not isinstance(ver, int)
            or ver < EVIDENCE_SCHEMA_V2
            or ver > LATEST_EVIDENCE_SCHEMA_VERSION
        ):
            raise ValueError(f"unsupported cutoff schema version {ver!r}")
        parsed[ver] = _parse_utc_timestamp(raw_ts)
    return parsed


def resolve_required_schema_version(
    *,
    commit_timestamp: Optional[str] = None,
    min_schema_version: Optional[int] = None,
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Tuple[Optional[int], Optional[str]]:
    """Resolve minimum required evidence schema version from trusted commit timestamp + cutoffs."""
    floor_ver = EVIDENCE_SCHEMA_V1
    if min_schema_version is not None:
        if (
            isinstance(min_schema_version, bool)
            or not isinstance(min_schema_version, int)
            or not (EVIDENCE_SCHEMA_V1 <= min_schema_version <= LATEST_EVIDENCE_SCHEMA_VERSION)
        ):
            return None, f"invalid min_schema_version {min_schema_version!r}"
        floor_ver = min_schema_version

    cutoff_ver = EVIDENCE_SCHEMA_V1
    if commit_timestamp is not None:
        if not isinstance(commit_timestamp, str) or not commit_timestamp.strip():
            return None, f"invalid commit_timestamp {commit_timestamp!r}"
        try:
            commit_dt = _parse_utc_timestamp(commit_timestamp)
        except ValueError as exc:
            return None, f"invalid commit_timestamp {commit_timestamp!r}: {exc}"
        try:
            cutoffs = get_schema_version_cutoffs(rule_cutoffs)
        except ValueError as exc:
            return None, f"invalid schema cutoff configuration: {exc}"
        for ver, cutoff_dt in sorted(cutoffs.items()):
            if commit_dt >= cutoff_dt:
                cutoff_ver = ver
    return max(floor_ver, cutoff_ver), None


def resolve_selection_commit_timestamp(
    created_at: str,
    now: Optional[datetime] = None,
) -> str:
    """Compute effective boarding timestamp max(created_at, now_utc) for cutoff checks."""
    cleaned = str(created_at or "").strip()
    if not cleaned:
        return ""
    try:
        created_dt = _parse_utc_timestamp(cleaned)
    except ValueError:
        return cleaned
    if now is None:
        now_utc = datetime.now(timezone.utc)
    else:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        now_utc = now.astimezone(timezone.utc)
    effective_dt = max(created_dt, now_utc)
    return effective_dt.isoformat().replace("+00:00", "Z")


def _resolve_effective_schema_version(
    obj: Dict[str, Any],
    required_ver: int,
) -> Tuple[Optional[int], str]:
    """Validate optional declared schema_version and forbid downgrade below required_ver."""
    if "schema_version" in obj and obj["schema_version"] is not None:
        declared = obj["schema_version"]
        if (
            isinstance(declared, bool)
            or not isinstance(declared, int)
            or not (EVIDENCE_SCHEMA_V1 <= declared <= LATEST_EVIDENCE_SCHEMA_VERSION)
        ):
            return None, f"invalid evidence schema_version {declared!r}"
        if declared < required_ver:
            return None, (
                f"evidence schema_version {declared} is below required v{required_ver} "
                "(cannot downgrade past cutoff)"
            )
        return max(required_ver, declared), "ok"
    return required_ver, "ok"


def _validate_v2_canonical_fields(
    obj: Dict[str, Any],
    head_sha: str,
    *,
    strict_verdict_fn: Any = None,
) -> Tuple[bool, str]:
    """Enforce V2 canonical 11-field format, digest parity, and strict inline verdicts."""
    ev_sha = str(obj.get("head_sha") or "")
    if not HEX40_RE.fullmatch(ev_sha):
        return False, f"schema v2 requires full 40-char hex head_sha, got {ev_sha!r}"
    if ev_sha.lower() != head_sha.strip().lower():
        return False, f"schema v2 head_sha {ev_sha[:12]} does not exactly match {head_sha[:12]}"
    for field in CANONICAL_EVIDENCE_FIELDS:
        val = obj.get(field)
        if not isinstance(val, str) or not val.strip():
            return False, f"schema v2 missing or empty required field {field!r}"
    for key in (
        "reviewer_1_prompt_sha256",
        "reviewer_2_prompt_sha256",
        "reviewer_1_reply_sha256",
        "reviewer_2_reply_sha256",
    ):
        if not SHA256_HEX_RE.fullmatch(obj[key]):
            return False, f"schema v2 invalid 64-char hex digest for {key}"
    if obj["reviewer_1_reply_sha256"].lower() == obj["reviewer_2_reply_sha256"].lower():
        return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    for role in ("reviewer_1", "reviewer_2"):
        if sha256_text(obj[f"{role}_reply"]) != obj[f"{role}_reply_sha256"].lower():
            return False, f"schema v2 {role}_reply does not match {role}_reply_sha256"
        if strict_verdict_fn is not None:
            ok_v, v_reason = strict_verdict_fn(obj[f"{role}_reply"])
            if not ok_v:
                return False, f"schema v2 {role}_reply strict verdict check failed: {v_reason}"
    return True, "ok"


def validate_schema_version_and_v2_fields(
    obj: Dict[str, Any],
    head_sha: str,
    required_ver: int,
    *,
    strict_verdict_fn: Any = None,
) -> Tuple[bool, str]:
    """Validate optional schema_version (no downgrade) and enforce V2 canonical 11-field rules."""
    effective_ver, ver_reason = _resolve_effective_schema_version(obj, required_ver)
    if effective_ver is None:
        return False, ver_reason
    if effective_ver < EVIDENCE_SCHEMA_V2:
        return True, "ok"
    return _validate_v2_canonical_fields(obj, head_sha, strict_verdict_fn=strict_verdict_fn)


def render_review_evidence_marker(payload: Mapping[str, Any]) -> str:
    """Render a single-line AIMBA_REVIEW_EVIDENCE HTML comment marker safely."""
    encoded = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":"))
    encoded = encoded.replace("-->", "--\\u003e")
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {encoded} -->"


def find_sha_bound_send_turn(
    send_rows: Sequence[Tuple[Any, Any]],
    head_sha: str,
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Return the latest (prompt_text, result_obj) turn bound to head_sha."""
    for raw_args, raw_res in send_rows:
        try:
            args_obj = json.loads(raw_args or "{}")
            res_obj = json.loads(raw_res or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(args_obj, dict) or not isinstance(res_obj, dict):
            continue
        prompt_text = str(args_obj.get("prompt") or "")
        if head_sha in prompt_text:
            return prompt_text, res_obj
    return None, None


def validate_reviewer_prompt_bindings(
    prompt_text: str,
    *,
    role: str,
    sid: str,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify reviewer prompt intent, PR number binding, and repository binding."""
    if not REVIEW_PROMPT_INTENT_RE.search(prompt_text):
        return False, f"{role} {sid} prompt lacks PR review/audit instructions (Fail-Closed)"
    ev_pr_num = str(pr_number) if pr_number is not None else ""
    if ev_pr_num.isdigit() and not re.search(rf"(?:#|\bPR\s*#?|\bpull/){re.escape(ev_pr_num)}\b", prompt_text, re.IGNORECASE):
        return False, f"{role} {sid} prompt is not bound to PR #{ev_pr_num}"
    target_repo = (repo or "").strip()
    if target_repo and target_repo.lower() not in prompt_text.lower():
        return False, f"{role} {sid} prompt is not bound to repository {target_repo}"
    return True, "ok"


def validate_reviewer_receipt_digests(
    prompt_text: str,
    res_obj: Mapping[str, Any],
    *,
    role: str,
    sid: str,
    expected_prompt_sha256: str = "",
    expected_reply_sha256: str = "",
) -> Tuple[Optional[str], Optional[str], str]:
    """Verify prompt digest, durable reply capture flags, and reply_sha256 parity."""
    actual_p_sha = sha256_text(prompt_text)
    if expected_prompt_sha256 and actual_p_sha != expected_prompt_sha256.strip().lower():
        return None, None, f"{role} {sid} prompt_sha256 mismatch"
    if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable"):
        return None, None, f"{role} {sid} latest reply is not durably captured"
    r_sha = str(res_obj.get("reply_sha256") or "").strip().lower()
    if not r_sha:
        return None, None, f"{role} {sid} missing reply_sha256 in durable receipt"
    if expected_reply_sha256 and expected_reply_sha256.strip().lower() != r_sha:
        return None, None, f"{role} {sid} reply_sha256 mismatch"
    return actual_p_sha, r_sha, "ok"


def build_session_verifier_evidence(
    obj: Mapping[str, Any],
    *,
    worker: str,
    rev1: str,
    rev2: str,
    pr_number: Optional[int],
    repo: Optional[str],
    sup_shas: Sequence[str],
    integration_commit_sha: Optional[str],
) -> Dict[str, Any]:
    """Build normalized evidence mapping passed to session_verifier."""
    return {
        "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2,
        "reviewer_1_reply_sha256": str(obj.get("reviewer_1_reply_sha256") or "").strip(),
        "reviewer_2_reply_sha256": str(obj.get("reviewer_2_reply_sha256") or "").strip(),
        "reviewer_1_prompt_sha256": str(obj.get("reviewer_1_prompt_sha256") or "").strip(),
        "reviewer_2_prompt_sha256": str(obj.get("reviewer_2_prompt_sha256") or "").strip(),
        "reviewer_1_reply": str(obj.get("reviewer_1_reply") or ""),
        "reviewer_2_reply": str(obj.get("reviewer_2_reply") or ""),
        "pr_number": str(pr_number) if pr_number is not None else "",
        "repo": repo or "",
        "supersedes_commits": list(sup_shas or ()),
        "integration_commit_sha": (integration_commit_sha or "").strip(),
    }


_HTML_TAG_RE, _ATX_HEADING_RE = re.compile(r"<[^>]+>"), re.compile(r"^\s*(#{1,6})\s+(.*?)\s*#*\s*$")
_VERDICT_SECTION_HEADING_RE = re.compile(r"(?:final[\s_-]+verdict|verdict|final[\s_-]+decision|最终裁决|最终结论|裁决)", re.IGNORECASE)
_HARD_VETO_BODY = (
    r"(?:(?<![A-Za-z])(?:"
    r"(?:cannot|can['’]t|do\s+not|don['’]t|would\s+not|wouldn['’]t|will\s+not|won['’]t|unable\s+to|refuse(?:s|d)?\s+to)\s+approve"
    r"|not[\s_-]+approve(?:d)?|no[\s_-]+approve|not\s+approving"
    r"|(?:do\s+not|don['’]t|cannot|can['’]t)\s+merge"
    r"|accept[\s_-]+with[\s_-]+changes|request(?:ing)?[\s_-]+changes|changes[\s_-]+requested(?!\s*[:：]\s*(?:none|0|no|n/a|无)\b)|needs[\s_-]+changes"
    r"|disapprov(?:e|es|ed|ing|al)"
    r"|(?:i|we|reviewer|this\s+review)\s+reject(?:s|ed|ing)?"
    r"|reject(?:s|ed|ing)?\s+(?:this|the)(?:\s+proposed)?\s+(?:pr|change|commit|patch|release)"
    r"|(?:this|the)(?:\s+proposed)?\s+(?:pr|change|commit|patch|release)\s+(?:is|was|has\s+been|should\s+be|must\s+be)\s+rejected"
    r"|rejected\s+by\s+(?:the\s+)?reviewer"
    r"|approval\s+(?:(?:is|was|remains|has\s+been)\s+)?(?:conditional|contingent|subject\s+to|revoked|withdrawn|rescinded)"
    r"|(?:conditional|revoked|withdrawn|rescinded)\s+approval"
    r"|conditionally[\s_-]+approv\w*|not\s+an\s+unconditional\s+approval"
    r"|(?:do\s+not|don['’]t|cannot|can['’]t|would\s+not|wouldn['’]t|unable\s+to|not)\s+recommend(?:ing)?\s+approv\w*"
    r"|recommend\s+against\s+approv\w*|approval\s+is\s+not\s+recommended|oppose\s+approv\w*"
    r")(?=$|[^A-Za-z])"
    r"|不予批准|不能批准|不批准|不予通过|拒绝合入|驳回发布|暂不合入|有条件批准)"
)
_VERDICT_BLOCK_CONFLICT_BODY = (
    r"(?:(?<![A-Za-z])(?:reject(?:s|ed|ing)?(?!\s+prs?\s*[:：]\s*(?:none|0|no|n/a|无)\b)|prohibited|cannot\s+proceed|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because))(?=$|[^A-Za-z])"
    r"|拒绝|驳回|打回|退回修改|需修改|需要修改|不通过|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻|有条件通过)"
)
_HARD_VETO_RE = re.compile(_HARD_VETO_BODY, re.IGNORECASE)
_GLOBAL_CONFLICT_RE = re.compile(rf"(?:{_HARD_VETO_BODY}|{_VERDICT_BLOCK_CONFLICT_BODY})", re.IGNORECASE)
_PROMPT_EXPLICIT_OWNER_RE = re.compile(r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-I])\b|^\s*owner\s*:\s*([A-I])\b)", re.IGNORECASE | re.MULTILINE)
_OWNER_FIELD_RE = re.compile(r"^(?:Owner\s+)?([A-I])$", re.IGNORECASE)


def _extract_verdict_conflict_block(text: str, j_re: Pattern[str], kv_re: Pattern[str], skv_re: Pattern[str], lead_re: Pattern[str], nc_re: Pattern[str], toks: Any, norm: Callable[[str], str]) -> str:
    def _has_verdict(lines: Sequence[str]) -> bool:
        if j_re.search("\n".join(lines)):
            return True
        for raw in lines:
            p = _HTML_TAG_RE.sub("", raw).strip()
            if not p:
                continue
            kv, nm = kv_re.match(p), skv_re.match(p)
            if (kv and kv.group(1).strip("*_ \t")) or norm(p).upper() in toks:
                return True
            if nm and (lead_re.match(norm(nm.group(1))) or _GLOBAL_CONFLICT_RE.search(nm.group(1)) or nc_re.search(nm.group(1))):
                return True
        return False

    secs, lv, hd, buf = [], 0, "", []
    for line in text.splitlines():
        hm = _ATX_HEADING_RE.match(line)
        if hm:
            if buf or lv: secs.append((lv, hd, buf))
            lv, hd, buf = len(hm.group(1)), _HTML_TAG_RE.sub("", hm.group(2)).strip(), [line]
        else: buf.append(line)
    if buf or lv: secs.append((lv, hd, buf))
    if len(secs) <= 1 and (not secs or secs[0][0] == 0): return text
    out, sub = [], None
    for lv, hd, lines in secs:
        in_v = False
        if lv:
            if _VERDICT_SECTION_HEADING_RE.search(hd): in_v, sub = True, lv
            elif sub is not None and lv > sub: in_v = True
            else: sub = None
        if in_v or _has_verdict(lines): out.extend(lines)
    return "\n".join(out)


def _resolve_snapshot_reply(db_path: Path, sid: str, sha: str) -> Optional[str]:
    if not db_path.is_file(): return None
    try:
        sc = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try: row = sc.execute("SELECT messages_json FROM chatgpt_conversation_snapshots WHERE conversation_id = ? LIMIT 1", (sid,)).fetchone()
        finally: sc.close()
        msgs = json.loads(row[0]) if row and row[0] else None
        if isinstance(msgs, list):
            for msg in reversed(msgs):
                if isinstance(msg, dict) and str(msg.get("role") or "").lower() == "assistant":
                    c = msg.get("content")
                    if isinstance(c, str) and c and sha256_text(c) == sha: return c
    except (sqlite3.Error, json.JSONDecodeError, UnicodeDecodeError, TypeError): pass
    return None


def _has_target_sha(low: str, sha_low: str) -> bool:
    return sha_low in low or (len(sha_low) >= 12 and sha_low[:12] in low) or any(sha_low.startswith(h) for h in re.findall(r"\b[0-9a-f]{7,39}\b", low))


def _valid_row_blocks_owner(args_obj: Mapping[str, Any], oid: str, sha: str) -> bool:
    pt = str(args_obj.get("prompt") or "")
    owners = {(m.group(1) or m.group(2)).upper() for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(pt)}
    ro = args_obj.get("owner")
    if isinstance(ro, str) and (mo := _OWNER_FIELD_RE.match(ro.strip())): owners.add(mo.group(1).upper())
    if owners:
        if oid not in owners: return False
    elif not re.search(rf"\bOwner\s+{re.escape(oid)}\b", pt, re.IGNORECASE): return False
    return _has_target_sha(f"{pt}\n{args_obj.get('release_sha') or ''}".lower(), sha.lower())


def _corrupt_row_blocks_owner(raw_text: str, oid: str, sha: str) -> bool:
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw_text or "")
    low, sha_low = text.lower(), sha.lower()
    owners = {m.group(1).upper() for m in re.finditer(r"(?:Role\s*:\s*Owner\s+|\\?['\"]?owner\\?['\"]?\s*:\s*\\?['\"]?|\bOwner\s+)([A-I])\b", text, re.IGNORECASE)}
    has_t = _has_target_sha(low, sha_low)
    if not owners: return "owner" in low and has_t
    if oid not in owners: return False
    if len(owners) > 1 or has_t: return True
    bound = {m.group(1).lower() for m in re.finditer(r"Release\s+SHA\s*:\s*([0-9a-fA-F]{40})\b", text, re.IGNORECASE)}
    all_shas = {s.lower() for s in re.findall(r"\b[0-9a-fA-F]{40}\b", text)}
    return len(bound) != 1 or len(re.findall(r"release\s+sha\s*:", low)) != 1 or all_shas != bound or sha_low in bound
