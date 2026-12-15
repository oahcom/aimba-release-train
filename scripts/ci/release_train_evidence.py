"""Machine-verifiable review evidence, V1/V2 schema cutoff, strict verdict parsing, and integration rebase verification."""
from __future__ import annotations

import inspect, json, os, re, sqlite3, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_evidence", sys.modules[__name__])

if __package__:
    from ._release_train_diff_fingerprint import check_pr_evidence_inheritance
    from .release_train_common import extract_comment_body as _comment_body
    from . import release_train_receipt_ledger as _ledger
else:
    from _release_train_diff_fingerprint import check_pr_evidence_inheritance
    from release_train_common import extract_comment_body as _comment_body
    import release_train_receipt_ledger as _ledger

ALLOWED_REVIEW_PROVIDERS, CHATGPT_REVIEW_PROVIDERS, GEMINI_REVIEW_PROVIDERS = _ledger.ALLOWED_REVIEW_PROVIDERS, _ledger.CHATGPT_REVIEW_PROVIDERS, _ledger.GEMINI_REVIEW_PROVIDERS
HEX40_RE, HEX_SHA_RE, SHA256_HEX_RE, UUID_SESSION_RE = _ledger.HEX40_RE, _ledger.HEX_SHA_RE, _ledger.SHA256_HEX_RE, _ledger.UUID_SESSION_RE
NON_CHATGPT_WORKER_RE, GEMINI_REVIEWER_RE, REVIEW_PROMPT_INTENT_RE = _ledger.NON_CHATGPT_WORKER_RE, _ledger.GEMINI_REVIEWER_RE, _ledger.REVIEW_PROMPT_INTENT_RE
_REVIEW_PROMPT_INTENT_RE, sha256_text, validate_repo_slug = REVIEW_PROMPT_INTENT_RE, _ledger.sha256_text, _ledger.validate_repo_slug
normalize_review_provider, is_gemini_review_provider, resolve_reviewer_providers = _ledger.normalize_review_provider, _ledger.is_gemini_review_provider, _ledger.resolve_reviewer_providers
validate_session_ids, open_readonly_sqlite = _ledger.validate_session_ids, _ledger.open_readonly_sqlite
owner_prompt_matches = _owner_prompt_matches = _ledger.owner_prompt_matches
validate_reviewer_prompt_bindings, validate_reviewer_receipt_digests = _ledger.validate_reviewer_prompt_bindings, _ledger.validate_reviewer_receipt_digests
find_sha_bound_send_turn, _read_snapshot_reply, _resolve_verified_raw_reply = _ledger.find_sha_bound_send_turn, _ledger._read_snapshot_reply, _ledger._resolve_verified_raw_reply
_text_hints_sha, _valid_row_bound_to_owner, _corrupt_row_bound_to_owner = _ledger._text_hints_sha, _ledger._valid_row_bound_to_owner, _ledger._corrupt_row_bound_to_owner
_parse_durable_owner_reply, _PROMPT_EXPLICIT_OWNER_RE, _crbo = _ledger._parse_durable_owner_reply, _ledger._PROMPT_EXPLICIT_OWNER_RE, _ledger._corrupt_row_bound_to_owner
verify_owner_session_in_sqlite, find_verified_owner_session_in_sqlite = _ledger.verify_owner_session_in_sqlite, _ledger.find_verified_owner_session_in_sqlite
verify_gemini_owner_session_in_receipts, find_verified_gemini_owner_session_in_receipts = _ledger.verify_gemini_owner_session_in_receipts, _ledger.find_verified_gemini_owner_session_in_receipts
verify_gemini_pr_review_receipt = _ledger.verify_gemini_pr_review_receipt

DEFAULT_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
EVIDENCE_SCHEMA_V1, EVIDENCE_SCHEMA_V2, LATEST_EVIDENCE_SCHEMA_VERSION = 1, 2, 2
DEFAULT_SCHEMA_V2_CUTOFF_UTC, SCHEMA_CUTOFF_ENV_VAR = "2026-12-10T06:00:00Z", "AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF"
MIN_GIT_VERSION_FOR_MERGE_TREE = (2, 40)
CANONICAL_EVIDENCE_FIELDS: Tuple[str, ...] = ("head_sha", "worker_session", "reviewer_1", "reviewer_2", "verdict", "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256", "reviewer_1_reply", "reviewer_2_reply")
REVIEW_EVIDENCE_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->")
_MULTILINE_MARKER_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->", re.S)
_HTML_TAG_RE, _ATX_HEADING_RE = re.compile(r"<[^>]+>"), re.compile(r"^\s*(#{1,6})\s+(.*?)\s*#*\s*$")
_VERDICT_HEADING_RE = re.compile(r"(?:final[\s_-]+verdict|verdict|final[\s_-]+decision|最终裁决|最终结论|裁决)", re.IGNORECASE)
_HEX_PREFIX_RE, _GIT_VERSION_RE = re.compile(r"^[0-9a-fA-F]{12,39}$"), re.compile(r"\bgit\s+version\s+(\d+)\.(\d+)(?:\.(\d+))?")

class _RA:
    def __getattr__(self, k: str) -> Any:
        m = __import__(f"{__package__}.release_approval", fromlist=["release_approval"]) if __package__ else __import__("release_approval")
        return getattr(m, k)

ra: Any = _RA()

class UnsupportedGitVersionError(RuntimeError):
    """Raised Fail-Closed when git < 2.40 cannot run merge-tree --merge-base=."""

def normalize_timestamp_field(value: Any) -> str:
    return str(value or "").strip()
def _parse_utc_timestamp(raw: str) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    dt = datetime.fromisoformat(cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)

def get_schema_version_cutoffs(rule_cutoffs: Optional[Mapping[int, str]] = None) -> Dict[int, datetime]:
    raw_map = rule_cutoffs if rule_cutoffs is not None else {EVIDENCE_SCHEMA_V2: os.environ.get(SCHEMA_CUTOFF_ENV_VAR, "").strip() or DEFAULT_SCHEMA_V2_CUTOFF_UTC}
    parsed: Dict[int, datetime] = {}
    for ver, raw_ts in raw_map.items():
        if isinstance(ver, bool) or not isinstance(ver, int) or not (EVIDENCE_SCHEMA_V2 <= ver <= LATEST_EVIDENCE_SCHEMA_VERSION):
            raise ValueError(f"unsupported cutoff schema version {ver!r}")
        parsed[ver] = _parse_utc_timestamp(raw_ts)
    return parsed

def resolve_required_schema_version(*, commit_timestamp: Optional[str] = None, min_schema_version: Optional[int] = None, rule_cutoffs: Optional[Mapping[int, str]] = None) -> Tuple[Optional[int], Optional[str]]:
    floor_ver, cutoff_ver = EVIDENCE_SCHEMA_V1, EVIDENCE_SCHEMA_V1
    if min_schema_version is not None:
        if isinstance(min_schema_version, bool) or not isinstance(min_schema_version, int) or not (EVIDENCE_SCHEMA_V1 <= min_schema_version <= LATEST_EVIDENCE_SCHEMA_VERSION):
            return None, f"invalid min_schema_version {min_schema_version!r}"
        floor_ver = min_schema_version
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

def resolve_selection_commit_timestamp(created_at: str, now: Optional[datetime] = None) -> str:
    cleaned = str(created_at or "").strip()
    if not cleaned:
        return ""
    try:
        created_dt = _parse_utc_timestamp(cleaned)
    except ValueError:
        return cleaned
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    now_utc = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    return max(created_dt, now_utc).isoformat().replace("+00:00", "Z")

def validate_schema_version_and_v2_fields(obj: Dict[str, Any], head_sha: str, required_ver: int, *, strict_verdict_fn: Any = None) -> Tuple[bool, str]:
    eff_ver = required_ver
    if (decl := obj.get("schema_version")) is not None:
        if isinstance(decl, bool) or not isinstance(decl, int) or not (EVIDENCE_SCHEMA_V1 <= decl <= LATEST_EVIDENCE_SCHEMA_VERSION):
            return False, f"invalid evidence schema_version {decl!r}"
        if decl < required_ver:
            return False, f"evidence schema_version {decl} is below required v{required_ver} (cannot downgrade past cutoff)"
        eff_ver = max(required_ver, decl)
    if eff_ver < EVIDENCE_SCHEMA_V2:
        return True, "ok"
    ev_sha = str(obj.get("head_sha") or "")
    if not HEX40_RE.fullmatch(ev_sha):
        return False, f"schema v2 requires full 40-char hex head_sha, got {ev_sha!r}"
    if ev_sha.lower() != head_sha.strip().lower():
        return False, f"schema v2 head_sha {ev_sha[:12]} does not exactly match {head_sha[:12]}"
    for field in CANONICAL_EVIDENCE_FIELDS:
        if not isinstance(obj.get(field), str) or not obj[field].strip():
            return False, f"schema v2 missing or empty required field {field!r}"
    for key in ("reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256"):
        if not SHA256_HEX_RE.fullmatch(obj[key]):
            return False, f"schema v2 invalid 64-char hex digest for {key}"
    if obj["reviewer_1_reply"].strip() == obj["reviewer_2_reply"].strip():
        return False, "reviewer_1 and reviewer_2 share identical reply (duplicated review output)"
    if strict_verdict_fn is not None:
        for role in ("reviewer_1", "reviewer_2"):
            ok_v, v_err = strict_verdict_fn(obj[f"{role}_reply"])
            if not ok_v:
                return False, f"schema v2 {role}_reply strict verdict check failed: {v_err}"
    return True, "ok"

def is_valid_evidence_sha(raw: Any) -> bool:
    return isinstance(raw, str) and bool(HEX_SHA_RE.fullmatch(raw))
def evidence_sha_matches(head_sha: str, evidence_sha: str, *, case_insensitive: bool = False) -> bool:
    h, e = (head_sha.lower(), evidence_sha.lower()) if case_insensitive else (head_sha, evidence_sha)
    return bool(h and e) and (h.startswith(e) or e == h)
def iter_review_evidence_markers(body: str, *, pattern: re.Pattern[str] = REVIEW_EVIDENCE_RE) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for match in pattern.finditer(body or ""):
        try:
            obj = json.loads(match.group(1))
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(obj, dict):
            yield match.group(0), obj
def format_review_evidence_marker(payload: Mapping[str, Any]) -> str:
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(dict(payload), ensure_ascii=False)} -->"
def render_review_evidence_marker(payload: Mapping[str, Any]) -> str:
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(dict(payload), ensure_ascii=False, separators=(',', ':')).replace('-->', '--\\u003e')} -->"
def _ev_str(obj: Mapping[str, Any], key: str, *, strip: bool = True) -> str:
    val = str(obj.get(key) or "")
    return val.strip() if strip else val
def _strip_markdown_code(text: str) -> str:
    return ra._strip_non_authoritative_text(text)

_VERDICT_KV_LINE_RE = re.compile(r"^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|最终裁决|裁决)[*_\s]*[:：]\s*(.+?)\s*$", re.IGNORECASE)
_NARRATIVE_SUMMARY_KV_LINE_RE = re.compile(r"^\s*(?:[#>*_\-\s]*)(?:decision|status|conclusion|recommendation|outcome|结论)[*_\s]*[:：]\s*(.+?)\s*$", re.IGNORECASE)
_LEADING_VERDICT_TOKEN_RE = re.compile(r"^(?:(?:APPROVE|REJECT|REJECTED|REQUEST_CHANGES|CHANGES_REQUESTED|ACCEPT_WITH_CHANGES|NEEDS_CHANGES|NOT_APPROVE|NO_APPROVE|BLOCK|BLOCKED|DENY|DENIED|HOLD|DISAPPROVED|FAIL|FAILED)(?=$|[\s*:：,，;；.。!！()（）【】/—–]|_+(?=$|[\s*:：,，;；.。!！()（）【】/—–]))|(?:REJECTED|BLOCKED|FAILED|DENY|DENIED|HOLD|REQUEST_CHANGES|CHANGES_REQUESTED|NOT_APPROVE|NO_APPROVE|DISAPPROVED)-|APPROVE-(?:with|but|if|pending|conditional)\b)", re.IGNORECASE)
_VERDICT_JSON_RE = re.compile(r'"(?:final[\s_-]+)?verdict"\s*:\s*"([^"]+)"', re.IGNORECASE)
_STANDALONE_VERDICT_TOKENS = frozenset({"APPROVE", "REJECT", "REJECTED", "REQUEST_CHANGES", "ACCEPT_WITH_CHANGES", "CHANGES_REQUESTED", "BLOCK", "BLOCKED", "FAIL", "FAILED", "DENY", "DENIED", "HOLD", "DISAPPROVED", "NOT_APPROVE", "NO_APPROVE", "NEEDS_CHANGES"})
_NEG, _WLD, _TGT, _REJ = r"cannot|can['’]t|do\s+not|don['’]t", r"would\s+not|wouldn['’]t", r"(?:(?:this|the)(?:\s+proposed)?\s+)?(?:pr|change|commit|patch|release)", r"reject(?:s|ed|ing)?"
_ZERO, _COND, _SP, _AP = r"(?:none|0|no|n/a|无)\b", r"conditional|revoked|withdrawn|rescinded", r"[\s_-]+", r"approv\w*"
_NO_AP_SAFE, _AP_AUX, _AP_ACT = r"(?:blocker|issue|defect|problem|concern|warning|error|gap|item|comment|note|feedback|change|conflict|failure|finding|risk)s?\b", r"(?:is|was|remains|has\s+been|will\s+be|should\s+be|must\s+be|can\s+be)", r"(?:granted|given|issued|provided|approved|recommended|warranted|justified)"
_HARD_VETO_PATTERN = (
    rf"(?:(?<![A-Za-z])(?:(?:{_NEG}|{_WLD}|will\s+not|won['’]t|unable\s+to|refuse(?:s|d)?\s+to)\s+approve|not{_SP}approve(?:d)?|no{_SP}approve|not\s+approving|(?:{_NEG})\s+merge"
    rf"|no\s+approval(?:\s+(?:{_AP_AUX}\s+)?{_AP_ACT}|(?!\s+{_NO_AP_SAFE}))"
    rf"|approval\s+(?:(?:{_AP_AUX}\s+)?(?:not\s+{_AP_ACT}|denied|rejected|withheld|refused|blocked|{_COND}|contingent|subject\s+to)|(?:(?:is|was|has|have|should|must)n['’]t|won['’]t|can['’]t|cannot|(?:has|have|will|should|must|can)\s+not)\s+(?:been\s+|be\s+)?{_AP_ACT})"
    rf"|(?:withhold(?:s|ing)?|deny(?:ing)?|denies|denied|refus(?:e|es|ed|ing)|decline(?:s|d|ing)?|not\s+(?:grant(?:ing)?|giv(?:e|ing)))\s+(?:the\s+|this\s+)?approval"
    rf"|accept{_SP}with{_SP}changes|request(?:ing)?{_SP}changes|changes{_SP}requested(?!\s*[:：]\s*{_ZERO})|needs{_SP}changes|disapprov(?:e|es|ed|ing|al)|(?:i|we|reviewer|this\s+review)\s+{_REJ}|{_REJ}\s+{_TGT}"
    rf"|{_TGT}\s+(?:is|was|has\s+been|should\s+be|must\s+be)\s+rejected|rejected\s+by\s+(?:the\s+)?reviewer|(?:{_COND})\s+approval|conditional(?:ly)?{_SP}{_AP}|not\s+an\s+unconditional\s+approval"
    rf"|(?:{_NEG}|{_WLD}|unable\s+to|not)\s+recommend(?:ing)?\s+{_AP}|recommend\s+against\s+{_AP}|not\s+recommended\s+for\s+(?:{_AP}|merge|merging|release)|oppose\s+{_AP})(?=$|[^A-Za-z])"
    r"|不予批准|不能批准|不批准|不予通过|不建议批准|不建议通过|拒绝合入|驳回发布|暂不合入|有条件批准)"
)
_VERDICT_BLOCK_CONFLICT_PATTERN = rf"(?:(?<![A-Za-z])(?:{_REJ}(?!\s+prs?\s*[:：]\s*{_ZERO})|prohibited|cannot\s+proceed|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because))(?=$|[^A-Za-z])|拒绝|驳回|打回|退回修改|需修改|需要修改|不通过|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻|有条件通过)"
_HARD_VETO_RE = re.compile(_HARD_VETO_PATTERN, re.IGNORECASE)
_GLOBAL_CONFLICT_RE = _NARRATIVE_CONFLICT_RE = re.compile(rf"(?:{_HARD_VETO_PATTERN}|{_VERDICT_BLOCK_CONFLICT_PATTERN})", re.IGNORECASE)
_NEGATED_REJ_PREFIX_RE = re.compile(r"(?:(?:does|do|did|would|will|should)[ \t]+not[ \t]+(?:warrant|justify|require|merit)|(?:doesn['’]t|don['’]t|didn['’]t|wouldn['’]t|won['’]t)[ \t]+(?:warrant|justify|require|merit)|no[ \t]+(?:reason|need|basis|grounds)[ \t]+to|not[ \t]+(?:warranting|justifying|requiring))[ \t]+$", re.IGNORECASE)
_VERDICT_KEY_PREFIX_RE = re.compile(r'''(?:(?:verdict|decision|status|conclusion|审查结论|结论|裁决|判定)[ \t"'`*\])]*|^[^\n\w]*)[ \t]*[:：=][ \t"'\[(`*]*$''', re.IGNORECASE)
_DOMAIN_REJECTED_SUFFIX_RE = re.compile(r"^(?:[ \t]*(?:与|和|/|or|and)[ \t]*consolidated|[ \t]+(?:state|status|lifecycle|variant|enum|状态|状态机)(?=$|[^A-Za-z]))", re.IGNORECASE)
_DOMAIN_REJECTED_FAIL_CLOSED_SUFFIX_RE = re.compile(r"^[ \t]+fail[- \t]+closed(?=$|[^A-Za-z])", re.IGNORECASE)
_TECH_INPUT_REJECTED_PREFIX_RE = re.compile(r"\b(?:inputs?|payloads?|tokens?|headers?|request_body|arguments?|args?|configs?|schemas?|retry-after|timeouts?|values?|fields?|params?|parameters?|entries|entry|records?|queries|query|options?|flags?)\b(?:[^.\n]{0,32}?\b(?:is|are|was|were|be|been))?[ \t]+$", re.IGNORECASE)
_DECISION_SUBJECT_REJECTED_PREFIX_RE = re.compile(r"\b(?:pr|pull[ \t]+request|changes?|patch(?:es)?|merge[sd]?|reviews?|reviewers?|submissions?|verdicts?|decisions?|requests?|releases?|owners?)\b", re.IGNORECASE)

def _normalize_verdict_value(raw: str) -> str:
    return _HTML_TAG_RE.sub("", raw or "").strip().strip("*_`#\"'[]()（）【】 \t").rstrip(".。!！;；,，").strip()

def _has_hard_veto(text: str) -> bool:
    return any(not (m.group(0).lower().startswith("reject") and _NEGATED_REJ_PREFIX_RE.search(text[max(0, m.start() - 64):m.start()])) for m in _HARD_VETO_RE.finditer(text))

def _has_global_conflict(verdict_block: str) -> bool:
    for m in _GLOBAL_CONFLICT_RE.finditer(verdict_block):
        tok = m.group(0).lower()
        if tok.startswith("reject"):
            prefix = verdict_block[max(0, m.start() - 64):m.start()]
            if _NEGATED_REJ_PREFIX_RE.search(prefix):
                continue
            if tok == "rejected" and not _VERDICT_KEY_PREFIX_RE.search(prefix):
                suffix, line_prefix = verdict_block[m.end():m.end() + 48], prefix.rsplit("\n", 1)[-1]
                if _DOMAIN_REJECTED_SUFFIX_RE.search(suffix) or (_DOMAIN_REJECTED_FAIL_CLOSED_SUFFIX_RE.search(suffix) and _TECH_INPUT_REJECTED_PREFIX_RE.search(line_prefix) and not _DECISION_SUBJECT_REJECTED_PREFIX_RE.search(line_prefix)):
                    continue
        return True
    return False

def _section_has_verdict_line(lines: Sequence[str]) -> bool:
    if _VERDICT_JSON_RE.search("\n".join(lines)):
        return True
    for raw in lines:
        if not (plain := _HTML_TAG_RE.sub("", raw).strip()):
            continue
        kv, sm = _VERDICT_KV_LINE_RE.match(plain), _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain)
        if (kv and kv.group(1).strip("*_ \t")) or _normalize_verdict_value(plain).upper() in _STANDALONE_VERDICT_TOKENS or (sm and (_LEADING_VERDICT_TOKEN_RE.match(_normalize_verdict_value(sm.group(1))) or _GLOBAL_CONFLICT_RE.search(sm.group(1)))):
            return True
    return False

def _extract_verdict_context_block(text: str) -> str:
    sections, level, heading, buf = [], 0, "", []
    for line in text.splitlines():
        if m := _ATX_HEADING_RE.match(line):
            if buf or level:
                sections.append((level, heading, buf))
            level, heading, buf = len(m.group(1)), _HTML_TAG_RE.sub("", m.group(2)).strip(), [line]
        else:
            buf.append(line)
    if buf or level:
        sections.append((level, heading, buf))
    if len(sections) <= 1 and (not sections or sections[0][0] == 0):
        return text
    out, active_level = [], None
    for sec_level, sec_heading, sec_lines in sections:
        in_verdict = False
        if sec_level:
            if _VERDICT_HEADING_RE.search(sec_heading):
                in_verdict, active_level = True, sec_level
            elif active_level is not None and sec_level > active_level:
                in_verdict = True
            else:
                active_level = None
        if in_verdict or _section_has_verdict_line(sec_lines):
            out.extend(sec_lines)
    return "\n".join(out)

def parse_strict_final_verdict(reply_text: str) -> Tuple[bool, str]:
    if not reply_text or not reply_text.strip():
        return False, "empty review reply"
    stripped = _strip_markdown_code(reply_text)
    verdict_block = _extract_verdict_context_block(stripped)
    if _has_hard_veto(stripped) or (verdict_block and _has_global_conflict(verdict_block)):
        return False, "global negative or conditional verdict phrase detected"
    declarations = [_normalize_verdict_value(m.group(1)) for m in _VERDICT_JSON_RE.finditer(stripped)]
    for raw_line in stripped.splitlines():
        if not (plain := _HTML_TAG_RE.sub("", raw_line).strip()):
            continue
        if kv := _VERDICT_KV_LINE_RE.match(plain):
            if kv.group(1).strip("*_ \t"):
                declarations.append(_normalize_verdict_value(kv.group(1)))
        elif sm := _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain):
            norm_s = _normalize_verdict_value(sm.group(1))
            if norm_s.upper() in _STANDALONE_VERDICT_TOKENS or _LEADING_VERDICT_TOKEN_RE.match(norm_s) or _NARRATIVE_CONFLICT_RE.search(norm_s):
                declarations.append(norm_s)
        elif (norm_l := _normalize_verdict_value(plain)).upper() in _STANDALONE_VERDICT_TOKENS:
            declarations.append(norm_l.upper())
    if not declarations:
        return False, "no explicit final verdict declaration found"
    for val in declarations:
        if val.upper() != "APPROVE":
            return False, f"non-APPROVE or ambiguous verdict declaration {val!r}"
    return True, "ok"

def extract_reviewer_receipt_from_sqlite(
    con: sqlite3.Connection, db_path: Path, *, role: str, sid: str, head_sha: str,
    pr_number: Optional[int] = None, repo: Optional[str] = None, supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None, expected_prompt_sha256: str = "", expected_reply_sha256: str = "", inline_reply: str = "",
) -> Tuple[Optional[Dict[str, str]], str]:
    _ = supersedes_commits, integration_commit_sha
    if not con.execute("SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1", (sid,)).fetchone():
        return None, f"{role} {sid} lacks cold-start session.create record in so-mcp"
    send_rows = con.execute("SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC", (sid,)).fetchall()
    if not send_rows:
        return None, f"{role} {sid} has no succeeded session.send record in so-mcp"
    prompt_text, res_obj = find_sha_bound_send_turn(send_rows, head_sha)
    if res_obj is None or prompt_text is None:
        return None, f"{role} {sid} has no succeeded session.send prompt bound to head {head_sha[:12]}"
    if not (ok_p := validate_reviewer_prompt_bindings(prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo))[0]:
        return None, ok_p[1]
    actual_p_sha, r_sha, d_err = validate_reviewer_receipt_digests(prompt_text, res_obj, role=role, sid=sid, expected_prompt_sha256=expected_prompt_sha256, expected_reply_sha256=expected_reply_sha256)
    if actual_p_sha is None or r_sha is None:
        return None, d_err
    reply_text, src_or_err = _resolve_verified_raw_reply(db_path=db_path, role=role, sid=sid, expected_sha256=r_sha, res_obj=res_obj, evidence={f"{role}_reply": inline_reply} if inline_reply else {}, con=con)
    if reply_text is None:
        return None, src_or_err
    ok_v, v_err = parse_strict_final_verdict(reply_text)
    return ({"session_id": sid, "prompt_sha256": actual_p_sha, "reply_sha256": r_sha, "reply": reply_text}, "ok") if ok_v else (None, f"{role} {sid} strict verdict check failed: {v_err}")

def build_session_verifier_evidence(obj: Mapping[str, Any], *, worker: str, rev1: str, rev2: str, pr_number: Optional[int], repo: Optional[str], sup_shas: Sequence[str], integration_commit_sha: Optional[str]) -> Dict[str, Any]:
    ev: Dict[str, Any] = {
        "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2,
        "reviewer_1_reply_sha256": _ev_str(obj, "reviewer_1_reply_sha256"), "reviewer_2_reply_sha256": _ev_str(obj, "reviewer_2_reply_sha256"),
        "reviewer_1_prompt_sha256": _ev_str(obj, "reviewer_1_prompt_sha256"), "reviewer_2_prompt_sha256": _ev_str(obj, "reviewer_2_prompt_sha256"),
        "reviewer_1_reply": _ev_str(obj, "reviewer_1_reply", strip=False), "reviewer_2_reply": _ev_str(obj, "reviewer_2_reply", strip=False),
        "pr_number": str(pr_number) if pr_number is not None else "", "repo": repo or "",
        "supersedes_commits": list(sup_shas or ()), "integration_commit_sha": (integration_commit_sha or "").strip(),
    }
    for key in ("head_sha", "verdict", "review_provider", "reviewer_1_provider", "reviewer_2_provider"):
        if key in obj and obj.get(key) is not None:
            ev[key] = _ev_str(obj, key)
    return ev

def verify_review_sessions_with_providers(evidence: Mapping[str, Any], head_sha: str, *, db_path: Path, repo: Optional[str], extract_sqlite_fn: Any = extract_reviewer_receipt_from_sqlite, strict_verdict_fn: Any = parse_strict_final_verdict) -> Tuple[bool, str]:
    worker, rev1, rev2 = (str(evidence.get(k) or "") for k in ("worker_session", "reviewer_1", "reviewer_2"))
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(evidence.get("review_provider"), evidence.get("reviewer_1_provider"), evidence.get("reviewer_2_provider"))
    if norm_p is None:
        return False, prov_err
    ok_ids, id_err, worker_is_uuid = validate_session_ids(worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2)
    if not ok_ids:
        return False, id_err
    g1, g2 = is_gemini_review_provider(prov1), is_gemini_review_provider(prov2)
    if g1 or g2:
        clean_head, decl_sha, decl_v = str(head_sha or "").strip().lower(), str(evidence.get("head_sha") or "").strip().lower(), str(evidence.get("verdict") or "").strip().upper()
        if not HEX40_RE.fullmatch(clean_head):
            return False, f"gemini review evidence requires full 40-char hex head_sha, got {head_sha!r}"
        if not decl_sha or decl_sha != clean_head:
            return False, "gemini review evidence missing required head_sha" if not decl_sha else f"gemini review evidence head_sha {decl_sha[:12]} does not match {clean_head[:12]}"
        if not decl_v or decl_v != "APPROVE_2X":
            return False, "gemini review evidence missing required verdict" if not decl_v else f"gemini review verdict is {decl_v!r}, expected APPROVE_2X"
        r1_d, r2_d = str(evidence.get("reviewer_1_reply_sha256") or "").strip().lower(), str(evidence.get("reviewer_2_reply_sha256") or "").strip().lower()
        if r1_d and r2_d and r1_d == r2_d:
            return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    if not db_path or not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    ev_pr_raw, target_repo, int_sha = str(evidence.get("pr_number") or "").strip(), str(evidence.get("repo") or "").strip() or (repo or "").strip() or None, str(evidence.get("integration_commit_sha") or "").strip() or None
    pr_num = int(ev_pr_raw) if ev_pr_raw.isdigit() else None
    con: Optional[sqlite3.Connection] = None
    try:
        if worker_is_uuid or not g1 or not g2:
            con = open_readonly_sqlite(db_path)
        if worker_is_uuid and con is not None and not con.execute("SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1", (worker,)).fetchone():
            return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
        digests: Dict[str, str] = {}
        for role, sid, is_gem in (("reviewer_1", rev1, g1), ("reviewer_2", rev2, g2)):
            kw = dict(role=role, sid=sid, head_sha=head_sha, pr_number=pr_num, repo=target_repo, integration_commit_sha=int_sha, expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(), expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(), inline_reply=str(evidence.get(f"{role}_reply") or ""))
            receipt, reason = verify_gemini_pr_review_receipt(db_path=db_path, strict_verdict_fn=strict_verdict_fn, prompt_binding_fn=validate_reviewer_prompt_bindings, **kw) if is_gem else extract_sqlite_fn(con, db_path, supersedes_commits=evidence.get("supersedes_commits") or (), **kw)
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
    return True, "ok"
def make_sqlite_session_verifier(db_path: Path, *, repo: Optional[str] = None) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    return lambda evidence, head_sha: verify_review_sessions_with_providers(evidence, head_sha, db_path=db_path, repo=repo, extract_sqlite_fn=extract_reviewer_receipt_from_sqlite, strict_verdict_fn=parse_strict_final_verdict)
def _set_marker(out: Optional[Dict[str, Any]], data: Mapping[str, Any]) -> None:
    if out is not None:
        out.clear()
        out.update(data)

def verify_review_evidence(
    comments: Sequence[str], head_sha: str, *, session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]] = None,
    pr_number: Optional[int] = None, repo: Optional[str] = None, integration_commit_sha: Optional[str] = None,
    commit_timestamp: Optional[str] = None, min_schema_version: Optional[int] = None, rule_cutoffs: Optional[Mapping[int, str]] = None,
    repo_root: Optional[Path | str] = None, base_sha: Optional[str] = None, timeout: Optional[float] = None, verified_marker_out: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    required_ver, ver_err = resolve_required_schema_version(commit_timestamp=commit_timestamp, min_schema_version=min_schema_version, rule_cutoffs=rule_cutoffs)
    if ver_err is not None or required_ver is None:
        return False, ver_err or "failed to resolve required evidence schema version"
    first_failure = unknown_failure = None
    deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
    norm_base, can_inherit = str(base_sha or "").strip().lower(), repo_root is not None and bool(str(base_sha or "").strip())
    for body in reversed(comments or []):
        for _, obj in iter_review_evidence_markers(body or "", pattern=REVIEW_EVIDENCE_RE):
            ev_sha, verdict = _ev_str(obj, "head_sha", strip=False), _ev_str(obj, "verdict").upper()
            worker, rev1, rev2 = (_ev_str(obj, k) for k in ("worker_session", "reviewer_1", "reviewer_2"))
            if not is_valid_evidence_sha(ev_sha):
                first_failure = first_failure or f"invalid or too-short evidence head_sha {ev_sha!r} (minimum 12 hex chars required)"; continue
            if evidence_sha_matches(head_sha, ev_sha):
                verify_sha = head_sha
            else:
                if not can_inherit:
                    continue
                inh_kw: Dict[str, Any] = {}
                if deadline is not None:
                    if (rem := deadline - time.monotonic()) <= 0.0:
                        unknown_failure = unknown_failure or "git_fingerprint_unknown: timeout budget exhausted before evidence inheritance check"; continue
                    inh_kw["timeout"] = rem
                inh_state, inh_reason = check_pr_evidence_inheritance(repo_root, base_sha=norm_base, head_sha=head_sha, evidence_head=ev_sha, pr_number=pr_number, **inh_kw)
                if inh_state == "unknown":
                    unknown_failure = unknown_failure or f"git_fingerprint_unknown: {inh_reason}"; continue
                if inh_state != "matched":
                    continue
                verify_sha = ev_sha
            if verdict != "APPROVE_2X":
                first_failure = first_failure or f"review verdict is {verdict!r}, expected APPROVE_2X"; continue
            if not all((worker, rev1, rev2)):
                first_failure = first_failure or "missing worker_session, reviewer_1, or reviewer_2"; continue
            if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
                first_failure = first_failure or "worker_session, reviewer_1, and reviewer_2 must all be distinct"; continue
            norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(obj.get("review_provider"), obj.get("reviewer_1_provider"), obj.get("reviewer_2_provider"))
            if norm_p is None:
                first_failure = first_failure or prov_err; continue
            eff_ver = required_ver
            if is_gemini_review_provider(prov1) or is_gemini_review_provider(prov2):
                ok_ids, id_err, _ = validate_session_ids(worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2)
                if not ok_ids:
                    first_failure = first_failure or id_err; continue
                eff_ver = max(required_ver, EVIDENCE_SCHEMA_V2)
            ok_schema, schema_err = validate_schema_version_and_v2_fields(obj, verify_sha, eff_ver, strict_verdict_fn=parse_strict_final_verdict)
            if not ok_schema:
                first_failure = first_failure or schema_err; continue
            if session_verifier is not None:
                ok_s, s_reason = session_verifier(build_session_verifier_evidence(obj, worker=worker, rev1=rev1, rev2=rev2, pr_number=pr_number, repo=repo, sup_shas=(), integration_commit_sha=integration_commit_sha), verify_sha)
                if not ok_s:
                    first_failure = first_failure or f"provenance failed: {s_reason}"; continue
            _set_marker(verified_marker_out, obj)
            return True, "ok"
    return (False, unknown_failure) if unknown_failure is not None else (False, first_failure or f"missing valid AIMBA_REVIEW_EVIDENCE for head {head_sha[:12]}")

def _git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
def _git_hex40(repo_dir: str, *args: str) -> str | None:
    res = _git(repo_dir, *args)
    val = res.stdout.strip().lower() if res.returncode == 0 else ""
    return val if HEX40_RE.fullmatch(val) else None
def ensure_git_supports_merge_tree_base(repo_dir: str) -> tuple[int, int]:
    ver_proc = _git(repo_dir, "--version")
    raw, req = (ver_proc.stdout or ver_proc.stderr or "").strip(), f"{MIN_GIT_VERSION_FOR_MERGE_TREE[0]}.{MIN_GIT_VERSION_FOR_MERGE_TREE[1]}"
    if ver_proc.returncode != 0:
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: unable to inspect git version (requires git >= {req} for git merge-tree --merge-base=): {raw or f'rc={ver_proc.returncode}'}")
    if not (m := _GIT_VERSION_RE.search(raw)):
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: unparseable git version output (requires git >= {req}): {raw!r}")
    parsed = (int(m.group(1)), int(m.group(2)))
    if parsed < MIN_GIT_VERSION_FOR_MERGE_TREE:
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: git >= {req} is required for git merge-tree --merge-base=, found {parsed[0]}.{parsed[1]} ({raw})")
    return parsed

def _ensure_commit(sha: str, repo_dir: str, fetch_commit: Callable[[str], Any] | None) -> str | None:
    if not isinstance(sha, str) or not HEX40_RE.fullmatch(sha):
        return None
    if val := _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}"):
        return val
    if fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            return None
        return _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}")
    return _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}") if _git(repo_dir, "fetch", "--no-tags", "origin", "--", sha).returncode == 0 else None
def _single_parent(sha: str, repo_dir: str) -> str | None:
    res = _git(repo_dir, "rev-list", "--parents", "-n", "1", sha)
    fields = res.stdout.split() if res.returncode == 0 else []
    return fields[1].lower() if len(fields) == 2 and all(HEX40_RE.fullmatch(f) for f in fields) else None
def compute_commit_patch_id(sha: str, repo_dir: str) -> str | None:
    diff = _git(repo_dir, "diff-tree", "-p", "--binary", "--no-commit-id", sha)
    if diff.returncode != 0 or not diff.stdout:
        return None
    patch = subprocess.run(["git", "patch-id", "--verbatim"], cwd=repo_dir, input=diff.stdout, capture_output=True, text=True, check=False, timeout=60)
    fields = patch.stdout.split() if patch.returncode == 0 else []
    return fields[0].lower() if fields and HEX40_RE.fullmatch(fields[0]) else None
_patch_id = compute_commit_patch_id

def verify_replay_patch_id(commit_sha: str, merge_sha: str, pr_state: str, *, repo_dir: str, fetch_commit: Callable[[str], Any] | None = None) -> tuple[bool, str]:
    if str(pr_state or "").upper() != "MERGED":
        return False, "replay patch verification requires a merged PR and merge SHA"
    if not isinstance(commit_sha, str) or not isinstance(merge_sha, str) or not HEX40_RE.fullmatch(commit_sha) or not HEX40_RE.fullmatch(merge_sha):
        return False, "commit SHA or merge SHA is invalid"
    try:
        commit, merge = _ensure_commit(commit_sha, repo_dir, fetch_commit), _ensure_commit(merge_sha, repo_dir, fetch_commit)
        if not commit or not merge:
            return False, "commit object unavailable or invalid"
        if commit_sha.lower() == merge_sha.lower():
            return True, "verified_via=identical_commit"
        if not _single_parent(commit, repo_dir) or not _single_parent(merge, repo_dir):
            return False, "root or merge commits are not eligible for patch replay"
        left, right = compute_commit_patch_id(commit, repo_dir), compute_commit_patch_id(merge, repo_dir)
        return (True, "verified_via=replay_patch_id") if (left and right and left == right) else (False, "stable patch IDs are missing or unequal")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, f"replay patch verification error: {exc}"

def _invoke_review_verifier(review_verifier: Callable[..., tuple[bool, str]], comments: Sequence[str], sha: str, *, session_verifier: Any, pr_number: int, repo: str, integration_commit_sha: str, commit_timestamp: str | None = None, verified_marker_out: dict[str, Any] | None = None) -> tuple[bool, str]:
    kw: dict[str, Any] = {"session_verifier": session_verifier, "pr_number": pr_number, "repo": repo, "integration_commit_sha": integration_commit_sha}
    try:
        params = inspect.signature(review_verifier).parameters
        has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params, has_kw = {}, False
    if commit_timestamp is not None and ("commit_timestamp" in params or has_kw):
        kw["commit_timestamp"] = commit_timestamp
    if verified_marker_out is not None and ("verified_marker_out" in params or has_kw):
        kw["verified_marker_out"] = verified_marker_out
    return review_verifier(comments, sha, **kw)

def _resolve_evidence_sha(raw_sha: str, repo_dir: str) -> str | None:
    return raw_sha.lower() if HEX40_RE.fullmatch(raw_sha) else (_git_hex40(repo_dir, "rev-parse", "--verify", f"{raw_sha}^{{commit}}") if _HEX_PREFIX_RE.fullmatch(raw_sha) else None)
def _verify_rebased_candidate(marker: str, raw_sha: str, c_sha: str, rv: Callable[..., tuple[bool, str]], sv: Any, pr_num: int, repo: str, rdir: str, fc: Any, commit_timestamp: str | None, verified_marker_out: dict[str, Any] | None) -> tuple[bool, str]:
    ev_sha = _resolve_evidence_sha(raw_sha, rdir)
    if not ev_sha:
        return False, f"review evidence commit {raw_sha[:12]} is unavailable or ambiguous"
    local_marker: dict[str, Any] = {}
    try:
        valid, rr = _invoke_review_verifier(rv, [marker], ev_sha, session_verifier=sv, pr_number=pr_num, repo=repo, integration_commit_sha=c_sha, commit_timestamp=commit_timestamp, verified_marker_out=local_marker)
    except Exception as exc:
        return False, f"review verification error: {exc}"
    if not valid:
        return False, rr
    try:
        rev, itg = _ensure_commit(ev_sha, rdir, fc), _ensure_commit(c_sha, rdir, fc)
        if not rev or not itg:
            return False, "reviewed or integrated commit object is unavailable"
        rp = _git(rdir, "rev-list", "--parents", "-n", "1", rev)
        if rp.returncode != 0 or len(rp.stdout.split()) < 2 or not all(HEX40_RE.fullmatch(f) for f in rp.stdout.split()):
            return False, "reviewed evidence commit has no parent commit"
        if not (parent := _single_parent(itg, rdir)):
            return False, "integrated commit is not a single-parent commit"
        if not _ensure_commit(parent, rdir, fc):
            return False, "integrated commit parent object is unavailable"
        br = _git(rdir, "merge-base", parent, rev)
        if br.returncode != 0:
            detail = (br.stderr or br.stdout).strip()
            return False, f"reviewed and integrated histories have no merge base{': ' + detail if detail else ''}"
        if not HEX40_RE.fullmatch(base := br.stdout.strip().lower()):
            return False, "git merge-base returned an invalid base SHA"
        ensure_git_supports_merge_tree_base(rdir)
        mt = _git(rdir, "merge-tree", "--write-tree", f"--merge-base={base}", parent, rev)
        if mt.returncode != 0:
            detail = (mt.stderr or mt.stdout).strip()
            return False, f"rebase tree verification failed: merge-tree reported a conflict{': ' + detail if detail else ''}"
        if not (tl := mt.stdout.splitlines()):
            return False, "rebase tree verification failed: merge-tree returned no tree SHA"
        if not (target_tree := _git_hex40(rdir, "rev-parse", "--verify", f"{itg}^{{tree}}")):
            return False, "integrated commit tree object is unavailable"
        if HEX40_RE.fullmatch(tl[0].strip().lower()) and tl[0].strip().lower() == target_tree:
            if verified_marker_out is not None and not local_marker:
                for _, parsed in iter_review_evidence_markers(marker, pattern=_MULTILINE_MARKER_RE):
                    local_marker.update(parsed); break
            _set_marker(verified_marker_out, local_marker)
            return True, "verified_via=rebase_tree_equivalence"
        return False, "rebase tree mismatch: reviewed changes do not reproduce the integrated commit tree"
    except (OSError, subprocess.SubprocessError, ValueError):
        return False, "rebase tree verification failed due to a git execution error"

def verify_rebased_review_evidence(
    comments: Sequence[Any], head_sha: str, commit_sha: str, *, review_verifier: Callable[..., tuple[bool, str]],
    session_verifier: Callable[..., Any] | None, pr_number: int, repo: str, repo_dir: str,
    fetch_commit: Callable[[str], Any] | None = None, commit_timestamp: str | None = None, verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str, str]:
    local_marker: dict[str, Any] = {}
    try:
        ok, reason = _invoke_review_verifier(review_verifier, [_comment_body(item) for item in (comments or [])], head_sha, session_verifier=session_verifier, pr_number=pr_number, repo=repo, integration_commit_sha=commit_sha, commit_timestamp=commit_timestamp, verified_marker_out=local_marker)
        if ok:
            rev, itg = _ensure_commit(head_sha, repo_dir, fetch_commit), _ensure_commit(commit_sha, repo_dir, fetch_commit)
            if not rev or not itg:
                return False, "reviewed head or integrated commit object is unavailable", ""
            rt_s, it_s = _git_hex40(repo_dir, "rev-parse", "--verify", f"{rev}^{{tree}}"), _git_hex40(repo_dir, "rev-parse", "--verify", f"{itg}^{{tree}}")
            if not rt_s or not it_s:
                return False, "reviewed head or integrated commit tree is unavailable", ""
            if rt_s == it_s:
                _set_marker(verified_marker_out, local_marker)
                return True, str(reason), "head_sha"
            reason = "integrated commit tree does not match reviewed head tree"
    except Exception as exc:
        reason = f"head evidence verification error: {exc}"
    cands: list[tuple[str, str]] = []
    ordered = sorted(enumerate(comments or []), key=lambda p: (next((str(p[1].get(k)) for k in ("createdAt", "created_at", "submittedAt", "updatedAt") if isinstance(p[1], Mapping) and p[1].get(k)), ""), p[0]), reverse=True)
    for _, comment in ordered:
        for raw, marker in iter_review_evidence_markers(_comment_body(comment), pattern=_MULTILINE_MARKER_RE):
            raw_sha, seen = str(marker.get("head_sha") or ""), set()
            if is_valid_evidence_sha(raw_sha):
                cands.append((raw, raw_sha)); seen.add(raw_sha.lower())
            for k in ("tree_identical_rebase_from", "tree_identical_merge_from"):
                if isinstance(p := marker.get(k), str) and HEX40_RE.fullmatch(p) and p.lower() not in seen:
                    cands.append((format_review_evidence_marker({**marker, "head_sha": p.lower()}), p.lower())); seen.add(p.lower())
    head_failure = str(reason or "") if any(evidence_sha_matches(str(head_sha or ""), s, case_insensitive=True) for _, s in cands) else ""
    for marker, raw_sha in cands:
        rebased_marker: dict[str, Any] = {}
        ok_r, r_reason = _verify_rebased_candidate(marker, raw_sha, commit_sha, review_verifier, session_verifier, pr_number, repo, repo_dir, fetch_commit, commit_timestamp, rebased_marker)
        if ok_r:
            _set_marker(verified_marker_out, rebased_marker)
            return True, r_reason, "rebase_tree_equivalence"
        reason = r_reason
    final_reason = str(reason or "no valid review evidence")
    return False, (f"head_sha review failed: {head_failure}; fallback failed: {final_reason}" if head_failure and head_failure not in final_reason else final_reason), ""
