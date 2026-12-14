#!/usr/bin/env python3
"""Linear-time outside-body rejection conflict scanner for owner approvals.

Extracted from `scripts/ci/_release_approval_verdict.py` to keep both modules
concise and well below maintainability line caps while preserving the full
re-export contract from `_release_approval_verdict.py`.
"""

from __future__ import annotations

import re
import unicodedata

try:
    from scripts.ci.release_train_eleven_questions import strip_code_for_conflict_scan
    from scripts.ci._release_approval_text_norm import (
        _ANY_HTML_TAG_START_RE,
        _RE_IGNORECASE_FOLD,
        _VERDICT_LABEL_RE,
        _iter_html_normalized_variants,
        _normalize_clause,
        _normalize_conflict_text,
        _normalize_unicode_chars,
        _strip_markdown_emphasis,
        _strip_outside_line_prefix,
        _strip_outside_line_prefix_with_meta,
        _strip_safe_html_inline_tags,
        _unwrap_non_colon_backtick_spans,
    )
except ImportError:
    from release_train_eleven_questions import strip_code_for_conflict_scan  # type: ignore[no-redef]
    from _release_approval_text_norm import (  # type: ignore[no-redef]
        _ANY_HTML_TAG_START_RE,
        _RE_IGNORECASE_FOLD,
        _VERDICT_LABEL_RE,
        _iter_html_normalized_variants,
        _normalize_clause,
        _normalize_conflict_text,
        _normalize_unicode_chars,
        _strip_markdown_emphasis,
        _strip_outside_line_prefix,
        _strip_outside_line_prefix_with_meta,
        _strip_safe_html_inline_tags,
        _unwrap_non_colon_backtick_spans,
    )

_HWS = r"[^\S\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
_CONFLICT_TOKENS_PAT = (
    r"(?:REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO[ \t_-]+NOT[ \t_-]+MERGE"
    r"|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)"
)
_OWNER_VERDICT_LINE_PAT = (
    rf"^(?>{_HWS}|[#>*_+\-`~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7])*"
    rf"(?:\d+[.)](?>{_HWS}|[*_`~])*)?(?:\[[ xX]\](?>{_HWS}|[*_`~])*)?"
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b"
)
_UNANCHORED_VERDICT_CONFLICT_RE = re.compile(
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b",
    re.IGNORECASE,
)
_OWNER_JSON_CONFLICT_PAT = (
    r"(?:"
    rf"""["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']{_CONFLICT_TOKENS_PAT}["']"""
    rf"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*(?:false\b|["']false["'])"""
    rf"""|["'](?:blocked|rejected)["']\s*:\s*(?:true\b|["']true["'])"""
    r")"
)
_UNCLOSED_TAG_JSON_CONFLICT_RE = re.compile(
    rf"""["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']?{_CONFLICT_TOKENS_PAT}\b"""
    rf"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*["']?false\b"""
    rf"""|["'](?:blocked|rejected)["']\s*:\s*["']?true\b""",
    re.IGNORECASE,
)
_OWNER_VERDICT_LINE_CONFLICT_RE = re.compile(_OWNER_VERDICT_LINE_PAT, re.IGNORECASE | re.MULTILINE)
_OWNER_JSON_CONFLICT_RE = re.compile(_OWNER_JSON_CONFLICT_PAT, re.IGNORECASE)
_OWNER_PHRASE_HINT_RE = re.compile(
    r"(?:cannot\s+approve|do\s+not\s+approve|don['’]t\s+approve|not\s+approved|unable\s+to\s+approve"
    r"|accept_with_changes|changes[ \t\n_-]+requested|request(?:ing|ed|s)?[ \t\n_-]+changes"
    r"|do[ \t\n_-]+not[ \t\n_-]+merge|don['’]t\s+merge"
    r"|不\s*[予能]\s*批\s*准|不\s*[予能]\s*通\s*过|不\s*予\s*合\s*入"
    r"|无\s*法\s*(?:批\s*准|通\s*过|合\s*入|同\s*意(?:\s*(?:合\s*[入并]|批\s*准|通\s*过|放\s*行))?)"
    r"|拒\s*绝\s*(?:合\s*[入并]|批\s*准)|建\s*议\s*打\s*回|驳\s*回\s*发\s*布|驳[ \t]+回)",
    re.IGNORECASE,
)
_OWNER_BODY_CONFLICT_RAW_RE = re.compile(
    rf"(?:{_OWNER_VERDICT_LINE_PAT}"
    rf"|{_OWNER_JSON_CONFLICT_PAT}"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don['’]t\s+approve|not\s+approved|unable\s+to\s+approve"
    r"|accept_with_changes|changes_requested|request_changes|do[\s_-]+not[\s_-]+merge|don['’]t\s+merge)\b"
    r"|不\s*[予能]\s*批\s*准|不\s*[予能]\s*通\s*过|不\s*予\s*合\s*入"
    r"|无\s*法\s*(?:批\s*准|通\s*过|合\s*入|同\s*意(?:\s*(?:合\s*[入并]|批\s*准|通\s*过|放\s*行))?)"
    r"|拒\s*绝\s*(?:合\s*[入并]|批\s*准)|建\s*议\s*打\s*回|驳\s*回\s*发\s*布|驳[ \t]+回)",
    re.IGNORECASE | re.MULTILINE,
)
_VERDICT_LINE_KEYWORDS_LOWER = (
    "reject", "accept_with_changes", "changes_requested", "request_changes", "do_not_merge", "merge",
    "nack", "hold", "block", "fail", "deny", "denied", "veto", "decline", "abort", "false",
)
_PHRASE_HINT_KEYWORDS_LOWER = ("approve", "changes", "do_not_merge", "merge", "批", "通", "合", "驳", "拒", "法", "打")
_PHRASE_NEG_GATE_KEYWORDS_LOWER = ("cannot", "not", "n't", "n’t", "unable", "changes", "不", "法", "拒", "驳", "打")
_EMPHASIS_CHARS_RE = re.compile(r"[_*~]")
_JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_CONFLICT_PREFILTER_KEYWORDS_LOWER = (
    "reject", "changes", "do_not_merge", "merge", "nack", "hold", "block", "fail",
    "deny", "denied", "declin", "abort", "approv", "veto",
    "批", "通", "合", "驳", "拒", "暂", "放", "法", "打",
)
_MULTILINE_HINT_KEYWORDS_LOWER = (":", "：", "approv", "changes", "merge", "block", "批", "通", "合", "驳", "拒", "暂", "放", "法", "打")
_NEG_TRIGGER_KEYWORDS_LOWER = (
    "cannot", "can't", "can’t", "not", "n't", "n’t", "unable", "reject", "nack",
    "hold", "block", "fail", "deny", "denied", "veto", "declin", "abort", "refus",
    "changes", "conditional", "no\n", "no ", "no\t",
    "不", "法", "拒", "驳", "未被", "未获", "打",
)


def _fast_lower_fold(text: str) -> str:
    if text.isascii():
        return text.lower()
    if "\u0130" in text or "\u0131" in text or "\u017f" in text or "\u212a" in text:
        return text.translate(_RE_IGNORECASE_FOLD).lower()
    return text.lower()


def _decode_json_unicode_escapes(text: str) -> str:
    if "\\u" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        cp = int(m.group(1), 16)
        return m.group(0) if 0xD800 <= cp <= 0xDFFF else chr(cp)

    decoded = _JSON_UNICODE_ESCAPE_RE.sub(_repl, text)
    return _normalize_unicode_chars(decoded)


def _has_conflict_prefilter_hit(text: str) -> bool:
    if not text:
        return False
    lowered = _fast_lower_fold(text)
    return any(k in lowered for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER)


class _OwnerBodyConflictMatcher:
    def search(self, text: str) -> re.Match[str] | None:
        if not text:
            return None
        has_colon = ":" in text or "：" in text
        lowered = _fast_lower_fold(text)
        if has_colon:
            if any(k in lowered for k in _VERDICT_LINE_KEYWORDS_LOWER):
                m = _OWNER_VERDICT_LINE_CONFLICT_RE.search(text)
                if m is not None:
                    return m
                if '"' in text or "'" in text:
                    m = _OWNER_JSON_CONFLICT_RE.search(text)
                    if m is not None:
                        return m
        if not any(k in lowered for k in _PHRASE_HINT_KEYWORDS_LOWER):
            return None
        if not any(k in lowered for k in _PHRASE_NEG_GATE_KEYWORDS_LOWER):
            return None
        if _OWNER_PHRASE_HINT_RE.search(text) is None:
            return None
        return _OWNER_BODY_CONFLICT_RAW_RE.search(text)


_OWNER_BODY_CONFLICT_RE = _OwnerBodyConflictMatcher()


def _html_attr_span_has_conflict(span: str) -> bool:
    if ":" in span or "：" in span or "\\u" in span:
        decoded = _decode_json_unicode_escapes(span) if "\\u" in span else span
        if (":" in decoded or "：" in decoded) and (
            _UNANCHORED_VERDICT_CONFLICT_RE.search(decoded) is not None
            or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(decoded) is not None
            or _OWNER_JSON_CONFLICT_RE.search(decoded) is not None
        ):
            return True
    return _OWNER_PHRASE_HINT_RE.search(span) is not None or _HTML_ATTR_DENY_PHRASE_RE.search(span) is not None
def _has_unclosed_html_tag_conflict(norm: str, *, line_only: bool) -> bool:
    scan_norm = _decode_json_unicode_escapes(norm) if "\\u" in norm else norm
    lowered = _fast_lower_fold(scan_norm)
    check_verdict = (":" in scan_norm or "：" in scan_norm) and any(k in lowered for k in _VERDICT_LINE_KEYWORDS_LOWER)
    check_phrase = not line_only and any(k in lowered for k in _PHRASE_HINT_KEYWORDS_LOWER)
    if not check_verdict and not check_phrase:
        return False
    for line in scan_norm.splitlines():
        if "<" not in line:
            continue
        m = _ANY_HTML_TAG_START_RE.search(line)
        if m is not None and (
            (check_verdict and (
                _UNANCHORED_VERDICT_CONFLICT_RE.search(line, m.end()) is not None
                or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(line, m.end()) is not None
            ))
            or (
                check_phrase
                and (
                    _OWNER_PHRASE_HINT_RE.search(line, m.end()) is not None
                    or _HTML_ATTR_DENY_PHRASE_RE.search(line, m.end()) is not None
                )
            )
        ):
            return True
    return False


def _has_owner_body_conflict(text: str, *, line_only: bool = False) -> bool:
    """Normalize all 11 Unicode line breaks to LF before checking authoritative conflict phrases."""
    if not text:
        return False
    attr_fn = (
        _html_attr_span_has_conflict
        if "<" in text and (
            _has_conflict_prefilter_hit(text)
            or "false" in text.lower()
            or "true" in text.lower()
            or "\\u" in text
            or "&" in text
            or not text.isascii()
        )
        else None
    )
    norm = next(_iter_html_normalized_variants(text, attr_conflict_fn=attr_fn))
    pat = _OWNER_VERDICT_LINE_CONFLICT_RE if line_only else _OWNER_BODY_CONFLICT_RE
    if pat.search(norm):
        return True
    if not line_only and "\\u" in norm and (":" in norm or "：" in norm):
        if _OWNER_JSON_CONFLICT_RE.search(_decode_json_unicode_escapes(norm)) is not None:
            return True
    return "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=line_only)


def _summary_has_body_conflict(summary: str) -> bool:
    if _has_outside_backtick_verdict_line_conflict(summary):
        return True
    stripped = strip_code_for_conflict_scan(summary, strip_block_markdown=False)
    if _has_owner_body_conflict(stripped) or has_outside_body_rejection_conflict(stripped):
        return True
    if any(not ch.isspace() and not unicodedata.category(ch).startswith(("P", "S")) for ch in stripped):
        return False
    unwrapped = summary.replace("`", "")
    return _has_owner_body_conflict(unwrapped) or has_outside_body_rejection_conflict(unwrapped)


_REJECT_VERDICT_TOKENS_RE = r"REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE"
_REJECT_STATUS_EXTENDED_TOKENS_RE = (
    rf"{_REJECT_VERDICT_TOKENS_RE}|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?"
)
_EN_MODAL_AUX_RE = r"(?:do|did|does|will|shall|can|would|should|could|must)"
_EN_MODAL_CONTR_RE = r"(?:don|didn|doesn|won|shan|wouldn|shouldn|couldn|mustn)['’]t"
_EN_DENY_APPROVAL_PHRASES_RE = (
    rf"(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|unable[ \t]+to)[ \t]+(?:approve|merge)|not[ \t]+approved"
)
_HTML_ATTR_DENY_PHRASE_RE = re.compile(
    rf"(?:\b(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t\n]+(?:approve|merge)\b"
    r"|不[ \t\n]*[予能]?[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过))",
    re.IGNORECASE,
)
_ZH_HARD_REJECT_TOKENS_RE = (
    r"不[ \t]*[予能][ \t]*批[ \t]*准|不[ \t]*[予能][ \t]*通[ \t]*过|不[ \t]*予[ \t]*合[ \t]*入"
    r"|无[ \t]*法[ \t]*(?:批[ \t]*准|通[ \t]*过|合[ \t]*入|同[ \t]*意(?:[ \t]*(?:合[ \t]*[入并]|批[ \t]*准|通[ \t]*过|放[ \t]*行))?)"
    r"|拒[ \t]*绝[ \t]*(?:合[ \t]*[入并]|批[ \t]*准)|建[ \t]*议[ \t]*打[ \t]*回|驳[ \t]*回[ \t]*发[ \t]*布"
)
_ZH_HARD_OR_EXPLICIT_REJECT_RE = re.compile(rf"(?:{_ZH_HARD_REJECT_TOKENS_RE}|驳[ \t]*回|拒绝)", re.IGNORECASE)
_ZH_SOFT_DENY_TOKENS_RE = (
    r"暂[ \t]*不[ \t]*(?:批[ \t]*准|通[ \t]*过|同[ \t]*意(?:[ \t]*(?:合[ \t]*并|合[ \t]*入|批[ \t]*准|通[ \t]*过|放[ \t]*行))?|放[ \t]*行|合[ \t]*入)"
    r"|不[ \t]*(?:批[ \t]*准|通[ \t]*过|同[ \t]*意[ \t]*(?:合[ \t]*并|合[ \t]*入|批[ \t]*准|通[ \t]*过|放[ \t]*行))"
)
_ZH_EXPLICIT_REJECT_TOKENS_RE = rf"{_ZH_HARD_REJECT_TOKENS_RE}|{_ZH_SOFT_DENY_TOKENS_RE}|驳[ \t]*回"
_ZH_LABEL_REJECT_TOKENS_RE = rf"{_ZH_EXPLICIT_REJECT_TOKENS_RE}|拒绝"
_ZH_ADVERB_NO_LEAD_WS_RE = r"(?:(?:目前|当前|暂时|明确|正式|坚决|决定|特此|无法|暂|仍|依然|实在)[ \t]*){0,2}"
_ZH_ADVERSATIVE_LEAD_RE = r"(?:(?:但是|但|不过|然而|可是)(?:[ \t]*[,，])?[ \t]*)?"
_ZH_LINE_LEAD_IN_RE = (
    rf"{_ZH_ADVERSATIVE_LEAD_RE}"
    r"(?:(?:(?:本轮|本次|此次)(?:审查|复核|核查|评估|检查)?|(?:经过|经|通过)?(?:全面|仔细|详细)?(?:审查|复核|核查|评估|检查))后?(?:[ \t]*[,，])?[ \t]*)?"
    r"(?:(?:本人|我们|我)(?:认为|觉得|决定|表示|确认)?[ \t]*)?"
    r"(?:(?:因此|所以|故|因而|综上)(?:[ \t]*[,，])?[ \t]*)?"
    rf"{_ZH_ADVERB_NO_LEAD_WS_RE}"
)
_ZH_SUBJECT_PREFIX_RE = (
    r"(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?|pull[ \t]+request(?:[ \t]*#?\d+)?|变更|提交|发布|拉取请求|版本|合入)"
    r"|(?:此次|本次)"
    r"|pr[ \t]*#?\d+|pull[ \t]+request[ \t]*#?\d+)"
)

_NON_COLON_CLAUSE_SPLIT_RE = re.compile(r"[,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t])")
_NON_COLON_CLAUSE_CAP_RE = re.compile(r"([,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t]))")
_COMMA_SEP_RE = re.compile(r"^[,，]$")
_COLON_SPLIT_RE = re.compile(r"[:：]")

_QUOTE_OR_BRACKET_OPEN_RE = r"[\"'“‘(\（\[【]?[ \t]*"
_LABEL_REJECT_VALUE_RE = (
    rf"(?:(?:{_REJECT_STATUS_EXTENDED_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b"
    rf"|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_LABEL_REJECT_TOKENS_RE}))"
)
_BARE_STATUS_REJECT_VALUE_RE = (
    rf"(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b"
    rf"|(?:NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)\b"
    rf"(?=[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】(\（\[【\"'”’]))"
    rf"|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}))"
)

_LINE_LABEL_REJECT_RE = re.compile(
    rf"^(?:{_VERDICT_LABEL_RE})[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_LABEL_REJECT_VALUE_RE}",
    re.IGNORECASE,
)
_LINE_BARE_STATUS_REJECT_RE = re.compile(
    rf"^(?:status|状态)[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_BARE_STATUS_REJECT_VALUE_RE}",
    re.IGNORECASE,
)

_EN_EXPLICIT_REJECT_TAIL_RE = (
    r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])"
    r"|[ \t]+(?:(?:(?:on|of)[ \t]+)?(?:(?:(?:this|the)[ \t]+)?(?:pr\b|pull[ \t]+request\b|release\b|change\b|patch\b|commit\b|merge\b)|(?:these|those)[ \t]+(?:prs\b|pull[ \t]+requests\b|releases\b|changes\b|patches\b|commits\b|merges\b)|it\b|#\d+\b)"
    r"|without\b|as[- \t]+is\b|now\b|yet\b|due[ \t]+to\b|because\b|for[ \t]+(?:this|the|these|those|now)\b))"
)
_ZH_EXPLICIT_REJECT_TAIL_RE = (
    r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])"
    r"|[ \t]*(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|发布|变更|合入|版本)?)"
    r"|[ \t]+(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|#\d+\b))"
)

_EN_FP_ADVERB_RE = r"(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?"
_EN_FIRST_PERSON_REJECT_BODY_RE = (
    r"\b(?:I|We)"
    rf"(?:[ \t]+{_EN_FP_ADVERB_RE}"
    rf"(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}"
    r"|refuse[ \t]+to|decline[ \t]+to|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?unable[ \t]+to)[ \t]+(?:explicitly[ \t]+)?approve"
    r"|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?not[ \t]+approving"
    r"|(?:(?:will|must|hereby|formally|explicitly)[ \t]+)?(?:reject|veto|block|request[ \t]+changes)"
    r"|(?:am|are)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:rejecting|vetoing|blocking|requesting[ \t]+changes))"
    r"|['’](?:m|re)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?"
    r"(?:unable[ \t]+to[ \t]+(?:explicitly[ \t]+)?approve|not[ \t]+approving|rejecting|vetoing|blocking|requesting[ \t]+changes))\b"
)
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_EN_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_EN_META_EXEMPT_WE_SYSTEM_VERB_RE = re.compile(
    r"^we(?:[ \t]+(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?(?:(?:will|must)[ \t]+)?(?:reject|block)"
    r"|(?:[ \t]+are|['’]re)[ \t]+(?:(?:still|currently)[ \t]+)?(?:rejecting|blocking))$",
    re.IGNORECASE,
)
_EN_META_EXEMPT_WE_STALE_APPROVE_RE = re.compile(r"^we[ \t]+cannot[ \t]+approve$", re.IGNORECASE)
_EN_META_SAFE_STALE_SHA_RE = re.compile(r"[ \t]+stale[ \t]+(?:head[ \t]+)?shas?\b", re.IGNORECASE)
_EN_META_SAFE_TECH_OBJECT_RE = re.compile(
    r"[ \t]+(?:"
    r"stale[ \t]+(?:head[ \t]+)?shas?\b"
    r"|(?:invalid|malformed|bad|unauthenticated|unsigned|corrupt(?:ed)?)[ \t]+"
    r"(?:inputs?|payloads?|requests?|tokens?|signatures?|artifacts?|shas?|headers?|fields?|blocks?)\b"
    r")",
    re.IGNORECASE,
)
_EN_META_REPORTING_VERB_RE = re.compile(
    r"(?:^|\b)(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated|showed|demonstrated|proves?|shows?|verifies|confirms)\b",
    re.IGNORECASE,
)
_EN_META_THAT_COND_RE = re.compile(r"\bthat[ \t]+(?:if|when|whenever)\b", re.IGNORECASE)
_EN_META_LABEL_LEAD_RE = re.compile(r"^(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated)\b", re.IGNORECASE)
_EN_COORDINATE_CONJ_RE = re.compile(r"\b(?:and|but|so|yet|however|therefore|nonetheless|nevertheless)\b|[()（）/、]", re.IGNORECASE)
_EN_FIRST_PERSON_COND_SUFFIX_RE = re.compile(r"\b(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_EVEN_CONCESSIVE_SUFFIX_RE = re.compile(r"\beven[ \t]+(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"\b(?:for[ \t]+example|hypothetical|simulated)\b", re.IGNORECASE)
_EN_PRECEDING_CONDITIONAL_RE = re.compile(
    r"^(?:(?:(?:checked|verified|confirmed|noted|observed|ensured|assuming)[ \t]+)?(?:that[ \t]+)?)"
    r"(?:if|when|whenever)\b",
    re.IGNORECASE,
)
_ZH_PRECEDING_CONDITIONAL_RE = re.compile(r"^(?:如果|假如|倘若|若|要是)")
_EN_FP_SOFT_DENY_RE = re.compile(r"\b(?:approv(?:e|ing)|merge)\b$", re.IGNORECASE)
_EN_TRAILING_CONDITIONAL_RE = re.compile(
    r"[ \t]+(?:(?:this|the|that|it|pr(?:[ \t]*#?\d+)?|pull[ \t]+request(?:[ \t]*#?\d+)?|release|change|patch|commit|merge)[ \t]+){0,3}"
    r"(?:if|when|whenever|unless)\b",
    re.IGNORECASE,
)
_EN_MULTILINE_DENY_CORE_RE = (
    rf"(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t]*\n[ \t]*approve"
    rf"|{_EN_MODAL_AUX_RE}[ \t]*\n[ \t]*not[ \t\n]+approve"
    r"|unable[ \t]*\n[ \t]*to[ \t\n]+approve"
    r"|not[ \t]*\n[ \t]*approved"
    r"|changes[ \t]*\n[ \t]*requested"
    r"|request[ \t]*\n[ \t]*changes"
    r"|do[ \t\n]+not[ \t]*\n[ \t]*merge"
    r"|do[ \t]*\n[ \t]*not[ \t\n]+merge)"
)
_MULTILINE_VERDICT_LABEL_CORE_RE = (
    rf"(?:(?:\b(?:final[ \t_\-*`~]+verdict|verdict|decision|conclusion|outcome|recommendation)|最终裁决|裁决|结论)"
    rf"[ \t]*[:：][ \t]*\n[ \t]*(?:{_CONFLICT_TOKENS_PAT}\b|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_LABEL_REJECT_TOKENS_RE}))"
    rf"|(?:\bstatus|状态)[ \t]*[:：][ \t]*\n[ \t]*(?:{_CONFLICT_TOKENS_PAT}\b|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE})))"
)
_ZH_MULTILINE_PREFIX_RE = (
    rf"(?:(?:owner[ \t]+[a-k]|本[ \t]*owner|{_ZH_SUBJECT_PREFIX_RE})[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"|(?:最终裁决|裁决|结论|状态)[ \t]*[:：][ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"|{_ZH_LINE_LEAD_IN_RE})"
)
_EN_MULTILINE_LEAD_IN_RE = (
    r"(?:(?:after[ \t]+(?:careful[ \t]+|further[ \t]+)?review|sorry|unfortunately|regretfully|however|but|overall|note)[ \t]*,?[ \t]+)?"
)
_MULTILINE_DENY_PHRASE_RE = re.compile(
    rf"(?:^[ \t#>*+\-]*{_EN_MULTILINE_LEAD_IN_RE}(?:(?:i|we|owner[ \t]+[a-k])[ \t]+)?(?:{_EN_MULTILINE_DENY_CORE_RE}|no[ \t]*\n[ \t]*approve)\b{_EN_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*blocked[ \t]*\n[ \t]*(?:until|on|by|pending|due[ \t]+to)\b"
    rf"|^[ \t#>*+\-]*(?:\d+[.)][ \t]*)?(?:\[[ xX]\][ \t]*)?{_MULTILINE_VERDICT_LABEL_CORE_RE}"
    rf"|^[ \t#>*+\-]*{_ZH_MULTILINE_PREFIX_RE}不(?=[ \t]*\n|[ \t]*[批通][ \t]*\n)[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*{_ZH_MULTILINE_PREFIX_RE}不(?=[ \t]*\n|[ \t]*同[ \t]*\n|[ \t]*同[ \t]*意[ \t]*\n|[ \t]*同[ \t]*意[ \t]*[合批通放][ \t]*\n)[ \t\n]*同[ \t\n]*意[ \t\n]*(?:合[ \t\n]*并|合[ \t\n]*入|批[ \t\n]*准|通[ \t\n]*过|放[ \t\n]*行){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*{_ZH_MULTILINE_PREFIX_RE}暂(?=[ \t]*\n|[ \t]*不[ \t]*\n|[ \t]*不[ \t]*[批通同放合][ \t]*\n)[ \t\n]*不[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过|同[ \t\n]*意(?:[ \t\n]*(?:合[ \t\n]*并|合[ \t\n]*入|批[ \t\n]*准|通[ \t\n]*过|放[ \t\n]*行))?|放[ \t\n]*行|合[ \t\n]*入){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|不(?=[ \t]*\n|[ \t]*[予能][ \t]*\n|[ \t]*[予能][ \t]*[批通合][ \t]*\n)(?:[ \t\n]*[予能][ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过)|[ \t\n]*予[ \t\n]*合[ \t\n]*入)"
    rf"|无(?=[ \t]*\n|[ \t]*法[ \t]*\n|[ \t]*法[ \t]*[批通合同][ \t]*\n)[ \t\n]*法(?:[ \t\n]*批[ \t\n]*准|[ \t\n]*通[ \t\n]*过|[ \t\n]*合[ \t\n]*入|[ \t\n]*同[ \t\n]*意(?:[ \t\n]*(?:合[ \t\n]*[入并]|批[ \t\n]*准|通[ \t\n]*过|放[ \t\n]*行))?)"
    rf"|拒(?=[ \t]*\n|[ \t]*绝[ \t]*\n|[ \t]*绝[ \t]*[合批][ \t]*\n)[ \t\n]*绝(?:[ \t\n]*合[ \t\n]*[入并]|[ \t\n]*批[ \t\n]*准)"
    rf"|建(?=[ \t]*\n|[ \t]*议[ \t]*\n|[ \t]*议[ \t]*打[ \t]*\n)[ \t\n]*议[ \t\n]*打[ \t\n]*回"
    rf"|驳(?=[ \t]*\n|[ \t]*回[ \t]*\n|[ \t]*回[ \t]*发[ \t]*\n)[ \t\n]*回(?:[ \t\n]*发[ \t\n]*布)?)",
    re.IGNORECASE | re.MULTILINE,
)
_HTML_ATTR_MULTILINE_CONFLICT_RE = re.compile(
    rf"(?:{_MULTILINE_VERDICT_LABEL_CORE_RE}|\b{_EN_MULTILINE_DENY_CORE_RE}\b"
    r"|不(?=[ \t]*\n|[ \t]*[予能批通同][ \t]*\n|[ \t]*[予能][ \t]*[批通合][ \t]*\n|[ \t]*同[ \t]*意[ \t]*\n|[ \t]*同[ \t]*意[ \t]*[合批通放][ \t]*\n)"
    r"(?:[ \t\n]*[予能]?[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过)|[ \t\n]*予[ \t\n]*合[ \t\n]*入|[ \t\n]*同[ \t\n]*意[ \t\n]*(?:合[ \t\n]*并|合[ \t\n]*入|批[ \t\n]*准|通[ \t\n]*过|放[ \t\n]*行))"
    r"|暂(?=[ \t]*\n|[ \t]*不[ \t]*\n|[ \t]*不[ \t]*[批通同放合][ \t]*\n)[ \t\n]*不[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过|同[ \t\n]*意|放[ \t\n]*行|合[ \t\n]*入))",
    re.IGNORECASE,
)


def _has_html_attr_multiline_conflict(text: str) -> bool:
    """Scan quoted HTML attribute values in O(N) time for cross-line denial or verdict conflicts."""
    if "<" not in text or "=" not in text or "\n" not in text:
        return False
    n = len(text)
    pos = 0
    while pos < n:
        m = _ANY_HTML_TAG_START_RE.search(text, pos)
        if m is None:
            break
        i = m.end()
        while i < n:
            ch = text[i]
            if ch == ">":
                i += 1
                break
            if ch == "<":
                break
            if ch == "=":
                i += 1
                while i < n and text[i] in " \t\n":
                    i += 1
                if i < n and text[i] in ('"', "'"):
                    q = text[i]
                    val_start = i + 1
                    close_q = text.find(q, val_start)
                    val_end = n if close_q == -1 else close_q
                    val = text[val_start:val_end]
                    if "\n" in val and _HTML_ATTR_MULTILINE_CONFLICT_RE.search(val) is not None:
                        return True
                    i = n if close_q == -1 else close_q + 1
                    continue
                while i < n and text[i] not in " \t\r\n\x0c>":
                    i += 1
                continue
            i += 1
        pos = i
    return False
_EN_ADVERSATIVE_LEAD_RE = r"(?:(?:but|however|yet|though|still|unfortunately|regretfully|sorry)(?:[ \t]*,)?[ \t]+)?"
_EN_SUBJECT_REJECT_RE = re.compile(
    rf"^{_EN_ADVERSATIVE_LEAD_RE}(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))"
    r"\b[ \t]+"
    r"(?:is[ \t]+(?:not[ \t]+approved|rejected|blocked)"
    r"|(?:cannot|can['’]t|(?:must|should|will|shall|can|would|could)[ \t]+not|(?:mustn|shouldn|won|shan|wouldn|couldn)['’]t)[ \t]+be[ \t]+approved)\b",
    re.IGNORECASE,
)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_REJECT_BODY_RE = (
    rf"(?:(?<!自)(?:本人|我们|我)|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}"
    r"|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))"
)
_ZH_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_ZH_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_ZH_COORDINATE_CONJ_RE = re.compile(r"但是|但|不过|然而|因此|所以|故|[()（）/、]|\b(?:however|therefore|nonetheless|nevertheless)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"如果|倘若|假设|假如|例如|比如|举例|模拟")
_ZH_SUBJECT_REJECT_RE = re.compile(
    rf"^{_ZH_ADVERSATIVE_LEAD_RE}{_ZH_SUBJECT_PREFIX_RE}"
    rf"[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"(?:{_ZH_HARD_REJECT_TOKENS_RE}|{_ZH_SOFT_DENY_TOKENS_RE}"
    r"|未被批准|未获批准|被拒绝|被驳回"
    r"|(?:拒绝|驳回)(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])))",
    re.IGNORECASE,
)
_ZH_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:的条件|的场景|的情况|的规则|的机制|时|触发|机制|规则)")
_OWNER_SUBJECT_REJECT_RE = re.compile(
    rf"^owner[ \t]+[a-k]\b"
    rf"(?:[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|[ \t]+(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|refuses?[ \t]+to|declines?[ \t]+to"
    rf"|is[ \t]+unable[ \t]+to)[ \t]+approve|(?:rejects?|requests?[ \t]+changes))\b{_EN_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)
_EN_CONDITIONAL_BLOCK_RE = (
    r"(?:blocked[ \t]+(?:on|by|until|pending|due[ \t]+to)\b"
    r"|conditional(?:ly)?[ \t]+approv(?:e|ed|al)[ \t]+(?:pending|until|on|upon)\b)"
)
_LINE_EXPLICIT_REJECT_RE = re.compile(
    rf"^(?:{_EN_ADVERSATIVE_LEAD_RE}(?:(?:please[ \t]+)?(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b{_EN_EXPLICIT_REJECT_TAIL_RE}|{_EN_CONDITIONAL_BLOCK_RE})"
    rf"|{_ZH_LINE_LEAD_IN_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)
_LINE_HARD_EXPLICIT_REJECT_RE = re.compile(
    rf"^(?:{_REJECT_VERDICT_TOKENS_RE}\b{_EN_EXPLICIT_REJECT_TAIL_RE}"
    rf"|{_ZH_LINE_LEAD_IN_RE}(?:{_ZH_HARD_REJECT_TOKENS_RE}|驳[ \t]*回){_ZH_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)


def _has_en_meta_reporting_prefix(clause: str, sent_start: int, start: int, meta_verb_end: int) -> bool:
    """Check in O(1) amortized time whether clause[sent_start:start] ends in a meta-reporting clause."""
    trim_end = start
    while trim_end > sent_start and clause[trim_end - 1] in " \t":
        trim_end -= 1
    if trim_end <= sent_start or meta_verb_end < 0:
        return False
    last_ch = clause[trim_end - 1]
    if last_ch in (":", "："):
        return meta_verb_end <= trim_end - 1
    if trim_end - sent_start >= 4 and clause[trim_end - 4:trim_end].lower() == "that":
        that_start = trim_end - 4
        if that_start == sent_start or not (clause[that_start - 1].isalnum() or clause[that_start - 1] == "_"):
            return meta_verb_end <= that_start
    if last_ch == ",":
        prev_comma = clause.rfind(",", sent_start, trim_end - 1)
        cond_start = prev_comma + 1 if prev_comma != -1 else sent_start
        m_cond = _EN_META_THAT_COND_RE.search(clause, cond_start, trim_end - 1)
        if m_cond is not None:
            return meta_verb_end <= m_cond.start()
    return False


def _is_en_fp_meta_exempt(
    clause: str, sent_start: int, start: int, end: int, meta_verb_end: int, *, has_meta_prefix: bool = False
) -> bool:
    """Fail-closed narrow whitelist: never exempt 'I' or approval/veto/request-changes verbs."""
    if not (has_meta_prefix or _has_en_meta_reporting_prefix(clause, sent_start, start, meta_verb_end)):
        return False
    matched = clause[start:end]
    if _EN_META_EXEMPT_WE_SYSTEM_VERB_RE.match(matched) is not None:
        return _EN_META_SAFE_TECH_OBJECT_RE.match(clause, end) is not None
    if _EN_META_EXEMPT_WE_STALE_APPROVE_RE.match(matched) is not None:
        return _EN_META_SAFE_STALE_SHA_RE.match(clause, end) is not None
    return False


def _clause_has_subject_rejection(
    clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False
) -> bool:
    en_prev_end = 0
    en_has_exclude_kw = False
    en_sent_start = 0
    en_meta_verb_end = -1
    en_has_sep = "." in clause or "!" in clause or "?" in clause or ";" in clause or "\n" in clause
    for m_en in _EN_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        start, end = m_en.start(), m_en.end()
        delta = clause[en_prev_end:start]
        last_conj = None
        for mc in _EN_COORDINATE_CONJ_RE.finditer(delta):
            last_conj = mc
        if last_conj is not None:
            tail_prefix = delta[last_conj.end():]
            en_has_exclude_kw = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(tail_prefix) is not None
        else:
            tail_prefix = delta
            if not en_has_exclude_kw:
                en_has_exclude_kw = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        sep = -1
        if en_has_sep:
            sep = max(clause.rfind(ch, en_prev_end, start) for ch in ".!?;\n")
        if sep != -1:
            en_sent_start = sep + 1
            m_mv = _EN_META_REPORTING_VERB_RE.search(clause, en_sent_start, start)
            en_meta_verb_end = m_mv.end() if m_mv is not None else -1
        elif en_meta_verb_end == -1:
            m_mv = _EN_META_REPORTING_VERB_RE.search(clause, en_prev_end, start)
            if m_mv is not None:
                en_meta_verb_end = m_mv.end()
        en_prev_end = end
        if _is_en_fp_meta_exempt(clause, en_sent_start, start, end, en_meta_verb_end, has_meta_prefix=has_meta_prefix):
            continue
        if _EN_FP_SOFT_DENY_RE.search(clause[start:end]) is not None and (
            not allow_subj_reject or _EN_TRAILING_CONDITIONAL_RE.match(clause, end) is not None
        ):
            continue
        if start == 0:
            return True
        trimmed_tail = tail_prefix.rstrip(" \t")
        is_excluded = en_has_exclude_kw or (
            _EN_FIRST_PERSON_COND_SUFFIX_RE.search(trimmed_tail) is not None
            and _EN_EVEN_CONCESSIVE_SUFFIX_RE.search(trimmed_tail) is None
        )
        if not is_excluded:
            return True
    if _OWNER_SUBJECT_REJECT_RE.match(clause):
        return True
    zh_prev_end = 0
    zh_has_exclude = False
    for m_zh in _ZH_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        start, end = m_zh.start(), m_zh.end()
        delta = clause[zh_prev_end:start]
        last_zh_conj = None
        for mc in _ZH_COORDINATE_CONJ_RE.finditer(delta):
            last_zh_conj = mc
        if last_zh_conj is not None:
            zh_has_exclude = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta[last_zh_conj.end():]) is not None
        elif not zh_has_exclude:
            zh_has_exclude = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        zh_prev_end = end
        if not allow_subj_reject and _ZH_HARD_OR_EXPLICIT_REJECT_RE.search(clause[start:end]) is None:
            continue
        if start == 0 or not zh_has_exclude:
            return True
    if allow_subj_reject:
        m_en_subj = _EN_SUBJECT_REJECT_RE.match(clause)
        if m_en_subj is not None and _EN_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[m_en_subj.end():]) is None:
            return True
        m_zh_subj = _ZH_SUBJECT_REJECT_RE.match(clause)
        if m_zh_subj is not None and _ZH_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[m_zh_subj.end():]) is None:
            return True
    return False


def _segment_has_rejection_conflict(
    seg: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False
) -> bool:
    if len(seg) < 2:
        return False
    explicit_re = _LINE_EXPLICIT_REJECT_RE if allow_subj_reject else _LINE_HARD_EXPLICIT_REJECT_RE
    return bool(
        _LINE_LABEL_REJECT_RE.match(seg)
        or _LINE_BARE_STATUS_REJECT_RE.match(seg)
        or explicit_re.match(seg)
        or _clause_has_subject_rejection(
            seg, allow_subj_reject=allow_subj_reject, has_meta_prefix=has_meta_prefix
        )
    )


def _has_colon_pair_or_sub_conflict(
    clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False
) -> bool:
    parts = _COLON_SPLIT_RE.split(clause)
    for i in range(1, len(parts)):
        if not parts[i].strip(" \t"):
            continue
        val = _normalize_clause(parts[i])
        label = _normalize_clause(parts[i - 1])
        colon_meta = has_meta_prefix or bool(label and _EN_META_LABEL_LEAD_RE.match(label))
        if val and _segment_has_rejection_conflict(
            val, allow_subj_reject=allow_subj_reject, has_meta_prefix=colon_meta
        ):
            return True
        if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
            return True
    return False


def _preceding_comma_is_q_conditional(tokens: list[str], clause_idx: int) -> bool:
    if clause_idx < 2 or not _COMMA_SEP_RE.match(tokens[clause_idx - 1]):
        return False
    prev_clause = _normalize_clause(tokens[clause_idx - 2])
    return bool(
        prev_clause
        and (_EN_PRECEDING_CONDITIONAL_RE.match(prev_clause) or _ZH_PRECEDING_CONDITIONAL_RE.match(prev_clause))
    )


def _line_has_verdict_label_conflict(s: str) -> bool:
    if _LINE_LABEL_REJECT_RE.match(s) or _LINE_BARE_STATUS_REJECT_RE.match(s):
        return True
    for seg in _NON_COLON_CLAUSE_SPLIT_RE.split(s):
        clause = _normalize_clause(seg)
        if not clause or (":" not in clause and "：" not in clause):
            continue
        parts = _COLON_SPLIT_RE.split(clause)
        for i in range(1, len(parts)):
            val = _normalize_clause(parts[i])
            if not val:
                continue
            if _LINE_LABEL_REJECT_RE.match(val) or _LINE_BARE_STATUS_REJECT_RE.match(val):
                return True
            label = _normalize_clause(parts[i - 1])
            if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
                return True
    return False


def _line_has_backtick_verdict_conflict(plain_line: str) -> bool:
    """Detect backtick-formatted verdict lines while ignoring inline code literals in prose."""
    s_raw, _ = _strip_outside_line_prefix_with_meta(plain_line, strip_emphasis=False)
    if s_raw:
        bare = s_raw.rstrip(" \t.!?;。！？；")
        if len(bare) >= 2 and bare[0] == "`" and bare[-1] == "`":
            if not _unwrap_non_colon_backtick_spans(bare).strip():
                inner = _strip_markdown_emphasis(bare.replace("`", "")).strip(" \t")
                inner_s, _ = _strip_outside_line_prefix_with_meta(inner, strip_emphasis=False)
                if inner_s and _line_has_verdict_label_conflict(inner_s):
                    return True
    unwrapped = _unwrap_non_colon_backtick_spans(plain_line)
    if ":" not in unwrapped and "：" not in unwrapped:
        return False
    plain_bt = _strip_markdown_emphasis(unwrapped)
    if not _has_conflict_prefilter_hit(plain_bt):
        return False
    s_bt, _ = _strip_outside_line_prefix_with_meta(plain_bt, strip_emphasis=False)
    return bool(s_bt and _line_has_verdict_label_conflict(s_bt))


def _line_has_outside_rejection_conflict(line: str, *, already_stripped: bool = False) -> bool:
    """Evaluate a single authoritative outside-block line with anchored O(N) rules."""
    if not line:
        return False
    plain_line = line if already_stripped else _strip_markdown_emphasis(line)
    if "`" in plain_line and (":" in plain_line or "：" in plain_line):
        if _line_has_backtick_verdict_conflict(plain_line):
            return True
    lowered_line = _fast_lower_fold(plain_line)
    if not any(k in lowered_line for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER):
        return False
    if not any(k in lowered_line for k in _NEG_TRIGGER_KEYWORDS_LOWER):
        return False
    s, _ = _strip_outside_line_prefix_with_meta(plain_line, strip_emphasis=False)
    if not s:
        return False
    if _segment_has_rejection_conflict(s):
        return True
    tokens = _NON_COLON_CLAUSE_CAP_RE.split(s)
    for idx in range(0, len(tokens), 2):
        clause = _normalize_clause(tokens[idx])
        if not clause:
            continue
        en_cond = _preceding_comma_is_q_conditional(tokens, idx)
        allow_subj = not en_cond
        meta_prefix = en_cond and bool(_EN_META_LABEL_LEAD_RE.match(_normalize_clause(tokens[idx - 2])))
        if (idx > 0 or clause != s) and _segment_has_rejection_conflict(
            clause, allow_subj_reject=allow_subj, has_meta_prefix=meta_prefix
        ):
            return True
        if (":" in clause or "：" in clause) and _has_colon_pair_or_sub_conflict(
            clause, allow_subj_reject=allow_subj, has_meta_prefix=meta_prefix
        ):
            return True
    return False


def has_outside_body_rejection_conflict(outside_text: str) -> bool:
    """Linear-time line-by-line detector for rejection declarations outside an APPROVE block."""
    if not outside_text:
        return False
    attr_fn = None
    if "<" in outside_text:
        low_out = _fast_lower_fold(outside_text)
        if (
            any(k in low_out for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER)
            or "false" in low_out
            or "true" in low_out
            or "\\u" in low_out
            or "&" in outside_text
            or not outside_text.isascii()
        ):
            attr_fn = _html_attr_span_has_conflict
    for idx, norm in enumerate(
        _iter_html_normalized_variants(outside_text, include_spaced_unknown=True, attr_conflict_fn=attr_fn)
    ):
        if idx == 0 and "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=False):
            return True
        if (":" in norm or "：" in norm or "\\u" in norm) and ('"' in norm or "'" in norm or "\\u" in norm):
            json_src = _decode_json_unicode_escapes(norm) if "\\u" in norm else norm
            if _OWNER_JSON_CONFLICT_RE.search(json_src) is not None:
                return True
        if "\n" not in norm:
            if _line_has_outside_rejection_conflict(norm):
                return True
            continue
        prefilter_src = _strip_markdown_emphasis(norm) if _EMPHASIS_CHARS_RE.search(norm) is not None else norm
        has_bt_colon = "`" in prefilter_src and (":" in prefilter_src or "：" in prefilter_src)
        lowered_src = _fast_lower_fold(prefilter_src)
        has_kw = any(k in lowered_src for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER)
        if not has_kw and not has_bt_colon:
            continue
        has_neg = any(k in lowered_src for k in _NEG_TRIGGER_KEYWORDS_LOWER)
        if not has_neg and not has_bt_colon:
            continue
        if (
            has_kw
            and has_neg
            and any(k in lowered_src for k in _MULTILINE_HINT_KEYWORDS_LOWER)
            and (
                _MULTILINE_DENY_PHRASE_RE.search(prefilter_src) is not None
                or ("<" in prefilter_src and _has_html_attr_multiline_conflict(prefilter_src))
            )
        ):
            return True
        seen_lines: set[str] = set()
        for line in prefilter_src.splitlines():
            if not line or line in seen_lines:
                continue
            seen_lines.add(line)
            if _line_has_outside_rejection_conflict(line, already_stripped=True):
                return True
    return False


def _has_outside_backtick_verdict_line_conflict(outside_text: str) -> bool:
    """Detect anchored verdict/status lines wrapped in inline backticks (e.g. `` `Verdict`: `REJECT` ``)."""
    if not outside_text or "`" not in outside_text:
        return False
    seen: set[str] = set()
    for norm in _iter_html_normalized_variants(outside_text, include_spaced_unknown=True):
        for line in norm.splitlines():
            if not line or line in seen:
                continue
            seen.add(line)
            if "`" in line and (":" in line or "：" in line) and _line_has_backtick_verdict_conflict(_strip_markdown_emphasis(line)):
                return True
    return False
