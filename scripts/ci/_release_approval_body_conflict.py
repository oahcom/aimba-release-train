#!/usr/bin/env python3
"""Linear-time outside-body rejection conflict scanner and normalizer for owner approvals.

Extracted from `scripts/ci/_release_approval_verdict.py` to keep both modules
concise and well below maintainability line caps while preserving the full
re-export contract from `_release_approval_verdict.py`.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any

try:
    from scripts.ci.release_train_eleven_questions import (
        _LINE_BREAK_RE,
        _find_html_tag_end,
        strip_code_for_conflict_scan,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _LINE_BREAK_RE,
        _find_html_tag_end,
        strip_code_for_conflict_scan,
    )

_HWS = r"[^\S\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
_CONFLICT_TOKENS_PAT = (
    r"(?:REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE"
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
    rf"""["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']{_HWS}*:{_HWS}*["']{_CONFLICT_TOKENS_PAT}["']"""
    rf"""|["'](?:approved|lgtm|merge|passed)["']{_HWS}*:{_HWS}*(?:false\b|["']false["'])"""
    rf"""|["'](?:blocked|rejected)["']{_HWS}*:{_HWS}*(?:true\b|["']true["'])"""
    r")"
)
_OWNER_VERDICT_LINE_CONFLICT_RE = re.compile(_OWNER_VERDICT_LINE_PAT, re.IGNORECASE | re.MULTILINE)
_OWNER_JSON_CONFLICT_RE = re.compile(_OWNER_JSON_CONFLICT_PAT, re.IGNORECASE)
_OWNER_PHRASE_HINT_RE = re.compile(
    r"(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve"
    r"|accept_with_changes|changes_requested|request_changes|do_not_merge|不予批准|不能批准|不予通过|拒绝合入|驳回发布)",
    re.IGNORECASE,
)
_OWNER_BODY_CONFLICT_RAW_RE = re.compile(
    rf"(?:{_OWNER_VERDICT_LINE_PAT}"
    rf"|{_OWNER_JSON_CONFLICT_PAT}"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested|request_changes|do_not_merge)\b"
    r"|不予批准|不能批准|不予通过|拒绝合入|驳回发布)",
    re.IGNORECASE | re.MULTILINE,
)
_VERDICT_LINE_KEYWORDS_LOWER = (
    "reject", "accept_with_changes", "changes_requested", "request_changes", "do_not_merge",
    "nack", "hold", "block", "fail", "deny", "denied", "veto", "decline", "abort", "false",
)
_PHRASE_HINT_KEYWORDS_LOWER = ("approve", "changes", "do_not_merge", "不予", "不能批准", "拒绝合入", "驳回发布")
_RE_IGNORECASE_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})
_EXTRA_INVISIBLE_CHARS = frozenset("\u115f\u1160\u3164\uffa0")
_HTML_CELL_TAGS = frozenset({"td", "th"})
_HTML_BLOCK_TAGS = frozenset({
    "br", "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6",
    "tr", "table", "ul", "ol", "blockquote", "pre", "section", "article",
    "hr", "thead", "tbody", "tfoot", "dl", "dt", "dd", "header", "footer",
    "main", "nav", "aside", "figure", "figcaption",
})
_SAFE_HTML_INLINE_TAG_START_RE = re.compile(
    r"</?(b|strong|em|i|u|s|strike|del|ins|span|font|mark|small|big|sub|sup|kbd|samp|var|cite|q|abbr|a"
    r"|td|th"
    r"|br|wbr|p|div|li|h[1-6]|tr|table|ul|ol|blockquote|pre|section|article"
    r"|hr|thead|tbody|tfoot|dl|dt|dd|header|footer|main|nav|aside|figure|figcaption)(?=[\s/>])",
    re.IGNORECASE,
)
_ANY_HTML_TAG_START_RE = re.compile(r"</?([a-zA-Z][a-zA-Z0-9-]*)(?=[\s/>])")
_HTML_INLINE_TAGS = frozenset({
    "b", "strong", "em", "i", "u", "s", "strike", "del", "ins", "span", "font", "mark",
    "small", "big", "sub", "sup", "kbd", "samp", "var", "cite", "q", "abbr", "a", "wbr",
})
_KNOWN_HTML_TAGS = _HTML_INLINE_TAGS | _HTML_BLOCK_TAGS | _HTML_CELL_TAGS
_HOMOGLYPH_TRANS = str.maketrans({
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u0408": "J",
    "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0442": "t", "\u0443": "y", "\u0445": "x",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
    "\u017f": "s", "\u0130": "I", "\u0131": "i", "\u212a": "K",
    "\u0589": ":", "\u02d0": ":", "\u2236": ":", "\ufe55": ":",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
})


class _OwnerBodyConflictMatcher:
    def search(self, text: str) -> re.Match[str] | None:
        if not text:
            return None
        has_colon = ":" in text or "：" in text
        lowered = text.translate(_RE_IGNORECASE_FOLD).lower()
        if has_colon:
            if any(k in lowered for k in _VERDICT_LINE_KEYWORDS_LOWER):
                m = _OWNER_VERDICT_LINE_CONFLICT_RE.search(text)
                if m is not None:
                    return m
                m = _OWNER_JSON_CONFLICT_RE.search(text)
                if m is not None:
                    return m
        if not any(k in lowered for k in _PHRASE_HINT_KEYWORDS_LOWER):
            return None
        if _OWNER_PHRASE_HINT_RE.search(text) is None:
            return None
        return _OWNER_BODY_CONFLICT_RAW_RE.search(text)


_OWNER_BODY_CONFLICT_RE = _OwnerBodyConflictMatcher()


def _has_unknown_html_tag(text: str) -> bool:
    return "<" in text and any(m.group(1).lower() not in _KNOWN_HTML_TAGS for m in _ANY_HTML_TAG_START_RE.finditer(text))


def _strip_html_tags_core(
    text: str, *, block_replacement: str = "\n", strip_unknown: bool = False, unknown_replacement: str = ""
) -> tuple[str, bool, bool]:
    """Strip HTML tags using quote-aware O(N) scanning; return (text, saw_block, saw_unknown)."""
    tag_re = _ANY_HTML_TAG_START_RE if strip_unknown else _SAFE_HTML_INLINE_TAG_START_RE
    out: list[str] = []
    pos = last = 0
    next_gt = -2
    memo: list[Any] = [-2, -2, set(), -2]
    saw_block = False
    while True:
        m = tag_re.search(text, pos)
        if m is None:
            break
        tag_end, next_gt = _find_html_tag_end(text, m.end(), next_gt, memo=memo)
        if tag_end == -1:
            if next_gt == -1:
                break
            nl = text.find("\n", m.end(), next_gt)
            pos = nl + 1 if nl != -1 else m.end()
            continue
        out.append(text[last:m.start()])
        tag = m.group(1).lower()
        if tag in _HTML_BLOCK_TAGS:
            saw_block = True
            out.append(block_replacement)
        elif tag in _HTML_CELL_TAGS:
            out.append(" ")
        elif strip_unknown and tag not in _HTML_INLINE_TAGS and unknown_replacement:
            out.append(unknown_replacement)
        last = pos = tag_end + 1
    result = text if last == 0 else "".join((*out, text[last:]))
    return result, saw_block, (False if strip_unknown else _has_unknown_html_tag(result))


def _strip_safe_html_inline_tags(text: str, *, block_replacement: str = "\n", strip_unknown: bool = False, unknown_replacement: str = "") -> str:
    """Strip HTML tags using quote-aware O(N) scanning."""
    return _strip_html_tags_core(text, block_replacement=block_replacement, strip_unknown=strip_unknown, unknown_replacement=unknown_replacement)[0]


def _normalize_pre_html(text: str) -> str:
    """Normalize HTML entities, line breaks, NFKD + Mn/Me/Mc/Cf invisible chars, and homoglyphs."""
    if "&" in text:
        text = html.unescape(text)
    if text.isascii():
        return _LINE_BREAK_RE.sub("\n", text) if _ASCII_NON_LF_LB_RE.search(text) is not None else text
    norm = _LINE_BREAK_RE.sub("\n", text)
    return "".join(
        ch for ch in unicodedata.normalize("NFKD", norm)
        if ch not in _EXTRA_INVISIBLE_CHARS and unicodedata.category(ch) not in ("Mn", "Me", "Mc", "Cf")
    ).translate(_HOMOGLYPH_TRANS)


def _normalize_conflict_text(text: str) -> str:
    """Normalize line breaks, NFKD + Mn/Me/Mc/Cf invisible chars, homoglyphs, and safe inline HTML tags."""
    norm = _normalize_pre_html(text)
    return _strip_safe_html_inline_tags(norm) if "<" in norm else norm


def _has_unclosed_html_tag_conflict(norm: str, *, line_only: bool) -> bool:
    lowered = norm.translate(_RE_IGNORECASE_FOLD).lower()
    check_verdict = (":" in norm or "：" in norm) and any(k in lowered for k in _VERDICT_LINE_KEYWORDS_LOWER)
    check_phrase = not line_only and any(k in lowered for k in _PHRASE_HINT_KEYWORDS_LOWER)
    if not check_verdict and not check_phrase:
        return False
    for line in norm.splitlines():
        if "<" not in line:
            continue
        m = _SAFE_HTML_INLINE_TAG_START_RE.search(line)
        if m is not None and (
            (check_verdict and _UNANCHORED_VERDICT_CONFLICT_RE.search(line, m.end()) is not None)
            or (check_phrase and _OWNER_PHRASE_HINT_RE.search(line, m.end()) is not None)
        ):
            return True
    return False


def _has_owner_body_conflict(text: str, *, line_only: bool = False) -> bool:
    """Normalize all 11 Unicode line breaks to LF before checking authoritative conflict phrases."""
    if not text:
        return False
    norm = _normalize_conflict_text(text)
    pat = _OWNER_VERDICT_LINE_CONFLICT_RE if line_only else _OWNER_BODY_CONFLICT_RE
    if pat.search(norm):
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
_EN_DENY_APPROVAL_PHRASES_RE = (
    r"(?:cannot|can['’]t|do[ \t]+not|don['’]t|did[ \t]+not|didn['’]t|unable[ \t]+to)[ \t]+approve|not[ \t]+approved"
)
_ZH_HARD_REJECT_TOKENS_RE = r"不予批准|不能批准|不予通过|拒绝合入|驳回发布"
_ZH_EXPLICIT_REJECT_TOKENS_RE = rf"{_ZH_HARD_REJECT_TOKENS_RE}|无法批准|无法通过|无法合入|拒绝批准|驳回"
_ZH_LABEL_REJECT_TOKENS_RE = rf"{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过|拒绝"
_ZH_ADVERB_NO_LEAD_WS_RE = r"(?:(?:目前|当前|暂时|明确|正式|坚决|决定|特此|无法|暂|仍|依然|实在)[ \t]*){0,2}"
_ZH_LINE_LEAD_IN_RE = (
    r"(?:(?:(?:本轮|本次|此次)(?:审查|复核|核查|评估|检查)?|(?:经过|经|通过)?(?:全面|仔细|详细)?(?:审查|复核|核查|评估|检查))[ \t]*)?"
    r"(?:(?:本人|我们|我)(?:认为|觉得|决定|表示|确认)?[ \t]*)?"
    r"(?:(?:因此|所以|故|因而|综上)[ \t]*)?"
    rf"{_ZH_ADVERB_NO_LEAD_WS_RE}"
)

_LEADING_MARKERS_RE = re.compile(r"[ \t#>+~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7-]+")
_ORDERED_LIST_PREFIX_RE = re.compile(r"(?:[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)")
_TASK_BOX_PREFIX_RE = re.compile(r"\[[ xX]\][ \t]*")
_QUESTION_PREFIX_RE = re.compile(r"Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+)", re.IGNORECASE)
_FAST_PREFIX_RUN_RE = re.compile(
    r"(?:[ \t#>+~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7-]+"
    r"|\[[ xX]\]|[\(\（]\d+[\)\）]|\d+[.)][ \t])+"
)
_FAST_Q_PREFIX_RUN_RE = re.compile(r"(?:Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+))+", re.IGNORECASE)
_ASCII_NON_LF_LB_RE = re.compile(r"[\r\x0b\x0c\x1c-\x1f]")
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_EMPHASIS_RUN_RE = re.compile(r"[_*~]+")
_NON_COLON_CLAUSE_SPLIT_RE = re.compile(r"[,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t])")
_NON_COLON_CLAUSE_CAP_RE = re.compile(r"([,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t]))")
_COMMA_SEP_RE = re.compile(r"^[,，]$")
_COLON_SPLIT_RE = re.compile(r"[:：]")
_BRACKET_PAIRS = (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’"))
_LEADING_BRACKETS = "(\uFF08[\u3010\"'“‘"
_TRAILING_BRACKETS = ")\uFF09]\u3011\"'”’"

_VERDICT_LABEL_RE = (
    r"(?:(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+)?"
    r"(?:verdict|decision|conclusion|outcome|recommendation)"
    r"|(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+status"
    r"|owner[ \t]+[a-k]"
    r"|最终裁决|最终结论|总体裁决|总体结论|整体裁决|整体结论|当前裁决|当前结论"
    r"|本人裁决|本人结论|审批裁决|审批结论|审批意见|审批决定|评审结论"
    r"|(?:最终|总体|整体|当前|审批|评审|门禁)状态|裁决|结论"
)
_QUOTE_OR_BRACKET_OPEN_RE = r"[\"'“‘(\（\[【]?[ \t]*"
_LABEL_REJECT_VALUE_RE = (
    rf"(?:(?:{_REJECT_STATUS_EXTENDED_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b"
    rf"|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_LABEL_REJECT_TOKENS_RE}))"
)
_BARE_STATUS_REJECT_VALUE_RE = (
    rf"(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b"
    rf"|(?:NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)\b"
    rf"(?=[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】(\（\[【\"'”’]))"
    rf"|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过))"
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
    r"(?:(?:cannot|can['’]t|will[ \t]+not|won['’]t|do[ \t]+not|don['’]t|did[ \t]+not|didn['’]t|must[ \t]+not"
    r"|refuse[ \t]+to|decline[ \t]+to|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?unable[ \t]+to)[ \t]+(?:explicitly[ \t]+)?approve"
    r"|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?not[ \t]+approving"
    r"|(?:(?:will|must|hereby|formally|explicitly)[ \t]+)?(?:reject|veto|block|request[ \t]+changes)"
    r"|(?:am|are)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:rejecting|vetoing|blocking|requesting[ \t]+changes))"
    r"|['’](?:m|re)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?"
    r"(?:unable[ \t]+to[ \t]+(?:explicitly[ \t]+)?approve|not[ \t]+approving|rejecting|vetoing|blocking|requesting[ \t]+changes))\b"
)
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_EN_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_EN_CANDIDATE_MODIFIER_RE = (
    r"(?:(?:current|candidate|proposed|pending|target|above|incoming|latest|upcoming|active|new|final)[ \t]+)"
)
_EN_CANDIDATE_NOUN_SG_RE = (
    r"(?:pr\b|pull[ \t]+request\b|release\b|change\b|patch\b|commit\b|merge\b|fix\b|diff\b|version\b|batch\b|candidate\b|submission\b|branch\b)"
)
_EN_CANDIDATE_NOUN_PL_RE = (
    r"(?:prs\b|pull[ \t]+requests\b|releases\b|changes\b|patches\b|commits\b|merges\b|fixes\b|diffs\b|versions\b|batches\b|candidates\b|submissions\b|branches\b)"
)
_EN_CANDIDATE_TARGET_RE = re.compile(
    r"[ \t]*(?:(?:merging|shipping|landing|releasing|accepting)[ \t]+)?"
    r"(?:"
    r"$|[.!?;,。！？；，:：—–-]"
    rf"|(?:(?:this|the|that)[ \t]+)?{_EN_CANDIDATE_MODIFIER_RE}?{_EN_CANDIDATE_NOUN_SG_RE}"
    rf"|(?:(?:any|all|either|neither)[ \t]+of[ \t]+)?(?:these|those)[ \t]+{_EN_CANDIDATE_MODIFIER_RE}?{_EN_CANDIDATE_NOUN_PL_RE}"
    r"|(?:any|all|either|neither)[ \t]+of[ \t]+(?:these|those)(?=$|[\s.,;:!?。！？；，:：—–\-\)\）\]】])"
    r"|(?:this|that|the[ \t]+(?:above|foregoing|same)|above|foregoing)(?=$|[\s.,;:!?。！？；，:：—–\-\)\）\]】])"
    r"|it\b|#\d+\b|as[- \t]+is\b|without\b|until\b|due[ \t]+to\b|because\b|now\b|yet\b"
    r"|for[ \t]+(?:this|the|these|those|now)\b"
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
_CONFLICT_LINE_PREFILTER_RE = re.compile(
    r"reject|accept_with_changes|changes_requested|request(?:ing|ed|s)?[ \t_-]+changes|do_not_merge|nack|hold|block|fail|deny|denied|declin|abort|approv|veto|批准|通过|合入|驳回|拒绝",
    re.IGNORECASE,
)
_EN_SUBJECT_REJECT_RE = re.compile(
    r"^(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))"
    r"\b[ \t]+"
    r"(?:is[ \t]+(?:not[ \t]+approved|rejected|blocked)"
    r"|(?:cannot|can['’]t|must[ \t]+not|should[ \t]+not|shouldn['’]t|will[ \t]+not|won['’]t)[ \t]+be[ \t]+approved)\b",
    re.IGNORECASE,
)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_REJECT_BODY_RE = (
    rf"(?:(?<!自)(?:本人|我们|我)|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过"
    r"|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))"
)
_ZH_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_ZH_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_ZH_COORDINATE_CONJ_RE = re.compile(r"但是|但|不过|然而|因此|所以|故|[()（）/、]|\b(?:however|therefore|nonetheless|nevertheless)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"如果|倘若|假设|假如|例如|比如|举例|模拟")
_ZH_SUBJECT_REJECT_RE = re.compile(
    r"^(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?|pull[ \t]+request(?:[ \t]*#?\d+)?|变更|提交|发布|拉取请求|版本|合入)"
    r"|(?:此次|本次)"
    r"|pr[ \t]*#?\d+|pull[ \t]+request[ \t]*#?\d+)"
    rf"[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    r"(?:不予批准|不能批准|不予通过|不能通过|无法批准|无法通过|无法合入|不批准|不通过"
    r"|未被批准|未获批准|拒绝合入|拒绝批准|驳回发布|被拒绝|被驳回"
    r"|(?:拒绝|驳回)(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])))",
    re.IGNORECASE,
)
_ZH_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:的条件|的场景|的情况|的规则|的机制|时|触发|机制|规则)")
_OWNER_SUBJECT_REJECT_RE = re.compile(
    rf"^owner[ \t]+[a-k]\b"
    rf"(?:[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    r"|[ \t]+(?:(?:cannot|can['’]t|will[ \t]+not|won['’]t|do[ \t]+not|don['’]t|refuses?[ \t]+to|declines?[ \t]+to"
    rf"|is[ \t]+unable[ \t]+to)[ \t]+approve|(?:rejects?|requests?[ \t]+changes))\b{_EN_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)
_LINE_EXPLICIT_REJECT_RE = re.compile(
    rf"^(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b{_EN_EXPLICIT_REJECT_TAIL_RE}"
    rf"|{_ZH_LINE_LEAD_IN_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)


def _strip_markdown_emphasis(text: str) -> str:
    """Strip Markdown '*'/'_'/'~' emphasis markers in O(N) time while preserving ASCII snake_case."""
    if "*" not in text and "_" not in text and "~" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if "*" not in tok and "~" not in tok:
            start, end = match.span()
            if (
                start > 0
                and end < len(text)
                and text[start - 1].isascii()
                and text[start - 1].isalnum()
                and text[end].isascii()
                and text[end].isalnum()
            ):
                return tok
        return ""

    return _EMPHASIS_RUN_RE.sub(_repl, text)


def _strip_outer_brackets(text: str) -> str:
    """Strip balanced outer brackets and wrapped label prefixes in O(N) time."""
    s = text.strip(" \t")
    if not s or (s[0] not in _LEADING_BRACKETS and s[-1] not in _TRAILING_BRACKETS):
        return s
    wrapped_unwraps = 0
    while s:
        prev = s
        lo, hi = 0, len(s)
        while hi - lo >= 2 and (s[lo], s[hi - 1]) in _BRACKET_PAIRS:
            lo += 1
            hi -= 1
            while lo < hi and s[lo] in " \t":
                lo += 1
            while lo < hi and s[hi - 1] in " \t":
                hi -= 1
        if lo > 0 or hi < len(s):
            s = s[lo:hi]
            continue
        if wrapped_unwraps < 4:
            m_wrapped = _WRAPPED_LABEL_PREFIX_RE.match(s)
            if m_wrapped is not None:
                wrapped_unwraps += 1
                s = f"{m_wrapped.group(1)}{m_wrapped.group(2)}{s[m_wrapped.end():]}".strip(" \t")
                continue
        if s == prev:
            break
    return s


def _strip_outside_line_prefix(line: str) -> str:
    """Deterministically strip emphasis, markdown/list/task/question markers, and outer brackets in O(N) time."""
    s, _ = _strip_outside_line_prefix_with_meta(line)
    return s


def _strip_outside_line_prefix_with_meta(line: str, *, strip_emphasis: bool = True) -> tuple[str, bool]:
    s = _strip_markdown_emphasis(line) if strip_emphasis else line
    pos = 0
    end = len(s)
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    has_q_prefix = False
    wrapped_unwraps = 0
    while pos < end:
        prev_pos, prev_end = pos, end
        m_fast = _FAST_PREFIX_RUN_RE.match(s, pos, end)
        if m_fast is not None:
            pos = m_fast.end()
        if pos >= end:
            break
        m_q = _FAST_Q_PREFIX_RUN_RE.match(s, pos, end)
        if m_q is not None:
            has_q_prefix = True
            pos = m_q.end()
            continue
        while end - pos >= 2 and (s[pos], s[end - 1]) in _BRACKET_PAIRS:
            pos += 1
            end -= 1
            while pos < end and s[pos] in " \t":
                pos += 1
            while end > pos and s[end - 1] in " \t":
                end -= 1
        if pos != prev_pos or end != prev_end:
            continue
        if wrapped_unwraps < 4 and s[pos] in _LEADING_BRACKETS:
            m_wrapped = _WRAPPED_LABEL_PREFIX_RE.match(s, pos, end)
            if m_wrapped is not None:
                wrapped_unwraps += 1
                s = f"{m_wrapped.group(1)}{m_wrapped.group(2)}{s[m_wrapped.end():end]}".strip(" \t")
                pos = 0
                end = len(s)
                continue
        break
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    return s[pos:end], has_q_prefix


def _normalize_clause(seg: str) -> str:
    """Normalize a split clause by trimming list/bracket wrappers in O(N) time."""
    s = _strip_outer_brackets(seg.lstrip(" \t#>-+"))
    if s and s[0] in _LEADING_BRACKETS:
        s = s.lstrip(_LEADING_BRACKETS + " \t")
    if s and s[-1] in _TRAILING_BRACKETS:
        s = s.rstrip(_TRAILING_BRACKETS + " \t")
    return _strip_outer_brackets(s)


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
    if _EN_CANDIDATE_TARGET_RE.match(clause, end) is not None:
        return False
    return has_meta_prefix or _has_en_meta_reporting_prefix(clause, sent_start, start, meta_verb_end)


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
    return bool(
        _LINE_LABEL_REJECT_RE.match(seg)
        or _LINE_BARE_STATUS_REJECT_RE.match(seg)
        or _LINE_EXPLICIT_REJECT_RE.match(seg)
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
    return bool(prev_clause and _EN_PRECEDING_CONDITIONAL_RE.match(prev_clause))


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


def _unwrap_non_colon_backtick_spans(line: str) -> str:
    """Replace colon-bearing inline code spans with space; unwrap other backticks in O(N) time."""
    n = len(line)
    runs: list[tuple[int, int]] = []
    i = 0
    while i < n:
        if line[i] == "`":
            j = i + 1
            while j < n and line[j] == "`":
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    if not runs:
        return line
    by_len: dict[int, list[int]] = {}
    for idx, (_, length) in enumerate(runs):
        by_len.setdefault(length, []).append(idx)
    cursors: dict[int, int] = {length: 0 for length in by_len}
    out: list[str] = []
    pos = 0
    r_idx = 0
    num_runs = len(runs)
    while r_idx < num_runs:
        start, length = runs[r_idx]
        if start < pos:
            r_idx += 1
            continue
        out.append(line[pos:start])
        indices = by_len[length]
        cur = cursors[length]
        while cur < len(indices) and indices[cur] <= r_idx:
            cur += 1
        cursors[length] = cur
        if cur < len(indices):
            close_idx = indices[cur]
            close_start, close_len = runs[close_idx]
            inner = line[start + length:close_start]
            stripped_inner = inner.strip()
            after = close_start + close_len
            mid_word = (start > 0 and line[start - 1].isalnum()) or (after < n and line[after].isalnum())
            if not mid_word and len(stripped_inner) >= 3 and (":" in stripped_inner[1:-1] or "：" in stripped_inner[1:-1]):
                out.append(" ")
            else:
                out.append(inner.replace("`", ""))
            pos = after
            r_idx = close_idx + 1
        else:
            pos = start + length
            r_idx += 1
    if pos < n:
        out.append(line[pos:])
    return "".join(out)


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
    if _CONFLICT_LINE_PREFILTER_RE.search(plain_bt) is None:
        return False
    s_bt, _ = _strip_outside_line_prefix_with_meta(plain_bt, strip_emphasis=False)
    return bool(s_bt and _line_has_verdict_label_conflict(s_bt))


def _line_has_outside_rejection_conflict(line: str) -> bool:
    """Evaluate a single authoritative outside-block line with anchored O(N) rules."""
    if not line:
        return False
    plain_line = _strip_markdown_emphasis(line)
    if "`" in plain_line and (":" in plain_line or "：" in plain_line):
        if _line_has_backtick_verdict_conflict(plain_line):
            return True
    if _CONFLICT_LINE_PREFILTER_RE.search(plain_line) is None:
        return False
    s, has_q_prefix = _strip_outside_line_prefix_with_meta(plain_line, strip_emphasis=False)
    if not s:
        return False
    if _segment_has_rejection_conflict(s):
        return True
    tokens = _NON_COLON_CLAUSE_CAP_RE.split(s) if has_q_prefix else _NON_COLON_CLAUSE_SPLIT_RE.split(s)
    step = 2 if has_q_prefix else 1
    for idx in range(0, len(tokens), step):
        clause = _normalize_clause(tokens[idx])
        if not clause:
            continue
        q_cond = has_q_prefix and _preceding_comma_is_q_conditional(tokens, idx)
        allow_subj = not q_cond
        meta_prefix = q_cond and bool(_EN_META_LABEL_LEAD_RE.match(_normalize_clause(tokens[idx - 2])))
        if (idx > 0 or clause != s) and _segment_has_rejection_conflict(
            clause, allow_subj_reject=allow_subj, has_meta_prefix=meta_prefix
        ):
            return True
        if (":" in clause or "：" in clause) and _has_colon_pair_or_sub_conflict(
            clause, allow_subj_reject=allow_subj, has_meta_prefix=meta_prefix
        ):
            return True
    return False


def _iter_html_normalized_variants(text: str, *, include_spaced_unknown: bool = False):
    norm_pre = _normalize_pre_html(text)
    if "<" not in norm_pre:
        yield norm_pre
        return
    norm, saw_block, saw_unknown = _strip_html_tags_core(norm_pre)
    yield norm
    if saw_block or saw_unknown:
        norm_inline = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True)
        if norm_inline != norm:
            yield norm_inline
        if include_spaced_unknown and saw_unknown:
            norm_spaced = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True, unknown_replacement=" ")
            if norm_spaced != norm_inline and norm_spaced != norm:
                yield norm_spaced


def has_outside_body_rejection_conflict(outside_text: str) -> bool:
    """Linear-time line-by-line detector for rejection declarations outside an APPROVE block."""
    if not outside_text:
        return False
    for idx, norm in enumerate(_iter_html_normalized_variants(outside_text, include_spaced_unknown=True)):
        if idx == 0 and "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=False):
            return True
        if (":" in norm or "：" in norm) and _OWNER_JSON_CONFLICT_RE.search(norm) is not None:
            return True
        if (
            ("*" in norm or "_" in norm or "~" in norm or "`" in norm or _CONFLICT_LINE_PREFILTER_RE.search(norm) is not None)
            and any(line and _line_has_outside_rejection_conflict(line) for line in norm.splitlines())
        ):
            return True
    return False


def _has_outside_backtick_verdict_line_conflict(outside_text: str) -> bool:
    """Detect anchored verdict/status lines wrapped in inline backticks (e.g. `` `Verdict`: `REJECT` ``)."""
    if not outside_text or "`" not in outside_text:
        return False
    return any(
        "`" in line and (":" in line or "：" in line) and _line_has_backtick_verdict_conflict(_strip_markdown_emphasis(line))
        for norm in _iter_html_normalized_variants(outside_text)
        for line in norm.splitlines()
    )
