#!/usr/bin/env python3
"""Linear-time outside-body rejection conflict scanner for owner approvals.

Extracted from `scripts/ci/_release_approval_verdict.py` to keep both modules
well below maintainability line caps while preserving the full re-export
contract from `_release_approval_verdict.py`.
"""

from __future__ import annotations

import re

_REJECT_VERDICT_TOKENS_RE = (
    r"REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE"
    r"|NACK|HOLD|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?"
)
_REJECT_STATUS_EXTENDED_TOKENS_RE = rf"{_REJECT_VERDICT_TOKENS_RE}|BLOCK(?:ED)?|FAIL(?:ED)?"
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

_LEADING_MARKERS_RE = re.compile(r"[ \t#>\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7+-]+")
_ORDERED_LIST_PREFIX_RE = re.compile(r"(?:[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)")
_TASK_BOX_PREFIX_RE = re.compile(r"\[[ xX]\][ \t]*")
_QUESTION_PREFIX_RE = re.compile(r"Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+)", re.IGNORECASE)
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_EMPHASIS_RUN_RE = re.compile(r"[_*~`]+")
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
    rf"|(?:BLOCK(?:ED)?|FAIL(?:ED)?)\b(?=[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】(\（\[【\"'”’]))"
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
_EN_FIRST_PERSON_REJECT_RE = re.compile(rf"^{_EN_FIRST_PERSON_REJECT_BODY_RE}", re.IGNORECASE)
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_EN_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_EN_FIRST_PERSON_META_GUARD_RE = re.compile(
    r"^[ \t]+(?:stale[ \t]+(?:head[ \t]+)?shas?\b|invalid[ \t]+inputs?\b)",
    re.IGNORECASE,
)
_EN_COORDINATE_CONJ_RE = re.compile(r"\b(?:and|but|so|yet)\b", re.IGNORECASE)
_EN_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(
    r"\b(?:if|when|whenever|whether|suppose|assuming|for[ \t]+example|hypothetical|simulated)\b",
    re.IGNORECASE,
)
_EN_PRECEDING_CONDITIONAL_RE = re.compile(
    r"^(?:(?:(?:checked|verified|confirmed|noted|observed|ensured|assuming)[ \t]+)?(?:that[ \t]+)?)"
    r"(?:if|when|whenever)\b",
    re.IGNORECASE,
)
_CONFLICT_LINE_PREFILTER_RE = re.compile(
    r"reject|accept_with_changes|changes_requested|do_not_merge|request(?:ing|ed|s)?[ \t_-]+changes|nack|hold|block|fail|den(?:y|ied)|declined?|abort(?:ed)?|approv|veto|批准|通过|合入|驳回|拒绝",
    re.IGNORECASE,
)
_UNCLOSED_HTML_TAG_LINE_RE = re.compile(r"^[ \t]*<[a-zA-Z][a-zA-Z0-9-]*\b[^>]*$")
_UNCLOSED_HTML_REJECT_SEARCH_RE = re.compile(
    rf"(?:\b(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b|{_ZH_EXPLICIT_REJECT_TOKENS_RE})",
    re.IGNORECASE,
)
_EN_SUBJECT_REJECT_RE = re.compile(
    r"^(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))"
    r"\b[ \t]+"
    r"(?:is[ \t]+(?:not[ \t]+approved|rejected|blocked)"
    r"|(?:cannot|can['’]t|must[ \t]+not|should[ \t]+not|shouldn['’]t|will[ \t]+not|won['’]t)[ \t]+be[ \t]+approved)\b",
    re.IGNORECASE,
)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(
    r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b",
    re.IGNORECASE,
)
_ZH_FIRST_PERSON_REJECT_BODY_RE = (
    rf"(?:(?<!自)(?:本人|我们|我)|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过"
    r"|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))"
)
_ZH_FIRST_PERSON_REJECT_RE = re.compile(rf"^{_ZH_FIRST_PERSON_REJECT_BODY_RE}", re.IGNORECASE)
_ZH_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_ZH_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_ZH_COORDINATE_CONJ_RE = re.compile(r"但是|但|不过|然而|因此|所以|故")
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
_ZH_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(
    r"^[ \t]*(?:的条件|的场景|的情况|的规则|的机制|时|触发|机制|规则)"
)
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

_OWNER_BODY_CONFLICT_RE = re.compile(
    rf"(?:^[ \t#>*_-]*(?:final[ \t_-]+verdict|verdict|decision|status|conclusion|最终裁决|裁决|结论)[*_ \t]*[:：][*_ \t]*(?:{_REJECT_STATUS_EXTENDED_TOKENS_RE})\b"
    rf"|\b(?:{_EN_DENY_APPROVAL_PHRASES_RE}|accept_with_changes|changes_requested|request_changes)\b"
    rf"|{_ZH_HARD_REJECT_TOKENS_RE})",
    re.IGNORECASE | re.MULTILINE,
)


def _strip_markdown_emphasis(text: str) -> str:
    """Strip Markdown '*'/'_' emphasis markers in O(N) time while preserving ASCII snake_case."""
    if "*" not in text and "_" not in text and "~" not in text and "`" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if "*" not in tok and "~" not in tok and "`" not in tok:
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
        m_lead = _LEADING_MARKERS_RE.match(s, pos, end)
        if m_lead is not None:
            pos = m_lead.end()
        if pos >= end:
            break
        m_task = _TASK_BOX_PREFIX_RE.match(s, pos, end)
        if m_task is not None:
            pos = m_task.end()
            continue
        m_ord = _ORDERED_LIST_PREFIX_RE.match(s, pos, end)
        if m_ord is not None:
            pos = m_ord.end()
            continue
        m_q = _QUESTION_PREFIX_RE.match(s, pos, end)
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


def _clause_has_subject_rejection(clause: str, *, allow_subj_reject: bool = True) -> bool:
    m_en_fp = _EN_FIRST_PERSON_REJECT_RE.match(clause)
    if m_en_fp is not None and _EN_FIRST_PERSON_META_GUARD_RE.match(clause[m_en_fp.end():]) is None:
        return True
    if m_en_fp is None:
        m_en_fp_search = _EN_FIRST_PERSON_REJECT_SEARCH_RE.search(clause)
        if (
            m_en_fp_search is not None
            and _EN_FIRST_PERSON_META_GUARD_RE.match(clause[m_en_fp_search.end():]) is None
        ):
            prefix = clause[:m_en_fp_search.start()]
            last_part = _EN_COORDINATE_CONJ_RE.split(prefix)[-1]
            if _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(last_part) is None:
                return True
    if _ZH_FIRST_PERSON_REJECT_RE.match(clause) or _OWNER_SUBJECT_REJECT_RE.match(clause):
        return True
    m_zh_fp_search = _ZH_FIRST_PERSON_REJECT_SEARCH_RE.search(clause)
    if m_zh_fp_search is not None:
        zh_prefix = clause[:m_zh_fp_search.start()]
        zh_last_part = _ZH_COORDINATE_CONJ_RE.split(zh_prefix)[-1]
        if _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(zh_last_part) is None:
            return True
    if allow_subj_reject:
        m_en_subj = _EN_SUBJECT_REJECT_RE.match(clause)
        if m_en_subj is not None and _EN_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[m_en_subj.end():]) is None:
            return True
        m_zh_subj = _ZH_SUBJECT_REJECT_RE.match(clause)
        if m_zh_subj is not None and _ZH_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[m_zh_subj.end():]) is None:
            return True
    return False


def _segment_has_rejection_conflict(seg: str, *, allow_subj_reject: bool = True) -> bool:
    if len(seg) < 2:
        return False
    return bool(
        _LINE_LABEL_REJECT_RE.match(seg)
        or _LINE_BARE_STATUS_REJECT_RE.match(seg)
        or _LINE_EXPLICIT_REJECT_RE.match(seg)
        or _clause_has_subject_rejection(seg, allow_subj_reject=allow_subj_reject)
    )


def _has_colon_pair_or_sub_conflict(clause: str, *, allow_subj_reject: bool = True) -> bool:
    parts = _COLON_SPLIT_RE.split(clause)
    for i in range(1, len(parts)):
        if not parts[i].strip(" \t"):
            continue
        val = _normalize_clause(parts[i])
        if val and _segment_has_rejection_conflict(val, allow_subj_reject=allow_subj_reject):
            return True
        label = _normalize_clause(parts[i - 1])
        if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
            return True
    return False


def _preceding_comma_is_q_conditional(tokens: list[str], clause_idx: int) -> bool:
    if clause_idx < 2 or not _COMMA_SEP_RE.match(tokens[clause_idx - 1]):
        return False
    prev_clause = _normalize_clause(tokens[clause_idx - 2])
    return bool(prev_clause and _EN_PRECEDING_CONDITIONAL_RE.match(prev_clause))


def _line_has_outside_rejection_conflict(line: str) -> bool:
    """Evaluate a single authoritative outside-block line with anchored O(N) rules."""
    if not line:
        return False
    plain_line = _strip_markdown_emphasis(line)
    if _CONFLICT_LINE_PREFILTER_RE.search(plain_line) is None:
        return False
    if (
        _UNCLOSED_HTML_TAG_LINE_RE.match(plain_line) is not None
        and _UNCLOSED_HTML_REJECT_SEARCH_RE.search(plain_line) is not None
    ):
        return True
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
        allow_subj = not (has_q_prefix and _preceding_comma_is_q_conditional(tokens, idx))
        if (idx > 0 or clause != s) and _segment_has_rejection_conflict(clause, allow_subj_reject=allow_subj):
            return True
        if (":" in clause or "：" in clause) and _has_colon_pair_or_sub_conflict(clause, allow_subj_reject=allow_subj):
            return True
    return False


def has_outside_body_rejection_conflict(outside_text: str) -> bool:
    """Linear-time line-by-line detector for rejection declarations outside an APPROVE block."""
    if not outside_text:
        return False
    for line in outside_text.splitlines():
        if _line_has_outside_rejection_conflict(line):
            return True
    return False
