#!/usr/bin/env python3
"""HTML/Unicode normalization, backtick unwrapping, and rejection conflict scanner for owner_verdict."""
from __future__ import annotations

import html
import re
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_owner_verdict_conflict_scan", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._owner_verdict_conflict_scan", sys.modules[__name__])

from release_train_eleven_questions import (
    _LINE_BREAK_RE,
    _find_html_tag_end,
    strip_code_for_conflict_scan,
)

# --- HTML / Unicode Normalization & Backtick Unwrapping ---

_RE_IGNORECASE_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})
_EXTRA_INVISIBLE_CHARS = frozenset("\u115f\u1160\u2800\u3164\uffa0")
_ASCII_NON_LF_LB_RE = re.compile(r"[\r\x0b\x0c\x1c-\x1f]")
_HTML_CELL_TAGS = frozenset({"td", "th"})
_HTML_BLOCK_TAGS = frozenset({
    "br", "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table", "ul", "ol",
    "blockquote", "pre", "section", "article", "hr", "thead", "tbody", "tfoot", "dl", "dt", "dd",
    "header", "footer", "main", "nav", "aside", "figure", "figcaption",
})
_HTML_INLINE_TAGS = frozenset({
    "b", "strong", "em", "i", "u", "s", "strike", "del", "ins", "span", "font", "mark",
    "small", "big", "sub", "sup", "kbd", "samp", "var", "cite", "q", "abbr", "a", "wbr",
})
_KNOWN_HTML_TAGS = _HTML_INLINE_TAGS | _HTML_BLOCK_TAGS | _HTML_CELL_TAGS
_SAFE_HTML_INLINE_TAG_START_RE = re.compile(
    r"</?(b|strong|em|i|u|s|strike|del|ins|span|font|mark|small|big|sub|sup|kbd|samp|var|cite|q|abbr|a"
    r"|td|th|br|wbr|p|div|li|h[1-6]|tr|table|ul|ol|blockquote|pre|section|article"
    r"|hr|thead|tbody|tfoot|dl|dt|dd|header|footer|main|nav|aside|figure|figcaption)(?=[\s/>])", re.IGNORECASE,
)
_ANY_HTML_TAG_START_RE = re.compile(r"</?([a-zA-Z][a-zA-Z0-9._-]*(?::[a-zA-Z_][a-zA-Z0-9._-]*)?)(?=[\s/>])")
_HOMOGLYPH_TRANS = str.maketrans({
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u0408": "J",
    "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0442": "t", "\u0443": "y", "\u0445": "x",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l", "\u0404": "E", "\u0454": "e", "\u0407": "I", "\u0457": "i",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u017f": "s", "\u0130": "I", "\u0131": "i", "\u212a": "K",
    "\u0589": ":", "\u02d0": ":", "\u2236": ":", "\ufe55": ":", "\ua789": ":",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'", "\u00ab": '"', "\u00bb": '"',
})
_FAST_PREFIX_RUN_RE = re.compile(r"(?:[ \t#>+~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7-]+|\[[ xX]\][ \t]*|[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)+")
_FAST_Q_PREFIX_RUN_RE = re.compile(r"(?:Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+))+", re.IGNORECASE)
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_EMPHASIS_RUN_RE = re.compile(r"[_*~]+")
_BRACKET_PAIRS = (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’"))
_LEADING_BRACKETS = "(\uFF08[\u3010\"'“‘"
_TRAILING_BRACKETS = ")\uFF09]\u3011\"'”’"
_TAIL_SEP_RE = re.compile(r"[:：,，;；.。!！?？—–\n]")
_VERDICT_LABEL_RE = (
    r"(?:(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+)?"
    r"(?:verdict|decision|conclusion|outcome|recommendation)"
    r"|(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+status"
    r"|owner[ \t]+[a-k]|最终裁决|最终结论|总体裁决|总体结论|整体裁决|整体结论|当前裁决|当前结论"
    r"|本人裁决|本人结论|审批裁决|审批结论|审批意见|审批决定|评审结论|(?:最终|总体|整体|当前|审批|评审|门禁)状态|裁决|结论"
)
_VERDICT_LABEL_OR_STATUS_RE = re.compile(rf"^(?:{_VERDICT_LABEL_RE}|status|状态)$", re.IGNORECASE)

def _has_unknown_html_tag(text: str) -> bool:
    return "<" in text and any(m.group(1).lower() not in _KNOWN_HTML_TAGS for m in _ANY_HTML_TAG_START_RE.finditer(text))

def _strip_html_tags_core(
    text: str, *, block_replacement: str = "\n", strip_unknown: bool = False,
    unknown_replacement: str = "", attr_conflict_fn: Callable[[str], bool] | None = None, check_unknown: bool = False,
) -> tuple[str, bool, bool]:
    tag_re = _ANY_HTML_TAG_START_RE if strip_unknown else _SAFE_HTML_INLINE_TAG_START_RE
    out: list[str] = []
    pos = last = 0
    next_gt = next_dq = next_sq = -2
    memo: list[Any] = [-2, -2, set(), -2, -2, -2]
    find, saw_block = text.find, False
    while (m := tag_re.search(text, pos)) is not None:
        m_end = m.end()
        if next_gt < m_end:
            next_gt = find(">", m_end)
            if next_gt == -1:
                break
        if next_dq != -1 and next_dq < m_end:
            next_dq = find('"', m_end)
        if next_sq != -1 and next_sq < m_end:
            next_sq = find("'", m_end)
        if (next_dq == -1 or next_dq >= next_gt) and (next_sq == -1 or next_sq >= next_gt):
            if memo[4] != -1 and memo[4] < m_end:
                memo[4] = find("\n", m_end)
            if memo[4] != -1 and memo[4] < next_gt:
                pos = memo[4] + 1
                continue
            if memo[3] != -1 and memo[3] < m_end:
                memo[3] = find("</", m_end)
            if memo[3] != -1 and memo[3] < next_gt:
                pos = m_end
                continue
            if memo[5] != -1 and memo[5] < m_end:
                memo[5] = find("<", m_end)
            if memo[5] != -1 and memo[5] < next_gt:
                pos = m_end
                continue
            tag_end = next_gt
        else:
            memo[0], memo[1] = next_dq, next_sq
            tag_end, next_gt = _find_html_tag_end(text, m_end, next_gt, memo=memo)
            next_dq, next_sq = memo[0], memo[1]
        if tag_end == -1:
            if next_gt == -1:
                break
            if memo[4] != -1 and memo[4] < m_end:
                memo[4] = find("\n", m_end)
            nl = memo[4] if memo[4] != -1 and memo[4] < next_gt else -1
            pos = nl + 1 if nl != -1 else m_end
            continue
        if attr_conflict_fn is not None and tag_end > m_end + 1 and attr_conflict_fn(text[m_end:tag_end]):
            pos = m_end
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
    return result, saw_block, (False if (strip_unknown or not check_unknown) else _has_unknown_html_tag(result))

def _strip_safe_html_inline_tags(
    text: str, *, block_replacement: str = "\n", strip_unknown: bool = False,
    unknown_replacement: str = "", attr_conflict_fn: Callable[[str], bool] | None = None,
) -> str:
    return _strip_html_tags_core(text, block_replacement=block_replacement, strip_unknown=strip_unknown, unknown_replacement=unknown_replacement, attr_conflict_fn=attr_conflict_fn)[0]

def _normalize_unicode_chars(text: str) -> str:
    if text.isascii():
        return text
    return "".join(ch for ch in unicodedata.normalize("NFKD", text) if ch not in _EXTRA_INVISIBLE_CHARS and unicodedata.category(ch) not in ("Mn", "Me", "Mc", "Cf")).translate(_HOMOGLYPH_TRANS)

def _normalize_pre_html(text: str) -> str:
    if "&" in text:
        text = html.unescape(text)
    if text.isascii():
        return _LINE_BREAK_RE.sub("\n", text) if _ASCII_NON_LF_LB_RE.search(text) is not None else text
    return _normalize_unicode_chars(_LINE_BREAK_RE.sub("\n", text))

def _iter_html_normalized_variants(text: str, *, include_spaced_unknown: bool = False, attr_conflict_fn: Callable[[str], bool] | None = None):
    norm_pre = _normalize_pre_html(text)
    if "<" not in norm_pre:
        yield norm_pre
        return
    norm, saw_block, saw_unknown = _strip_html_tags_core(norm_pre, attr_conflict_fn=attr_conflict_fn, check_unknown=True)
    yield norm
    if saw_block or saw_unknown:
        ni = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True, attr_conflict_fn=attr_conflict_fn)
        if ni != norm:
            yield ni
        if include_spaced_unknown and saw_unknown:
            ns = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True, unknown_replacement=" ", attr_conflict_fn=attr_conflict_fn)
            if ns != ni and ns != norm:
                yield ns

def _strip_markdown_emphasis(text: str) -> str:
    if "*" not in text and "_" not in text and "~" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if "*" not in tok and "~" not in tok:
            s, e = m.span()
            if s > 0 and e < len(text) and text[s - 1].isascii() and text[s - 1].isalnum() and text[e].isascii() and text[e].isalnum():
                return tok
        return ""

    return _EMPHASIS_RUN_RE.sub(_repl, text)

def _strip_outer_brackets(text: str) -> str:
    s = text.strip(" \t")
    if not s or (s[0] not in _LEADING_BRACKETS and s[-1] not in _TRAILING_BRACKETS):
        return s
    unwraps = 0
    while s:
        prev, lo, hi = s, 0, len(s)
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
        if unwraps < 4 and (mw := _WRAPPED_LABEL_PREFIX_RE.match(s)) is not None:
            unwraps += 1
            s = f"{mw.group(1)}{mw.group(2)}{s[mw.end():]}".strip(" \t")
            continue
        if s == prev:
            break
    return s

def _strip_outside_line_prefix_with_meta(line: str, *, strip_emphasis: bool = True) -> tuple[str, bool]:
    s = _strip_markdown_emphasis(line) if strip_emphasis else line
    pos, end = 0, len(s)
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    has_q, unwraps = False, 0
    while pos < end:
        pp, pe = pos, end
        if (mf := _FAST_PREFIX_RUN_RE.match(s, pos, end)) is not None:
            pos = mf.end()
        if pos >= end:
            break
        if (mq := _FAST_Q_PREFIX_RUN_RE.match(s, pos, end)) is not None:
            has_q, pos = True, mq.end()
            continue
        while end - pos >= 2 and (s[pos], s[end - 1]) in _BRACKET_PAIRS:
            pos += 1
            end -= 1
            while pos < end and s[pos] in " \t":
                pos += 1
            while end > pos and s[end - 1] in " \t":
                end -= 1
        if pos != pp or end != pe:
            continue
        if unwraps < 4 and s[pos] in _LEADING_BRACKETS and (mw := _WRAPPED_LABEL_PREFIX_RE.match(s, pos, end)) is not None:
            unwraps += 1
            s = f"{mw.group(1)}{mw.group(2)}{s[mw.end():end]}".strip(" \t")
            pos, end = 0, len(s)
            continue
        break
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    return s[pos:end], has_q

def _normalize_clause(seg: str) -> str:
    s = _strip_outer_brackets(seg.lstrip(" \t#>-+"))
    if s and s[0] in _LEADING_BRACKETS:
        s = s.lstrip(_LEADING_BRACKETS + " \t")
    if s and s[-1] in _TRAILING_BRACKETS:
        s = s.rstrip(_TRAILING_BRACKETS + " \t")
    return _strip_outer_brackets(s)

def _preceded_by_verdict_label_colon(out: list[str]) -> bool:
    chunks, rem = [], 96
    for part in reversed(out):
        if not part:
            continue
        if len(part) >= rem:
            chunks.append(part[-rem:])
            break
        chunks.append(part)
        rem -= len(part)
    tail = "".join(reversed(chunks)).rstrip(" \t\"'“‘(\uFF08[\u3010")
    if not tail or tail[-1] not in (":", "："):
        return False
    parts = _TAIL_SEP_RE.split(tail[:-1])
    label, _ = _strip_outside_line_prefix_with_meta(parts[-1] if parts else tail[:-1], strip_emphasis=True)
    label = _normalize_clause(label)
    return bool(label and _VERDICT_LABEL_OR_STATUS_RE.match(label) is not None)

def _unwrap_non_colon_backtick_spans(line: str) -> str:
    n, runs, i = len(line), [], 0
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
    for idx, (_, ln) in enumerate(runs):
        by_len.setdefault(ln, []).append(idx)
    cursors = {ln: 0 for ln in by_len}
    out: list[str] = []
    pos = r_idx = 0
    while r_idx < len(runs):
        st, ln = runs[r_idx]
        if st < pos:
            r_idx += 1
            continue
        out.append(line[pos:st])
        idxs, cur = by_len[ln], cursors[ln]
        while cur < len(idxs) and idxs[cur] <= r_idx:
            cur += 1
        cursors[ln] = cur
        if cur < len(idxs):
            c_idx = idxs[cur]
            c_st, c_ln = runs[c_idx]
            inner, after = line[st + ln:c_st], c_st + c_ln
            si = inner.strip()
            mid = (st > 0 and line[st - 1].isalnum()) or (after < n and line[after].isalnum())
            if not mid and len(si) >= 3 and (":" in si[1:-1] or "：" in si[1:-1]) and not _preceded_by_verdict_label_colon(out):
                out.append(" ")
            else:
                out.append(inner.replace("`", ""))
            pos, r_idx = after, c_idx + 1
        else:
            pos, r_idx = st + ln, r_idx + 1
    if pos < n:
        out.append(line[pos:])
    return "".join(out)

# --- Outside-Body & Summary Rejection Conflict Scanner ---

_HWS = r"[^\S\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
_CONFLICT_TOKENS_PAT = r"(?:REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)"
_OWNER_VERDICT_LINE_PAT = (
    rf"^(?>{_HWS}|[#>*_+\-`~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7])*"
    rf"(?:\d+[.)](?>{_HWS}|[*_`~])*)?(?:\[[ xX]\](?>{_HWS}|[*_`~])*)?"
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b"
)
_UNANCHORED_VERDICT_CONFLICT_RE = re.compile(
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b", re.IGNORECASE,
)
_OWNER_JSON_CONFLICT_PAT = (
    rf"""(?:["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']{_CONFLICT_TOKENS_PAT}["']"""
    r"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*(?:false\b|["']false["'])"""
    r"""|["'](?:blocked|rejected)["']\s*:\s*(?:true\b|["']true["']))"""
)
_UNCLOSED_TAG_JSON_CONFLICT_RE = re.compile(
    rf"""["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']?{_CONFLICT_TOKENS_PAT}\b"""
    r"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*["']?false\b"""
    r"""|["'](?:blocked|rejected)["']\s*:\s*["']?true\b""",
    re.IGNORECASE,
)
_OWNER_VERDICT_LINE_CONFLICT_RE = re.compile(_OWNER_VERDICT_LINE_PAT, re.IGNORECASE | re.MULTILINE)
_OWNER_JSON_CONFLICT_RE = re.compile(_OWNER_JSON_CONFLICT_PAT, re.IGNORECASE)
_OWNER_PHRASE_HINT_RE = re.compile(
    r"(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve"
    r"|accept_with_changes|changes[ \t\n_-]+requested|request(?:ing|ed|s)?[ \t\n_-]+changes|do[ \t\n_-]+not[ \t\n_-]+merge"
    r"|不\s*予\s*批\s*准|不\s*能\s*批\s*准|不\s*予\s*通\s*过|无\s*法\s*批\s*准|无\s*法\s*通\s*过|无\s*法\s*合\s*入"
    r"|拒\s*绝\s*合\s*入|拒\s*绝\s*批\s*准|驳\s*回\s*发\s*布|驳[ \t]+回)", re.IGNORECASE,
)
_OWNER_BODY_CONFLICT_RAW_RE = re.compile(
    rf"(?:{_OWNER_VERDICT_LINE_PAT}|{_OWNER_JSON_CONFLICT_PAT}"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested|request_changes|do_not_merge)\b"
    r"|不\s*予\s*批\s*准|不\s*能\s*批\s*准|不\s*予\s*通\s*过|无\s*法\s*批\s*准|无\s*法\s*通\s*过|无\s*法\s*合\s*入"
    r"|拒\s*绝\s*合\s*入|拒\s*绝\s*批\s*准|驳\s*回\s*发\s*布|驳[ \t]+回)", re.IGNORECASE | re.MULTILINE,
)
_VERDICT_LINE_KEYWORDS_LOWER = ("reject", "accept_with_changes", "changes_requested", "request_changes", "do_not_merge", "nack", "hold", "block", "fail", "deny", "denied", "veto", "decline", "abort", "false")
_PHRASE_HINT_KEYWORDS_LOWER = ("approve", "changes", "do_not_merge", "merge", "批", "通", "合", "驳", "拒")
_EMPHASIS_CHARS_RE = re.compile(r"[_*~]")
_JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_CONFLICT_PREFILTER_KEYWORDS_LOWER = ("reject", "changes", "do_not_merge", "merge", "nack", "hold", "block", "fail", "deny", "denied", "declin", "abort", "approv", "veto", "批", "通", "合", "驳", "拒", "暂")
_MULTILINE_HINT_KEYWORDS_LOWER = (":", "：", "approv", "changes", "merge", "批", "通", "合", "驳", "拒", "暂")
_REJECT_VERDICT_TOKENS_RE = r"REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE"
_REJECT_STATUS_EXTENDED_TOKENS_RE = rf"{_REJECT_VERDICT_TOKENS_RE}|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?"
_EN_MODAL_AUX_RE = r"(?:do|did|does|will|shall|can|would|should|could|must)"
_EN_MODAL_CONTR_RE = r"(?:don|didn|doesn|won|shan|wouldn|shouldn|couldn|mustn)['’]t"
_EN_DENY_APPROVAL_PHRASES_RE = rf"(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|unable[ \t]+to)[ \t]+approve|not[ \t]+approved"
_HTML_ATTR_DENY_PHRASE_RE = re.compile(
    rf"(?:\b(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t\n]+approve\b|不[ \t\n]*[予能]?[ \t\n]*批[ \t\n]*准)",
    re.IGNORECASE,
)
_ZH_HARD_REJECT_TOKENS_RE = r"不[ \t]*予[ \t]*批[ \t]*准|不[ \t]*能[ \t]*批[ \t]*准|不[ \t]*予[ \t]*通[ \t]*过|无[ \t]*法[ \t]*批[ \t]*准|无[ \t]*法[ \t]*通[ \t]*过|无[ \t]*法[ \t]*合[ \t]*入|拒[ \t]*绝[ \t]*合[ \t]*入|拒[ \t]*绝[ \t]*批[ \t]*准|驳[ \t]*回[ \t]*发[ \t]*布"
_ZH_SOFT_DENY_TOKENS_RE = r"暂[ \t]*不[ \t]*(?:批[ \t]*准|通[ \t]*过|同[ \t]*意|放[ \t]*行|合[ \t]*入)|不[ \t]*(?:批[ \t]*准|通[ \t]*过)"
_ZH_EXPLICIT_REJECT_TOKENS_RE = rf"{_ZH_HARD_REJECT_TOKENS_RE}|{_ZH_SOFT_DENY_TOKENS_RE}|驳[ \t]*回"
_ZH_LABEL_REJECT_TOKENS_RE = rf"{_ZH_EXPLICIT_REJECT_TOKENS_RE}|拒绝"
_ZH_ADVERB_NO_LEAD_WS_RE = r"(?:(?:目前|当前|暂时|明确|正式|坚决|决定|特此|无法|暂|仍|依然|实在)[ \t]*){0,2}"
_ZH_LINE_LEAD_IN_RE = rf"(?:(?:(?:本轮|本次|此次)(?:审查|复核|核查|评估|检查)?|(?:经过|经|通过)?(?:全面|仔细|详细)?(?:审查|复核|核查|评估|检查))后?[ \t]*)?(?:(?:本人|我们|我)(?:认为|觉得|决定|表示|确认)?[ \t]*)?(?:(?:因此|所以|故|因而|综上)[ \t]*)?{_ZH_ADVERB_NO_LEAD_WS_RE}"
_NON_COLON_CLAUSE_SPLIT_RE = re.compile(r"[,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t])")
_NON_COLON_CLAUSE_CAP_RE = re.compile(r"([,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t]))")
_COMMA_SEP_RE = re.compile(r"^[,，]$")
_COLON_SPLIT_RE = re.compile(r"[:：]")
_QUOTE_OR_BRACKET_OPEN_RE = r"[\"'“‘(\（\[【]?[ \t]*"
_LABEL_REJECT_VALUE_RE = rf"(?:(?:{_REJECT_STATUS_EXTENDED_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_LABEL_REJECT_TOKENS_RE}))"
_BARE_STATUS_REJECT_VALUE_RE = rf"(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b|(?:NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)\b(?=[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】(\（\[【\"'”’]))|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}))"
_LINE_LABEL_REJECT_RE = re.compile(rf"^(?:{_VERDICT_LABEL_RE})[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_LABEL_REJECT_VALUE_RE}", re.IGNORECASE)
_LINE_BARE_STATUS_REJECT_RE = re.compile(rf"^(?:status|状态)[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_BARE_STATUS_REJECT_VALUE_RE}", re.IGNORECASE)
_EN_EXPLICIT_REJECT_TAIL_RE = r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])|[ \t]+(?:(?:(?:on|of)[ \t]+)?(?:(?:(?:this|the)[ \t]+)?(?:pr\b|pull[ \t]+request\b|release\b|change\b|patch\b|commit\b|merge\b)|(?:these|those)[ \t]+(?:prs\b|pull[ \t]+requests\b|releases\b|changes\b|patches\b|commits\b|merges\b)|it\b|#\d+\b)|without\b|as[- \t]+is\b|now\b|yet\b|due[ \t]+to\b|because\b|for[ \t]+(?:this|the|these|those|now)\b))"
_ZH_EXPLICIT_REJECT_TAIL_RE = r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])|[ \t]*(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|发布|变更|合入|版本)?)|[ \t]+(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|#\d+\b))"
_EN_FP_ADVERB_RE = r"(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?"
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(
    rf"\b(?:I|We)(?:[ \t]+{_EN_FP_ADVERB_RE}(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}"
    r"|refuse[ \t]+to|decline[ \t]+to|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?unable[ \t]+to)[ \t]+(?:explicitly[ \t]+)?approve"
    r"|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?not[ \t]+approving|(?:(?:will|must|hereby|formally|explicitly)[ \t]+)?(?:reject|veto|block|request[ \t]+changes)"
    r"|(?:am|are)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:rejecting|vetoing|blocking|requesting[ \t]+changes))"
    r"|['’](?:m|re)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:unable[ \t]+to[ \t]+(?:explicitly[ \t]+)?approve|not[ \t]+approving|rejecting|vetoing|blocking|requesting[ \t]+changes))\b",
    re.IGNORECASE,
)
_EN_META_EXEMPT_WE_SYSTEM_VERB_RE = re.compile(r"^we(?:[ \t]+(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?(?:(?:will|must)[ \t]+)?(?:reject|block)|(?:[ \t]+are|['’]re)[ \t]+(?:(?:still|currently)[ \t]+)?(?:rejecting|blocking))$", re.IGNORECASE)
_EN_META_EXEMPT_WE_STALE_APPROVE_RE = re.compile(r"^we[ \t]+cannot[ \t]+approve$", re.IGNORECASE)
_EN_META_SAFE_STALE_SHA_RE = re.compile(r"[ \t]+stale[ \t]+(?:head[ \t]+)?shas?\b", re.IGNORECASE)
_EN_META_SAFE_TECH_OBJECT_RE = re.compile(r"[ \t]+(?:stale[ \t]+(?:head[ \t]+)?shas?\b|(?:invalid|malformed|bad|unauthenticated|unsigned|corrupt(?:ed)?)[ \t]+(?:inputs?|payloads?|requests?|tokens?|signatures?|artifacts?|shas?|headers?|fields?|blocks?)\b)", re.IGNORECASE)
_EN_META_REPORTING_VERB_RE = re.compile(r"(?:^|\b)(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated|showed|demonstrated|proves?|shows?|verifies|confirms)\b", re.IGNORECASE)
_EN_META_THAT_COND_RE = re.compile(r"\bthat[ \t]+(?:if|when|whenever)\b", re.IGNORECASE)
_EN_META_LABEL_LEAD_RE = re.compile(r"^(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated)\b", re.IGNORECASE)
_EN_COORDINATE_CONJ_RE = re.compile(r"\b(?:and|but|so|yet|however|therefore|nonetheless|nevertheless)\b|[()（）/、]", re.IGNORECASE)
_EN_FIRST_PERSON_COND_SUFFIX_RE = re.compile(r"\b(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_EVEN_CONCESSIVE_SUFFIX_RE = re.compile(r"\beven[ \t]+(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"\b(?:for[ \t]+example|hypothetical|simulated)\b", re.IGNORECASE)
_EN_PRECEDING_CONDITIONAL_RE = re.compile(r"^(?:(?:(?:checked|verified|confirmed|noted|observed|ensured|assuming)[ \t]+)?(?:that[ \t]+)?)(?:if|when|whenever)\b", re.IGNORECASE)
_EN_MULTILINE_DENY_CORE_RE = rf"(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t]*\n[ \t]*approve|{_EN_MODAL_AUX_RE}[ \t]*\n[ \t]*not[ \t\n]+approve|unable[ \t]*\n[ \t]*to[ \t\n]+approve|not[ \t]*\n[ \t]*approved|changes[ \t]*\n[ \t]*requested|request[ \t]*\n[ \t]*changes|do[ \t\n]+not[ \t]*\n[ \t]*merge|do[ \t]*\n[ \t]*not[ \t\n]+merge)"
_MULTILINE_VERDICT_LABEL_CORE_RE = rf"(?:\b(?:final[ \t_\-*`~]+verdict|verdict|decision|status|conclusion|outcome|recommendation)|最终裁决|裁决|结论)[ \t]*[:：][ \t]*\n[ \t]*{_CONFLICT_TOKENS_PAT}\b"
_MULTILINE_DENY_PHRASE_RE = re.compile(
    rf"(?:^[ \t#>*+\-]*(?:(?:i|we|owner[ \t]+[a-k])[ \t]+)?(?:{_EN_MULTILINE_DENY_CORE_RE}|no[ \t]*\n[ \t]*approve)\b{_EN_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*(?:\d+[.)][ \t]*)?(?:\[[ xX]\][ \t]*)?{_MULTILINE_VERDICT_LABEL_CORE_RE}"
    rf"|^[ \t#>*+\-]*(?:(?:owner[ \t]+[a-k]|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}|{_ZH_LINE_LEAD_IN_RE})不(?=[ \t]*\n|[ \t]*[批通][ \t]*\n)[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*(?:(?:owner[ \t]+[a-k]|本[ \t]*owner)[ \t]*|{_ZH_LINE_LEAD_IN_RE})暂(?=[ \t]*\n|[ \t]*不[ \t]*\n|[ \t]*不[ \t]*[批通同放合][ \t]*\n)[ \t\n]*不[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过|同[ \t\n]*意|放[ \t\n]*行|合[ \t\n]*入){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|不(?=[ \t]*\n|[ \t]*[予能][ \t]*\n|[ \t]*[予能][ \t]*[批通][ \t]*\n)(?:[ \t\n]*予[ \t\n]*批[ \t\n]*准|[ \t\n]*能[ \t\n]*批[ \t\n]*准|[ \t\n]*予[ \t\n]*通[ \t\n]*过)"
    rf"|无(?=[ \t]*\n|[ \t]*法[ \t]*\n|[ \t]*法[ \t]*[批通合][ \t]*\n)[ \t\n]*法(?:[ \t\n]*批[ \t\n]*准|[ \t\n]*通[ \t\n]*过|[ \t\n]*合[ \t\n]*入)"
    rf"|拒(?=[ \t]*\n|[ \t]*绝[ \t]*\n|[ \t]*绝[ \t]*[合批][ \t]*\n)[ \t\n]*绝(?:[ \t\n]*合[ \t\n]*入|[ \t\n]*批[ \t\n]*准)"
    rf"|驳(?=[ \t]*\n|[ \t]*回[ \t]*\n|[ \t]*回[ \t]*发[ \t]*\n)[ \t\n]*回(?:[ \t\n]*发[ \t\n]*布)?)",
    re.IGNORECASE | re.MULTILINE,
)
_HTML_ATTR_MULTILINE_CONFLICT_RE = re.compile(
    rf"(?:{_MULTILINE_VERDICT_LABEL_CORE_RE}|\b{_EN_MULTILINE_DENY_CORE_RE}\b|不(?=[ \t]*\n|[ \t]*[予能批][ \t]*\n|[ \t]*[予能][ \t]*[批通][ \t]*\n)(?:[ \t\n]*[予能]?[ \t\n]*批[ \t\n]*准|[ \t\n]*予[ \t\n]*通[ \t\n]*过))",
    re.IGNORECASE,
)
_EN_SUBJECT_REJECT_RE = re.compile(r"^(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))\b[ \t]+(?:is[ \t]+(?:not[ \t]+approved|rejected|blocked)|(?:cannot|can['’]t|(?:must|should|will|shall|can|would|could)[ \t]+not|(?:mustn|shouldn|won|shan|wouldn|couldn)['’]t)[ \t]+be[ \t]+approved)\b", re.IGNORECASE)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(rf"(?:(?<!自)(?:本人|我们|我)|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))", re.IGNORECASE)
_ZH_COORDINATE_CONJ_RE = re.compile(r"但是|但|不过|然而|因此|所以|故|[()（）/、]|\b(?:however|therefore|nonetheless|nevertheless)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"如果|倘若|假设|假如|例如|比如|举例|模拟")
_ZH_SUBJECT_REJECT_RE = re.compile(
    rf"^(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?|pull[ \t]+request(?:[ \t]*#?\d+)?|变更|提交|发布|拉取请求|版本|合入)|(?:此次|本次)|pr[ \t]*#?\d+|pull[ \t]+request[ \t]*#?\d+)"
    rf"[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:不予批准|不能批准|不予通过|不能通过|无法批准|无法通过|无法合入|{_ZH_SOFT_DENY_TOKENS_RE}|未被批准|未获批准|拒绝合入|拒绝批准|驳回发布|被拒绝|被驳回|(?:拒绝|驳回)(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])))",
    re.IGNORECASE,
)
_ZH_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:的条件|的场景|的情况|的规则|的机制|时|触发|机制|规则)")
_OWNER_SUBJECT_REJECT_RE = re.compile(
    rf"^owner[ \t]+[a-k]\b(?:[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|[ \t]+(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|refuses?[ \t]+to|declines?[ \t]+to|is[ \t]+unable[ \t]+to)[ \t]+approve|(?:rejects?|requests?[ \t]+changes))\b{_EN_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)
_LINE_EXPLICIT_REJECT_RE = re.compile(
    rf"^(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b{_EN_EXPLICIT_REJECT_TAIL_RE}|{_ZH_LINE_LEAD_IN_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)

def _fold_lower(text: str) -> str:
    return text.lower() if text.isascii() else text.translate(_RE_IGNORECASE_FOLD).lower()

def _decode_json_unicode_escapes(text: str) -> str:
    if "\\u" not in text:
        return text
    return _normalize_unicode_chars(_JSON_UNICODE_ESCAPE_RE.sub(lambda m: m.group(0) if 0xD800 <= int(m.group(1), 16) <= 0xDFFF else chr(int(m.group(1), 16)), text))

def _has_conflict_prefilter_hit(text: str) -> bool:
    return bool(text) and any(k in _fold_lower(text) for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER)

def _has_multiline_conflict_hint(text: str) -> bool:
    return bool(text) and any(k in _fold_lower(text) for k in _MULTILINE_HINT_KEYWORDS_LOWER)

class _OwnerBodyConflictMatcher:
    def search(self, text: str) -> re.Match[str] | None:
        if not text:
            return None
        low = _fold_lower(text)
        if (":" in text or "：" in text) and any(k in low for k in _VERDICT_LINE_KEYWORDS_LOWER):
            if (m := _OWNER_VERDICT_LINE_CONFLICT_RE.search(text)) is not None:
                return m
            if (m := _OWNER_JSON_CONFLICT_RE.search(text)) is not None:
                return m
        if not any(k in low for k in _PHRASE_HINT_KEYWORDS_LOWER) or _OWNER_PHRASE_HINT_RE.search(text) is None:
            return None
        return _OWNER_BODY_CONFLICT_RAW_RE.search(text)

_OWNER_BODY_CONFLICT_RE = _OwnerBodyConflictMatcher()

def _html_attr_span_has_conflict(span: str) -> bool:
    if ":" in span or "：" in span:
        dec = _decode_json_unicode_escapes(span) if "\\u" in span else span
        if _UNANCHORED_VERDICT_CONFLICT_RE.search(dec) is not None or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(dec) is not None:
            return True
    return _OWNER_PHRASE_HINT_RE.search(span) is not None or _HTML_ATTR_DENY_PHRASE_RE.search(span) is not None

def _has_unclosed_html_tag_conflict(norm: str, *, line_only: bool) -> bool:
    scan = _decode_json_unicode_escapes(norm) if "\\u" in norm else norm
    low = _fold_lower(scan)
    cv = (":" in scan or "：" in scan) and any(k in low for k in _VERDICT_LINE_KEYWORDS_LOWER)
    cp = not line_only and any(k in low for k in _PHRASE_HINT_KEYWORDS_LOWER)
    if not cv and not cp:
        return False
    for line in scan.splitlines():
        if "<" in line and (m := _ANY_HTML_TAG_START_RE.search(line)) is not None:
            if (cv and (_UNANCHORED_VERDICT_CONFLICT_RE.search(line, m.end()) is not None or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(line, m.end()) is not None)) or (
                cp and (_OWNER_PHRASE_HINT_RE.search(line, m.end()) is not None or _HTML_ATTR_DENY_PHRASE_RE.search(line, m.end()) is not None)
            ):
                return True
    return False

def _need_html_attr_check(text: str) -> bool:
    if "<" not in text:
        return False
    low = _fold_lower(text)
    return any(k in low for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER) or "false" in low or "true" in low or "\\u" in text or "&" in text or not text.isascii()

def _has_owner_body_conflict(text: str, *, line_only: bool = False) -> bool:
    if not text:
        return False
    norm = next(_iter_html_normalized_variants(text, attr_conflict_fn=_html_attr_span_has_conflict if _need_html_attr_check(text) else None))
    if (_OWNER_VERDICT_LINE_CONFLICT_RE if line_only else _OWNER_BODY_CONFLICT_RE).search(norm):
        return True
    if not line_only and "\\u" in norm and (":" in norm or "：" in norm) and _OWNER_JSON_CONFLICT_RE.search(_decode_json_unicode_escapes(norm)) is not None:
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

def _has_html_attr_multiline_conflict(text: str) -> bool:
    if "<" not in text or "=" not in text or "\n" not in text:
        return False
    n, pos = len(text), 0
    while pos < n and (m := _ANY_HTML_TAG_START_RE.search(text, pos)) is not None:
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
                    q, vs = text[i], i + 1
                    cq = text.find(q, vs)
                    val = text[vs:(n if cq == -1 else cq)]
                    if "\n" in val and _HTML_ATTR_MULTILINE_CONFLICT_RE.search(val) is not None:
                        return True
                    i = n if cq == -1 else cq + 1
                    continue
                while i < n and text[i] not in " \t\r\n\x0c>":
                    i += 1
                continue
            i += 1
        pos = i
    return False

def _has_en_meta_reporting_prefix(clause: str, sent_start: int, start: int, meta_verb_end: int) -> bool:
    te = start
    while te > sent_start and clause[te - 1] in " \t":
        te -= 1
    if te <= sent_start or meta_verb_end < 0:
        return False
    lc = clause[te - 1]
    if lc in (":", "："):
        return meta_verb_end <= te - 1
    if te - sent_start >= 4 and clause[te - 4:te].lower() == "that":
        ts = te - 4
        if ts == sent_start or not (clause[ts - 1].isalnum() or clause[ts - 1] == "_"):
            return meta_verb_end <= ts
    if lc == ",":
        pc = clause.rfind(",", sent_start, te - 1)
        if (mc := _EN_META_THAT_COND_RE.search(clause, pc + 1 if pc != -1 else sent_start, te - 1)) is not None:
            return meta_verb_end <= mc.start()
    return False

def _is_en_fp_meta_exempt(clause: str, sent_start: int, start: int, end: int, meta_verb_end: int, *, has_meta_prefix: bool = False) -> bool:
    if not (has_meta_prefix or _has_en_meta_reporting_prefix(clause, sent_start, start, meta_verb_end)):
        return False
    matched = clause[start:end]
    if _EN_META_EXEMPT_WE_SYSTEM_VERB_RE.match(matched) is not None:
        return _EN_META_SAFE_TECH_OBJECT_RE.match(clause, end) is not None
    if _EN_META_EXEMPT_WE_STALE_APPROVE_RE.match(matched) is not None:
        return _EN_META_SAFE_STALE_SHA_RE.match(clause, end) is not None
    return False

def _clause_has_subject_rejection(clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    en_prev = en_sent = 0
    en_excl, en_mv = False, -1
    en_has_sep = any(c in clause for c in ".!?;\n")
    for m in _EN_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        st, ed = m.start(), m.end()
        delta = clause[en_prev:st]
        lc = None
        for mc in _EN_COORDINATE_CONJ_RE.finditer(delta):
            lc = mc
        if lc is not None:
            tp = delta[lc.end():]
            en_excl = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(tp) is not None
        else:
            tp = delta
            if not en_excl:
                en_excl = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        sep = max(clause.rfind(ch, en_prev, st) for ch in ".!?;\n") if en_has_sep else -1
        if sep != -1:
            en_sent = sep + 1
            mv = _EN_META_REPORTING_VERB_RE.search(clause, en_sent, st)
            en_mv = mv.end() if mv is not None else -1
        elif en_mv == -1 and (mv := _EN_META_REPORTING_VERB_RE.search(clause, en_prev, st)) is not None:
            en_mv = mv.end()
        en_prev = ed
        if _is_en_fp_meta_exempt(clause, en_sent, st, ed, en_mv, has_meta_prefix=has_meta_prefix):
            continue
        if st == 0:
            return True
        tt = tp.rstrip(" \t")
        if not (en_excl or (_EN_FIRST_PERSON_COND_SUFFIX_RE.search(tt) is not None and _EN_EVEN_CONCESSIVE_SUFFIX_RE.search(tt) is None)):
            return True
    if _OWNER_SUBJECT_REJECT_RE.match(clause):
        return True
    zh_prev, zh_excl = 0, False
    for m in _ZH_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        st, ed = m.start(), m.end()
        delta = clause[zh_prev:st]
        lc = None
        for mc in _ZH_COORDINATE_CONJ_RE.finditer(delta):
            lc = mc
        if lc is not None:
            zh_excl = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta[lc.end():]) is not None
        elif not zh_excl:
            zh_excl = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        zh_prev = ed
        if st == 0 or not zh_excl:
            return True
    if allow_subj_reject:
        if (me := _EN_SUBJECT_REJECT_RE.match(clause)) is not None and _EN_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[me.end():]) is None:
            return True
        if (mz := _ZH_SUBJECT_REJECT_RE.match(clause)) is not None and _ZH_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[mz.end():]) is None:
            return True
    return False

def _segment_has_rejection_conflict(seg: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    return len(seg) >= 2 and bool(
        _LINE_LABEL_REJECT_RE.match(seg) or _LINE_BARE_STATUS_REJECT_RE.match(seg) or _LINE_EXPLICIT_REJECT_RE.match(seg)
        or _clause_has_subject_rejection(seg, allow_subj_reject=allow_subj_reject, has_meta_prefix=has_meta_prefix)
    )

def _has_colon_pair_or_sub_conflict(clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    parts = _COLON_SPLIT_RE.split(clause)
    for i in range(1, len(parts)):
        if not parts[i].strip(" \t"):
            continue
        val, label = _normalize_clause(parts[i]), _normalize_clause(parts[i - 1])
        cm = has_meta_prefix or bool(label and _EN_META_LABEL_LEAD_RE.match(label))
        if val and _segment_has_rejection_conflict(val, allow_subj_reject=allow_subj_reject, has_meta_prefix=cm):
            return True
        if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
            return True
    return False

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
    s_raw, _ = _strip_outside_line_prefix_with_meta(plain_line, strip_emphasis=False)
    if s_raw:
        bare = s_raw.rstrip(" \t.!?;。！？；")
        if len(bare) >= 2 and bare[0] == "`" and bare[-1] == "`" and not _unwrap_non_colon_backtick_spans(bare).strip():
            inner_s, _ = _strip_outside_line_prefix_with_meta(_strip_markdown_emphasis(bare.replace("`", "")).strip(" \t"), strip_emphasis=False)
            if inner_s and _line_has_verdict_label_conflict(inner_s):
                return True
    unwrapped = _unwrap_non_colon_backtick_spans(plain_line)
    if ":" not in unwrapped and "：" not in unwrapped:
        return False
    pbt = _strip_markdown_emphasis(unwrapped)
    if not _has_conflict_prefilter_hit(pbt):
        return False
    s_bt, _ = _strip_outside_line_prefix_with_meta(pbt, strip_emphasis=False)
    return bool(s_bt and _line_has_verdict_label_conflict(s_bt))

def _line_has_outside_rejection_conflict(line: str, *, already_stripped: bool = False) -> bool:
    if not line:
        return False
    plain = line if already_stripped else _strip_markdown_emphasis(line)
    if "`" in plain and (":" in plain or "：" in plain) and _line_has_backtick_verdict_conflict(plain):
        return True
    if not _has_conflict_prefilter_hit(plain):
        return False
    s, has_q = _strip_outside_line_prefix_with_meta(plain, strip_emphasis=False)
    if not s:
        return False
    if _segment_has_rejection_conflict(s):
        return True
    tokens = _NON_COLON_CLAUSE_CAP_RE.split(s) if has_q else _NON_COLON_CLAUSE_SPLIT_RE.split(s)
    step = 2 if has_q else 1
    for idx in range(0, len(tokens), step):
        clause = _normalize_clause(tokens[idx])
        if not clause:
            continue
        q_cond = has_q and idx >= 2 and bool(_COMMA_SEP_RE.match(tokens[idx - 1])) and bool(_EN_PRECEDING_CONDITIONAL_RE.match(_normalize_clause(tokens[idx - 2])))
        meta = q_cond and bool(_EN_META_LABEL_LEAD_RE.match(_normalize_clause(tokens[idx - 2])))
        if (idx > 0 or clause != s) and _segment_has_rejection_conflict(clause, allow_subj_reject=not q_cond, has_meta_prefix=meta):
            return True
        if (":" in clause or "：" in clause) and _has_colon_pair_or_sub_conflict(clause, allow_subj_reject=not q_cond, has_meta_prefix=meta):
            return True
    return False

def has_outside_body_rejection_conflict(outside_text: str) -> bool:
    if not outside_text:
        return False
    attr_fn = _html_attr_span_has_conflict if _need_html_attr_check(outside_text) else None
    for idx, norm in enumerate(_iter_html_normalized_variants(outside_text, include_spaced_unknown=True, attr_conflict_fn=attr_fn)):
        if idx == 0 and "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=False):
            return True
        if (":" in norm or "：" in norm) and _OWNER_JSON_CONFLICT_RE.search(_decode_json_unicode_escapes(norm) if "\\u" in norm else norm) is not None:
            return True
        if "\n" not in norm:
            if _line_has_outside_rejection_conflict(norm):
                return True
            continue
        pf = _strip_markdown_emphasis(norm) if _EMPHASIS_CHARS_RE.search(norm) is not None else norm
        has_kw = _has_conflict_prefilter_hit(pf)
        if not has_kw and not ("`" in pf and (":" in pf or "：" in pf)):
            continue
        if has_kw and _has_multiline_conflict_hint(pf) and (_MULTILINE_DENY_PHRASE_RE.search(pf) is not None or ("<" in pf and _has_html_attr_multiline_conflict(pf))):
            return True
        seen: set[str] = set()
        for line in pf.splitlines():
            if line and line not in seen:
                seen.add(line)
                if _line_has_outside_rejection_conflict(line, already_stripped=True):
                    return True
    return False

def _has_outside_backtick_verdict_line_conflict(outside_text: str) -> bool:
    if not outside_text or "`" not in outside_text:
        return False
    seen: set[str] = set()
    for norm in _iter_html_normalized_variants(outside_text, include_spaced_unknown=True):
        for line in norm.splitlines():
            if line and line not in seen:
                seen.add(line)
                if "`" in line and (":" in line or "：" in line) and _line_has_backtick_verdict_conflict(_strip_markdown_emphasis(line)):
                    return True
    return False

