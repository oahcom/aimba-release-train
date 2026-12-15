#!/usr/bin/env python3
"""HTML/Unicode text normalization, prefix stripping, and backtick unwrapping for conflict scanning.

Extracted from `scripts/ci/_release_approval_body_conflict.py` to keep both modules
concise and well below maintainability line caps.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Any
from collections.abc import Callable

try:
    from scripts.ci.release_train_eleven_questions import _LINE_BREAK_RE, _find_html_tag_end
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _LINE_BREAK_RE,
        _find_html_tag_end,
    )

_RE_IGNORECASE_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})
_EXTRA_INVISIBLE_CHARS = frozenset("\u115f\u1160\u2800\u3164\uffa0")
_ASCII_NON_LF_LB_RE = re.compile(r"[\r\x0b\x0c\x1c-\x1f]")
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
_ANY_HTML_TAG_START_RE = re.compile(r"</?([a-zA-Z][a-zA-Z0-9._-]*(?::[a-zA-Z_][a-zA-Z0-9._-]*)?)(?=[\s/>])")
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
    "\u0404": "E", "\u0454": "e", "\u0407": "I", "\u0457": "i",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u017f": "s", "\u0130": "I", "\u0131": "i", "\u212a": "K",
    "\u0589": ":", "\u02d0": ":", "\u2236": ":", "\ufe55": ":", "\ua789": ":",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'",
    "\u00ab": '"', "\u00bb": '"',
})

_FAST_PREFIX_RUN_RE = re.compile(
    r"(?:[ \t#>+~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7-]+"
    r"|\[[ xX]\][ \t]*|[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)+"
)
_FAST_Q_PREFIX_RUN_RE = re.compile(r"(?:Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+))+", re.IGNORECASE)
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_HOMOGLYPH_CHARS = frozenset(chr(k) for k in _HOMOGLYPH_TRANS)
_NON_LF_LB_CHARS = frozenset("\r\x0b\x0c\x1c\x1d\x1e\x1f\x85\u2028\u2029")
_FAST_EMPHASIS_STRIP_RE = re.compile(
    r"(?<![A-Za-z0-9_])[_*~]+|[*~][_*~]*|(?<=[A-Za-z0-9])(?>_+)(?:[*~][_*~]*|(?![A-Za-z0-9]))"
)
_BRACKET_PAIRS = (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’"))
_LEADING_BRACKETS = "(\uFF08[\u3010\"'“‘"
_TRAILING_BRACKETS = ")\uFF09]\u3011\"'”’"
_TAIL_SEP_RE = re.compile(r"[:：,，;；.。!！?？—–\n]")

_VERDICT_LABEL_RE = (
    r"(?:(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+)?"
    r"(?:verdict|decision|conclusion|outcome|recommendation)"
    r"|(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+status"
    r"|owner[ \t]+[a-k]"
    r"|最终裁决|最终结论|总体裁决|总体结论|整体裁决|整体结论|当前裁决|当前结论"
    r"|本人裁决|本人结论|审批裁决|审批结论|审批意见|审批决定|评审结论"
    r"|(?:最终|总体|整体|当前|审批|评审|门禁)状态|裁决|结论"
)
_VERDICT_LABEL_OR_STATUS_RE = re.compile(rf"^(?:{_VERDICT_LABEL_RE}|status|状态)$", re.IGNORECASE)


def _has_unknown_html_tag(text: str) -> bool:
    return "<" in text and any(m.group(1).lower() not in _KNOWN_HTML_TAGS for m in _ANY_HTML_TAG_START_RE.finditer(text))


def _strip_html_tags_core(
    text: str,
    *,
    block_replacement: str = "\n",
    strip_unknown: bool = False,
    unknown_replacement: str = "",
    attr_conflict_fn: Callable[[str], bool] | None = None,
    check_unknown: bool = False,
) -> tuple[str, bool, bool]:
    """Strip HTML tags using quote-aware O(N) scanning; return (text, saw_block, saw_unknown)."""
    tag_re = _ANY_HTML_TAG_START_RE if strip_unknown else _SAFE_HTML_INLINE_TAG_START_RE
    out: list[str] = []
    pos = last = 0
    next_gt = -2
    next_dq = -2
    next_sq = -2
    memo: list[Any] = [-2, -2, set(), -2, -2, -2]
    find = text.find
    saw_block = False
    while True:
        m = tag_re.search(text, pos)
        if m is None:
            break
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
    text: str,
    *,
    block_replacement: str = "\n",
    strip_unknown: bool = False,
    unknown_replacement: str = "",
    attr_conflict_fn: Callable[[str], bool] | None = None,
) -> str:
    """Strip HTML tags using quote-aware O(N) scanning."""
    return _strip_html_tags_core(
        text,
        block_replacement=block_replacement,
        strip_unknown=strip_unknown,
        unknown_replacement=unknown_replacement,
        attr_conflict_fn=attr_conflict_fn,
    )[0]


def _normalize_pre_html(text: str) -> str:
    """Normalize HTML entities, line breaks, NFKD + Mn/Me/Mc/Cf invisible chars, and homoglyphs."""
    if "&" in text:
        text = html.unescape(text)
    if text.isascii():
        return _LINE_BREAK_RE.sub("\n", text) if _ASCII_NON_LF_LB_RE.search(text) is not None else text
    return _normalize_unicode_chars(text, normalize_line_breaks=True)


def _normalize_unicode_chars(text: str, *, normalize_line_breaks: bool = False) -> str:
    """Normalize NFKD compatibility forms, strip Mn/Me/Mc/Cf invisible chars, and fold homoglyphs."""
    if text.isascii():
        return text
    nfkd = unicodedata.normalize("NFKD", text)
    uniq = set(nfkd)
    if normalize_line_breaks and not _NON_LF_LB_CHARS.isdisjoint(uniq):
        nfkd = _LINE_BREAK_RE.sub("\n", nfkd)
    drop = {
        ord(ch): None
        for ch in uniq
        if ch in _EXTRA_INVISIBLE_CHARS or unicodedata.category(ch) in ("Mn", "Me", "Mc", "Cf")
    }
    if not drop and _HOMOGLYPH_CHARS.isdisjoint(uniq):
        return nfkd
    return nfkd.translate(_HOMOGLYPH_TRANS | drop if drop else _HOMOGLYPH_TRANS)


def _normalize_conflict_text(text: str) -> str:
    """Normalize line breaks, NFKD + Mn/Me/Mc/Cf invisible chars, homoglyphs, and safe inline HTML tags."""
    norm = _normalize_pre_html(text)
    return _strip_safe_html_inline_tags(norm) if "<" in norm else norm


def _iter_html_normalized_variants(
    text: str,
    *,
    include_spaced_unknown: bool = False,
    attr_conflict_fn: Callable[[str], bool] | None = None,
):
    norm_pre = _normalize_pre_html(text)
    if "<" not in norm_pre:
        yield norm_pre
        return
    norm, saw_block, saw_unknown = _strip_html_tags_core(
        norm_pre, attr_conflict_fn=attr_conflict_fn, check_unknown=True
    )
    yield norm
    if saw_block or saw_unknown:
        norm_inline = _strip_safe_html_inline_tags(
            norm_pre, block_replacement=" ", strip_unknown=True, attr_conflict_fn=attr_conflict_fn
        )
        if norm_inline != norm:
            yield norm_inline
        if include_spaced_unknown and saw_unknown:
            norm_spaced = _strip_safe_html_inline_tags(
                norm_pre,
                block_replacement=" ",
                strip_unknown=True,
                unknown_replacement=" ",
                attr_conflict_fn=attr_conflict_fn,
            )
            if norm_spaced != norm_inline and norm_spaced != norm:
                yield norm_spaced


def _strip_markdown_emphasis(text: str) -> str:
    """Strip Markdown '*'/'_'/'~' emphasis markers in O(N) time while preserving ASCII snake_case."""
    if "*" not in text and "_" not in text and "~" not in text:
        return text
    return _FAST_EMPHASIS_STRIP_RE.sub("", text)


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


def _strip_outside_line_prefix(line: str, *, strip_emphasis: bool = True) -> str:
    """Deterministically strip emphasis, markdown/list/task/question markers, and outer brackets in O(N) time."""
    s, _ = _strip_outside_line_prefix_with_meta(line, strip_emphasis=strip_emphasis)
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


def _preceded_by_verdict_label_colon(out: list[str]) -> bool:
    """Return True iff the emitted prefix ends with a verdict/status label followed by ':'/'：' in O(1) time."""
    chunks: list[str] = []
    remaining = 96
    for part in reversed(out):
        if not part:
            continue
        if len(part) >= remaining:
            chunks.append(part[-remaining:])
            break
        chunks.append(part)
        remaining -= len(part)
    tail = "".join(reversed(chunks)).rstrip(" \t\"'“‘(\uFF08[\u3010")
    if not tail or tail[-1] not in (":", "："):
        return False
    before_colon = tail[:-1]
    parts = _TAIL_SEP_RE.split(before_colon)
    raw_label = parts[-1] if parts else before_colon
    label, _ = _strip_outside_line_prefix_with_meta(raw_label, strip_emphasis=True)
    label = _normalize_clause(label)
    return bool(label and _VERDICT_LABEL_OR_STATUS_RE.match(label) is not None)


def _unwrap_non_colon_backtick_spans(line: str) -> str:
    """Replace prose colon-bearing inline code spans with space; unwrap value-slot and other backticks in O(N) time."""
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
            if (
                not mid_word
                and len(stripped_inner) >= 3
                and (":" in stripped_inner[1:-1] or "：" in stripped_inner[1:-1])
                and not _preceded_by_verdict_label_colon(out)
            ):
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
