#!/usr/bin/env python3
"""Shared Markdown block stripping (fenced/indented code & blockquotes) and ISO date validation."""

from __future__ import annotations

import re
from datetime import date

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_BQ_LINE_RE = re.compile(r"^[ ]{0,3}>")
_BQ_PREFIX_RE = re.compile(r"^(?:[ ]{0,3}>[ \t]?)+")
_BQ_BREAK_RE = re.compile(
    r"^[ ]{0,3}(?:#{1,6}(?:[ \t]|$)|(?:`{3,}|~{3,})|(?:[*][ \t]*){3,}$"
    r"|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$|(?:[-*+]|1[.)])[ \t]+)"
)
_NONPARA_RE = re.compile(
    r"^[ ]{0,3}(?:#{1,6}(?:[ \t]+|$)|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$)"
)


def parse_iso_calendar_date(raw: str) -> date | None:
    """Return a real calendar date only for an exact YYYY-MM-DD string."""
    if not isinstance(raw, str) or len(raw) != 10:
        return None
    try:
        parsed = date.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.isoformat() == raw else None


def _handle_blockquote_line(
    line: str,
    bq_fence: tuple[str, int, int] | None,
) -> tuple[tuple[str, int, int] | None, bool]:
    prefix_match = _BQ_PREFIX_RE.match(line)
    prefix = prefix_match.group(0) if prefix_match else ""
    depth = prefix.count(">")
    rem = line[len(prefix):]
    if bq_fence is not None and depth < bq_fence[2]:
        bq_fence = None
    if bq_fence is not None:
        m = _FENCE_CLOSE_RE.fullmatch(rem)
        if m and m.group(1)[0] == bq_fence[0] and len(m.group(1)) >= bq_fence[1]:
            bq_fence = None
        return bq_fence, False
    op = _FENCE_OPEN_RE.match(rem)
    if op and (op.group(1)[0] == "~" or "`" not in op.group(2)):
        return (op.group(1)[0], len(op.group(1)), depth), False
    return None, bool(rem.strip(" \t")) and not bool(_NONPARA_RE.match(rem))


def strip_markdown_blocks(text: str) -> list[str]:
    """Return lines outside fenced/indented code blocks and Markdown blockquotes."""
    kept: list[str] = []
    fence: tuple[str, int] | None = None
    bq_fence: tuple[str, int, int] | None = None
    para = False
    indented = False
    in_blockquote = False
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if fence is not None:
            m = _FENCE_CLOSE_RE.fullmatch(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                para, fence = False, None
            continue
        if _BQ_LINE_RE.match(line):
            bq_fence, in_blockquote = _handle_blockquote_line(line, bq_fence)
            para, indented = False, False
            continue
        bq_fence = None
        if in_blockquote:
            if not line.strip(" \t") or _BQ_BREAK_RE.match(line):
                in_blockquote = False
            else:
                continue
        opened = _FENCE_OPEN_RE.match(line)
        if opened and (opened.group(1)[0] == "~" or "`" not in opened.group(2)):
            fence = (opened.group(1)[0], len(opened.group(1)))
            continue
        is_blank = not line.strip(" \t")
        exp = line.expandtabs(4)
        cols = len(exp) - len(exp.lstrip(" "))
        if indented and (is_blank or cols >= 4):
            if is_blank:
                kept.append("")
            continue
        indented = False
        if cols >= 4 and not para:
            indented = True
            continue
        para = not (is_blank or bool(_NONPARA_RE.match(line)))
        kept.append(line)
    return kept
