#!/usr/bin/env python3
"""Authoritative trailing fenced approval-block scanner and target-block filter.

Extracted from `scripts/ci/_release_approval_verdict.py` to keep both modules
well below maintainability line caps while preserving the full re-export
contract from `_release_approval_verdict.py`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Sequence

try:
    from scripts.ci.release_train_eleven_questions import (
        _AUTH_LT_SECOND_CHARS,
        _FENCE_LINE_RE,
        _HTML_PRE_CODE_TAG_START_RE,
        _HTML_RAWTEXT_OPEN_START_RE,
        _LINE_BREAK_CHARS,
        _STRIP_SPECIAL_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _find_html_tag_end,
        _is_html_self_closing,
        _next_line_span,
        _skip_blockquote_lines,
        _skip_nested_html_tag,
        _skip_rawtext_element,
        mask_inline_backticks_preserving_offsets,
        strip_non_authoritative_block_markdown,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _AUTH_LT_SECOND_CHARS,
        _FENCE_LINE_RE,
        _HTML_PRE_CODE_TAG_START_RE,
        _HTML_RAWTEXT_OPEN_START_RE,
        _LINE_BREAK_CHARS,
        _STRIP_SPECIAL_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _find_html_tag_end,
        _is_html_self_closing,
        _next_line_span,
        _skip_blockquote_lines,
        _skip_nested_html_tag,
        _skip_rawtext_element,
        mask_inline_backticks_preserving_offsets,
        strip_non_authoritative_block_markdown,
    )

_BLOCK_OWNER_KEY_RE = re.compile(r"^\s*owner\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_SHA_KEY_RE = re.compile(r"^\s*release_sha\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_OWNER_VAL_RE = re.compile(r"^`?([A-Za-z0-9_-]+)`?$")
_BLOCK_SHA_VAL_RE = re.compile(r"^`?([0-9a-fA-F]{40})`?$")
_CLOSE_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
_OPEN_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[a-zA-Z0-9_-]*[ \t]*$")
_INNER_APPROVAL_HEADER_RE = re.compile(r"^[ \t]*AIMBA_RELEASE_APPROVAL[ \t]*:", re.IGNORECASE)
APPROVAL_BLOCK_RE = re.compile(
    r"AIMBA_RELEASE_APPROVAL\s*:\s*(?P<body>(?:(?!\s*AIMBA_RELEASE_APPROVAL\s*:)[^\n]*\n?){1,12})",
    re.IGNORECASE,
)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})


@dataclass(frozen=True)
class _TrailingFenceMatch:
    start_pos: int
    inner: str

    def start(self) -> int:
        return self.start_pos

    def group(self, name: str) -> str:
        if name == "inner":
            return self.inner
        raise IndexError(name)


def _scan_closed_fence(s: str, pos: int, fchar: str, flen: int) -> tuple[int, int, int] | None:
    """Scan forward from ``pos`` for a matching closing fence; return ``(close_start, close_end, next_pos)`` or None."""
    n = len(s)
    while pos < n:
        line_end, next_pos = _next_line_span(s, pos)
        cur_line = s[pos:line_end]
        cm = _FENCE_LINE_RE.match(cur_line)
        if cm and cm.group(1)[0] == fchar and len(cm.group(1)) >= flen and not cm.group(2).strip():
            return pos, line_end, next_pos
        pos = next_pos
    return None


def _ends_with_closing_fence_line(trimmed: str) -> bool:
    """Fast O(last_line) pre-check before running the authoritative forward scanner."""
    k = len(trimmed) - 1
    while k >= 0 and trimmed[k] not in _LINE_BREAK_CHARS:
        k -= 1
    if k < 0:
        return False
    return _CLOSE_FENCE_LINE_RE.match(trimmed[k + 1:]) is not None


def _extract_trailing_fence_inner(trimmed: str, next_start: int, close_start: int) -> str:
    inner_end = close_start
    if inner_end >= next_start + 2 and trimmed[inner_end - 2:inner_end] == "\r\n":
        inner_end -= 2
    elif inner_end > next_start and trimmed[inner_end - 1] in _LINE_BREAK_CHARS:
        inner_end -= 1
    return trimmed[next_start:inner_end]


def _next_special_or_line(trimmed: str, i: int, line_end: int, next_start: int, line_lt: int, line_bt: int) -> tuple[int, int, int]:
    if line_lt != -1 and line_lt <= i:
        line_lt = trimmed.find("<", i + 1, line_end)
    if line_bt != -1 and line_bt <= i:
        line_bt = trimmed.find("`", i + 1, line_end)
    if line_lt != -1 and line_bt != -1:
        return min(line_lt, line_bt), line_lt, line_bt
    if line_lt != -1:
        return line_lt, line_lt, line_bt
    if line_bt != -1:
        return line_bt, line_lt, line_bt
    return next_start, line_lt, line_bt


def find_trailing_fenced_approval(text: str) -> _TrailingFenceMatch | None:
    """Strict O(N) forward scanner locating a properly paired trailing approval fence in authoritative context."""
    trimmed = (text or "").rstrip()
    if not trimmed or not _ends_with_closing_fence_line(trimmed):
        return None
    if "aimba_release_approval" not in trimmed.lower():
        return None
    n = len(trimmed)
    i = 0
    next_gt = -2
    while i < n:
        if (i == 0 or trimmed[i - 1] in _LINE_BREAK_CHARS) and (trimmed[i] in ">`~" or trimmed[i].isspace()):
            line_end, next_start = _next_line_span(trimmed, i)
            line = trimmed[i:line_end]
            if line.lstrip().startswith(">"):
                i = _skip_blockquote_lines(trimmed, next_start)
                continue
            fm = _FENCE_LINE_RE.match(line)
            if fm:
                fence = fm.group(1)
                closed = _scan_closed_fence(trimmed, next_start, fence[0], len(fence))
                if closed is None:
                    return None
                close_start, close_end, after_close = closed
                if after_close >= n:
                    if not _OPEN_FENCE_LINE_RE.match(line) or not _CLOSE_FENCE_LINE_RE.match(trimmed[close_start:close_end]):
                        return None
                    inner = _extract_trailing_fence_inner(trimmed, next_start, close_start)
                    return _TrailingFenceMatch(start_pos=i, inner=inner) if _INNER_APPROVAL_HEADER_RE.match(inner) else None
                i = after_close
                continue
        if trimmed[i] == "<" and trimmed[i + 1 : i + 2] in _AUTH_LT_SECOND_CHARS:
            if trimmed.startswith("<!--", i):
                end = _find_html_comment_end(trimmed, i)
                if end == -1:
                    return None
                i = end
                continue
            tm = _HTML_PRE_CODE_TAG_START_RE.match(trimmed, i)
            if tm is not None:
                tag_end, next_gt = _find_html_tag_end(trimmed, tm.end(), next_gt)
                if tag_end == -1:
                    return None
                after_open = tag_end + 1
                if _is_html_self_closing(trimmed, tm.end(), tag_end):
                    i = after_open
                    continue
                closed_end = _skip_nested_html_tag(trimmed, after_open, tm.group(1).lower())
                if closed_end == -1:
                    return None
                i = closed_end
                continue
            rm = _HTML_RAWTEXT_OPEN_START_RE.match(trimmed, i)
            if rm is not None:
                raw_end, next_gt = _skip_rawtext_element(trimmed, rm, next_gt)
                if raw_end == -1:
                    return None
                i = raw_end
                continue
        if trimmed[i] == "`":
            j = i
            while j < n and trimmed[j] == "`":
                j += 1
            ticks = j - i
            if ticks == 1:
                cand = trimmed.find("`", j)
                if cand != -1 and (cand + 1 >= n or trimmed[cand + 1] != "`"):
                    i = cand + 1
                    continue
                found = -1 if cand == -1 else _find_closing_backticks(trimmed, cand, 1)
            else:
                found = _find_closing_backticks(trimmed, j, ticks)
            if found == -1:
                return None
            i = found + ticks
            continue
        sm = _STRIP_SPECIAL_RE.search(trimmed, i + 1)
        if sm is None:
            break
        i = sm.end() if sm.group(0) in _LINE_BREAK_CHARS else sm.start()
    return None


class _TrailingFencedApprovalMatcher:
    def search(self, text: str) -> _TrailingFenceMatch | None:
        return find_trailing_fenced_approval(text)


_TRAILING_FENCED_APPROVAL_RE = _TrailingFencedApprovalMatcher()


def block_targets_owner_sha(block_body: str, *, expected_owner: str, expected_sha: str) -> bool:
    """Return True when a block targets ``(expected_owner, expected_sha)`` or has incomplete
    or malformed identity fields that may still match the target (retained for Fail-Closed parsing).
    """
    owners: list[str] = []
    shas: list[str] = []
    malformed_owner = False
    malformed_sha = False
    for line in (block_body or "").splitlines():
        om = _BLOCK_OWNER_KEY_RE.match(line)
        if om is not None:
            vm = _BLOCK_OWNER_VAL_RE.match(om.group(1).strip())
            if vm is not None:
                owners.append(vm.group(1).upper())
            else:
                malformed_owner = True
            continue
        sm = _BLOCK_SHA_KEY_RE.match(line)
        if sm is not None:
            vm = _BLOCK_SHA_VAL_RE.match(sm.group(1).strip())
            if vm is not None:
                shas.append(vm.group(1).lower())
            else:
                malformed_sha = True
    if not (owners or shas or malformed_owner or malformed_sha):
        return False
    owner_ok = malformed_owner or not owners or (expected_owner.upper() in owners)
    sha_ok = malformed_sha or not shas or (expected_sha.lower() in shas)
    return owner_ok and sha_ok


def filter_target_approval_matches(
    matches: Sequence[re.Match[str]], *, expected_owner: str, expected_sha: str
) -> list[re.Match[str]]:
    """Keep only authoritative approval block matches belonging to ``(expected_owner, expected_sha)``."""
    return [
        m
        for m in matches
        if block_targets_owner_sha(
            m.group("body"), expected_owner=expected_owner, expected_sha=expected_sha
        )
    ]


def _approval_match_kv_end(m: re.Match[str]) -> int:
    pos = end = m.start("body")
    for line in m.group("body").splitlines(keepends=True):
        s = line.strip()
        kv = KV_RE.match(s) if s else None
        if kv and kv.group(1).strip().lower() in _ALLOWED_APPROVAL_KEYS:
            end = pos + len(line)
        elif s and end > m.start("body"):
            break
        pos += len(line)
    return end


def _extract_eleven_questions_prefix(
    raw_text: str, *, tf_match: re.Match[str] | None, used_trailing_fence: bool,
    ignore_other_target_blocks: bool, expected_owner: str, expected_sha: str,
    mask_fn: Any = None,
) -> str:
    _mask = mask_fn or mask_inline_backticks_preserving_offsets
    if used_trailing_fence and tf_match is not None:
        inner = tf_match.group("inner")
        all_inner = list(APPROVAL_BLOCK_RE.finditer(inner))
        target_inner = filter_target_approval_matches(all_inner, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_inner
        inner_start = target_inner[-1].start() if target_inner else 0
        prev_inner_end = max((_approval_match_kv_end(m) for m in all_inner if m.start() < inner_start), default=None)
        if prev_inner_end is not None:
            return inner[prev_inner_end:inner_start]
        pre_clean = strip_non_authoritative_block_markdown(raw_text[:tf_match.start()])
        pre_blocks = list(APPROVAL_BLOCK_RE.finditer(_mask(pre_clean)))
        return pre_clean[_approval_match_kv_end(pre_blocks[-1]):] if pre_blocks else pre_clean
    block_clean = strip_non_authoritative_block_markdown(raw_text)
    all_matches = list(APPROVAL_BLOCK_RE.finditer(_mask(block_clean)))
    block_matches = filter_target_approval_matches(all_matches, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_matches
    block_start = block_matches[-1].start() if block_matches else 0
    prev_block_end = max((_approval_match_kv_end(m) for m in all_matches if m.start() < block_start), default=0)
    return block_clean[prev_block_end:block_start]
