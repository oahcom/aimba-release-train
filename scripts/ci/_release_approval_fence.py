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
        _ASCII_NON_LF_RE,
        _AUTH_LT_SECOND_CHARS,
        _FENCE_LINE_RE,
        _LINE_BREAK_CHARS,
        _NEXT_INTERESTING_NO_HTML_RE,
        _NEXT_INTERESTING_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _get_close_fence_re,
        _has_auth_html_marker,
        _has_html_for_scan,
        _next_interesting_bt_only,
        _next_line_span,
        _skip_auth_html_block,
        _skip_blockquote_lines,
        _try_skip_inline_html_tag,
        mask_inline_backticks_preserving_offsets,
        strip_non_authoritative_block_markdown,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _ASCII_NON_LF_RE,
        _AUTH_LT_SECOND_CHARS,
        _FENCE_LINE_RE,
        _LINE_BREAK_CHARS,
        _NEXT_INTERESTING_NO_HTML_RE,
        _NEXT_INTERESTING_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _get_close_fence_re,
        _has_auth_html_marker,
        _has_html_for_scan,
        _next_interesting_bt_only,
        _next_line_span,
        _skip_auth_html_block,
        _skip_blockquote_lines,
        _try_skip_inline_html_tag,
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
_DECORATIVE_APPROVAL_WRAPPER_TAG_RE = re.compile(
    r"</?(?:escape|box|badge)(?:(?=[ \t/>])(?:[^\"'<>\r\n]|\"[^\"\r\n]*\"|\'[^\'\r\n]*\')*)?>",
    re.IGNORECASE,
)


def strip_approval_wrapper_tags(
    text: str,
    *,
    preserve_inline_backticks: bool = False,
    mask_fn: Any = None,
) -> str:
    """Deterministically strip decorative `<escape>`, `<box>`, and `<badge>` wrapper tags.

    Called only on already-authoritative text (after code-fence/blockquote stripping) so
    non-authoritative spoofed blocks and dual-block conflict checks remain strictly Fail-Closed.
    """
    if not text or "<" not in text:
        return text
    if not preserve_inline_backticks or "`" not in text:
        return _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.sub("", text)
    _mask = mask_fn or mask_inline_backticks_preserving_offsets
    masked = _mask(text)
    if "<" not in masked:
        return text
    out: list[str] = []
    last = 0
    for m in _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.finditer(masked):
        out.append(text[last:m.start()])
        last = m.end()
    if last == 0:
        return text
    out.append(text[last:])
    return "".join(out)


@dataclass(frozen=True)
class _TrailingFenceMatch:
    start_pos: int
    inner: str
    prior_fenced_inners: tuple[str, ...] = ()

    def start(self) -> int:
        return self.start_pos

    def group(self, name: str) -> str:
        if name == "inner":
            return self.inner
        raise IndexError(name)


@dataclass(frozen=True)
class _FencedApprovalScan:
    trailing: _TrailingFenceMatch | None = None
    closed_inners: tuple[str, ...] = ()


def _scan_closed_fence(s: str, pos: int, fchar: str, flen: int, lf_only: bool = False) -> tuple[int, int, int] | None:
    """Scan forward from ``pos`` for a matching closing fence; return ``(close_start, close_end, next_pos)`` or None."""
    m = _get_close_fence_re(fchar, flen, lf_only).search(s, pos)
    if m is None:
        return None
    close_start, close_end = m.start(), m.end()
    n = len(s)
    next_pos = close_end
    if close_end < n:
        if s[close_end] == "\r" and close_end + 1 < n and s[close_end + 1] == "\n":
            next_pos = close_end + 2
        elif s[close_end] in _LINE_BREAK_CHARS:
            next_pos = close_end + 1
    return close_start, close_end, next_pos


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


def _extract_fenced_approval_inner(
    trimmed: str, open_line: str, next_start: int, close_start: int, close_end: int
) -> str | None:
    if not _OPEN_FENCE_LINE_RE.match(open_line) or not _CLOSE_FENCE_LINE_RE.match(trimmed[close_start:close_end]):
        return None
    raw_inner = _extract_trailing_fence_inner(trimmed, next_start, close_start)
    inner = strip_approval_wrapper_tags(raw_inner, preserve_inline_backticks=True)
    if inner != raw_inner:
        inner = inner.lstrip("\r\n")
    return inner if _INNER_APPROVAL_HEADER_RE.match(inner) else None


def _skip_html_at(
    trimmed: str,
    i: int,
    next_gt: int,
    has_auth_html: bool,
    tag_memo: list[Any],
    cdata_cursor: list[Any],
) -> tuple[int, int]:
    """Advance past an HTML comment/block/tag at ``i``; return ``(-1, next_gt)`` if unclosed or ``(-2, next_gt)`` if none."""
    nxt = trimmed[i + 1 : i + 2]
    if has_auth_html:
        if nxt == "!" and trimmed.startswith("--", i + 2):
            nxt_i = _find_html_comment_end(trimmed, i)
            return (-1 if nxt_i == -1 else nxt_i), next_gt
        if nxt in _AUTH_LT_SECOND_CHARS:
            nxt_i, next_gt = _skip_auth_html_block(trimmed, i, next_gt)
            if nxt_i != -2:
                return nxt_i, next_gt
    if nxt and (nxt.isalpha() or nxt in "/!?"):
        tag_end, next_gt = _try_skip_inline_html_tag(trimmed, i, next_gt, tag_memo, cdata_cursor)
        if tag_end != -1:
            return tag_end + 1, next_gt
    return -2, next_gt


def _skip_inline_backticks_at(trimmed: str, i: int, n: int) -> int:
    """Advance past a paired inline backtick span starting at ``i``; return ``-1`` if unclosed."""
    j = i
    while j < n and trimmed[j] == "`":
        j += 1
    ticks = j - i
    if ticks == 1:
        cand = trimmed.find("`", j)
        if cand != -1 and (cand + 1 >= n or trimmed[cand + 1] != "`"):
            return cand + 1
        found = -1 if cand == -1 else _find_closing_backticks(trimmed, cand, 1)
    else:
        found = _find_closing_backticks(trimmed, j, ticks)
    return -1 if found == -1 else found + ticks


def scan_authoritative_fenced_approvals(text: str) -> _FencedApprovalScan:
    """Single-pass O(N) forward scanner collecting all top-level closed authoritative fenced approval blocks
    and identifying any trailing fenced approval match.
    """
    trimmed = (text or "").rstrip()
    if not trimmed or ("`" not in trimmed and "~" not in trimmed):
        return _FencedApprovalScan()
    if "aimba_release_approval" not in trimmed.lower():
        return _FencedApprovalScan()
    n = len(trimmed)
    i = 0
    next_gt = -2
    has_auth_html = _has_auth_html_marker(trimmed)
    has_html_for_scan = _has_html_for_scan(trimmed, has_auth_html)
    bt_only = (not has_html_for_scan) and (">" not in trimmed) and ("~" not in trimmed)
    lf_only = trimmed.isascii() and _ASCII_NON_LF_RE.search(trimmed) is None
    next_re = _NEXT_INTERESTING_RE if has_html_for_scan else _NEXT_INTERESTING_NO_HTML_RE
    tag_memo: list[Any] = [-2, -2, set()]
    cdata_cursor: list[Any] = [-2]
    closed_inners: list[str] = []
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
                closed = _scan_closed_fence(trimmed, next_start, fence[0], len(fence), lf_only)
                if closed is None:
                    return _FencedApprovalScan(closed_inners=tuple(closed_inners))
                close_start, close_end, after_close = closed
                inner = _extract_fenced_approval_inner(trimmed, line, next_start, close_start, close_end)
                if after_close >= n:
                    if inner is None:
                        return _FencedApprovalScan(closed_inners=tuple(closed_inners))
                    trailing = _TrailingFenceMatch(start_pos=i, inner=inner, prior_fenced_inners=tuple(closed_inners))
                    closed_inners.append(inner)
                    return _FencedApprovalScan(trailing=trailing, closed_inners=tuple(closed_inners))
                if inner is not None:
                    closed_inners.append(inner)
                i = after_close
                continue
        if has_html_for_scan and trimmed[i] == "<":
            nxt_i, next_gt = _skip_html_at(trimmed, i, next_gt, has_auth_html, tag_memo, cdata_cursor)
            if nxt_i == -1:
                return _FencedApprovalScan(closed_inners=tuple(closed_inners))
            if nxt_i != -2:
                i = nxt_i
                continue
        if trimmed[i] == "`":
            nxt_i = _skip_inline_backticks_at(trimmed, i, n)
            if nxt_i == -1:
                return _FencedApprovalScan(closed_inners=tuple(closed_inners))
            i = nxt_i
            continue
        if trimmed[i] in _LINE_BREAK_CHARS:
            i += 2 if trimmed[i] == "\r" and i + 1 < n and trimmed[i + 1] == "\n" else 1
            continue
        if bt_only:
            i = _next_interesting_bt_only(trimmed, i)
            continue
        sm = next_re.search(trimmed, i + 1)
        if sm is None:
            break
        i = sm.end() if sm.group(0)[0] in _LINE_BREAK_CHARS else sm.start()
    return _FencedApprovalScan(closed_inners=tuple(closed_inners))


def find_trailing_fenced_approval(text: str) -> _TrailingFenceMatch | None:
    """Strict O(N) forward scanner locating a properly paired trailing approval fence in authoritative context."""
    trimmed = (text or "").rstrip()
    if not trimmed or not _ends_with_closing_fence_line(trimmed):
        return None
    return scan_authoritative_fenced_approvals(trimmed).trailing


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
    block_clean = strip_approval_wrapper_tags(
        strip_non_authoritative_block_markdown(raw_text),
        preserve_inline_backticks=True,
        mask_fn=_mask,
    )
    all_matches = list(APPROVAL_BLOCK_RE.finditer(_mask(block_clean)))
    block_matches = filter_target_approval_matches(all_matches, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_matches
    block_start = block_matches[-1].start() if block_matches else 0
    prev_block_end = max((_approval_match_kv_end(m) for m in all_matches if m.start() < block_start), default=0)
    return block_clean[prev_block_end:block_start]
