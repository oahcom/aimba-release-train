#!/usr/bin/env python3
"""Canonical tri-state release approval verdict model and fail-closed verification.

Extracted from `scripts/ci/release_approval.py` to keep both modules concise and
well below maintainability line and cyclomatic-complexity caps.

Enforces three explicit verdict states:
  - ``APPROVE``: valid approval block bound to owner/SHA/session -> pass.
  - ``REJECT``: valid rejection block with non-empty rejection scope -> business rejection (not a bug).
  - ``UNKNOWN``: missing/malformed/conflicting block, invalid verdict token, or
    protocol/dispatch/binding error -> explicitly classified as a system/protocol Bug
    (``verdict_classification="bug"``, ``is_bug=True``) and kept Fail-Closed.
"""

from __future__ import annotations

import html
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Sequence

try:
    from scripts.ci.release_train_eleven_questions import (
        _FENCE_LINE_RE,
        _HTML_PRE_CODE_TAG_START_RE,
        _HTML_RAWTEXT_OPEN_START_RE,
        _LINE_BREAK_CHARS,
        _LINE_BREAK_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _find_html_tag_end,
        _is_html_self_closing,
        _next_line_span,
        _skip_blockquote_lines,
        _skip_nested_html_tag,
        _skip_rawtext_element,
        mask_inline_backticks_preserving_offsets,
        strip_code_for_conflict_scan,
        strip_non_authoritative_block_markdown,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _FENCE_LINE_RE,
        _HTML_PRE_CODE_TAG_START_RE,
        _HTML_RAWTEXT_OPEN_START_RE,
        _LINE_BREAK_CHARS,
        _LINE_BREAK_RE,
        _find_closing_backticks,
        _find_html_comment_end,
        _find_html_tag_end,
        _is_html_self_closing,
        _next_line_span,
        _skip_blockquote_lines,
        _skip_nested_html_tag,
        _skip_rawtext_element,
        mask_inline_backticks_preserving_offsets,
        strip_code_for_conflict_scan,
        strip_non_authoritative_block_markdown,
    )

VERDICT_APPROVE = "APPROVE"
VERDICT_REJECT = "REJECT"
VERDICT_UNKNOWN = "UNKNOWN"
VALID_TRI_STATE_VERDICTS = frozenset({VERDICT_APPROVE, VERDICT_REJECT, VERDICT_UNKNOWN})
VERDICT_CLASSIFICATION_APPROVED = "approved"
VERDICT_CLASSIFICATION_BUSINESS_REJECT = "business_reject"
VERDICT_CLASSIFICATION_BUG = "bug"

BUG_CODE_MISSING_APPROVAL_BLOCK = "missing_approval_block"
BUG_CODE_INVALID_VERDICT_TOKEN = "invalid_verdict_token"
BUG_CODE_BINDING_PROTOCOL_ERROR = "binding_protocol_error"
BUG_CODE_MALFORMED_APPROVAL_BLOCK = "malformed_approval_block"
BUG_CODE_CONFLICTING_VERDICT = "conflicting_verdict_declaration"
BUG_CODE_ELEVEN_QUESTIONS = "eleven_questions_protocol_error"
BUG_CODE_DISPATCH_PROTOCOL = "dispatch_protocol_error"
BUG_CODE_UNKNOWN = "unknown_protocol_bug"
KNOWN_UNKNOWN_BUG_CODES = frozenset({
    BUG_CODE_MISSING_APPROVAL_BLOCK,
    BUG_CODE_INVALID_VERDICT_TOKEN,
    BUG_CODE_BINDING_PROTOCOL_ERROR,
    BUG_CODE_MALFORMED_APPROVAL_BLOCK,
    BUG_CODE_CONFLICTING_VERDICT,
    BUG_CODE_ELEVEN_QUESTIONS,
    BUG_CODE_DISPATCH_PROTOCOL,
    BUG_CODE_UNKNOWN,
})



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
    n = len(trimmed)
    i = 0
    line_end = -1
    next_start = -1
    line_lt = -1
    line_bt = -1
    next_gt = -2
    while i < n:
        at_line_start = i == 0 or trimmed[i - 1] in _LINE_BREAK_CHARS
        if i >= next_start:
            line_end, next_start = _next_line_span(trimmed, i)
            line_lt = trimmed.find("<", i, line_end)
            line_bt = trimmed.find("`", i, line_end)
        if at_line_start:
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
        if trimmed[i] == "<":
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
        i, line_lt, line_bt = _next_special_or_line(trimmed, i, line_end, next_start, line_lt, line_bt)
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


def classify_verdict(verdict: str | None) -> tuple[str, str, bool]:
    """Normalize any verdict into canonical tri-state ``(verdict, classification, is_bug)``."""
    norm = str(verdict or "").strip().upper()
    if norm == VERDICT_APPROVE:
        return VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, False
    if norm == VERDICT_REJECT:
        return VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT, False
    return VERDICT_UNKNOWN, VERDICT_CLASSIFICATION_BUG, True


def classify_unknown_bug_code(reason: str = "", *, structured_code: str | None = None) -> str:
    """Resolve a canonical machine-readable bug code, preferring structured codes over reason text.

    When a parser/validator supplies ``structured_code``, that value is the primary source of truth.
    Substring matching on ``reason`` is retained strictly as a backward-compatible fallback.
    """
    norm_code = str(structured_code or "").strip().lower()
    if norm_code in KNOWN_UNKNOWN_BUG_CODES:
        return norm_code
    low = str(reason or "").strip().lower()
    if not low:
        return BUG_CODE_UNKNOWN
    if "missing authoritative aimba_release_approval" in low or "missing aimba_release_approval" in low:
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    if "invalid verdict" in low:
        return BUG_CODE_INVALID_VERDICT_TOKEN
    if any(
        tok in low
        for tok in (
            "session_id",
            "owner mismatch",
            "release_sha mismatch",
            "reused approval session",
            "collides with pr worker session",
        )
    ):
        return BUG_CODE_BINDING_PROTOCOL_ERROR
    if any(
        tok in low
        for tok in (
            "unknown field",
            "duplicate field",
            "missing required field",
            "empty summary",
            "boilerplate",
            "rejected_prs",
            "batch_block",
        )
    ):
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if any(
        tok in low
        for tok in (
            "conflicting aimba_release_approval blocks",
            "conflicting rejection phrase",
            "conflicting approvals",
        )
    ):
        return BUG_CODE_CONFLICTING_VERDICT
    if any(tok in low for tok in ("eleven", "11", "q1", "question")):
        return BUG_CODE_ELEVEN_QUESTIONS
    if any(
        tok in low
        for tok in (
            "exited with status",
            "verified_conversation_id",
            "empty dispatch",
            "dispatch failed",
            "eval_cmd",
        )
    ):
        return BUG_CODE_DISPATCH_PROTOCOL
    if "malformed" in low:
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if "missing required release approval" in low:
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    return BUG_CODE_UNKNOWN


def build_unknown_bug_diagnostic(
    *,
    owner: str,
    reason: str,
    pr_number: int | None = None,
    session_id: str | None = None,
    release_sha: str = "",
    phase: str = "parse",
    bug_code: str | None = None,
) -> dict[str, Any]:
    """Build a structured bug diagnostic payload for a ``verdict=UNKNOWN`` incident."""
    return {
        "verdict": VERDICT_UNKNOWN,
        "verdict_classification": VERDICT_CLASSIFICATION_BUG,
        "is_bug": True,
        "bug_code": classify_unknown_bug_code(reason, structured_code=bug_code),
        "owner": str(owner or "").strip().upper(),
        "pr_number": pr_number,
        "session_id": str(session_id or "").strip() or None,
        "release_sha": str(release_sha or "").strip(),
        "phase": str(phase or "parse").strip(),
        "reason": str(reason or "").strip(),
    }


@dataclass(frozen=True)
class OwnerApproval:
    owner: str
    release_sha: str
    session_id: str
    verdict: str  # "APPROVE" | "REJECT" | "UNKNOWN"
    rejected_prs: tuple[int, ...] = ()
    summary: str = ""
    batch_block: bool = False
    verdict_classification: str = ""  # "approved" | "business_reject" | "bug"
    bug_code: str = ""
    reused_session_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        norm_verdict, default_cls, _is_bug = classify_verdict(self.verdict)
        if not self.verdict_classification:
            object.__setattr__(self, "verdict_classification", default_cls)
        if norm_verdict == VERDICT_UNKNOWN and not self.bug_code:
            object.__setattr__(self, "bug_code", classify_unknown_bug_code(self.summary))

    @property
    def is_bug(self) -> bool:
        return (
            str(self.verdict or "").strip().upper() not in (VERDICT_APPROVE, VERDICT_REJECT)
            or self.verdict_classification == VERDICT_CLASSIFICATION_BUG
        )

    @property
    def all_session_ids(self) -> tuple[str, ...]:
        seen: list[str] = []
        for raw in (self.session_id, *(self.reused_session_ids or ())):
            sid = str(raw or "").strip()
            if sid and sid not in seen:
                seen.append(sid)
        return tuple(seen)


def _approval_session_ids(item: OwnerApproval) -> tuple[str, ...]:
    sids = getattr(item, "all_session_ids", None)
    if sids is not None:
        return tuple(sids)
    seen: list[str] = []
    for raw in (getattr(item, "session_id", ""), *(getattr(item, "reused_session_ids", ()) or ())):
        sid = str(raw or "").strip()
        if sid and sid not in seen:
            seen.append(sid)
    return tuple(seen)


@dataclass(frozen=True)
class ApprovalGateDecision:
    approved: bool
    reason: str
    missing_owners: tuple[str, ...] = ()
    rejected_owners: tuple[str, ...] = ()
    rejected_prs: tuple[int, ...] = ()
    approvals: tuple[OwnerApproval, ...] = field(default_factory=tuple)
    batch_block: bool = False
    unknown_owners: tuple[str, ...] = ()
    verdict: str = ""  # "APPROVE" | "REJECT" | "UNKNOWN"
    verdict_classification: str = ""  # "approved" | "business_reject" | "bug"
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.verdict:
            if self.approved:
                derived_verdict = VERDICT_APPROVE
            elif self.unknown_owners or self.bug_diagnostics:
                derived_verdict = VERDICT_UNKNOWN
            elif (self.rejected_owners or self.rejected_prs) and not self.missing_owners:
                derived_verdict = VERDICT_REJECT
            else:
                derived_verdict = VERDICT_UNKNOWN
            object.__setattr__(self, "verdict", derived_verdict)
        if not self.verdict_classification:
            _, derived_cls, _ = classify_verdict(self.verdict)
            object.__setattr__(self, "verdict_classification", derived_cls)

    @property
    def is_bug(self) -> bool:
        return (
            self.verdict == VERDICT_UNKNOWN
            or self.verdict_classification == VERDICT_CLASSIFICATION_BUG
            or bool(self.unknown_owners)
            or bool(self.bug_diagnostics)
        )


def _group_approvals_by_owner(
    approvals: Sequence[OwnerApproval],
    expected_sha: str,
    *,
    required_owners: set[str] | frozenset[str] | None = None,
) -> tuple[dict[str, list[OwnerApproval]], dict[str, OwnerApproval], list[str], set[int]]:
    all_by_owner: dict[str, list[OwnerApproval]] = {}
    for item in approvals:
        if item.release_sha == expected_sha:
            all_by_owner.setdefault(item.owner.upper(), []).append(item)

    conflict_owners: list[str] = []
    conflict_rejected_prs: set[int] = set()
    by_owner: dict[str, OwnerApproval] = {}
    for owner, items in all_by_owner.items():
        verdicts = {classify_verdict(it.verdict)[0] for it in items}
        if len(verdicts) > 1:
            in_scope = required_owners is None or owner in required_owners
            if in_scope:
                conflict_owners.append(owner)
            for it in items:
                if classify_verdict(it.verdict)[0] != VERDICT_APPROVE:
                    if in_scope:
                        conflict_rejected_prs.update(it.rejected_prs)
                    by_owner[owner] = it
        else:
            by_owner[owner] = items[-1]
    return all_by_owner, by_owner, conflict_owners, conflict_rejected_prs


def _build_rejected_decision(
    *,
    required_all: Sequence[str],
    all_by_owner: dict[str, list[OwnerApproval]],
    by_owner: dict[str, OwnerApproval],
    rejected_owners: Sequence[str],
    rejected_prs: set[int],
    batch_block: bool,
) -> ApprovalGateDecision:
    rejected_approvals: list[OwnerApproval] = []
    for owner in required_all:
        if owner in rejected_owners and owner in all_by_owner:
            rejected_approvals.extend(all_by_owner[owner])
        elif owner in by_owner:
            rejected_approvals.append(by_owner[owner])
    decision_approvals = (
        tuple(rejected_approvals)
        if rejected_approvals
        else tuple(by_owner[o] for o in required_all if o in by_owner)
    )
    return ApprovalGateDecision(
        approved=False,
        reason=f"Release rejected by owner(s): {', '.join(rejected_owners)}",
        rejected_owners=tuple(rejected_owners),
        rejected_prs=tuple(sorted(rejected_prs)),
        approvals=decision_approvals,
        batch_block=batch_block,
        verdict=VERDICT_REJECT,
        verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT,
    )


def _build_binding_bug_decision(
    owner: str,
    reason: str,
    session_id: str,
    expected_sha: str,
    by_owner: dict[str, OwnerApproval],
    required_all: Sequence[str] | None = None,
) -> ApprovalGateDecision:
    scoped_approvals = (
        tuple(by_owner[o] for o in required_all if o in by_owner)
        if required_all is not None
        else tuple(by_owner.values())
    )
    return ApprovalGateDecision(
        approved=False,
        reason=reason,
        unknown_owners=(owner,),
        rejected_owners=(),
        approvals=scoped_approvals,
        verdict=VERDICT_UNKNOWN,
        verdict_classification=VERDICT_CLASSIFICATION_BUG,
        bug_diagnostics=(
            build_unknown_bug_diagnostic(
                owner=owner,
                reason=reason,
                session_id=session_id,
                release_sha=expected_sha,
                phase="gate_verify",
                bug_code=BUG_CODE_BINDING_PROTOCOL_ERROR,
            ),
        ),
    )


def verify_all_owner_approvals(
    required_module_owners: Sequence[str],
    chief_owner: str,
    approvals: Sequence[OwnerApproval],
    *,
    expected_sha: str,
    forbidden_sessions: Sequence[str] = (),
) -> ApprovalGateDecision:
    """Verify every required B-I owner + Chief Owner A approved with distinct sessions (Fail-Closed tri-state)."""
    required_all = [o.upper() for o in required_module_owners] + [chief_owner.upper()]
    required_set = frozenset(required_all)
    all_by_owner, by_owner, conflict_owners, conflict_rejected_prs = _group_approvals_by_owner(
        approvals, expected_sha, required_owners=required_set
    )
    missing = [o for o in required_all if o not in by_owner]
    rejected_owners: list[str] = []
    unknown_owners: list[str] = []
    bug_diagnostics: list[dict[str, Any]] = []
    rejected_prs: set[int] = set()
    batch_block = False
    used_sessions: set[str] = set()
    forbidden = {s.strip().lower() for s in forbidden_sessions if s and s.strip()}

    for owner in required_all:
        owner_items = all_by_owner.get(owner, [])
        unknown_items = [it for it in owner_items if it.is_bug or classify_verdict(it.verdict)[0] == VERDICT_UNKNOWN]
        if unknown_items:
            unknown_owners.append(owner)
            for it in unknown_items:
                bug_diagnostics.append(
                    build_unknown_bug_diagnostic(
                        owner=owner,
                        reason=it.summary or f"Owner {owner} returned UNKNOWN verdict",
                        session_id=it.session_id,
                        release_sha=expected_sha,
                        phase="gate_verify",
                        bug_code=it.bug_code or None,
                    )
                )
            continue
        if owner in conflict_owners:
            unknown_owners.append(owner)
            rejected_prs.update(conflict_rejected_prs)
            batch_block = True
            bug_diagnostics.append(
                build_unknown_bug_diagnostic(
                    owner=owner,
                    reason=f"Conflicting approvals across comments/sessions for owner {owner}",
                    session_id=by_owner[owner].session_id if owner in by_owner else None,
                    release_sha=expected_sha,
                    phase="gate_verify",
                    bug_code=BUG_CODE_CONFLICTING_VERDICT,
                )
            )
            continue
        item = by_owner.get(owner)
        if item is None:
            continue
        owner_items = owner_items or [item]
        for it in owner_items:
            sids = _approval_session_ids(it)
            if not sids:
                reason = f"Owner {owner} missing non-empty session_id (Fail-Closed)"
                return _build_binding_bug_decision(owner, reason, "", expected_sha, by_owner, required_all)
            for sid in sids:
                sid_l = sid.lower()
                if sid_l in forbidden:
                    reason = f"Owner {owner} session {sid!r} collides with PR worker session"
                    return _build_binding_bug_decision(owner, reason, sid, expected_sha, by_owner, required_all)
                if sid_l in used_sessions:
                    reason = f"Owner {owner} reused approval session {sid!r}"
                    return _build_binding_bug_decision(owner, reason, sid, expected_sha, by_owner, required_all)
        used_sessions.update(sid.lower() for it in owner_items for sid in _approval_session_ids(it))
        if classify_verdict(item.verdict)[0] == VERDICT_REJECT:
            owner_rejected_prs: set[int] = set()
            owner_batch_block = False
            empty_scope_item: OwnerApproval | None = None
            for it in owner_items:
                it_batch_block = bool(getattr(it, "batch_block", False))
                if not it.rejected_prs and not it_batch_block:
                    empty_scope_item = empty_scope_item or it
                owner_rejected_prs.update(it.rejected_prs)
                if it_batch_block:
                    owner_batch_block = True
            if empty_scope_item is not None or (not owner_rejected_prs and not owner_batch_block):
                unknown_owners.append(owner)
                bug_diagnostics.append(
                    build_unknown_bug_diagnostic(
                        owner=owner,
                        reason=f"Release rejected by owner {owner} without rejected_prs or batch_block (Fail-Closed)",
                        session_id=(empty_scope_item or item).session_id,
                        release_sha=expected_sha,
                        phase="gate_verify",
                        bug_code=BUG_CODE_MALFORMED_APPROVAL_BLOCK,
                    )
                )
                continue
            rejected_owners.append(owner)
            rejected_prs.update(owner_rejected_prs)
            if owner_batch_block:
                batch_block = True
            continue

    if unknown_owners:
        decision_approvals_list = [it for o in required_all if o in all_by_owner for it in all_by_owner[o]]
        if conflict_owners and set(unknown_owners) <= set(conflict_owners):
            reason = f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflict_owners)))} (Fail-Closed)"
        else:
            reason = f"System/protocol BUG (verdict=UNKNOWN) from owner(s): {', '.join(unknown_owners)} (Fail-Closed)"
        if rejected_owners:
            reason += f"; business REJECT from owner(s): {', '.join(rejected_owners)}"
        return ApprovalGateDecision(
            approved=False,
            reason=reason,
            missing_owners=tuple(missing),
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=(
                tuple(decision_approvals_list)
                if decision_approvals_list
                else tuple(by_owner[o] for o in required_all if o in by_owner)
            ),
            batch_block=batch_block,
            unknown_owners=tuple(unknown_owners),
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(bug_diagnostics),
        )

    # Stage-1 short-circuit: when all Stage-1 module owners responded and at least one
    # returned a valid business REJECT, Stage-2 chief_owner is intentionally not dispatched.
    # Any other missing required owner (e.g. a missing Stage-1 module owner, or missing
    # chief_owner with no rejection) is a Fail-Closed protocol BUG (verdict=UNKNOWN).
    is_stage1_reject_short_circuit = bool(rejected_owners) and set(missing) == {chief_owner.upper()}
    if missing and not is_stage1_reject_short_circuit:
        decision_approvals_list = [it for o in required_all if o in all_by_owner for it in all_by_owner[o]]
        reason = f"Missing required release approval(s): {', '.join(missing)}"
        if rejected_owners:
            reason += f"; business REJECT from owner(s): {', '.join(rejected_owners)}"
        return ApprovalGateDecision(
            approved=False,
            reason=reason,
            missing_owners=tuple(missing),
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=(
                tuple(decision_approvals_list)
                if decision_approvals_list
                else tuple(by_owner[o] for o in required_all if o in by_owner)
            ),
            batch_block=batch_block,
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(
                build_unknown_bug_diagnostic(
                    owner=o,
                    reason=f"Owner {o}: missing required release approval",
                    release_sha=expected_sha,
                    phase="gate_verify",
                    bug_code=BUG_CODE_MISSING_APPROVAL_BLOCK,
                )
                for o in missing
            ),
        )

    if rejected_owners:
        return _build_rejected_decision(
            required_all=required_all,
            all_by_owner=all_by_owner,
            by_owner=by_owner,
            rejected_owners=rejected_owners,
            rejected_prs=rejected_prs,
            batch_block=batch_block,
        )

    return ApprovalGateDecision(
        approved=True,
        reason=f"All required owners approved ({', '.join(required_all)})",
        approvals=tuple(by_owner[o] for o in required_all),
        verdict=VERDICT_APPROVE,
        verdict_classification=VERDICT_CLASSIFICATION_APPROVED,
    )


def format_approval_blocking_reason(approval_decision: Any) -> str:
    """Format a non-approved decision reason, explicitly tagging verdict=UNKNOWN protocol bugs."""
    raw_reason = str(getattr(approval_decision, "reason", "") or "owner approval denied")
    if (
        getattr(approval_decision, "is_bug", False)
        and "PROTOCOL_BUG" not in raw_reason
        and "verdict=UNKNOWN" not in raw_reason
    ):
        return f"[PROTOCOL_BUG verdict=UNKNOWN] {raw_reason}"
    return raw_reason


def approval_decision_result_fields(approval_decision: Any) -> dict[str, Any]:
    """Return execute-result JSON fields summarizing tri-state approval verdict & bug diagnostics."""
    if approval_decision is None:
        return {
            "approval_status": "no_changes",
            "approval_verdict": None,
            "approval_verdict_classification": None,
            "approval_is_bug": False,
            "approval_bug_diagnostics": [],
        }
    return {
        "approval_status": approval_decision.reason,
        "approval_verdict": getattr(approval_decision, "verdict", None),
        "approval_verdict_classification": getattr(approval_decision, "verdict_classification", None),
        "approval_is_bug": bool(getattr(approval_decision, "is_bug", False)),
        "approval_bug_diagnostics": list(getattr(approval_decision, "bug_diagnostics", ()) or ()),
    }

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
_UNANCHORED_VERDICT_CONFLICT_RE = re.compile(rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b", re.IGNORECASE)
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
_SAFE_HTML_INLINE_TAG_START_RE = re.compile(
    r"</?(?:b|strong|em|i|u|s|strike|del|ins|span|font|mark|small|big|sub|sup|kbd|samp|var|cite|q|abbr|a|p|div|li|td|th|h[1-6]|br|wbr)(?=[\s/>])",
    re.IGNORECASE,
)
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


def _strip_safe_html_inline_tags(text: str) -> str:
    """Strip safe inline HTML tags using quote-aware O(N) scanning."""
    out: list[str] = []
    pos = 0
    last = 0
    next_gt = -2
    memo: list[Any] = [-2, -2, set(), -2]
    while True:
        m = _SAFE_HTML_INLINE_TAG_START_RE.search(text, pos)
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
        last = pos = tag_end + 1
    if last == 0:
        return text
    out.append(text[last:])
    return "".join(out)


def _normalize_conflict_text(text: str) -> str:
    """Normalize line breaks, NFKD + Mn/Cf invisible chars, homoglyphs, and safe inline HTML tags."""
    if "&" in text:
        text = html.unescape(text)
    norm = _LINE_BREAK_RE.sub("\n", text)
    if not norm.isascii():
        norm = "".join(ch for ch in unicodedata.normalize("NFKD", norm) if ch not in _EXTRA_INVISIBLE_CHARS and unicodedata.category(ch) not in ("Mn", "Me", "Mc", "Cf")).translate(_HOMOGLYPH_TRANS)
    if "<" in norm:
        norm = _strip_safe_html_inline_tags(norm)
    return norm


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
        if m is not None and ((check_verdict and _UNANCHORED_VERDICT_CONFLICT_RE.search(line, m.end()) is not None) or (check_phrase and _OWNER_PHRASE_HINT_RE.search(line, m.end()) is not None)):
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
    stripped = strip_code_for_conflict_scan(summary, strip_block_markdown=False)
    if _has_owner_body_conflict(stripped):
        return True
    if any(not ch.isspace() and not unicodedata.category(ch).startswith(("P", "S")) for ch in stripped):
        return False
    return _has_owner_body_conflict(summary.replace("`", ""))
