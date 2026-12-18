#!/usr/bin/env python3
"""Tri-state release approval verdict model, conflict/fence/HTML scanner, and owner prompt builders."""
from __future__ import annotations

import html
import re
import subprocess
import sys
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("owner_verdict", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.owner_verdict", sys.modules[__name__])

from owner_rejection import parse_rejection_scope
from owner_scope_roster import (
    _CONTROL_PLANE_ROOT, _read_repo_file,
    build_release_train_context_line as _build_release_train_context_line,
    build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
    build_stage1_roster_block as _build_stage1_roster_block, compute_owner_domain_scope_fingerprint,
    normalize_repo_id, sanitize_path_for_prompt,
)
from release_train_drift_gate import log_domain_prompt_scope, scope_owner_review_context
from release_train_eleven_questions import (
    _ASCII_NON_LF_RE, _AUTH_LT_SECOND_CHARS, _FENCE_LINE_RE, _LINE_BREAK_CHARS, _LINE_BREAK_RE,
    _NEXT_INTERESTING_NO_HTML_RE, _NEXT_INTERESTING_RE, _find_closing_backticks, _find_html_comment_end,
    _find_html_tag_end, _has_auth_html_marker, _has_html_for_scan, _next_interesting_bt_only,
    _next_line_span, _scan_closed_fence, _skip_auth_html_block, _skip_blockquote_lines, _strip_non_authoritative_text,
    _try_skip_inline_html_tag, extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets,
    strip_code_for_conflict_scan, strip_leading_yaml_frontmatter, strip_non_authoritative_block_markdown,
    strip_non_authoritative_both_with_meta, validate_eleven_questions_reply,
)
from release_train_prompt_budget import enforce_owner_prompt_byte_budget

import _owner_verdict_conflict_scan as _conflict_scan
import _owner_verdict_prompts as _prompts
from _owner_verdict_conflict_scan import (
    _OWNER_BODY_CONFLICT_RE,
    _has_outside_backtick_verdict_line_conflict,
    _has_owner_body_conflict,
    _summary_has_body_conflict,
    has_outside_body_rejection_conflict,
)
from _owner_verdict_prompts import (
    CORE_TWELVE_QUESTIONS,
    DEFAULT_GLOBAL_CONTRACT_PATH,
    _GLOBAL_CONTRACT_V2_FALLBACK,
    _contains_release_approval_ban,
    _is_stale_ai_only_global_contract,
    build_owner_review_prompt,
    build_pr_review_prompt,
    build_v4_mission_block,
    build_v4_review_protocol_block,
)

for _submod in (_conflict_scan, _prompts):
    for _name, _val in vars(_submod).items():
        if not _name.startswith("__") and _name not in globals():
            globals()[_name] = _val
del _submod, _name, _val

VERDICT_APPROVE = "APPROVE"
VERDICT_REJECT = "REJECT"
VERDICT_UNKNOWN = "UNKNOWN"
VERDICT_CLASSIFICATION_APPROVED = "approved"
VERDICT_CLASSIFICATION_BUSINESS_REJECT = "business_reject"
VERDICT_CLASSIFICATION_BUG = "bug"

BUG_CODE_MISSING_APPROVAL_BLOCK = "missing_approval_block"
BUG_CODE_INVALID_VERDICT_TOKEN = "invalid_verdict_token"
BUG_CODE_EXPLICIT_UNKNOWN_VERDICT = "explicit_unknown_verdict"
BUG_CODE_BINDING_PROTOCOL_ERROR = "binding_protocol_error"
BUG_CODE_MALFORMED_APPROVAL_BLOCK = "malformed_approval_block"
BUG_CODE_CONFLICTING_VERDICT = "conflicting_verdict_declaration"
BUG_CODE_ELEVEN_QUESTIONS = "eleven_questions_protocol_error"
BUG_CODE_DISPATCH_PROTOCOL = "dispatch_protocol_error"
BUG_CODE_UNKNOWN = "unknown_protocol_bug"
KNOWN_UNKNOWN_BUG_CODES = frozenset({
    BUG_CODE_MISSING_APPROVAL_BLOCK, BUG_CODE_INVALID_VERDICT_TOKEN, BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
    BUG_CODE_BINDING_PROTOCOL_ERROR, BUG_CODE_MALFORMED_APPROVAL_BLOCK, BUG_CODE_CONFLICTING_VERDICT,
    BUG_CODE_ELEVEN_QUESTIONS, BUG_CODE_DISPATCH_PROTOCOL, BUG_CODE_UNKNOWN,
})

# --- Fence Scanner & Wrapper Stripping ---

_BLOCK_OWNER_KEY_RE = re.compile(r"^\s*owner\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_SHA_KEY_RE = re.compile(r"^\s*release_sha\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_OWNER_VAL_RE = re.compile(r"^`?([A-Za-z0-9_-]+)`?$")
_BLOCK_SHA_VAL_RE = re.compile(r"^`?([0-9a-fA-F]{40})`?$")
_CLOSE_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
_OPEN_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[a-zA-Z0-9_-]*[ \t]*$")
_INNER_APPROVAL_HEADER_RE = re.compile(r"^[ \t]*AIMBA_RELEASE_APPROVAL[ \t]*:", re.IGNORECASE)
APPROVAL_BLOCK_RE = re.compile(
    r"AIMBA_RELEASE_APPROVAL\s*:\s*(?P<body>(?:(?!\s*AIMBA_RELEASE_APPROVAL\s*:)[^\n]*\n?){1,12})", re.IGNORECASE,
)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})
_DECORATIVE_APPROVAL_WRAPPER_TAG_RE = re.compile(
    r"</?(?:escape|box|badge)(?:(?=[ \t/>])(?:[^\"'<>\r\n]|\"[^\"\r\n]*\"|\'[^\'\r\n]*\')*)?>", re.IGNORECASE,
)

def strip_non_authoritative_markdown(text: str) -> str:
    return _strip_non_authoritative_text(text)

def strip_approval_wrapper_tags(text: str, *, preserve_inline_backticks: bool = False, mask_fn: Any = None) -> str:
    if not text or "<" not in text:
        return text
    if not preserve_inline_backticks or "`" not in text:
        return _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.sub("", text)
    masked = (mask_fn or mask_inline_backticks_preserving_offsets)(text)
    if "<" not in masked:
        return text
    out, last = [], 0
    for m in _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.finditer(masked):
        out.append(text[last:m.start()])
        last = m.end()
    return text if last == 0 else "".join((*out, text[last:]))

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

@dataclass(frozen=True)
class _FencedApprovalScan:
    trailing: _TrailingFenceMatch | None = None
    closed_inners: tuple[str, ...] = ()

def _ends_with_closing_fence_line(trimmed: str) -> bool:
    k = len(trimmed) - 1
    while k >= 0 and trimmed[k] not in _LINE_BREAK_CHARS:
        k -= 1
    return k >= 0 and _CLOSE_FENCE_LINE_RE.match(trimmed[k + 1:]) is not None

def _extract_trailing_fence_inner(trimmed: str, next_start: int, close_start: int) -> str:
    ie = close_start
    if ie >= next_start + 2 and trimmed[ie - 2:ie] == "\r\n":
        ie -= 2
    elif ie > next_start and trimmed[ie - 1] in _LINE_BREAK_CHARS:
        ie -= 1
    return trimmed[next_start:ie]

def _extract_fenced_approval_inner(
    trimmed: str, open_line: str, next_start: int, close_start: int, close_end: int,
) -> str | None:
    if not _OPEN_FENCE_LINE_RE.match(open_line) or not _CLOSE_FENCE_LINE_RE.match(trimmed[close_start:close_end]):
        return None
    raw_in = _extract_trailing_fence_inner(trimmed, next_start, close_start)
    inner = strip_approval_wrapper_tags(raw_in, preserve_inline_backticks=True)
    if inner != raw_in:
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
    nxt = trimmed[i + 1:i + 2]
    if has_auth_html:
        if nxt == "!" and trimmed.startswith("--", i + 2):
            nxt_i = _find_html_comment_end(trimmed, i)
            return (-1 if nxt_i == -1 else nxt_i), next_gt
        if nxt in _AUTH_LT_SECOND_CHARS:
            nxt_i, next_gt = _skip_auth_html_block(trimmed, i, next_gt)
            if nxt_i != -2:
                return nxt_i, next_gt
    if nxt and (nxt.isalpha() or nxt in "/!?"):
        te, next_gt = _try_skip_inline_html_tag(trimmed, i, next_gt, tag_memo, cdata_cursor)
        if te != -1:
            return te + 1, next_gt
    return -2, next_gt

def _skip_inline_backticks_at(trimmed: str, i: int, n: int) -> int:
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
    trimmed = (text or "").rstrip()
    if not trimmed or ("`" not in trimmed and "~" not in trimmed) or "aimba_release_approval" not in trimmed.lower():
        return _FencedApprovalScan()
    n, i, next_gt = len(trimmed), 0, -2
    has_auth_html = _has_auth_html_marker(trimmed)
    has_html = _has_html_for_scan(trimmed, has_auth_html)
    bt_only = (not has_html) and (">" not in trimmed) and ("~" not in trimmed)
    lf_only = trimmed.isascii() and _ASCII_NON_LF_RE.search(trimmed) is None
    next_re = _NEXT_INTERESTING_RE if has_html else _NEXT_INTERESTING_NO_HTML_RE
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
                cs, ce, after_close = closed
                inner = _extract_fenced_approval_inner(trimmed, line, next_start, cs, ce)
                if inner is not None:
                    closed_inners.append(inner)
                if after_close >= n:
                    trailing = _TrailingFenceMatch(i, inner) if inner is not None else None
                    return _FencedApprovalScan(trailing=trailing, closed_inners=tuple(closed_inners))
                i = after_close
                continue
        if has_html and trimmed[i] == "<":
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
    trimmed = (text or "").rstrip()
    if not trimmed or not _ends_with_closing_fence_line(trimmed):
        return None
    return scan_authoritative_fenced_approvals(trimmed).trailing

class _TrailingFencedApprovalMatcher:
    def search(self, text: str) -> _TrailingFenceMatch | None:
        return find_trailing_fenced_approval(text)

_TRAILING_FENCED_APPROVAL_RE = _TrailingFencedApprovalMatcher()

def block_targets_owner_sha(block_body: str, *, expected_owner: str, expected_sha: str) -> bool:
    owners, shas, bad_o, bad_s = [], [], False, False
    for line in (block_body or "").splitlines():
        om = _BLOCK_OWNER_KEY_RE.match(line)
        if om is not None:
            vm = _BLOCK_OWNER_VAL_RE.match(om.group(1).strip())
            owners.append(vm.group(1).upper()) if vm is not None else (bad_o := True)
            continue
        sm = _BLOCK_SHA_KEY_RE.match(line)
        if sm is not None:
            vm = _BLOCK_SHA_VAL_RE.match(sm.group(1).strip())
            shas.append(vm.group(1).lower()) if vm is not None else (bad_s := True)
    if not (owners or shas or bad_o or bad_s):
        return False
    return (bad_o or not owners or expected_owner.upper() in owners) and (bad_s or not shas or expected_sha.lower() in shas)

def filter_target_approval_matches(matches: Sequence[re.Match[str]], *, expected_owner: str, expected_sha: str) -> list[re.Match[str]]:
    return [m for m in matches if block_targets_owner_sha(m.group("body"), expected_owner=expected_owner, expected_sha=expected_sha)]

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
    ignore_other_target_blocks: bool, expected_owner: str, expected_sha: str, mask_fn: Any = None,
) -> str:
    _mask = mask_fn or mask_inline_backticks_preserving_offsets
    if used_trailing_fence and tf_match is not None:
        inner = tf_match.group("inner")
        all_in = list(APPROVAL_BLOCK_RE.finditer(inner))
        tgt_in = filter_target_approval_matches(all_in, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_in
        in_start = tgt_in[-1].start() if tgt_in else 0
        prev_end = max((_approval_match_kv_end(m) for m in all_in if m.start() < in_start), default=None)
        if prev_end is not None:
            return inner[prev_end:in_start]
        pre_clean = strip_non_authoritative_block_markdown(raw_text[:tf_match.start()])
        pre_blocks = list(APPROVAL_BLOCK_RE.finditer(_mask(pre_clean)))
        return pre_clean[_approval_match_kv_end(pre_blocks[-1]):] if pre_blocks else pre_clean
    bc = strip_approval_wrapper_tags(strip_non_authoritative_block_markdown(raw_text), preserve_inline_backticks=True, mask_fn=_mask)
    all_m = list(APPROVAL_BLOCK_RE.finditer(_mask(bc)))
    bm = filter_target_approval_matches(all_m, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_m
    bs = bm[-1].start() if bm else 0
    return bc[max((_approval_match_kv_end(m) for m in all_m if m.start() < bs), default=0):bs]

# --- Tri-State Verdict Model & Verification ---

def classify_verdict(verdict: str | None) -> tuple[str, str, bool]:
    norm = str(verdict or "").strip().upper()
    if norm == VERDICT_APPROVE:
        return VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, False
    if norm == VERDICT_REJECT:
        return VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT, False
    return VERDICT_UNKNOWN, VERDICT_CLASSIFICATION_BUG, True

def classify_unknown_bug_code(reason: str = "", *, structured_code: str | None = None) -> str:
    nc = str(structured_code or "").strip().lower()
    if nc in KNOWN_UNKNOWN_BUG_CODES:
        return nc
    low = str(reason or "").strip().lower()
    if not low:
        return BUG_CODE_UNKNOWN
    if "missing authoritative aimba_release_approval" in low or "missing aimba_release_approval" in low:
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    if "explicit unknown verdict" in low:
        return BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
    if "invalid verdict" in low:
        return BUG_CODE_INVALID_VERDICT_TOKEN
    if any(t in low for t in ("session_id", "owner mismatch", "release_sha mismatch", "reused approval session", "collides with pr worker session")):
        return BUG_CODE_BINDING_PROTOCOL_ERROR
    if any(t in low for t in ("unknown field", "duplicate field", "missing required field", "empty summary", "boilerplate", "rejected_prs", "batch_block")):
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if any(t in low for t in ("conflicting aimba_release_approval blocks", "conflicting rejection phrase", "conflicting approvals")):
        return BUG_CODE_CONFLICTING_VERDICT
    if any(t in low for t in ("eleven", "11", "q1", "question")):
        return BUG_CODE_ELEVEN_QUESTIONS
    if any(t in low for t in ("exited with status", "verified_conversation_id", "empty dispatch", "dispatch failed", "eval_cmd")):
        return BUG_CODE_DISPATCH_PROTOCOL
    if "malformed" in low:
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if "missing required release approval" in low:
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    return BUG_CODE_UNKNOWN

def build_unknown_bug_diagnostic(
    *, owner: str, reason: str, pr_number: int | None = None, session_id: str | None = None,
    release_sha: str = "", phase: str = "parse", bug_code: str | None = None,
) -> dict[str, Any]:
    return {
        "verdict": VERDICT_UNKNOWN, "verdict_classification": VERDICT_CLASSIFICATION_BUG, "is_bug": True,
        "bug_code": classify_unknown_bug_code(reason, structured_code=bug_code),
        "owner": str(owner or "").strip().upper(), "pr_number": pr_number,
        "session_id": str(session_id or "").strip() or None, "release_sha": str(release_sha or "").strip(),
        "phase": str(phase or "parse").strip(), "reason": str(reason or "").strip(),
    }

@dataclass(frozen=True)
class OwnerApproval:
    owner: str
    release_sha: str
    session_id: str
    verdict: str
    rejected_prs: tuple[int, ...] = ()
    summary: str = ""
    batch_block: bool = False
    verdict_classification: str = ""
    bug_code: str = ""
    reused_session_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        nv, dc, _ = classify_verdict(self.verdict)
        if not self.verdict_classification:
            object.__setattr__(self, "verdict_classification", dc)
        if nv == VERDICT_UNKNOWN and not self.bug_code:
            object.__setattr__(self, "bug_code", classify_unknown_bug_code(self.summary))

    @property
    def is_bug(self) -> bool:
        return str(self.verdict or "").strip().upper() not in (VERDICT_APPROVE, VERDICT_REJECT) or self.verdict_classification == VERDICT_CLASSIFICATION_BUG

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
    verdict: str = ""
    verdict_classification: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.verdict:
            if self.approved:
                dv = VERDICT_APPROVE
            elif self.unknown_owners or self.bug_diagnostics:
                dv = VERDICT_UNKNOWN
            elif (self.rejected_owners or self.rejected_prs) and not self.missing_owners:
                dv = VERDICT_REJECT
            else:
                dv = VERDICT_UNKNOWN
            object.__setattr__(self, "verdict", dv)
        if not self.verdict_classification:
            object.__setattr__(self, "verdict_classification", classify_verdict(self.verdict)[1])

    @property
    def is_bug(self) -> bool:
        return self.verdict == VERDICT_UNKNOWN or self.verdict_classification == VERDICT_CLASSIFICATION_BUG or bool(self.unknown_owners) or bool(self.bug_diagnostics)

def verify_all_owner_approvals(
    required_module_owners: Sequence[str], chief_owner: str, approvals: Sequence[OwnerApproval],
    *, expected_sha: str, forbidden_sessions: Sequence[str] = (),
) -> ApprovalGateDecision:
    req_all = [o.upper() for o in required_module_owners] + [chief_owner.upper()]
    req_set = frozenset(req_all)
    all_by: dict[str, list[OwnerApproval]] = {}
    for item in approvals:
        if item.release_sha == expected_sha:
            all_by.setdefault(item.owner.upper(), []).append(item)
    conflicts: list[str] = []
    conflict_prs: set[int] = set()
    by_owner: dict[str, OwnerApproval] = {}
    for ow, items in all_by.items():
        if len({classify_verdict(it.verdict)[0] for it in items}) > 1:
            in_sc = ow in req_set
            if in_sc:
                conflicts.append(ow)
            for it in items:
                if classify_verdict(it.verdict)[0] != VERDICT_APPROVE:
                    if in_sc:
                        conflict_prs.update(it.rejected_prs)
                    by_owner[ow] = it
        else:
            by_owner[ow] = items[-1]

    missing = [o for o in req_all if o not in by_owner]
    rej_owners: list[str] = []
    unk_owners: list[str] = []
    diags: list[dict[str, Any]] = []
    rej_prs: set[int] = set()
    batch_block = False
    used_sids: set[str] = set()
    forbidden = {s.strip().lower() for s in forbidden_sessions if s and s.strip()}

    def _binding_bug(ow: str, reason: str, sid: str) -> ApprovalGateDecision:
        return ApprovalGateDecision(
            approved=False, reason=reason, unknown_owners=(ow,), approvals=tuple(by_owner[o] for o in req_all if o in by_owner),
            verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=(build_unknown_bug_diagnostic(owner=ow, reason=reason, session_id=sid, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_BINDING_PROTOCOL_ERROR),),
        )

    for ow in req_all:
        o_items = all_by.get(ow, [])
        unk_items = [it for it in o_items if it.is_bug or classify_verdict(it.verdict)[0] == VERDICT_UNKNOWN]
        if unk_items:
            unk_owners.append(ow)
            for it in unk_items:
                diags.append(build_unknown_bug_diagnostic(owner=ow, reason=it.summary or f"Owner {ow} returned UNKNOWN verdict", session_id=it.session_id, release_sha=expected_sha, phase="gate_verify", bug_code=it.bug_code or None))
            continue
        if ow in conflicts:
            unk_owners.append(ow)
            rej_prs.update(conflict_prs)
            batch_block = True
            diags.append(build_unknown_bug_diagnostic(owner=ow, reason=f"Conflicting approvals across comments/sessions for owner {ow}", session_id=by_owner[ow].session_id if ow in by_owner else None, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_CONFLICTING_VERDICT))
            continue
        item = by_owner.get(ow)
        if item is None:
            continue
        o_items = o_items or [item]
        for it in o_items:
            sids = _approval_session_ids(it)
            if not sids:
                return _binding_bug(ow, f"Owner {ow} missing non-empty session_id (Fail-Closed)", "")
            for sid in sids:
                sl = sid.lower()
                if sl in forbidden:
                    return _binding_bug(ow, f"Owner {ow} session {sid!r} collides with PR worker session", sid)
                if sl in used_sids:
                    return _binding_bug(ow, f"Owner {ow} reused approval session {sid!r}", sid)
        used_sids.update(sid.lower() for it in o_items for sid in _approval_session_ids(it))
        if classify_verdict(item.verdict)[0] == VERDICT_REJECT:
            o_prs: set[int] = set()
            o_bb = False
            empty_it: OwnerApproval | None = None
            for it in o_items:
                ib = bool(getattr(it, "batch_block", False))
                if not it.rejected_prs and not ib:
                    empty_it = empty_it or it
                o_prs.update(it.rejected_prs)
                if ib:
                    o_bb = True
            if empty_it is not None or (not o_prs and not o_bb):
                unk_owners.append(ow)
                diags.append(build_unknown_bug_diagnostic(owner=ow, reason=f"Release rejected by owner {ow} without rejected_prs or batch_block (Fail-Closed)", session_id=(empty_it or item).session_id, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_MALFORMED_APPROVAL_BLOCK))
                continue
            rej_owners.append(ow)
            rej_prs.update(o_prs)
            batch_block = batch_block or o_bb

    if unk_owners:
        dal = [it for o in req_all if o in all_by for it in all_by[o]]
        reason = (f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflicts)))} (Fail-Closed)" if conflicts and set(unk_owners) <= set(conflicts) else f"System/protocol BUG (verdict=UNKNOWN) from owner(s): {', '.join(unk_owners)} (Fail-Closed)")
        if rej_owners:
            reason += f"; business REJECT from owner(s): {', '.join(rej_owners)}"
        return ApprovalGateDecision(
            approved=False, reason=reason, missing_owners=tuple(missing), rejected_owners=tuple(rej_owners),
            rejected_prs=tuple(sorted(rej_prs)), approvals=tuple(dal) if dal else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, unknown_owners=tuple(unk_owners), verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG, bug_diagnostics=tuple(diags),
        )

    if missing and not (bool(rej_owners) and set(missing) == {chief_owner.upper()}):
        dal = [it for o in req_all if o in all_by for it in all_by[o]]
        reason = f"Missing required release approval(s): {', '.join(missing)}" + (f"; business REJECT from owner(s): {', '.join(rej_owners)}" if rej_owners else "")
        return ApprovalGateDecision(
            approved=False, reason=reason, missing_owners=tuple(missing), rejected_owners=tuple(rej_owners),
            rejected_prs=tuple(sorted(rej_prs)), approvals=tuple(dal) if dal else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(build_unknown_bug_diagnostic(owner=o, reason=f"Owner {o}: missing required release approval", release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_MISSING_APPROVAL_BLOCK) for o in missing),
        )

    if rej_owners:
        rej_apps: list[OwnerApproval] = []
        for o in req_all:
            if o in rej_owners and o in all_by:
                rej_apps.extend(all_by[o])
            elif o in by_owner:
                rej_apps.append(by_owner[o])
        return ApprovalGateDecision(
            approved=False, reason=f"Release rejected by owner(s): {', '.join(rej_owners)}",
            rejected_owners=tuple(rej_owners), rejected_prs=tuple(sorted(rej_prs)),
            approvals=tuple(rej_apps) if rej_apps else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, verdict=VERDICT_REJECT, verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT,
        )

    return ApprovalGateDecision(
        approved=True, reason=f"All required owners approved ({', '.join(req_all)})",
        approvals=tuple(by_owner[o] for o in req_all), verdict=VERDICT_APPROVE, verdict_classification=VERDICT_CLASSIFICATION_APPROVED,
    )

def format_approval_blocking_reason(approval_decision: Any) -> str:
    raw = str(getattr(approval_decision, "reason", "") or "owner approval denied")
    if getattr(approval_decision, "is_bug", False) and "PROTOCOL_BUG" not in raw and "verdict=UNKNOWN" not in raw:
        return f"[PROTOCOL_BUG verdict=UNKNOWN] {raw}"
    return raw

def approval_decision_result_fields(approval_decision: Any) -> dict[str, Any]:
    if approval_decision is None:
        return {"approval_status": "no_changes", "approval_verdict": None, "approval_verdict_classification": None, "approval_is_bug": False, "approval_bug_diagnostics": []}
    return {
        "approval_status": approval_decision.reason,
        "approval_verdict": getattr(approval_decision, "verdict", None),
        "approval_verdict_classification": getattr(approval_decision, "verdict_classification", None),
        "approval_is_bug": bool(getattr(approval_decision, "is_bug", False)),
        "approval_bug_diagnostics": list(getattr(approval_decision, "bug_diagnostics", ()) or ()),
    }

# --- Approval Block Parsers ---

_BOILERPLATE_SUMMARIES = frozenset({"ok", "lgtm", "looks good", "looks good to me", "approved", "approve", "pass", "passed", "good", "fine", "yes", "ship it", "none", "na"})
_SESSION_PLACEHOLDERS = frozenset({"not_available", "n/a", "auto"})

def _parse_single_approval_block_with_code(
    body: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str, str]:
    fields: dict[str, str] = {}
    extra: list[str] = []
    seen_non_kv = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra.append(line)
            if fields:
                seen_non_kv = True
            continue
        k = m.group(1).strip().lower()
        if k not in _ALLOWED_APPROVAL_KEYS:
            return None, f"Owner {expected_owner}: unknown field {k!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
        if k in fields:
            return None, f"Owner {expected_owner}: duplicate field {k!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
        if seen_non_kv:
            extra.append(line)
            continue
        fields[k] = m.group(2).strip() if k == "summary" else m.group(2).strip().strip("`")

    tsid = (expected_session_id or "").strip()
    if require_expected_session_id and not tsid:
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR
    req_keys = (_ALLOWED_APPROVAL_KEYS - {"session_id"}) if tsid else _ALLOWED_APPROVAL_KEYS
    missing_k = sorted(req_keys - set(fields))
    if missing_k:
        return None, f"Owner {expected_owner}: missing required field(s) {', '.join(missing_k)} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK

    owner, sha, verdict, summary = fields["owner"].upper(), fields["release_sha"], fields["verdict"].upper(), fields["summary"].strip()
    sid_omit, sid = "session_id" not in fields, fields.get("session_id", "")
    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}", BUG_CODE_BINDING_PROTOCOL_ERROR
    if sha != expected_sha:
        return None, f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})", BUG_CODE_BINDING_PROTOCOL_ERROR
    sid_ph = sid.strip().lower() in _SESSION_PLACEHOLDERS
    if tsid:
        if sid_omit or sid_ph:
            sid = tsid
        elif sid != tsid:
            return None, f"Owner {expected_owner}: session_id mismatch ({sid!r} != dispatcher {tsid!r})", BUG_CODE_BINDING_PROTOCOL_ERROR
    elif not sid or sid.startswith("<") or sid_ph:
        return None, f"Owner {expected_owner}: missing valid session_id", BUG_CODE_BINDING_PROTOCOL_ERROR
    if verdict == VERDICT_UNKNOWN:
        if not summary:
            return None, f"Owner {expected_owner}: explicit UNKNOWN verdict missing evidence-gap summary (Fail-Closed)", BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
        return None, f"Owner {expected_owner}: explicit UNKNOWN verdict (Fail-Closed): {summary}", BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
    if verdict not in (VERDICT_APPROVE, VERDICT_REJECT):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}", BUG_CODE_INVALID_VERDICT_TOKEN
    if not summary:
        return None, f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == VERDICT_APPROVE:
        ns = " ".join("".join(c for c in summary.lower() if not unicodedata.category(c).startswith(("P", "S"))).split())
        if ns in _BOILERPLATE_SUMMARIES or len(re.sub(r"\s", "", summary.replace("`", ""))) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    parsed_rej, is_bb, sc_reason = parse_rejection_scope(fields["rejected_prs"].strip(), verdict=verdict, expected_owner=expected_owner)
    if parsed_rej is None:
        return None, sc_reason, BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == VERDICT_APPROVE and extra:
        et = "\n".join(extra)
        se = strip_code_for_conflict_scan(et, strip_block_markdown=False)
        if _has_owner_body_conflict(se) or has_outside_body_rejection_conflict(se) or _has_outside_backtick_verdict_line_conflict(et):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    if verdict == VERDICT_APPROVE and _summary_has_body_conflict(summary):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    return OwnerApproval(owner=owner, release_sha=sha, session_id=sid, verdict=verdict, rejected_prs=parsed_rej, summary=summary, batch_block=is_bb), "OK", ""

def _collect_approval_candidates(
    auth_text: str,
    block_auth_text: str,
    tf_match: Any | None,
    closed_fenced_inners: Sequence[str] = (),
    *,
    expected_owner: str,
    expected_sha: str,
    ignore_other_target_blocks: bool,
) -> tuple[list[str], list[str], bool]:
    """Collect all authoritative unfenced and fenced approval block bodies into one unified list."""
    def _select(src: str) -> list[re.Match[str]]:
        found = list(APPROVAL_BLOCK_RE.finditer(src))
        if ignore_other_target_blocks:
            return filter_target_approval_matches(found, expected_owner=expected_owner, expected_sha=expected_sha)
        return found

    body_matches = _select(auth_text)
    bc_matches = _select(mask_inline_backticks_preserving_offsets(block_auth_text)) if body_matches else []
    use_bc = len(bc_matches) == len(body_matches)
    candidate_bodies = [
        block_auth_text[bc_matches[i].start("body"):bc_matches[i].end("body")] if use_bc else m.group("body")
        for i, m in enumerate(body_matches)
    ]
    fenced_inners: list[str] = []
    used_tf = False
    fenced_sources = closed_fenced_inners if (tf_match is not None or body_matches) else ()
    last_idx = len(fenced_sources) - 1
    for idx, inner in enumerate(fenced_sources):
        if any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
            continue
        fenced_matches = _select(inner)
        if not fenced_matches:
            continue
        candidate_bodies.extend(m.group("body") for m in fenced_matches)
        fenced_inners.append(inner)
        if tf_match is not None and idx == last_idx:
            used_tf = True
    return candidate_bodies, fenced_inners, used_tf

def _has_outside_approval_conflict(auth_text: str, block_auth_text: str, fenced_inners: Sequence[str]) -> bool:
    """Uniformly scan all authoritative prose outside approval blocks for conflicting rejection signals."""
    out_t = APPROVAL_BLOCK_RE.sub("", auth_text)
    bout = out_t if block_auth_text is auth_text else APPROVAL_BLOCK_RE.sub("", block_auth_text)
    iout = "\n".join(APPROVAL_BLOCK_RE.sub("", src) for src in fenced_inners)
    bcs = strip_code_for_conflict_scan(bout, strip_block_markdown=False)
    return (
        has_outside_body_rejection_conflict(out_t)
        or (bool(iout) and has_outside_body_rejection_conflict(iout))
        or _has_outside_backtick_verdict_line_conflict(bout)
        or _has_outside_backtick_verdict_line_conflict(iout)
        or (bcs != out_t and has_outside_body_rejection_conflict(bcs))
    )

def _parse_owner_approval_with_code(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
    require_eleven_questions: bool = False, ignore_other_target_blocks: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
) -> tuple[OwnerApproval | None, str, str]:
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR
    raw = text or ""
    allow_tf = bool(require_expected_session_id) if allow_trailing_fenced_approval is None else bool(allow_trailing_fenced_approval)
    fenced_scan = scan_authoritative_fenced_approvals(raw)
    pre_tf = fenced_scan.trailing if allow_tf else None
    auth, block_auth, aborted = strip_non_authoritative_both_with_meta(raw[:pre_tf.start()] if pre_tf is not None else raw)
    auth = strip_approval_wrapper_tags(auth)
    block_auth = strip_approval_wrapper_tags(block_auth, preserve_inline_backticks=True, mask_fn=mask_inline_backticks_preserving_offsets)
    tf_match = pre_tf if (allow_tf and not aborted) else None
    closed_fenced_inners = fenced_scan.closed_inners
    candidate_bodies, fenced_inners, used_tf = _collect_approval_candidates(
        auth, block_auth, tf_match, closed_fenced_inners,
        expected_owner=expected_owner, expected_sha=expected_sha,
        ignore_other_target_blocks=ignore_other_target_blocks,
    )
    if not candidate_bodies:
        if _has_owner_body_conflict(strip_code_for_conflict_scan(block_auth, strip_block_markdown=False)):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block", BUG_CODE_MISSING_APPROVAL_BLOCK

    parsed_blocks: list[OwnerApproval] = []
    for bslice in candidate_bodies:
        item, reason, code = _parse_single_approval_block_with_code(bslice, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id)
        if item is None:
            if "summary must cite concrete review rationale" in reason or code == BUG_CODE_EXPLICIT_UNKNOWN_VERDICT:
                return None, reason, code
            return None, f"Owner {expected_owner}: malformed/conflicting AIMBA_RELEASE_APPROVAL block ({reason})", code
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting AIMBA_RELEASE_APPROVAL blocks ({sorted(verdicts)})", BUG_CODE_CONFLICTING_VERDICT
    chosen = parsed_blocks[-1]
    if chosen.verdict == VERDICT_APPROVE and _has_outside_approval_conflict(auth, block_auth, fenced_inners):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
    if aborted:
        return None, f"Owner {expected_owner}: truncated response with unclosed non-authoritative fence or HTML block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if require_eleven_questions:
        eq_p = _extract_eleven_questions_prefix(raw, tf_match=tf_match, used_trailing_fence=used_tf, ignore_other_target_blocks=ignore_other_target_blocks, expected_owner=expected_owner, expected_sha=expected_sha, mask_fn=mask_inline_backticks_preserving_offsets)
        ok_q, q_r = validate_eleven_questions_reply(eq_p, expected_owner=expected_owner, pre_sliced=True)
        if not ok_q:
            return None, q_r, BUG_CODE_ELEVEN_QUESTIONS
    return chosen, "OK", ""

def parse_owner_approval(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False, require_eleven_questions: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
) -> tuple[OwnerApproval | None, str]:
    parsed, reason, _ = _parse_owner_approval_with_code(text, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id, require_eleven_questions=require_eleven_questions, allow_trailing_fenced_approval=allow_trailing_fenced_approval)
    return parsed, reason

_ORIGINAL_PARSE_OWNER_APPROVAL = parse_owner_approval

def parse_owner_approval_tristate(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
    require_eleven_questions: bool = False, ignore_other_target_blocks: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
) -> tuple[OwnerApproval, str]:
    if parse_owner_approval is _ORIGINAL_PARSE_OWNER_APPROVAL:
        parsed, reason, code = _parse_owner_approval_with_code(text, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id, require_eleven_questions=require_eleven_questions, ignore_other_target_blocks=ignore_other_target_blocks, allow_trailing_fenced_approval=allow_trailing_fenced_approval)
    else:
        kw: dict[str, Any] = {
            "expected_owner": expected_owner,
            "expected_sha": expected_sha,
            "expected_session_id": expected_session_id,
            "require_expected_session_id": require_expected_session_id,
            "require_eleven_questions": require_eleven_questions,
        }
        if allow_trailing_fenced_approval is not None:
            kw["allow_trailing_fenced_approval"] = allow_trailing_fenced_approval
        parsed, reason = parse_owner_approval(text, **kw)
        code = ""
    if parsed is not None:
        return parsed, reason
    return OwnerApproval(
        owner=str(expected_owner or "").strip().upper(), release_sha=str(expected_sha or "").strip(),
        session_id=str(expected_session_id or "").strip(), verdict=VERDICT_UNKNOWN, rejected_prs=(),
        summary=reason, batch_block=False, verdict_classification=VERDICT_CLASSIFICATION_BUG,
        bug_code=classify_unknown_bug_code(reason, structured_code=code),
    ), reason
