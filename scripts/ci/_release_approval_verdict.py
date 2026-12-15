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
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Sequence

sys.modules.setdefault("_release_approval_verdict", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_approval_verdict", sys.modules[__name__])

try:
    from scripts.ci.release_train_eleven_questions import (
        _FENCE_LINE_RE,
        mask_inline_backticks_preserving_offsets,
        strip_code_for_conflict_scan,
        strip_non_authoritative_block_markdown,
        strip_non_authoritative_both_with_meta,
        validate_eleven_questions_reply,
    )
except ImportError:
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        _FENCE_LINE_RE,
        mask_inline_backticks_preserving_offsets,
        strip_code_for_conflict_scan,
        strip_non_authoritative_block_markdown,
        strip_non_authoritative_both_with_meta,
        validate_eleven_questions_reply,
    )

try:
    from scripts.ci._release_approval_fence import (
        APPROVAL_BLOCK_RE,
        KV_RE,
        _ALLOWED_APPROVAL_KEYS,
        _BLOCK_OWNER_KEY_RE,
        _BLOCK_OWNER_VAL_RE,
        _BLOCK_SHA_KEY_RE,
        _BLOCK_SHA_VAL_RE,
        _CLOSE_FENCE_LINE_RE,
        _INNER_APPROVAL_HEADER_RE,
        _OPEN_FENCE_LINE_RE,
        _TRAILING_FENCED_APPROVAL_RE,
        _TrailingFenceMatch,
        _TrailingFencedApprovalMatcher,
        _approval_match_kv_end,
        _ends_with_closing_fence_line,
        _extract_eleven_questions_prefix,
        _extract_trailing_fence_inner,
        _scan_closed_fence,
        block_targets_owner_sha,
        filter_target_approval_matches,
        find_trailing_fenced_approval,
    )
except ImportError:
    from _release_approval_fence import (  # type: ignore[no-redef]
        APPROVAL_BLOCK_RE,
        KV_RE,
        _ALLOWED_APPROVAL_KEYS,
        _BLOCK_OWNER_KEY_RE,
        _BLOCK_OWNER_VAL_RE,
        _BLOCK_SHA_KEY_RE,
        _BLOCK_SHA_VAL_RE,
        _CLOSE_FENCE_LINE_RE,
        _INNER_APPROVAL_HEADER_RE,
        _OPEN_FENCE_LINE_RE,
        _TRAILING_FENCED_APPROVAL_RE,
        _TrailingFenceMatch,
        _TrailingFencedApprovalMatcher,
        _approval_match_kv_end,
        _ends_with_closing_fence_line,
        _extract_eleven_questions_prefix,
        _extract_trailing_fence_inner,
        _scan_closed_fence,
        block_targets_owner_sha,
        filter_target_approval_matches,
        find_trailing_fenced_approval,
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

try:
    from scripts.ci._release_approval_body_conflict import (
        _OWNER_BODY_CONFLICT_RE,
        _OWNER_BODY_CONFLICT_RAW_RE,
        _OWNER_JSON_CONFLICT_RE,
        _OWNER_VERDICT_LINE_CONFLICT_RE,
        _UNANCHORED_VERDICT_CONFLICT_RE,
        _has_outside_backtick_verdict_line_conflict,
        _has_owner_body_conflict,
        _has_unclosed_html_tag_conflict,
        _normalize_conflict_text,
        _strip_outside_line_prefix,
        _strip_safe_html_inline_tags,
        _summary_has_body_conflict,
        has_outside_body_rejection_conflict,
    )
except ImportError:
    from _release_approval_body_conflict import (  # type: ignore[no-redef]
        _OWNER_BODY_CONFLICT_RE,
        _OWNER_BODY_CONFLICT_RAW_RE,
        _OWNER_JSON_CONFLICT_RE,
        _OWNER_VERDICT_LINE_CONFLICT_RE,
        _UNANCHORED_VERDICT_CONFLICT_RE,
        _has_outside_backtick_verdict_line_conflict,
        _has_owner_body_conflict,
        _has_unclosed_html_tag_conflict,
        _normalize_conflict_text,
        _strip_outside_line_prefix,
        _strip_safe_html_inline_tags,
        _summary_has_body_conflict,
        has_outside_body_rejection_conflict,
    )


_PR_TOKEN_RE = re.compile(r"^(?:PR#?|#)?([1-9]\d*)$")
_BATCH_BLOCK_TOKENS = frozenset({"batch_block", "[batch_block]"})


def parse_rejection_scope(
    raw_rejected: str,
    *,
    verdict: str,
    expected_owner: str,
) -> tuple[tuple[int, ...] | None, bool, str]:
    """Parse and validate `rejected_prs` / explicit `batch_block` scope (Fail-Closed)."""
    clean_raw = (raw_rejected or "").strip()
    if not clean_raw:
        return None, False, f"Owner {expected_owner}: empty rejected_prs in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"

    lowered = clean_raw.lower()
    if verdict == "REJECT":
        if lowered in _BATCH_BLOCK_TOKENS:
            return (), True, "OK"
        if lowered in ("none", "[]"):
            return None, False, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers "
                f"or explicit 'batch_block', got {clean_raw!r}; even in baseline-only review, a clean baseline "
                "must use APPROVE with rejected_prs: none and defects must cite exact PR number(s) (Fail-Closed)"
            )
        inner = clean_raw[1:-1].strip() if clean_raw.startswith("[") and clean_raw.endswith("]") else clean_raw
        if "," in inner:
            tokens = [part.strip() for part in inner.split(",")]
            if any(not part for part in tokens):
                return None, False, f"Owner {expected_owner}: empty element in REJECT rejected_prs {clean_raw!r} (Fail-Closed)"
        else:
            tokens = inner.split()
        if not tokens:
            return None, False, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers "
                f"or explicit 'batch_block', got {clean_raw!r} (Fail-Closed)"
            )
        parsed_nums: list[int] = []
        for tok in tokens:
            if tok.lower() in _BATCH_BLOCK_TOKENS:
                return None, False, (
                    f"Owner {expected_owner}: batch_block cannot be mixed with PR tokens in rejected_prs "
                    f"{clean_raw!r} (Fail-Closed)"
                )
            match = _PR_TOKEN_RE.fullmatch(tok)
            if not match:
                return None, False, (
                    f"Owner {expected_owner}: invalid PR token {tok!r} in REJECT rejected_prs {clean_raw!r} (Fail-Closed)"
                )
            parsed_nums.append(int(match.group(1)))
        return tuple(sorted(set(parsed_nums))), False, "OK"

    if verdict != "APPROVE":
        return None, False, (
            f"Owner {expected_owner}: unsupported verdict {verdict!r} for rejected_prs validation (Fail-Closed)"
        )

    if lowered in _BATCH_BLOCK_TOKENS:
        return None, False, f"Owner {expected_owner}: contradictory APPROVE verdict with batch_block in rejected_prs (Fail-Closed)"
    if lowered not in ("none", "[]"):
        found_nums = [int(n) for n in re.findall(r"\b(\d+)\b", clean_raw)]
        if found_nums:
            return None, False, (
                f"Owner {expected_owner}: contradictory APPROVE verdict with non-empty rejected_prs {found_nums!r} (Fail-Closed)"
            )
        return None, False, (
            f"Owner {expected_owner}: APPROVE verdict requires rejected_prs to be 'none' or '[]', got {clean_raw!r} (Fail-Closed)"
        )
    return (), False, "OK"


def _parse_single_approval_block_with_code(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str, str]:
    fields: dict[str, str] = {}
    extra_lines: list[str] = []
    seen_non_kv_after_fields = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra_lines.append(line)
            if fields:
                seen_non_kv_after_fields = True
            continue
        key = m.group(1).strip().lower()
        if key not in _ALLOWED_APPROVAL_KEYS:
            return (
                None,
                f"Owner {expected_owner}: unknown field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
                BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            )
        if key in fields:
            return (
                None,
                f"Owner {expected_owner}: duplicate field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
                BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            )
        if seen_non_kv_after_fields:
            extra_lines.append(line)
            continue
        fields[key] = m.group(2).strip() if key == "summary" else m.group(2).strip().strip("`")

    missing_keys = sorted(_ALLOWED_APPROVAL_KEYS - set(fields.keys()))
    if missing_keys:
        return (
            None,
            f"Owner {expected_owner}: missing required field(s) {', '.join(missing_keys)} "
            f"in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
            BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        )

    owner = fields["owner"].upper()
    sha = fields["release_sha"]
    session_id = fields["session_id"]
    verdict = fields["verdict"].upper()
    summary = fields["summary"].strip()

    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}", BUG_CODE_BINDING_PROTOCOL_ERROR
    if sha != expected_sha:
        return (
            None,
            f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})",
            BUG_CODE_BINDING_PROTOCOL_ERROR,
        )
    trusted_session_id = (expected_session_id or "").strip()
    if require_expected_session_id and not trusted_session_id:
        return (
            None,
            f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)",
            BUG_CODE_BINDING_PROTOCOL_ERROR,
        )
    session_id_placeholder = session_id.strip().lower() in {"not_available", "n/a", "auto"}
    if trusted_session_id:
        if session_id_placeholder:
            session_id = trusted_session_id
        elif session_id != trusted_session_id:
            return (
                None,
                f"Owner {expected_owner}: session_id mismatch ({session_id!r} != dispatcher {trusted_session_id!r})",
                BUG_CODE_BINDING_PROTOCOL_ERROR,
            )
    elif not session_id or session_id.startswith("<") or session_id_placeholder:
        return None, f"Owner {expected_owner}: missing valid session_id", BUG_CODE_BINDING_PROTOCOL_ERROR
    if verdict not in ("APPROVE", "REJECT"):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}", BUG_CODE_INVALID_VERDICT_TOKEN
    if not summary:
        return (
            None,
            f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)",
            BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        )

    if verdict == "APPROVE":
        normalized_summary = " ".join("".join(c for c in summary.lower() if not unicodedata.category(c).startswith(("P", "S"))).split())
        boilerplate_summaries = {"ok", "lgtm", "looks good", "looks good to me", "approved", "approve", "pass", "passed", "good", "fine", "yes", "ship it", "none", "na"}
        if normalized_summary in boilerplate_summaries or len(re.sub(r"\s", "", summary.replace("`", ""))) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)", BUG_CODE_MALFORMED_APPROVAL_BLOCK

    raw_rejected = fields["rejected_prs"].strip()
    parsed_rejected, is_batch_block, scope_reason = parse_rejection_scope(
        raw_rejected,
        verdict=verdict,
        expected_owner=expected_owner,
    )
    if parsed_rejected is None:
        return None, scope_reason, BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == "APPROVE" and extra_lines:
        extra_text = "\n".join(extra_lines)
        stripped_extra = strip_code_for_conflict_scan(extra_text, strip_block_markdown=False)
        if (
            _has_owner_body_conflict(stripped_extra)
            or has_outside_body_rejection_conflict(stripped_extra)
            or _has_outside_backtick_verdict_line_conflict(extra_text)
        ):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    if verdict == "APPROVE" and _summary_has_body_conflict(summary):
        return (
            None,
            f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)",
            BUG_CODE_CONFLICTING_VERDICT,
        )

    return (
        OwnerApproval(
            owner=owner,
            release_sha=sha,
            session_id=session_id,
            verdict=verdict,
            rejected_prs=parsed_rejected,
            summary=summary,
            batch_block=is_batch_block,
        ),
        "OK",
        "",
    )


def _parse_owner_approval_with_code(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
    require_eleven_questions: bool = False,
    ignore_other_target_blocks: bool = False,
    mask_fn: Any = None,
    validate_eq_fn: Any = None,
) -> tuple[OwnerApproval | None, str, str]:
    """Strictly parse authoritative `AIMBA_RELEASE_APPROVAL` block(s); Fail-Closed on code/quote spoofing, malformed blocks, or conflict."""
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR

    active_mask_fn = mask_fn or mask_inline_backticks_preserving_offsets
    active_validate_eq_fn = validate_eq_fn or validate_eleven_questions_reply
    raw_text = text or ""
    pre_tf = _TRAILING_FENCED_APPROVAL_RE.search(raw_text) if require_expected_session_id else None
    auth_text, block_auth_text, aborted_unclosed = strip_non_authoritative_both_with_meta(
        raw_text[:pre_tf.start()] if pre_tf is not None else raw_text
    )
    matches = list(APPROVAL_BLOCK_RE.finditer(auth_text))
    if ignore_other_target_blocks:
        matches = filter_target_approval_matches(matches, expected_owner=expected_owner, expected_sha=expected_sha)
    used_trailing_fence = False
    tf_match: re.Match[str] | None = None
    if not matches and require_expected_session_id and not aborted_unclosed:
        tf_match = pre_tf
        if tf_match is not None:
            inner = tf_match.group("inner")
            if not any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
                matches = list(APPROVAL_BLOCK_RE.finditer(inner))
                if ignore_other_target_blocks:
                    matches = filter_target_approval_matches(matches, expected_owner=expected_owner, expected_sha=expected_sha)
                used_trailing_fence = bool(matches)
    if not matches:
        if _has_owner_body_conflict(strip_code_for_conflict_scan(block_auth_text, strip_block_markdown=False)):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block", BUG_CODE_MISSING_APPROVAL_BLOCK

    block_clean_matches = (
        list(APPROVAL_BLOCK_RE.finditer(active_mask_fn(block_auth_text)))
        if not used_trailing_fence else []
    )
    use_block_clean_bodies = not used_trailing_fence and len(block_clean_matches) == len(matches)
    parsed_blocks: list[OwnerApproval] = []
    for idx_m, m in enumerate(matches):
        body_slice = (
            block_auth_text[block_clean_matches[idx_m].start("body"):block_clean_matches[idx_m].end("body")]
            if use_block_clean_bodies else m.group("body")
        )
        item, reason, code = _parse_single_approval_block_with_code(
            body_slice,
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
        )
        if item is None:
            if "summary must cite concrete review rationale" in reason:
                return None, reason, code
            return None, f"Owner {expected_owner}: malformed/conflicting AIMBA_RELEASE_APPROVAL block ({reason})", code
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting AIMBA_RELEASE_APPROVAL blocks ({sorted(verdicts)})", BUG_CODE_CONFLICTING_VERDICT

    chosen = parsed_blocks[-1]
    if chosen.verdict == "APPROVE":
        outside_text = auth_text if used_trailing_fence else APPROVAL_BLOCK_RE.sub("", auth_text)
        block_outside = outside_text if block_auth_text is auth_text else (block_auth_text if used_trailing_fence else APPROVAL_BLOCK_RE.sub("", block_auth_text))
        inner_outside = APPROVAL_BLOCK_RE.sub("", tf_match.group("inner")) if used_trailing_fence and tf_match is not None else ""
        block_conflict_scan = strip_code_for_conflict_scan(block_outside, strip_block_markdown=False)
        if (
            has_outside_body_rejection_conflict(outside_text)
            or (inner_outside and has_outside_body_rejection_conflict(inner_outside))
            or _has_outside_backtick_verdict_line_conflict(block_outside)
            or _has_outside_backtick_verdict_line_conflict(inner_outside)
            or (block_conflict_scan != outside_text and has_outside_body_rejection_conflict(block_conflict_scan))
        ):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
    if require_eleven_questions:
        eq_prefix = _extract_eleven_questions_prefix(
            raw_text, tf_match=tf_match, used_trailing_fence=used_trailing_fence,
            ignore_other_target_blocks=ignore_other_target_blocks,
            expected_owner=expected_owner, expected_sha=expected_sha, mask_fn=active_mask_fn,
        )
        ok_q, q_reason = active_validate_eq_fn(eq_prefix, expected_owner=expected_owner, pre_sliced=True)
        if not ok_q:
            return None, q_reason, BUG_CODE_ELEVEN_QUESTIONS

    return chosen, "OK", ""
