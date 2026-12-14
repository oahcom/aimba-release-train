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

import re
from dataclasses import dataclass, field
from typing import Any, Sequence

VERDICT_APPROVE = "APPROVE"
VERDICT_REJECT = "REJECT"
VERDICT_UNKNOWN = "UNKNOWN"
VALID_TRI_STATE_VERDICTS = frozenset({VERDICT_APPROVE, VERDICT_REJECT, VERDICT_UNKNOWN})
VERDICT_CLASSIFICATION_APPROVED = "approved"
VERDICT_CLASSIFICATION_BUSINESS_REJECT = "business_reject"
VERDICT_CLASSIFICATION_BUG = "bug"


def classify_verdict(verdict: str | None) -> tuple[str, str, bool]:
    """Normalize any verdict into canonical tri-state ``(verdict, classification, is_bug)``."""
    norm = str(verdict or "").strip().upper()
    if norm == VERDICT_APPROVE:
        return VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, False
    if norm == VERDICT_REJECT:
        return VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT, False
    return VERDICT_UNKNOWN, VERDICT_CLASSIFICATION_BUG, True


def classify_unknown_bug_code(reason: str) -> str:
    """Map a parser/protocol failure reason to a canonical machine-readable bug code."""
    low = str(reason or "").strip().lower()
    if not low:
        return "unknown_protocol_bug"
    if "missing authoritative aimba_release_approval" in low or "missing aimba_release_approval" in low:
        return "missing_approval_block"
    if "invalid verdict" in low:
        return "invalid_verdict_token"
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
        return "binding_protocol_error"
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
        return "malformed_approval_block"
    if any(
        tok in low
        for tok in (
            "conflicting aimba_release_approval blocks",
            "conflicting rejection phrase",
            "conflicting approvals",
        )
    ):
        return "conflicting_verdict_declaration"
    if any(tok in low for tok in ("eleven", "11", "q1", "question")):
        return "eleven_questions_protocol_error"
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
        return "dispatch_protocol_error"
    if "malformed" in low:
        return "malformed_approval_block"
    if "missing required release approval" in low:
        return "missing_approval_block"
    return "unknown_protocol_bug"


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
        "bug_code": (bug_code or "").strip() or classify_unknown_bug_code(reason),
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
            conflict_owners.append(owner)
            for it in items:
                if classify_verdict(it.verdict)[0] != VERDICT_APPROVE:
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
    conflict_owners: Sequence[str],
    batch_block: bool,
    bug_diagnostics: Sequence[dict[str, Any]],
    expected_sha: str,
) -> ApprovalGateDecision:
    rejected_approvals: list[OwnerApproval] = []
    for owner in required_all:
        if owner in rejected_owners and owner in all_by_owner:
            rejected_approvals.extend(all_by_owner[owner])
        elif owner in by_owner:
            rejected_approvals.append(by_owner[owner])
    decision_approvals = tuple(rejected_approvals) if rejected_approvals else tuple(by_owner.values())
    if conflict_owners:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflict_owners)))} (Fail-Closed)",
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=decision_approvals,
            batch_block=True,
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(bug_diagnostics),
        )
    if not rejected_prs and not batch_block:
        reason = f"Release rejected by owner(s): {', '.join(rejected_owners)} without rejected_prs or batch_block (Fail-Closed)"
        return ApprovalGateDecision(
            approved=False,
            reason=reason,
            rejected_owners=tuple(rejected_owners),
            rejected_prs=(),
            approvals=decision_approvals,
            batch_block=False,
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=(
                build_unknown_bug_diagnostic(
                    owner=",".join(rejected_owners),
                    reason=reason,
                    release_sha=expected_sha,
                    phase="gate_verify",
                    bug_code="malformed_approval_block",
                ),
            ),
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
    all_by_owner, by_owner, conflict_owners, conflict_rejected_prs = _group_approvals_by_owner(
        approvals, expected_sha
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
            for it in owner_items:
                if classify_verdict(it.verdict)[0] == VERDICT_REJECT:
                    if owner not in rejected_owners:
                        rejected_owners.append(owner)
                    rejected_prs.update(it.rejected_prs)
                    if getattr(it, "batch_block", False):
                        batch_block = True
            continue
        if owner in conflict_owners:
            rejected_owners.append(owner)
            rejected_prs.update(conflict_rejected_prs)
            if any(getattr(it, "batch_block", False) for it in owner_items):
                batch_block = True
            bug_diagnostics.append(
                build_unknown_bug_diagnostic(
                    owner=owner,
                    reason=f"Conflicting approvals across comments/sessions for owner {owner}",
                    session_id=by_owner[owner].session_id if owner in by_owner else None,
                    release_sha=expected_sha,
                    phase="gate_verify",
                    bug_code="conflicting_verdict_declaration",
                )
            )
            continue
        item = by_owner.get(owner)
        if item is None:
            continue
        owner_items = owner_items or [item]
        if classify_verdict(item.verdict)[0] == VERDICT_REJECT:
            rejected_owners.append(owner)
            for it in owner_items:
                rejected_prs.update(it.rejected_prs)
                if getattr(it, "batch_block", False):
                    batch_block = True
            continue
        for it in owner_items:
            for sid in _approval_session_ids(it):
                if sid.lower() in forbidden:
                    reason = f"Owner {owner} session {sid!r} collides with PR worker session"
                    return ApprovalGateDecision(
                        approved=False,
                        reason=reason,
                        rejected_owners=(owner,),
                        approvals=tuple(by_owner.values()),
                        verdict=VERDICT_UNKNOWN,
                        verdict_classification=VERDICT_CLASSIFICATION_BUG,
                        bug_diagnostics=(
                            build_unknown_bug_diagnostic(
                                owner=owner,
                                reason=reason,
                                session_id=sid,
                                release_sha=expected_sha,
                                phase="gate_verify",
                                bug_code="binding_protocol_error",
                            ),
                        ),
                    )
        item_sids = _approval_session_ids(item)
        for sid in item_sids:
            if sid.lower() in used_sessions:
                reason = f"Owner {owner} reused approval session {sid!r}"
                return ApprovalGateDecision(
                    approved=False,
                    reason=reason,
                    rejected_owners=(owner,),
                    approvals=tuple(by_owner.values()),
                    verdict=VERDICT_UNKNOWN,
                    verdict_classification=VERDICT_CLASSIFICATION_BUG,
                    bug_diagnostics=(
                        build_unknown_bug_diagnostic(
                            owner=owner,
                            reason=reason,
                            session_id=sid,
                            release_sha=expected_sha,
                            phase="gate_verify",
                            bug_code="binding_protocol_error",
                        ),
                    ),
                )
        used_sessions.update(sid.lower() for sid in item_sids)

    if unknown_owners:
        decision_approvals_list = [it for o in required_all if o in all_by_owner for it in all_by_owner[o]]
        reason = f"System/protocol BUG (verdict=UNKNOWN) from owner(s): {', '.join(unknown_owners)} (Fail-Closed)"
        if rejected_owners:
            reason += f"; business REJECT from owner(s): {', '.join(rejected_owners)}"
        return ApprovalGateDecision(
            approved=False,
            reason=reason,
            missing_owners=tuple(missing),
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=tuple(decision_approvals_list) if decision_approvals_list else tuple(by_owner.values()),
            batch_block=batch_block,
            unknown_owners=tuple(unknown_owners),
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(bug_diagnostics),
        )

    if rejected_owners:
        return _build_rejected_decision(
            required_all=required_all,
            all_by_owner=all_by_owner,
            by_owner=by_owner,
            rejected_owners=rejected_owners,
            rejected_prs=rejected_prs,
            conflict_owners=conflict_owners,
            batch_block=batch_block,
            bug_diagnostics=bug_diagnostics,
            expected_sha=expected_sha,
        )

    if missing:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Missing required release approval(s): {', '.join(missing)}",
            missing_owners=tuple(missing),
            approvals=tuple(by_owner.values()),
            verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(
                build_unknown_bug_diagnostic(
                    owner=o,
                    reason=f"Owner {o}: missing required release approval",
                    release_sha=expected_sha,
                    phase="gate_verify",
                    bug_code="missing_approval_block",
                )
                for o in missing
            ),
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

_REJECT_VERDICT_TOKENS_RE = r"REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES"
_REJECT_STATUS_EXTENDED_TOKENS_RE = rf"{_REJECT_VERDICT_TOKENS_RE}|BLOCK(?:ED)?|FAIL(?:ED)?"
_EN_DENY_APPROVAL_PHRASES_RE = (
    r"(?:cannot|can['’]t|do[ \t]+not|don['’]t|did[ \t]+not|didn['’]t|unable[ \t]+to)[ \t]+approve|not[ \t]+approved"
)
_ZH_HARD_REJECT_TOKENS_RE = r"不予批准|不能批准|不予通过|拒绝合入|驳回发布"
_ZH_EXPLICIT_REJECT_TOKENS_RE = rf"{_ZH_HARD_REJECT_TOKENS_RE}|无法批准|无法通过|无法合入|拒绝批准|驳回"
_ZH_LABEL_REJECT_TOKENS_RE = rf"{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过|拒绝"
_ZH_ADVERB_NO_LEAD_WS_RE = r"(?:(?:明确|正式|坚决|决定|特此|无法|暂|仍|依然|实在)[ \t]*)?"
_ZH_LINE_LEAD_IN_RE = (
    r"(?:(?:(?:本轮|本次|此次)(?:审查|复核|核查|评估|检查)?|(?:经过|经|通过)?(?:全面|仔细|详细)?(?:审查|复核|核查|评估|检查))[ \t]*)?"
    r"(?:(?:本人|我们|我)(?:认为|觉得|决定|表示|确认)?[ \t]*)?"
    r"(?:(?:因此|所以|故|因而|综上)[ \t]*)?"
    rf"{_ZH_ADVERB_NO_LEAD_WS_RE}"
)

_ORDERED_LIST_PREFIX_RE = re.compile(r"^(?:[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)")
_TASK_BOX_PREFIX_RE = re.compile(r"^\[[ xX]\][ \t]*")
_QUESTION_PREFIX_RE = re.compile(r"^Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+)", re.IGNORECASE)
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"^[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_EMPHASIS_RUN_RE = re.compile(r"[_*]+")
_NON_COLON_CLAUSE_SPLIT_RE = re.compile(r"[,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t])")
_NON_COLON_CLAUSE_CAP_RE = re.compile(r"([,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t]))")
_COMMA_SEP_RE = re.compile(r"^[,，]$")
_COLON_SPLIT_RE = re.compile(r"[:：]")
_BRACKET_PAIRS = (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’"))
_LEADING_BRACKETS = "(\uFF08[\u3010\"'“‘"
_TRAILING_BRACKETS = ")\uFF09]\u3011\"'”’"

_VERDICT_LABEL_RE = (
    r"(?:(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+)?"
    r"(?:verdict|decision|conclusion|recommendation)"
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

_EN_FIRST_PERSON_REJECT_BODY_RE = (
    r"\b(?:I|We)"
    r"(?:[ \t]+(?:(?:cannot|can['’]t|will[ \t]+not|won['’]t|do[ \t]+not|don['’]t|did[ \t]+not|didn['’]t|must[ \t]+not"
    r"|refuse[ \t]+to|decline[ \t]+to|(?:am|are)[ \t]+unable[ \t]+to)[ \t]+(?:explicitly[ \t]+)?approve"
    r"|(?:am|are)[ \t]+not[ \t]+approving"
    r"|(?:(?:will|must|hereby|formally|explicitly)[ \t]+)?(?:reject|veto|block|request[ \t]+changes)"
    r"|(?:am|are)[ \t]+(?:rejecting|vetoing|blocking))"
    r"|['’](?:m|re)[ \t]+(?:unable[ \t]+to[ \t]+(?:explicitly[ \t]+)?approve|not[ \t]+approving|rejecting|vetoing|blocking))\b"
)
_EN_FIRST_PERSON_REJECT_RE = re.compile(rf"^{_EN_FIRST_PERSON_REJECT_BODY_RE}", re.IGNORECASE)
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(_EN_FIRST_PERSON_REJECT_BODY_RE, re.IGNORECASE)
_EN_FIRST_PERSON_META_GUARD_RE = re.compile(
    r"^[ \t]+(?:stale[ \t]+(?:head[ \t]+)?shas?\b|invalid[ \t]+inputs?\b)",
    re.IGNORECASE,
)
_EN_COORDINATE_CONJ_RE = re.compile(r"\b(?:and|but|so|yet)\b", re.IGNORECASE)
_EN_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(
    r"\b(?:if|when|whenever|unless|until|whether|suppose|assuming|for[ \t]+example"
    r"|gate|rule|policy|invariant|condition|example|hypothetical|simulated|mock)\b",
    re.IGNORECASE,
)
_EN_PRECEDING_CONDITIONAL_RE = re.compile(
    r"^(?:(?:(?:checked|verified|confirmed|noted|observed|ensured|assuming)[ \t]+)?(?:that[ \t]+)?)"
    r"(?:if|when|whenever|unless)\b",
    re.IGNORECASE,
)
_CONFLICT_LINE_PREFILTER_RE = re.compile(
    r"reject|accept_with_changes|changes_requested|request[ \t_-]+changes|block|fail|approv|veto|批准|通过|合入|驳回|拒绝",
    re.IGNORECASE,
)
_EN_SUBJECT_REJECT_RE = re.compile(
    r"^(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))"
    r"\b[ \t]+"
    r"(?:is[ \t]+(?:not[ \t]+approved|rejected)|(?:cannot|can['’]t|must[ \t]+not|will[ \t]+not|won['’]t)[ \t]+be[ \t]+approved)\b",
    re.IGNORECASE,
)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(
    r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b",
    re.IGNORECASE,
)
_ZH_FIRST_PERSON_REJECT_RE = re.compile(
    rf"^(?:本人|我们|我|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}"
    rf"(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|不批准|不通过"
    r"|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))",
    re.IGNORECASE,
)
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
    if "*" not in text and "_" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        if "*" not in tok:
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
        m_wrapped = _WRAPPED_LABEL_PREFIX_RE.match(s)
        if m_wrapped is not None:
            s = f"{m_wrapped.group(1)}{m_wrapped.group(2)}{s[m_wrapped.end():]}".strip(" \t")
            continue
        if s == prev:
            break
    return s


def _strip_outside_line_prefix(line: str) -> str:
    """Deterministically strip emphasis, markdown/list/task/question markers, and outer brackets in O(N) time."""
    s, _ = _strip_outside_line_prefix_with_meta(line)
    return s


def _strip_outside_line_prefix_with_meta(line: str) -> tuple[str, bool]:
    s = _strip_markdown_emphasis(line).strip(" \t")
    has_q_prefix = False
    while s:
        prev = s
        s = s.lstrip(" \t#>-+")
        m_task = _TASK_BOX_PREFIX_RE.match(s)
        if m_task is not None:
            s = s[m_task.end():]
            continue
        m_ord = _ORDERED_LIST_PREFIX_RE.match(s)
        if m_ord is not None:
            s = s[m_ord.end():]
            continue
        m_q = _QUESTION_PREFIX_RE.match(s)
        if m_q is not None:
            has_q_prefix = True
            s = s[m_q.end():]
            continue
        unwrapped = _strip_outer_brackets(s)
        if unwrapped != s:
            s = unwrapped
            continue
        if s == prev:
            break
    return s.strip(" \t"), has_q_prefix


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
    if not line or _CONFLICT_LINE_PREFILTER_RE.search(line) is None:
        return False
    s, has_q_prefix = _strip_outside_line_prefix_with_meta(line)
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
        if idx > 0 and _segment_has_rejection_conflict(clause, allow_subj_reject=allow_subj):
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
