#!/usr/bin/env python3
"""Layer-0 stdlib-only value types and exceptions for PR owner-gate control plane."""
from __future__ import annotations

import sys
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

sys.modules.setdefault("_release_train_owner_gate_models", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_owner_gate_models", sys.modules[__name__])

_VERDICT_APPROVE = "APPROVE"
_VERDICT_REJECT = "REJECT"
_VERDICT_UNKNOWN = "UNKNOWN"
_VERDICT_CLASSIFICATION_APPROVED = "approved"
_VERDICT_CLASSIFICATION_BUSINESS_REJECT = "business_reject"
_VERDICT_CLASSIFICATION_BUG = "bug"


def _classify_verdict_local(verdict: str | None) -> tuple[str, str, bool]:
    norm = str(verdict or "").strip().upper()
    if norm == _VERDICT_APPROVE:
        return _VERDICT_APPROVE, _VERDICT_CLASSIFICATION_APPROVED, False
    if norm == _VERDICT_REJECT:
        return _VERDICT_REJECT, _VERDICT_CLASSIFICATION_BUSINESS_REJECT, False
    return _VERDICT_UNKNOWN, _VERDICT_CLASSIFICATION_BUG, True


class TransientOwnerReviewError(RuntimeError):
    """Transient dispatch failure eligible for bounded attempt reservation rollback."""

    transient = True


@dataclass(frozen=True)
class OwnerGateReceipt:
    run: int
    head: str
    status: str
    created_at: str = ""
    author: str = ""
    comment_index: int = -1
    fp: str = ""


class OwnerReviewProtocolBugError(RuntimeError):
    """Raised fail-closed when an Owner review produces verdict=UNKNOWN (system/protocol/parser bug)."""

    def __init__(
        self,
        message: str,
        *,
        pr_number: int,
        bug_diagnostics: Sequence[Mapping[str, Any]] = (),
        bug_code: str = "unknown_protocol_bug",
    ) -> None:
        super().__init__(message)
        self.pr_number = pr_number
        self.verdict = _VERDICT_UNKNOWN
        self.verdict_classification = _VERDICT_CLASSIFICATION_BUG
        self.is_bug = True
        self.bug_code = (bug_code or "").strip() or "unknown_protocol_bug"
        self.bug_diagnostics: tuple[dict[str, Any], ...] = tuple(dict(d) for d in bug_diagnostics)


@dataclass(frozen=True)
class OwnerReviewOutcome:
    status: str
    summary: str = ""
    verdict: str = ""  # "APPROVE" | "REJECT" | "UNKNOWN"
    verdict_classification: str = ""  # "approved" | "business_reject" | "bug"
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        raw_verdict = self.verdict
        if not raw_verdict:
            if self.status == "passed":
                raw_verdict = _VERDICT_APPROVE
            elif self.status == "changes_requested":
                raw_verdict = _VERDICT_REJECT
            else:
                raw_verdict = _VERDICT_UNKNOWN
        norm_verdict, norm_cls, _ = _classify_verdict_local(raw_verdict)
        object.__setattr__(self, "verdict", norm_verdict)
        if not self.verdict_classification or norm_verdict == _VERDICT_UNKNOWN:
            object.__setattr__(self, "verdict_classification", norm_cls)

    @property
    def is_bug(self) -> bool:
        return (
            self.verdict == _VERDICT_UNKNOWN
            or self.verdict_classification == _VERDICT_CLASSIFICATION_BUG
            or bool(self.bug_diagnostics)
        )


@dataclass(frozen=True)
class PRGateAction:
    pr_number: int
    head_sha: str
    action: str
    run_number: int = 0
    status: str = ""
    detail: str = ""
    verdict: str = ""
    verdict_classification: str = ""
    is_bug: bool = False
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()
