"""Read-only PR boarding evaluation decomposed from `release_train_status.py`.

Separates static/CI gate checks, review-evidence verification, and deterministic
next-action selection into low-coupling helpers while preserving exact return
schema and blocker priority.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    from .release_train_common import extract_pr_comment_bodies
    from .release_train_evidence import (
        REVIEW_EVIDENCE_RE,
        parse_strict_final_verdict,
        verify_review_evidence,
    )
    from .release_train_selection import (
        BLOCKING_LABELS,
        READY_LABEL,
        evaluate_checks,
    )
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from release_train_common import extract_pr_comment_bodies
    from release_train_evidence import (
        REVIEW_EVIDENCE_RE,
        parse_strict_final_verdict,
        verify_review_evidence,
    )
    from release_train_selection import (
        BLOCKING_LABELS,
        READY_LABEL,
        evaluate_checks,
    )

_TRAIN_STATE_ACTIONS: Dict[str, str] = {
    "TRAIN_RUNNING": "Wait for the release train to finish, then rerun preflight.",
    "RECOVERY_PENDING": "Wait for pending Phase 2 recovery to finish, then rerun preflight.",
    "WAITING_PRIOR_RELEASE": (
        "Wait for the prior release branch to finish promoting and today's branch to open, "
        "then rerun preflight."
    ),
    "LOCKED_UNEXPECTED": "Resolve the unexpected branch lock, then rerun preflight.",
}


def _labels(pr: Dict[str, Any]) -> List[str]:
    return [
        str(item.get("name") if isinstance(item, dict) else item)
        for item in (pr.get("labels") or [])
    ]


def _evaluate_pr_static_and_ci_gates(
    pr_data: Dict[str, Any],
    *,
    train_state: Dict[str, Any],
    required_checks: Sequence[str],
    require_ready_label: bool,
    rt_mod: Any,
) -> Dict[str, Any]:
    """Evaluate train state, PR metadata/label gates, and required CI checks."""
    number = pr_data.get("number")
    head = str(pr_data.get("head_sha") or pr_data.get("headRefOid") or "")
    base = str(pr_data.get("base_branch") or pr_data.get("baseRefName") or "")
    state = str(pr_data.get("state") or "").lower()
    draft = bool(pr_data.get("is_draft", pr_data.get("isDraft", False)))

    labels = _labels(pr_data)
    expected = train_state.get("active_integration_branch")
    train = train_state.get("train_status")
    reasons: List[str] = []

    if train != "OPEN_FOR_INTEGRATION":
        reasons.append(f"Train state blocks boarding: {train}.")
    if state != "open":
        reasons.append(f"PR state must be open (found {state or 'unknown'}).")
    if draft:
        reasons.append("Draft PR cannot board.")

    allowed_bases: Set[str] = {"main", expected} if expected else {"main"}
    if expected is not None and base not in allowed_bases:
        reasons.append(f"Base branch mismatch: expected {expected!r}, found {base!r}.")

    blocked = sorted(set(labels).intersection(rt_mod.BLOCKING_LABELS))
    if blocked:
        reasons.append("Blocking labels: " + ", ".join(blocked))
    if require_ready_label and rt_mod.READY_LABEL not in labels:
        reasons.append(f"Missing required label {rt_mod.READY_LABEL}.")

    checks_status, checks_detail = rt_mod.evaluate_checks(
        pr_data.get("check_runs") or [],
        required=required_checks,
    )
    if checks_status != "SUCCESS":
        reasons.append(
            f"Required CI checks are {checks_status}: " + ", ".join(checks_detail)
        )

    return {
        "number": number,
        "head": head,
        "base": base,
        "state": state,
        "draft": draft,
        "labels": labels,
        "expected": expected,
        "train": train,
        "allowed_bases": allowed_bases,
        "blocked": blocked,
        "checks_status": checks_status,
        "checks_detail": checks_detail,
        "reasons": reasons,
    }


def _find_matching_evidence_obj(
    comments: Sequence[str],
    head: str,
    review_evidence_re: Any,
) -> Optional[Dict[str, Any]]:
    """Return the latest AIMBA_REVIEW_EVIDENCE JSON object matching ``head``."""
    for body in reversed(comments):
        for match in review_evidence_re.finditer(body or ""):
            try:
                candidate = json.loads(match.group(1))
            except (ValueError, TypeError):
                continue
            if not isinstance(candidate, dict):
                continue
            ev_sha = str(candidate.get("head_sha") or "").strip()
            if ev_sha and len(ev_sha) >= 12 and (head.startswith(ev_sha) or ev_sha == head):
                return candidate
    return None


def _evaluate_pr_review_evidence_gate(
    comments: Sequence[str],
    head: str,
    *,
    rt_mod: Any,
) -> Tuple[bool, str, List[Dict[str, Any]], List[str]]:
    """Verify PR review evidence markers and strict reviewer final verdicts."""
    evidence_ok, evidence_reason = rt_mod.verify_review_evidence(comments, head)
    verdict_checks: List[Dict[str, Any]] = []
    reasons: List[str] = []

    evidence_obj = (
        _find_matching_evidence_obj(comments, head, rt_mod.REVIEW_EVIDENCE_RE)
        if evidence_ok
        else None
    )

    if not evidence_ok:
        reasons.append("Review evidence invalid: " + evidence_reason)
    elif evidence_obj is not None:
        for role in ("reviewer_1_reply", "reviewer_2_reply"):
            reply = evidence_obj.get(role)
            if isinstance(reply, str) and reply.strip():
                ok, reason = rt_mod.parse_strict_final_verdict(reply)
                verdict_checks.append({"role": role, "ok": ok, "reason": reason})
                if not ok:
                    reasons.append(f"{role} strict verdict rejected: {reason}")

    if not evidence_ok and any(
        "<!-- AIMBA_REVIEW_EVIDENCE:" in body and not rt_mod.REVIEW_EVIDENCE_RE.search(body)
        for body in comments
    ):
        reasons.append("AIMBA_REVIEW_EVIDENCE must be a single-line JSON comment.")

    return evidence_ok, evidence_reason, verdict_checks, reasons


def _select_deterministic_boarding_action(
    *,
    train: Any,
    train_state: Dict[str, Any],
    number: Any,
    state: str,
    draft: bool,
    expected: Optional[str],
    base: str,
    allowed_bases: Set[str],
    blocked: Sequence[str],
    checks_status: str,
    evidence_ok: bool,
    verdict_checks: Sequence[Dict[str, Any]],
    require_ready_label: bool,
    ready_label: str,
    labels: Sequence[str],
    reasons: Sequence[str],
    repo: str,
) -> str:
    """Select exactly one next action using deterministic blocker priority."""
    if train in _TRAIN_STATE_ACTIONS:
        return _TRAIN_STATE_ACTIONS[str(train)]
    if train == "PROTECTION_MISSING":
        today_name = train_state.get("today_branch") or "today's integration branch"
        return f"Reconcile branch protection on {today_name}, then rerun preflight."
    if state != "open":
        return f"Reopen PR #{number}, then rerun preflight."
    if draft:
        return f"Mark PR #{number} ready for review, then rerun preflight."
    if expected is not None and base not in allowed_bases:
        return f"Run: gh api -X PATCH repos/{repo}/pulls/{number} -f base={expected}"
    if blocked:
        return "Resolve the blocking labels: " + ", ".join(blocked) + ", then rerun preflight."
    if checks_status != "SUCCESS":
        return (
            "Fix or wait for all six required CI checks to complete successfully, "
            "then rerun preflight."
        )
    if not evidence_ok or any(not item["ok"] for item in verdict_checks):
        return (
            "Post a valid single-line AIMBA_REVIEW_EVIDENCE JSON comment "
            "and ensure both reviewer replies have strict APPROVE verdicts, "
            "then rerun preflight."
        )
    if require_ready_label and ready_label not in labels:
        return f"Add the {ready_label} label to PR #{number}, then rerun preflight."
    if reasons:
        return "Resolve the remaining blocking reasons, then rerun preflight."
    if base == "main" and expected:
        return (
            "PR is eligible to board the 22:00 CST release train. "
            f"For daytime integration, optionally run: gh api -X PATCH repos/{repo}/pulls/{number} -f base={expected}"
        )
    return "PR is ready to board the release train."


def evaluate_pr_boarding(
    pr_data: Dict[str, Any],
    *,
    train_state: Dict[str, Any],
    required_checks: Sequence[str],
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    require_ready_label: bool = False,
    rt_mod: Any = None,
) -> Dict[str, Any]:
    """Evaluate whether a PR can board the release train and return a deterministic action."""
    rt = rt_mod if rt_mod is not None else SimpleNamespace(
        BLOCKING_LABELS=BLOCKING_LABELS,
        READY_LABEL=READY_LABEL,
        evaluate_checks=evaluate_checks,
        REVIEW_EVIDENCE_RE=REVIEW_EVIDENCE_RE,
        parse_strict_final_verdict=parse_strict_final_verdict,
        verify_review_evidence=verify_review_evidence,
    )

    static = _evaluate_pr_static_and_ci_gates(
        pr_data,
        train_state=train_state,
        required_checks=required_checks,
        require_ready_label=require_ready_label,
        rt_mod=rt,
    )
    comments = extract_pr_comment_bodies(pr_data)
    evidence_ok, evidence_reason, verdict_checks, evidence_reasons = (
        _evaluate_pr_review_evidence_gate(comments, static["head"], rt_mod=rt)
    )
    reasons = [*static["reasons"], *evidence_reasons]

    next_action = _select_deterministic_boarding_action(
        train=static["train"],
        train_state=train_state,
        number=static["number"],
        state=static["state"],
        draft=static["draft"],
        expected=static["expected"],
        base=static["base"],
        allowed_bases=static["allowed_bases"],
        blocked=static["blocked"],
        checks_status=static["checks_status"],
        evidence_ok=evidence_ok,
        verdict_checks=verdict_checks,
        require_ready_label=require_ready_label,
        ready_label=rt.READY_LABEL,
        labels=static["labels"],
        reasons=reasons,
        repo=repo,
    )

    return {
        "eligible": not reasons,
        "pr_number": static["number"],
        "head_sha": static["head"],
        "base_branch": static["base"],
        "expected_base_branch": static["expected"],
        "train_status": static["train"],
        "checks_status": static["checks_status"],
        "checks_detail": static["checks_detail"],
        "review_evidence_ok": evidence_ok,
        "review_evidence_reason": evidence_reason,
        "provenance_verified": False,
        "verdict_checks": verdict_checks,
        "blocking_reasons": reasons,
        "next_action": next_action,
    }
