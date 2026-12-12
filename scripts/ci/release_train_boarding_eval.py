"""Release-train state classification and read-only PR boarding evaluation.

Separates train-state classification, static/CI gate checks, review-evidence
verification, and deterministic next-action selection into low-coupling helpers
while preserving exact return schemas, fail-closed PID semantics, and blocker
priority.
"""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    from .release_train_common import extract_pr_comment_bodies
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from release_train_common import extract_pr_comment_bodies

MAX_LOCK_HOLD_SECONDS = 12600
_MAX_VALID_PID = (1 << 31) - 1

_TRAIN_STATE_ACTIONS: Dict[str, str] = {
    "TRAIN_RUNNING": "Wait for the release train to finish, then rerun preflight.",
    "RECOVERY_PENDING": "Wait for pending Phase 2 recovery to finish, then rerun preflight.",
    "WAITING_PRIOR_RELEASE": (
        "Wait for the prior release branch to finish promoting and today's branch to open, "
        "then rerun preflight."
    ),
    "LOCKED_UNEXPECTED": "Resolve the unexpected branch lock, then rerun preflight.",
}


def _status_module() -> Any:
    return sys.modules.get("release_train_status") or sys.modules.get(
        "scripts.ci.release_train_status"
    )


def _is_pid_alive(pid: Any) -> bool:
    """Return True if ``pid`` is a positive int matching a live (or non-ESRCH) OS process."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if pid > _MAX_VALID_PID:
        return True
    try:
        os.kill(pid, 0)
        return True
    except OverflowError:
        return True
    except ProcessLookupError:
        return False
    except OSError as exc:
        return exc.errno != errno.ESRCH


def _is_local_status_fresh(
    updated_at: Any,
    now: Optional[dt.datetime],
) -> bool:
    if not isinstance(updated_at, str) or not updated_at.strip():
        return True
    try:
        updated_dt = dt.datetime.fromisoformat(
            updated_at.strip().replace("Z", "+00:00")
        )
    except (TypeError, ValueError, OverflowError):
        return False
    if updated_dt.tzinfo is None:
        updated_dt = updated_dt.replace(tzinfo=dt.timezone.utc)
    ref_now = now or dt.datetime.now(dt.timezone.utc)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=dt.timezone.utc)
    max_hold = getattr(_status_module(), "MAX_LOCK_HOLD_SECONDS", MAX_LOCK_HOLD_SECONDS)
    try:
        return (ref_now - updated_dt).total_seconds() <= max_hold
    except (TypeError, ValueError, OverflowError):
        return False


def _is_local_train_running(
    local_status: Optional[Dict[str, Any]],
    now: Optional[dt.datetime],
) -> bool:
    if not isinstance(local_status, dict) or local_status.get("state") != "running":
        return False
    pid = local_status.get("pid")
    if pid is not None:
        pid_alive_fn = getattr(_status_module(), "_is_pid_alive", _is_pid_alive)
        if not pid_alive_fn(pid):
            return False
    return _is_local_status_fresh(local_status.get("updated_at"), now)


def _resolve_train_state_tuple(
    *,
    today_branch: str,
    running: bool,
    recovery_pending: bool,
    today_branch_exists: bool,
    today_branch_protected: bool,
    today_branch_locked: Optional[bool],
) -> Tuple[str, Optional[str], str]:
    if running:
        return (
            "TRAIN_RUNNING",
            None,
            "Release train is running; wait for it to finish.",
        )
    if recovery_pending:
        return (
            "RECOVERY_PENDING",
            None,
            "Unfinished Phase 2 transaction checkpoint (.tx.json) is pending recovery; wait for recovery to complete.",
        )
    if not today_branch_exists:
        return (
            "WAITING_PRIOR_RELEASE",
            None,
            f"Today's integration branch {today_branch} does not exist yet; wait for prior release promotion.",
        )
    if not today_branch_protected or not isinstance(today_branch_locked, bool):
        return (
            "PROTECTION_MISSING",
            None,
            (
                f"Today's integration branch {today_branch} lacks verifiable branch "
                "protection; refusing to open for integration (fail-closed)."
            ),
        )
    if not today_branch_locked:
        return (
            "OPEN_FOR_INTEGRATION",
            today_branch,
            "Today's integration branch is open.",
        )
    return (
        "LOCKED_UNEXPECTED",
        None,
        "Today's branch is locked while the release train is not running.",
    )


def classify_train_state(
    *,
    today_branch: str,
    next_branch: str,
    promoted_today: bool = False,
    today_branch_locked: Optional[bool],
    staging_branch_active: bool,
    local_status: Optional[Dict[str, Any]] = None,
    now: Optional[dt.datetime] = None,
    today_branch_exists: bool = True,
    today_branch_protected: bool = True,
    recovery_pending: bool = False,
) -> Dict[str, Any]:
    """Classify integration state (fail-closed when protection is missing or indeterminate).

    ``promoted_today`` is retained for caller compatibility; same-day multi-promotion
    keeps ``today_branch`` active regardless of tag presence.
    """
    running = staging_branch_active or _is_local_train_running(local_status, now)
    state, active, reason = _resolve_train_state_tuple(
        today_branch=today_branch,
        running=running,
        recovery_pending=recovery_pending,
        today_branch_exists=today_branch_exists,
        today_branch_protected=today_branch_protected,
        today_branch_locked=today_branch_locked,
    )
    return {
        "train_status": state,
        "active_integration_branch": active,
        "reason": reason,
        "today_branch": today_branch,
        "next_branch": next_branch,
    }


def _labels(pr: Dict[str, Any]) -> List[str]:
    return [
        str(item.get("name") if isinstance(item, dict) else item)
        for item in (pr.get("labels") or [])
    ]


def _extract_pr_identity(pr_data: Dict[str, Any]) -> Tuple[Any, str, str, str, bool]:
    number = pr_data.get("number")
    head = str(pr_data.get("head_sha") or pr_data.get("headRefOid") or "")
    base = str(pr_data.get("base_branch") or pr_data.get("baseRefName") or "")
    state = str(pr_data.get("state") or "").lower()
    draft = bool(pr_data.get("is_draft", pr_data.get("isDraft", False)))
    return number, head, base, state, draft


def _collect_static_gate_reasons(
    *,
    train: Any,
    state: str,
    draft: bool,
    expected: Optional[str],
    base: str,
    allowed_bases: Set[str],
    blocked: Sequence[str],
    labels: Sequence[str],
    require_ready_label: bool,
    ready_label: str,
) -> List[str]:
    reasons: List[str] = []
    if train != "OPEN_FOR_INTEGRATION":
        reasons.append(f"Train state blocks boarding: {train}.")
    if state != "open":
        reasons.append(f"PR state must be open (found {state or 'unknown'}).")
    if draft:
        reasons.append("Draft PR cannot board.")
    if expected is not None and base not in allowed_bases:
        reasons.append(f"Base branch mismatch: expected {expected!r}, found {base!r}.")
    if blocked:
        reasons.append("Blocking labels: " + ", ".join(blocked))
    if require_ready_label and ready_label not in labels:
        reasons.append(f"Missing required label {ready_label}.")
    return reasons


def _evaluate_pr_static_and_ci_gates(
    pr_data: Dict[str, Any],
    *,
    train_state: Dict[str, Any],
    required_checks: Sequence[str],
    require_ready_label: bool,
    rt_mod: Any,
) -> Dict[str, Any]:
    """Evaluate train state, PR metadata/label gates, and required CI checks."""
    number, head, base, state, draft = _extract_pr_identity(pr_data)
    labels = _labels(pr_data)
    expected = train_state.get("active_integration_branch")
    train = train_state.get("train_status")
    allowed_bases: Set[str] = {"main", expected} if expected else {"main"}
    blocked = sorted(set(labels).intersection(rt_mod.BLOCKING_LABELS))

    reasons = _collect_static_gate_reasons(
        train=train,
        state=state,
        draft=draft,
        expected=expected,
        base=base,
        allowed_bases=allowed_bases,
        blocked=blocked,
        labels=labels,
        require_ready_label=require_ready_label,
        ready_label=rt_mod.READY_LABEL,
    )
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


def _parse_matching_evidence(raw_json: str, head: str) -> Optional[Dict[str, Any]]:
    try:
        candidate = json.loads(raw_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(candidate, dict):
        return None
    ev_sha = str(candidate.get("head_sha") or "").strip()
    if ev_sha and len(ev_sha) >= 12 and (head.startswith(ev_sha) or ev_sha == head):
        return candidate
    return None


def _find_matching_evidence_obj(
    comments: Sequence[str],
    head: str,
    review_evidence_re: Any,
) -> Optional[Dict[str, Any]]:
    """Return the latest AIMBA_REVIEW_EVIDENCE JSON object matching ``head``."""
    for body in reversed(comments):
        for match in review_evidence_re.finditer(body or ""):
            candidate = _parse_matching_evidence(match.group(1), head)
            if candidate is not None:
                return candidate
    return None


def _collect_verdict_checks(
    evidence_obj: Optional[Dict[str, Any]],
    parse_verdict_fn: Any,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    verdict_checks: List[Dict[str, Any]] = []
    reasons: List[str] = []
    if evidence_obj is None:
        return verdict_checks, reasons
    for role in ("reviewer_1_reply", "reviewer_2_reply"):
        reply = evidence_obj.get(role)
        if not isinstance(reply, str) or not reply.strip():
            continue
        ok, reason = parse_verdict_fn(reply)
        verdict_checks.append({"role": role, "ok": ok, "reason": reason})
        if not ok:
            reasons.append(f"{role} strict verdict rejected: {reason}")
    return verdict_checks, reasons


def _evaluate_pr_review_evidence_gate(
    comments: Sequence[str],
    head: str,
    *,
    rt_mod: Any,
) -> Tuple[bool, str, List[Dict[str, Any]], List[str]]:
    """Verify PR review evidence markers and strict reviewer final verdicts."""
    evidence_ok, evidence_reason = rt_mod.verify_review_evidence(comments, head)
    if evidence_ok:
        evidence_obj = _find_matching_evidence_obj(
            comments, head, rt_mod.REVIEW_EVIDENCE_RE
        )
        verdict_checks, reasons = _collect_verdict_checks(
            evidence_obj, rt_mod.parse_strict_final_verdict
        )
        return evidence_ok, evidence_reason, verdict_checks, reasons

    reasons = ["Review evidence invalid: " + evidence_reason]
    if any(
        "<!-- AIMBA_REVIEW_EVIDENCE:" in body and not rt_mod.REVIEW_EVIDENCE_RE.search(body)
        for body in comments
    ):
        reasons.append("AIMBA_REVIEW_EVIDENCE must be a single-line JSON comment.")
    return evidence_ok, evidence_reason, [], reasons


def _select_train_or_pr_state_action(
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
    repo: str,
) -> Optional[str]:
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
    return None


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
    early = _select_train_or_pr_state_action(
        train=train,
        train_state=train_state,
        number=number,
        state=state,
        draft=draft,
        expected=expected,
        base=base,
        allowed_bases=allowed_bases,
        blocked=blocked,
        repo=repo,
    )
    if early is not None:
        return early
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
) -> Dict[str, Any]:
    """Evaluate whether a PR can board the release train and return a deterministic action."""
    import release_train as rt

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
