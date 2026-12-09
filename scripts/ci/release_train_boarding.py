"""PR boarding evaluation and release train state classification (Issue #10 Stage 3)."""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_LOCK_HOLD_SECONDS = 5400


def _is_pid_alive(pid: Any) -> bool:
    if pid is None:
        return True
    try:
        pid_int = int(pid)
    except (TypeError, ValueError, OverflowError):
        return False
    if pid_int <= 0:
        return False
    try:
        os.kill(pid_int, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
        if exc.errno == errno.EPERM:
            return True
        return True


def _is_status_fresh(updated_at: Any, now: Optional[dt.datetime]) -> bool:
    if not isinstance(updated_at, str) or not updated_at.strip():
        return True
    try:
        updated_dt = dt.datetime.fromisoformat(updated_at.strip().replace("Z", "+00:00"))
        if updated_dt.tzinfo is None:
            updated_dt = updated_dt.replace(tzinfo=dt.timezone.utc)
        ref_now = now or dt.datetime.now(dt.timezone.utc)
        if ref_now.tzinfo is None:
            ref_now = ref_now.replace(tzinfo=dt.timezone.utc)
        return (ref_now - updated_dt).total_seconds() <= MAX_LOCK_HOLD_SECONDS
    except (TypeError, ValueError, OverflowError):
        return False


def _resolve_train_status(
    *,
    today_branch: str,
    running: bool,
    recovery_pending: bool,
    today_branch_exists: bool,
    today_branch_protected: bool = True,
    today_branch_locked: Optional[bool],
) -> Tuple[str, Optional[str], str]:
    if running:
        return "TRAIN_RUNNING", None, "Release train is running; wait for it to finish."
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
            f"Today's integration branch {today_branch} lacks verifiable branch "
            "protection; refusing to open for integration (fail-closed).",
        )
    if not today_branch_locked:
        return "OPEN_FOR_INTEGRATION", today_branch, "Today's integration branch is open."
    return "LOCKED_UNEXPECTED", None, "Today's branch is locked while the release train is not running."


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
    local_running = isinstance(local_status, dict) and local_status.get("state") == "running"
    if local_running:
        local_running = _is_pid_alive(local_status.get("pid")) and _is_status_fresh(local_status.get("updated_at"), now)

    _ = promoted_today  # Same-day multi-promotion keeps today_branch active regardless of tag presence.
    state, active, reason = _resolve_train_status(
        today_branch=today_branch,
        running=staging_branch_active or local_running,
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
    return [str(item.get("name") if isinstance(item, dict) else item) for item in (pr.get("labels") or [])]


def _comments(pr: Dict[str, Any]) -> List[str]:
    return [str(item.get("body") or "") if isinstance(item, dict) else str(item) for item in (pr.get("comments") or [])]


def _find_matching_evidence_obj(rt: Any, comments: Sequence[str], head: str) -> Optional[Dict[str, Any]]:
    for body in reversed(comments):
        for match in rt.REVIEW_EVIDENCE_RE.finditer(body or ""):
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


def _evaluate_review_evidence_and_verdicts(
    rt: Any,
    comments: Sequence[str],
    head: str,
    reasons: List[str],
) -> Tuple[bool, str, List[Dict[str, Any]]]:
    evidence_ok, evidence_reason = rt.verify_review_evidence(comments, head)
    verdict_checks: List[Dict[str, Any]] = []
    if not evidence_ok:
        reasons.append("Review evidence invalid: " + evidence_reason)
        if any("<!-- AIMBA_REVIEW_EVIDENCE:" in body and not rt.REVIEW_EVIDENCE_RE.search(body) for body in comments):
            reasons.append("AIMBA_REVIEW_EVIDENCE must be a single-line JSON comment.")
        return evidence_ok, evidence_reason, verdict_checks

    evidence_obj = _find_matching_evidence_obj(rt, comments, head)
    if evidence_obj is None:
        return evidence_ok, evidence_reason, verdict_checks
    for role in ("reviewer_1_reply", "reviewer_2_reply"):
        reply = evidence_obj.get(role)
        if isinstance(reply, str) and reply.strip():
            ok, reason = rt.parse_strict_final_verdict(reply)
            verdict_checks.append({"role": role, "ok": ok, "reason": reason})
            if not ok:
                reasons.append(f"{role} strict verdict rejected: {reason}")
    return evidence_ok, evidence_reason, verdict_checks


_TRAIN_BLOCKER_ACTIONS = {
    "TRAIN_RUNNING": "Wait for the release train to finish, then rerun preflight.",
    "RECOVERY_PENDING": "Wait for pending Phase 2 recovery to finish, then rerun preflight.",
    "WAITING_PRIOR_RELEASE": (
        "Wait for the prior release branch to finish promoting and today's branch to open, then rerun preflight."
    ),
    "LOCKED_UNEXPECTED": "Resolve the unexpected branch lock, then rerun preflight.",
}


def _select_next_action(
    *,
    train: Any,
    today_branch: Optional[str] = None,
    state: str,
    number: Any,
    draft: bool,
    base: str,
    expected: Any,
    allowed_bases: set[str],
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
    if train in _TRAIN_BLOCKER_ACTIONS:
        return _TRAIN_BLOCKER_ACTIONS[train]
    if train == "PROTECTION_MISSING":
        today_name = today_branch or "today's integration branch"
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
        return "Fix or wait for all six required CI checks to complete successfully, then rerun preflight."
    if not evidence_ok or any(not item["ok"] for item in verdict_checks):
        return (
            "Post a valid single-line AIMBA_REVIEW_EVIDENCE JSON comment "
            "and ensure both reviewer replies have strict APPROVE verdicts, then rerun preflight."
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
    import release_train as rt

    number = pr_data.get("number")
    head = str(pr_data.get("head_sha") or pr_data.get("headRefOid") or "")
    base = str(pr_data.get("base_branch") or pr_data.get("baseRefName") or "")
    state = str(pr_data.get("state") or "").lower()
    draft = bool(pr_data.get("is_draft", pr_data.get("isDraft", False)))
    labels = _labels(pr_data)
    comments = _comments(pr_data)
    expected = train_state.get("active_integration_branch")
    train = train_state.get("train_status")
    allowed_bases = {"main", expected} if expected else {"main"}
    blocked = sorted(set(labels).intersection(rt.BLOCKING_LABELS))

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
    if require_ready_label and rt.READY_LABEL not in labels:
        reasons.append(f"Missing required label {rt.READY_LABEL}.")

    checks_status, checks_detail = rt.evaluate_checks(pr_data.get("check_runs") or [], required=required_checks)
    if checks_status != "SUCCESS":
        reasons.append(f"Required CI checks are {checks_status}: " + ", ".join(checks_detail))

    evidence_ok, evidence_reason, verdict_checks = _evaluate_review_evidence_and_verdicts(rt, comments, head, reasons)
    next_action = _select_next_action(
        train=train, today_branch=train_state.get("today_branch"),
        state=state, number=number, draft=draft, base=base, expected=expected,
        allowed_bases=allowed_bases, blocked=blocked, checks_status=checks_status,
        evidence_ok=evidence_ok, verdict_checks=verdict_checks, require_ready_label=require_ready_label,
        ready_label=rt.READY_LABEL, labels=labels, reasons=reasons, repo=repo,
    )
    return {
        "eligible": not reasons,
        "pr_number": number,
        "head_sha": head,
        "base_branch": base,
        "expected_base_branch": expected,
        "train_status": train,
        "checks_status": checks_status,
        "checks_detail": checks_detail,
        "review_evidence_ok": evidence_ok,
        "review_evidence_reason": evidence_reason,
        "provenance_verified": False,
        "verdict_checks": verdict_checks,
        "blocking_reasons": reasons,
        "next_action": next_action,
    }
