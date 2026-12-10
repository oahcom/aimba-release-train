#!/usr/bin/env python3
"""Release-train state classification and read-only PR boarding evaluation."""
from __future__ import annotations

import datetime as dt
import errno
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_boarding", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_boarding") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_boarding"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_boarding"):
        _scripts_ci_pkg.release_train_boarding = sys.modules["scripts.ci.release_train_boarding"]

MAX_LOCK_HOLD_SECONDS = 5400


def _probe_pid_running(pid_int: int) -> bool:
    try:
        os.kill(pid_int, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno != errno.ESRCH
    return True


def _is_local_pid_running(pid: Any) -> bool:
    if pid is None:
        return True
    try:
        pid_int = int(pid)
    except (TypeError, ValueError, OverflowError):
        return False
    if pid_int <= 0:
        return False
    return _probe_pid_running(pid_int)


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
    status_mod = sys.modules.get("release_train_status")
    max_hold = getattr(status_mod, "MAX_LOCK_HOLD_SECONDS", MAX_LOCK_HOLD_SECONDS)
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
    if not _is_local_pid_running(local_status.get("pid")):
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


def _comments(pr: Dict[str, Any]) -> List[str]:
    return [
        str(item.get("body") or "") if isinstance(item, dict) else str(item)
        for item in (pr.get("comments") or [])
    ]


def _parse_evidence_match(raw_json: str, head: str) -> Optional[Dict[str, Any]]:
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
    evidence_re: Any,
) -> Optional[Dict[str, Any]]:
    for body in reversed(comments):
        for match in evidence_re.finditer(body or ""):
            candidate = _parse_evidence_match(match.group(1), head)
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


def _evaluate_evidence_and_verdicts(
    comments: Sequence[str],
    head: str,
    rt: Any,
) -> Tuple[bool, str, List[Dict[str, Any]], List[str]]:
    evidence_ok, evidence_reason = rt.verify_review_evidence(comments, head)
    reasons: List[str] = []
    verdict_checks: List[Dict[str, Any]] = []
    if evidence_ok:
        evidence_obj = _find_matching_evidence_obj(comments, head, rt.REVIEW_EVIDENCE_RE)
        verdict_checks, verdict_reasons = _collect_verdict_checks(
            evidence_obj, rt.parse_strict_final_verdict
        )
        reasons.extend(verdict_reasons)
        return evidence_ok, evidence_reason, verdict_checks, reasons

    reasons.append("Review evidence invalid: " + evidence_reason)
    if any(
        "<!-- AIMBA_REVIEW_EVIDENCE:" in body and not rt.REVIEW_EVIDENCE_RE.search(body)
        for body in comments
    ):
        reasons.append("AIMBA_REVIEW_EVIDENCE must be a single-line JSON comment.")
    return evidence_ok, evidence_reason, verdict_checks, reasons


def _select_train_next_action(
    train: Any,
    train_state: Dict[str, Any],
) -> Optional[str]:
    if train == "TRAIN_RUNNING":
        return "Wait for the release train to finish, then rerun preflight."
    if train == "RECOVERY_PENDING":
        return "Wait for pending Phase 2 recovery to finish, then rerun preflight."
    if train == "WAITING_PRIOR_RELEASE":
        return "Wait for the prior release branch to finish promoting and today's branch to open, then rerun preflight."
    if train == "PROTECTION_MISSING":
        today_name = train_state.get("today_branch") or "today's integration branch"
        return f"Reconcile branch protection on {today_name}, then rerun preflight."
    if train == "LOCKED_UNEXPECTED":
        return "Resolve the unexpected branch lock, then rerun preflight."
    return None


def _select_pr_next_action(
    *,
    train: Any,
    train_state: Dict[str, Any],
    state: str,
    draft: bool,
    number: Any,
    repo: str,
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
) -> str:
    train_action = _select_train_next_action(train, train_state)
    if train_action is not None:
        return train_action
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
    reasons: List[str] = []

    if train != "OPEN_FOR_INTEGRATION":
        reasons.append(f"Train state blocks boarding: {train}.")
    if state != "open":
        reasons.append(f"PR state must be open (found {state or 'unknown'}).")
    if draft:
        reasons.append("Draft PR cannot board.")

    allowed_bases = {"main", expected} if expected else {"main"}
    if expected is not None and base not in allowed_bases:
        reasons.append(f"Base branch mismatch: expected {expected!r}, found {base!r}.")

    blocked = sorted(set(labels).intersection(rt.BLOCKING_LABELS))
    if blocked:
        reasons.append("Blocking labels: " + ", ".join(blocked))
    if require_ready_label and rt.READY_LABEL not in labels:
        reasons.append(f"Missing required label {rt.READY_LABEL}.")

    checks_status, checks_detail = rt.evaluate_checks(
        pr_data.get("check_runs") or [],
        required=required_checks,
    )
    if checks_status != "SUCCESS":
        reasons.append(
            f"Required CI checks are {checks_status}: " + ", ".join(checks_detail)
        )

    evidence_ok, evidence_reason, verdict_checks, evidence_reasons = (
        _evaluate_evidence_and_verdicts(comments, head, rt)
    )
    reasons.extend(evidence_reasons)

    next_action = _select_pr_next_action(
        train=train,
        train_state=train_state,
        state=state,
        draft=draft,
        number=number,
        repo=repo,
        base=base,
        expected=expected,
        allowed_bases=allowed_bases,
        blocked=blocked,
        checks_status=checks_status,
        evidence_ok=evidence_ok,
        verdict_checks=verdict_checks,
        require_ready_label=require_ready_label,
        ready_label=rt.READY_LABEL,
        labels=labels,
        reasons=reasons,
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
