"""Private stdlib-only helpers for release_train_turbo retry classification and cycle parsing."""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping, Optional, Sequence


def _classify_blocked_outcome(
    reason_l: str,
    ejected: Sequence[Any],
    partial_batch: bool,
) -> tuple[str, int, str]:
    if "owner" in reason_l or "reject" in reason_l or "approval" in reason_l:
        return "blocked_permanent", 300, "owner_rejected"
    if ejected:
        return "blocked_permanent", 120, "ejected_prs"
    if partial_batch:
        return "progress", 0, "none"
    return "blocked_permanent", 300, "owner_rejected"


def classify_retry_outcome_impl(
    *,
    status: str,
    promoted: bool,
    main_before: str = "",
    main_after: str = "",
    partial_batch: bool = False,
    ejected: Sequence[Any] = (),
    blocking_reason: str = "",
    error_type: str = "",
    wait_seconds: Optional[int] = None,
    has_tx_checkpoint: bool = False,
) -> tuple[str, int, str]:
    if has_tx_checkpoint:
        return "recovery_required", 0, "phase2_recovery"
    if promoted or (main_before and main_after and main_after != main_before):
        return "progress", 0, "none"
    if error_type == "RateLimitExceededError":
        return "blocked_transient", max(30, min(int(wait_seconds or 300), 3600)), "rate_limit"
    if error_type == "CIQueueTimeoutError":
        return "blocked_transient", 120, "ci_timeout"
    if error_type == "IntegrationAuditBlockedError":
        return "blocked_permanent", 300, "audit_blocked"
    norm_status = str(status or "").strip().lower()
    reason_l = str(blocking_reason or "").lower()
    if norm_status == "idle":
        return "idle", 120, "none"
    if "lock" in reason_l and ("held" in reason_l or "contention" in reason_l or "busy" in reason_l):
        return "blocked_transient", 60, "lock_contention"
    if norm_status in ("failed", "aborted", "interrupted"):
        return "fatal", 60, "infra_error"
    if norm_status == "blocked":
        return _classify_blocked_outcome(reason_l, ejected, partial_batch)
    return "idle", 120, "none"


def parse_cycle_summary_json(stdout: str) -> tuple[dict[str, Any], bool]:
    text = (stdout or "").strip()
    if not text:
        return {}, False
    brace_idx = text.rfind("\n{")
    candidate = text[brace_idx + 1 :] if brace_idx != -1 else text
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return {}, False
    if not isinstance(parsed, dict):
        return {}, False
    has_status = isinstance(parsed.get("status"), str) and bool(parsed["status"].strip())
    has_retry_class = isinstance(parsed.get("retry_class"), str) and bool(parsed["retry_class"].strip())
    if has_status or has_retry_class:
        return parsed, True
    return {}, False


def resolve_parsed_retry_fields(
    exit_code: int,
    summary: Mapping[str, Any],
    *,
    has_tx: bool,
    valid_retry_classes: frozenset[str] | set[str],
    classify_fn: Callable[..., tuple[str, int, str]],
) -> tuple[str, int, str]:
    if "retry_class" in summary and not has_tx:
        raw_rc = str(summary["retry_class"])
        if raw_rc not in valid_retry_classes or (exit_code != 0 and raw_rc == "idle"):
            return "blocked_transient", 120, "invalid_cycle_output"
        return raw_rc, int(summary.get("retry_after_seconds", 120)), str(summary.get("blocker_kind", "none"))
    default_status = "failed" if exit_code == 1 else ("blocked" if exit_code == 2 else "idle")
    retry_class, retry_after, blocker_kind = classify_fn(
        status=str(summary.get("status") or default_status),
        promoted=bool(summary.get("promoted")),
        main_before=str(summary.get("main_before") or ""),
        main_after=str(summary.get("main_after") or ""),
        partial_batch=bool(summary.get("partial_batch")),
        ejected=summary.get("ejected_prs") or (),
        blocking_reason=str(summary.get("blocking_reason") or ""),
        error_type=str(summary.get("error_type") or ""),
        wait_seconds=summary.get("wait_seconds"),
        has_tx_checkpoint=has_tx,
    )
    if exit_code != 0 and retry_class == "idle":
        return "blocked_transient", 120, "unexpected_exit_code"
    return retry_class, retry_after, blocker_kind


def compute_transient_backoff(streak: int, base_seconds: float, max_seconds: float) -> float:
    return min(base_seconds * (2 ** (streak - 1)), max_seconds)
