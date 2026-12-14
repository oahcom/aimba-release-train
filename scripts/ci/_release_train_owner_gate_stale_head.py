"""Stale-head handling for passed/auto_bypassed Owner gate receipts."""
from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence


def handle_stale_passed_or_bypassed_receipt(
    *,
    repo: str,
    pr: Mapping[str, Any],
    pr_number: int,
    head_sha: str,
    comments: Sequence[Mapping[str, Any]],
    latest: Any,
    run_count: int,
    trusted_logins: frozenset[str],
    max_runs: int,
    retry_label: str,
    attempt_state_path: Path | None = None,
    cycle_deadline: float | None,
    clock_fn: Callable[[], float] | None,
    has_explicit_retry_trigger_fn: Callable[..., bool],
    remove_retry_label_fn: Callable[[str, int], None],
    safe_remove_retry_label_fn: Callable[[Callable[[str, int], None], str, int], None],
    try_reserve_attempt_fn: Callable[..., bool],
    execute_reserved_run_fn: Callable[[int], tuple[bool, Any]],
    make_transient_rollback_action_fn: Callable[..., Any],
    pre_dispatch_budget_error_cls: type[Exception],
    action_cls: type[Any],
    reissue_auto_bypass_fn: Callable[[], Any] | None = None,
) -> Any:
    """Evaluate a PR whose latest trusted receipt is passed/auto_bypassed on a stale head."""
    has_retry_label = any(
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower() == retry_label.strip().lower()
        for lbl in (pr.get("labels") or ())
    )
    has_explicit_retry = has_explicit_retry_trigger_fn(
        pr, comments, after_receipt=latest, trusted_logins=trusted_logins
    )
    if latest.status != "auto_bypassed" and run_count >= max_runs and not has_explicit_retry:
        print(
            f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run_count={run_count} "
            f"head={head_sha[:12]} (cap reached on stale passed head; fail-closed)",
            file=sys.stderr,
        )
        return action_cls(
            pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded",
            run_number=run_count,
            detail=f"{max_runs}-run Owner review hard cap reached; fail-closed on stale head {head_sha[:12]}",
        )
    if not has_explicit_retry:
        print(
            f"[owner-gate] INFO [STALE_HEAD_AWAITING_RETRY]: pr=#{pr_number} "
            f"head={head_sha[:12]} receipt_head={latest.head[:12]} receipt_status={latest.status} "
            f"(skipping without explicit retry trigger)",
            file=sys.stderr,
        )
        return action_cls(
            pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry",
            run_number=run_count, status=latest.status,
            detail=f"latest {latest.status} receipt is for stale head {latest.head[:12]}; awaiting explicit retry",
        )
    if run_count >= max_runs:
        if reissue_auto_bypass_fn is None:
            if latest.status != "auto_bypassed" and has_retry_label:
                safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)
            print(
                f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run_count={run_count} "
                f"head={head_sha[:12]} (cap reached on stale {latest.status} head; fail-closed)",
                file=sys.stderr,
            )
            return action_cls(
                pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded",
                run_number=run_count,
                detail=f"{max_runs}-run Owner review hard cap reached; fail-closed on stale head {head_sha[:12]}",
            )
        act = reissue_auto_bypass_fn()
        if has_retry_label:
            safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)
        return act
    next_run = run_count + 1
    if cycle_deadline is not None and (clock_fn or time.monotonic)() >= cycle_deadline:
        return make_transient_rollback_action_fn(
            pr_number, head_sha,
            pre_dispatch_budget_error_cls(f"PR #{pr_number}: cycle deadline reached before run {next_run} reservation"),
            run_number=run_count,
        )
    if not try_reserve_attempt_fn(attempt_state_path, repo, pr_number, next_run, head_sha):
        print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run={next_run} head={head_sha[:12]} (stale head retry)", file=sys.stderr)
        return action_cls(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=next_run)
    preserve_retry_label = True
    try:
        preserve_retry_label, act = execute_reserved_run_fn(next_run)
        return act
    finally:
        if not preserve_retry_label and has_retry_label:
            safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)
