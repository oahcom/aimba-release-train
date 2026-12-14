"""Private stdlib-only helpers for release_train_promotion_isolation."""
from __future__ import annotations

import inspect
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


def resolve_active_cancel_event() -> threading.Event:
    """Return the active signal guard's cancel_event, or a fresh Event if none is active."""
    try:
        from scripts.ci.release_train_signal_guard import get_active_signal_guard
    except ImportError:  # pragma: no cover
        from release_train_signal_guard import get_active_signal_guard  # type: ignore[no-redef]
    guard = get_active_signal_guard()
    if guard is not None:
        return guard.cancel_event
    return threading.Event()


def invoke_verify_candidate_ci(
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    cand_sha: str,
    subset: Sequence[Any],
    *,
    lane_id: str = "",
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[bool, List[str]]:
    """Invoke verify_candidate_ci forwarding lane_id/cancel_event only when accepted."""
    kwargs: Dict[str, Any] = {}
    if lane_id or cancel_event is not None:
        try:
            params = inspect.signature(verify_candidate_ci).parameters
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if lane_id and ("lane_id" in params or has_varkw):
                kwargs["lane_id"] = lane_id
            if cancel_event is not None and ("cancel_event" in params or has_varkw):
                kwargs["cancel_event"] = cancel_event
        except (TypeError, ValueError):
            pass
    if kwargs:
        try:
            return verify_candidate_ci(cand_sha, subset, **kwargs)
        except TypeError as exc:
            msg = str(exc)
            if "lane_id" not in msg and "cancel_event" not in msg:
                raise
    return verify_candidate_ci(cand_sha, subset)


def check_ff_convergence_conflicts(
    subset: Sequence[Any],
    convergence_ref: Optional[str],
    chunk_base: str,
    ff_tip: str,
    run_git_fn: Callable[[Sequence[str]], Any],
    merge_tree_conflicts_fn: Callable[..., Tuple[Optional[bool], List[str]]],
) -> List[Dict[str, Any]]:
    if not convergence_ref:
        return []
    base_conflict, _ = merge_tree_conflicts_fn(convergence_ref, chunk_base, run_git_fn)
    if base_conflict is not False:
        return []
    has_conflict, conflict_files = merge_tree_conflicts_fn(convergence_ref, ff_tip, run_git_fn)
    if not has_conflict:
        return []
    detail = f": {', '.join(conflict_files[:5])}" if conflict_files else ""
    return [
        {
            "number": c.pr_number,
            "commit": c.sha,
            "reason": f"merge_back_conflict_with_release_branch{detail}",
        }
        for c in subset
    ]


def record_replay_conflicts(
    replay_bad: Sequence[Dict[str, Any]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
) -> List[str]:
    reasons: List[str] = []
    for item in replay_bad:
        bad_sha = str(item.get("commit") or "").strip().lower()
        if bad_sha:
            conflict_shas.add(bad_sha)
        bad_num = item.get("number")
        if bad_num is not None:
            conflict_prs.add(int(bad_num))
        reasons.append(f"replay conflict on PR #{item.get('number')}: {item.get('reason')}")
    return reasons


def classify_owner_non_approval(
    approval_decision: Any,
    accepted_prs: Sequence[int],
    *,
    main_before: str,
    today_branch: str,
    skipped_idempotent: Sequence[Any],
    all_ejected: List[Any],
    diagnostics: List[str],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    unpromoted_result_fn: Callable[..., Any],
    validate_rejection_fn: Callable[..., Tuple[Tuple[int, ...], bool]],
) -> Tuple[Optional[Any], Tuple[int, ...], Sequence[Any]]:
    rejected_owners = getattr(approval_decision, "rejected_owners", ()) or ()
    raw_rejected_prs = getattr(approval_decision, "rejected_prs", ()) or ()
    is_explicit_batch_block = bool(getattr(approval_decision, "batch_block", False))
    if (
        getattr(approval_decision, "is_bug", False)
        or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == "UNKNOWN"
    ):
        extra_diags = [*diagnostics]
        if is_explicit_batch_block:
            extra_diags.append("owner_batch_block")
        extra_diags.append("owner_approval_denied")
        early = unpromoted_result_fn(
            main_before=main_before,
            today_branch=today_branch,
            skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected,
            diagnostics=extra_diags,
            owner_rejection_metadata=owner_rejection_metadata,
        )
        return early, (), rejected_owners
    if not rejected_owners and not raw_rejected_prs and not is_explicit_batch_block:
        early = unpromoted_result_fn(
            main_before=main_before,
            today_branch=today_branch,
            skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected,
            diagnostics=[*diagnostics, "owner_approval_denied"],
            owner_rejection_metadata=owner_rejection_metadata,
        )
        return early, (), rejected_owners

    actionable_rejected, batch_block = validate_rejection_fn(
        approval_decision,
        active_pr_numbers=accepted_prs,
    )
    if batch_block:
        diagnostics.append("owner_batch_block")
        early = unpromoted_result_fn(
            main_before=main_before,
            today_branch=today_branch,
            skipped_idempotent=skipped_idempotent,
            all_ejected=all_ejected,
            diagnostics=[*diagnostics, "owner_approval_denied"],
            owner_rejection_metadata=owner_rejection_metadata,
        )
        return early, (), rejected_owners
    return None, actionable_rejected, rejected_owners


def append_cascade_skipped_failures(
    cascade_skipped: Sequence[Dict[str, Any]],
    target_sha: str,
    review_round: int,
    all_ejected: List[Any],
    diagnostics: List[str],
    isolated_failure_cls: type,
) -> None:
    if not cascade_skipped:
        return
    for item in cascade_skipped:
        all_ejected.append(
            isolated_failure_cls(
                pr_number=int(item["pr_number"]),
                sha=str(item.get("sha") or target_sha),
                stage=str(item.get("stage") or "owner_reject_cascade"),
                reason=str(item.get("reason") or "cascade_conflict"),
            )
        )
    diagnostics.append(
        f"owner_reject_cascade_round_{review_round}="
        + ",".join(f"#{int(item['pr_number'])}" for item in cascade_skipped)
    )
