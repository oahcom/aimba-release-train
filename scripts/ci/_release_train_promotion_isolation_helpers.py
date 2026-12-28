"""Private stdlib-only helpers for release_train_promotion_isolation."""
from __future__ import annotations

import inspect
import math
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from scripts.ci import release_train_signal_guard as _sig_guard
    from scripts.ci.release_train_common import parse_bool_env
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env, parse_bounded_int_env
    from scripts.ci._release_train_promotion_split_helpers import resolve_shutdown_cleanup_budget_seconds
except ImportError:  # pragma: no cover
    import release_train_signal_guard as _sig_guard  # type: ignore[no-redef]
    from release_train_common import parse_bool_env  # type: ignore[no-redef]
    from _release_train_turbo_runtime import parse_bounded_float_env, parse_bounded_int_env  # type: ignore[no-redef]
    from _release_train_promotion_split_helpers import resolve_shutdown_cleanup_budget_seconds  # type: ignore[no-redef]

BISECT_PARALLEL_CI_ENV = "AIMBA_BISECT_PARALLEL_CI"
BISECT_PARALLEL_LANES_ENV = "AIMBA_BISECT_PARALLEL_LANES"
BISECT_STAGGER_SECONDS_ENV = "AIMBA_BISECT_STAGGER_SECONDS"
BISECT_CANCEL_DRAIN_SECONDS_ENV = "AIMBA_BISECT_CANCEL_DRAIN_SECONDS"
DEFAULT_BISECT_PARALLEL_LANES = 2
MAX_BISECT_PARALLEL_LANES = 2
DEFAULT_BISECT_STAGGER_SECONDS = 3.0
MAX_BISECT_STAGGER_SECONDS = 24.0
DEFAULT_BISECT_CANCEL_DRAIN_SECONDS = 5.0
MAX_BISECT_CANCEL_DRAIN_SECONDS = 15.0


def validate_bisect_stagger_seconds(value: Any, *, max_seconds: Optional[float] = None) -> float:
    """Validate explicit stagger_seconds in [0.0, effective_max] (Fail-Closed)."""
    if max_seconds is not None:
        if isinstance(max_seconds, bool) or not isinstance(max_seconds, (int, float)):
            raise ValueError(f"invalid max_seconds={max_seconds!r}: must be a finite number >= 0.0")
        max_val = float(max_seconds)
        if not math.isfinite(max_val) or max_val < 0.0:
            raise ValueError(f"invalid max_seconds={max_seconds!r}: must be a finite number >= 0.0")
        limit = min(MAX_BISECT_STAGGER_SECONDS, max_val)
    else:
        limit = MAX_BISECT_STAGGER_SECONDS
    guard = _sig_guard.get_active_signal_guard()
    if guard is not None:
        limit = min(limit, float(guard.cleanup_budget_seconds))
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"invalid stagger_seconds={value!r}: must be a finite number in [0.0, {limit}]")
    stagger_val = float(value)
    if not math.isfinite(stagger_val) or stagger_val < 0.0 or stagger_val > limit:
        raise ValueError(f"invalid stagger_seconds={value!r}: must be a finite number in [0.0, {limit}]")
    return stagger_val


def resolve_bisect_parallel_ci(env: Optional[Mapping[str, str]] = None) -> bool:
    return parse_bool_env(
        BISECT_PARALLEL_CI_ENV, default=False, env=env, on_invalid="false", log_prefix="[release-train]",
    )


def resolve_bisect_parallel_lanes(env: Optional[Mapping[str, str]] = None) -> int:
    return parse_bounded_int_env(
        BISECT_PARALLEL_LANES_ENV, DEFAULT_BISECT_PARALLEL_LANES,
        min_value=1, max_value=MAX_BISECT_PARALLEL_LANES, env=env,
    )


def resolve_bisect_stagger_seconds(env: Optional[Mapping[str, str]] = None) -> float:
    max_stagger = min(MAX_BISECT_STAGGER_SECONDS, resolve_shutdown_cleanup_budget_seconds(env=env))
    guard = _sig_guard.get_active_signal_guard()
    if guard is not None:
        max_stagger = max(0.0, min(max_stagger, float(guard.cleanup_budget_seconds)))
    return parse_bounded_float_env(
        BISECT_STAGGER_SECONDS_ENV, min(DEFAULT_BISECT_STAGGER_SECONDS, max_stagger),
        min_value=0.0, max_value=max_stagger, strict_min=False, env=env,
    )


def resolve_bisect_cancel_drain_seconds(env: Optional[Mapping[str, str]] = None) -> float:
    max_drain = min(MAX_BISECT_CANCEL_DRAIN_SECONDS, resolve_shutdown_cleanup_budget_seconds(env=env))
    return parse_bounded_float_env(
        BISECT_CANCEL_DRAIN_SECONDS_ENV, min(DEFAULT_BISECT_CANCEL_DRAIN_SECONDS, max_drain),
        min_value=0.05, max_value=max_drain, strict_min=False, env=env,
    )


def bisect_batch_with_pair(
    batch: Sequence[Any],
    test_subset: Callable[[Sequence[Any]], Tuple[bool, List[str]]],
    test_pair: Callable[[Sequence[Any], Sequence[Any]], Tuple[Tuple[bool, List[str]], Tuple[bool, List[str]]]],
    *,
    root_result: Optional[Tuple[bool, List[str]]] = None,
) -> Tuple[List[Any], List[Tuple[Any, List[str]]]]:
    """Recursive bisect evaluating each split's left/right once via ``test_pair``."""
    items = list(batch)
    if not items:
        return [], []
    ok, details = test_subset(items) if root_result is None else root_result
    if ok:
        return items, []
    if len(items) == 1:
        return [], [(items[0], details)]
    mid = len(items) // 2
    left_items, right_items = items[:mid], items[mid:]
    left_res, right_res = test_pair(left_items, right_items)
    left_ok, left_bad = bisect_batch_with_pair(left_items, test_subset, test_pair, root_result=left_res)
    right_ok, right_bad = bisect_batch_with_pair(right_items, test_subset, test_pair, root_result=right_res)
    if left_ok and right_ok:
        combined = left_ok + right_ok
        ok_comb, comb_details = test_subset(combined)
        if ok_comb:
            return combined, left_bad + right_bad
        final_ok = list(left_ok)
        extra_bad: List[Tuple[Any, List[str]]] = []
        for cand in right_ok:
            ok_one, d_one = test_subset(final_ok + [cand])
            if ok_one:
                final_ok.append(cand)
            else:
                extra_bad.append((cand, d_one or comb_details))
        return final_ok, left_bad + right_bad + extra_bad
    return left_ok + right_ok, left_bad + right_bad


def _is_pair_cancelled(
    pair_cancel: threading.Event, eff_outer: threading.Event, guard: Any,
) -> bool:
    return pair_cancel.is_set() or eff_outer.is_set() or (guard is not None and guard.is_cancelled())


def _guard_cancel_or_raise(
    pair_cancel: threading.Event, eff_outer: threading.Event, guard: Any,
    exc_cls: type, msg: str,
) -> None:
    if _is_pair_cancelled(pair_cancel, eff_outer, guard):
        pair_cancel.set()
        raise exc_cls(msg)


def _is_cancel_exc(exc: BaseException) -> bool:
    return isinstance(exc, _sig_guard.RunCancelledError) or type(exc).__name__ == "RunCancelledError"


def _select_primary_exc(current: Optional[BaseException], exc: BaseException, cancelling: bool) -> BaseException:
    if current is None:
        return exc
    if cancelling:
        return exc if (_is_cancel_exc(exc) and not _is_cancel_exc(current)) else current
    return exc if (_is_cancel_exc(current) and not _is_cancel_exc(exc)) else current


def _bound_drain_deadline(current_deadline: Optional[float], guard: Any, now: float) -> float:
    deadline = current_deadline if current_deadline is not None else (now + resolve_bisect_cancel_drain_seconds())
    if guard is not None and guard.is_cancelled():
        rem_budget = float(guard.remaining_cleanup_budget(floor_seconds=0.0))
        guard_cap = now + (max(0.05, rem_budget * 0.5) if rem_budget > 0.0 else 0.0)
        deadline = min(deadline, guard_cap)
    return deadline


def _harvest_pair_done(
    done_flags: List[bool],
    handled: List[bool],
    lane_excs: List[Optional[BaseException]],
    primary_exc: Optional[BaseException],
    cancelling: bool,
    state_lock: threading.Lock,
) -> Optional[BaseException]:
    with state_lock:
        for idx, is_done in enumerate(done_flags):
            if not is_done or handled[idx]:
                continue
            handled[idx] = True
            exc = lane_excs[idx]
            if exc is not None:
                primary_exc = _select_primary_exc(primary_exc, exc, cancelling)
    return primary_exc


def _submit_and_wait_pair(
    ci_specs: Sequence[Tuple[int, str, str, Sequence[Any], float]],
    run_one: Callable[[str, str, Sequence[Any], float], Tuple[bool, List[str], Optional[str]]],
    results: List[Optional[Tuple[bool, List[str], Optional[str]]]],
    eff_outer: threading.Event,
    pair_cancel: threading.Event,
    guard: Any = None,
) -> None:
    def _should_cancel() -> bool:
        return eff_outer.is_set() or (guard is not None and guard.is_cancelled())

    # Use explicit daemon threads instead of ThreadPoolExecutor so a detached lane can
    # never hang Python 3.12's atexit concurrent.futures.thread._python_exit join().
    count = len(ci_specs)
    state_lock = threading.Lock()
    wakeup = threading.Event()
    done_flags = [False] * count
    handled = [False] * count
    lane_excs: List[Optional[BaseException]] = [None] * count
    threads: List[threading.Thread] = []

    def _worker(pos: int, res_idx: int, lane_id: str, cand_sha: str, subset: Sequence[Any], delay: float) -> None:
        try:
            res = run_one(lane_id, cand_sha, subset, delay)
            with state_lock:
                results[res_idx] = res
                done_flags[pos] = True
        except BaseException as exc:
            with state_lock:
                lane_excs[pos] = exc
                done_flags[pos] = True
            pair_cancel.set()
        finally:
            wakeup.set()

    for pos, (res_idx, lane_id, cand_sha, subset, delay) in enumerate(ci_specs):
        t = threading.Thread(
            target=_worker, args=(pos, res_idx, lane_id, cand_sha, subset, delay),
            name=f"bisect-ci-{lane_id}", daemon=True,
        )
        t.start()
        threads.append(t)

    primary_exc: Optional[BaseException] = None
    drain_deadline: Optional[float] = None
    try:
        while not all(handled):
            if _should_cancel():
                pair_cancel.set()
            wakeup.clear()
            primary_exc = _harvest_pair_done(done_flags, handled, lane_excs, primary_exc, _should_cancel(), state_lock)
            if all(handled):
                break
            wait_step = 0.05
            if pair_cancel.is_set():
                now = time.monotonic()
                drain_deadline = _bound_drain_deadline(drain_deadline, guard, now)
                if now >= drain_deadline:
                    break
                wait_step = min(0.05, max(0.01, drain_deadline - now))
            wakeup.wait(timeout=wait_step)
    finally:
        pair_cancel.set()
        primary_exc = _harvest_pair_done(done_flags, handled, lane_excs, primary_exc, _should_cancel(), state_lock)
        unfinished = 0
        for idx, t in enumerate(threads):
            if handled[idx]:
                t.join(timeout=0.05)
            else:
                unfinished += 1
        if unfinished:
            print(
                f"[release-train] WARNING: {unfinished} bisect CI lane(s) exceeded cancel drain budget; detaching daemon worker(s)",
                file=sys.stderr,
            )
    if _should_cancel() and (primary_exc is None or not _is_cancel_exc(primary_exc)):
        raise _sig_guard.RunCancelledError("bisect parallel CI cancelled") from primary_exc
    if primary_exc is not None:
        raise primary_exc


def run_pair_ci_probes(
    left_spec: Tuple[str, Sequence[Any], Tuple[bool, List[str], Optional[str]]],
    right_spec: Tuple[str, Sequence[Any], Tuple[bool, List[str], Optional[str]]],
    *,
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    lane_sem: threading.Semaphore,
    stagger_seconds: float,
    queue_timeout_check_fn: Callable[[Sequence[str]], bool],
    queue_timeout_exc_cls: type,
    outer_cancel: Optional[threading.Event] = None,
) -> Tuple[Tuple[bool, List[str], Optional[str]], Tuple[bool, List[str], Optional[str]]]:
    """Run remote CI checks concurrently for already-replayed immutable SHAs (max 2 lanes)."""
    stagger_val = validate_bisect_stagger_seconds(stagger_seconds)
    guard = _sig_guard.get_active_signal_guard()
    eff_outer = outer_cancel if outer_cancel is not None else (guard.cancel_event if guard is not None else threading.Event())
    pair_cancel = threading.Event()
    if _is_pair_cancelled(pair_cancel, eff_outer, guard):
        pair_cancel.set()
    results: List[Optional[Tuple[bool, List[str], Optional[str]]]] = [None, None]
    ci_specs: List[Tuple[int, str, str, Sequence[Any], float]] = []
    for idx, (lane_id, subset, replay_res) in enumerate((left_spec, right_spec)):
        r_ok, r_reasons, cand_sha = replay_res
        if not r_ok or not cand_sha:
            results[idx] = (False, list(r_reasons or []), None)
        else:
            ci_specs.append((idx, lane_id, cand_sha, subset, stagger_val if ci_specs else 0.0))
    if not ci_specs:
        return results[0], results[1]  # type: ignore[return-value]

    def _run_one(lane_id: str, cand_sha: str, subset: Sequence[Any], delay: float) -> Tuple[bool, List[str], Optional[str]]:
        _guard_cancel_or_raise(pair_cancel, eff_outer, guard, _sig_guard.RunCancelledError, f"cancelled before lane {lane_id} ({cand_sha[:12]})")
        with lane_sem:
            _guard_cancel_or_raise(pair_cancel, eff_outer, guard, _sig_guard.RunCancelledError, f"cancelled before CI lane {lane_id} ({cand_sha[:12]})")
            ok, ci_reasons = invoke_verify_candidate_ci(
                verify_candidate_ci, cand_sha, subset, lane_id=lane_id, cancel_event=pair_cancel, stagger_seconds=delay,
            )
        if not ok and queue_timeout_check_fn(ci_reasons or ()):
            raise queue_timeout_exc_cls(
                f"Fail-Closed CI queue/pending timeout for {cand_sha[:12]} (skipping bisection): "
                + "; ".join(str(r) for r in (ci_reasons or ()))
            )
        return bool(ok), list(ci_reasons or []), (cand_sha if ok else None)

    _submit_and_wait_pair(ci_specs, _run_one, results, eff_outer, pair_cancel, guard=guard)
    return results[0], results[1]  # type: ignore[return-value]


def resolve_active_cancel_event() -> threading.Event:
    """Return the active signal guard's cancel_event, or a fresh Event if none is active."""
    guard = _sig_guard.get_active_signal_guard()
    return guard.cancel_event if guard is not None else threading.Event()


def invoke_verify_candidate_ci(
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    cand_sha: str,
    subset: Sequence[Any],
    *,
    lane_id: str = "",
    cancel_event: Optional[threading.Event] = None,
    stagger_seconds: float = 0.0,
) -> Tuple[bool, List[str]]:
    """Invoke verify_candidate_ci forwarding lane_id/cancel_event/stagger_seconds only when accepted."""
    kwargs: Dict[str, Any] = {}
    if lane_id or cancel_event is not None or stagger_seconds > 0:
        try:
            params = inspect.signature(verify_candidate_ci).parameters
            has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if lane_id and ("lane_id" in params or has_varkw):
                kwargs["lane_id"] = lane_id
            if cancel_event is not None and ("cancel_event" in params or has_varkw):
                kwargs["cancel_event"] = cancel_event
            if stagger_seconds > 0 and ("stagger_seconds" in params or has_varkw):
                kwargs["stagger_seconds"] = float(stagger_seconds)
        except (TypeError, ValueError):
            pass
    if kwargs:
        try:
            return verify_candidate_ci(cand_sha, subset, **kwargs)
        except TypeError as exc:
            msg = str(exc)
            if "lane_id" not in msg and "cancel_event" not in msg and "stagger_seconds" not in msg:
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
    def _early(diags: List[str]) -> Tuple[Any, Tuple[int, ...], Sequence[Any]]:
        return unpromoted_result_fn(
            main_before=main_before, today_branch=today_branch,
            skipped_idempotent=skipped_idempotent, all_ejected=all_ejected,
            diagnostics=diags, owner_rejection_metadata=owner_rejection_metadata,
        ), (), rejected_owners
    if (
        getattr(approval_decision, "is_bug", False)
        or str(getattr(approval_decision, "verdict", "") or "").strip().upper() == "UNKNOWN"
    ):
        extra_diags = [*diagnostics]
        if is_explicit_batch_block:
            extra_diags.append("owner_batch_block")
        extra_diags.append("owner_approval_denied")
        return _early(extra_diags)
    if not rejected_owners and not raw_rejected_prs and not is_explicit_batch_block:
        return _early([*diagnostics, "owner_approval_denied"])

    actionable_rejected, batch_block = validate_rejection_fn(
        approval_decision,
        active_pr_numbers=accepted_prs,
    )
    if batch_block:
        diagnostics.append("owner_batch_block")
        return _early([*diagnostics, "owner_approval_denied"])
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
