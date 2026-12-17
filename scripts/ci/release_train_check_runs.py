"""Fail-closed paginated check-runs fetching and validation for release_train."""
from __future__ import annotations

import json
import random
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from gh_transient_retry import is_transient_error
    from release_train_signal_guard import RunCancelledError
except ImportError:
    from scripts.ci.gh_transient_retry import is_transient_error  # type: ignore[no-redef]
    from scripts.ci.release_train_signal_guard import RunCancelledError  # type: ignore[no-redef]

_RETRY_AFTER_RE = re.compile(r"retry[- ]after[^0-9]{0,8}(\d+(?:\.\d+)?)", re.IGNORECASE)


def check_run_recency_key(run: Mapping[str, Any], idx: int) -> Tuple[int, str, int]:
    """Sort key for GitHub Check Runs: monotonic id first, then timestamp, then list order."""
    raw_id = run.get("id")
    if isinstance(raw_id, bool) or raw_id is None:
        run_id = 0
    else:
        try:
            run_id = int(raw_id)
        except (TypeError, ValueError):
            run_id = 0
    ts = str(run.get("created_at") or run.get("started_at") or run.get("completed_at") or "")
    return (run_id, ts, -idx)


def _extract_retry_after_seconds(exc: BaseException) -> Optional[float]:
    m = _RETRY_AFTER_RE.search(str(exc or ""))
    if not m:
        return None
    try:
        val = float(m.group(1))
        return max(1.0, min(val, 300.0))
    except ValueError:
        return None


def _interruptible_sleep(
    seconds: float,
    *,
    cancel_event: Optional[threading.Event],
    sleep_fn: Callable[[float], None],
) -> None:
    delay = max(0.0, float(seconds))
    if delay <= 0.0:
        if cancel_event is not None and cancel_event.is_set():
            raise RunCancelledError("check-runs polling cancelled")
        return
    if cancel_event is not None:
        if cancel_event.wait(timeout=delay):
            raise RunCancelledError("check-runs polling cancelled")
        return
    sleep_fn(delay)


def parse_check_runs(sha: str, out: str) -> List[Dict[str, Any]]:
    """Validate every slurped page: shape, total_count, check_runs, and unique positive integer run ids."""
    try:
        payload = json.loads(out)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Malformed check-runs payload for {sha[:12]}: not JSON ({exc})") from exc
    pages = payload if isinstance(payload, list) else [payload]
    if not pages:
        raise ValueError(f"Malformed check-runs payload for {sha[:12]}: empty pagination result")
    runs: List[Dict[str, Any]] = []
    totals: set[int] = set()
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            raise ValueError(
                f"Malformed check-runs page {index} for {sha[:12]}: expected object, got {type(page).__name__}"
            )
        total_count = page.get("total_count")
        if isinstance(total_count, bool) or not isinstance(total_count, int) or total_count < 0:
            raise ValueError(
                f"Malformed check-runs page {index} for {sha[:12]}: total_count must be a non-negative integer, got {total_count!r}"
            )
        totals.add(total_count)
        if "check_runs" not in page:
            raise ValueError(f"Malformed check-runs page {index} for {sha[:12]}: missing check_runs")
        page_runs = page["check_runs"]
        if not isinstance(page_runs, list):
            raise ValueError(
                f"Malformed check-runs page {index} for {sha[:12]}: check_runs must be a list, got {type(page_runs).__name__}"
            )
        for run_index, item in enumerate(page_runs):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Malformed check-run {index}:{run_index} for {sha[:12]}: expected object, got {type(item).__name__}"
                )
            run_id = item.get("id")
            if isinstance(run_id, bool) or not isinstance(run_id, int) or run_id <= 0:
                raise ValueError(
                    f"Malformed check-run {index}:{run_index} for {sha[:12]}: id must be a positive integer, got {run_id!r}"
                )
            runs.append(item)
    if len(totals) != 1:
        raise ValueError(f"Malformed check-runs payload for {sha[:12]}: inconsistent total_count {sorted(totals)}")
    ids = [run["id"] for run in runs]
    if len(set(ids)) != len(ids):
        raise ValueError(
            f"Incomplete check-runs pagination for {sha[:12]}: {len(ids) - len(set(ids))} duplicate run id(s)"
        )
    total = totals.pop()
    if len(runs) != total:
        raise ValueError(f"Incomplete check-runs pagination for {sha[:12]}: collected {len(runs)} of {total}")
    return runs


def fetch_check_runs(
    run_with_retry: Callable[[List[str]], str],
    repo: str,
    sha: str,
) -> List[Dict[str, Any]]:
    """Fetch every check-run page and fail closed on malformed or partial payloads.

    A truncated payload reads as "fewer checks than exist", so required contexts
    stay PENDING until the polling budget burns out and the run is rejected for a
    reason that never happened. Pages are re-fetched once when they disagree with
    each other (a check set can mutate mid-pagination); any remaining
    inconsistency raises instead of degrading to a partial list.
    """
    for attempt in range(2):
        out = run_with_retry([
            "gh", "api", "--paginate", "--slurp",
            f"repos/{repo}/commits/{sha}/check-runs?per_page=100",
        ])
        try:
            return parse_check_runs(sha, out)
        except ValueError:
            if attempt == 1:
                raise
    raise AssertionError("unreachable")


def wait_for_required_checks_loop(
    fetch_runs: Callable[[str], List[Dict[str, Any]]],
    sha: str,
    *,
    required: Sequence[str],
    evaluate_checks_fn: Callable[..., Tuple[str, List[str]]],
    timeout_seconds: int = 2700,
    poll_interval_seconds: int = 20,
    max_transient_timeouts: int = 5,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    cancel_event: Optional[threading.Event] = None,
    stagger_seconds: float = 0.0,
    active_lanes: int = 1,
    jitter_fn: Optional[Callable[[float, float], float]] = None,
) -> Tuple[bool, List[str]]:
    deadline = clock_fn() + timeout_seconds
    last_details: List[str] = []
    consecutive_transient = 0
    if stagger_seconds > 0:
        _interruptible_sleep(stagger_seconds, cancel_event=cancel_event, sleep_fn=sleep_fn)

    def _next_poll_delay() -> float:
        base = float(poll_interval_seconds)
        if active_lanes > 1:
            base = max(base, 10.0 * float(active_lanes))
            jfn = jitter_fn or random.uniform
            return max(1.0, base * float(jfn(0.85, 1.15)))
        return base

    while True:
        if cancel_event is not None and cancel_event.is_set():
            raise RunCancelledError(f"check-runs polling cancelled for {sha[:12]}")
        try:
            runs = fetch_runs(sha)
            consecutive_transient = 0
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            consecutive_transient += 1
            if consecutive_transient > max_transient_timeouts:
                raise RuntimeError(
                    f"transient timeout limit exceeded ({max_transient_timeouts}) for {sha[:12]}"
                ) from exc
            print(
                f"WARNING: transient timeout ({consecutive_transient}/{max_transient_timeouts}) "
                f"polling required checks for {sha[:12]}: {type(exc).__name__}",
                file=sys.stderr,
            )
            if clock_fn() >= deadline:
                raise RuntimeError(
                    f"timeout after {timeout_seconds}s during check polling for {sha[:12]}"
                ) from exc
            _interruptible_sleep(_next_poll_delay(), cancel_event=cancel_event, sleep_fn=sleep_fn)
            continue
        except RuntimeError as exc:
            if not is_transient_error(exc):
                raise
            consecutive_transient += 1
            if consecutive_transient > max_transient_timeouts:
                raise RuntimeError(
                    f"transient timeout limit exceeded ({max_transient_timeouts}) for {sha[:12]}: {exc}"
                ) from exc
            retry_after = _extract_retry_after_seconds(exc)
            backoff = retry_after if retry_after is not None else min(
                float(poll_interval_seconds) * (2 ** (consecutive_transient - 1)), 120.0
            )
            print(
                f"WARNING: transient timeout ({consecutive_transient}/{max_transient_timeouts}) "
                f"polling required checks for {sha[:12]}: {exc}; backing off {backoff:.1f}s",
                file=sys.stderr,
            )
            if clock_fn() >= deadline:
                raise RuntimeError(
                    f"timeout after {timeout_seconds}s during check polling for {sha[:12]}: {exc}"
                ) from exc
            _interruptible_sleep(backoff, cancel_event=cancel_event, sleep_fn=sleep_fn)
            continue
        except ValueError as exc:
            # Abort: a payload we cannot read says nothing about the PRs, and False feeds eject.
            raise RuntimeError(f"unreadable check-runs for {sha[:12]}: {exc}") from exc
        state, details = evaluate_checks_fn(runs, required=required)
        last_details = details
        if state == "SUCCESS":
            return True, []
        if state == "FAILURE":
            return False, details
        if clock_fn() >= deadline:
            return False, [f"timeout after {timeout_seconds}s: " + ", ".join(last_details)]
        _interruptible_sleep(_next_poll_delay(), cancel_event=cancel_event, sleep_fn=sleep_fn)
