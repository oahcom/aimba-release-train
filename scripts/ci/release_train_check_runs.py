"""Fail-closed paginated check-runs fetching and validation for release_train."""
from __future__ import annotations

import json
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Sequence, Tuple

try:
    from gh_transient_retry import is_transient_error
except ImportError:
    from scripts.ci.gh_transient_retry import is_transient_error  # type: ignore[no-redef]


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
        parsed = _try_parse_check_runs(sha, out, reraise=(attempt == 1))
        if parsed is not None:
            return parsed
    raise AssertionError("unreachable")


def _try_parse_check_runs(sha: str, out: str, *, reraise: bool) -> List[Dict[str, Any]] | None:
    try:
        return parse_check_runs(sha, out)
    except ValueError:
        if reraise:
            raise
        return None


def _handle_transient_poll_error(
    exc: Exception,
    *,
    sha: str,
    consecutive_transient: int,
    max_transient_timeouts: int,
    poll_interval_seconds: int,
    timeout_seconds: int,
    deadline: float,
    clock_fn: Callable[[], float],
    exponential_backoff: bool,
) -> float:
    if exponential_backoff and not is_transient_error(exc):
        raise exc
    if consecutive_transient > max_transient_timeouts:
        suffix = f": {exc}" if exponential_backoff else ""
        raise RuntimeError(
            f"transient timeout limit exceeded ({max_transient_timeouts}) for {sha[:12]}{suffix}"
        ) from exc
    if exponential_backoff:
        delay = min(float(poll_interval_seconds) * (2 ** (consecutive_transient - 1)), 120.0)
        msg = (
            f"WARNING: transient timeout ({consecutive_transient}/{max_transient_timeouts}) "
            f"polling required checks for {sha[:12]}: {exc}; backing off {delay:.1f}s"
        )
        timeout_suffix = f": {exc}"
    else:
        delay = float(poll_interval_seconds)
        msg = (
            f"WARNING: transient timeout ({consecutive_transient}/{max_transient_timeouts}) "
            f"polling required checks for {sha[:12]}: {type(exc).__name__}"
        )
        timeout_suffix = ""
    print(msg, file=sys.stderr)
    if clock_fn() >= deadline:
        raise RuntimeError(
            f"timeout after {timeout_seconds}s during check polling for {sha[:12]}{timeout_suffix}"
        ) from exc
    return delay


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
) -> Tuple[bool, List[str]]:
    deadline = clock_fn() + timeout_seconds
    last_details: List[str] = []
    consecutive_transient = 0
    while True:
        try:
            runs = fetch_runs(sha)
            consecutive_transient = 0
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            consecutive_transient += 1
            delay = _handle_transient_poll_error(
                exc,
                sha=sha,
                consecutive_transient=consecutive_transient,
                max_transient_timeouts=max_transient_timeouts,
                poll_interval_seconds=poll_interval_seconds,
                timeout_seconds=timeout_seconds,
                deadline=deadline,
                clock_fn=clock_fn,
                exponential_backoff=False,
            )
            sleep_fn(delay)
            continue
        except RuntimeError as exc:
            consecutive_transient += 1
            backoff = _handle_transient_poll_error(
                exc,
                sha=sha,
                consecutive_transient=consecutive_transient,
                max_transient_timeouts=max_transient_timeouts,
                poll_interval_seconds=poll_interval_seconds,
                timeout_seconds=timeout_seconds,
                deadline=deadline,
                clock_fn=clock_fn,
                exponential_backoff=True,
            )
            sleep_fn(backoff)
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
        sleep_fn(poll_interval_seconds)
