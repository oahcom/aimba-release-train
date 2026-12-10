"""Fail-closed paginated check-runs fetching and validation for release_train."""
from __future__ import annotations

import json
import time
from typing import Any, Callable, Dict, List

from release_train_retry import compute_bounded_backoff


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
    *,
    max_attempts: int = 3,
    backoff_seconds: float = 0.2,
    max_backoff_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> List[Dict[str, Any]]:
    """Fetch every check-run page and fail closed on malformed or partial payloads.

    A truncated payload reads as "fewer checks than exist", so required contexts
    stay PENDING until the polling budget burns out and the run is rejected for a
    reason that never happened. Pages are re-fetched once when they disagree with
    each other (a check set can mutate mid-pagination); any remaining
    inconsistency raises instead of degrading to a partial list.
    """
    attempts = max(1, int(max_attempts))
    for attempt in range(1, attempts + 1):
        out = run_with_retry([
            "gh", "api", "--paginate", "--slurp",
            f"repos/{repo}/commits/{sha}/check-runs?per_page=100",
        ])
        try:
            return parse_check_runs(sha, out)
        except ValueError:
            if attempt >= attempts:
                raise
            delay = compute_bounded_backoff(
                attempt, base_seconds=backoff_seconds, max_seconds=max_backoff_seconds,
            )
            if delay > 0.0:
                sleep_fn(delay)
    raise AssertionError("unreachable")
