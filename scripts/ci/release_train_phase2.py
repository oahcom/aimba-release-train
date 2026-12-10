"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_integration import _parse_release_branch_date
from release_train_selection import CST, daily_release_branches, may_unlock_release_date

CARRYOVER_LOOKBACK_DAYS = 14


@dataclass(frozen=True)
class BranchSelection:
    """Resolved release branch target and cross-midnight carryover metadata."""

    target_date: date
    today_branch: str
    next_branch: str
    today_branch_exists: bool
    selection_status: str  # "today_branch" | "explicit_date" | "carryover_selected" | "branch_missing"
    carryover_from: Optional[str] = None


def _collect_pending_carryover_branches(gh: Any, natural_today_date: date) -> List[Tuple[date, str, int]]:
    pending: List[Tuple[date, str, int]] = []
    for offset in range(CARRYOVER_LOOKBACK_DAYS, 0, -1):
        b_date = natural_today_date - timedelta(days=offset)
        b_name = f"release/{b_date.isoformat()}"
        if not gh.branch_exists(b_name):
            continue
        cmp = gh.compare_branches("main", b_name)
        ahead_by = cmp.get("ahead_by") if isinstance(cmp, dict) else None
        if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
            raise RuntimeError(f"Fail-Closed: compare_branches('main', {b_name!r}) returned invalid ahead_by={ahead_by!r}")
        if ahead_by > 0:
            pending.append((b_date, b_name, ahead_by))
    return pending


def _is_subsumed_by_newer(gh: Any, older_name: str, newer_items: Sequence[Tuple[date, str, int]]) -> bool:
    for _nd, newer_name, _na in newer_items:
        sub_cmp = gh.compare_branches(newer_name, older_name)
        sub_ahead = sub_cmp.get("ahead_by") if isinstance(sub_cmp, dict) else None
        if not isinstance(sub_ahead, bool) and sub_ahead == 0:
            return True
    return False


def resolve_target_release_branch(
    gh: Any,
    *,
    release_date: Optional[date] = None,
    now: Optional[datetime] = None,
    daily_release_branches_fn: Callable[[Optional[datetime]], Tuple[str, str]] = daily_release_branches,
) -> BranchSelection:
    """Resolve active release branch with bounded cross-midnight carryover and multi-branch Fail-Closed."""
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    current_cst_date = (now or datetime.now(CST)).astimezone(CST).date()
    if release_date is not None:
        target_now = datetime.combine(release_date, datetime.min.time(), tzinfo=CST)
        today_branch, next_branch = daily_release_branches_fn(target_now)
        exists = bool(gh.branch_exists(today_branch))
        return BranchSelection(
            target_date=release_date, today_branch=today_branch, next_branch=next_branch,
            today_branch_exists=exists, selection_status="explicit_date" if exists else "branch_missing",
        )
    target_now = datetime.combine(current_cst_date, datetime.min.time(), tzinfo=CST)
    natural_today, natural_next = daily_release_branches_fn(target_now)
    natural_today_date = _parse_release_branch_date(natural_today) or current_cst_date
    if gh.branch_exists(natural_today):
        return BranchSelection(
            target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
            today_branch_exists=True, selection_status="today_branch",
        )
    pending = _collect_pending_carryover_branches(gh, natural_today_date)
    if len(pending) >= 2:
        # Filter out older branches already 100% subsumed (ancestor) by a newer pending branch
        # (e.g., locked release/2026-12-09 zero-diff bridged into release/2026-12-10).
        pending = [
            item for idx, item in enumerate(pending)
            if not _is_subsumed_by_newer(gh, item[1], pending[idx + 1 :])
        ]
    if len(pending) >= 2:
        listing = ", ".join(f"{name} (ahead_by={ahead})" for _d, name, ahead in pending)
        raise RuntimeError(
            f"Fail-Closed: multiple unpromoted historical release branches detected in last "
            f"{CARRYOVER_LOOKBACK_DAYS} days ({len(pending)}): "
            f"{listing}. Clear them in chronological order starting with --release-date {pending[0][0].isoformat()}."
        )
    if len(pending) == 1:
        b_date, b_name, ahead_by = pending[0]
        print(f"[release-train] carryover_selected: {b_name} (ahead_by={ahead_by}, next={natural_today})", file=sys.stderr)
        return BranchSelection(
            target_date=b_date, today_branch=b_name, next_branch=natural_today,
            today_branch_exists=True, selection_status="carryover_selected", carryover_from=b_name,
        )
    return BranchSelection(
        target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
        today_branch_exists=False, selection_status="branch_missing",
    )


def assert_not_future_release_branch(today_branch: str, now: Optional[datetime] = None) -> date:
    """Fail-Closed guard: reject malformed or future-dated release/YYYY-MM-DD branches."""
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise RuntimeError("Phase 2 aborted: naive datetime is not an acceptable release-time reference")
    match = re.fullmatch(r"release/(\d{4}-\d{2}-\d{2})", today_branch)
    if not match:
        raise RuntimeError(f"Phase 2 aborted: invalid release branch name {today_branch!r}")
    try:
        branch_date = date.fromisoformat(match.group(1))
    except ValueError as exc:
        raise RuntimeError(f"Phase 2 aborted: invalid release branch date {today_branch!r}") from exc
    current_cst_date = (now or datetime.now(CST)).astimezone(CST).date()
    if branch_date > current_cst_date:
        raise RuntimeError(
            f"Phase 2 aborted: refusing to create or promote future branch {today_branch} "
            f"(current CST date is {current_cst_date.isoformat()})"
        )
    return branch_date


def _should_unlock_today_branch(today_branch: str, now: Optional[datetime] = None) -> bool:
    branch_date = assert_not_future_release_branch(today_branch, now=now)
    return may_unlock_release_date(branch_date, now=now)


def _is_ancestor(cwd: str, older: str, newer: str) -> int:
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", older, newer],
        cwd=cwd, capture_output=True, text=True, timeout=120,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"Phase 2 aborted: cannot verify ancestry ({older[:12]} -> {newer[:12]}; "
            f"returncode={proc.returncode}; stderr={proc.stderr.strip()})"
        )
    return proc.returncode


def _promote_main_branch(gh: Any, cwd: str, target_sha: str, main_before: str) -> None:
    gh._git_remote(["fetch", "origin", "main"], cwd=cwd)
    live_main = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    if live_main == target_sha:
        return
    if _is_ancestor(cwd, target_sha, live_main) == 0:
        return  # main already contains target_sha; preserve any later commits.
    if live_main != main_before:
        raise RuntimeError(
            f"Phase 2 aborted: main diverged ({live_main[:12]} does not "
            f"contain target {target_sha[:12]} and is not main_before "
            f"{main_before[:12]})"
        )
    with gh.brief_unlock("main", allow_force_push=False):
        gh._git_remote(["push", "origin", f"{target_sha}:refs/heads/main"], cwd=cwd)


def _sync_today_branch(
    gh: Any, cwd: str, today_branch: str, target_sha: str, *, partial_batch: bool = False
) -> None:
    gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
    live_today_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    if live_today_sha == target_sha:
        return
    if _is_ancestor(cwd, live_today_sha, target_sha) == 0:
        with gh.brief_unlock(today_branch, allow_force_push=False):
            gh._git_remote(["push", "origin", f"{target_sha}:refs/heads/{today_branch}"], cwd=cwd)
        return
    if _is_ancestor(cwd, target_sha, live_today_sha) == 0:
        return  # today_branch already contains target_sha; never move it backwards.
    if partial_batch:
        return  # Prefix sub-batch: preserve remaining unpromoted commits on today_branch.
    with gh.brief_unlock(today_branch, allow_force_push=True):
        gh._git_remote([
            "push", f"--force-with-lease=refs/heads/{today_branch}:{live_today_sha}",
            "origin", f"{target_sha}:refs/heads/{today_branch}",
        ], cwd=cwd)


def run_phase2_promotion(
    gh: Any,
    cwd: str,
    tx: Dict[str, Any],
    lock_path: Path,
    required_checks: Sequence[str],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    retarget_open_prs: Optional[Callable[[Any, str, str], Any]] = None,
    *,
    now: Optional[datetime] = None,
) -> str:
    """Promote main, sync today's branch, publish release, and restore today's branch unlocked.

    ``retarget_open_prs`` is accepted for positional signature compatibility and is not
    invoked under same-day multi-promotion (PRs stay on ``today_branch``).
    """
    target_sha = str(tx["target_sha"])
    main_before = str(tx["main_before"])
    today_branch = str(tx["today_branch"])
    assert_not_future_release_branch(today_branch, now=now)
    completed = set(tx.get("completed_stages") or [])

    def finish(stage: str) -> None:
        completed.add(stage)
        tx["completed_stages"] = sorted(completed)
        write_tx_checkpoint(lock_path, tx)

    _promote_main_branch(gh, cwd, target_sha, main_before)
    if "main_pushed" not in completed:
        finish("main_pushed")

    gh.ensure_branch(today_branch, main_before)
    gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
    if "today_synced" not in completed:
        _sync_today_branch(gh, cwd, today_branch, target_sha, partial_batch=bool(tx.get("partial_batch")))
        finish("today_synced")

    if "release_created" not in completed or not tx.get("release_tag"):
        tx["release_tag"] = gh.create_github_release(
            str(tx["tag_base"]), target_sha,
            str(tx.get("release_notes") or f"Recovered release {tx['tag_base']}"),
        )
        finish("release_created")

    # Keep today_branch writable only while CST date has not passed branch_date;
    # cross-midnight or historical --release-date catch-up must keep it locked.
    should_unlock_today = _should_unlock_today_branch(today_branch, now=now)
    tx["today_unlocked"] = should_unlock_today
    if should_unlock_today:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=False)
        if "today_unlocked" not in completed:
            finish("today_unlocked")
    else:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
        if "today_locked" not in completed:
            finish("today_locked")

    clear_tx_checkpoint(lock_path)
    return str(tx["release_tag"])
