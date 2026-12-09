"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import re
import subprocess
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_selection import CST, may_unlock_release_date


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

    gh._git_remote(["fetch", "origin", "main"], cwd=cwd)
    live_main = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    if live_main != target_sha:
        ancestor = subprocess.run(
            ["git", "merge-base", "--is-ancestor", target_sha, live_main],
            cwd=cwd, capture_output=True, text=True, timeout=120,
        )
        if ancestor.returncode == 0:
            pass  # main already contains target_sha; preserve any later commits.
        elif ancestor.returncode == 1:
            if live_main != main_before:
                raise RuntimeError(
                    f"Phase 2 aborted: main diverged ({live_main[:12]} does not "
                    f"contain target {target_sha[:12]} and is not main_before "
                    f"{main_before[:12]})"
                )
            with gh.brief_unlock("main", allow_force_push=False):
                gh._git_remote(["push", "origin", f"{target_sha}:refs/heads/main"], cwd=cwd)
        else:
            raise RuntimeError(
                "Phase 2 aborted: cannot verify target ancestry in origin/main "
                f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
            )
    if "main_pushed" not in completed:
        finish("main_pushed")

    gh.ensure_branch(today_branch, main_before)
    gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
    if "today_synced" not in completed:
        gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
        live_today_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
        if live_today_sha != target_sha:
            ancestor = subprocess.run(
                ["git", "merge-base", "--is-ancestor", live_today_sha, target_sha],
                cwd=cwd, capture_output=True, text=True, timeout=120,
            )
            if ancestor.returncode == 0:
                with gh.brief_unlock(today_branch, allow_force_push=False):
                    gh._git_remote(
                        ["push", "origin", f"{target_sha}:refs/heads/{today_branch}"], cwd=cwd,
                    )
            elif ancestor.returncode == 1:
                reverse_ancestor = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", target_sha, live_today_sha],
                    cwd=cwd, capture_output=True, text=True, timeout=120,
                )
                if reverse_ancestor.returncode == 0:
                    pass  # today_branch already contains target_sha; never move it backwards.
                elif reverse_ancestor.returncode == 1:
                    if bool(tx.get("partial_batch")):
                        pass  # Prefix sub-batch: preserve remaining unpromoted commits on today_branch.
                    else:
                        with gh.brief_unlock(today_branch, allow_force_push=True):
                            gh._git_remote([
                                "push", f"--force-with-lease=refs/heads/{today_branch}:{live_today_sha}",
                                "origin", f"{target_sha}:refs/heads/{today_branch}",
                            ], cwd=cwd)
                else:
                    raise RuntimeError(
                        f"Phase 2 aborted: cannot verify reverse {today_branch} ancestry "
                        f"(returncode={reverse_ancestor.returncode}; stderr={reverse_ancestor.stderr.strip()})"
                    )
            else:
                raise RuntimeError(
                    f"Phase 2 aborted: cannot verify {today_branch} ancestry "
                    f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
                )
    if "today_synced" not in completed:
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
