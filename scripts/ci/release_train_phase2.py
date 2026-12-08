"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Sequence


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


def _sync_today_branch(gh: Any, cwd: str, today_branch: str, target_sha: str) -> None:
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
    retarget_open_prs: Callable[[Any, str, str], Any],
) -> str:
    """Promote main, archive today's branch, release, prepare tomorrow, retarget PRs."""
    target_sha = str(tx["target_sha"])
    main_before = str(tx["main_before"])
    today_branch = str(tx["today_branch"])
    next_branch = str(tx["next_branch"])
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
        _sync_today_branch(gh, cwd, today_branch, target_sha)
        finish("today_synced")

    if "release_created" not in completed or not tx.get("release_tag"):
        tx["release_tag"] = gh.create_github_release(
            str(tx["tag_base"]), target_sha,
            str(tx.get("release_notes") or f"Recovered release {tx['tag_base']}"),
        )
        finish("release_created")

    gh.ensure_branch(next_branch, target_sha)
    gh.reconcile_integration_release_protection(next_branch, required_checks, locked=False)
    if "next_branch_ready" not in completed:
        finish("next_branch_ready")

    retarget_open_prs(gh, today_branch, next_branch)
    if "prs_retargeted" not in completed:
        finish("prs_retargeted")

    clear_tx_checkpoint(lock_path)
    return str(tx["release_tag"])
