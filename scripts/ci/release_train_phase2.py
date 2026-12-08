"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, Sequence


def run_phase2_promotion(
    gh: Any,
    cwd: str,
    tx: Dict[str, Any],
    lock_path: Path,
    required_checks: Sequence[str],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    retarget_open_prs: Callable[[Any, str, str], Any],
    *,
    rotation_guard: Callable[[], Sequence[str]] | None = None,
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

    gh._git_remote(["fetch", "origin", "main"], cwd=cwd)
    live_main = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    # A checkpoint whose main FF already landed is a committed transaction:
    # finish it idempotently even if older refs are now visible. Otherwise,
    # check immediately before the first official promotion to close the race
    # between the caller's preflight and this Phase 2 boundary.
    if rotation_guard is not None and live_main == main_before:
        blockers = list(rotation_guard())
        if blockers:
            raise RuntimeError(
                "Phase 2 aborted: earlier unpromoted release branches remain "
                "ahead of main: " + ", ".join(blockers)
            )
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

    gh.ensure_branch(next_branch, target_sha)
    gh.reconcile_integration_release_protection(next_branch, required_checks, locked=False)
    if "next_branch_ready" not in completed:
        finish("next_branch_ready")

    retarget_open_prs(gh, today_branch, next_branch)
    if "prs_retargeted" not in completed:
        finish("prs_retargeted")

    clear_tx_checkpoint(lock_path)
    return str(tx["release_tag"])
