"""Read-only git state probes shared by the release-train replay and conflict paths."""
from __future__ import annotations

import subprocess
from typing import Any, Callable, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env
    from scripts.ci.release_train_common import is_hex40
    from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from _release_train_turbo_runtime import parse_bounded_float_env  # type: ignore[no-redef]
    from release_train_common import is_hex40  # type: ignore[no-redef]
    from release_train_signal_guard import run_cancellable_subprocess  # type: ignore[no-redef]

REPLAY_GIT_TIMEOUT_SECONDS_ENV = "AIMBA_REPLAY_GIT_TIMEOUT_SECONDS"
DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS = 120.0
DEFAULT_REPLAY_GIT_TERMINATE_GRACE_SECONDS = 2.0


def run_replay_git(
    repo_dir: str,
    args: Sequence[str],
    *,
    timeout: Optional[float] = None,
    default_timeout: float = DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS,
    env: Optional[Mapping[str, str]] = None,
    grace_seconds: float = DEFAULT_REPLAY_GIT_TERMINATE_GRACE_SECONDS,
    allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a replay-stage git command in its own session/process group with SIGTERM->SIGKILL reaping."""
    eff_timeout = parse_bounded_float_env(
        REPLAY_GIT_TIMEOUT_SECONDS_ENV,
        default_timeout,
        min_value=0.0 if timeout is not None else 10.0,
        max_value=1800.0,
        strict_min=(timeout is not None),
        explicit=timeout,
        env=env,
    )
    return run_cancellable_subprocess(
        ["git", *args],
        cwd=repo_dir,
        env=env,
        timeout=eff_timeout,
        grace_seconds=grace_seconds,
        allow_during_cleanup=allow_during_cleanup,
    )


def merge_tree_conflicts(
    convergence_ref: str,
    candidate_ref: str,
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[Optional[bool], List[str]]:
    """Return (has_conflict, conflict_files) via in-memory git merge-tree (None if unsupported)."""
    proc = run_git(["merge-tree", "--write-tree", "--name-only", convergence_ref, candidate_ref])
    rc = getattr(proc, "returncode", None)
    if rc == 0:
        return False, []
    if rc != 1:
        return None, []
    lines = str(getattr(proc, "stdout", "") or "").splitlines()
    files: List[str] = []
    for line in lines[1:]:
        if not line.strip():
            break
        files.append(line.strip())
    return True, files


def _read_head_hex40(run_git: Callable[[Sequence[str]], Any]) -> str:
    proc = run_git(["rev-parse", "HEAD"])
    sha = str(getattr(proc, "stdout", "") or "").strip().lower()
    if getattr(proc, "returncode", 1) == 0 and is_hex40(sha):
        return sha
    return ""


def _is_missing_ancestor_cherry_pick_conflict(
    sha: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    unmerged_files: Optional[set[str]] = None,
) -> bool:
    """Return True iff cherry-pick failed due to omitted release ancestors, not a real HEAD conflict."""
    second_parent_proc = run_git(["rev-parse", "--verify", "--quiet", f"{sha}^2"])
    if getattr(second_parent_proc, "returncode", 1) == 0:
        return False
    parent_proc = run_git(["rev-parse", "--verify", "--quiet", f"{sha}^1"])
    if getattr(parent_proc, "returncode", 1) != 0:
        return False
    parent_sha = str(getattr(parent_proc, "stdout", "") or "").strip()
    if not parent_sha:
        return False
    anc_proc = run_git(["merge-base", "--is-ancestor", parent_sha, "HEAD"])
    if getattr(anc_proc, "returncode", 1) != 1:
        return False
    if unmerged_files is None:
        unmerged_proc = run_git(["diff", "--name-only", "--diff-filter=U"])
        if getattr(unmerged_proc, "returncode", 1) != 0:
            return False
        unmerged_files = {
            ln.strip() for ln in str(getattr(unmerged_proc, "stdout", "") or "").splitlines() if ln.strip()
        }
    if not unmerged_files:
        return False
    mt_conflict, mt_files = merge_tree_conflicts("HEAD", sha, run_git)
    if mt_conflict is None:
        return False
    if not mt_conflict:
        return True
    return not bool(unmerged_files & set(mt_files))
