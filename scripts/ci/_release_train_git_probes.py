"""Read-only git state probes shared by the release-train replay and conflict paths."""
from __future__ import annotations

from typing import Any, Callable, List, Optional, Sequence, Tuple

try:
    from scripts.ci.release_train_common import is_hex40
except ImportError:  # pragma: no cover
    from release_train_common import is_hex40  # type: ignore[no-redef]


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
