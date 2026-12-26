"""Read-only git state probes shared by the release-train replay and conflict paths."""
from __future__ import annotations

import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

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
    repo_dir: str, args: Sequence[str], *, timeout: Optional[float] = None,
    default_timeout: float = DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env: Optional[Mapping[str, str]] = None,
    grace_seconds: float = DEFAULT_REPLAY_GIT_TERMINATE_GRACE_SECONDS, allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run a replay-stage git command in its own session/process group with SIGTERM->SIGKILL reaping."""
    eff_timeout = parse_bounded_float_env(
        REPLAY_GIT_TIMEOUT_SECONDS_ENV, default_timeout, min_value=0.0 if timeout is not None else 10.0,
        max_value=1800.0, strict_min=(timeout is not None), explicit=timeout, env=env,
    )
    return run_cancellable_subprocess(
        ["git", *args], cwd=repo_dir, env=env, timeout=eff_timeout,
        grace_seconds=grace_seconds, allow_during_cleanup=allow_during_cleanup,
    )


def merge_tree_conflicts(
    convergence_ref: str, candidate_ref: str, run_git: Callable[[Sequence[str]], Any],
) -> Tuple[Optional[bool], List[str]]:
    """Return (has_conflict, conflict_files) via in-memory git merge-tree (None if unsupported)."""
    proc = run_git(["merge-tree", "--write-tree", "-z", "--name-only", convergence_ref, candidate_ref])
    rc = getattr(proc, "returncode", None)
    if rc == 0:
        return False, []
    if rc != 1:
        return None, []
    raw = str(getattr(proc, "stdout", "") or "")
    if "\0" in raw:
        parts = raw.split("\0")
        files = []
        for part in parts[1:]:
            if not part:
                break
            files.append(part)
        return True, files
    lines = raw.splitlines()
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
    sha: str, run_git: Callable[[Sequence[str]], Any], *, unmerged_files: Optional[set[str]] = None,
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


def _ls_tree_entry_z(
    ref: str, rel_path: str, run_git: Callable[[Sequence[str]], Any],
) -> Tuple[bool, Optional[Tuple[str, str]]]:
    """Return (ok, (mode, blob_oid) | None) via `-z`-safe `git ls-tree -z` (Fail-Closed)."""
    proc = run_git(["ls-tree", "-z", ref, "--", rel_path])
    if getattr(proc, "returncode", 1) != 0:
        return False, None
    recs = [r for r in str(getattr(proc, "stdout", "") or "").split("\0") if r]
    if not recs:
        return True, None
    if len(recs) != 1 or "\t" not in recs[0]:
        return False, None
    meta, epath = recs[0].split("\t", 1)
    parts = meta.split()
    if epath != rel_path or len(parts) != 3 or parts[1] != "blob" or not is_hex40(parts[2].lower()):
        return False, None
    return True, (parts[0], parts[2].lower())


def _resolve_first_parent(
    anc: str, run_git: Callable[[Sequence[str]], Any], parent_cache: Optional[Dict[str, Optional[str]]],
) -> Optional[str]:
    if parent_cache is not None and anc in parent_cache:
        return parent_cache[anc]
    p_proc = run_git(["rev-parse", "--verify", "--quiet", f"{anc}^1"])
    raw_p1 = str(getattr(p_proc, "stdout", "") or "").strip().lower()
    p1 = raw_p1 if (getattr(p_proc, "returncode", 1) == 0 and is_hex40(raw_p1)) else None
    if parent_cache is not None:
        parent_cache[anc] = p1
    return p1


def _is_ancestor_prefix_evolution_path(
    rel_path: str, *, release_ref: str, candidate_ref: str, merge_base_sha: str,
    ancestors: Sequence[str], run_git: Callable[[Sequence[str]], Any],
    parent_cache: Optional[Dict[str, Optional[str]]] = None,
    require_absent_in_merge_base: bool = False,
    existing_file_ancestors: Optional[Sequence[str]] = None,
    base_head_ref: Optional[str] = None,
) -> bool:
    """Return True iff `rel_path` satisfies all Fail-Closed ancestor-prefix iron conditions."""
    rel_ok, rel_entry = _ls_tree_entry_z(release_ref, rel_path, run_git)
    cand_ok, cand_entry = _ls_tree_entry_z(candidate_ref, rel_path, run_git)
    mb_ok, mb_entry = _ls_tree_entry_z(merge_base_sha, rel_path, run_git)
    if not (rel_ok and rel_entry is not None and cand_ok and cand_entry is not None and mb_ok):
        return False
    check_ancs: Sequence[str] = ancestors
    if mb_entry is not None:
        if require_absent_in_merge_base:
            return False
        if existing_file_ancestors is not None:
            check_ancs = existing_file_ancestors
            if not check_ancs:
                return False
        if base_head_ref is not None:
            bh_ok, bh_entry = _ls_tree_entry_z(base_head_ref, rel_path, run_git) if base_head_ref else (False, None)
            if not (bh_ok and bh_entry == mb_entry):
                return False
    for anc in check_ancs:
        s_ok, s_entry = _ls_tree_entry_z(anc, rel_path, run_git)
        if not s_ok or s_entry != cand_entry:
            continue
        if mb_entry is None:
            return True
        p1 = _resolve_first_parent(anc, run_git, parent_cache)
        if p1 is not None:
            p1_ok, p1_entry = _ls_tree_entry_z(p1, rel_path, run_git)
            if p1_ok and p1_entry == mb_entry:
                return True
    return False
