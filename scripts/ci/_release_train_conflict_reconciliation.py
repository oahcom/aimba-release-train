"""Conflict reconciliation helpers for Phase 0 release-train commit replay."""
from __future__ import annotations

from typing import Any, Callable, Mapping, Optional, Sequence, Tuple


def _item_commit_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _changed_files_for_commit(sha: str, run_git: Callable[[Sequence[str]], Any]) -> set[str]:
    proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", sha])
    if getattr(proc, "returncode", 1) != 0:
        return set()
    return {ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()}


def _collect_later_changed_files(
    later_items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
) -> set[str]:
    later_changed: set[str] = set()
    for later in later_items:
        later_sha = _item_commit_sha(later)
        if later_sha:
            later_changed.update(_changed_files_for_commit(later_sha, run_git))
    return later_changed


def _path_exists_in_ref(ref: str, rel_path: str, run_git: Callable[[Sequence[str]], Any]) -> bool:
    proc = run_git(["cat-file", "-e", f"{ref}:{rel_path}"])
    return getattr(proc, "returncode", 1) == 0


def _restore_paths_from_ref(
    source_ref: str,
    paths: Sequence[str],
    run_git: Callable[[Sequence[str]], Any],
) -> bool:
    for rel_path in sorted(paths):
        if _path_exists_in_ref(source_ref, rel_path, run_git):
            step = run_git(["checkout", source_ref, "--", rel_path])
        else:
            step = run_git(["rm", "-f", "--", rel_path])
        if getattr(step, "returncode", 1) != 0:
            return False
    return True


def select_conflict_reconciliation_strategy(
    sha: str,
    unmerged_files: set[str],
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    reconciled_files: Optional[set[str]],
    *,
    require_explicit_supersedes: bool = False,
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    extract_superseded_refs_fn: Callable[..., Tuple[str, ...]],
    matches_commit_sha_fn: Callable[..., bool],
) -> Optional[str]:
    if not unmerged_files:
        return None
    if convergence_ref:
        mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
        if mt_conflict is None:
            return None
        if unmerged_files & set(mt_files):
            return None
    known_shas = [
        s for s in (sha, convergence_ref or "", *(_item_commit_sha(later) or "" for later in later_items)) if s
    ]
    if any(
        matches_commit_sha_fn(
            sha,
            extract_superseded_refs_fn(later, run_git=run_git),
            run_git=run_git,
            known_shas=known_shas,
        )
        for later in later_items
    ):
        return "ours"
    if require_explicit_supersedes:
        return None
    if not convergence_ref:
        return None
    if reconciled_files and unmerged_files <= reconciled_files:
        return "theirs"
    later_changed = _collect_later_changed_files(later_items, run_git)
    if all(
        (f in later_changed)
        or (not _path_exists_in_ref("HEAD", f, run_git) and not _path_exists_in_ref(convergence_ref, f, run_git))
        for f in unmerged_files
    ):
        return "ours"
    return None


def apply_conflict_reconciliation(
    sha: str,
    unmerged_files: set[str],
    strategy: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    later_items: Sequence[Mapping[str, Any]] = (),
    convergence_ref: Optional[str] = None,
    reconciled_files: Optional[set[str]] = None,
    strip_staged_paths: Optional[set[str]] = None,
    ours_staged_candidates_out: Optional[set[str]] = None,
) -> Optional[str]:
    source_ref = "HEAD" if strategy == "ours" else sha
    if not _restore_paths_from_ref(source_ref, sorted(unmerged_files), run_git):
        return None
    rem = run_git(["diff", "--name-only", "--diff-filter=U"])
    if getattr(rem, "returncode", 1) != 0 or str(getattr(rem, "stdout", "") or "").strip():
        return None
    if strategy == "ours" and strip_staged_paths:
        # Only paths the cherry-pick actually staged get reverted here. Recording a no-op strip as
        # "reconciled" would arm the later `unmerged_files <= reconciled_files` -> "theirs" rule for
        # a path this commit never touched, so a later conflict on it would be resolved blind.
        staged_proc = run_git(["diff", "--cached", "--name-only"])
        staged_now = (
            {ln.strip() for ln in str(getattr(staged_proc, "stdout", "") or "").splitlines() if ln.strip()}
            if getattr(staged_proc, "returncode", 1) == 0
            else set()
        )
        truly_stripped = staged_now & set(strip_staged_paths)
        if not _restore_paths_from_ref("HEAD", sorted(strip_staged_paths), run_git):
            return None
        if reconciled_files is not None:
            reconciled_files.update(truly_stripped)
    cached = run_git(["diff", "--cached", "--quiet"])
    if getattr(cached, "returncode", 1) == 0:
        skip = run_git(["cherry-pick", "--skip"])
        return "skipped_empty" if getattr(skip, "returncode", 1) == 0 else None
    if getattr(cached, "returncode", 1) == 1:
        if (
            strategy == "ours"
            and convergence_ref
            and later_items
            and ours_staged_candidates_out is not None
        ):
            staged_proc = run_git(["diff", "--cached", "--name-only"])
            if getattr(staged_proc, "returncode", 1) == 0:
                staged_files = {
                    ln.strip() for ln in str(getattr(staged_proc, "stdout", "") or "").splitlines() if ln.strip()
                }
                if staged_files:
                    later_changed = _collect_later_changed_files(later_items, run_git)
                    ours_staged_candidates_out.update(staged_files & later_changed)
        commit_proc = run_git([
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "commit", "--no-edit",
        ])
        return "replayed" if getattr(commit_proc, "returncode", 1) == 0 else None
    return None
