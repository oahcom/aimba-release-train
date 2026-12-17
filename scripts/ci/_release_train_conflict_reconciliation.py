"""Conflict reconciliation helpers for Phase 0 release-train commit replay."""
from __future__ import annotations

import json
import sys
from typing import Any, Callable, Mapping, Optional, Sequence, Tuple


def emit_conflict_reconciliation_audit(event: str, **fields: Any) -> None:
    """Structured, append-only audit line for reconciliation decisions (stderr JSON)."""
    print(
        json.dumps({"event": event, **fields}, sort_keys=True, default=str),
        file=sys.stderr,
    )


def _parse_nul_paths(raw: Any) -> set[str]:
    return {token for token in str(raw or "").split("\0") if token}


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
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    extract_superseded_refs_fn: Callable[..., Tuple[str, ...]],
    matches_commit_sha_fn: Callable[..., bool],
) -> Optional[str]:
    if not unmerged_files:
        return None
    # Every "ours"/"theirs" decision must pass the merge-tree gate; without a convergence ref the
    # gate cannot run, so fail closed before any supersedes text can short-circuit it.
    if not convergence_ref:
        return None
    mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
    if mt_conflict is None:
        return None
    if unmerged_files & set(mt_files):
        return None
    known_shas = [
        s for s in (sha, convergence_ref or "", *(_item_commit_sha(later) or "" for later in later_items)) if s
    ]
    matching_later = next((
        later for later in later_items
        if matches_commit_sha_fn(
            sha,
            extract_superseded_refs_fn(later, run_git=run_git),
            run_git=run_git,
            known_shas=known_shas,
        )
    ), None)
    if matching_later is not None:
        return "ours"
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
        staged_proc = run_git(["-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z"])
        if getattr(staged_proc, "returncode", 1) != 0:
            # Fail-Closed: an unreadable staged set must not silently strip and under-report.
            return None
        staged_now = _parse_nul_paths(getattr(staged_proc, "stdout", ""))
        truly_stripped = staged_now & set(strip_staged_paths)
        if truly_stripped:
            if not _restore_paths_from_ref("HEAD", sorted(truly_stripped), run_git):
                return None
            if reconciled_files is not None:
                reconciled_files.update(truly_stripped)
            emit_conflict_reconciliation_audit(
                "conflict_reconciliation_strip",
                commit_sha=sha,
                strategy=strategy,
                stripped_paths=sorted(truly_stripped),
            )
    cached = run_git(["diff", "--cached", "--quiet"])
    if getattr(cached, "returncode", 1) == 0:
        skip = run_git(["cherry-pick", "--skip"])
        if getattr(skip, "returncode", 1) == 0:
            emit_conflict_reconciliation_audit(
                "replay_skipped_empty",
                commit_sha=sha,
                reason="reconciliation_empty",
            )
        return "skipped_empty" if getattr(skip, "returncode", 1) == 0 else None
    if getattr(cached, "returncode", 1) == 1:
        if (
            strategy == "ours"
            and convergence_ref
            and later_items
            and ours_staged_candidates_out is not None
        ):
            staged_proc = run_git(["-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z"])
            if getattr(staged_proc, "returncode", 1) == 0:
                staged_files = _parse_nul_paths(getattr(staged_proc, "stdout", ""))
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
