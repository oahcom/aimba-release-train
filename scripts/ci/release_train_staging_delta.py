"""Decoupled OPEN PR net-delta rehearsal and replay helpers for staging integration."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_git_utils import _HEX40_RE, _run_git
from release_train_selection import CandidatePR


def reset_and_clean_worktree(gh: Any, tmpdir: str, target_sha: str) -> None:
    """Hard-reset HEAD/index/worktree to target_sha and remove untracked files."""
    gh._run(["git", "reset", "--hard", target_sha], cwd=tmpdir)
    gh._run(["git", "clean", "-fd"], cwd=tmpdir)


def is_decoupled_from_today_branch(tmpdir: str, today_branch: str, base_sha: str) -> bool:
    """Return True iff origin/<today_branch> exists and is NOT an ancestor of base_sha."""
    today_ref = f"refs/remotes/origin/{today_branch}"
    verify = _run_git(tmpdir, ["rev-parse", "--verify", f"{today_ref}^{{commit}}"], timeout=30)
    if verify.returncode != 0:
        return False
    anc = _run_git(tmpdir, ["merge-base", "--is-ancestor", today_ref, base_sha], timeout=30)
    if anc.returncode == 0:
        return False
    if anc.returncode == 1:
        return True
    detail = (anc.stderr or anc.stdout or "").strip()
    raise RuntimeError(
        f"Fail-Closed: git merge-base --is-ancestor {today_ref} {base_sha} failed "
        f"(rc={anc.returncode}): {detail}"
    )


def _build_decoupled_commit_message(today_branch: str, pr: CandidatePR, merge_base: str) -> str:
    """Format a clean decoupled replay commit message preserving (#PR) and provenance metadata."""
    return (
        f"Release train ({today_branch}): replay PR #{pr.number} (#{pr.number})\n\n"
        f"Original-PR: #{pr.number}\n"
        f"Original-Head-SHA: {pr.head_sha}\n"
        f"Decoupled-Merge-Base: {merge_base}\n"
        f"Source-Base-Branch: {today_branch}\n"
    )


def apply_decoupled_pr_delta(
    gh: Any,
    tmpdir: str,
    today_branch: str,
    pr: CandidatePR,
    *,
    commit: bool,
) -> Tuple[bool, str, str]:
    """Rehearse or commit ONLY the net delta merge-base(origin/today_branch, pr-N)..pr-N onto HEAD."""
    today_ref = f"refs/remotes/origin/{today_branch}"
    pr_ref = f"pr-{pr.number}"
    mb = _run_git(tmpdir, ["merge-base", today_ref, pr_ref], timeout=60)
    if mb.returncode != 0:
        detail = (mb.stderr or mb.stdout or "").strip()
        return False, "pre_merge_rehearsal_invalid_base", (
            f"Failed decoupled merge-base({today_ref}, {pr_ref}) for PR #{pr.number}: {detail or 'no common ancestor'}"
        )
    merge_base = mb.stdout.strip().lower()
    if not _HEX40_RE.fullmatch(merge_base):
        return False, "pre_merge_rehearsal_invalid_base", (
            f"Invalid decoupled merge-base SHA {merge_base!r} for PR #{pr.number}"
        )
    diff_check = _run_git(tmpdir, ["diff", "--quiet", merge_base, pr_ref], timeout=60)
    if diff_check.returncode == 0:
        return False, "pre_merge_rehearsal_empty_delta", (
            f"PR #{pr.number} has zero net delta relative to merge-base {merge_base[:12]}"
        )
    if diff_check.returncode != 1:
        detail = (diff_check.stderr or diff_check.stdout or "").strip()
        return False, "pre_merge_rehearsal_invalid_base", (
            f"Failed to compute net delta for PR #{pr.number} (rc={diff_check.returncode}): {detail}"
        )
    mt = _run_git(
        tmpdir,
        ["merge-tree", "--write-tree", f"--merge-base={merge_base}", "HEAD", pr_ref],
        timeout=120,
    )
    if mt.returncode != 0:
        detail = (mt.stderr or mt.stdout or "").strip()
        if mt.returncode == 1:
            return False, "pre_merge_rehearsal_conflict", (
                f"Failed decoupled pre-merge rehearsal for PR #{pr.number} (merge conflict): {detail[:200]}"
            )
        return False, "pre_merge_rehearsal_invalid_base", (
            f"git merge-tree failed for PR #{pr.number} (rc={mt.returncode}): {detail[:200]}"
        )
    tree_sha = mt.stdout.splitlines()[0].strip().lower() if mt.stdout else ""
    if not _HEX40_RE.fullmatch(tree_sha):
        return False, "pre_merge_rehearsal_invalid_base", (
            f"Invalid merge-tree output SHA {tree_sha!r} for PR #{pr.number}"
        )
    head_tree_proc = _run_git(tmpdir, ["rev-parse", "HEAD^{tree}"], timeout=30)
    if head_tree_proc.returncode != 0:
        detail = (head_tree_proc.stderr or head_tree_proc.stdout or "").strip()
        return False, "pre_merge_rehearsal_invalid_base", f"Cannot inspect HEAD tree for PR #{pr.number}: {detail}"
    if tree_sha == head_tree_proc.stdout.strip().lower():
        return False, "pre_merge_rehearsal_empty_delta", (
            f"PR #{pr.number} produces zero net tree change on current staging HEAD"
        )
    if not commit:
        return True, "", ""
    commit_msg = _build_decoupled_commit_message(today_branch, pr, merge_base)
    ct = subprocess.run(
        ["git", "commit-tree", tree_sha, "-p", "HEAD", "-F", "-"],
        cwd=tmpdir,
        input=commit_msg,
        text=True,
        capture_output=True,
        timeout=60,
    )
    if ct.returncode != 0:
        detail = (ct.stderr or ct.stdout or "").strip()
        return False, "pre_merge_rehearsal_invalid_base", f"git commit-tree failed for PR #{pr.number}: {detail}"
    new_sha = ct.stdout.strip().lower()
    if not _HEX40_RE.fullmatch(new_sha):
        return False, "pre_merge_rehearsal_invalid_base", f"Invalid commit-tree SHA {new_sha!r} for PR #{pr.number}"
    reset_and_clean_worktree(gh, tmpdir, new_sha)
    return True, "", ""


def integrate_pr_onto_head(
    gh: Any,
    tmpdir: str,
    today_branch: str,
    pr: CandidatePR,
    *,
    decoupled: bool,
    commit: bool,
) -> Tuple[bool, str, str]:
    """Rehearse or integrate pr-<N> onto HEAD using decoupled net-delta replay or normal git merge."""
    if decoupled:
        return apply_decoupled_pr_delta(gh, tmpdir, today_branch, pr, commit=commit)
    if not commit:
        rehearsal = subprocess.run(
            ["git", "merge", "--no-commit", "--no-ff", f"pr-{pr.number}"],
            cwd=tmpdir,
            text=True,
            capture_output=True,
            timeout=120,
        )
        subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
        if rehearsal.returncode != 0:
            return False, "pre_merge_rehearsal_conflict", (
                f"Failed pre-merge rehearsal against {today_branch} (merge conflict)"
            )
        return True, "", ""
    mproc = subprocess.run(
        ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{pr.number}", f"pr-{pr.number}"],
        cwd=tmpdir,
        text=True,
        capture_output=True,
        timeout=120,
    )
    if mproc.returncode != 0:
        subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
        return False, "pre_merge_rehearsal_conflict", f"merge conflict on PR #{pr.number}"
    return True, "", ""


def apply_pr_sequence_onto_base(
    gh: Any,
    tmpdir: str,
    base_sha: str,
    today_branch: str,
    prs: Sequence[CandidatePR],
    *,
    decoupled: bool,
) -> Tuple[bool, Optional[str]]:
    """Reset to base_sha and integrate prs sequentially; roll back cleanly on any failure."""
    reset_and_clean_worktree(gh, tmpdir, base_sha)
    for item in prs:
        ok, _code, detail = integrate_pr_onto_head(
            gh, tmpdir, today_branch, item, decoupled=decoupled, commit=True
        )
        if not ok:
            reset_and_clean_worktree(gh, tmpdir, base_sha)
            return False, detail or f"merge conflict on PR #{item.number}"
    return True, None
