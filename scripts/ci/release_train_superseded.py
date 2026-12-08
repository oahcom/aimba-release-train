#!/usr/bin/env python3
"""Fail-closed git net-diff verification for superseded-by-integration PRs."""
from __future__ import annotations

import re
import subprocess
from typing import Any, Callable, Optional, Sequence, Tuple

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _default_run_git(
    repo_dir: str,
    args: Sequence[str],
    *,
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _invoke_git(
    repo_dir: str,
    args: Sequence[str],
    *,
    run_git: Optional[Callable[..., Any]] = None,
    input_text: Optional[str] = None,
) -> Any:
    if run_git is None:
        return _default_run_git(repo_dir, args, input_text=input_text)
    if input_text is not None:
        return run_git(args, input_text=input_text)
    return run_git(args)


def _resolve_commit(
    ref: str,
    repo_dir: str,
    *,
    fetch_commit: Optional[Callable[[str], Any]] = None,
    run_git: Optional[Callable[..., Any]] = None,
) -> Optional[str]:
    cleaned = str(ref or "").strip()
    if not cleaned:
        return None
    proc = _invoke_git(repo_dir, ["rev-parse", "--verify", f"{cleaned}^{{commit}}"], run_git=run_git)
    if getattr(proc, "returncode", 1) != 0 and _HEX40_RE.fullmatch(cleaned):
        if fetch_commit is not None:
            try:
                fetch_commit(cleaned)
            except Exception:
                return None
        else:
            fetched = _invoke_git(
                repo_dir, ["fetch", "--no-tags", "origin", "--", cleaned], run_git=run_git
            )
            if getattr(fetched, "returncode", 1) != 0:
                return None
        proc = _invoke_git(repo_dir, ["rev-parse", "--verify", f"{cleaned}^{{commit}}"], run_git=run_git)
    if getattr(proc, "returncode", 1) != 0:
        return None
    sha = str(getattr(proc, "stdout", "") or "").strip().lower()
    return sha if _HEX40_RE.fullmatch(sha) else None


def _compute_patch_id(
    diff_text: str,
    repo_dir: str,
    *,
    run_git: Optional[Callable[..., Any]] = None,
) -> Optional[str]:
    if not diff_text:
        return None
    proc = _invoke_git(repo_dir, ["patch-id", "--stable"], run_git=run_git, input_text=diff_text)
    if getattr(proc, "returncode", 1) != 0:
        return None
    fields = str(getattr(proc, "stdout", "") or "").split()
    return fields[0].lower() if fields and _HEX40_RE.fullmatch(fields[0]) else None


def _is_single_parent(
    sha: str,
    repo_dir: str,
    *,
    run_git: Optional[Callable[..., Any]] = None,
) -> bool:
    proc = _invoke_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha], run_git=run_git)
    if getattr(proc, "returncode", 1) != 0:
        return False
    fields = str(getattr(proc, "stdout", "") or "").split()
    return len(fields) == 2 and all(_HEX40_RE.fullmatch(field) for field in fields)


def _check_merge_tree_subsumed(
    repo_dir: str,
    merge_base: str,
    target_sha: str,
    pr_sha: str,
    *,
    run_git: Optional[Callable[..., Any]] = None,
) -> Optional[Tuple[bool, str, str]]:
    """Return definitive (is_superseded, via, reason) if merge-tree resolves cleanly, else None on conflict."""
    empty_proc = _invoke_git(repo_dir, ["diff", "--quiet", f"{merge_base}..{pr_sha}"], run_git=run_git)
    empty_rc = getattr(empty_proc, "returncode", 1)
    if empty_rc == 0:
        return True, "empty_net_diff", "PR has empty net diff relative to target merge-base"
    if empty_rc != 1:
        return False, "", f"git diff --quiet failed (rc={getattr(empty_proc, 'returncode', None)})"

    tree_proc = _invoke_git(repo_dir, ["rev-parse", "--verify", f"{target_sha}^{{tree}}"], run_git=run_git)
    if getattr(tree_proc, "returncode", 1) != 0:
        return False, "", "target branch tree object is unavailable"
    target_tree = str(getattr(tree_proc, "stdout", "") or "").strip().lower()
    if not _HEX40_RE.fullmatch(target_tree):
        return False, "", "target branch tree SHA is invalid"

    mt_proc = _invoke_git(
        repo_dir,
        ["merge-tree", "--write-tree", f"--merge-base={merge_base}", target_sha, pr_sha],
        run_git=run_git,
    )
    if getattr(mt_proc, "returncode", 1) != 0:
        return None
    mt_lines = str(getattr(mt_proc, "stdout", "") or "").splitlines()
    merged_tree = mt_lines[0].strip().lower() if mt_lines else ""
    if _HEX40_RE.fullmatch(merged_tree) and merged_tree == target_tree:
        return True, "zero_net_diff_merge_tree", "3-way merge of PR onto target branch produces identical tree"
    return False, "", "net diff is not subsumed in target branch"


def _check_patch_id_match(
    repo_dir: str,
    merge_base: str,
    target_sha: str,
    pr_sha: str,
    integrated_shas: Sequence[str],
    *,
    fetch_commit: Optional[Callable[[str], Any]] = None,
    run_git: Optional[Callable[..., Any]] = None,
) -> Tuple[bool, str, str]:
    """Fallback when merge-tree conflicts: check exact patch-id against single-parent target ancestors."""
    pr_diff_proc = _invoke_git(repo_dir, ["diff", "--binary", merge_base, pr_sha], run_git=run_git)
    if getattr(pr_diff_proc, "returncode", 1) != 0:
        return False, "", "net diff conflicts with target branch (failed to compute PR diff)"
    pr_patch_id = _compute_patch_id(str(getattr(pr_diff_proc, "stdout", "") or ""), repo_dir, run_git=run_git)
    if not pr_patch_id:
        return False, "", "net diff conflicts with target branch and has no exact patch-id match"

    for raw_sha in integrated_shas:
        cand_sha = _resolve_commit(str(raw_sha or "").strip(), repo_dir, fetch_commit=fetch_commit, run_git=run_git)
        if not cand_sha or not _is_single_parent(cand_sha, repo_dir, run_git=run_git):
            continue
        in_target = _invoke_git(repo_dir, ["merge-base", "--is-ancestor", cand_sha, target_sha], run_git=run_git)
        if getattr(in_target, "returncode", 1) != 0:
            continue
        cand_diff = _invoke_git(repo_dir, ["diff-tree", "-p", "--binary", "--no-commit-id", cand_sha], run_git=run_git)
        if getattr(cand_diff, "returncode", 1) != 0:
            continue
        cand_patch_id = _compute_patch_id(str(getattr(cand_diff, "stdout", "") or ""), repo_dir, run_git=run_git)
        if cand_patch_id == pr_patch_id:
            return True, f"patch_id_match:{cand_sha[:12]}", f"PR net patch matches integrated commit {cand_sha[:12]}"

    return False, "", "net diff conflicts with target branch and has no exact patch-id match"


def verify_pr_superseded_in_git(
    pr_head_sha: str,
    target_ref: str,
    *,
    repo_dir: str,
    integrated_shas: Sequence[str] = (),
    fetch_commit: Optional[Callable[[str], Any]] = None,
    run_git: Optional[Callable[..., Any]] = None,
) -> Tuple[bool, str, str]:
    """Verify via real git objects whether an open PR's net diff is subsumed in target_ref.

    Returns ``(is_superseded, verified_via, reason)``. Always fails closed on missing refs or errors.
    """
    if not isinstance(repo_dir, str) or not repo_dir.strip():
        return False, "", "repo_dir is missing"
    if not isinstance(pr_head_sha, str) or not _HEX40_RE.fullmatch(pr_head_sha.strip()):
        return False, "", "PR head SHA is missing or invalid"
    if not isinstance(target_ref, str) or not target_ref.strip():
        return False, "", "target_ref is missing"

    try:
        pr_sha = _resolve_commit(pr_head_sha.strip(), repo_dir, fetch_commit=fetch_commit, run_git=run_git)
        if not pr_sha:
            return False, "", "PR head commit object is unavailable"
        target_sha = _resolve_commit(target_ref.strip(), repo_dir, fetch_commit=fetch_commit, run_git=run_git)
        if not target_sha:
            return False, "", "target branch commit object is unavailable"

        anc = _invoke_git(repo_dir, ["merge-base", "--is-ancestor", pr_sha, target_sha], run_git=run_git)
        anc_rc = getattr(anc, "returncode", 1)
        if anc_rc == 0:
            return True, "commit_ancestor", "PR head commit is already an ancestor of target branch"
        if anc_rc != 1:
            return False, "", f"git ancestry check failed (rc={getattr(anc, 'returncode', None)})"

        mb_proc = _invoke_git(repo_dir, ["merge-base", target_sha, pr_sha], run_git=run_git)
        if getattr(mb_proc, "returncode", 1) != 0:
            return False, "", "PR head and target branch have no common merge-base"
        merge_base = str(getattr(mb_proc, "stdout", "") or "").strip().lower()
        if not _HEX40_RE.fullmatch(merge_base):
            return False, "", "git merge-base returned an invalid SHA"

        mt_result = _check_merge_tree_subsumed(repo_dir, merge_base, target_sha, pr_sha, run_git=run_git)
        if mt_result is not None:
            return mt_result
        return _check_patch_id_match(
            repo_dir, merge_base, target_sha, pr_sha, integrated_shas, fetch_commit=fetch_commit, run_git=run_git
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, "", f"git verification error: {exc}"
