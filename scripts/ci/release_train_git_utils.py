"""Shared low-level git helpers for aimba-release-train scripts."""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_git_utils", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_git_utils", sys.modules[__name__])

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def _require_hex40(value: str, label: str) -> str:
    clean = str(value or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean):
        raise RuntimeError(f"Fail-Closed: invalid {label}: {value!r}")
    return clean


def _run_git(repo_dir: str, args: Sequence[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def _is_git_ancestor(repo_dir: str, anc: str, desc: str) -> Optional[bool]:
    proc = _run_git(repo_dir, ["merge-base", "--is-ancestor", anc, desc])
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    return None


def resolve_open_pr_replay_commits(
    repo_dir: str,
    pr_ref: str,
    base_sha: str,
    *,
    pr_number: int,
    subject: str = "",
    exclude_refs: Sequence[str] = (),
    today_branch: str = "",
) -> Tuple[List[str], Optional[str]]:
    """Resolve an open PR's own changes into linear replayable commit SHA(s).

    Resolves the closest merge-base across ``base_sha``, ``exclude_refs``, and
    ``refs/remotes/origin/<today_branch>`` so a diverged ``release/*`` branch's
    unpromoted ancestors are never dragged into the PR's diff. Explicitly passed
    ``today_branch`` and ``exclude_refs`` must resolve to valid commits (Fail-
    Closed; never silently degrade to ``base_sha``). Pure base-branch sync merges
    are tolerated and flattened into 1 atomic linear squash commit; non-base
    side-branch merges are rejected Fail-Closed with
    ``merge_commit_requires_linear_history``.
    """
    pr_proc = _run_git(repo_dir, ["rev-parse", "--verify", f"{pr_ref}^{{commit}}"])
    if pr_proc.returncode != 0:
        return [], f"cannot resolve PR #{pr_number} ref {pr_ref!r}: {pr_proc.stderr.strip()}"
    pr_head = _require_hex40(pr_proc.stdout, f"PR #{pr_number} head")
    clean_base = _require_hex40(base_sha, "base_sha")

    mb_proc = _run_git(repo_dir, ["merge-base", clean_base, pr_head])
    if mb_proc.returncode != 0:
        return [], f"cannot determine merge-base for PR #{pr_number}: {mb_proc.stderr.strip() or pr_head[:12]}"
    chosen_mb = _require_hex40(mb_proc.stdout, f"PR #{pr_number} merge-base")

    cand_refs: List[str] = []
    for ref in exclude_refs:
        c = str(ref or "").strip()
        if c and c not in cand_refs:
            chk = _run_git(repo_dir, ["rev-parse", "--verify", "--quiet", f"{c}^{{commit}}"])
            if chk.returncode != 0:
                return [], f"missing_exclude_ref: exclude ref {c!r} unavailable for PR #{pr_number}"
            cand_refs.append(c)
    if today_branch:
        tb_ref = f"refs/remotes/origin/{today_branch}"
        chk = _run_git(repo_dir, ["rev-parse", "--verify", "--quiet", f"{tb_ref}^{{commit}}"])
        if chk.returncode != 0:
            return [], f"missing_today_branch_ref: {tb_ref} unavailable for PR #{pr_number}"
        if tb_ref not in cand_refs:
            cand_refs.append(tb_ref)

    valid_base_refs: List[str] = [clean_base]
    for ex_ref in cand_refs:
        ex_mb_proc = _run_git(repo_dir, ["merge-base", ex_ref, pr_head])
        if ex_mb_proc.returncode != 0:
            return [], f"cannot determine exclude merge-base ({ex_ref}) for PR #{pr_number}: {ex_mb_proc.stderr.strip()}"
        valid_base_refs.append(ex_ref)
        ex_mb = _require_hex40(ex_mb_proc.stdout, f"PR #{pr_number} exclude merge-base")
        if ex_mb == chosen_mb:
            continue
        fwd = _is_git_ancestor(repo_dir, chosen_mb, ex_mb)
        if fwd is True:
            chosen_mb = ex_mb
            continue
        rev = _is_git_ancestor(repo_dir, ex_mb, chosen_mb)
        if rev is True:
            continue
        return [], f"diverged_pr_merge_base: PR #{pr_number} has incomparable merge-bases ({chosen_mb[:12]} vs {ex_mb[:12]})"

    merges = _run_git(repo_dir, ["rev-list", "--merges", f"{chosen_mb}..{pr_head}"])
    if merges.returncode != 0:
        return [], f"cannot inspect merge commits for PR #{pr_number}: {merges.stderr.strip() or pr_head[:12]}"
    merge_shas = [ln.strip() for ln in merges.stdout.splitlines() if ln.strip()]
    for msha in merge_shas:
        p_proc = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", msha])
        if p_proc.returncode != 0:
            return [], f"cannot inspect merge parents for PR #{pr_number}: {p_proc.stderr.strip()}"
        parents = p_proc.stdout.strip().split()[1:]
        for side_parent in parents[1:]:
            is_base_sync = any(
                _is_git_ancestor(repo_dir, side_parent, bref) is True
                for bref in (chosen_mb, *valid_base_refs)
            )
            if not is_base_sync:
                return [], f"merge_commit_requires_linear_history: PR #{pr_number} contains merge commit(s)"

    if not merge_shas:
        rev = _run_git(repo_dir, ["rev-list", "--reverse", f"{chosen_mb}..{pr_head}"])
        if rev.returncode != 0:
            return [], f"cannot enumerate commits for PR #{pr_number}: {rev.stderr.strip() or pr_head[:12]}"
        commits = [ln.strip().lower() for ln in rev.stdout.splitlines() if _HEX40_RE.fullmatch(ln.strip())]
        if not commits:
            return [], None
        if len(commits) == 1 or chosen_mb == clean_base:
            return commits, None

    mb_tree = _run_git(repo_dir, ["rev-parse", f"{chosen_mb}^{{tree}}"])
    pr_tree = _run_git(repo_dir, ["rev-parse", f"{pr_head}^{{tree}}"])
    if mb_tree.returncode != 0 or pr_tree.returncode != 0:
        return [], f"cannot inspect tree for PR #{pr_number}"
    if mb_tree.stdout.strip() == pr_tree.stdout.strip():
        return [], None

    clean_lines = str(subject or "").strip().splitlines()
    clean_subj = clean_lines[0] if clean_lines else f"PR #{pr_number}"
    if f"(#{pr_number})" not in clean_subj:
        clean_subj = f"{clean_subj} (#{pr_number})"
    msg = f"{clean_subj}\n\n(squashed from PR #{pr_number} head {pr_head})\n"
    ct = _run_git(
        repo_dir,
        [
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "commit-tree", pr_tree.stdout.strip(),
            "-p", chosen_mb,
            "-m", msg,
        ],
    )
    if ct.returncode != 0:
        return [], f"cannot build squash commit for PR #{pr_number}: {ct.stderr.strip()}"
    return [_require_hex40(ct.stdout, f"PR #{pr_number} squash commit")], None


def cherry_pick_replay_commits(
    repo_dir: str,
    commit_shas: Sequence[str],
    *,
    git_id: Sequence[str] = ("-c", "user.name=aimba-release-train", "-c", "user.email=release-train@aimba.local"),
) -> bool:
    """Cherry-pick linear commit_shas onto current HEAD; skip empty redundant picks, abort on conflict."""
    for csha in commit_shas:
        proc = _run_git(repo_dir, [*git_id, "cherry-pick", "--no-edit", csha])
        if proc.returncode == 0:
            continue
        unmerged = _run_git(repo_dir, ["diff", "--name-only", "--diff-filter=U"])
        cached = _run_git(repo_dir, ["diff", "--cached", "--quiet"])
        if unmerged.returncode == 0 and not unmerged.stdout.strip() and cached.returncode == 0:
            skip = _run_git(repo_dir, ["cherry-pick", "--skip"])
            if skip.returncode == 0:
                continue
        _run_git(repo_dir, ["cherry-pick", "--abort"], timeout=30)
        return False
    return True


def check_today_branch_rehearsal(
    repo_dir: str,
    r_shas: Sequence[str],
    rehearsal_base_sha: str,
    today_sha: str,
) -> Tuple[bool, bool]:
    """Rehearse r_shas on today_sha; return (today_ok, defer_unpromoted_dep).

    ``defer_unpromoted_dep`` is True only when ``r_shas`` applies cleanly onto
    ``today_sha`` AND does not touch any file modified on ``rehearsal_base_sha``
    since ``merge-base(rehearsal_base_sha, today_sha)`` (automatically satisfied
    whenever ``rehearsal_base_sha`` is an ancestor of ``today_sha``).
    """
    try:
        reset_proc = _run_git(repo_dir, ["reset", "--hard", today_sha], timeout=60)
        today_ok = reset_proc.returncode == 0 and cherry_pick_replay_commits(repo_dir, r_shas)
    finally:
        _run_git(repo_dir, ["reset", "--hard", rehearsal_base_sha], timeout=60)
    if not today_ok:
        return False, False
    if _is_git_ancestor(repo_dir, rehearsal_base_sha, today_sha) is True:
        return True, True
    div = _run_git(repo_dir, ["diff", "--name-only", f"{today_sha}...{rehearsal_base_sha}"], timeout=30)
    if div.returncode != 0:
        return True, False
    diverged_files = {ln.strip() for ln in div.stdout.splitlines() if ln.strip()}
    if not diverged_files:
        return True, True
    pr_files: set[str] = set()
    for csha in r_shas:
        df = _run_git(repo_dir, ["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", csha], timeout=30)
        if df.returncode != 0:
            return True, False
        pr_files.update(ln.strip() for ln in df.stdout.splitlines() if ln.strip())
    return True, not bool(pr_files & diverged_files)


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
    if getattr(proc, "returncode", 1) == 0 and _HEX40_RE.fullmatch(sha):
        return sha
    return ""


def _replay_one_commit(
    item: Mapping[str, Any],
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[str, Optional[Dict[str, Any]]]:
    """Cherry-pick one commit; returns ('replayed'|'skipped_empty'|'failed', err)."""
    commit = item.get("commit")
    sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
    number = item.get("pr_number")
    if not sha:
        return "failed", {"number": number, "reason": "verified commit has no SHA"}
    prev_head = _read_head_hex40(run_git)
    parents_proc = run_git(["rev-list", "--parents", "-n", "1", sha])
    is_merge = getattr(parents_proc, "returncode", 1) == 0 and len(str(getattr(parents_proc, "stdout", "") or "").split()) >= 3
    cp_args = ["cherry-pick", "--no-edit", "-x", *(["-m", "1"] if is_merge else []), sha]
    proc = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        *cp_args,
    ])
    if getattr(proc, "returncode", 1) == 0:
        cur_head = _read_head_hex40(run_git)
        if prev_head and cur_head and cur_head == prev_head:
            return "skipped_empty", None
        return "replayed", None
    unmerged = run_git(["diff", "--name-only", "--diff-filter=U"])
    cached = run_git(["diff", "--cached", "--quiet"])
    if (
        getattr(unmerged, "returncode", 1) == 0
        and not str(getattr(unmerged, "stdout", "") or "").strip()
        and getattr(cached, "returncode", 1) == 0
    ):
        skip = run_git(["cherry-pick", "--skip"])
        if getattr(skip, "returncode", 1) == 0:
            return "skipped_empty", None
    run_git(["cherry-pick", "--abort"])
    return "failed", {
        "number": number,
        "commit": sha,
        "reason": "cherry_pick_conflict_after_main_hotfix",
    }


def _replay_commit_into(
    item: Mapping[str, Any],
    run_git: Callable[[Sequence[str]], Any],
    target_list: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
) -> None:
    """Replay one item and append to target_list only when HEAD actually advances."""
    prev_head = _read_head_hex40(run_git)
    status, err = _replay_one_commit(item, run_git)
    if status == "replayed":
        cur_sha = _read_head_hex40(run_git)
        if prev_head and cur_sha and cur_sha == prev_head:
            return
        rec = dict(item)
        if cur_sha:
            rec["replayed_sha"] = cur_sha
        target_list.append(rec)
    elif status == "skipped_empty":
        return
    elif err is not None:
        ejected.append(err)


def _changed_files_for_commit(sha: str, run_git: Callable[[Sequence[str]], Any]) -> set[str]:
    proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", sha])
    if getattr(proc, "returncode", 1) != 0:
        return set()
    return {ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()}


def replay_verified_commits(
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    convergence_ref: Optional[str] = None,
    max_replayed: int = 0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cherry-pick audited commits in order; isolate conflicts and keep later commits eligible."""
    replayed: List[Dict[str, Any]] = []
    ejected: List[Dict[str, Any]] = []
    check_convergence = False
    base_had_conflict = False
    base_conflict_set: set[str] = set()
    base_head = ""
    if convergence_ref:
        base_conflict, base_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
        check_convergence = base_conflict is not None
        if base_conflict is True:
            base_had_conflict = True
            base_conflict_set = set(base_files)
            print(
                f"WARNING: base main/release already conflicts on {base_files[:5]}; "
                "checking incremental merge-tree conflicts beyond baseline",
                file=sys.stderr,
            )
        if check_convergence:
            head_proc = run_git(["rev-parse", "HEAD"])
            base_head = str(getattr(head_proc, "stdout", "") or "").strip()
            if getattr(head_proc, "returncode", 1) != 0 or not base_head:
                check_convergence = False
    for item in verified:
        if max_replayed > 0 and len(replayed) >= max_replayed:
            break
        _replay_commit_into(item, run_git, replayed, ejected)
    if check_convergence and convergence_ref and replayed:
        batch_conflict, conflict_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
        # File-level set-difference boundary: `git merge-tree --write-tree --name-only`
        # reports conflicting file paths rather than hunk-level conflict regions, so
        # subtracting `base_conflict_set` isolates newly conflicting files while
        # additional hunks on an already-conflicting baseline file remain part of the
        # pre-existing baseline conflict (handled by today_branch convergence).
        new_conflict_files = [f for f in conflict_files if f not in base_conflict_set]
        has_incremental_conflict = bool(batch_conflict) and (
            bool(new_conflict_files) if base_had_conflict else True
        )
        if has_incremental_conflict:
            conflict_set = set(new_conflict_files)
            detail = f": {', '.join(new_conflict_files[:5])}" if new_conflict_files else ""
            conflicting_items: List[Dict[str, Any]] = []
            keep_items: List[Dict[str, Any]] = []
            for item in replayed:
                commit = item.get("commit")
                sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
                if not conflict_set or (_changed_files_for_commit(sha, run_git) & conflict_set):
                    conflicting_items.append(item)
                else:
                    keep_items.append(item)
            if not conflicting_items:
                conflicting_items, keep_items = replayed, []
            run_git(["reset", "--hard", base_head])
            surviving: List[Dict[str, Any]] = []
            for item in keep_items:
                _replay_commit_into(item, run_git, surviving, ejected)
            if surviving:
                still_conflict, still_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
                still_new = [f for f in still_files if f not in base_conflict_set]
                if still_conflict and (bool(still_new) if base_had_conflict else True):
                    run_git(["reset", "--hard", base_head])
                    conflicting_items.extend(surviving)
                    surviving = []
            for item in conflicting_items:
                commit = item.get("commit")
                sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
                ejected.append({
                    "number": item.get("pr_number"),
                    "commit": sha,
                    "reason": f"merge_back_conflict_with_release_branch{detail}",
                    "transient": True,
                })
            replayed = surviving
    return replayed, ejected
