"""Shared low-level git helpers for aimba-release-train scripts."""
from __future__ import annotations

import re
import contextlib
import fcntl
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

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


def has_synced_main_trailer(repo_dir: str, release_ref: str, main_sha: str) -> bool:
    """Return True iff `release_ref` history has an exact `Synced-Main-SHA` trailer matching `main_sha`."""
    target = (main_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(target):
        return False
    proc = _run_git(repo_dir, ["log", "--format=%(trailers:key=Synced-Main-SHA,valueonly)", release_ref])
    if proc.returncode != 0:
        return False
    return any(ln.strip().lower() == target for ln in proc.stdout.splitlines())


@contextlib.contextmanager
def managed_repo_lock(repo_dir: Path) -> Iterator[None]:
    """Serialize concurrent access to a shared managed git clone via fcntl.flock."""
    lock_path = Path(f"{repo_dir}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def ensure_managed_target_repo(
    repo_slug: str,
    *,
    target_dir: Path | str | None = None,
    reference_repo: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    run_fn: Callable[..., Any] = subprocess.run,
) -> Path:
    """Ensure a writable non-bare clone of `repo_slug` exists with authenticated HTTPS origin."""
    from scripts.ci.gh_transient_retry_helpers import run_git_clone_with_retry
    from scripts.ci.release_train_github import build_github_git_env

    em = os.environ if env is None else env
    git_env = build_github_git_env(dict(em))
    if target_dir is not None and str(target_dir).strip():
        dest = Path(target_dir)
    elif (em.get("AIMBA_SYNC_REPO_DIR") or "").strip():
        dest = Path(em["AIMBA_SYNC_REPO_DIR"].strip())
    else:
        dest = Path((em.get("AIMBA_STATE_DIR") or "/var/lib/aimba-release-train").strip() or "/var/lib/aimba-release-train") / "aimba-sync-repo"
    remote_url = f"https://github.com/{repo_slug.strip()}.git"

    with managed_repo_lock(dest):
        is_valid = (dest / ".git").exists() and run_fn(
            ["git", "rev-parse", "--is-bare-repository"],
            cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env,
        ).stdout.strip().lower() == "false"
        if not is_valid:
            if dest.exists():
                shutil.rmtree(dest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            subargs: List[str] = ["clone"]
            raw_ref = reference_repo if reference_repo is not None else (em.get("AIMBA_GIT_REFERENCE_REPO") or "").strip()
            if raw_ref and Path(raw_ref).exists() and os.access(raw_ref, os.R_OK):
                subargs.extend(["--reference-if-able", str(raw_ref)])
            subargs.extend([remote_url, str(dest)])

            def _do_clone() -> str:
                p = run_fn(["git", *subargs], capture_output=True, text=True, timeout=300, check=False, env=git_env)
                if p.returncode != 0:
                    raise RuntimeError(f"git clone {repo_slug} failed (rc={p.returncode}): {(p.stderr or '').strip()[:300]}")
                return p.stdout or ""

            run_git_clone_with_retry(subargs, _do_clone)
        cur = run_fn(["git", "remote", "get-url", "origin"], cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env)
        if cur.returncode != 0 or (cur.stdout or "").strip() != remote_url:
            p = run_fn(["git", "remote", "set-url", "origin", remote_url], cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env)
            if p.returncode != 0:
                raise RuntimeError(f"git remote set-url origin failed: {(p.stderr or '').strip()[:200]}")
    return dest


def _collect_exclude_refs(
    repo_dir: str,
    exclude_refs: Sequence[str],
    today_branch: str,
    pr_number: int,
) -> Tuple[List[str], Optional[str]]:
    cand_refs: List[str] = []
    for ref in exclude_refs:
        c = str(ref or "").strip()
        if not c or c in cand_refs:
            continue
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
    return cand_refs, None


def _select_closest_merge_base(
    repo_dir: str,
    pr_head: str,
    clean_base: str,
    chosen_mb: str,
    cand_refs: Sequence[str],
    pr_number: int,
) -> Tuple[str, List[str], Optional[str]]:
    valid_base_refs: List[str] = [clean_base]
    for ex_ref in cand_refs:
        ex_mb_proc = _run_git(repo_dir, ["merge-base", ex_ref, pr_head])
        if ex_mb_proc.returncode != 0:
            return "", [], f"cannot determine exclude merge-base ({ex_ref}) for PR #{pr_number}: {ex_mb_proc.stderr.strip()}"
        valid_base_refs.append(ex_ref)
        ex_mb = _require_hex40(ex_mb_proc.stdout, f"PR #{pr_number} exclude merge-base")
        if ex_mb == chosen_mb:
            continue
        if _is_git_ancestor(repo_dir, chosen_mb, ex_mb) is True:
            chosen_mb = ex_mb
            continue
        if _is_git_ancestor(repo_dir, ex_mb, chosen_mb) is True:
            continue
        return "", [], f"diverged_pr_merge_base: PR #{pr_number} has incomparable merge-bases ({chosen_mb[:12]} vs {ex_mb[:12]})"
    return chosen_mb, valid_base_refs, None


def _validate_merge_commits(
    repo_dir: str,
    chosen_mb: str,
    pr_head: str,
    valid_base_refs: Sequence[str],
    pr_number: int,
) -> Tuple[List[str], Optional[str]]:
    merges = _run_git(repo_dir, ["rev-list", "--merges", f"{chosen_mb}..{pr_head}"])
    if merges.returncode != 0:
        return [], f"cannot inspect merge commits for PR #{pr_number}: {merges.stderr.strip() or pr_head[:12]}"
    merge_shas = [ln.strip() for ln in merges.stdout.splitlines() if ln.strip()]
    allowed_bases = (chosen_mb, *valid_base_refs)
    for msha in merge_shas:
        p_proc = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", msha])
        if p_proc.returncode != 0:
            return [], f"cannot inspect merge parents for PR #{pr_number}: {p_proc.stderr.strip()}"
        parents = p_proc.stdout.strip().split()[1:]
        for side_parent in parents[1:]:
            if not any(_is_git_ancestor(repo_dir, side_parent, bref) is True for bref in allowed_bases):
                return [], f"merge_commit_requires_linear_history: PR #{pr_number} contains merge commit(s)"
    return merge_shas, None


def _build_pr_squash_commit(
    repo_dir: str,
    chosen_mb: str,
    pr_head: str,
    pr_number: int,
    subject: str,
) -> Tuple[List[str], Optional[str]]:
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

    cand_refs, err = _collect_exclude_refs(repo_dir, exclude_refs, today_branch, pr_number)
    if err is not None:
        return [], err
    chosen_mb, valid_base_refs, err = _select_closest_merge_base(
        repo_dir, pr_head, clean_base, chosen_mb, cand_refs, pr_number
    )
    if err is not None:
        return [], err
    merge_shas, err = _validate_merge_commits(repo_dir, chosen_mb, pr_head, valid_base_refs, pr_number)
    if err is not None:
        return [], err

    if not merge_shas:
        rev = _run_git(repo_dir, ["rev-list", "--reverse", f"{chosen_mb}..{pr_head}"])
        if rev.returncode != 0:
            return [], f"cannot enumerate commits for PR #{pr_number}: {rev.stderr.strip() or pr_head[:12]}"
        commits = [ln.strip().lower() for ln in rev.stdout.splitlines() if _HEX40_RE.fullmatch(ln.strip())]
        if not commits:
            return [], None
        if len(commits) == 1 or chosen_mb == clean_base:
            return commits, None

    return _build_pr_squash_commit(repo_dir, chosen_mb, pr_head, pr_number, subject)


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
    unmerged_ok = getattr(unmerged, "returncode", 1) == 0
    unmerged_files = (
        {ln.strip() for ln in str(getattr(unmerged, "stdout", "") or "").splitlines() if ln.strip()}
        if unmerged_ok
        else set()
    )
    cached = run_git(["diff", "--cached", "--quiet"])
    if unmerged_ok and not unmerged_files and getattr(cached, "returncode", 1) == 0:
        skip = run_git(["cherry-pick", "--skip"])
        if getattr(skip, "returncode", 1) == 0:
            return "skipped_empty", None
    missing_ancestor = (
        _is_missing_ancestor_cherry_pick_conflict(sha, run_git, unmerged_files=unmerged_files)
        if (unmerged_ok and unmerged_files)
        else False
    )
    abort_proc = run_git(["cherry-pick", "--abort"])
    if getattr(abort_proc, "returncode", 1) != 0:
        detail = str(getattr(abort_proc, "stderr", "") or getattr(abort_proc, "stdout", "") or "").strip()
        raise RuntimeError(
            f"Fail-Closed: git cherry-pick --abort failed for PR #{number} ({sha[:12]}): {detail}"
        )
    if missing_ancestor:
        return "failed", {
            "number": number,
            "commit": sha,
            "reason": "cherry_pick_blocked_by_missing_ancestor",
            "transient": True,
        }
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


def _item_commit_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _init_convergence_baseline(
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[bool, bool, set[str], str]:
    if not convergence_ref:
        return False, False, set(), ""
    base_conflict, base_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
    if base_conflict is None:
        return False, False, set(), ""
    base_had_conflict = base_conflict is True
    base_conflict_set = set(base_files) if base_had_conflict else set()
    if base_had_conflict:
        print(
            f"WARNING: base main/release already conflicts on {base_files[:5]}; "
            "checking incremental merge-tree conflicts beyond baseline",
            file=sys.stderr,
        )
    head_proc = run_git(["rev-parse", "HEAD"])
    base_head = str(getattr(head_proc, "stdout", "") or "").strip()
    if getattr(head_proc, "returncode", 1) != 0 or not base_head:
        return False, base_had_conflict, base_conflict_set, ""
    return True, base_had_conflict, base_conflict_set, base_head


def _isolate_convergence_conflicts(
    convergence_ref: str,
    base_head: str,
    base_had_conflict: bool,
    base_conflict_set: set[str],
    replayed: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
) -> List[Dict[str, Any]]:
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
    if not has_incremental_conflict:
        return replayed
    conflict_set = set(new_conflict_files)
    detail = f": {', '.join(new_conflict_files[:5])}" if new_conflict_files else ""
    conflicting_items: List[Dict[str, Any]] = []
    keep_items: List[Dict[str, Any]] = []
    for item in replayed:
        sha = _item_commit_sha(item)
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
        ejected.append({
            "number": item.get("pr_number"),
            "commit": _item_commit_sha(item),
            "reason": f"merge_back_conflict_with_release_branch{detail}",
            "transient": True,
        })
    return surviving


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
    check_convergence, base_had_conflict, base_conflict_set, base_head = _init_convergence_baseline(
        convergence_ref, run_git
    )
    for item in verified:
        if max_replayed > 0 and len(replayed) >= max_replayed:
            break
        _replay_commit_into(item, run_git, replayed, ejected)
    if check_convergence and convergence_ref and replayed:
        replayed = _isolate_convergence_conflicts(
            convergence_ref, base_head, base_had_conflict, base_conflict_set, replayed, ejected, run_git
        )
    return replayed, ejected
