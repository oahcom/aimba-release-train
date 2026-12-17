"""Shared low-level git helpers for aimba-release-train scripts."""
from __future__ import annotations

import re
import contextlib
import fcntl
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Collection, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_git_utils", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_git_utils", sys.modules[__name__])

try:
    from scripts.ci.release_train_signal_guard import (
        RunCancelledError,
        get_active_signal_guard,
        run_cancellable_subprocess,
    )
    from scripts.ci._release_train_issue_coalescing import (
        _extract_superseded_commit_refs,
        _extract_verified_pr_body,
        _matches_commit_sha,
        collect_squash_preserved_markers,
        rollback_failed_issue_bundles_on_replay,
    )
except ImportError:  # pragma: no cover
    from release_train_signal_guard import (  # type: ignore[no-redef]
        RunCancelledError,
        get_active_signal_guard,
        run_cancellable_subprocess,
    )
    from _release_train_issue_coalescing import (  # type: ignore[no-redef]
        _extract_superseded_commit_refs,
        _extract_verified_pr_body,
        _matches_commit_sha,
        collect_squash_preserved_markers,
        rollback_failed_issue_bundles_on_replay,
    )

_ORIG_SUBPROCESS_RUN = subprocess.run
_SAFE_GIT_CONFIG_FLAGS: Tuple[str, ...] = (
    "-c", "gc.auto=0",
    "-c", "maintenance.auto=false",
    "-c", "fetch.writeCommitGraph=false",
)

try:
    from scripts.ci.release_train_common import _LOWER_HEX40_RE as _HEX40_RE, is_hex40, is_positive_int
except ImportError:  # pragma: no cover
    from release_train_common import _LOWER_HEX40_RE as _HEX40_RE, is_hex40, is_positive_int  # type: ignore[no-redef]
try:
    from scripts.ci._release_train_conflict_reconciliation import (
        _changed_files_for_commit,
        _item_commit_sha,
        _path_exists_in_ref,
        _restore_paths_from_ref,
        apply_conflict_reconciliation,
        emit_conflict_reconciliation_audit,
        select_conflict_reconciliation_strategy,
    )
except ImportError:  # pragma: no cover
    from _release_train_conflict_reconciliation import (  # type: ignore[no-redef]
        _changed_files_for_commit,
        _item_commit_sha,
        _path_exists_in_ref,
        _restore_paths_from_ref,
        apply_conflict_reconciliation,
        emit_conflict_reconciliation_audit,
        select_conflict_reconciliation_strategy,
    )
_THREAD_HELD_REPO_LOCKS = threading.local()

_SQUASH_PRESERVED_ATTEST_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation:\s*.*?\s*-->",
    re.IGNORECASE | re.DOTALL,
)
_SUPERSEDES_COMMIT_MARKER_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->",
    re.IGNORECASE,
)
_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^(?:Aimba-)?Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)


def _lock_key(repo_dir: Path) -> str:
    return str(Path(f"{repo_dir}.lock").resolve())


def is_managed_repo_lock_held(repo_dir: Path) -> bool:
    """Return True if the current thread currently holds `managed_repo_lock(repo_dir)`."""
    held = getattr(_THREAD_HELD_REPO_LOCKS, "counts", None)
    if not held:
        return False
    return int(held.get(_lock_key(repo_dir), 0)) > 0


def _require_hex40(value: str, label: str) -> str:
    clean = str(value or "").strip().lower()
    if not is_hex40(clean):
        raise RuntimeError(f"Fail-Closed: invalid {label}: {value!r}")
    return clean


def _run_git(
    repo_dir: str,
    args: Sequence[str],
    *,
    timeout: int = 120,
    allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    argv = ["git", *_SAFE_GIT_CONFIG_FLAGS, *args]
    guard = get_active_signal_guard()
    if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        return run_cancellable_subprocess(
            argv,
            cwd=repo_dir,
            timeout=timeout,
            guard=guard,
            allow_during_cleanup=allow_during_cleanup,
        )
    return subprocess.run(
        argv,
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


def has_synced_main_trailer(
    repo_dir: str,
    release_ref: str,
    main_sha: str,
    *,
    verify_commit_trusted_fn: Optional[Callable[[str], bool]] = None,
) -> bool:
    """Return True iff `release_ref` has a REST-verified trusted commit with exact `Synced-Main-SHA` trailer."""
    target = (main_sha or "").strip().lower()
    if verify_commit_trusted_fn is None or not is_hex40(target):
        return False
    proc = _run_git(repo_dir, ["log", "--format=%x1e%H%x1f%(trailers:key=Synced-Main-SHA,valueonly)", release_ref])
    if proc.returncode != 0:
        return False
    for rec in proc.stdout.split("\x1e"):
        parts = rec.split("\x1f", 1)
        if len(parts) != 2:
            continue
        commit_sha, trailers = parts[0].strip().lower(), parts[1]
        if not any(ln.strip().lower() == target for ln in trailers.splitlines()):
            continue
        if is_hex40(commit_sha) and verify_commit_trusted_fn(commit_sha):
            return True
    return False


@contextlib.contextmanager
def managed_repo_lock(repo_dir: Path, *, timeout_seconds: float = 60.0) -> Iterator[None]:
    """Serialize concurrent access to a shared managed git clone via non-blocking fcntl.flock."""
    lock_path = Path(f"{repo_dir}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    key = str(lock_path.resolve())
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    with open(lock_path, "a+", encoding="utf-8") as fh:
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out after {timeout_seconds}s waiting for repo lock: {lock_path}") from exc
                time.sleep(0.1)
        held = getattr(_THREAD_HELD_REPO_LOCKS, "counts", None)
        if held is None:
            held = {}
            _THREAD_HELD_REPO_LOCKS.counts = held
        held[key] = int(held.get(key, 0)) + 1
        try:
            yield
        finally:
            remaining = int(held.get(key, 1)) - 1
            if remaining <= 0:
                held.pop(key, None)
            else:
                held[key] = remaining
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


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
    preserved = collect_squash_preserved_markers(
        _run_git, repo_dir, chosen_mb, pr_head,
        is_hex40_fn=is_hex40, attest_re=_SQUASH_PRESERVED_ATTEST_RE,
        supersedes_marker_re=_SUPERSEDES_COMMIT_MARKER_RE, supersedes_trailer_re=_SUPERSEDES_COMMIT_TRAILER_RE,
    )
    extra = ("\n" + "\n".join(preserved) + "\n") if preserved else ""
    msg = f"{clean_subj}\n\n(squashed from PR #{pr_number} head {pr_head})\n{extra}"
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
    squash_clean_base: bool,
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
        commits = [ln.strip().lower() for ln in rev.stdout.splitlines() if is_hex40(ln.strip())]
        if not commits:
            return [], None
        if len(commits) == 1 or (not squash_clean_base and chosen_mb == clean_base):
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




def _select_conflict_reconciliation_strategy(
    sha: str,
    unmerged_files: set[str],
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    reconciled_files: Optional[set[str]],
) -> Optional[str]:
    return select_conflict_reconciliation_strategy(
        sha, unmerged_files, later_items, convergence_ref, run_git, reconciled_files,
        merge_tree_conflicts_fn=merge_tree_conflicts,
        extract_superseded_refs_fn=_extract_superseded_commit_refs,
        matches_commit_sha_fn=_matches_commit_sha,
    )


_apply_conflict_reconciliation = apply_conflict_reconciliation


def _try_reconcile_cherry_pick_conflict(
    sha: str,
    unmerged_files: set[str],
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    reconciled_files: Optional[set[str]],
    *,
    missing_ancestor: bool,
    strip_staged_paths: Optional[set[str]] = None,
    ours_staged_candidates_out: Optional[set[str]] = None,
) -> Optional[str]:
    """Reconcile a plain cherry-pick conflict; missing-ancestor conflicts are never reconciled."""
    # A missing-ancestor conflict means this commit depends on a release-only ancestor that is not
    # on main; dropping its hunks from supersedes text would silently lose a reviewed change, so it
    # is never reconciled here. The commit is ejected as transient and an owner re-approval is the
    # only unlock.
    if missing_ancestor:
        return None
    strategy = _select_conflict_reconciliation_strategy(
        sha,
        unmerged_files,
        later_items,
        convergence_ref,
        run_git,
        reconciled_files,
    )
    if strategy is None:
        return None
    reconciled_status = _apply_conflict_reconciliation(
        sha,
        unmerged_files,
        strategy,
        run_git,
        later_items=later_items,
        convergence_ref=convergence_ref,
        reconciled_files=reconciled_files,
        strip_staged_paths=strip_staged_paths,
        ours_staged_candidates_out=ours_staged_candidates_out,
    )
    if reconciled_status is not None and strategy == "ours" and reconciled_files is not None:
        reconciled_files.update(unmerged_files)
    return reconciled_status


def _replay_one_commit(
    item: Mapping[str, Any],
    run_git: Callable[[Sequence[str]], Any],
    *,
    later_items: Sequence[Mapping[str, Any]] = (),
    convergence_ref: Optional[str] = None,
    reconciled_files: Optional[set[str]] = None,
    strip_staged_paths: Optional[set[str]] = None,
    ours_staged_candidates: Optional[Dict[str, set[str]]] = None,
    replayed_ancestors: Optional[set[str]] = None,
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
            emit_conflict_reconciliation_audit(
                "replay_skipped_empty", commit_sha=sha, reason="head_unchanged",
            )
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
            emit_conflict_reconciliation_audit(
                "replay_skipped_empty", commit_sha=sha, reason="cherry_pick_skip_clean",
            )
            return "skipped_empty", None
    missing_ancestor = (
        _is_missing_ancestor_cherry_pick_conflict(sha, run_git, unmerged_files=unmerged_files)
        if (unmerged_ok and unmerged_files)
        else False
    )
    if missing_ancestor and replayed_ancestors:
        # A parent already replayed in this batch sits in HEAD under a new cherry-pick SHA, so the
        # original SHA is no longer an ancestor; that is not an omitted-ancestor replay block.
        parent_proc = run_git(["rev-parse", "--verify", "--quiet", f"{sha}^1"])
        parent_sha = str(getattr(parent_proc, "stdout", "") or "").strip().lower()
        if getattr(parent_proc, "returncode", 1) == 0 and parent_sha in replayed_ancestors:
            missing_ancestor = False
    if unmerged_ok and unmerged_files:
        staged_out: Optional[set[str]] = set() if ours_staged_candidates is not None else None
        reconciled_status = _try_reconcile_cherry_pick_conflict(
            sha,
            unmerged_files,
            later_items,
            convergence_ref,
            run_git,
            reconciled_files,
            missing_ancestor=missing_ancestor,
            strip_staged_paths=strip_staged_paths,
            ours_staged_candidates_out=staged_out,
        )
        if reconciled_status is not None:
            if staged_out and ours_staged_candidates is not None:
                ours_staged_candidates.setdefault(sha, set()).update(staged_out)
            return reconciled_status, None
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
    err: Dict[str, Any] = {
        "number": number,
        "commit": sha,
        "reason": "cherry_pick_conflict_after_main_hotfix",
    }
    if number is None:
        err["transient"] = True
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
    return "failed", err


def _replay_commit_into(
    item: Mapping[str, Any],
    run_git: Callable[[Sequence[str]], Any],
    target_list: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
    *,
    later_items: Sequence[Mapping[str, Any]] = (),
    convergence_ref: Optional[str] = None,
    reconciled_files: Optional[set[str]] = None,
    strip_staged_paths: Optional[set[str]] = None,
    ours_staged_candidates: Optional[Dict[str, set[str]]] = None,
    replayed_ancestors: Optional[set[str]] = None,
) -> Optional[str]:
    """Replay one item and append to target_list only when HEAD actually advances."""
    prev_head = _read_head_hex40(run_git)
    status, err = _replay_one_commit(
        item,
        run_git,
        later_items=later_items,
        convergence_ref=convergence_ref,
        reconciled_files=reconciled_files,
        strip_staged_paths=strip_staged_paths,
        ours_staged_candidates=ours_staged_candidates,
        replayed_ancestors=replayed_ancestors,
    )
    if status == "replayed":
        cur_sha = _read_head_hex40(run_git)
        if prev_head and cur_sha and cur_sha == prev_head:
            return
        rec = dict(item)
        if cur_sha:
            rec["replayed_sha"] = cur_sha
        target_list.append(rec)
        if replayed_ancestors is not None:
            replayed_ancestors.add(_item_commit_sha(item).lower())
    elif status == "skipped_empty":
        if replayed_ancestors is not None:
            replayed_ancestors.add(_item_commit_sha(item).lower())
        return status
    elif err is not None:
        attested_by_pr = item.get("attested_by_pr")
        if (
            is_positive_int(attested_by_pr) and isinstance(err, dict) and "attested_by_pr" not in err
        ):
            err = {**err, "attested_by_pr": attested_by_pr}
        ejected.append(err)
    return status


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
    *,
    ours_staged_candidates: Optional[Mapping[str, set[str]]] = None,
    verified: Sequence[Mapping[str, Any]] = (),
) -> Optional[List[Dict[str, Any]]]:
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
    strip_paths_by_sha: Dict[str, set[str]] = {}
    for item in replayed:
        sha = _item_commit_sha(item)
        item_conflicts = _changed_files_for_commit(sha, run_git) & conflict_set if conflict_set else set()
        if not conflict_set:
            conflicting_items.append(item)
        elif item_conflicts:
            cand = ours_staged_candidates.get(sha) if ours_staged_candidates else None
            if cand and item_conflicts <= cand:
                strip_paths_by_sha[sha] = set(item_conflicts)
                keep_items.append(item)
            else:
                conflicting_items.append(item)
        else:
            keep_items.append(item)
    if not conflicting_items and not strip_paths_by_sha:
        conflicting_items, keep_items = replayed, []
    reset_proc = run_git(["reset", "--hard", base_head])
    if getattr(reset_proc, "returncode", 1) != 0:
        # Fail-Closed: without a clean base the re-replay would stack onto a dirty HEAD.
        return None
    surviving: List[Dict[str, Any]] = []
    later_by_sha: Dict[str, Sequence[Mapping[str, Any]]] = {
        _item_commit_sha(v): verified[i + 1 :] for i, v in enumerate(verified) if _item_commit_sha(v)
    }
    replay_reconciled: set[str] = set()
    retry_items: List[Dict[str, Any]] = []
    blocked_shas: set[str] = set()
    if strip_paths_by_sha:
        # Pass 1 rejected some commits as transiently blocked by a missing ancestor that has just
        # been stripped; the blocking base changed, so give exactly those commits one retry.
        replayed_shas = {_item_commit_sha(item) for item in replayed}
        blocked_shas = {
            _item_commit_sha(item) for item in verified
            if _item_commit_sha(item) and _item_commit_sha(item) not in replayed_shas
        } & {
            str(entry.get("commit") or "").strip()
            for entry in ejected
            if entry.get("reason") == "cherry_pick_blocked_by_missing_ancestor"
        }
        retry_items = [item for item in verified if _item_commit_sha(item) in blocked_shas]
        if retry_items:
            ejected[:] = [
                entry for entry in ejected
                if not (
                    entry.get("reason") == "cherry_pick_blocked_by_missing_ancestor"
                    and str(entry.get("commit") or "").strip() in blocked_shas
                )
            ]
    # Pass 2 runs keep_items and retry_items in the original verified order. Ancestors only contain
    # commits that actually survived (or were skipped_empty) in this pass, so a retry whose parent
    # was isolated as conflicting/failed cannot borrow a stale Pass 1 SHA and bypass the guard.
    replay_ancestors: set[str] = set()
    pass2_shas = {_item_commit_sha(item) for item in keep_items} | blocked_shas
    for item in verified:
        sha = _item_commit_sha(item)
        if sha not in pass2_shas:
            continue
        is_retry = sha in blocked_shas
        _replay_commit_into(
            item, run_git, surviving, ejected,
            later_items=later_by_sha.get(sha, ()),
            convergence_ref=convergence_ref if (is_retry or strip_paths_by_sha) else None,
            reconciled_files=replay_reconciled if (is_retry or strip_paths_by_sha) else None,
            strip_staged_paths=None if is_retry else strip_paths_by_sha.get(sha),
            ours_staged_candidates=ours_staged_candidates if is_retry else None,
            replayed_ancestors=replay_ancestors,
        )
    if surviving:
        still_conflict, still_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
        still_new = [f for f in still_files if f not in base_conflict_set]
        if still_conflict and (bool(still_new) if base_had_conflict else True):
            reset_proc = run_git(["reset", "--hard", base_head])
            if getattr(reset_proc, "returncode", 1) != 0:
                return None
            conflicting_items.extend(surviving)
            surviving = []
    for item in conflicting_items:
        ejection = {
            "number": item.get("pr_number"),
            "commit": _item_commit_sha(item),
            "reason": f"merge_back_conflict_with_release_branch{detail}",
            "transient": True,
        }
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            ejection["attested_by_pr"] = attested_by_pr
        ejected.append(ejection)
    return surviving


def replay_verified_commits(
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    convergence_ref: Optional[str] = None,
    max_replayed: int = 0,
    ejected_pr_numbers: Optional[Collection[int]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cherry-pick audited commits in order; isolate conflicts and keep later commits eligible."""
    replayed: List[Dict[str, Any]] = []
    ejected: List[Dict[str, Any]] = []
    check_convergence, base_had_conflict, base_conflict_set, base_head = _init_convergence_baseline(
        convergence_ref, run_git
    )
    if not base_head:
        base_head = _read_head_hex40(run_git)
    eligible_verified: List[Mapping[str, Any]] = []
    reconciled_files: set[str] = set()
    ours_staged_candidates: Dict[str, set[str]] = {}
    for item in verified:
        attested_by = item.get("attested_by_pr")
        if (
            ejected_pr_numbers
            and item.get("pr_number") is None
            and isinstance(attested_by, int)
            and not isinstance(attested_by, bool)
            and attested_by in ejected_pr_numbers
        ):
            sha = _item_commit_sha(item)
            print(
                f"INFO: skipping bare commit {sha[:12] or '(unknown)'} "
                f"attested by ejected PR #{attested_by}",
                file=sys.stderr,
            )
            continue
        eligible_verified.append(item)
    for idx, item in enumerate(eligible_verified):
        if max_replayed > 0 and len(replayed) >= max_replayed:
            break
        _replay_commit_into(
            item,
            run_git,
            replayed,
            ejected,
            later_items=eligible_verified[idx + 1 :],
            convergence_ref=convergence_ref,
            reconciled_files=reconciled_files,
            ours_staged_candidates=ours_staged_candidates,
        )
    replayed = rollback_failed_issue_bundles_on_replay(
        eligible_verified, replayed, ejected,
        base_head=base_head, max_replayed=max_replayed, convergence_ref=convergence_ref,
        reconciled_files=reconciled_files, run_git=run_git,
        item_sha_fn=_item_commit_sha, replay_commit_into_fn=_replay_commit_into,
    )
    if check_convergence and convergence_ref and replayed:
        isolated = _isolate_convergence_conflicts(
            convergence_ref, base_head, base_had_conflict, base_conflict_set, replayed, ejected, run_git,
            ours_staged_candidates=ours_staged_candidates,
            verified=verified,
        )
        if isolated is None:
            raise RuntimeError(
                "Fail-Closed: could not reset to the pre-replay base while isolating convergence conflicts"
            )
        replayed = isolated
    return replayed, ejected


def _run_git_cleanup(repo_dir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run a teardown git command bounded by the active signal guard cleanup budget."""
    try:
        return _run_git(repo_dir, args, allow_during_cleanup=True)
    except TypeError as type_exc:
        if "allow_during_cleanup" not in str(type_exc):
            raise
        return _run_git(repo_dir, args)


def _rollback_staging_on_error(
    repo_dir: str,
    staging_branch: str,
    branch_ref: str,
    clean_base: str,
) -> None:
    """Reset temporary staging branch back to clean_base if it exists during exception unwinding."""
    try:
        branch_state = _run_git_cleanup(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            co = _run_git_cleanup(repo_dir, ["checkout", "-B", staging_branch, clean_base])
            if co.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: cannot checkout {staging_branch} at {clean_base[:12]}: {co.stderr.strip()}"
                )
            rst = _run_git_cleanup(repo_dir, ["reset", "--hard", clean_base])
            if rst.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: cannot reset {staging_branch} to {clean_base[:12]}: {rst.stderr.strip()}"
                )
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    except RunCancelledError as exc:
        print(
            f"WARNING: staging rollback interrupted by exhausted cleanup budget for {staging_branch}: {exc}",
            file=sys.stderr,
        )


def _restore_checkout_and_delete_staging(
    repo_dir: str,
    staging_branch: str,
    branch_ref: str,
    original_ref: str,
    original_sha: str,
) -> None:
    """Restore original git checkout and delete the temporary staging branch."""
    try:
        restore = _run_git_cleanup(
            repo_dir,
            ["checkout", "-f", original_ref] if original_ref else ["checkout", "-f", "--detach", original_sha],
        )
        if restore.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: cannot restore checkout after staging: {restore.stderr.strip()}"
            )
        branch_state = _run_git_cleanup(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            deleted = _run_git_cleanup(repo_dir, ["branch", "-D", staging_branch])
            if deleted.returncode != 0:
                raise RuntimeError(
                    f"Fail-Closed: cannot clean temporary staging branch {staging_branch}: {deleted.stderr.strip()}"
                )
        elif branch_state.returncode != 1:
            raise RuntimeError(
                f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}: {branch_state.stderr.strip()}"
            )
    except RunCancelledError as exc:
        print(
            f"WARNING: staging teardown interrupted by exhausted cleanup budget for {staging_branch}: {exc}",
            file=sys.stderr,
        )
