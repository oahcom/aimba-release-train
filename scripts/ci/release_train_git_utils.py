"""Shared low-level git helpers for aimba-release-train scripts."""
from __future__ import annotations

import contextlib, fcntl, os, subprocess, sys, threading, time
from pathlib import Path
from typing import Any, Callable, Collection, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_git_utils", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_git_utils", sys.modules[__name__])

try:
    from scripts.ci.release_train_signal_guard import RunCancelledError, get_active_signal_guard, run_cancellable_subprocess
    from scripts.ci._release_train_git_probes import (
        DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, REPLAY_GIT_TIMEOUT_SECONDS_ENV,
        _is_ancestor_prefix_evolution_path, _is_missing_ancestor_cherry_pick_conflict,
        _ls_tree_entry_z, _read_head_hex40, merge_tree_conflicts,
    )
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env
    from scripts.ci.release_train_common import _LOWER_HEX40_RE as _HEX40_RE, is_hex40, is_positive_int
    from scripts.ci._release_train_combine_commit import (
        _replay_step_with_combine as _combine_replay_step, _run_replay_pass as _combine_run_replay_pass,
        _should_cap_defer_item, try_upfront_combine_with_commit_replay,
    )
    from scripts.ci._release_train_issue_bundle import (
        _build_combined_bundle_tree, collect_squash_preserved_markers, try_fold_same_issue_bundle_after_conflict,
    )
    from scripts.ci._release_train_conflict_reconciliation import (
        _changed_files_for_commit, _credit_shas_for, _evidence_matches_item, _extract_superseded_commit_refs,
        _extract_verified_pr_body, _has_verifiable_non_retroactive_evidence, _item_commit_sha, _matches_commit_sha,
        _path_exists_in_ref, _restore_paths_from_ref, append_pulled_superseders_ordered, apply_conflict_reconciliation,
        clear_replay_transient_state, eject_unbacked_supersedes_replays, emit_conflict_reconciliation_audit,
        partition_convergence_conflicts, reconcile_post_replay_merge_back_conflict, select_conflict_reconciliation_strategy,
    )
except ImportError:  # pragma: no cover
    from release_train_signal_guard import RunCancelledError, get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]
    from _release_train_git_probes import (  # type: ignore[no-redef]
        DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, REPLAY_GIT_TIMEOUT_SECONDS_ENV,
        _is_ancestor_prefix_evolution_path, _is_missing_ancestor_cherry_pick_conflict,
        _ls_tree_entry_z, _read_head_hex40, merge_tree_conflicts,
    )
    from _release_train_turbo_runtime import parse_bounded_float_env  # type: ignore[no-redef]
    from release_train_common import _LOWER_HEX40_RE as _HEX40_RE, is_hex40, is_positive_int  # type: ignore[no-redef]
    from _release_train_combine_commit import (  # type: ignore[no-redef]
        _replay_step_with_combine as _combine_replay_step, _run_replay_pass as _combine_run_replay_pass,
        _should_cap_defer_item, try_upfront_combine_with_commit_replay,
    )
    from _release_train_issue_bundle import (  # type: ignore[no-redef]
        _build_combined_bundle_tree, collect_squash_preserved_markers, try_fold_same_issue_bundle_after_conflict,
    )
    from _release_train_conflict_reconciliation import (  # type: ignore[no-redef]
        _changed_files_for_commit, _credit_shas_for, _evidence_matches_item, _extract_superseded_commit_refs,
        _extract_verified_pr_body, _has_verifiable_non_retroactive_evidence, _item_commit_sha, _matches_commit_sha,
        _path_exists_in_ref, _restore_paths_from_ref, append_pulled_superseders_ordered, apply_conflict_reconciliation,
        clear_replay_transient_state, eject_unbacked_supersedes_replays, emit_conflict_reconciliation_audit,
        partition_convergence_conflicts, reconcile_post_replay_merge_back_conflict, select_conflict_reconciliation_strategy,
    )

_ORIG_SUBPROCESS_RUN = subprocess.run
_SAFE_GIT_CONFIG_FLAGS: Tuple[str, ...] = ("-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false")
_THREAD_HELD_REPO_LOCKS = threading.local()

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
    repo_dir: str, args: Sequence[str], *, timeout: Optional[float] = None, allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    argv = ["git", *_SAFE_GIT_CONFIG_FLAGS, *args]
    eff_timeout = parse_bounded_float_env(
        REPLAY_GIT_TIMEOUT_SECONDS_ENV, DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS,
        min_value=0.0 if timeout is not None else 10.0, max_value=1800.0,
        strict_min=(timeout is not None), explicit=timeout,
    )
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        return run_cancellable_subprocess(
            argv, cwd=repo_dir, timeout=eff_timeout,
            guard=get_active_signal_guard(), allow_during_cleanup=allow_during_cleanup,
        )
    return subprocess.run(argv, cwd=repo_dir, text=True, capture_output=True, check=False, timeout=eff_timeout)

def _is_git_ancestor(repo_dir: str, anc: str, desc: str) -> Optional[bool]:
    proc = _run_git(repo_dir, ["merge-base", "--is-ancestor", anc, desc])
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    return None

def has_synced_main_trailer(
    repo_dir: str, release_ref: str, main_sha: str, *, verify_commit_trusted_fn: Optional[Callable[[str], bool]] = None,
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
    repo_dir: str, exclude_refs: Sequence[str], today_branch: str, pr_number: int,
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
    repo_dir: str, pr_head: str, clean_base: str, chosen_mb: str, cand_refs: Sequence[str], pr_number: int,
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
    repo_dir: str, chosen_mb: str, pr_head: str, valid_base_refs: Sequence[str], pr_number: int,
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
    repo_dir: str, chosen_mb: str, pr_head: str, pr_number: int, subject: str,
) -> Tuple[List[str], Optional[str]]:
    mb_tree = _run_git(repo_dir, ["rev-parse", f"{chosen_mb}^{{tree}}"])
    pr_tree = _run_git(repo_dir, ["rev-parse", f"{pr_head}^{{tree}}"])
    if mb_tree.returncode != 0 or pr_tree.returncode != 0:
        return [], f"cannot inspect tree for PR #{pr_number}"
    if mb_tree.stdout.strip() == pr_tree.stdout.strip():
        return [], None
    try:
        preserved_markers = collect_squash_preserved_markers(repo_dir, chosen_mb, pr_head)
    except Exception as exc:
        return [], f"cannot collect governance markers for PR #{pr_number}: {exc}"
    clean_lines = str(subject or "").strip().splitlines()
    clean_subj = clean_lines[0] if clean_lines else f"PR #{pr_number}"
    if f"(#{pr_number})" not in clean_subj:
        clean_subj = f"{clean_subj} (#{pr_number})"
    marker_block = ("\n" + "\n".join(preserved_markers) + "\n") if preserved_markers else ""
    msg = f"{clean_subj}\n\n(squashed from PR #{pr_number} head {pr_head})\n{marker_block}"
    ct = _run_git(
        repo_dir,
        [
            "-c", "user.name=aimba-release-train", "-c", "user.email=release-train@aimba.local",
            "commit-tree", pr_tree.stdout.strip(), "-p", chosen_mb, "-m", msg,
        ],
    )
    if ct.returncode != 0:
        return [], f"cannot build squash commit for PR #{pr_number}: {ct.stderr.strip()}"
    return [_require_hex40(ct.stdout, f"PR #{pr_number} squash commit")], None

def resolve_open_pr_replay_commits(
    repo_dir: str, pr_ref: str, base_sha: str, *, pr_number: int,
    subject: str = "", exclude_refs: Sequence[str] = (), today_branch: str = "",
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
        if len(commits) == 1:
            return commits, None

    return _build_pr_squash_commit(repo_dir, chosen_mb, pr_head, pr_number, subject)

def cherry_pick_replay_commits(
    repo_dir: str, commit_shas: Sequence[str], *,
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

def _select_conflict_reconciliation_strategy(
    sha: str, unmerged_files: set[str], later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str], run_git: Callable[[Sequence[str]], Any],
    supersedes_credit_out: Optional[Dict[str, Any]] = None, *,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    current_item: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    return select_conflict_reconciliation_strategy(
        sha, unmerged_files, later_items, convergence_ref, run_git,
        merge_tree_conflicts_fn=merge_tree_conflicts,
        extract_superseded_refs_fn=_extract_superseded_commit_refs,
        matches_commit_sha_fn=_matches_commit_sha,
        supersedes_credit_out=supersedes_credit_out,
        external_later_items_fn=external_later_items_fn,
        pulled_superseder_out=pulled_superseder_out, current_item=current_item,
    )

_apply_conflict_reconciliation = apply_conflict_reconciliation

def _try_reconcile_cherry_pick_conflict(
    sha: str, unmerged_files: set[str], later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str], run_git: Callable[[Sequence[str]], Any], *, missing_ancestor: bool,
    supersedes_credit_out: Optional[Dict[str, Any]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    current_item: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    """Reconcile a plain cherry-pick conflict; missing-ancestor conflicts are never reconciled."""
    # A missing-ancestor conflict means this commit depends on a release-only ancestor that is not
    # on main; dropping its hunks from supersedes text would silently lose a reviewed change, so it
    # is never reconciled here. The commit is ejected as transient and an owner re-approval is the
    # only unlock.
    if missing_ancestor:
        return None
    credit: Dict[str, str] = {}
    pulled_local: List[Mapping[str, Any]] = []
    try:
        strategy = _select_conflict_reconciliation_strategy(
            sha, unmerged_files, later_items, convergence_ref, run_git, credit,
            external_later_items_fn=external_later_items_fn,
            pulled_superseder_out=pulled_local, current_item=current_item,
        )
    except BaseException:
        run_git(["cherry-pick", "--abort"])
        raise
    if strategy is None:
        return None
    _raw_sup = credit.get(sha)
    _sup_set = set(_raw_sup) if isinstance(_raw_sup, (set, list, tuple, frozenset)) else ({_raw_sup} if _raw_sup else set())
    supersedes_sha = sorted(str(s) for s in _sup_set if s)[0] if _sup_set else ""
    reconciled_status = _apply_conflict_reconciliation(sha, unmerged_files, strategy, run_git, supersedes_sha=supersedes_sha)
    if reconciled_status is not None:
        if _sup_set and supersedes_credit_out is not None:
            _dst = supersedes_credit_out.setdefault(sha, set())
            _dst.update(_sup_set) if isinstance(_dst, set) else supersedes_credit_out.__setitem__(sha, {_dst} | _sup_set)
        if pulled_local and pulled_superseder_out is not None:
            pulled_superseder_out.extend(pulled_local)
    return reconciled_status

def _replay_one_commit(
    item: Mapping[str, Any], run_git: Callable[[Sequence[str]], Any], *,
    later_items: Sequence[Mapping[str, Any]] = (), convergence_ref: Optional[str] = None,
    replayed_ancestors: Optional[set[str]] = None,
    supersedes_credit: Optional[Dict[str, Any]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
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
        reconciled_status = _try_reconcile_cherry_pick_conflict(
            sha, unmerged_files, later_items, convergence_ref, run_git,
            missing_ancestor=missing_ancestor, supersedes_credit_out=supersedes_credit,
            external_later_items_fn=external_later_items_fn, pulled_superseder_out=pulled_superseder_out, current_item=item,
        )
        if reconciled_status is not None:
            return reconciled_status, None
    abort_proc = run_git(["cherry-pick", "--abort"])
    if getattr(abort_proc, "returncode", 1) != 0:
        detail = str(getattr(abort_proc, "stderr", "") or getattr(abort_proc, "stdout", "") or "").strip()
        raise RuntimeError(f"Fail-Closed: git cherry-pick --abort failed for PR #{number} ({sha[:12]}): {detail}")
    if missing_ancestor:
        return "failed", {"number": number, "commit": sha, "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True}
    err: Dict[str, Any] = {"number": number, "commit": sha, "reason": "cherry_pick_conflict_after_main_hotfix"}
    if number is None:
        err["transient"] = True
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
    return "failed", err

def _replay_commit_into(
    item: Mapping[str, Any], run_git: Callable[[Sequence[str]], Any],
    target_list: List[Dict[str, Any]], ejected: List[Dict[str, Any]], *,
    later_items: Sequence[Mapping[str, Any]] = (), convergence_ref: Optional[str] = None,
    replayed_ancestors: Optional[set[str]] = None,
    supersedes_credit: Optional[Dict[str, Any]] = None,
    landed_shas: Optional[set[str]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    base_conflict_set: Optional[Collection[str]] = None, reconcile_merge_back: bool = False,
) -> Optional[str]:
    """Replay one item and append to target_list only when HEAD actually advances."""
    prev_head = _read_head_hex40(run_git)
    status, err = _replay_one_commit(
        item, run_git, later_items=later_items, convergence_ref=convergence_ref,
        replayed_ancestors=replayed_ancestors, supersedes_credit=supersedes_credit,
        external_later_items_fn=external_later_items_fn, pulled_superseder_out=pulled_superseder_out,
    )
    cur_sha = _read_head_hex40(run_git) if status == "replayed" else ""
    if status == "replayed" and prev_head and cur_sha == prev_head:
        return
    if reconcile_merge_back and status == "replayed" and convergence_ref and prev_head and (later_items or external_later_items_fn is not None):
        status = reconcile_post_replay_merge_back_conflict(
            _item_commit_sha(item), prev_head, cur_sha, later_items, convergence_ref, run_git,
            merge_tree_conflicts_fn=merge_tree_conflicts, supersedes_credit_out=supersedes_credit,
            external_later_items_fn=external_later_items_fn, pulled_superseder_out=pulled_superseder_out, base_conflict_set=base_conflict_set)
        cur_sha = _read_head_hex40(run_git) if status == "replayed" else ""
    if status == "replayed":
        rec = dict(item)
        if cur_sha:
            rec["replayed_sha"] = cur_sha
        target_list.append(rec)
        if landed_shas is not None:
            landed_shas.add(_item_commit_sha(item).lower())
        if replayed_ancestors is not None:
            replayed_ancestors.add(_item_commit_sha(item).lower())
    elif status == "skipped_empty":
        if landed_shas is not None:
            # An empty replay still proves the commit's content is already in HEAD.
            landed_shas.add(_item_commit_sha(item).lower())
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

def _resolve_baseline_sha(
    ref: str, run_git: Callable[[Sequence[str]], Any],
) -> Optional[str]:
    proc = run_git(["rev-parse", "--verify", f"{ref}^{{commit}}"])
    val = str(getattr(proc, "stdout", "") or "").strip().lower()
    if getattr(proc, "returncode", 1) != 0 or not is_hex40(val):
        return None
    return val


def _init_convergence_baseline(
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    *,
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
    baseline_cache_max_entries: Optional[int] = None,
) -> Tuple[bool, bool, set[str], str]:
    if not convergence_ref:
        return False, False, set(), ""
    cache_key: Optional[Tuple[str, str]] = None
    if baseline_cache is not None:
        conv_sha = _resolve_baseline_sha(convergence_ref, run_git)
        head_sha = _resolve_baseline_sha("HEAD", run_git)
        if conv_sha and head_sha:
            cache_key = (conv_sha, head_sha)
            cached = baseline_cache.get(cache_key)
            if cached is not None:
                had_conflict, conflict_files = cached
                return True, bool(had_conflict), set(conflict_files), head_sha
    base_conflict, base_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
    if base_conflict is None:
        raise RuntimeError("Fail-Closed: convergence baseline merge-tree probe failed")
    base_had_conflict = base_conflict is True
    base_conflict_set = set(base_files) if base_had_conflict else set()
    if base_had_conflict:
        print(
            f"WARNING: base main/release already conflicts on {base_files[:5]}; "
            "checking incremental merge-tree conflicts beyond baseline",
            file=sys.stderr,
        )
    if cache_key is not None:
        base_head = cache_key[1]
        if baseline_cache_max_entries is None:
            try:
                from scripts.ci._release_train_cycle_memo import resolve_cycle_memo_max_entries
            except ImportError:  # pragma: no cover
                from _release_train_cycle_memo import resolve_cycle_memo_max_entries  # type: ignore[no-redef]
            eff_max = resolve_cycle_memo_max_entries()
        else:
            eff_max = max(1, int(baseline_cache_max_entries))
        if baseline_cache is not None and (cache_key in baseline_cache or len(baseline_cache) < eff_max):
            baseline_cache[cache_key] = (base_had_conflict, frozenset(base_conflict_set))
    else:
        head_proc = run_git(["rev-parse", "HEAD"])
        base_head = str(getattr(head_proc, "stdout", "") or "").strip()
        if getattr(head_proc, "returncode", 1) != 0 or not base_head:
            raise RuntimeError("Fail-Closed: convergence baseline git rev-parse HEAD failed")
    return True, base_had_conflict, base_conflict_set, base_head

def _is_combine_replayed_item(item: Mapping[str, Any]) -> bool:
    return bool(item.get("combine_with_commit_replay"))


def _extract_item_source_shas(item: Mapping[str, Any]) -> Tuple[List[str], List[str]]:
    csha = _item_commit_sha(item).lower()
    raw: List[Any] = [csha, item.get("combined_bundle_anchor_sha")]
    raw_m = item.get("combine_member_shas")
    if isinstance(raw_m, Sequence) and not isinstance(raw_m, (str, bytes)):
        raw.extend(raw_m)
    cobj = item.get("commit")
    if isinstance(cobj, Mapping):
        raw.extend(_HEX40_RE.findall(str(cobj.get("message") or "").lower()))
    cands = [s for v in raw if is_hex40(s := str(v or "").strip().lower())]
    msg_refs: List[str] = []
    if _is_combine_replayed_item(item):
        msg_refs = [s for v in (item.get("replayed_sha"), csha) if is_hex40(s := str(v or "").strip().lower())]
    return cands, msg_refs


def _collect_ancestors_from_items(
    items: Sequence[Mapping[str, Any]], convergence_ref: str,
    run_git: Callable[[Sequence[str]], Any], anc_cache: Dict[str, bool],
) -> List[str]:
    cands: List[str] = []
    msg_shas: List[str] = []
    for item in items:
        ic, im = _extract_item_source_shas(item)
        cands.extend(ic); msg_shas.extend(im)
    cands, msg_shas = list(dict.fromkeys(cands)), list(dict.fromkeys(msg_shas))
    seen = set(cands)
    ancestors: List[str] = []
    for sha in cands:
        if sha not in anc_cache:
            anc_cache[sha] = getattr(run_git(["merge-base", "--is-ancestor", sha, convergence_ref]), "returncode", 1) == 0
        if anc_cache[sha]:
            ancestors.append(sha)
        elif sha not in msg_shas:
            msg_shas.append(sha)
    for msha in msg_shas:
        mp = run_git(["show", "-s", "--format=%B", msha])
        if getattr(mp, "returncode", 1) != 0:
            continue
        for tok in _HEX40_RE.findall(str(getattr(mp, "stdout", "") or "").lower()):
            if tok not in seen:
                seen.add(tok)
                if tok not in anc_cache:
                    anc_cache[tok] = getattr(run_git(["merge-base", "--is-ancestor", tok, convergence_ref]), "returncode", 1) == 0
                if anc_cache[tok]:
                    ancestors.append(tok)
    return ancestors


def _collect_replayed_release_ancestors(
    replayed: Sequence[Mapping[str, Any]], convergence_ref: str, run_git: Callable[[Sequence[str]], Any],
) -> Tuple[List[str], List[str]]:
    valid = [it for it in replayed if isinstance(it, Mapping)]
    combine_items = [it for it in valid if _is_combine_replayed_item(it)]
    anc_cache: Dict[str, bool] = {}
    all_ancs = _collect_ancestors_from_items(valid, convergence_ref, run_git, anc_cache)
    comb_ancs = _collect_ancestors_from_items(combine_items, convergence_ref, run_git, anc_cache) if combine_items else []
    return all_ancs, comb_ancs


def _filter_release_ancestor_prefix_conflicts(
    conflict_files: Sequence[str], convergence_ref: str,
    replayed: Sequence[Mapping[str, Any]], run_git: Callable[[Sequence[str]], Any],
    *, base_head: str = "",
) -> List[str]:
    """Fail-Closed filter: exempt only strict release-ancestor prefix evolution conflicts."""
    if not conflict_files:
        return []
    all_ancestors, combine_ancestors = _collect_replayed_release_ancestors(replayed, convergence_ref, run_git)
    if not all_ancestors:
        return list(conflict_files)
    mb_proc = run_git(["merge-base", convergence_ref, "HEAD"])
    mb_sha = str(getattr(mb_proc, "stdout", "") or "").strip().lower()
    if getattr(mb_proc, "returncode", 1) != 0 or not is_hex40(mb_sha):
        return list(conflict_files)
    parent_cache: Dict[str, Optional[str]] = {}
    return [
        f for f in conflict_files
        if not _is_ancestor_prefix_evolution_path(
            f, release_ref=convergence_ref, candidate_ref="HEAD",
            merge_base_sha=mb_sha, ancestors=all_ancestors, run_git=run_git, parent_cache=parent_cache,
            existing_file_ancestors=combine_ancestors, base_head_ref=base_head,
        )
    ]


def _has_unexempt_incremental_conflict(
    has_conflict: bool, conflict_files: Sequence[str], base_had_conflict: bool,
    base_conflict_set: set[str], convergence_ref: str,
    replayed: Sequence[Mapping[str, Any]], run_git: Callable[[Sequence[str]], Any],
    *, base_head: str = "",
) -> Tuple[bool, List[str]]:
    raw_new = [f for f in conflict_files if f not in base_conflict_set]
    filtered = _filter_release_ancestor_prefix_conflicts(
        raw_new, convergence_ref, replayed, run_git, base_head=base_head,
    ) if raw_new else []
    return bool(has_conflict) and (bool(filtered) if raw_new else not base_had_conflict), filtered


def _isolate_convergence_conflicts(
    convergence_ref: str, base_head: str, base_had_conflict: bool, base_conflict_set: set[str],
    replayed: List[Dict[str, Any]], ejected: List[Dict[str, Any]], run_git: Callable[[Sequence[str]], Any], *,
    verified: Sequence[Mapping[str, Any]] = (), supersedes_credit: Optional[Dict[str, Any]] = None,
    landed_shas: Optional[set[str]] = None, max_replayed: int = 0,
) -> Optional[List[Dict[str, Any]]]:
    batch_conflict, conflict_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
    if batch_conflict is None:
        return None
    has_incremental_conflict, new_conflict_files = _has_unexempt_incremental_conflict(
        bool(batch_conflict), conflict_files, base_had_conflict, base_conflict_set,
        convergence_ref, replayed, run_git, base_head=base_head,
    )
    if not has_incremental_conflict:
        return replayed
    conflict_set = set(new_conflict_files)
    detail = f": {', '.join(new_conflict_files[:5])}" if new_conflict_files else ""
    conflicting_items, keep_items = partition_convergence_conflicts(replayed, conflict_set, run_git)
    ejected_entries: List[Dict[str, Any]] = list(ejected)
    reset_proc = run_git(["reset", "--hard", base_head])
    if getattr(reset_proc, "returncode", 1) != 0:
        # Fail-Closed: without a clean base the re-replay would stack onto a dirty HEAD.
        return None
    prev_landed = set(landed_shas) if landed_shas else set()
    conflicting_lower = {_item_commit_sha(item).lower() for item in conflicting_items}
    clear_replay_transient_state(landed_shas, supersedes_credit)
    surviving: List[Dict[str, Any]] = []
    # Pass 2 runs surviving items in original verified order through the shared replay kernel.
    # Ancestors only contain commits that actually survived (or were skipped_empty) in this pass,
    # so a retry whose parent was isolated cannot borrow a stale Pass 1 SHA.
    replay_ancestors: set[str] = set()
    skipped_empty_keep = {
        sha for v in verified
        if (sha := _item_commit_sha(v)) and sha.lower() in prev_landed and sha.lower() not in conflicting_lower
    }
    pass2_shas = {_item_commit_sha(item) for item in keep_items} | skipped_empty_keep
    pass2_items = [item for item in verified if _item_commit_sha(item) in pass2_shas]
    try:
        _run_replay_pass(
            pass2_items, run_git, surviving, ejected_entries,
            convergence_ref=convergence_ref,
            supersedes_credit=supersedes_credit if supersedes_credit is not None else {},
            landed_shas=landed_shas if landed_shas is not None else set(),
            base_conflict_set=base_conflict_set,
            reconcile_merge_back=True,
            max_replayed=max_replayed,
            enforce_required_slots=False,
            replayed_ancestors=replay_ancestors,
        )
        if surviving:
            still_conflict, still_files = merge_tree_conflicts(convergence_ref, "HEAD", run_git)
            if still_conflict is None:
                run_git(["reset", "--hard", base_head])
                clear_replay_transient_state(landed_shas, supersedes_credit)
                return None
            still_has_inc, _still_new = _has_unexempt_incremental_conflict(
                bool(still_conflict), still_files, base_had_conflict, base_conflict_set,
                convergence_ref, surviving, run_git, base_head=base_head,
            )
            if still_has_inc:
                reset_proc = run_git(["reset", "--hard", base_head])
                if getattr(reset_proc, "returncode", 1) != 0:
                    return None
                clear_replay_transient_state(landed_shas, supersedes_credit)
                conflicting_items.extend(surviving)
                surviving = []
    except BaseException:
        # Fail-Closed: restore the pre-replay base so the caller never inherits a partially
        # isolated HEAD or a mutated ejection ledger.
        run_git(["reset", "--hard", base_head])
        clear_replay_transient_state(landed_shas, supersedes_credit)
        raise
    ejected[:] = ejected_entries
    for item in conflicting_items:
        ejection = {"number": item.get("pr_number"), "commit": _item_commit_sha(item), "reason": f"merge_back_conflict_with_release_branch{detail}", "transient": True}
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            ejection["attested_by_pr"] = attested_by_pr
        ejected.append(ejection)
    return surviving

def _replay_step_with_combine(*args: Any, **kwargs: Any) -> None:
    _combine_replay_step(
        *args, replay_commit_into_fn=_replay_commit_into,
        has_verified_evidence_fn=_has_verifiable_non_retroactive_evidence,
        evidence_matches_fn=_evidence_matches_item,
        build_combined_tree_fn=_build_combined_bundle_tree,
        try_fold_bundle_fn=try_fold_same_issue_bundle_after_conflict, **kwargs,
    )


def _run_replay_pass(*args: Any, **kwargs: Any) -> None:
    _combine_run_replay_pass(
        *args, replay_step_fn=_replay_step_with_combine,
        credit_shas_fn=_credit_shas_for,
        append_superseders_fn=append_pulled_superseders_ordered, **kwargs,
    )

def replay_verified_commits(
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    convergence_ref: Optional[str] = None,
    max_replayed: int = 0,
    ejected_pr_numbers: Optional[Collection[int]] = None,
    landed_shas_out: Optional[set[str]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    cap_deferred_out: Optional[List[str]] = None,
    commit_order: Optional[Mapping[str, int]] = None,
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cherry-pick audited commits in order; isolate conflicts and keep later commits eligible."""
    replayed: List[Dict[str, Any]] = []
    ejected: List[Dict[str, Any]] = []
    order_map = (
        {str(k).strip().lower(): int(v) for k, v in commit_order.items() if str(k).strip()}
        if commit_order
        else None
    )
    check_convergence, base_had_conflict, base_conflict_set, base_head = _init_convergence_baseline(
        convergence_ref, run_git, baseline_cache=baseline_cache,
    )
    if not base_head:
        base_head = _read_head_hex40(run_git)
    eligible_verified: List[Mapping[str, Any]] = []
    supersedes_credit: Dict[str, Any] = {}
    landed_shas: set[str] = set()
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
    excluded: set[str] = set()
    seed_ejections: List[Dict[str, Any]] = []
    max_attempts = len(eligible_verified) + 2
    for attempt in range(max_attempts):
        if attempt:
            if not base_head:
                raise RuntimeError("Fail-Closed: supersedes ejections require a known base_head")
            reset_proc = run_git(["reset", "--hard", base_head])
            if getattr(reset_proc, "returncode", 1) != 0:
                raise RuntimeError("Fail-Closed: could not reset to base after supersedes ejection")
            supersedes_credit.clear()
            landed_shas.clear()
            replayed = []
            ejected = [dict(entry) for entry in seed_ejections]
        items_to_replay: List[Mapping[str, Any]] = (
            list(eligible_verified)
            if attempt == 0
            else [item for item in eligible_verified if _item_commit_sha(item).lower() not in excluded]
        )
        queued_shas: set[str] = {
            _item_commit_sha(it).lower() for it in items_to_replay if _item_commit_sha(it)
        }
        attempt_cap_deferred: List[str] = []

        def _filtered_external_later(target_sha: str) -> Sequence[Mapping[str, Any]]:
            if external_later_items_fn is None:
                return ()
            return [
                cand for cand in (external_later_items_fn(target_sha) or ())
                if isinstance(cand, Mapping)
                and (csha := _item_commit_sha(cand).lower())
                and csha not in queued_shas
                and csha not in excluded
            ]
        if external_later_items_fn is not None and getattr(external_later_items_fn, "full_convergence_ref", None):
            setattr(_filtered_external_later, "full_convergence_ref", getattr(external_later_items_fn, "full_convergence_ref"))

        _run_replay_pass(
            items_to_replay, run_git, replayed, ejected,
            convergence_ref=convergence_ref, supersedes_credit=supersedes_credit, landed_shas=landed_shas,
            base_conflict_set=base_conflict_set, reconcile_merge_back=check_convergence,
            max_replayed=max_replayed, enforce_required_slots=True,
            external_later_items_fn=_filtered_external_later if external_later_items_fn is not None else None,
            queued_shas=queued_shas, order_map=order_map, cap_deferred_out=attempt_cap_deferred,
        )
        if check_convergence and convergence_ref and replayed:
            isolated = _isolate_convergence_conflicts(
                convergence_ref, base_head, base_had_conflict, base_conflict_set, replayed, ejected, run_git,
                verified=items_to_replay,
                supersedes_credit=supersedes_credit, landed_shas=landed_shas,
                max_replayed=max_replayed,
            )
            if isolated is None:
                raise RuntimeError("Fail-Closed: could not reset to base while isolating convergence conflicts")
            replayed = isolated
        items_by_sha = {
            _item_commit_sha(item).lower(): item
            for item in items_to_replay
            if _item_commit_sha(item)
        }
        removed = eject_unbacked_supersedes_replays(
            replayed, ejected, supersedes_credit, landed_shas, items_by_sha=items_by_sha,
        )
        if not removed:
            if landed_shas_out is not None:
                landed_shas_out.clear()
                landed_shas_out.update(landed_shas)
            if cap_deferred_out is not None:
                cap_deferred_out[:] = attempt_cap_deferred
            return replayed, ejected
        excluded.update(removed)
        # Accumulate every victim so far: a later round only reports its own ejections.
        carried = {str(entry.get("commit") or "").lower() for entry in seed_ejections}
        seed_ejections.extend(
            dict(entry) for entry in ejected
            if entry.get("reason") == "supersedes_commit_not_replayed"
            and str(entry.get("commit") or "").lower() in excluded
            and str(entry.get("commit") or "").lower() not in carried
        )
    raise RuntimeError("Fail-Closed: supersedes ejections did not converge")

def _run_git_cleanup(repo_dir: str, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run a teardown git command bounded by the active signal guard cleanup budget."""
    try:
        return _run_git(repo_dir, args, allow_during_cleanup=True)
    except TypeError as type_exc:
        if "allow_during_cleanup" not in str(type_exc):
            raise
        return _run_git(repo_dir, args)

def _rollback_staging_on_error(
    repo_dir: str, staging_branch: str, branch_ref: str, clean_base: str,
) -> None:
    """Reset temporary staging branch back to clean_base if it exists during exception unwinding."""
    try:
        branch_state = _run_git_cleanup(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            co = _run_git_cleanup(repo_dir, ["checkout", "-B", staging_branch, clean_base])
            if co.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot checkout {staging_branch} at {clean_base[:12]}: {co.stderr.strip()}")
            rst = _run_git_cleanup(repo_dir, ["reset", "--hard", clean_base])
            if rst.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot reset {staging_branch} to {clean_base[:12]}: {rst.stderr.strip()}")
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    except RunCancelledError as exc:
        print(
            f"WARNING: staging rollback interrupted by exhausted cleanup budget for {staging_branch}: {exc}",
            file=sys.stderr,
        )

def _restore_checkout_and_delete_staging(
    repo_dir: str, staging_branch: str, branch_ref: str, original_ref: str, original_sha: str,
) -> None:
    """Restore original git checkout and delete the temporary staging branch."""
    try:
        restore = _run_git_cleanup(
            repo_dir,
            ["checkout", "-f", original_ref] if original_ref else ["checkout", "-f", "--detach", original_sha],
        )
        if restore.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot restore checkout after staging: {restore.stderr.strip()}")
        branch_state = _run_git_cleanup(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            deleted = _run_git_cleanup(repo_dir, ["branch", "-D", staging_branch])
            if deleted.returncode != 0:
                raise RuntimeError(f"Fail-Closed: cannot clean temporary staging branch {staging_branch}: {deleted.stderr.strip()}")
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}: {branch_state.stderr.strip()}")
    except RunCancelledError as exc:
        print(
            f"WARNING: staging teardown interrupted by exhausted cleanup budget for {staging_branch}: {exc}",
            file=sys.stderr,
        )
