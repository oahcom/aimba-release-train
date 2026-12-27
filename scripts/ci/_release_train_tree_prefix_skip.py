"""Fail-closed tree-equivalent squash prefix skip for release-train integration replay."""
from __future__ import annotations

import subprocess
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence

sys.modules.setdefault("_release_train_tree_prefix_skip", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_tree_prefix_skip", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import is_hex40
except ImportError:  # pragma: no cover
    from release_train_common import is_hex40  # type: ignore[no-redef]

_GIT_BATCH_SIZE = 200


def _log_fallback(reason: str, main_ref: str, queue_len: int) -> None:
    print(
        "[release-train] event=replay_tree_equivalent_prefix_fallback "
        f"reason={reason} main_sha={main_ref[:12]} queue_len={queue_len}",
        file=sys.stderr,
        flush=True,
    )


def _run_git_cmd(
    args: Sequence[str],
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> subprocess.CompletedProcess[str]:
    if run_git is not None:
        return run_git(args)
    return subprocess.run(
        ["git", *args],
        cwd=tmpdir,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _resolve_tree_sha(
    ref: str,
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> Optional[str]:
    proc = _run_git_cmd(["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"], tmpdir=tmpdir, run_git=run_git)
    if getattr(proc, "returncode", 1) != 0:
        return None
    tree_sha = str(getattr(proc, "stdout", "") or "").strip().lower()
    return tree_sha if is_hex40(tree_sha) else None


def _collect_main_ancestor_trees(
    merge_base: str,
    main_commit: str,
    *,
    merge_base_tree: str,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> tuple[Optional[Dict[str, str]], Optional[str]]:
    """Map tree SHA -> newest commit SHA on first-parent history merge_base..main_commit.

    Verifies ``merge_base`` lies strictly on ``main_commit``'s ``--first-parent`` chain
    and excludes commits whose tree equals ``merge_base_tree`` (degenerate empty/revert).
    """
    proc = _run_git_cmd(
        ["log", "--first-parent", "--format=%H %T %P", f"{merge_base}..{main_commit}"],
        tmpdir=tmpdir,
        run_git=run_git,
    )
    if getattr(proc, "returncode", 1) != 0:
        return None, "main_tree_scan_failed"
    tree_to_main: Dict[str, str] = {}
    expected_commit = main_commit
    saw_commit = False
    for raw_line in str(getattr(proc, "stdout", "") or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            return None, "main_tree_scan_failed"
        commit_sha, tree_sha = parts[0].lower(), parts[1].lower()
        parents = [p.lower() for p in parts[2:]]
        if not (is_hex40(commit_sha) and is_hex40(tree_sha)) or any(not is_hex40(p) for p in parents):
            return None, "main_tree_scan_failed"
        if commit_sha != expected_commit:
            return None, "merge_base_not_on_first_parent"
        saw_commit = True
        if tree_sha != merge_base_tree:
            tree_to_main.setdefault(tree_sha, commit_sha)
        if not parents:
            return None, "merge_base_not_on_first_parent"
        expected_commit = parents[0]
    if not saw_commit or expected_commit != merge_base:
        return None, "merge_base_not_on_first_parent"
    return tree_to_main, None


def _collect_queue_trees(
    normalized_shas: Sequence[str],
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> Optional[Dict[str, str]]:
    """Resolve commit -> tree SHA for every commit in the release queue (fail-closed)."""
    commit_to_tree: Dict[str, str] = {}
    for start in range(0, len(normalized_shas), _GIT_BATCH_SIZE):
        chunk = normalized_shas[start:start + _GIT_BATCH_SIZE]
        proc = _run_git_cmd(
            ["show", "-s", "--format=%H %T", *chunk],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(proc, "returncode", 1) != 0:
            return None
        for raw_line in str(getattr(proc, "stdout", "") or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2:
                return None
            commit_sha, tree_sha = parts[0].lower(), parts[1].lower()
            if not (is_hex40(commit_sha) and is_hex40(tree_sha)):
                return None
            commit_to_tree[commit_sha] = tree_sha
    if any(sha not in commit_to_tree for sha in normalized_shas):
        return None
    return commit_to_tree


def _find_tree_equivalent_squash_prefix_shas(
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    *,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> set[str]:
    """Return the longest release-queue prefix MAIN..X whose X^{tree} equals a main commit tree.

    Fail-closed contract:
    - Returns ``set()`` on empty queue, invalid SHAs, any non-zero git exit code, or git error.
    - Requires ``git rev-parse --verify X^{tree}`` and ``git rev-parse --verify M^{tree}`` to be
      100% byte-identical 40-hex tree SHAs where ``M`` is ``main_sha`` or a strict ancestor of
      ``main_sha`` after ``merge_base(main_sha, raw_commit_shas[0])``.
    - Requires every commit in ``raw_commit_shas[:cutoff_index + 1]`` to be contained in
      ``git rev-list main_sha..X`` so no commit outside ``X``'s ancestry can ever be skipped.
    """
    ordered_shas: List[str] = [str(s).strip() for s in raw_commit_shas if str(s).strip()]
    main_ref = str(main_sha or "").strip()
    if not ordered_shas or not main_ref:
        return set()

    normalized_shas = [s.lower() for s in ordered_shas]
    if any(not is_hex40(s) for s in normalized_shas):
        _log_fallback("invalid_queue_sha", main_ref, len(ordered_shas))
        return set()

    try:
        main_proc = _run_git_cmd(
            ["rev-parse", "--verify", "--quiet", f"{main_ref}^{{commit}}"],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(main_proc, "returncode", 1) != 0:
            _log_fallback("main_rev_parse_failed", main_ref, len(ordered_shas))
            return set()
        main_commit = str(getattr(main_proc, "stdout", "") or "").strip().lower()
        if not is_hex40(main_commit):
            _log_fallback("invalid_main_commit_sha", main_ref, len(ordered_shas))
            return set()

        mb_proc = _run_git_cmd(
            ["merge-base", "--all", main_commit, normalized_shas[0]],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(mb_proc, "returncode", 1) != 0:
            _log_fallback("merge_base_failed", main_commit, len(ordered_shas))
            return set()
        raw_merge_bases = [
            line.strip().lower()
            for line in str(getattr(mb_proc, "stdout", "") or "").splitlines()
            if line.strip()
        ]
        if not raw_merge_bases or any(not is_hex40(sha) for sha in raw_merge_bases):
            _log_fallback("invalid_merge_base_sha", main_commit, len(ordered_shas))
            return set()
        unique_merge_bases = list(dict.fromkeys(raw_merge_bases))
        if len(unique_merge_bases) != 1:
            _log_fallback("multiple_merge_bases", main_commit, len(ordered_shas))
            return set()
        merge_base = unique_merge_bases[0]
        if merge_base == main_commit:
            return set()

        merge_base_tree = _resolve_tree_sha(merge_base, tmpdir=tmpdir, run_git=run_git)
        if not merge_base_tree:
            _log_fallback("merge_base_tree_resolve_failed", main_commit, len(ordered_shas))
            return set()

        main_trees, main_scan_error = _collect_main_ancestor_trees(
            merge_base,
            main_commit,
            merge_base_tree=merge_base_tree,
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if main_trees is None:
            _log_fallback(main_scan_error or "main_tree_scan_failed", main_commit, len(ordered_shas))
            return set()
        if not main_trees:
            return set()

        queue_trees = _collect_queue_trees(normalized_shas, tmpdir=tmpdir, run_git=run_git)
        if queue_trees is None:
            _log_fallback("queue_tree_scan_failed", main_commit, len(ordered_shas))
            return set()

        cutoff_idx: Optional[int] = None
        matched_main_sha = ""
        for idx in range(len(normalized_shas) - 1, -1, -1):
            candidate_tree = queue_trees[normalized_shas[idx]]
            if candidate_tree in main_trees:
                cutoff_idx = idx
                matched_main_sha = main_trees[candidate_tree]
                break

        if cutoff_idx is None:
            return set()

        cutoff_sha = normalized_shas[cutoff_idx]
        x_tree = _resolve_tree_sha(cutoff_sha, tmpdir=tmpdir, run_git=run_git)
        m_tree = _resolve_tree_sha(matched_main_sha, tmpdir=tmpdir, run_git=run_git)
        if not x_tree or not m_tree or x_tree != m_tree:
            _log_fallback("tree_verification_mismatch", main_commit, len(ordered_shas))
            return set()
        if m_tree == merge_base_tree:
            _log_fallback("degenerate_merge_base_tree_match", main_commit, len(ordered_shas))
            return set()

        if matched_main_sha != main_commit:
            anc_proc = _run_git_cmd(
                ["merge-base", "--is-ancestor", matched_main_sha, main_commit],
                tmpdir=tmpdir,
                run_git=run_git,
            )
            if getattr(anc_proc, "returncode", 1) != 0:
                _log_fallback("main_ancestry_verification_failed", main_commit, len(ordered_shas))
                return set()

        reach_proc = _run_git_cmd(
            ["rev-list", f"{main_commit}..{cutoff_sha}"],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(reach_proc, "returncode", 1) != 0:
            _log_fallback("prefix_containment_check_failed", main_commit, len(ordered_shas))
            return set()
        reachable_in_cutoff = {
            line.strip().lower()
            for line in str(getattr(reach_proc, "stdout", "") or "").splitlines()
            if line.strip()
        }
        prefix_normalized = normalized_shas[:cutoff_idx + 1]
        if any(sha not in reachable_in_cutoff for sha in prefix_normalized):
            _log_fallback("prefix_not_contained_in_cutoff", main_commit, len(ordered_shas))
            return set()

        skipped = set(ordered_shas[:cutoff_idx + 1])
        print(
            "[release-train] event=replay_skipped_tree_equivalent_prefix "
            f"skipped_count={len(skipped)} cutoff_sha={cutoff_sha[:12]} "
            f"main_match_sha={matched_main_sha[:12]} tree_sha={x_tree[:12]} "
            f"main_sha={main_commit[:12]} matched_is_main_head={matched_main_sha == main_commit}",
            file=sys.stderr,
            flush=True,
        )
        return skipped
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
        _log_fallback(f"git_exception:{type(exc).__name__}", main_ref, len(ordered_shas))
        return set()


def _compute_verbatim_patch_id(gh: Any, tmpdir: str, sha: str, patch_ids: Dict[str, str]) -> str:
    """Compute and memoize git verbatim patch-id for a commit (Fail-Closed on git error)."""
    if sha in patch_ids:
        return patch_ids[sha]
    patch = gh._run(
        ["git", "show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary", sha],
        cwd=tmpdir,
    )
    result = subprocess.run(
        ["git", "patch-id", "--verbatim"],
        cwd=tmpdir,
        input=patch,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode:
        raise RuntimeError(f"Could not compute verbatim patch-id for {sha}: {result.stderr.strip()}")
    tokens = result.stdout.split()
    patch_ids[sha] = tokens[0] if tokens else ""
    return patch_ids[sha]


def _find_patch_id_promoted_queue_shas(
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    *,
    candidate_shas: Optional[set[str]] = None,
    lookback: int = 200,
) -> set[str]:
    """Queue SHAs whose verbatim patch-id already exists on main's recent non-merge history.

    Reuses the promotion-stage idempotency judgment (``collect_promoted_patch_ids``): a release
    commit replayed out of main is already promoted and must not be counted as net pending work.
    Fail-open (returns an empty set plus a fallback event) when the scan itself cannot run.
    """
    queue = [
        sha for sha in raw_commit_shas
        if sha not in already_replayed_shas and (candidate_shas is None or sha in candidate_shas)
    ]
    if not queue:
        return set()
    try:
        from scripts.ci.release_train_evidence import compute_commit_patch_id
        from scripts.ci.release_train_promotion_split import collect_promoted_patch_ids
    except ImportError:  # pragma: no cover
        from release_train_evidence import compute_commit_patch_id  # type: ignore[no-redef]
        from release_train_promotion_split import collect_promoted_patch_ids  # type: ignore[no-redef]
    try:
        promoted_patch_ids = collect_promoted_patch_ids(tmpdir, main_sha, lookback=lookback)
    except Exception as exc:  # noqa: BLE001 - scan failure must not abort the cycle
        print(
            f"[release-train] event=replay_patch_id_promoted_scan_fallback reason={type(exc).__name__} "
            f"main_sha={str(main_sha)[:12]} lookback={lookback}",
            file=sys.stderr,
            flush=True,
        )
        return set()
    if not promoted_patch_ids:
        return set()
    hits: set[str] = set()
    for sha in queue:
        try:
            pid = compute_commit_patch_id(sha, tmpdir)
        except (OSError, subprocess.SubprocessError):
            pid = None
        if pid and pid in promoted_patch_ids:
            hits.add(sha)
    if hits:
        print(
            f"[release-train] event=replay_skipped_patch_id_promoted skipped_count={len(hits)} "
            f"main_sha={str(main_sha)[:12]} lookback={lookback}",
            file=sys.stderr,
            flush=True,
        )
    return hits
