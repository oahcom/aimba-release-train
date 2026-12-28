"""Fail-closed tree-equivalent squash prefix skip for release-train integration replay."""
from __future__ import annotations

import os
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
PATCH_ID_LOOKBACK_ENV_VAR = "AIMBA_PATCH_ID_LOOKBACK"
DEFAULT_PATCH_ID_LOOKBACK = 200
MIN_PATCH_ID_LOOKBACK = 1
MAX_PATCH_ID_LOOKBACK = 2000


def _log_fallback(reason: str, main_ref: str, queue_len: int) -> None:
    print(f"[release-train] event=replay_tree_equivalent_prefix_fallback reason={reason} main_sha={main_ref[:12]} queue_len={queue_len}", file=sys.stderr, flush=True)


def _resolve_patch_id_lookback(lookback: Optional[int] = None) -> int:
    """Resolve bounded patch-id lookback from explicit arg or AIMBA_PATCH_ID_LOOKBACK."""
    if lookback is None:
        raw = (os.environ.get(PATCH_ID_LOOKBACK_ENV_VAR) or "").strip()
        if not raw:
            return DEFAULT_PATCH_ID_LOOKBACK
        if not (raw.isascii() and raw.isdigit()):
            raise ValueError(f"{PATCH_ID_LOOKBACK_ENV_VAR} must be a decimal integer, got {raw!r}")
        lookback = int(raw)
    if isinstance(lookback, bool) or not isinstance(lookback, int) or not (MIN_PATCH_ID_LOOKBACK <= lookback <= MAX_PATCH_ID_LOOKBACK):
        raise ValueError(f"{PATCH_ID_LOOKBACK_ENV_VAR} must be in [{MIN_PATCH_ID_LOOKBACK}, {MAX_PATCH_ID_LOOKBACK}], got {lookback!r}")
    return lookback


def _run_git_cmd(args: Sequence[str], *, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> subprocess.CompletedProcess[str]:
    if run_git is not None:
        return run_git(args)
    return subprocess.run(["git", *args], cwd=tmpdir, capture_output=True, text=True, timeout=60)


def _git_stdout(args: Sequence[str], *, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> Optional[str]:
    proc = _run_git_cmd(args, tmpdir=tmpdir, run_git=run_git)
    return str(getattr(proc, "stdout", "") or "") if getattr(proc, "returncode", 1) == 0 else None


def _resolve_tree_sha(ref: str, *, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> Optional[str]:
    out = _git_stdout(["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"], tmpdir=tmpdir, run_git=run_git)
    tree_sha = out.strip().lower() if out is not None else ""
    return tree_sha if is_hex40(tree_sha) else None


def _collect_main_ancestor_trees(merge_base: str, main_commit: str, *, merge_base_tree: str, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> tuple[Optional[Dict[str, str]], Optional[str]]:
    """Map tree SHA -> newest commit SHA on first-parent history merge_base..main_commit."""
    out = _git_stdout(["log", "--first-parent", "--format=%H %T %P", f"{merge_base}..{main_commit}"], tmpdir=tmpdir, run_git=run_git)
    if out is None:
        return None, "main_tree_scan_failed"
    tree_to_main: Dict[str, str] = {}
    expected_commit, saw_commit = main_commit, False
    for raw_line in out.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or any(not is_hex40(p.lower()) for p in parts):
            return None, "main_tree_scan_failed"
        commit_sha, tree_sha, parents = parts[0].lower(), parts[1].lower(), [p.lower() for p in parts[2:]]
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


def _collect_queue_trees(normalized_shas: Sequence[str], *, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> Optional[Dict[str, str]]:
    """Resolve commit -> tree SHA for every commit in the release queue (fail-closed)."""
    commit_to_tree: Dict[str, str] = {}
    for start in range(0, len(normalized_shas), _GIT_BATCH_SIZE):
        chunk = normalized_shas[start:start + _GIT_BATCH_SIZE]
        out = _git_stdout(["show", "-s", "--format=%H %T", *chunk], tmpdir=tmpdir, run_git=run_git)
        if out is None:
            return None
        for raw_line in out.splitlines():
            parts = raw_line.split()
            if not parts:
                continue
            if len(parts) != 2 or not (is_hex40(parts[0].lower()) and is_hex40(parts[1].lower())):
                return None
            commit_to_tree[parts[0].lower()] = parts[1].lower()
    return commit_to_tree if all(sha in commit_to_tree for sha in normalized_shas) else None


def _resolve_unique_merge_base(main_commit: str, head_sha: str, *, tmpdir: str, run_git: Optional[Callable[[Sequence[str]], Any]]) -> tuple[Optional[str], Optional[str]]:
    out = _git_stdout(["merge-base", "--all", main_commit, head_sha], tmpdir=tmpdir, run_git=run_git)
    if out is None:
        return None, "merge_base_failed"
    raw_bases = [line.strip().lower() for line in out.splitlines() if line.strip()]
    if not raw_bases or any(not is_hex40(sha) for sha in raw_bases):
        return None, "invalid_merge_base_sha"
    unique = list(dict.fromkeys(raw_bases))
    return (unique[0], None) if len(unique) == 1 else (None, "multiple_merge_bases")


def _find_tree_equivalent_squash_prefix_shas(
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    *,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> set[str]:
    """Return the longest release-queue prefix MAIN..X whose X^{tree} equals a main commit tree."""
    ordered_shas: List[str] = [str(s).strip() for s in raw_commit_shas if str(s).strip()]
    main_ref = str(main_sha or "").strip()
    if not ordered_shas or not main_ref:
        return set()

    def _fail(reason: str, ref: str = main_ref) -> set[str]:
        _log_fallback(reason, ref, len(ordered_shas))
        return set()

    normalized_shas = [s.lower() for s in ordered_shas]
    if any(not is_hex40(s) for s in normalized_shas):
        return _fail("invalid_queue_sha")

    try:
        main_out = _git_stdout(["rev-parse", "--verify", "--quiet", f"{main_ref}^{{commit}}"], tmpdir=tmpdir, run_git=run_git)
        if main_out is None:
            return _fail("main_rev_parse_failed")
        main_commit = main_out.strip().lower()
        if not is_hex40(main_commit):
            return _fail("invalid_main_commit_sha")

        merge_base, mb_err = _resolve_unique_merge_base(main_commit, normalized_shas[0], tmpdir=tmpdir, run_git=run_git)
        if merge_base is None:
            return _fail(mb_err or "merge_base_failed", main_commit)
        if merge_base == main_commit:
            return set()

        merge_base_tree = _resolve_tree_sha(merge_base, tmpdir=tmpdir, run_git=run_git)
        if not merge_base_tree:
            return _fail("merge_base_tree_resolve_failed", main_commit)

        main_trees, main_scan_error = _collect_main_ancestor_trees(merge_base, main_commit, merge_base_tree=merge_base_tree, tmpdir=tmpdir, run_git=run_git)
        if main_trees is None:
            return _fail(main_scan_error or "main_tree_scan_failed", main_commit)
        if not main_trees:
            return set()

        queue_trees = _collect_queue_trees(normalized_shas, tmpdir=tmpdir, run_git=run_git)
        if queue_trees is None:
            return _fail("queue_tree_scan_failed", main_commit)

        cutoff_idx = next((i for i in range(len(normalized_shas) - 1, -1, -1) if queue_trees[normalized_shas[i]] in main_trees), None)
        if cutoff_idx is None:
            return set()

        cutoff_sha = normalized_shas[cutoff_idx]
        matched_main_sha = main_trees[queue_trees[cutoff_sha]]
        x_tree = _resolve_tree_sha(cutoff_sha, tmpdir=tmpdir, run_git=run_git)
        m_tree = _resolve_tree_sha(matched_main_sha, tmpdir=tmpdir, run_git=run_git)
        if not x_tree or not m_tree or x_tree != m_tree:
            return _fail("tree_verification_mismatch", main_commit)
        if m_tree == merge_base_tree:
            return _fail("degenerate_merge_base_tree_match", main_commit)
        if matched_main_sha != main_commit and _git_stdout(["merge-base", "--is-ancestor", matched_main_sha, main_commit], tmpdir=tmpdir, run_git=run_git) is None:
            return _fail("main_ancestry_verification_failed", main_commit)

        reach_out = _git_stdout(["rev-list", f"{main_commit}..{cutoff_sha}"], tmpdir=tmpdir, run_git=run_git)
        if reach_out is None:
            return _fail("prefix_containment_check_failed", main_commit)
        reachable_in_cutoff = {line.strip().lower() for line in reach_out.splitlines() if line.strip()}
        if any(sha not in reachable_in_cutoff for sha in normalized_shas[:cutoff_idx + 1]):
            return _fail("prefix_not_contained_in_cutoff", main_commit)

        skipped = set(ordered_shas[:cutoff_idx + 1])
        print(
            "[release-train] event=replay_skipped_tree_equivalent_prefix "
            f"skipped_count={len(skipped)} cutoff_sha={cutoff_sha[:12]} main_match_sha={matched_main_sha[:12]} tree_sha={x_tree[:12]} "
            f"main_sha={main_commit[:12]} matched_is_main_head={matched_main_sha == main_commit}",
            file=sys.stderr, flush=True,
        )
        return skipped
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
        return _fail(f"git_exception:{type(exc).__name__}")


def _compute_verbatim_patch_id(gh: Any, tmpdir: str, sha: str, patch_ids: Dict[str, str]) -> str:
    """Compute and memoize git verbatim patch-id for a commit (Fail-Closed on git error)."""
    if sha in patch_ids:
        return patch_ids[sha]
    patch = gh._run(["git", "show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary", sha], cwd=tmpdir)
    result = subprocess.run(["git", "patch-id", "--verbatim"], cwd=tmpdir, input=patch, capture_output=True, text=True, timeout=60)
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
    lookback: Optional[int] = None,
) -> set[str]:
    """Queue SHAs whose verbatim patch-id already exists on main's recent non-merge history."""
    effective_lookback = _resolve_patch_id_lookback(lookback)
    queue = [sha for sha in raw_commit_shas if sha not in already_replayed_shas and (candidate_shas is None or sha in candidate_shas)]
    if not queue:
        return set()
    try:
        from scripts.ci.release_train_evidence import compute_commit_patch_id
        from scripts.ci.release_train_promotion_split import collect_promoted_patch_ids
    except ImportError:  # pragma: no cover
        from release_train_evidence import compute_commit_patch_id  # type: ignore[no-redef]
        from release_train_promotion_split import collect_promoted_patch_ids  # type: ignore[no-redef]
    try:
        promoted_patch_ids = collect_promoted_patch_ids(tmpdir, main_sha, lookback=effective_lookback)
    except Exception as exc:  # noqa: BLE001 - scan failure must not abort the cycle
        print(f"[release-train] event=replay_patch_id_promoted_scan_fallback reason={type(exc).__name__} main_sha={str(main_sha)[:12]} lookback={effective_lookback}", file=sys.stderr, flush=True)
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
        print(f"[release-train] event=replay_skipped_patch_id_promoted skipped_count={len(hits)} main_sha={str(main_sha)[:12]} lookback={effective_lookback}", file=sys.stderr, flush=True)
    return hits
