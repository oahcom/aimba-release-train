"""Cross-chunk attested-pair and file-dependency isolation helpers for replay top-up."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_top_up_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_top_up_helpers", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import is_positive_int
    from scripts.ci._release_train_issue_bundle import (
        normalize_prior_ejection_nodes,
        partition_top_up_atomic_units,
    )
except ImportError:  # pragma: no cover
    from release_train_common import is_positive_int  # type: ignore[no-redef]
    from _release_train_issue_bundle import (  # type: ignore[no-redef]
        normalize_prior_ejection_nodes,
        partition_top_up_atomic_units,
    )


def _item_sha(item: Any) -> str:
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""


def _changed_files_fail_closed(
    sha: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
    cache: Dict[str, Optional[frozenset[str]]],
) -> Optional[frozenset[str]]:
    """Return changed file paths for sha via git diff-tree, or None on git error (Fail-Closed)."""
    if not sha or run_git is None:
        return None
    if sha in cache:
        return cache[sha]
    try:
        proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "-m", "--first-parent", sha])
    except Exception:
        cache[sha] = None
        return None
    if getattr(proc, "returncode", 1) != 0:
        cache[sha] = None
        return None
    files = frozenset(ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip())
    cache[sha] = files
    return files


class TopUpIsolationState:
    """Tracks cross-chunk deferred attestor PRs and blocked file paths across top-up chunks."""

    def __init__(self, prior_blocking_pool: Sequence[Any] = ()) -> None:
        self.deferred_attestor_prs: set[int] = {
            int(it["attested_by_pr"])
            for it in (prior_blocking_pool or ())
            if isinstance(it, Mapping) and is_positive_int(it.get("attested_by_pr"))
        }
        self.blocked_files: set[str] = set()
        self.files_indeterminate: bool = False
        self.has_cross_chunk_isolation: bool = False
        self._files_cache: Dict[str, Optional[frozenset[str]]] = {}

    def commit_files(
        self, sha: str, run_git: Optional[Callable[[Sequence[str]], Any]],
    ) -> Optional[frozenset[str]]:
        return _changed_files_fail_closed(sha, run_git, self._files_cache)

    def record_deferred(
        self,
        items: Sequence[Any],
        run_git: Optional[Callable[[Sequence[str]], Any]],
        *,
        track_files: bool = True,
    ) -> None:
        for it in items:
            if not isinstance(it, Mapping):
                continue
            if is_positive_int(it.get("attested_by_pr")):
                self.deferred_attestor_prs.add(int(it["attested_by_pr"]))
            if not track_files:
                continue
            files = self.commit_files(_item_sha(it), run_git)
            if files is None:
                self.files_indeterminate = True
            else:
                self.blocked_files.update(files)


def _should_isolate_item(
    item: Mapping[str, Any],
    *,
    known_prs: set[int],
    deferred_attestor_prs: set[int],
    running_blocked_files: set[str],
    running_indeterminate: bool,
    state: TopUpIsolationState,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> bool:
    att_pr = item.get("attested_by_pr")
    if is_positive_int(att_pr) and int(att_pr) not in known_prs:
        return True
    pr_num = item.get("pr_number")
    if is_positive_int(pr_num) and int(pr_num) in deferred_attestor_prs:
        return True
    if running_indeterminate:
        return True
    if running_blocked_files:
        files = state.commit_files(_item_sha(item), run_git)
        if files is None or bool(files & running_blocked_files):
            return True
    return False


def _accumulate_item_files(
    item: Any,
    state: TopUpIsolationState,
    run_git: Optional[Callable[[Sequence[str]], Any]],
    running_blocked: set[str],
    running_indet: bool,
) -> bool:
    if running_indet:
        return True
    b_files = state.commit_files(_item_sha(item), run_git)
    if b_files is None:
        return True
    running_blocked.update(b_files)
    return False


def isolate_top_up_cross_chunk_attested(
    more_verified: Sequence[Dict[str, Any]],
    replayed: Sequence[Mapping[str, Any]],
    state: TopUpIsolationState,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Isolate cross-chunk attested items, orphan attestor PRs, and file-overlap dependents.

    Runs to a fixed point within the chunk so attestation chains and chronological
    file-overlap dependencies cannot leak a half-pair or bypass a deferred ancestor.
    """
    items = list(more_verified)
    if not items:
        return [], []
    isolated_idx: set[int] = set()
    for _ in range(len(items) + 1):
        known_prs = {
            int(it["pr_number"])
            for it in replayed
            if isinstance(it, Mapping) and is_positive_int(it.get("pr_number"))
        } | {
            int(items[i]["pr_number"])
            for i in range(len(items))
            if i not in isolated_idx and isinstance(items[i], Mapping) and is_positive_int(items[i].get("pr_number"))
        }
        known_prs -= state.deferred_attestor_prs
        running_blocked = set(state.blocked_files)
        running_indet = state.files_indeterminate
        changed = False
        for i, item in enumerate(items):
            if i in isolated_idx:
                running_indet = _accumulate_item_files(item, state, run_git, running_blocked, running_indet)
                continue
            if not isinstance(item, Mapping):
                continue
            if _should_isolate_item(
                item,
                known_prs=known_prs,
                deferred_attestor_prs=state.deferred_attestor_prs,
                running_blocked_files=running_blocked,
                running_indeterminate=running_indet,
                state=state,
                run_git=run_git,
            ):
                isolated_idx.add(i)
                changed = True
                if is_positive_int(item.get("attested_by_pr")):
                    state.deferred_attestor_prs.add(int(item["attested_by_pr"]))
                running_indet = _accumulate_item_files(item, state, run_git, running_blocked, running_indet)
        if not changed:
            break
    kept = [items[i] for i in range(len(items)) if i not in isolated_idx]
    isolated = [dict(items[i]) for i in range(len(items)) if i in isolated_idx]
    if isolated:
        state.has_cross_chunk_isolation = True
        state.record_deferred(isolated, run_git, track_files=True)
    return kept, isolated


def isolate_and_partition_top_up_chunk(
    more_verified: Sequence[Dict[str, Any]],
    more_unverified: Sequence[Any],
    replayed: Sequence[Mapping[str, Any]],
    blocking_pool: List[Any],
    state: TopUpIsolationState,
    run_git: Optional[Callable[[Sequence[str]], Any]],
    *,
    prior_ejections: Sequence[Any],
    tail_shas: Sequence[str],
    need: int,
    repo_name: str,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    get_pr_meta: Optional[Callable[[int], Any]],
) -> Tuple[List[Dict[str, Any]], bool]:
    """Run cross-chunk attestation/file isolation and atomic-unit partitioning to a fixed point."""
    candidates: List[Dict[str, Any]] = list(more_verified)
    deferred_any = False
    for _ in range(len(candidates) + 1):
        if not candidates:
            break
        candidates, cross_chunk_deferred = isolate_top_up_cross_chunk_attested(
            candidates, replayed, state, run_git,
        )
        if cross_chunk_deferred:
            deferred_any = True
            blocking_pool.extend(cross_chunk_deferred)
        if not candidates:
            break
        pool_shas = {
            _item_sha(it) for it in blocking_pool if isinstance(it, Mapping)
        }
        prior_ej = normalize_prior_ejection_nodes(
            prior_ejections, resolve_pr_num, exclude_shas=pool_shas,
        )
        kept_more, deferred_more = partition_top_up_atomic_units(
            candidates,
            [*more_unverified, *blocking_pool, *prior_ej],
            tail_shas,
            need=need,
            repo_name=repo_name,
            resolve_pr_num=resolve_pr_num,
            get_pr_meta=get_pr_meta,
        )
        if not deferred_more:
            candidates = kept_more
            break
        deferred_any = True
        blocking_pool.extend(deferred_more)
        state.record_deferred(
            deferred_more, run_git, track_files=state.has_cross_chunk_isolation,
        )
        candidates = kept_more
    return candidates, deferred_any
