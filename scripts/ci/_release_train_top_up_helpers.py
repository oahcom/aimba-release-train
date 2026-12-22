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
except ImportError:  # pragma: no cover
    from release_train_common import is_positive_int  # type: ignore[no-redef]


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
        state.record_deferred(isolated, run_git, track_files=True)
    return kept, isolated
