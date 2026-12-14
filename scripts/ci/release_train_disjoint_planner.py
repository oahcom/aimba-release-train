"""Disjoint-path footprint extraction, Barrier/Domain clustering, and order-preserving bin packing.

Deterministically partitions replay-prescreened PromotionCandidates into K <= W_max
strictly path-disjoint parallel lanes while preserving:
- Exact rename/copy dual-path tracking (`git diff-tree --raw -r -M -C -z --root -m --first-parent`)
- Fail-Closed Barrier classification for delete/typechange/symlink(120000)/submodule(160000),
  oversized PRs, git inspection failures, and non-disableable Shared-Surface globs
- Path-prefix containment coupling (`a/b` vs `a/b/c`)
- Domain-bucket coupling (`08-bmcp-protocol/**`, `14-ai-development/**`) and bilingual doc pair
  binding (`<dir>/<name>.en.md` <-> `<dir>/<name>.zh-CN.md`, `docs/en/<rel>` <-> `docs/zh-CN/<rel>`)
- Strict `orig_order` preservation within every lane and across lane ordering.
"""
from __future__ import annotations

import fnmatch
import re
import sys
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

sys.modules.setdefault("release_train_disjoint_planner", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_disjoint_planner", sys.modules[__name__])

try:
    from scripts.ci.release_train_git_utils import _run_git
    from scripts.ci.release_train_split_config import (
        DEFAULT_DOMAIN_BUCKET_PREFIXES,
        DEFAULT_SHARED_SURFACE_PATTERNS,
    )
except ImportError:  # pragma: no cover
    from release_train_git_utils import _run_git  # type: ignore[no-redef]
    from release_train_split_config import (  # type: ignore[no-redef]
        DEFAULT_DOMAIN_BUCKET_PREFIXES,
        DEFAULT_SHARED_SURFACE_PATTERNS,
    )

_BILINGUAL_SUFFIX_RE = re.compile(r"\.(en|zh-CN|zh_CN)\.md$", re.IGNORECASE)
_BILINGUAL_ROOT_PREFIXES = ("docs/en/", "docs/zh-CN/", "docs/zh_CN/")


@dataclass(frozen=True)
class UnitFootprint:
    """Extracted path footprint and coupling classification for one atomic candidate unit."""

    unit_idx: int
    unit: Tuple[Any, ...]
    paths: FrozenSet[str]
    coupling_keys: FrozenSet[str]
    is_barrier: bool
    barrier_reasons: Tuple[str, ...] = ()


def normalize_repo_path(raw_path: str) -> str:
    """Normalize a git-reported repo-relative path to clean POSIX form."""
    cleaned = str(raw_path or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _match_glob_segments(path_parts: Sequence[str], pat_parts: Sequence[str]) -> bool:
    """Match POSIX path segments against glob segments with full multi-segment `**` support."""
    n, m = len(path_parts), len(pat_parts)
    dp = [[False] * (m + 1) for _ in range(n + 1)]
    dp[0][0] = True
    for j in range(1, m + 1):
        if pat_parts[j - 1] == "**":
            dp[0][j] = dp[0][j - 1]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            if pat_parts[j - 1] == "**":
                dp[i][j] = dp[i][j - 1] or dp[i - 1][j]
            elif fnmatch.fnmatchcase(path_parts[i - 1], pat_parts[j - 1]):
                dp[i][j] = dp[i - 1][j - 1]
    return dp[n][m]


def _glob_matches_path(path: str, pattern: str) -> bool:
    """Match a POSIX repo-relative path against a glob supporting `**` segments."""
    norm_path = normalize_repo_path(path)
    norm_pat = normalize_repo_path(pattern)
    if not norm_path or not norm_pat:
        return False
    return _match_glob_segments(norm_path.split("/"), norm_pat.split("/"))


def is_shared_surface_path(
    path: str,
    barrier_globs: Sequence[str] = DEFAULT_SHARED_SURFACE_PATTERNS,
) -> bool:
    """Return True iff `path` hits any built-in or additive Shared-Surface Barrier glob."""
    norm = normalize_repo_path(path)
    if not norm:
        return True
    return any(_glob_matches_path(norm, pat) for pat in barrier_globs)


def _derive_coupling_keys(path: str) -> Set[str]:
    """Derive domain-bucket and bilingual-pair coupling keys for a normalized path."""
    keys: Set[str] = set()
    for prefix in DEFAULT_DOMAIN_BUCKET_PREFIXES:
        if path.startswith(prefix):
            keys.add(f"domain:{prefix}")

    # Bilingual doc pairs: <dir>/<stem>.en.md <-> <dir>/<stem>.zh-CN.md
    if _BILINGUAL_SUFFIX_RE.search(path):
        stem = _BILINGUAL_SUFFIX_RE.sub("", path)
        keys.add(f"bilingual-stem:{stem}")

    # Mirrored bilingual roots: docs/en/<rel> <-> docs/zh-CN/<rel> <-> <rel>
    for root_pref in _BILINGUAL_ROOT_PREFIXES:
        if path.startswith(root_pref):
            rel = path[len(root_pref) :]
            if rel:
                keys.add(f"bilingual-mirror:{rel}")
                break
    else:
        if path.endswith(".md"):
            keys.add(f"bilingual-mirror:{path}")

    return keys


def _parse_raw_diff_tree_z(raw_stdout: str) -> Tuple[Set[str], bool, List[str]]:
    """Parse `git diff-tree --no-commit-id --raw -r -M -C -z --root -m --first-parent` output.

    Returns (touched_paths, has_barrier_event, barrier_reasons).
    """
    touched: Set[str] = set()
    is_barrier = False
    reasons: List[str] = []
    if not raw_stdout:
        return touched, is_barrier, reasons

    tokens = raw_stdout.split("\x00")
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        if not tok.startswith(":"):
            # Fail-Closed on unexpected diff-tree framing
            return touched, True, [*reasons, "malformed_diff_tree_token"]
        header_parts = tok[1:].split()
        if len(header_parts) < 5:
            return touched, True, [*reasons, "malformed_diff_tree_header"]
        old_mode, new_mode = header_parts[0], header_parts[1]
        status = header_parts[4]
        status_code = status[0].upper() if status else ""

        if old_mode in ("120000", "160000") or new_mode in ("120000", "160000"):
            is_barrier = True
            reasons.append(f"special_mode:{old_mode}->{new_mode}")

        if status_code in ("R", "C"):
            if idx + 1 >= n:
                return touched, True, [*reasons, "truncated_rename_copy_paths"]
            p1 = normalize_repo_path(tokens[idx])
            p2 = normalize_repo_path(tokens[idx + 1])
            idx += 2
            if p1:
                touched.add(p1)
            if p2:
                touched.add(p2)
            if status_code == "R":
                # Renames can break cross-directory markdown links/references.
                is_barrier = True
                reasons.append(f"rename:{p1}->{p2}")
        else:
            if idx >= n:
                return touched, True, [*reasons, "truncated_diff_tree_path"]
            p1 = normalize_repo_path(tokens[idx])
            idx += 1
            if p1:
                touched.add(p1)
            if status_code in ("D", "T"):
                is_barrier = True
                reasons.append(f"status_{status_code}:{p1}")

    return touched, is_barrier, reasons


def extract_unit_footprint(
    unit_idx: int,
    unit: Tuple[Any, ...],
    *,
    repo_dir: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    barrier_globs: Sequence[str] = DEFAULT_SHARED_SURFACE_PATTERNS,
    max_paths_per_pr: int = 200,
    run_git_fn: Callable[[str, Sequence[str]], Any] = _run_git,
) -> UnitFootprint:
    """Extract normalized touched paths & Barrier/Domain classification for one atomic unit."""
    all_paths: Set[str] = set()
    coupling_keys: Set[str] = set()
    is_barrier = False
    reasons: List[str] = []

    for cand in unit:
        shas = candidate_commits.get((cand.pr_number, str(cand.sha).lower())) or [str(cand.sha).lower()]
        for csha in shas:
            proc = run_git_fn(
                repo_dir,
                [
                    "diff-tree",
                    "--no-commit-id",
                    "--raw",
                    "-r",
                    "-M",
                    "-C",
                    "-z",
                    "--root",
                    "-m",
                    "--first-parent",
                    csha,
                ],
            )
            if getattr(proc, "returncode", 1) != 0:
                is_barrier = True
                reasons.append(f"diff_tree_failed:{csha[:12]}")
                continue
            touched, hit_barrier, hit_reasons = _parse_raw_diff_tree_z(str(getattr(proc, "stdout", "") or ""))
            all_paths.update(touched)
            if hit_barrier:
                is_barrier = True
                reasons.extend(hit_reasons)

    if len(all_paths) > max_paths_per_pr:
        is_barrier = True
        reasons.append(f"paths_exceeded:{len(all_paths)}>{max_paths_per_pr}")

    for path in all_paths:
        if is_shared_surface_path(path, barrier_globs=barrier_globs):
            is_barrier = True
            reasons.append(f"shared_surface:{path}")
        coupling_keys.update(_derive_coupling_keys(path))

    return UnitFootprint(
        unit_idx=unit_idx,
        unit=unit,
        paths=frozenset(all_paths),
        coupling_keys=frozenset(coupling_keys),
        is_barrier=is_barrier,
        barrier_reasons=tuple(sorted(set(reasons))[:8]),
    )


class _UnionFind:
    def __init__(self, size: int) -> None:
        self._parent = list(range(size))

    def find(self, x: int) -> int:
        while self._parent[x] != x:
            self._parent[x] = self._parent[self._parent[x]]
            x = self._parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self._parent[rb] = ra
            else:
                self._parent[ra] = rb


def _path_ancestor_prefixes(path: str) -> List[str]:
    """Return all directory ancestor prefixes of `path` (e.g. 'a/b/c' -> ['a', 'a/b'])."""
    parts = path.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def plan_disjoint_splits(
    footprints: Sequence[UnitFootprint],
    max_splits: int,
) -> List[List[int]]:
    """Partition footprints into K <= max_splits strictly path-disjoint, orig_order-preserving bins.

    Returns a list of lanes, each containing sorted `unit_idx` values.
    """
    n = len(footprints)
    if n == 0:
        return []
    if n == 1 or max_splits <= 1:
        return [sorted(fp.unit_idx for fp in footprints)]

    idx_to_pos = {fp.unit_idx: pos for pos, fp in enumerate(footprints)}
    uf = _UnionFind(n)
    path_owner: Dict[str, int] = {}
    dir_prefix_owner: Dict[str, List[int]] = {}
    key_owner: Dict[str, int] = {}
    first_barrier_pos: Optional[int] = None

    for pos, fp in enumerate(footprints):
        if fp.is_barrier:
            if first_barrier_pos is None:
                first_barrier_pos = pos
            else:
                uf.union(first_barrier_pos, pos)

        for p in fp.paths:
            if p in path_owner:
                uf.union(path_owner[p], pos)
            else:
                path_owner[p] = pos
            # File/directory prefix conflict: PR A adds file 'a/b' while PR B/C add 'a/b/c' and 'a/b/d'
            if p in dir_prefix_owner:
                for owner_pos in dir_prefix_owner[p]:
                    uf.union(owner_pos, pos)
            for anc in _path_ancestor_prefixes(p):
                if anc in path_owner:
                    uf.union(path_owner[anc], pos)
                dir_prefix_owner.setdefault(anc, []).append(pos)

        for ck in fp.coupling_keys:
            if ck in key_owner:
                uf.union(key_owner[ck], pos)
            else:
                key_owner[ck] = pos

    components: Dict[int, List[int]] = {}
    for pos, fp in enumerate(footprints):
        root = uf.find(pos)
        components.setdefault(root, []).append(fp.unit_idx)
    comp_list = [sorted(idxs) for idxs in components.values()]

    if len(comp_list) <= 1:
        return [sorted(fp.unit_idx for fp in footprints)]

    barrier_root = uf.find(first_barrier_pos) if first_barrier_pos is not None else None
    bins: List[List[int]] = []
    if barrier_root is not None:
        bins.append(sorted(components[barrier_root]))
        non_barrier = [sorted(v) for k, v in components.items() if k != barrier_root]
        rem_slots = max(1, max_splits - 1)
    else:
        non_barrier = comp_list
        rem_slots = max_splits

    if non_barrier:
        # LPT bin packing by component size (ties broken deterministically by smallest unit_idx)
        non_barrier.sort(key=lambda c: (-len(c), c[0]))
        nb_bins: List[List[int]] = [[] for _ in range(min(rem_slots, len(non_barrier)))]
        for comp in non_barrier:
            lightest = min(nb_bins, key=lambda b: (len(b), b[0] if b else -1))
            lightest.extend(comp)
        for b in nb_bins:
            b.sort()
            bins.append(b)

    bins.sort(key=lambda b: b[0])
    # Sanity invariant: every unit_idx appears exactly once across bins
    assert sum(len(b) for b in bins) == len(idx_to_pos)
    return bins
