"""Staging isolation, shared bisect probe cache, and chunk verification helpers for promotion split.

Extracted from `release_train_promotion_split.py` to keep production modules under 1,000 lines,
degrade cyclomatic complexity, and share `SubsetProbeCache` / `run_bisect_probe` with
`pr_owner_gate.py` with zero behavioral change.
"""
from __future__ import annotations

import sys
import threading
sys.modules.setdefault("release_train_promotion_isolation", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_promotion_isolation", sys.modules[__name__])
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git, merge_tree_conflicts
from release_train_integration import replay_verified_commits
from release_train_evidence import _patch_id
from owner_rejection import (
    extract_owner_rejection_metadata,
    isolate_and_replay_remaining_prs,
    validate_rejection_decision,
)
from release_train_git_utils import (
    _restore_checkout_and_delete_staging,
    _rollback_staging_on_error,
    _run_git_cleanup,
)
from release_train_selection import bisect_batch
try:
    from scripts.ci._release_train_promotion_isolation_helpers import (
        BISECT_PARALLEL_CI_ENV, BISECT_PARALLEL_LANES_ENV, BISECT_STAGGER_SECONDS_ENV,
        append_cascade_skipped_failures, check_ff_convergence_conflicts, classify_owner_non_approval,
        invoke_verify_candidate_ci, record_replay_conflicts, resolve_active_cancel_event,
        resolve_bisect_cancel_drain_seconds, resolve_bisect_parallel_ci, resolve_bisect_parallel_lanes, resolve_bisect_stagger_seconds,
        run_pair_ci_probes,
    )
except ImportError:  # pragma: no cover
    from _release_train_promotion_isolation_helpers import (  # type: ignore[no-redef]
        BISECT_PARALLEL_CI_ENV, BISECT_PARALLEL_LANES_ENV, BISECT_STAGGER_SECONDS_ENV,
        append_cascade_skipped_failures, check_ff_convergence_conflicts, classify_owner_non_approval,
        invoke_verify_candidate_ci, record_replay_conflicts, resolve_active_cancel_event,
        resolve_bisect_cancel_drain_seconds, resolve_bisect_parallel_ci, resolve_bisect_parallel_lanes, resolve_bisect_stagger_seconds,
        run_pair_ci_probes,
    )


class CIQueueTimeoutError(RuntimeError):
    """Raised Fail-Closed when required CI checks remain queued/pending past timeout.

    Distinct from code/test failures so bisection never splits a healthy batch or
    multiplies GitHub Actions queue congestion during runner starvation.
    """


def _is_ci_queue_timeout(reasons: Sequence[str]) -> bool:
    cleaned = [str(r or "").strip() for r in (reasons or ()) if str(r or "").strip()]
    if not cleaned:
        return False
    return all(
        r.startswith("timeout after ") or r.lower().endswith(":cancelled")
        for r in cleaned
    )


def _is_empty_commit(repo_dir: str, sha: str) -> bool:
    """Return True only when a single-parent commit has the exact same tree as its parent."""
    parents = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha])
    if parents.returncode != 0:
        return False
    fields = parents.stdout.split()
    if len(fields) != 2:
        return False
    cur_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[0]}^{{tree}}"])
    par_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[1]}^{{tree}}"])
    return (
        cur_tree.returncode == 0
        and par_tree.returncode == 0
        and cur_tree.stdout.strip() == par_tree.stdout.strip()
    )


def _can_fast_forward_prefix(
    repo_dir: str,
    base_sha: str,
    commit_shas: Sequence[str],
) -> Optional[str]:
    """Return tip SHA if commit_shas is an exact contiguous first-parent prefix on base_sha."""
    if not commit_shas:
        return None
    normalized = [str(s or "").strip().lower() for s in commit_shas]
    if any(not _HEX40_RE.fullmatch(s) for s in normalized):
        return None
    tip_sha = normalized[-1]
    anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip_sha])
    if anc.returncode != 0:
        return None
    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip_sha}"])
    if rev.returncode != 0:
        return None
    actual = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
    return tip_sha if actual == normalized else None


def _is_active_guard_cancelled() -> bool:
    try:
        from scripts.ci.release_train_signal_guard import get_active_signal_guard
    except ImportError:  # pragma: no cover
        from release_train_signal_guard import get_active_signal_guard  # type: ignore[no-redef]
    guard = get_active_signal_guard()
    return guard is not None and guard.is_cancelled()


def _checkout_reset_staging(
    repo_dir: str,
    staging_branch: str,
    target_sha: str,
    *,
    allow_during_cleanup: bool = False,
) -> None:
    git_fn = _run_git_cleanup if allow_during_cleanup else _run_git
    if allow_during_cleanup:
        # Abort any interrupted cherry-pick before forced checkout so dirty/unmerged
        # indices left by SIGTERM cannot fail cleanup and mask RunCancelledError.
        git_fn(repo_dir, ["cherry-pick", "--abort"])
    checkout_args = (
        ["checkout", "-f", "-B", staging_branch, target_sha]
        if allow_during_cleanup
        else ["checkout", "-B", staging_branch, target_sha]
    )
    co = git_fn(repo_dir, checkout_args)
    if co.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot checkout {staging_branch} at {target_sha[:12]}: {co.stderr.strip()}"
        )
    rst = git_fn(repo_dir, ["reset", "--hard", target_sha])
    if rst.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot reset {staging_branch} to {target_sha[:12]}: {rst.stderr.strip()}"
        )


class SubsetProbeCache:
    """Tracks verified subset -> commit SHA mappings across bisection probes (thread-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._verified: Dict[Tuple[Any, ...], str] = {}

    def record(self, key: Tuple[Any, ...], sha: str) -> None:
        with self._lock:
            self._verified[key] = sha

    def get(self, key: Tuple[Any, ...]) -> Optional[str]:
        with self._lock:
            return self._verified.get(key)

    def __getitem__(self, key: Tuple[Any, ...]) -> str:
        with self._lock:
            return self._verified[key]

    def __contains__(self, key: Tuple[Any, ...]) -> bool:
        with self._lock:
            return key in self._verified


def run_bisect_probe(
    items: Sequence[Any],
    *,
    probe_subset: Callable[[Sequence[Any]], Tuple[bool, List[str], Optional[str]]],
    subset_key: Callable[[Sequence[Any]], Tuple[Any, ...]],
    bisect_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]] = bisect_batch,
    cache: Optional[SubsetProbeCache] = None,
    probe_pair: Optional[
        Callable[
            [Sequence[Any], Sequence[Any]],
            Tuple[Tuple[bool, List[str], Optional[str]], Tuple[bool, List[str], Optional[str]]],
        ]
    ] = None,
) -> Tuple[List[Any], List[Tuple[Any, List[str]]], SubsetProbeCache]:
    """Run bisect_fn over items with unified thread-safe subset-result caching."""
    probe_cache = cache if cache is not None else SubsetProbeCache()

    def _test_subset(subset: Sequence[Any]) -> Tuple[bool, List[str]]:
        ok, reasons, verified_sha = probe_subset(subset)
        if ok and verified_sha:
            probe_cache.record(subset_key(subset), verified_sha)
        return bool(ok), list(reasons or [])

    if probe_pair is None:
        ok_items, bad_items = bisect_fn(items, _test_subset)
        return ok_items, bad_items, probe_cache

    def _test_pair(
        left: Sequence[Any], right: Sequence[Any],
    ) -> Tuple[Tuple[bool, List[str]], Tuple[bool, List[str]]]:
        (l_ok, l_reasons, l_sha), (r_ok, r_reasons, r_sha) = probe_pair(left, right)
        if l_ok and l_sha:
            probe_cache.record(subset_key(left), l_sha)
        if r_ok and r_sha:
            probe_cache.record(subset_key(right), r_sha)
        return (bool(l_ok), list(l_reasons or [])), (bool(r_ok), list(r_reasons or []))

    ok_items, bad_items = bisect_fn(items, _test_subset, test_pair=_test_pair)
    return ok_items, bad_items, probe_cache


def _validate_and_snapshot_staging_state(
    repo_dir: str,
    base_sha: str,
    staging_branch: str,
) -> Tuple[str, str, str, str]:
    """Validate base_sha and staging branch absence; snapshot original checkout state."""
    clean_base = _require_hex40(base_sha, "base_sha")
    branch_ref = f"refs/heads/{staging_branch}"
    existing_branch = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if existing_branch.returncode == 0:
        raise RuntimeError(f"Fail-Closed: temporary staging branch already exists: {staging_branch}")
    if existing_branch.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    original_branch = _run_git(repo_dir, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    original_ref = original_branch.stdout.strip() if original_branch.returncode == 0 else ""
    original_sha_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if original_sha_proc.returncode != 0:
        raise RuntimeError("Fail-Closed: cannot preserve original checkout before staging")
    return clean_base, branch_ref, original_ref, original_sha_proc.stdout.strip()


def _filter_playable_candidate_commits(
    repo_dir: str,
    cand: Any,
    shas: List[str],
    skip_pids: Set[str],
    patch_id_fn: Callable[[str, str], Optional[str]],
) -> List[str]:
    """Filter already-promoted and empty commits for open PR candidates."""
    if not cand.is_open_pr:
        return shas
    filtered: List[str] = []
    for csha in shas:
        pid = patch_id_fn(csha, repo_dir)
        if pid is not None and pid in skip_pids:
            continue
        if pid is None and _is_empty_commit(repo_dir, csha):
            continue
        filtered.append(csha)
    return filtered


def _resolve_playable_atomic_units(
    candidates: Sequence[Any],
    *,
    repo_dir: str,
    clean_base: str,
    exclude_refs: Sequence[str],
    promoted_patch_ids: Optional[Set[str]],
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
    patch_id_fn: Callable[[str, str], Optional[str]] = _patch_id,
) -> Tuple[List[Tuple[Any, ...]], Dict[Tuple[int, str], List[str]], List[Any]]:
    """Resolve playable commit SHAs per candidate."""
    candidate_commits: Dict[Tuple[int, str], List[str]] = {}
    atomic_units: List[Tuple[Any, ...]] = []
    ejected: List[Any] = []
    skip_pids = set(promoted_patch_ids or ())

    for cand in candidates:
        shas, err = resolve_candidate_commits_fn(
            repo_dir, cand, clean_base, exclude_refs=exclude_refs
        )
        if err is not None:
            ejected.append(
                isolated_failure_cls(
                    pr_number=cand.pr_number, sha=cand.sha, stage="replay", reason=err
                )
            )
            continue
        shas = _filter_playable_candidate_commits(repo_dir, cand, shas, skip_pids, patch_id_fn)
        if not shas:
            continue
        candidate_commits[(cand.pr_number, cand.sha.lower())] = shas
        atomic_units.append((cand,))

    return atomic_units, candidate_commits, ejected


def _replay_subset_locally(
    subset: Sequence[Any],
    *,
    repo_dir: str,
    staging_branch: str,
    base_sha: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
    convergence_ref: Optional[str] = None,
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
    baseline_cache_max_entries: Optional[int] = None,
) -> Tuple[bool, List[str], Optional[str]]:
    """Replay or fast-forward a candidate subset locally onto base_sha without remote CI."""
    _checkout_reset_staging(repo_dir, staging_branch, base_sha)
    subset_shas = [
        csha
        for c in subset
        for csha in candidate_commits[(c.pr_number, c.sha.lower())]
    ]
    ff_tip = _can_fast_forward_prefix(repo_dir, base_sha, subset_shas)
    run_git_for_replay = lambda args: _run_git(repo_dir, args)

    if ff_tip is not None:
        _checkout_reset_staging(repo_dir, staging_branch, ff_tip)
        replay_bad = check_ff_convergence_conflicts(
            subset, convergence_ref, base_sha, ff_tip, run_git_for_replay, merge_tree_conflicts
        )
    else:
        payload = [
            {"commit": {"sha": csha}, "pr_number": c.pr_number}
            for c in subset
            for csha in candidate_commits[(c.pr_number, c.sha.lower())]
        ]
        _replayed, replay_bad = replay_verified_commits(
            payload, run_git_for_replay, convergence_ref=convergence_ref,
            baseline_cache=baseline_cache,
            baseline_cache_max_entries=baseline_cache_max_entries,
        )

    if replay_bad:
        reasons = record_replay_conflicts(replay_bad, conflict_shas, conflict_prs)
        _checkout_reset_staging(repo_dir, staging_branch, base_sha)
        return False, reasons, None

    head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if head_proc.returncode != 0:
        _checkout_reset_staging(repo_dir, staging_branch, base_sha)
        raise RuntimeError(f"Fail-Closed: cannot resolve staging HEAD: {head_proc.stderr.strip()}")
    return True, [], _require_hex40(head_proc.stdout, "staging HEAD")


def _probe_promotion_subset(
    subset: Sequence[Any],
    *,
    repo_dir: str,
    staging_branch: str,
    chunk_base: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    verify_candidate_ci: Callable[[str, Sequence[Any]], Tuple[bool, List[str]]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
    convergence_ref: Optional[str] = None,
    lane_id: str = "",
    cancel_event: Optional[Any] = None,
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
    baseline_cache_max_entries: Optional[int] = None,
    stagger_seconds: float = 0.0,
) -> Tuple[bool, List[str], Optional[str]]:
    """Replay or fast-forward a candidate subset on staging_branch and run CI verification."""
    replay_ok, replay_reasons, cand_sha = _replay_subset_locally(
        subset,
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        base_sha=chunk_base,
        candidate_commits=candidate_commits,
        conflict_shas=conflict_shas,
        conflict_prs=conflict_prs,
        convergence_ref=convergence_ref,
        baseline_cache=baseline_cache,
        baseline_cache_max_entries=baseline_cache_max_entries,
    )
    if not replay_ok or not cand_sha:
        return False, replay_reasons, None

    ok, ci_reasons = invoke_verify_candidate_ci(
        verify_candidate_ci, cand_sha, subset,
        lane_id=lane_id, cancel_event=cancel_event, stagger_seconds=stagger_seconds,
    )
    if not ok and _is_ci_queue_timeout(ci_reasons or ()):
        raise CIQueueTimeoutError(
            f"Fail-Closed CI queue/pending timeout for {cand_sha[:12]} (skipping bisection): "
            + "; ".join(str(r) for r in (ci_reasons or ()))
        )
    return bool(ok), list(ci_reasons or []), (cand_sha if ok else None)


def _run_pair_ci_probes(
    left_spec: Tuple[str, Sequence[Any], Tuple[bool, List[str], Optional[str]]],
    right_spec: Tuple[str, Sequence[Any], Tuple[bool, List[str], Optional[str]]],
    *,
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    lane_sem: threading.Semaphore,
    stagger_seconds: float,
    outer_cancel: Optional[threading.Event] = None,
) -> Tuple[Tuple[bool, List[str], Optional[str]], Tuple[bool, List[str], Optional[str]]]:
    return run_pair_ci_probes(
        left_spec, right_spec,
        verify_candidate_ci=verify_candidate_ci, lane_sem=lane_sem,
        stagger_seconds=stagger_seconds, queue_timeout_check_fn=_is_ci_queue_timeout,
        queue_timeout_exc_cls=CIQueueTimeoutError, outer_cancel=outer_cancel,
    )


def _prescreen_chunk_replay_conflicts(
    *,
    chunk_units: Sequence[Tuple[Any, ...]],
    chunk_base: str,
    repo_dir: str,
    staging_branch: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    orig_order: Dict[Tuple[int, str], int],
    total_candidates: int,
    conflict_shas: Set[str],
    conflict_prs: Set[int],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
    baseline_cache_max_entries: Optional[int] = None,
) -> Tuple[List[Tuple[Any, ...]], List[Any]]:
    """Locally isolate replay/convergence conflicts before triggering remote CI bisection.

    Fast path: probe the full chunk into throwaway conflict sets so surviving PRs are never
    tainted by a chunk-level failure. Only units that fail sequential single-unit replay are
    recorded into shared conflict_prs/conflict_shas and ejected locally (0 remote CI calls).
    """
    if len(chunk_units) <= 1:
        return list(chunk_units), []

    def _flatten(units: Sequence[Tuple[Any, ...]]) -> List[Any]:
        return sorted(
            (c for unit in units for c in unit),
            key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), total_candidates),
        )

    probe_shas: Set[str] = set()
    probe_prs: Set[int] = set()
    full_ok, _full_reasons, _full_sha = _replay_subset_locally(
        _flatten(chunk_units),
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        base_sha=chunk_base,
        candidate_commits=candidate_commits,
        conflict_shas=probe_shas,
        conflict_prs=probe_prs,
        convergence_ref=convergence_ref,
        baseline_cache=baseline_cache,
        baseline_cache_max_entries=baseline_cache_max_entries,
    )
    if full_ok:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return list(chunk_units), []

    surviving_units: List[Tuple[Any, ...]] = []
    pre_ejected: List[Any] = []
    running_base = chunk_base
    for unit in chunk_units:
        ok, reasons, next_sha = _replay_subset_locally(
            _flatten([unit]),
            repo_dir=repo_dir,
            staging_branch=staging_branch,
            base_sha=running_base,
            candidate_commits=candidate_commits,
            conflict_shas=conflict_shas,
            conflict_prs=conflict_prs,
            convergence_ref=convergence_ref,
            baseline_cache=baseline_cache,
            baseline_cache_max_entries=baseline_cache_max_entries,
        )
        if ok and next_sha:
            surviving_units.append(unit)
            running_base = next_sha
        else:
            reason_text = "; ".join(reasons) or "replay verification failed"
            for bad_cand in unit:
                conflict_prs.add(bad_cand.pr_number)
                conflict_shas.add(bad_cand.sha.lower())
                pre_ejected.append(
                    isolated_failure_cls(
                        pr_number=bad_cand.pr_number,
                        sha=bad_cand.sha,
                        stage="replay",
                        reason=reason_text,
                    )
                )
    _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
    return surviving_units, pre_ejected


def _run_chunk_bisect_and_verify(
    *,
    chunk_units: Sequence[Tuple[Any, ...]],
    chunk_base: str,
    repo_dir: str,
    staging_branch: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    orig_order: Dict[Tuple[int, str], int],
    total_candidates: int,
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
) -> Tuple[str, List[Any], List[Any]]:
    """Bisect one chunk of atomic units and return (next_base, accepted_items, ejected_failures)."""
    conflict_shas: Set[str] = set()
    conflict_prs: Set[int] = set()
    try:
        from scripts.ci._release_train_attestation_helpers import resolve_cycle_memo_enabled, resolve_cycle_memo_max_entries
    except ImportError:  # pragma: no cover
        from _release_train_attestation_helpers import resolve_cycle_memo_enabled, resolve_cycle_memo_max_entries  # type: ignore[no-redef]
    memo_on = resolve_cycle_memo_enabled()
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = {} if memo_on else None
    baseline_cache_max_entries: Optional[int] = resolve_cycle_memo_max_entries() if memo_on else None

    def _flatten_units(unit_subset: Sequence[Tuple[Any, ...]]) -> List[Any]:
        return sorted(
            (c for unit in unit_subset for c in unit),
            key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), total_candidates),
        )

    def _probe_units(
        unit_subset: Sequence[Tuple[Any, ...]],
        *,
        lane_id: str = "",
        cancel_event: Optional[Any] = None,
    ) -> Tuple[bool, List[str], Optional[str]]:
        return _probe_promotion_subset(
            _flatten_units(unit_subset),
            repo_dir=repo_dir,
            staging_branch=staging_branch,
            chunk_base=chunk_base,
            candidate_commits=candidate_commits,
            verify_candidate_ci=verify_candidate_ci,
            conflict_shas=conflict_shas,
            conflict_prs=conflict_prs,
            convergence_ref=convergence_ref,
            lane_id=lane_id,
            cancel_event=cancel_event,
            baseline_cache=baseline_cache,
            baseline_cache_max_entries=baseline_cache_max_entries,
        )

    prescreened_units, pre_ejected = _prescreen_chunk_replay_conflicts(
        chunk_units=chunk_units,
        chunk_base=chunk_base,
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        candidate_commits=candidate_commits,
        orig_order=orig_order,
        total_candidates=total_candidates,
        conflict_shas=conflict_shas,
        conflict_prs=conflict_prs,
        isolated_failure_cls=isolated_failure_cls,
        convergence_ref=convergence_ref,
        baseline_cache=baseline_cache,
        baseline_cache_max_entries=baseline_cache_max_entries,
    )
    if not prescreened_units:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return chunk_base, [], pre_ejected

    parallel_ci = resolve_bisect_parallel_ci()
    probe_pair_fn = None
    if parallel_ci and (parallel_lanes := resolve_bisect_parallel_lanes()) >= 2:
        stagger_seconds = resolve_bisect_stagger_seconds()
        lane_sem = threading.Semaphore(parallel_lanes)

        def _probe_unit_pair(
            left_units: Sequence[Tuple[Any, ...]], right_units: Sequence[Tuple[Any, ...]],
        ) -> Tuple[Tuple[bool, List[str], Optional[str]], Tuple[bool, List[str], Optional[str]]]:
            lf, rf = _flatten_units(left_units), _flatten_units(right_units)
            rkw = dict(repo_dir=repo_dir, staging_branch=staging_branch, base_sha=chunk_base, candidate_commits=candidate_commits, conflict_shas=conflict_shas, conflict_prs=conflict_prs, convergence_ref=convergence_ref, baseline_cache=baseline_cache, baseline_cache_max_entries=baseline_cache_max_entries)
            active_exc = False
            try:
                lr, rr = _replay_subset_locally(lf, **rkw), _replay_subset_locally(rf, **rkw)
            except BaseException:
                active_exc = True
                raise
            finally:
                try:
                    _checkout_reset_staging(repo_dir, staging_branch, chunk_base, allow_during_cleanup=True)
                except BaseException as reset_exc:
                    if active_exc or _is_active_guard_cancelled():
                        print(
                            f"[release-train] WARNING: staging reset failed during cleanup: {type(reset_exc).__name__}: {reset_exc}",
                            file=sys.stderr,
                        )
                    else:
                        raise
            return _run_pair_ci_probes(("bisect-L", lf, lr), ("bisect-R", rf, rr), verify_candidate_ci=verify_candidate_ci, lane_sem=lane_sem, stagger_seconds=stagger_seconds)

        probe_pair_fn = _probe_unit_pair

    ok_units, bad_units, probe_cache = run_bisect_probe(
        prescreened_units,
        probe_subset=_probe_units,
        subset_key=lambda unit_subset: tuple(c.sha.lower() for c in _flatten_units(unit_subset)),
        probe_pair=probe_pair_fn,
    )
    ok_items = _flatten_units(ok_units)
    ejected: List[Any] = list(pre_ejected)
    for bad_unit, reasons in bad_units:
        for bad_cand in bad_unit:
            stage = (
                "replay"
                if (bad_cand.pr_number in conflict_prs or bad_cand.sha.lower() in conflict_shas)
                else "ci"
            )
            ejected.append(
                isolated_failure_cls(
                    pr_number=bad_cand.pr_number,
                    sha=bad_cand.sha,
                    stage=stage,
                    reason="; ".join(reasons) or f"{stage} verification failed",
                )
            )

    if not ok_items:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return chunk_base, [], ejected

    subset_key = tuple(c.sha.lower() for c in ok_items)
    cached_sha = probe_cache.get(subset_key)
    if cached_sha:
        _checkout_reset_staging(repo_dir, staging_branch, cached_sha)
        return cached_sha, ok_items, ejected

    # Deterministic fallback verification when bisect combined without cache hit
    comb_ok, comb_reasons, comb_sha = _probe_promotion_subset(
        ok_items,
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        chunk_base=chunk_base,
        candidate_commits=candidate_commits,
        verify_candidate_ci=verify_candidate_ci,
        conflict_shas=conflict_shas,
        conflict_prs=conflict_prs,
        convergence_ref=convergence_ref,
        baseline_cache=baseline_cache,
        baseline_cache_max_entries=baseline_cache_max_entries,
    )
    if not comb_ok or not comb_sha:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        raise RuntimeError(
            "Fail-Closed: surviving bisected subset failed deterministic re-verification: "
            + ("; ".join(comb_reasons) or "unknown error")
        )
    return comb_sha, ok_items, ejected


def _record_owner_rejections(
    actionable_rejected: Sequence[int],
    approval_decision: Any,
    rejected_owners: Sequence[Any],
    accepted_candidates: Sequence[Any],
    target_sha: str,
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    all_ejected: List[Any],
    isolated_failure_cls: type,
) -> None:
    """Record structured metadata and IsolatedFailure entries for owner-rejected PRs."""
    round_meta = extract_owner_rejection_metadata(approval_decision)
    reason_text = str(getattr(approval_decision, "reason", "") or "Rejected by Owner release approval gate")
    for pr_num in actionable_rejected:
        if pr_num in round_meta:
            owner_rejection_metadata[pr_num] = round_meta[pr_num]
        else:
            owner_rejection_metadata.setdefault(
                pr_num,
                {
                    "owner_id": ",".join(str(o) for o in rejected_owners) or "UNKNOWN",
                    "session_id": "unknown",
                    "summary": reason_text,
                    "release_sha": target_sha,
                },
            )
        cand_obj = next((c for c in accepted_candidates if c.pr_number == pr_num), None)
        all_ejected.append(
            isolated_failure_cls(
                pr_number=pr_num,
                sha=cand_obj.sha if cand_obj is not None else target_sha,
                stage="owner_reject",
                reason=owner_rejection_metadata[pr_num].get("summary") or reason_text,
            )
        )


def _replay_after_owner_reject(
    accepted_candidates: Sequence[Any],
    *,
    actionable_rejected: Sequence[int],
    main_before: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    convergence_ref: Optional[str] = None,
    cascade_skipped_out: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[str, List[Any]]:
    """Rebuild staging head after removing owner-rejected PRs."""
    return isolate_and_replay_remaining_prs(
        accepted_candidates,
        rejected_prs=actionable_rejected,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        resolve_candidate_commits=resolve_candidate_commits_fn,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        convergence_ref=convergence_ref,
        cascade_skipped_out=cascade_skipped_out,
    )


def _run_owner_approval_isolation_loop(
    gh: Any,
    *,
    repo_dir: str,
    main_before: str,
    today_branch: str,
    staging_branch: str,
    target_sha: str,
    accepted_candidates: List[Any],
    skipped_idempotent: Sequence[Any],
    all_ejected: List[Any],
    diagnostics: List[str],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    verify_candidate_ci: Callable[[str, Sequence[Any]], Tuple[bool, List[str]]],
    owner_approval_callback: Callable[..., Tuple[str, Any, Sequence[int]]],
    sync_staging_ref: Optional[Callable[[str], Any]],
    partial_batch: bool,
    isolated_integrated: bool,
    max_owner_reject_rounds: int,
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    invoke_owner_approval_fn: Callable[..., Tuple[str, Any, Sequence[int]]],
    guard_main_unchanged_fn: Callable[..., None],
    unpromoted_result_fn: Callable[..., Any],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
) -> Tuple[Optional[Any], str, List[Any], List[int], Dict[int, Dict[str, str]], bool]:
    """Run Owner A-I approval rounds with PR-level REJECT isolation and CI/drift verification."""
    accepted_prs = [c.pr_number for c in accepted_candidates]
    max_rounds = max(1, int(max_owner_reject_rounds))
    owner_rejection_metadata: Dict[int, Dict[str, str]] = {}
    owner_isolated_any = False

    for review_round in range(1, max_rounds + 1):
        if sync_staging_ref is not None:
            sync_staging_ref(target_sha)
        effective_partial_batch = bool(partial_batch) or isolated_integrated or owner_isolated_any
        approved_sha, approval_decision, approved_prs = invoke_owner_approval_fn(
            owner_approval_callback, target_sha, accepted_prs, staging_branch,
            partial_batch=effective_partial_batch,
        )
        if approved_sha != target_sha:
            raise RuntimeError(
                f"Fail-Closed: Owner approval SHA mismatch (approved={str(approved_sha)[:12]}, target={target_sha[:12]})"
            )
        if getattr(approval_decision, "approved", None) is True:
            if list(approved_prs) != accepted_prs:
                raise RuntimeError("Fail-Closed: Owner approval PR set does not exactly match prepared accepted PRs")
            return None, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        early, actionable_rejected, rejected_owners = classify_owner_non_approval(
            approval_decision, accepted_prs,
            main_before=main_before, today_branch=today_branch,
            skipped_idempotent=skipped_idempotent, all_ejected=all_ejected,
            diagnostics=diagnostics, owner_rejection_metadata=owner_rejection_metadata,
            unpromoted_result_fn=unpromoted_result_fn, validate_rejection_fn=validate_rejection_decision,
        )
        if early is not None:
            return early, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        _record_owner_rejections(
            actionable_rejected, approval_decision, rejected_owners, accepted_candidates,
            target_sha, owner_rejection_metadata, all_ejected, isolated_failure_cls,
        )
        owner_isolated_any = True
        diagnostics.append(
            f"owner_reject_round_{review_round}=" + ",".join(f"#{n}" for n in actionable_rejected)
        )
        if review_round >= max_rounds:
            raise RuntimeError(
                f"Fail-Closed: exceeded max_owner_reject_rounds ({max_rounds}) during Owner PR-level REJECT isolation"
            )

        cascade_skipped: List[Dict[str, Any]] = []
        target_sha, accepted_candidates = _replay_after_owner_reject(
            accepted_candidates, actionable_rejected=actionable_rejected,
            main_before=main_before, staging_branch=staging_branch, repo_dir=repo_dir,
            resolve_candidate_commits_fn=resolve_candidate_commits_fn,
            exclude_refs=exclude_refs, promoted_patch_ids=promoted_patch_ids,
            convergence_ref=convergence_ref, cascade_skipped_out=cascade_skipped,
        )
        append_cascade_skipped_failures(
            cascade_skipped, target_sha, review_round, all_ejected, diagnostics, isolated_failure_cls
        )
        accepted_prs = [c.pr_number for c in accepted_candidates]
        if not accepted_candidates or target_sha == main_before:
            early = unpromoted_result_fn(
                main_before=main_before, today_branch=today_branch,
                skipped_idempotent=skipped_idempotent, all_ejected=all_ejected,
                diagnostics=[*diagnostics, "owner_reject_all_isolated"],
                owner_rejection_metadata=owner_rejection_metadata,
            )
            return early, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        ci_ok, ci_reasons = verify_candidate_ci(target_sha, accepted_candidates)
        if not ci_ok:
            raise RuntimeError(
                "Fail-Closed: isolated replay target failed Required CI before Owner re-review: "
                + ("; ".join(ci_reasons) or "unknown CI failure")
            )
        guard_main_unchanged_fn(
            gh, repo_dir, main_before,
            "Baseline drift during Owner REJECT isolation",
            "aborted Fail-Closed without modifying official branches",
        )

    return None, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any
