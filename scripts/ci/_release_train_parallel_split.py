"""Speculative batching, persistent EWMA/AIMD telemetry, and parallel disjoint worktree runner.

Keeps `release_train_promotion_split.py` and `release_train_promotion_isolation.py`
well under the 1,000-line ceiling while enforcing:
- Zero nested parallel bisect (global BoundedSemaphore caps total in-flight CI probes).
- Mandatory final combined-head CI when >= 2 disjoint lanes succeed.
- Lane-level fast-stop degradation on cross-split semantic conflict (locks largest green
  lane L_max as baseline, tests remaining lanes incrementally <= k-1 probes, defers
  conflicting lanes without permanently ejecting healthy PRs).
"""
from __future__ import annotations

import concurrent.futures
import json
import math
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

sys.modules.setdefault("_release_train_parallel_split", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_parallel_split", sys.modules[__name__])

try:
    from scripts.ci.gh_transient_retry import RateLimitExceededError
    from scripts.ci.release_train_disjoint_planner import extract_unit_footprint, plan_disjoint_splits
    from scripts.ci.release_train_git_utils import _HEX40_RE, _require_hex40, _run_git
    from scripts.ci.release_train_signal_guard import RunCancelledError, get_active_signal_guard
    from scripts.ci.release_train_split_config import SplitExecutionConfig
    from scripts.ci.release_train_worktree_pool import WorktreePool
except ImportError:  # pragma: no cover
    from gh_transient_retry import RateLimitExceededError  # type: ignore[no-redef]
    from release_train_disjoint_planner import extract_unit_footprint, plan_disjoint_splits  # type: ignore[no-redef]
    from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git  # type: ignore[no-redef]
    from release_train_signal_guard import RunCancelledError, get_active_signal_guard  # type: ignore[no-redef]
    from release_train_split_config import SplitExecutionConfig  # type: ignore[no-redef]
    from release_train_worktree_pool import WorktreePool  # type: ignore[no-redef]

_TELEMETRY_FILENAME = "batch_telemetry.json"
_EWMA_ALPHA = 0.3


@dataclass
class BatchTelemetry:
    """Persistent cross-cycle EWMA failure rate & AIMD cooldown state."""

    ewma_fail_rate: float = 0.02
    cooldown_cycles: int = 0
    clean_streak: int = 0
    max_lanes_cap: int = 4

    def recommended_window_and_lanes(self, cfg: SplitExecutionConfig) -> Tuple[int, int]:
        max_b = cfg.promotion_batch_size
        min_b = cfg.speculative_min_batch_size
        max_w = min(cfg.max_parallel_splits, cfg.max_concurrent_ci_probes, max(1, self.max_lanes_cap))
        if self.cooldown_cycles > 0:
            return max(min_b, min(max_b, max_b // 2)), 1
        p = max(0.0, min(0.99, float(self.ewma_fail_rate)))
        if p <= 0.03:
            return max_b, max_w
        if p <= 0.08:
            b_star = max(min_b, min(max_b, int(math.floor(math.log(0.5) / math.log(1.0 - p)))))
            return b_star, min(2, max_w)
        return min_b, 1

    def record_outcome(
        self,
        *,
        total_units: int,
        failed_units: int,
        hit_throttle_or_timeout: bool,
        cfg: SplitExecutionConfig,
    ) -> None:
        if hit_throttle_or_timeout:
            self.cooldown_cycles = max(self.cooldown_cycles, 2)
            self.clean_streak = 0
            self.max_lanes_cap = 1
            return
        if total_units > 0:
            obs = max(0.0, min(1.0, float(failed_units) / float(total_units)))
            self.ewma_fail_rate = (1.0 - _EWMA_ALPHA) * self.ewma_fail_rate + _EWMA_ALPHA * obs
        if failed_units == 0 and total_units > 0:
            if self.cooldown_cycles > 0:
                self.cooldown_cycles -= 1
            self.clean_streak += 1
            if self.cooldown_cycles == 0 and self.clean_streak >= 2:
                self.max_lanes_cap = min(cfg.max_parallel_splits, self.max_lanes_cap + 1)
        else:
            self.clean_streak = 0


def load_batch_telemetry(path: Optional[Path], cfg: SplitExecutionConfig) -> BatchTelemetry:
    if path is None or not path.is_file():
        return BatchTelemetry(max_lanes_cap=cfg.max_parallel_splits)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return BatchTelemetry(max_lanes_cap=cfg.max_parallel_splits)
        ewma = float(raw.get("ewma_fail_rate", 0.02))
        if not math.isfinite(ewma):
            ewma = 0.02
        return BatchTelemetry(
            ewma_fail_rate=max(0.0, min(0.99, ewma)),
            cooldown_cycles=max(0, int(raw.get("cooldown_cycles", 0))),
            clean_streak=max(0, int(raw.get("clean_streak", 0))),
            max_lanes_cap=max(1, min(cfg.max_parallel_splits, int(raw.get("max_lanes_cap", cfg.max_parallel_splits)))),
        )
    except Exception:
        return BatchTelemetry(max_lanes_cap=cfg.max_parallel_splits)


def save_batch_telemetry(path: Optional[Path], telemetry: BatchTelemetry) -> None:
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".telemetry_", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "ewma_fail_rate": round(telemetry.ewma_fail_rate, 6),
                        "cooldown_cycles": telemetry.cooldown_cycles,
                        "clean_streak": telemetry.clean_streak,
                        "max_lanes_cap": telemetry.max_lanes_cap,
                    },
                    fh,
                    sort_keys=True,
                )
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except OSError:
        pass


@dataclass
class SpeculativeState:
    """In-cycle adaptive speculative batching state machine."""

    current_window: int
    min_window: int
    max_window: int
    shrink_factor: float
    mode: str  # "auto" | "speculative_first" | "parallel_first" | "serial_legacy"
    consecutive_failures: int = 0

    def should_speculate_full_chunk(self, chunk_len: int) -> bool:
        if chunk_len <= 1 or self.mode == "serial_legacy":
            return False
        if self.mode == "parallel_first":
            return False
        if self.mode == "speculative_first":
            return True
        return self.consecutive_failures < 2

    def on_speculative_green(self) -> None:
        self.consecutive_failures = 0
        grown = int(math.ceil(self.current_window / self.shrink_factor))
        self.current_window = min(self.max_window, max(self.current_window, grown))

    def on_speculative_red(self) -> None:
        self.consecutive_failures += 1
        shrunk = int(math.floor(self.current_window * self.shrink_factor))
        self.current_window = max(self.min_window, shrunk)

    def on_parallel_all_clean(self) -> None:
        self.consecutive_failures = 0


def _emit_split_log(tag: str, payload: Dict[str, Any]) -> None:
    print(f"[release-train] {tag}={json.dumps(payload, sort_keys=True, ensure_ascii=False)}", file=sys.stderr, flush=True)


def _replay_subset_in_detached_worktree(
    subset: Sequence[Any],
    *,
    wt_dir: str,
    base_sha: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
    convergence_ref: Optional[str],
    can_ff_fn: Callable[[str, str, Sequence[str]], Optional[str]],
    check_ff_conv_fn: Callable[..., List[Dict[str, Any]]],
    replay_verified_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    record_conflicts_fn: Callable[[Sequence[Dict[str, Any]], Set[str], Set[int]], List[str]],
    merge_tree_fn: Callable[..., Tuple[Optional[bool], List[str]]],
) -> Tuple[bool, List[str], Optional[str]]:
    """Replay or fast-forward `subset` inside an isolated detached worktree (zero branch refs)."""
    rst = _run_git(wt_dir, ["reset", "--hard", base_sha])
    if rst.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot reset detached worktree to {base_sha[:12]}: {rst.stderr.strip()}")
    subset_shas = [csha for c in subset for csha in candidate_commits[(c.pr_number, c.sha.lower())]]
    ff_tip = can_ff_fn(wt_dir, base_sha, subset_shas)
    run_git_wt = lambda args: _run_git(wt_dir, args)
    if ff_tip is not None:
        rst2 = _run_git(wt_dir, ["reset", "--hard", ff_tip])
        if rst2.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot fast-forward worktree to {ff_tip[:12]}: {rst2.stderr.strip()}")
        replay_bad = check_ff_conv_fn(subset, convergence_ref, base_sha, ff_tip, run_git_wt, merge_tree_fn)
    else:
        payload = [
            {"commit": {"sha": csha}, "pr_number": c.pr_number}
            for c in subset
            for csha in candidate_commits[(c.pr_number, c.sha.lower())]
        ]
        _replayed, replay_bad = replay_verified_fn(payload, run_git_wt, convergence_ref=convergence_ref)
    if replay_bad:
        reasons = record_conflicts_fn(replay_bad, conflict_shas, conflict_prs)
        _run_git(wt_dir, ["reset", "--hard", base_sha])
        return False, reasons, None
    head_proc = _run_git(wt_dir, ["rev-parse", "HEAD"])
    if head_proc.returncode != 0:
        _run_git(wt_dir, ["reset", "--hard", base_sha])
        raise RuntimeError(f"Fail-Closed: cannot resolve detached worktree HEAD: {head_proc.stderr.strip()}")
    return True, [], _require_hex40(head_proc.stdout, "worktree HEAD")


@dataclass
class _LaneOutcome:
    lane_idx: int
    accepted: List[Any] = field(default_factory=list)
    ejected: List[Any] = field(default_factory=list)
    verified_sha: Optional[str] = None
    worktree_cleaned: bool = True
    fatal_exc: Optional[BaseException] = None


def run_parallel_disjoint_splits(
    *,
    prescreened_units: Sequence[Tuple[Any, ...]],
    chunk_base: str,
    repo_dir: str,
    staging_branch: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    orig_order: Dict[Tuple[int, str], int],
    total_candidates: int,
    verify_candidate_ci: Callable[..., Tuple[bool, List[str]]],
    isolated_failure_cls: type,
    convergence_ref: Optional[str],
    split_config: SplitExecutionConfig,
    worktree_pool: WorktreePool,
    max_lanes: int,
    prescreen_ejected_count: int,
    helpers: Dict[str, Any],
) -> Tuple[str, List[Any], List[Any]]:
    """Run disjoint-path lanes in isolated detached worktrees, then verify linear combined head."""
    t_start = time.monotonic()
    flatten_fn = helpers["flatten_units"]
    ci_timeout_cls = helpers["ci_timeout_cls"]
    is_ci_timeout_fn = helpers["is_ci_timeout"]
    run_bisect_probe_fn = helpers["run_bisect_probe"]
    replay_subset_main_fn = helpers["replay_subset_locally"]
    checkout_reset_fn = helpers["checkout_reset_staging"]

    footprints = [
        extract_unit_footprint(
            idx,
            unit,
            repo_dir=repo_dir,
            candidate_commits=candidate_commits,
            barrier_globs=split_config.all_barrier_globs,
            max_paths_per_pr=split_config.max_paths_per_pr,
        )
        for idx, unit in enumerate(prescreened_units)
    ]
    eff_max_lanes = max(1, min(max_lanes, split_config.max_parallel_splits, split_config.max_concurrent_ci_probes))
    lanes = plan_disjoint_splits(footprints, max_splits=eff_max_lanes)
    barrier_count = sum(1 for fp in footprints if fp.is_barrier)

    _emit_split_log("split_plan", {
        "mode": split_config.speculative_mode,
        "batch_size": split_config.promotion_batch_size,
        "parallel_workers": min(eff_max_lanes, len(lanes)),
        "prescreen_ejected": prescreen_ejected_count,
        "splits": len(lanes),
        "barrier_units": barrier_count,
    })

    guard = get_active_signal_guard()
    cancel_event = guard.cancel_event if guard is not None else threading.Event()
    ci_sem = threading.BoundedSemaphore(split_config.max_concurrent_ci_probes)
    conflict_lock = threading.Lock()
    shared_conflict_shas: Set[str] = set()
    shared_conflict_prs: Set[int] = set()

    def _call_ci(
        sha: str,
        subset: Sequence[Any],
        *,
        lane_id: str,
        stagger: float = 0.0,
        is_final: bool = False,
    ) -> Tuple[bool, List[str]]:
        if cancel_event.is_set() or (guard is not None and guard.is_cancelled()):
            raise RunCancelledError(f"cancelled before CI probe for {lane_id}")
        with ci_sem:
            if cancel_event.is_set() or (guard is not None and guard.is_cancelled()):
                raise RunCancelledError(f"cancelled while waiting for CI semaphore in {lane_id}")
            try:
                ok, reasons = verify_candidate_ci(
                    sha, subset,
                    lane_id=lane_id, cancel_event=cancel_event,
                    stagger_seconds=stagger, is_final_combined=is_final,
                )
            except TypeError:
                ok, reasons = verify_candidate_ci(sha, subset)
            if not ok and is_ci_timeout_fn(reasons or ()):
                cancel_event.set()
                raise ci_timeout_cls(
                    f"Fail-Closed CI queue/pending timeout for {sha[:12]} (skipping bisection): "
                    + "; ".join(str(r) for r in (reasons or ()))
                )
            return bool(ok), list(reasons or [])

    def _execute_lane(lane_idx: int, unit_indices: List[int]) -> _LaneOutcome:
        outcome = _LaneOutcome(lane_idx=lane_idx)
        lane_id = f"split-{lane_idx}"
        lane_units = [prescreened_units[i] for i in unit_indices]
        stagger = lane_idx * split_config.ci_poll_stagger_seconds
        lane_conflict_shas: Set[str] = set()
        lane_conflict_prs: Set[int] = set()
        lease = None
        try:
            lease = worktree_pool.acquire_worktree(lane_id, chunk_base)
            first_probe = [True]

            def _probe_lane(unit_subset: Sequence[Tuple[Any, ...]]) -> Tuple[bool, List[str], Optional[str]]:
                flat = flatten_fn(unit_subset)
                r_ok, r_reasons, cand_sha = _replay_subset_in_detached_worktree(
                    flat,
                    wt_dir=str(lease.path),
                    base_sha=chunk_base,
                    candidate_commits=candidate_commits,
                    conflict_shas=lane_conflict_shas,
                    conflict_prs=lane_conflict_prs,
                    convergence_ref=convergence_ref,
                    can_ff_fn=helpers["can_ff"],
                    check_ff_conv_fn=helpers["check_ff_conv"],
                    replay_verified_fn=helpers["replay_verified"],
                    record_conflicts_fn=helpers["record_conflicts"],
                    merge_tree_fn=helpers["merge_tree"],
                )
                if not r_ok or not cand_sha:
                    return False, r_reasons, None
                delay = stagger if first_probe[0] else 0.0
                first_probe[0] = False
                ci_ok, ci_reasons = _call_ci(cand_sha, flat, lane_id=lane_id, stagger=delay, is_final=False)
                return ci_ok, ci_reasons, (cand_sha if ci_ok else None)

            # Strict invariant: NO nested parallel bisect inside a failed lane (bisect_batch is serial).
            ok_units, bad_units, probe_cache = run_bisect_probe_fn(
                lane_units,
                probe_subset=_probe_lane,
                subset_key=lambda us: tuple(c.sha.lower() for c in flatten_fn(us)),
            )
            with conflict_lock:
                shared_conflict_shas.update(lane_conflict_shas)
                shared_conflict_prs.update(lane_conflict_prs)

            ok_items = flatten_fn(ok_units)
            for bad_unit, reasons in bad_units:
                for bad_cand in bad_unit:
                    stage = (
                        "replay"
                        if (bad_cand.pr_number in lane_conflict_prs or bad_cand.sha.lower() in lane_conflict_shas)
                        else "ci"
                    )
                    outcome.ejected.append(
                        isolated_failure_cls(
                            pr_number=bad_cand.pr_number,
                            sha=bad_cand.sha,
                            stage=stage,
                            reason="; ".join(reasons) or f"{stage} verification failed",
                        )
                    )
            outcome.accepted = ok_items
            if ok_items:
                outcome.verified_sha = probe_cache.get(tuple(c.sha.lower() for c in ok_items))
        except BaseException as exc:
            if isinstance(exc, (ci_timeout_cls, RateLimitExceededError, RunCancelledError)):
                cancel_event.set()
            outcome.fatal_exc = exc
        finally:
            if lease is not None:
                outcome.worktree_cleaned = worktree_pool.release_worktree(lease)
            _emit_split_log("parallel_split_result", {
                "split_id": lane_idx,
                "units": len(lane_units),
                "accepted": len(outcome.accepted),
                "ejected": len(outcome.ejected),
                "ci_ok": bool(outcome.accepted) and outcome.fatal_exc is None,
                "worktree_cleaned": outcome.worktree_cleaned,
            })
        return outcome

    outcomes: List[_LaneOutcome] = []
    if len(lanes) == 1:
        outcomes.append(_execute_lane(0, lanes[0]))
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(lanes)) as ex:
            futs = [ex.submit(_execute_lane, idx, lane) for idx, lane in enumerate(lanes)]
            for fut in futs:
                outcomes.append(fut.result())

    outcomes.sort(key=lambda o: o.lane_idx)
    fatal_excs = [o.fatal_exc for o in outcomes if o.fatal_exc is not None]
    if fatal_excs:
        # Prioritize root-cause circuit-breaker / non-cancellation exceptions over secondary RunCancelledError
        # raised by sibling lanes woken up by cancel_event.set().
        for exc in fatal_excs:
            if isinstance(exc, (ci_timeout_cls, RateLimitExceededError)):
                raise exc
        for exc in fatal_excs:
            if not isinstance(exc, RunCancelledError):
                raise exc
        raise fatal_excs[0]

    all_ejected: List[Any] = [f for o in outcomes for f in o.ejected]
    green_lanes = [o for o in outcomes if o.accepted]
    if not green_lanes:
        checkout_reset_fn(repo_dir, staging_branch, chunk_base)
        return chunk_base, [], all_ejected

    if len(green_lanes) == 1 and green_lanes[0].verified_sha:
        sole = green_lanes[0]
        checkout_reset_fn(repo_dir, staging_branch, sole.verified_sha)
        _emit_split_log("combined_verify", {
            "combined_ok": True,
            "accepted_count": len(sole.accepted),
            "deferred_lanes": 0,
            "worktree_cleaned": True,
            "elapsed_s": round(time.monotonic() - t_start, 2),
        })
        return sole.verified_sha, sole.accepted, all_ejected

    # Combine all green lanes in strict orig_order and run mandatory final CI verification
    all_accepted = sorted(
        (c for o in green_lanes for c in o.accepted),
        key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), total_candidates),
    )
    comb_r_ok, _comb_r_reasons, comb_sha = replay_subset_main_fn(
        all_accepted,
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        base_sha=chunk_base,
        candidate_commits=candidate_commits,
        conflict_shas=shared_conflict_shas,
        conflict_prs=shared_conflict_prs,
        convergence_ref=convergence_ref,
    )
    if comb_r_ok and comb_sha:
        comb_ci_ok, _comb_ci_reasons = _call_ci(comb_sha, all_accepted, lane_id="combined", is_final=True)
        if comb_ci_ok:
            checkout_reset_fn(repo_dir, staging_branch, comb_sha)
            _emit_split_log("combined_verify", {
                "combined_ok": True,
                "accepted_count": len(all_accepted),
                "deferred_lanes": 0,
                "worktree_cleaned": True,
                "elapsed_s": round(time.monotonic() - t_start, 2),
            })
            return comb_sha, all_accepted, all_ejected

    # Cross-split semantic conflict -> Lane-level fast-stop degradation!
    # Lock largest green lane L_max as verified baseline (0 extra CI if verified_sha cached).
    ranked = sorted(green_lanes, key=lambda o: (-len(o.accepted), o.lane_idx))
    base_lane = ranked[0]
    verified_items: List[Any] = list(base_lane.accepted)
    verified_sha = base_lane.verified_sha
    if not verified_sha:
        b_ok, _b_reasons, b_sha = replay_subset_main_fn(
            verified_items,
            repo_dir=repo_dir,
            staging_branch=staging_branch,
            base_sha=chunk_base,
            candidate_commits=candidate_commits,
            conflict_shas=shared_conflict_shas,
            conflict_prs=shared_conflict_prs,
            convergence_ref=convergence_ref,
        )
        if b_ok and b_sha:
            ci_ok, _ = _call_ci(b_sha, verified_items, lane_id=f"lane-base-{base_lane.lane_idx}", is_final=True)
            if ci_ok:
                verified_sha = b_sha
    if not verified_sha:
        checkout_reset_fn(repo_dir, staging_branch, chunk_base)
        raise RuntimeError("Fail-Closed: largest green lane failed deterministic re-verification")

    deferred_lanes = 0
    for extra_lane in ranked[1:]:
        trial_items = sorted(
            [*verified_items, *extra_lane.accepted],
            key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), total_candidates),
        )
        t_ok, _t_reasons, t_sha = replay_subset_main_fn(
            trial_items,
            repo_dir=repo_dir,
            staging_branch=staging_branch,
            base_sha=chunk_base,
            candidate_commits=candidate_commits,
            conflict_shas=shared_conflict_shas,
            conflict_prs=shared_conflict_prs,
            convergence_ref=convergence_ref,
        )
        if t_ok and t_sha:
            ci_ok, _ = _call_ci(t_sha, trial_items, lane_id=f"lane-merge-{extra_lane.lane_idx}", is_final=True)
            if ci_ok:
                verified_items = trial_items
                verified_sha = t_sha
                continue
        # Defer conflicting lane to next cycle (do NOT permanently eject healthy PRs)
        deferred_lanes += 1

    checkout_reset_fn(repo_dir, staging_branch, verified_sha)
    _emit_split_log("combined_verify", {
        "combined_ok": True,
        "accepted_count": len(verified_items),
        "deferred_lanes": deferred_lanes,
        "worktree_cleaned": True,
        "elapsed_s": round(time.monotonic() - t_start, 2),
    })
    return verified_sha, verified_items, all_ejected
