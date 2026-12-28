"""Real-subprocess SIGTERM cleanup and parallel bisect_batch tests (Issue #514 PR-2).

Anti-cheating guarantees (no pure mocks for process/signal/git-remote tests; pure helper test uses targeted mocks):
- Uses real `git init`, real `git init --bare`, real `_StagingRefManager`, real `CleanupWAL`,
  real `subprocess.Popen` child + grandchild sleep processes, and real `os.kill(..., SIGTERM)`.
- Verifies grandchild elimination via `(pid, /proc/<pid>/stat starttime)`, deletion of both
  concurrent `release-staging/split-*` remote branches, and empty WAL tombstone directory.
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from scripts.ci import release_train_promotion_entry as entry
from scripts.ci import release_train_promotion_isolation as iso
from scripts.ci import release_train_selection as sel
from scripts.ci._release_train_promotion_split_helpers import (
    CleanupWAL,
    is_process_instance_alive,
    read_proc_starttime_ticks,
)
from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        [
            "git",
            "-c", "user.name=test-bot",
            "-c", "user.email=test-bot@aimba.local",
            "-c", "gc.auto=0",
            "-c", "maintenance.auto=false",
            *args,
        ],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return proc.stdout.strip()


def _commit(repo: Path, filename: str, content: str, message: str) -> str:
    target = repo / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").lower()


class BisectParallelEnvAndParityTests(unittest.TestCase):
    def test_env_resolution_and_fail_closed_bounds(self) -> None:
        self.assertFalse(iso.resolve_bisect_parallel_ci({}))
        self.assertTrue(iso.resolve_bisect_parallel_ci({"AIMBA_BISECT_PARALLEL_CI": "1"}))
        self.assertFalse(iso.resolve_bisect_parallel_ci({"AIMBA_BISECT_PARALLEL_CI": "invalid"}))

        self.assertEqual(iso.resolve_bisect_parallel_lanes({}), 2)
        self.assertEqual(iso.resolve_bisect_parallel_lanes({"AIMBA_BISECT_PARALLEL_LANES": "1"}), 1)
        for bad in ("0", "3", "abc", "-1"):
            with self.subTest(lanes=bad):
                with self.assertRaises(ValueError):
                    iso.resolve_bisect_parallel_lanes({"AIMBA_BISECT_PARALLEL_LANES": bad})

        self.assertEqual(iso.resolve_bisect_stagger_seconds({}), 3.0)
        self.assertEqual(iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "0"}), 0.0)
        self.assertEqual(iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "24"}), 24.0)
        for bad in ("-0.5", "24.1", "30.1", "nan", "abc"):
            with self.subTest(stagger=bad):
                with self.assertRaises(ValueError):
                    iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": bad})
        # Stagger env must also stay <= configured shutdown cleanup budget (Fail-Closed).
        self.assertEqual(
            iso.resolve_bisect_stagger_seconds({
                "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "6",
                "AIMBA_BISECT_STAGGER_SECONDS": "6",
            }),
            6.0,
        )
        with self.assertRaises(ValueError):
            iso.resolve_bisect_stagger_seconds({
                "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "6",
                "AIMBA_BISECT_STAGGER_SECONDS": "6.1",
            })
        # Bounded cancel-drain env validation.
        self.assertEqual(iso.resolve_bisect_cancel_drain_seconds({}), 5.0)
        self.assertEqual(iso.resolve_bisect_cancel_drain_seconds({"AIMBA_BISECT_CANCEL_DRAIN_SECONDS": "0.2"}), 0.2)
        for bad_drain in ("0.0", "0.04", "15.1", "nan", "abc"):
            with self.subTest(drain=bad_drain):
                with self.assertRaises(ValueError):
                    iso.resolve_bisect_cancel_drain_seconds({"AIMBA_BISECT_CANCEL_DRAIN_SECONDS": bad_drain})
        with self.assertRaises(ValueError):
            iso.resolve_bisect_cancel_drain_seconds({
                "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "4",
                "AIMBA_BISECT_CANCEL_DRAIN_SECONDS": "4.5",
            })

    def test_bisect_batch_pair_parity_and_no_double_probe(self) -> None:
        cases = [
            ("left_bad_6_probes", [1, 2, 3, 4], lambda s: (1 not in s, ["bad 1"] if 1 in s else [])),
            ("right_bad", [1, 2, 3, 4], lambda s: (4 not in s, ["bad 4"] if 4 in s else [])),
            ("both_bad", [1, 2, 3, 4], lambda s: (not ({1, 3} & set(s)), ["bad"])),
            ("interaction", [1, 2, 3, 4], lambda s: (not ({2, 4}.issubset(s)), ["pair conflict"])),
        ]
        for label, items, oracle in cases:
            with self.subTest(case=label):
                serial_calls: List[Tuple[int, ...]] = []
                def _serial(sub: Sequence[int]) -> Tuple[bool, List[str]]:
                    serial_calls.append(tuple(sub))
                    return oracle(sub)
                s_ok, s_bad = sel.bisect_batch(items, _serial)

                pair_calls: List[Tuple[int, ...]] = []
                pair_invocations = 0
                def _single(sub: Sequence[int]) -> Tuple[bool, List[str]]:
                    pair_calls.append(tuple(sub))
                    return oracle(sub)
                def _pair(l_sub: Sequence[int], r_sub: Sequence[int]) -> Tuple[Tuple[bool, List[str]], Tuple[bool, List[str]]]:
                    nonlocal pair_invocations
                    pair_invocations += 1
                    pair_calls.append(tuple(l_sub))
                    pair_calls.append(tuple(r_sub))
                    return oracle(l_sub), oracle(r_sub)
                p_ok, p_bad = sel.bisect_batch(items, _single, test_pair=_pair)

                self.assertEqual(p_ok, s_ok)
                self.assertEqual(p_bad, s_bad)
                self.assertGreater(pair_invocations, 0)
                # No subset is probed more than once compared to serial bisect
                self.assertEqual(len(pair_calls), len(serial_calls))
                self.assertEqual(sorted(pair_calls), sorted(serial_calls))

    def test_pair_probe_skips_ci_lane_on_replay_conflict(self) -> None:
        sem = threading.Semaphore(2)
        seen: List[str] = []
        def _verify(cand_sha: str, _subset: Sequence[object], *, lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0) -> Tuple[bool, List[str]]:
            seen.append(f"{lane_id}:{cand_sha[:6]}:{stagger_seconds}")
            return True, []
        l_res, r_res = iso._run_pair_ci_probes(
            ("bisect-L", ["L"], (False, ["replay conflict"], None)),
            ("bisect-R", ["R"], (True, [], "b" * 40)),
            verify_candidate_ci=_verify,
            lane_sem=sem,
            stagger_seconds=2.5,
        )
        self.assertEqual(l_res, (False, ["replay conflict"], None))
        self.assertEqual(r_res, (True, [], "b" * 40))
        self.assertEqual(seen, ["bisect-R:bbbbbb:0.0"])

    def test_single_surviving_lane_receives_outer_cancel_event(self) -> None:
        outer = threading.Event()
        woke = threading.Event()
        def _verify(cand_sha: str, _subset: Sequence[object], *, lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0) -> Tuple[bool, List[str]]:
            assert cancel_event is not None
            threading.Timer(0.05, outer.set).start()
            self.assertTrue(cancel_event.wait(timeout=2.0), "outer_cancel did not propagate to single surviving lane")
            woke.set()
            raise RunCancelledError("single lane cancelled")
        with self.assertRaises(RunCancelledError):
            iso._run_pair_ci_probes(
                ("bisect-L", ["L"], (False, ["replay conflict"], None)),
                ("bisect-R", ["R"], (True, [], "b" * 40)),
                verify_candidate_ci=_verify,
                lane_sem=threading.Semaphore(2),
                stagger_seconds=0.0,
                outer_cancel=outer,
            )
        self.assertTrue(woke.is_set())

    def test_disabled_parallel_ci_ignores_invalid_lanes_and_stagger_env(self) -> None:
        import os as _os
        from unittest import mock as _mock
        with _mock.patch.dict(_os.environ, {
            "AIMBA_BISECT_PARALLEL_CI": "0",
            "AIMBA_BISECT_PARALLEL_LANES": "99",
            "AIMBA_BISECT_STAGGER_SECONDS": "abc",
        }, clear=False):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                _git(root, "init")
                _git(root, "checkout", "-B", "main")
                base = _commit(root, "a.txt", "1\n", "base")
                c1 = _commit(root, "b.txt", "2\n", "c1")
                cand = type("C", (), {"pr_number": 1, "sha": c1, "is_open_pr": False})()
                calls: List[str] = []
                def _verify(sha: str, _sub: Sequence[object]) -> Tuple[bool, List[str]]:
                    calls.append(sha)
                    return True, []
                _nb, ok_items, bad_items = iso._run_chunk_bisect_and_verify(
                    chunk_units=[(cand,)], chunk_base=base, repo_dir=str(root),
                    staging_branch="main", candidate_commits={(1, c1): [c1]},
                    orig_order={(1, c1): 0}, total_candidates=1,
                    verify_candidate_ci=_verify, isolated_failure_cls=dict,
                )
                self.assertEqual(len(ok_items), 1)
                self.assertEqual(bad_items, [])
                self.assertEqual(calls, [c1])

    def test_pair_probe_fatal_exception_cancels_and_reaps_sibling(self) -> None:
        sem = threading.Semaphore(2)
        sibling_started = threading.Event()
        sibling_cancelled = threading.Event()
        sibling_exited = threading.Event()
        def _verify(cand_sha: str, _subset: Sequence[object], *, lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0) -> Tuple[bool, List[str]]:
            if lane_id == "bisect-L":
                sibling_started.wait(timeout=5.0)
                raise RuntimeError("boom-rate-limit")
            sibling_started.set()
            assert cancel_event is not None
            try:
                if cancel_event.wait(timeout=10.0):
                    sibling_cancelled.set()
                    raise RunCancelledError("sibling cancelled")
                return True, []
            finally:
                sibling_exited.set()
        with self.assertRaisesRegex(RuntimeError, "boom-rate-limit"):
            iso._run_pair_ci_probes(
                ("bisect-L", ["L"], (True, [], "a" * 40)),
                ("bisect-R", ["R"], (True, [], "b" * 40)),
                verify_candidate_ci=_verify,
                lane_sem=sem,
                stagger_seconds=0.0,
            )
        self.assertTrue(sibling_cancelled.is_set())
        self.assertTrue(sibling_exited.is_set())

    def test_subset_probe_cache_thread_safe(self) -> None:
        cache = iso.SubsetProbeCache()
        def _work(i: int) -> None:
            k = (f"sha-{i}",)
            cache.record(k, f"{i:040x}")
            assert k in cache
            assert cache.get(k) == f"{i:040x}"
            assert cache[k] == f"{i:040x}"
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_work, range(200)))

    def test_stagger_without_cancel_or_guard_sleeps_and_env_bounds(self) -> None:
        from unittest import mock as _mock
        self.assertEqual(iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "24"}), 24.0)
        self.assertEqual(iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "0"}), 0.0)

        class _NoopGH:
            def get_check_runs(self, _sha: str) -> List[object]:
                return []

        sha = "c" * 40
        mgr = entry._StagingRefManager(
            _NoopGH(), repo_dir=".", staging_prefix="release-staging/split-test",
            required_checks=["PR Gate"], timeout_per_pr=5,
            wait_for_checks=lambda _g, _s, **_kw: (True, []),
            preverified_ci_shas=[sha],
        )
        # Fail-Closed bounds validation when bypassing resolve_bisect_stagger_seconds.
        for bad in (True, False, -0.1, 24.1, 30.1, float("inf"), float("-inf"), float("nan"), "2.0"):
            with self.assertRaises(ValueError):
                mgr.verify_candidate_ci_isolated(
                    sha, [], lane_id="bisect-R", cancel_event=None, stagger_seconds=bad,  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                iso._run_pair_ci_probes(
                    ("bisect-L", ["L"], (False, ["err"], None)),
                    ("bisect-R", ["R"], (True, [], sha)),
                    verify_candidate_ci=mgr.verify_candidate_ci_isolated,
                    lane_sem=threading.Semaphore(2),
                    stagger_seconds=bad,  # type: ignore[arg-type]
                )

        # Active ShutdownSignalGuard cleanup_budget_seconds caps default resolve_bisect_stagger_seconds
        # so it passes validate_bisect_stagger_seconds immediately, while explicit out-of-range env still fails closed.
        from scripts.ci import _release_train_promotion_isolation_helpers as iso_helpers
        with ShutdownSignalGuard(cleanup_budget_seconds=2.0, install_handlers=False) as guard:
            resolved = iso.resolve_bisect_stagger_seconds({})
            self.assertEqual(resolved, 2.0)
            self.assertEqual(iso_helpers.validate_bisect_stagger_seconds(resolved), 2.0)
            self.assertEqual(
                iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "1.5"}),
                1.5,
            )
            with self.assertRaises(ValueError):
                iso.resolve_bisect_stagger_seconds({"AIMBA_BISECT_STAGGER_SECONDS": "2.5"})
            # Boundary safety: min_value (0.0) <= max_stagger even if guard budget is mutated negative.
            guard.cleanup_budget_seconds = -1.0
            self.assertEqual(iso.resolve_bisect_stagger_seconds({}), 0.0)

        # Active ShutdownSignalGuard cleanup_budget_seconds also caps explicit stagger_seconds.
        with ShutdownSignalGuard(cleanup_budget_seconds=5.0, install_handlers=False):
            with self.assertRaises(ValueError):
                mgr.verify_candidate_ci_isolated(
                    sha, [], lane_id="bisect-R", cancel_event=None, stagger_seconds=5.5,
                )

        # Without outer_cancel and without an active ShutdownSignalGuard, verify_candidate_ci_isolated
        # polls in <=0.05s slices (deterministic monotonic clock: zero CPU busy-wait).
        fake_now = [1000.0]
        slept: List[float] = []

        def _fake_sleep(dt: float) -> None:
            slept.append(dt)
            fake_now[0] += dt

        with (
            _mock.patch("scripts.ci.release_train_promotion_entry.get_active_signal_guard", return_value=None),
            _mock.patch("scripts.ci.release_train_promotion_entry.time.monotonic", side_effect=lambda: fake_now[0]),
            _mock.patch("scripts.ci.release_train_promotion_entry.time.sleep", side_effect=_fake_sleep),
            _mock.patch.object(mgr, "_push_lane_branch", return_value="release-staging/split-test-1"),
            _mock.patch.object(mgr, "_delete_remote_staging_branch", return_value=True),
        ):
            ok, reasons = mgr.verify_candidate_ci_isolated(
                sha, [], lane_id="bisect-R", cancel_event=None, stagger_seconds=0.12,
            )
        self.assertEqual((ok, reasons), (True, []))
        self.assertEqual(len(slept), 3)
        self.assertAlmostEqual(sum(slept), 0.12, places=6)
        for dt in slept:
            self.assertLessEqual(dt, 0.05 + 1e-9)

        # When eff_cancel IS present, stagger wakes immediately on cancel without sleeping full duration.
        cancel = threading.Event()
        timer = threading.Timer(0.05, cancel.set)
        timer.start()
        t0 = time.monotonic()
        try:
            with self.assertRaises(RunCancelledError):
                mgr.verify_candidate_ci_isolated(
                    sha, [], lane_id="bisect-R", cancel_event=cancel, stagger_seconds=5.0,
                )
        finally:
            timer.cancel()
            timer.join(timeout=1.0)
        self.assertLess(time.monotonic() - t0, 1.5)

    def test_submit_and_wait_pair_bounded_drain_does_not_hang_on_blocked_sibling(self) -> None:
        from unittest import mock as _mock

        release_blocked = threading.Event()
        sibling_entered = threading.Event()
        try:
            def _verify_on_sigterm(
                cand_sha: str, _subset: Sequence[object], *,
                lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0,
            ) -> Tuple[bool, List[str]]:
                if lane_id == "bisect-R":
                    sibling_entered.set()
                    # Simulate a lane blocked inside an uninterruptible C call ignoring cancel_event.
                    release_blocked.wait(timeout=10.0)
                    return True, []
                sibling_entered.wait(timeout=5.0)
                assert cancel_event is not None
                cancel_event.wait(timeout=5.0)
                raise RunCancelledError("lane-L cancelled")

            with ShutdownSignalGuard(cleanup_budget_seconds=2.0, install_handlers=False) as guard:
                timer = threading.Timer(0.05, lambda: guard.request_cancel(signal.SIGTERM))
                timer.start()
                t0 = time.monotonic()
                try:
                    with self.assertRaises(RunCancelledError):
                        iso._run_pair_ci_probes(
                            ("bisect-L", ["L"], (True, [], "a" * 40)),
                            ("bisect-R", ["R"], (True, [], "b" * 40)),
                            verify_candidate_ci=_verify_on_sigterm,
                            lane_sem=threading.Semaphore(2),
                            stagger_seconds=0.0,
                        )
                finally:
                    timer.cancel()
                    timer.join(timeout=1.0)
                elapsed = time.monotonic() - t0
                # Must finish strictly inside cleanup_budget_seconds (never block for 10s).
                self.assertLess(elapsed, 1.8, f"bounded drain breached cleanup budget: {elapsed:.2f}s")
        finally:
            release_blocked.set()

        # Non-cancellation sibling failure with bounded AIMBA_BISECT_CANCEL_DRAIN_SECONDS also detaches cleanly.
        release_blocked_2 = threading.Event()
        sibling_entered_2 = threading.Event()
        try:
            def _verify_on_error(
                cand_sha: str, _subset: Sequence[object], *,
                lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0,
            ) -> Tuple[bool, List[str]]:
                if lane_id == "bisect-R":
                    sibling_entered_2.set()
                    release_blocked_2.wait(timeout=10.0)
                    return True, []
                sibling_entered_2.wait(timeout=5.0)
                raise RuntimeError("lane-L-fatal")

            with _mock.patch.dict(os.environ, {"AIMBA_BISECT_CANCEL_DRAIN_SECONDS": "0.15"}, clear=False):
                t0 = time.monotonic()
                with self.assertRaisesRegex(RuntimeError, "lane-L-fatal"):
                    iso._run_pair_ci_probes(
                        ("bisect-L", ["L"], (True, [], "a" * 40)),
                        ("bisect-R", ["R"], (True, [], "b" * 40)),
                        verify_candidate_ci=_verify_on_error,
                        lane_sem=threading.Semaphore(2),
                        stagger_seconds=0.0,
                    )
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.5, f"bounded drain hung on blocked sibling: {elapsed:.2f}s")
        finally:
            release_blocked_2.set()

    def test_submit_and_wait_pair_sigterm_run_cancelled_not_masked_by_secondary_exception(self) -> None:
        # Case 1: Lane L raises secondary RuntimeError BEFORE Lane R raises RunCancelledError under SIGTERM.
        outer = threading.Event()
        outer.set()
        lane_l_failed = threading.Event()

        def _verify_race(
            cand_sha: str, _subset: Sequence[object], *,
            lane_id: str = "", cancel_event: Optional[threading.Event] = None, stagger_seconds: float = 0.0,
        ) -> Tuple[bool, List[str]]:
            if lane_id == "bisect-L":
                lane_l_failed.set()
                raise RuntimeError("secondary-git-failure-on-sigterm")
            lane_l_failed.wait(timeout=5.0)
            time.sleep(0.03)
            raise RunCancelledError("primary-sigterm-cancel")

        # Bypass _run_one's pre-check by calling _submit_and_wait_pair directly so both lanes execute.
        from scripts.ci import _release_train_promotion_isolation_helpers as iso_helpers
        results: List[Optional[Tuple[bool, List[str], Optional[str]]]] = [None, None]
        pair_cancel = threading.Event()
        specs = [
            (0, "bisect-L", "a" * 40, ["L"], 0.0),
            (1, "bisect-R", "b" * 40, ["R"], 0.0),
        ]
        with self.assertRaisesRegex(RunCancelledError, "primary-sigterm-cancel"):
            iso_helpers._submit_and_wait_pair(
                specs,
                lambda lid, sha, sub, delay: (*_verify_race(sha, sub, lane_id=lid, cancel_event=pair_cancel), None),
                results,
                outer,
                pair_cancel,
                guard=None,
            )

        # Case 2: Both lanes raise secondary RuntimeErrors while guard is cancelled -> still RunCancelledError.
        with ShutdownSignalGuard(cleanup_budget_seconds=5.0, install_handlers=False) as guard:
            guard.request_cancel(signal.SIGTERM)
            results2: List[Optional[Tuple[bool, List[str], Optional[str]]]] = [None, None]
            pair_cancel2 = threading.Event()
            with self.assertRaises(RunCancelledError):
                iso_helpers._submit_and_wait_pair(
                    specs,
                    lambda lid, _sha, _sub, _delay: (_ for _ in ()).throw(RuntimeError(f"secondary-{lid}")),
                    results2,
                    threading.Event(),
                    pair_cancel2,
                    guard=guard,
                )

    def test_checkout_reset_staging_allow_during_cleanup_under_cancelled_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _git(root, "init")
            _git(root, "checkout", "-B", "main")
            base_sha = _commit(root, "base.txt", "base\n", "base")
            next_sha = _commit(root, "next.txt", "next\n", "next")
            _git(root, "checkout", "-B", "staging-cleanup-test", next_sha)
            self.assertEqual(_git(root, "rev-parse", "HEAD").lower(), next_sha)

            with ShutdownSignalGuard(cleanup_budget_seconds=5.0, install_handlers=False) as guard:
                guard.request_cancel(signal.SIGTERM)
                # Without allow_during_cleanup=True, _checkout_reset_staging fails closed with RunCancelledError.
                with self.assertRaises(RunCancelledError):
                    iso._checkout_reset_staging(str(root), "staging-cleanup-test", base_sha)
                # With allow_during_cleanup=True, both checkout -B and reset --hard succeed within cleanup budget.
                iso._checkout_reset_staging(str(root), "staging-cleanup-test", base_sha, allow_during_cleanup=True)
                self.assertEqual(_git(root, "rev-parse", "HEAD").lower(), base_sha)


@unittest.skipUnless(os.name == "posix", "POSIX process-group/SIGTERM integration tests require Linux/POSIX")
class BisectParallelRealSigtermTests(unittest.TestCase):
    def _run_real_sigterm_case(self, *, lane_count: int, pass_outer_cancel: bool) -> None:
        assert lane_count in (1, 2)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare.mkdir()
            _git(bare, "init", "--bare")
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "checkout", "-B", "main")
            base_sha = _commit(repo, "base.txt", "base\n", "base commit")
            _git(repo, "remote", "add", "origin", str(bare))
            _git(repo, "push", "-u", "origin", "main")
            left_sha = _commit(repo, "left.txt", "left\n", "left commit")
            _git(repo, "checkout", "-B", "right-branch", base_sha)
            right_sha = _commit(repo, "right.txt", "right\n", "right commit")
            _git(repo, "checkout", "-B", "staging-local", base_sha)

            wal_dir = root / "wal"
            ready_file = root / "ready.json"
            child_script = root / "child_pair.py"
            left_spec_expr = (
                f'("bisect-L", ["L"], (True, [], {left_sha!r}))'
                if lane_count == 2
                else '("bisect-L", ["L"], (False, ["replay conflict"], None))'
            )
            outer_cancel_expr = "guard.cancel_event" if pass_outer_cancel else "None"
            expected_shas = {left_sha, right_sha} if lane_count == 2 else {right_sha}
            child_script.write_text(
                f"""
import json, os, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, {str(Path(_CI_DIR).parents[1])!r})
sys.path.insert(0, {_CI_DIR!r})

from scripts.ci.release_train_signal_guard import ShutdownSignalGuard, RunCancelledError
from scripts.ci._release_train_promotion_split_helpers import CleanupWAL, read_proc_starttime_ticks
from scripts.ci.release_train_promotion_entry import _StagingRefManager
from scripts.ci import release_train_promotion_isolation as iso

class _LocalGH:
    def _run(self, argv):
        return json.dumps({{"resources": {{"core": {{"remaining": 4500, "reset": int(time.time()) + 3600}}}}}})
    def get_check_runs(self, _sha):
        return []
    def _git_remote(self, subargs, cwd=None, timeout=30):
        proc = subprocess.run(["git", *subargs], cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"git {{subargs}} failed: {{proc.stderr}}")
        return proc.stdout

repo_dir = {str(repo)!r}
wal = CleanupWAL(Path({str(wal_dir)!r}), repo_dir=repo_dir)
ready_path = Path({str(ready_file)!r})
lock = threading.Lock()
spawned = {{}}

def _wait_for_checks(_get_runs, clean_sha, **kwargs):
    cancel_event = kwargs.get("cancel_event")
    # Spawn a real grandchild sleeper so SIGTERM cleanup is verified at OS level
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=True,
    )
    with lock:
        spawned[clean_sha] = [proc.pid, read_proc_starttime_ticks(proc.pid)]
        if len(spawned) == {lane_count}:
            tmp_ready = ready_path.with_suffix(".tmp")
            tmp_ready.write_text(json.dumps({{
                "spawned": spawned,
                "branches": sorted(mgr.tracked_remote_branches.keys()),
                "active_in_flight": len(mgr.in_flight_branches),
            }}), encoding="utf-8")
            os.replace(tmp_ready, ready_path)
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                raise RunCancelledError("wait cancelled via cancel_event")
            time.sleep(0.05)
    finally:
        try:
            os.killpg(proc.pid, 15)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)

gh = _LocalGH()
mgr = _StagingRefManager(
    gh,
    repo_dir=repo_dir,
    staging_prefix="release-staging/split-2026-12-27",
    required_checks=["PR Gate"],
    timeout_per_pr=60,
    wait_for_checks=_wait_for_checks,
    preverified_ci_shas=None,
    wal=wal,
)
with ShutdownSignalGuard() as guard:
    try:
        iso._run_pair_ci_probes(
            {left_spec_expr},
            ("bisect-R", ["R"], (True, [], {right_sha!r})),
            verify_candidate_ci=mgr.verify_candidate_ci_isolated,
            lane_sem=threading.Semaphore(2),
            stagger_seconds=0.0,
            outer_cancel={outer_cancel_expr},
        )
    except RunCancelledError:
        pass
    finally:
        mgr.cleanup(budget_seconds=10.0)
        assert wal.finalize_if_empty() is True
sys.exit(0)
""",
                encoding="utf-8",
            )
            proc = subprocess.Popen(
                [sys.executable, str(child_script)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            ready: Optional[dict] = None
            try:
                deadline = time.monotonic() + 15.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"child exited early rc={proc.returncode} stdout={out} stderr={err}")
                    time.sleep(0.05)
                self.assertTrue(ready_file.is_file(), f"{lane_count}-lane CI probe did not reach ready state")
                ready = json.loads(ready_file.read_text(encoding="utf-8"))
                self.assertEqual(len(ready["branches"]), lane_count)
                self.assertEqual(ready["active_in_flight"], lane_count)

                # Confirm surviving immutable SHA(s) are actually pushed on the bare remote
                ls_before = _git(bare, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads/release-staging/")
                pushed_shas = {line.split()[1].lower() for line in ls_before.splitlines() if line.strip()}
                self.assertEqual(pushed_shas, expected_shas)
                # Confirm local staging branch stayed at base_sha
                self.assertEqual(_git(repo, "rev-parse", "HEAD").lower(), base_sha)

                os.kill(proc.pid, signal.SIGTERM)
                out, err = proc.communicate(timeout=15)
                self.assertEqual(proc.returncode, 0, f"stdout={out} stderr={err}")

                # Verify zero orphan grandchildren via (pid, /proc/<pid>/stat starttime)
                # BEFORE finally's failure-path SIGKILL fallback can hide a leak.
                for sha, pair in ready["spawned"].items():
                    pid, ticks = int(pair[0]), pair[1]
                    self.assertFalse(
                        is_process_instance_alive(pid, ticks),
                        f"grandchild for {sha[:12]} (pid={pid}) survived SIGTERM",
                    )
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.communicate(timeout=5)
                if ready:
                    for _sha, pair in ready.get("spawned", {}).items():
                        pid, ticks = int(pair[0]), pair[1]
                        if is_process_instance_alive(pid, ticks):
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass

            # Verify all temporary remote staging branches were deleted
            ls_after = _git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*")
            self.assertEqual(ls_after.strip(), "", f"orphan remote branches remained: {ls_after}")

            # Verify WAL tombstone directory has zero leftover files
            leftovers = list(wal_dir.rglob("*.json")) if wal_dir.exists() else []
            self.assertEqual(leftovers, [], f"WAL tombstones left behind: {leftovers}")

    def test_real_subprocess_sigterm_interrupts_direct_stagger_with_cancel_event_none(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ready_file = root / "stagger_ready.txt"
            child_script = root / "child_stagger.py"
            child_script.write_text(
                f"""
import os, sys, time
from pathlib import Path
sys.path.insert(0, {str(Path(_CI_DIR).parents[1])!r})
sys.path.insert(0, {_CI_DIR!r})
from scripts.ci.release_train_signal_guard import ShutdownSignalGuard, RunCancelledError
from scripts.ci.release_train_promotion_entry import _StagingRefManager

class _NoopGH:
    def get_check_runs(self, _sha): return []

def _fail_if_pushed(*_a, **_kw):
    raise AssertionError("must not push or consume budget when SIGTERM arrives during stagger")

mgr = _StagingRefManager(
    _NoopGH(), repo_dir=".", staging_prefix="release-staging/split-stagger",
    required_checks=["PR Gate"], timeout_per_pr=5,
    wait_for_checks=lambda _g, _s, **_kw: (True, []),
    preverified_ci_shas=None,
)
mgr._check_probe_budget_and_rate = _fail_if_pushed
ready = Path({str(ready_file)!r})
with ShutdownSignalGuard() as guard:
    _orig_wait = guard.cancel_event.wait
    _signaled = False
    def _ready_on_wait(timeout=None):
        global _signaled
        if not _signaled:
            _signaled = True
            tmp = ready.with_suffix(".tmp")
            tmp.write_text("ready", encoding="utf-8")
            os.replace(tmp, ready)
        return _orig_wait(timeout=timeout)
    guard.cancel_event.wait = _ready_on_wait
    try:
        mgr.verify_candidate_ci_isolated("c" * 40, [], lane_id="bisect-R", cancel_event=None, stagger_seconds=10.0)
    except RunCancelledError:
        sys.exit(0)
sys.exit(2)
""",
                encoding="utf-8",
            )
            proc = subprocess.Popen(
                [sys.executable, str(child_script)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 10.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    if proc.poll() is not None:
                        out, err = proc.communicate()
                        self.fail(f"stagger child exited early rc={proc.returncode} stdout={out} stderr={err}")
                    time.sleep(0.02)
                self.assertTrue(ready_file.is_file())
                time.sleep(0.1)
                t0 = time.monotonic()
                os.kill(proc.pid, signal.SIGTERM)
                out, err = proc.communicate(timeout=5)
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, f"stdout={out} stderr={err}")
                self.assertLess(elapsed, 2.0, f"SIGTERM did not interrupt stagger promptly: {elapsed:.2f}s")
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.communicate(timeout=5)

    def test_real_subprocess_sigterm_reaps_both_lanes_and_deletes_remote_branches(self) -> None:
        self._run_real_sigterm_case(lane_count=2, pass_outer_cancel=True)

    def test_real_subprocess_sigterm_one_lane_outer_cancel_none_uses_signal_guard(self) -> None:
        self._run_real_sigterm_case(lane_count=1, pass_outer_cancel=False)

    def test_real_subprocess_sigterm_two_lanes_outer_cancel_none_uses_signal_guard(self) -> None:
        self._run_real_sigterm_case(lane_count=2, pass_outer_cancel=False)

    def test_real_subprocess_production_path_reaps_grandchild_and_resumes_idempotently(self) -> None:
        """Prove production run_cancellable_subprocess + ShutdownSignalGuard reaps real grandchildren
        (ZERO test-helper finally:killpg), cleans remote branches + WAL, and resumes idempotently."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            bare.mkdir()
            _git(bare, "init", "--bare")
            repo = root / "repo"
            repo.mkdir()
            _git(repo, "init")
            _git(repo, "checkout", "-B", "main")
            base_sha = _commit(repo, "base.txt", "base\n", "base commit")
            _git(repo, "remote", "add", "origin", str(bare))
            _git(repo, "push", "-u", "origin", "main")
            c1_sha = _commit(repo, "c1.txt", "good-1\n", "c1 good")
            _git(repo, "checkout", "-B", "c2-branch", base_sha)
            c2_sha = _commit(repo, "c2.txt", "bad-2\n", "c2 bad")
            _git(repo, "checkout", "-B", "staging-local", base_sha)

            wal_dir = root / "wal"
            ready_file = root / "prod_ready.json"
            resume_out = root / "resume_out.json"
            child_script = root / "prod_child.py"
            child_script.write_text(
                f"""
import json, os, subprocess, sys, threading, time
from pathlib import Path

sys.path.insert(0, {str(Path(_CI_DIR).parents[1])!r})
sys.path.insert(0, {_CI_DIR!r})

from scripts.ci.release_train_signal_guard import (
    RunCancelledError,
    ShutdownSignalGuard,
    run_cancellable_subprocess,
)
from scripts.ci._release_train_promotion_split_helpers import CleanupWAL, read_proc_starttime_ticks
from scripts.ci.release_train_promotion_entry import _StagingRefManager
from scripts.ci import release_train_promotion_isolation as iso

mode = sys.argv[1]
repo_dir = {str(repo)!r}
base_sha = {base_sha!r}
c1_sha = {c1_sha!r}
c2_sha = {c2_sha!r}
wal_dir = Path({str(wal_dir)!r})
ready_path = Path({str(ready_file)!r})
resume_path = Path({str(resume_out)!r})

os.environ["AIMBA_BISECT_PARALLEL_CI"] = "1"
os.environ["AIMBA_BISECT_PARALLEL_LANES"] = "2"
os.environ["AIMBA_BISECT_STAGGER_SECONDS"] = "0"

class _LocalGH:
    def _run(self, argv):
        return json.dumps({{"resources": {{"core": {{"remaining": 4500, "reset": int(time.time()) + 3600}}}}}})
    def get_check_runs(self, _sha):
        return []
    def _git_remote(self, subargs, cwd=None, timeout=30, allow_during_cleanup=False):
        proc = run_cancellable_subprocess(
            ["git", *subargs], cwd=cwd, timeout=timeout, allow_during_cleanup=allow_during_cleanup,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {{subargs}} failed: {{proc.stderr}}")
        return proc.stdout

cand1 = type("C", (), {{"pr_number": 101, "sha": c1_sha, "is_open_pr": False}})()
cand2 = type("C", (), {{"pr_number": 102, "sha": c2_sha, "is_open_pr": False}})()
cand_commits = {{(101, c1_sha): [c1_sha], (102, c2_sha): [c2_sha]}}
orig_order = {{(101, c1_sha): 0, (102, c2_sha): 1}}

wal = CleanupWAL(wal_dir, repo_dir=repo_dir)
gh = _LocalGH()
lock = threading.Lock()
grandchildren = {{}}

def _wait_sigterm(_get_runs, clean_sha, **kwargs):
    cancel_event = kwargs.get("cancel_event")
    # Root probe fails immediately so bisect splits into 2 parallel lanes (c1 and c2).
    if clean_sha not in (c1_sha, c2_sha):
        return False, ["combined_batch_failed"]
    gc_file = Path({str(root)!r}) / f"gc_{{clean_sha[:8]}}.json"
    # Spawn child via PRODUCTION run_cancellable_subprocess; child spawns a real grandchild
    # sleeper in the SAME process group (NO start_new_session on grandchild, NO test finally:killpg).
    child_code = (
        "import json, os, subprocess, sys, time; "
        "from pathlib import Path; "
        f"sys.path.insert(0, {str(Path(_CI_DIR).parents[1])!r}); "
        "from scripts.ci._release_train_promotion_split_helpers import read_proc_starttime_ticks; "
        "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"p = Path({{str(gc_file)!r}}); "
        "tmp = p.with_suffix('.tmp'); "
        "tmp.write_text(json.dumps([gc.pid, read_proc_starttime_ticks(gc.pid)]), encoding='utf-8'); "
        "os.replace(tmp, p); "
        "gc.wait()"
    )
    def _poll_gc():
        dl = time.monotonic() + 10.0
        while not gc_file.is_file() and time.monotonic() < dl:
            time.sleep(0.02)
        if gc_file.is_file():
            pair = json.loads(gc_file.read_text(encoding="utf-8"))
            with lock:
                grandchildren[clean_sha] = pair
                if len(grandchildren) == 2:
                    with mgr._lock:
                        branches_snap = sorted(mgr.tracked_remote_branches.keys())
                        in_flight_snap = len(mgr.in_flight_branches)
                    tmp = ready_path.with_suffix(".tmp")
                    tmp.write_text(json.dumps({{
                        "grandchildren": grandchildren,
                        "branches": branches_snap,
                        "in_flight": in_flight_snap,
                    }}), encoding="utf-8")
                    os.replace(tmp, ready_path)
    t = threading.Thread(target=_poll_gc, daemon=True)
    t.start()
    # Production path: run_cancellable_subprocess must reap child + grandchild on SIGTERM.
    run_cancellable_subprocess(
        [sys.executable, "-c", child_code],
        timeout=60.0,
        cancel_event=cancel_event,
        poll_interval=0.05,
        grace_seconds=1.5,
    )
    return True, []

def _wait_resume(_get_runs, clean_sha, **kwargs):
    # Deterministic CI verdicts on restart-resume: c1 passes, c2 (and combined) fail.
    if clean_sha == c1_sha:
        return True, []
    return False, ["ci_failed_for_c2"]

mgr = _StagingRefManager(
    gh,
    repo_dir=repo_dir,
    staging_prefix="release-staging/split-2026-12-28",
    required_checks=["PR Gate"],
    timeout_per_pr=60,
    wait_for_checks=_wait_sigterm if mode == "sigterm" else _wait_resume,
    preverified_ci_shas=None,
    wal=wal,
)

with ShutdownSignalGuard(cleanup_budget_seconds=10.0) as guard:
    cancelled = False
    try:
        next_base, ok_items, ejected = iso._run_chunk_bisect_and_verify(
            chunk_units=[(cand1,), (cand2,)],
            chunk_base=base_sha,
            repo_dir=repo_dir,
            staging_branch="staging-local",
            candidate_commits=cand_commits,
            orig_order=orig_order,
            total_candidates=2,
            verify_candidate_ci=mgr.verify_candidate_ci_isolated,
            isolated_failure_cls=lambda **kw: kw,
        )
        if mode == "resume":
            resume_path.write_text(json.dumps({{
                "next_base": next_base,
                "ok_prs": [c.pr_number for c in ok_items],
                "ejected_prs": [e["pr_number"] for e in ejected],
            }}), encoding="utf-8")
    except RunCancelledError:
        cancelled = True
        if mode != "sigterm":
            raise
    finally:
        mgr.cleanup(budget_seconds=guard.remaining_cleanup_budget(floor_seconds=1.0))
        assert wal.finalize_if_empty() is True
    if mode == "sigterm":
        assert cancelled, "expected RunCancelledError on SIGTERM"
sys.exit(0)
""",
                encoding="utf-8",
            )

            # Phase 1: Real SIGTERM during 2-lane parallel bisect with production run_cancellable_subprocess.
            proc1 = subprocess.Popen(
                [sys.executable, str(child_script), "sigterm"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
            )
            ready: Optional[dict] = None
            try:
                deadline = time.monotonic() + 15.0
                while not ready_file.is_file() and time.monotonic() < deadline:
                    if proc1.poll() is not None:
                        out, err = proc1.communicate()
                        self.fail(f"phase1 exited early rc={proc1.returncode} stdout={out} stderr={err}")
                    time.sleep(0.05)
                self.assertTrue(ready_file.is_file(), "production 2-lane probe did not spawn both grandchildren")
                ready = json.loads(ready_file.read_text(encoding="utf-8"))
                self.assertEqual(len(ready["grandchildren"]), 2)
                self.assertEqual(ready["in_flight"], 2)
                self.assertGreaterEqual(len(ready["branches"]), 2)

                os.kill(proc1.pid, signal.SIGTERM)
                out1, err1 = proc1.communicate(timeout=15)
                self.assertEqual(proc1.returncode, 0, f"phase1 stdout={out1} stderr={err1}")

                # Verify zero orphan grandchildren reaped purely by production path BEFORE any fallback.
                for sha, pair in ready["grandchildren"].items():
                    pid, ticks = int(pair[0]), pair[1]
                    self.assertFalse(
                        is_process_instance_alive(pid, ticks),
                        f"production path leaked grandchild for {sha[:12]} (pid={pid})",
                    )
            finally:
                if proc1.poll() is None:
                    try:
                        os.killpg(proc1.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc1.communicate(timeout=5)
                if ready:
                    for _sha, pair in ready.get("grandchildren", {}).items():
                        pid, ticks = int(pair[0]), pair[1]
                        if is_process_instance_alive(pid, ticks):
                            try:
                                os.kill(pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass

            # Verify remote branches & WAL & local staging state are completely clean after SIGTERM.
            ls_after_p1 = _git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*")
            self.assertEqual(ls_after_p1.strip(), "", f"orphan remote branches after SIGTERM: {ls_after_p1}")
            self.assertEqual(list(wal_dir.rglob("*.json")) if wal_dir.exists() else [], [])
            self.assertEqual(_git(repo, "rev-parse", "HEAD").lower(), base_sha)

            # Phase 2: Restart-resume on the exact same repo, bare remote, and WAL dir.
            proc2 = subprocess.run(
                [sys.executable, str(child_script), "resume"],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(proc2.returncode, 0, f"resume stdout={proc2.stdout} stderr={proc2.stderr}")
            resumed = json.loads(resume_out.read_text(encoding="utf-8"))
            self.assertEqual(resumed["ok_prs"], [101])
            self.assertEqual(resumed["ejected_prs"], [102])
            self.assertEqual(resumed["next_base"], c1_sha)
            ls_after_p2 = _git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*")
            self.assertEqual(ls_after_p2.strip(), "", f"orphan remote branches after resume: {ls_after_p2}")
            self.assertEqual(list(wal_dir.rglob("*.json")) if wal_dir.exists() else [], [])

    def test_detached_daemon_lane_does_not_hang_interpreter_exit(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX SIGTERM test")
        import textwrap
        repo_root = str(Path(_CI_DIR).parents[1])
        with tempfile.TemporaryDirectory() as td:
            ready = Path(td) / "ready.txt"
            child = Path(td) / "exit_child.py"
            child.write_text(textwrap.dedent(f"""\
                import os, sys, threading, time
                sys.path.insert(0, {repo_root!r})
                os.environ["AIMBA_BISECT_CANCEL_DRAIN_SECONDS"] = "0.15"
                from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard
                from scripts.ci import release_train_promotion_isolation as iso

                def _verify(_sha, _subset, *, lane_id="", cancel_event=None, stagger_seconds=0.0):
                    if lane_id == "bisect-R":
                        open({str(ready)!r}, "w").write("1\\n")
                        time.sleep(30.0)
                        return True, []
                    while not os.path.exists({str(ready)!r}):
                        time.sleep(0.02)
                    cancel_event.wait(timeout=10.0)
                    raise RunCancelledError("L cancelled")

                with ShutdownSignalGuard(cleanup_budget_seconds=1.2):
                    try:
                        iso._run_pair_ci_probes(
                            ("bisect-L", ["L"], (True, [], "a" * 40)),
                            ("bisect-R", ["R"], (True, [], "b" * 40)),
                            verify_candidate_ci=_verify,
                            lane_sem=threading.Semaphore(2),
                            stagger_seconds=0.0,
                        )
                    except RunCancelledError:
                        sys.exit(42)
                sys.exit(1)
            """), encoding="utf-8")
            proc = subprocess.Popen(
                [sys.executable, str(child)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                dl = time.monotonic() + 10.0
                while not ready.exists() and time.monotonic() < dl:
                    time.sleep(0.02)
                self.assertTrue(ready.exists())
                t0 = time.monotonic()
                os.kill(proc.pid, signal.SIGTERM)
                out, err = proc.communicate(timeout=6.0)
                self.assertEqual(proc.returncode, 42, f"out={out} err={err}")
                self.assertLess(time.monotonic() - t0, 4.0)
                self.assertIn("detaching daemon worker", err)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.communicate(timeout=5)

    def test_closed_staging_manager_blocks_detached_lane_push_and_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            repo = root / "repo"
            wal_dir = root / "wal"
            _git(root, "init", "--bare", str(bare))
            _git(root, "init", "-b", "main", str(repo))
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "f.txt")
            _git(repo, "commit", "-m", "base")
            sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "remote", "add", "origin", str(bare))

            entered = threading.Event()
            release = threading.Event()
            pushes: List[Sequence[str]] = []

            class _SlowRemoteGH:
                def _run(self, _args):
                    return json.dumps({"resources": {"core": {"remaining": 5000, "reset": int(time.time()) + 3600}}})

                def _git_remote(self, args, cwd=None, timeout=None, allow_during_cleanup=False):
                    if args and args[0] == "ls-remote":
                        entered.set()
                        release.wait(timeout=5.0)
                        return ""
                    if args and args[0] == "push":
                        pushes.append(list(args))
                    return _git(Path(cwd or repo), *args)

            from scripts.ci._release_train_promotion_split_helpers import CleanupWAL
            from scripts.ci.release_train_promotion_entry import _StagingRefManager
            wal = CleanupWAL(wal_dir, repo_dir=str(repo))
            mgr = _StagingRefManager(
                _SlowRemoteGH(), repo_dir=str(repo),
                staging_prefix="release-staging/split-closed",
                required_checks=["PR Gate"], timeout_per_pr=10,
                wait_for_checks=lambda *_a, **_kw: (True, []),
                preverified_ci_shas=None, wal=wal,
            )
            outcome: List[str] = []

            def _run_lane() -> None:
                try:
                    mgr.verify_candidate_ci_isolated(sha, [], lane_id="bisect-R", stagger_seconds=0.0)
                    outcome.append("returned")
                except RunCancelledError:
                    outcome.append("cancelled")

            th = threading.Thread(target=_run_lane, daemon=True)
            th.start()
            self.assertTrue(entered.wait(timeout=5.0))
            mgr.cleanup(budget_seconds=2.0)
            self.assertTrue(wal.finalize_if_empty())
            release.set()
            th.join(timeout=5.0)
            self.assertEqual(outcome, ["cancelled"])
            self.assertEqual(pushes, [])
            self.assertEqual(_git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*").strip(), "")
            self.assertEqual(list(wal_dir.rglob("*.json")) if wal_dir.exists() else [], [])

    def test_mid_push_cleanup_deletes_orphan_branch_and_prevents_wal_resurrection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            repo = root / "repo"
            wal_dir = root / "wal"
            _git(root, "init", "--bare", str(bare))
            _git(root, "init", "-b", "main", str(repo))
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "f.txt")
            _git(repo, "commit", "-m", "base")
            sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "remote", "add", "origin", str(bare))

            push_entered = threading.Event()
            push_release = threading.Event()
            seen_first_push = [False]

            class _SlowPushGH:
                def _run(self, _args):
                    return json.dumps({"resources": {"core": {"remaining": 5000, "reset": int(time.time()) + 3600}}})

                def _git_remote(self, args, cwd=None, timeout=None, allow_during_cleanup=False):
                    if args and args[0] == "push" and not seen_first_push[0]:
                        seen_first_push[0] = True
                        push_entered.set()
                        push_release.wait(timeout=5.0)
                    return _git(Path(cwd or repo), *args)

            from scripts.ci._release_train_promotion_split_helpers import CleanupWAL
            from scripts.ci.release_train_promotion_entry import _StagingRefManager
            wal = CleanupWAL(wal_dir, repo_dir=str(repo))
            mgr = _StagingRefManager(
                _SlowPushGH(), repo_dir=str(repo),
                staging_prefix="release-staging/split-midpush",
                required_checks=["PR Gate"], timeout_per_pr=10,
                wait_for_checks=lambda *_a, **_kw: (True, []),
                preverified_ci_shas=None, wal=wal,
            )
            outcome: List[str] = []

            def _run_lane() -> None:
                try:
                    mgr.verify_candidate_ci_isolated(sha, [], lane_id="bisect-R", stagger_seconds=0.0)
                    outcome.append("returned")
                except RunCancelledError:
                    outcome.append("cancelled")

            th = threading.Thread(target=_run_lane, daemon=True)
            th.start()
            self.assertTrue(push_entered.wait(timeout=5.0))
            # Simulate parent detach cleanup + WAL finalize BEFORE the slow push finishes (no SIGTERM guard).
            mgr.cleanup(budget_seconds=2.0)
            self.assertTrue(wal.finalize_if_empty())
            push_release.set()
            th.join(timeout=5.0)
            self.assertEqual(outcome, ["cancelled"])
            self.assertEqual(mgr.in_flight_branches, set())
            self.assertEqual(_git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*").strip(), "")
            self.assertEqual(list(wal_dir.rglob("*.json")) if wal_dir.exists() else [], [])

    def test_abort_closed_push_transient_ls_remote_error_retains_tracking_and_wal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            repo = root / "repo"
            wal_dir = root / "wal"
            _git(root, "init", "--bare", str(bare))
            _git(root, "init", "-b", "main", str(repo))
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "f.txt")
            _git(repo, "commit", "-m", "base")
            sha = _git(repo, "rev-parse", "HEAD").lower()
            _git(repo, "remote", "add", "origin", str(bare))

            fail_ls_remote = [False]
            saw_push = [False]
            ls_remote_failures = [0]
            mgr_ref: List[entry._StagingRefManager] = []

            class _TransientLsRemoteGH:
                def _run(self, _args):
                    return json.dumps({"resources": {"core": {"remaining": 5000, "reset": int(time.time()) + 3600}}})

                def _git_remote(self, args, cwd=None, timeout=None, allow_during_cleanup=False):
                    if args and args[0] == "ls-remote" and fail_ls_remote[0]:
                        ls_remote_failures[0] += 1
                        raise RuntimeError("transient ls-remote failure")
                    if args and args[0] == "push" and not saw_push[0]:
                        saw_push[0] = True
                        fail_ls_remote[0] = True
                        # Close manager mid-push while ls-remote transiently fails so cleanup() cannot pop.
                        mgr_ref[0].cleanup(budget_seconds=2.0)
                    return _git(Path(cwd or repo), *args)

            wal = CleanupWAL(wal_dir, repo_dir=str(repo))
            mgr = entry._StagingRefManager(
                _TransientLsRemoteGH(), repo_dir=str(repo),
                staging_prefix="release-staging/split-abort-retain",
                required_checks=["PR Gate"], timeout_per_pr=10,
                wait_for_checks=lambda *_a, **_kw: (True, []),
                preverified_ci_shas=None, wal=wal,
            )
            mgr_ref.append(mgr)

            with self.assertRaises(RunCancelledError):
                mgr._push_lane_branch(sha, set_as_active=False)

            self.assertGreaterEqual(ls_remote_failures[0], 2)
            self.assertEqual(mgr.in_flight_branches, set())
            self.assertEqual(len(mgr.tracked_remote_branches), 1)
            retained_branch, retained_shas = next(iter(mgr.tracked_remote_branches.items()))
            self.assertEqual(retained_shas, {sha})
            self.assertFalse(wal.finalize_if_empty())
            # Once ls-remote recovers, a follow-up cleanup() deletes the branch and clears WAL.
            fail_ls_remote[0] = False
            mgr.cleanup(budget_seconds=5.0)
            self.assertEqual(mgr.tracked_remote_branches, {})
            self.assertTrue(wal.finalize_if_empty())
            self.assertNotIn(
                retained_branch,
                _git(bare, "ls-remote", "--heads", str(bare), "refs/heads/release-staging/*"),
            )

    def test_push_lane_branch_concurrent_cleanup_pop_preserves_lease_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "remote.git"
            repo = root / "repo"
            wal_dir = root / "wal"
            _git(root, "init", "--bare", str(bare))
            _git(root, "init", "-b", "main", str(repo))
            (repo / "f.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "f.txt")
            _git(repo, "commit", "-m", "base")
            sha = _git(repo, "rev-parse", "HEAD").lower()
            _git(repo, "checkout", "-q", "-b", "other")
            (repo / "f.txt").write_text("competing\n", encoding="utf-8")
            _git(repo, "commit", "-am", "competing")
            other_sha = _git(repo, "rev-parse", "HEAD").lower()
            _git(repo, "checkout", "-q", "main")
            _git(repo, "remote", "add", "origin", str(bare))

            saw_push = [False]
            popped_before_push = [False]
            seen_branch: List[str] = []
            mgr_ref: List[entry._StagingRefManager] = []

            class _LeaseRaceGH:
                def _run(self, _args):
                    return json.dumps({"resources": {"core": {"remaining": 5000, "reset": int(time.time()) + 3600}}})

                def _git_remote(self, args, cwd=None, timeout=None, allow_during_cleanup=False):
                    if args and args[0] == "push" and not saw_push[0]:
                        saw_push[0] = True
                        refspec = str(args[-1])
                        target_ref = refspec.split(":", 1)[1]
                        target_branch = target_ref.removeprefix("refs/heads/")
                        seen_branch.append(target_branch)
                        # cleanup() sees absent remote ref, clears WAL, and pops target_branch before git push fails.
                        mgr_ref[0].cleanup(budget_seconds=2.0)
                        popped_before_push[0] = target_branch not in mgr_ref[0].tracked_remote_branches
                        # Create a real competing ref on bare so the queued --force-with-lease push rejects.
                        _git(repo, "push", "origin", f"{other_sha}:{target_ref}")
                    proc = subprocess.run(
                        ["git", *args], cwd=str(cwd or repo), capture_output=True, text=True, check=False, timeout=timeout or 30,
                    )
                    if proc.returncode != 0:
                        raise RuntimeError(f"git {args} failed: {proc.stderr}")
                    return proc.stdout

            wal = CleanupWAL(wal_dir, repo_dir=str(repo))
            mgr = entry._StagingRefManager(
                _LeaseRaceGH(), repo_dir=str(repo),
                staging_prefix="release-staging/split-lease-race",
                required_checks=["PR Gate"], timeout_per_pr=10,
                wait_for_checks=lambda *_a, **_kw: (True, []),
                preverified_ci_shas=None, wal=wal,
            )
            mgr_ref.append(mgr)

            with self.assertRaises(RuntimeError) as ctx:
                mgr._push_lane_branch(sha, set_as_active=False)

            self.assertTrue(popped_before_push[0])
            self.assertTrue(entry._is_lease_rejection(ctx.exception), f"unexpected push error: {ctx.exception}")
            self.assertEqual(mgr.in_flight_branches, set())
            self.assertNotIn(seen_branch[0], mgr.tracked_remote_branches)
            self.assertTrue(wal.finalize_if_empty())

    def test_probe_unit_pair_finally_preserves_cancelled_error_on_dirty_cherry_pick(self) -> None:
        from unittest import mock as _mock
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _git(repo, "init", "-b", "main")
            (repo / "c.txt").write_text("base\n", encoding="utf-8")
            _git(repo, "add", "c.txt")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "-b", "staging", base_sha)
            (repo / "c.txt").write_text("ours\n", encoding="utf-8")
            _git(repo, "commit", "-am", "ours")
            ours_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "-b", "theirs", base_sha)
            (repo / "c.txt").write_text("theirs\n", encoding="utf-8")
            _git(repo, "commit", "-am", "theirs")
            theirs_sha = _git(repo, "rev-parse", "HEAD")
            _git(repo, "checkout", "-q", "staging")
            # Create real conflicted cherry-pick state (CHERRY_PICK_HEAD + unmerged index).
            cp = subprocess.run(["git", "cherry-pick", theirs_sha], cwd=str(repo), capture_output=True, text=True)
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue((repo / ".git" / "CHERRY_PICK_HEAD").exists())

            from types import SimpleNamespace
            cand1 = SimpleNamespace(pr_number=1, sha=ours_sha)
            cand2 = SimpleNamespace(pr_number=2, sha=ours_sha)
            reset_calls: List[bool] = []
            orig_reset = iso._checkout_reset_staging
            def _spy_reset(*args, **kwargs):
                reset_calls.append(bool(kwargs.get("allow_during_cleanup")))
                return orig_reset(*args, **kwargs)
            with _mock.patch.dict(os.environ, {"AIMBA_BISECT_PARALLEL_CI": "1", "AIMBA_BISECT_PARALLEL_LANES": "2"}, clear=False):
                with _mock.patch.object(iso, "_prescreen_chunk_replay_conflicts", side_effect=lambda **kw: (list(kw["chunk_units"]), [])):
                    with _mock.patch.object(iso, "_checkout_reset_staging", side_effect=_spy_reset):
                        with _mock.patch.object(iso, "_replay_subset_locally", side_effect=RunCancelledError("mid-cp")):
                            with _mock.patch.object(iso, "run_bisect_probe", side_effect=lambda units, probe_subset, subset_key, probe_pair: (probe_pair([units[0]], [units[1]]), [], {})):
                                with self.assertRaises(RunCancelledError):
                                    iso._run_chunk_bisect_and_verify(
                                        chunk_units=[(cand1,), (cand2,)],
                                        chunk_base=base_sha,
                                        repo_dir=str(repo),
                                        staging_branch="staging",
                                        candidate_commits={(1, ours_sha): [ours_sha], (2, ours_sha): [ours_sha]},
                                        orig_order={(1, ours_sha): 0, (2, ours_sha): 1},
                                        total_candidates=2,
                                        verify_candidate_ci=lambda *_a, **_kw: (True, []),
                                        isolated_failure_cls=lambda **kw: kw,
                                    )
            self.assertEqual(reset_calls, [True])
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), base_sha)
            self.assertFalse((repo / ".git" / "CHERRY_PICK_HEAD").exists())


if __name__ == "__main__":
    unittest.main()
