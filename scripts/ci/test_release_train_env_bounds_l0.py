#!/usr/bin/env python3
"""Unit tests for L0 bounded env parameter validation and fail-closed startup guards."""
from __future__ import annotations

import os
import contextlib
import io
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_CI_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _release_train_diff_fingerprint as diff_fp
from scripts.ci import _release_train_turbo_helpers as helpers
from scripts.ci import _release_train_turbo_runtime as turbo_runtime
from scripts.ci import release_train_selection as sel
from scripts.ci import release_train_signal_guard as sig_guard
from scripts.ci import release_train_turbo as turbo


class BoundedEnvParamsL0Test(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="art-env-bounds-l0-")
        self.tmp = Path(self._td.name)
        self.lock_file = str(self.tmp / "release-train.lock")
        self.digest_path = self.tmp / "baseline_digest.md"

    def tearDown(self) -> None:
        self._td.cleanup()

    def _make_sup(self, **kwargs) -> turbo.TurboSupervisor:
        return turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("true",),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
            **kwargs,
        )

    def test_release_protection_ttl_fail_closed_at_helper_and_startup(self) -> None:
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": ""}, clear=False):
            self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 300.0)
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "0"}, clear=False):
            self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 0.0)
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "3600"}, clear=False):
            self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 3600.0)

        for bad in ("abc", "nan", "inf", "-inf", "-0.1", "3600.1"):
            with self.subTest(bad=bad):
                with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": bad}, clear=False):
                    with self.assertRaises(ValueError):
                        helpers._resolve_release_protection_ttl_seconds()
                    with self.assertRaises(ValueError):
                        helpers._reconcile_active_release_protection(
                            "oahcom/AiMemoryBrainArchitecture",
                            "release/2026-12-19",
                            self.tmp,
                            dry_run=False,
                        )
                    with self.assertRaises(ValueError):
                        self._make_sup()

    def test_turbo_poll_envs_reject_tiny_busy_loop_values_while_allowing_explicit_test_overrides(self) -> None:
        tiny_env_cases = [
            {turbo.IDLE_POLL_SECONDS_ENV: "1e-9"},
            {turbo.IDLE_POLL_SECONDS_ENV: "0.5"},
            {turbo.TRANSIENT_BASE_SECONDS_ENV: "1e-9"},
            {turbo.TRANSIENT_BASE_SECONDS_ENV: "0.5"},
            {turbo.TRANSIENT_MAX_SECONDS_ENV: "1e-9"},
            {turbo.TRANSIENT_MAX_SECONDS_ENV: "0.5"},
            {turbo.PERMANENT_POLL_SECONDS_ENV: "1e-9"},
            {turbo.PERMANENT_POLL_SECONDS_ENV: "0.5"},
            {turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "1e-9"},
            {turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "0.05"},
        ]
        for bad_env in tiny_env_cases:
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, bad_env, clear=False):
                    with self.assertRaises(ValueError):
                        self._make_sup()

        # Explicit constructor parameters still accept small positive floats for unit tests
        sup = self._make_sup(
            idle_poll_seconds=0.01,
            transient_base_seconds=0.01,
            transient_max_seconds=0.05,
            permanent_poll_seconds=0.01,
            gh_query_timeout_seconds=0.05,
        )
        self.assertEqual(sup.idle_poll_seconds, 0.01)
        self.assertEqual(sup.transient_base_seconds, 0.01)
        self.assertEqual(sup.transient_max_seconds, 0.05)
        self.assertEqual(sup.permanent_poll_seconds, 0.01)
        self.assertEqual(sup.gh_query_timeout_seconds, 0.05)

    def test_turbo_max_cycles_bounded_validation(self) -> None:
        self.assertIsNone(helpers.resolve_max_cycles(None))
        self.assertEqual(helpers.resolve_max_cycles(1), 1)
        self.assertEqual(helpers.resolve_max_cycles(100000), 100000)
        for bad in (0, -1, 100001, True, False, "5"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    helpers.resolve_max_cycles(bad)  # type: ignore[arg-type]

        sup = self._make_sup()
        with self.assertRaises(ValueError):
            sup.run_forever(max_cycles=0)
        with self.assertRaises(ValueError):
            sup.run_forever(max_cycles=100001)
        with self.assertRaises(ValueError):
            turbo.main(["--max-cycles", "0"])
        with self.assertRaises(ValueError):
            turbo.main(["--max-cycles", "100001"])

    def test_turbo_rate_limit_clamp_uses_bounded_env_params(self) -> None:
        env = {
            turbo.RATE_LIMIT_MIN_SECONDS_ENV: "45",
            turbo.RATE_LIMIT_MAX_SECONDS_ENV: "120",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            sup = self._make_sup(
                run_cycle_fn=lambda _cmd, _d: (
                    2,
                    '{"status":"blocked","blocked":true,"promoted":false,"retry_class":"blocked_transient","blocker_kind":"rate_limit","retry_after_seconds":999}',
                    "",
                ),
                fetch_work_identity_fn=lambda d: turbo.WorkIdentity(d, "a" * 40, f"release/{d}", "b" * 40, (1,)),
                health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            )
            action, delay = sup.run_once()
            self.assertEqual(action, "backoff_transient:rate_limit")
            self.assertEqual(delay, 120.0)

        for bad_env in (
            {turbo.RATE_LIMIT_MIN_SECONDS_ENV: "1e-9"},
            {turbo.RATE_LIMIT_MIN_SECONDS_ENV: "nan"},
            {turbo.RATE_LIMIT_MAX_SECONDS_ENV: "86401"},
            {turbo.RATE_LIMIT_MIN_SECONDS_ENV: "300", turbo.RATE_LIMIT_MAX_SECONDS_ENV: "100"},
        ):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, bad_env, clear=False):
                    with self.assertRaises(ValueError):
                        self._make_sup()

    def test_signal_guard_bounded_env_params_and_fail_closed(self) -> None:
        env = {
            sig_guard.ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS: "18.5",
            sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS: "4.5",
            sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "3.5",
            sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "6.0",
            sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "2.0",
            sig_guard.ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS: "0.2",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            guard = sig_guard.ShutdownSignalGuard(install_handlers=False)
            self.assertEqual(guard.cleanup_budget_seconds, 18.5)
            self.assertEqual(guard.child_terminate_grace_seconds, 4.5)
            self.assertEqual(sig_guard.resolve_subprocess_terminate_grace_seconds(), 3.5)
            self.assertEqual(sig_guard.resolve_signal_guard_sigkill_wait_seconds(), 6.0)
            self.assertEqual(sig_guard.resolve_signal_guard_pgid_reap_seconds(), 2.0)
            self.assertEqual(sig_guard.resolve_signal_guard_poll_interval_seconds(), 0.2)

        for bad_env in (
            {sig_guard.ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS: "1e-9"},
            {sig_guard.ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS: "91"},
            {sig_guard.ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS: "nan"},
            {sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS: "0.01"},
            {sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS: "61"},
            {sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS: "abc"},
            {sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "0.01"},
            {sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "0.1"},
            {sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "0.01"},
            {sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS: "0.001"},
            {sig_guard.ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS: "nan"},
        ):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, bad_env, clear=False):
                    with self.assertRaises(ValueError):
                        sig_guard.ShutdownSignalGuard(install_handlers=False)

        with self.assertRaises(ValueError):
            sig_guard.resolve_subprocess_terminate_grace_seconds(env={sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "0.01"})
        with self.assertRaises(ValueError):
            sig_guard.resolve_signal_guard_sigkill_wait_seconds(env={sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "31"})
        with self.assertRaises(ValueError):
            sig_guard.resolve_signal_guard_pgid_reap_seconds(env={sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "0.01"})
        with self.assertRaises(ValueError):
            sig_guard.resolve_signal_guard_poll_interval_seconds(env={sig_guard.ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS: "0.001"})

    def test_run_cancellable_subprocess_eagerly_rejects_invalid_envs_before_popen(self) -> None:
        for bad_env in (
            {sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "nan"},
            {sig_guard.ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS: "nan"},
        ):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, bad_env, clear=False):
                    with mock.patch.object(sig_guard.subprocess, "Popen") as popen_mock:
                        with self.assertRaises(ValueError):
                            sig_guard.run_cancellable_subprocess([sys.executable, "-c", "pass"])
                        popen_mock.assert_not_called()

    def test_turbo_supervisor_eagerly_rejects_invalid_stop_grace_and_pipe_drain_envs(self) -> None:
        for bad_env in (
            {turbo.STOP_GRACE_SECONDS_ENV: "4.9"},
            {turbo.STOP_GRACE_SECONDS_ENV: "120.1"},
            {turbo.STOP_GRACE_SECONDS_ENV: "nan"},
            {turbo.POST_EXIT_PIPE_DRAIN_SECONDS_ENV: "0.1"},
            {turbo.POST_EXIT_PIPE_DRAIN_SECONDS_ENV: "30.1"},
            {turbo.POST_EXIT_PIPE_DRAIN_SECONDS_ENV: "nan"},
        ):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, bad_env, clear=False):
                    with self.assertRaises(ValueError):
                        self._make_sup()

    def _spawn_real_pgid_with_grandchild(self, pid_file: Path) -> tuple[subprocess.Popen[str], int]:
        child_code = (
            "import pathlib, signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "pathlib.Path(sys.argv[1]).write_text(str(gc.pid), encoding='utf-8')\n"
            "time.sleep(60)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code, str(pid_file)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            process_group=0,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pid_file.is_file():
                raw = pid_file.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    return proc, int(raw)
            time.sleep(0.02)
        raise AssertionError("grandchild pid file was not written in time")

    @staticmethod
    def _wait_pgid_and_pid_dead(pgid: int, grandchild_pid: int, timeout: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pg_alive = sig_guard._pgid_is_alive(pgid)
            try:
                os.kill(grandchild_pid, 0)
                gc_alive = True
            except ProcessLookupError:
                gc_alive = False
            if not pg_alive and not gc_alive:
                return
            time.sleep(0.02)
        raise AssertionError(f"process group pgid={pgid} or grandchild pid={grandchild_pid} survived teardown")

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_teardown_survives_mutated_nan_env_and_reaps_real_process_group(self) -> None:
        # 1. terminate_process_group with mutated nan teardown env vars
        pid_file_1 = self.tmp / "gc1.pid"
        proc1, gc1 = self._spawn_real_pgid_with_grandchild(pid_file_1)
        try:
            mutated = {
                sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "nan",
                sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "nan",
            }
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, mutated, clear=False), contextlib.redirect_stderr(stderr_buf):
                sig_guard.terminate_process_group(proc1, pgid=proc1.pid, grace_seconds=0.1)
            self.assertIsNotNone(proc1.poll())
            self._wait_pgid_and_pid_dead(proc1.pid, gc1)
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS, stderr_buf.getvalue())
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS, stderr_buf.getvalue())
        finally:
            try:
                os.killpg(proc1.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc1.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass

        # 2. ChildProcessRegistry.terminate_all with mutated nan teardown env vars
        pid_file_2 = self.tmp / "gc2.pid"
        proc2, gc2 = self._spawn_real_pgid_with_grandchild(pid_file_2)
        try:
            registry = sig_guard.ChildProcessRegistry()
            registry.register(proc2, pgid=proc2.pid)
            mutated = {
                sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "nan",
                sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "nan",
            }
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, mutated, clear=False), contextlib.redirect_stderr(stderr_buf):
                terminated = registry.terminate_all(grace_seconds=0.2)
            self.assertEqual(terminated, 1)
            self.assertEqual(registry.active_pids(), set())
            self.assertIsNotNone(proc2.poll())
            self._wait_pgid_and_pid_dead(proc2.pid, gc2)
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS, stderr_buf.getvalue())
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS, stderr_buf.getvalue())
        finally:
            try:
                os.killpg(proc2.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc2.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass

        # 3. ChildProcessRegistry.terminate_all with all three teardown env vars mutated to nan (no explicit overrides)
        proc3 = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            process_group=0,
        )
        try:
            registry3 = sig_guard.ChildProcessRegistry()
            registry3.register(proc3, pgid=proc3.pid)
            mutated_all = {
                sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS: "nan",
                sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "nan",
                sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "nan",
            }
            stderr_buf3 = io.StringIO()
            with mock.patch.dict(os.environ, mutated_all, clear=False), contextlib.redirect_stderr(stderr_buf3):
                terminated3 = registry3.terminate_all()
            self.assertEqual(terminated3, 1)
            self.assertEqual(registry3.active_pids(), set())
            self.assertIsNotNone(proc3.poll())
            self.assertFalse(sig_guard._pgid_is_alive(proc3.pid))
            err3 = stderr_buf3.getvalue()
            self.assertIn(sig_guard.ENV_CHILD_TERMINATE_GRACE_SECONDS, err3)
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS, err3)
            self.assertIn(sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS, err3)
        finally:
            try:
                os.killpg(proc3.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc3.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass

    def _spawn_leader_exits_grandchild_survives(self, pid_file: Path) -> tuple[subprocess.Popen[str], int]:
        child_code = (
            "import pathlib, subprocess, sys\n"
            "gc = subprocess.Popen([\n"
            "    sys.executable, '-c',\n"
            "    'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)'\n"
            "])\n"
            "pathlib.Path(sys.argv[1]).write_text(str(gc.pid), encoding='utf-8')\n"
            "sys.exit(0)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code, str(pid_file)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            process_group=0,
        )
        self.assertEqual(proc.wait(timeout=5.0), 0)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if pid_file.is_file():
                raw = pid_file.read_text(encoding="utf-8").strip()
                if raw.isdigit():
                    return proc, int(raw)
            time.sleep(0.02)
        raise AssertionError("grandchild pid file was not written in time")

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_terminate_all_reaps_multiple_groups_where_leader_exits_and_grandchild_survives(self) -> None:
        spawned: list[tuple[subprocess.Popen[str], int]] = []
        registry = sig_guard.ChildProcessRegistry()
        try:
            for idx in range(3):
                proc, gc_pid = self._spawn_leader_exits_grandchild_survives(self.tmp / f"orphan_gc_{idx}.pid")
                self.assertIsNotNone(proc.poll())
                self.assertTrue(sig_guard._pgid_is_alive(proc.pid))
                registry.register(proc, pgid=proc.pid)
                spawned.append((proc, gc_pid))

            terminated = registry.terminate_all(
                grace_seconds=0.2,
                sigkill_wait_seconds=0.5,
                pgid_reap_seconds=0.5,
            )
            self.assertEqual(terminated, 3)
            self.assertEqual(registry.active_pids(), set())
            for proc, gc_pid in spawned:
                self._wait_pgid_and_pid_dead(proc.pid, gc_pid)
        finally:
            for proc, _gc_pid in spawned:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_terminate_all_enforces_shared_deadline_across_multiple_groups(self) -> None:
        class _UnkillableProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid

            def poll(self) -> None:
                return None

            def terminate(self) -> None:
                pass

            def kill(self) -> None:
                pass

            def wait(self, timeout: float | None = None) -> int:
                sleep_for = 0.05 if timeout is None else max(0.0, timeout)
                time.sleep(sleep_for)
                raise subprocess.TimeoutExpired(cmd="stub", timeout=sleep_for)

        registry = sig_guard.ChildProcessRegistry()
        fake_pids = {900001, 900002, 900003, 900004}
        for pid in sorted(fake_pids):
            registry.register(_UnkillableProc(pid), pgid=pid)  # type: ignore[arg-type]

        stderr_buf = io.StringIO()
        t0 = time.monotonic()
        with (
            mock.patch.object(sig_guard, "_pgid_is_alive", return_value=True),
            mock.patch.object(sig_guard, "_kill_pgid_best_effort"),
            contextlib.redirect_stderr(stderr_buf),
        ):
            with self.assertRaises(sig_guard.UnreapedChildProcessError) as ctx:
                registry.terminate_all(
                    grace_seconds=0.2,
                    sigkill_wait_seconds=0.4,
                    pgid_reap_seconds=0.1,
                )
        elapsed = time.monotonic() - t0

        # Shared budget is 0.2 (grace) + 0.5 (sigkill_wait + pgid_reap) = 0.7s,
        # strictly less than sequential 4 * 0.4s = 1.6s.
        self.assertGreaterEqual(elapsed, 0.45)
        self.assertLess(elapsed, 1.3)
        self.assertIsInstance(ctx.exception, RuntimeError)
        self.assertEqual(registry.active_pids(), fake_pids)
        err_text = stderr_buf.getvalue()
        self.assertIn("4/4", err_text)
        for pid in fake_pids:
            self.assertIn(f"pid={pid}", err_text)

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_terminate_all_keeps_unreaped_pgid_tracked_and_raises_while_reaping_clean_group(self) -> None:
        proc_ok, gc_ok = self._spawn_real_pgid_with_grandchild(self.tmp / "ok_gc.pid")
        proc_stuck, gc_stuck = self._spawn_real_pgid_with_grandchild(self.tmp / "stuck_gc.pid")
        real_pgid_is_alive = sig_guard._pgid_is_alive

        def _fake_pgid_is_alive(pgid: int) -> bool:
            if pgid == proc_stuck.pid:
                return True
            return real_pgid_is_alive(pgid)

        registry = sig_guard.ChildProcessRegistry()
        registry.register(proc_ok, pgid=proc_ok.pid)
        registry.register(proc_stuck, pgid=proc_stuck.pid)

        stderr_buf = io.StringIO()
        try:
            with (
                mock.patch.object(sig_guard, "_pgid_is_alive", side_effect=_fake_pgid_is_alive),
                contextlib.redirect_stderr(stderr_buf),
            ):
                with self.assertRaises(sig_guard.UnreapedChildProcessError):
                    registry.terminate_all(
                        grace_seconds=0.2,
                        sigkill_wait_seconds=0.15,
                        pgid_reap_seconds=0.1,
                    )
            self.assertEqual(registry.active_pids(), {proc_stuck.pid})
            self.assertIsNotNone(proc_ok.poll())
            self._wait_pgid_and_pid_dead(proc_ok.pid, gc_ok)
            err_text = stderr_buf.getvalue()
            self.assertIn(f"pid={proc_stuck.pid}", err_text)
            self.assertIn("pgid_alive=True", err_text)
        finally:
            for proc, gc_pid in ((proc_ok, gc_ok), (proc_stuck, gc_stuck)):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
                try:
                    os.kill(gc_pid, signal.SIGKILL)
                except OSError:
                    pass

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_terminate_process_group_raises_unreaped_and_run_cancellable_keeps_registered(self) -> None:
        # (a1) Direct terminate_process_group raises UnreapedChildProcessError when PGID survives past kill_deadline
        proc1, gc1 = self._spawn_real_pgid_with_grandchild(self.tmp / "tpg_stuck.pid")
        stderr_buf1 = io.StringIO()
        try:
            with (
                mock.patch.object(sig_guard, "_pgid_is_alive", return_value=True),
                contextlib.redirect_stderr(stderr_buf1),
            ):
                with self.assertRaises(sig_guard.UnreapedChildProcessError):
                    sig_guard.terminate_process_group(
                        proc1,
                        pgid=proc1.pid,
                        grace_seconds=0.05,
                        sigkill_wait_seconds=0.1,
                        pgid_reap_seconds=0.05,
                    )
            err1 = stderr_buf1.getvalue()
            self.assertIn(f"pid={proc1.pid}", err1)
            self.assertIn("pgid_alive=True", err1)
        finally:
            try:
                os.killpg(proc1.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc1.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                pass
            try:
                os.kill(gc1, signal.SIGKILL)
            except OSError:
                pass

        # (a2) run_cancellable_subprocess retains proc in active_guard.registry when PGID remains alive
        guard = sig_guard.ShutdownSignalGuard(install_handlers=False)
        captured_procs: list[subprocess.Popen[str]] = []
        real_popen = sig_guard.subprocess.Popen

        def _spy_popen(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            captured_procs.append(p)
            return p

        stderr_buf2 = io.StringIO()
        try:
            with (
                mock.patch.object(sig_guard.subprocess, "Popen", side_effect=_spy_popen),
                mock.patch.object(sig_guard, "_pgid_is_alive", return_value=True),
                contextlib.redirect_stderr(stderr_buf2),
            ):
                with self.assertRaises(sig_guard.UnreapedChildProcessError):
                    sig_guard.run_cancellable_subprocess(
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        timeout=0.05,
                        guard=guard,
                        grace_seconds=0.05,
                        poll_interval=0.02,
                    )
            self.assertEqual(len(captured_procs), 1)
            spawned_pid = captured_procs[0].pid
            self.assertIn(spawned_pid, guard.registry.active_pids())
            # Once real _pgid_is_alive is restored, terminate_all cleanly reaps & unregisters it
            reaped = guard.registry.terminate_all(
                grace_seconds=0.2,
                sigkill_wait_seconds=0.5,
                pgid_reap_seconds=0.2,
            )
            self.assertEqual(reaped, 1)
            self.assertEqual(guard.registry.active_pids(), set())
        finally:
            for p in captured_procs:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_run_cancellable_subprocess_bounds_terminate_process_group_to_cleanup_budget(self) -> None:
        env = {
            sig_guard.ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS: "10.0",
            sig_guard.ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS: "5.0",
            sig_guard.ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS: "8.0",
            sig_guard.ENV_SIGNAL_GUARD_PGID_REAP_SECONDS: "4.0",
        }
        recorded_kwargs: list[dict[str, object]] = []
        real_tpg = sig_guard.terminate_process_group

        def _spy_tpg(proc, **kwargs):
            recorded_kwargs.append(dict(kwargs))
            return real_tpg(proc, **kwargs)

        with mock.patch.dict(os.environ, env, clear=False):
            guard = sig_guard.ShutdownSignalGuard(install_handlers=False)
            # Simulate a tight remaining cleanup budget (0.35s left) during cancellation
            guard.request_cancel(signal.SIGTERM)
            guard._shutdown_deadline = time.monotonic() + 0.35
            with mock.patch.object(sig_guard, "terminate_process_group", side_effect=_spy_tpg):
                with self.assertRaises(subprocess.TimeoutExpired):
                    sig_guard.run_cancellable_subprocess(
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        timeout=0.05,
                        guard=guard,
                        poll_interval=0.02,
                        allow_during_cleanup=True,
                    )

        self.assertEqual(len(recorded_kwargs), 1)
        call = recorded_kwargs[0]
        eff_grace = float(call["grace_seconds"])  # type: ignore[arg-type]
        eff_sigkill = float(call["sigkill_wait_seconds"])  # type: ignore[arg-type]
        eff_pgid_reap = float(call["pgid_reap_seconds"])  # type: ignore[arg-type]
        self.assertLessEqual(eff_grace, 0.35)
        self.assertGreaterEqual(eff_grace, 0.1)
        self.assertEqual(eff_sigkill, 0.1)
        self.assertEqual(eff_pgid_reap, 0.05)
        self.assertEqual(guard.registry.active_pids(), set())

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_child_process_registry_rejects_concurrent_register_during_terminate_all(self) -> None:
        proc_a = subprocess.Popen(
            [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            process_group=0,
        )
        proc_late = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            process_group=0,
        )
        registry = sig_guard.ChildProcessRegistry()
        registry.register(proc_a, pgid=proc_a.pid)

        in_teardown = threading.Event()
        allow_finish = threading.Event()
        real_pgid_is_alive = sig_guard._pgid_is_alive

        def _gated_pgid_is_alive(pgid: int) -> bool:
            if pgid == proc_a.pid and not in_teardown.is_set():
                in_teardown.set()
                allow_finish.wait(timeout=2.0)
            return real_pgid_is_alive(pgid)

        term_result: list[int] = []
        term_error: list[BaseException] = []

        def _run_terminate() -> None:
            try:
                term_result.append(
                    registry.terminate_all(
                        grace_seconds=0.2,
                        sigkill_wait_seconds=0.5,
                        pgid_reap_seconds=0.2,
                    )
                )
            except BaseException as exc:
                term_error.append(exc)

        try:
            with mock.patch.object(sig_guard, "_pgid_is_alive", side_effect=_gated_pgid_is_alive):
                t = threading.Thread(target=_run_terminate)
                t.start()
                self.assertTrue(in_teardown.wait(timeout=2.0))
                with self.assertRaises(sig_guard.RunCancelledError):
                    registry.register(proc_late, pgid=proc_late.pid)
                self.assertNotIn(proc_late.pid, registry.active_pids())
                allow_finish.set()
                t.join(timeout=5.0)
            self.assertEqual(term_error, [])
            self.assertEqual(term_result, [1])
            self.assertEqual(registry.active_pids(), set())
            # After terminate_all completes, subsequent cleanup registration is permitted again
            registry.register(proc_late, pgid=proc_late.pid)
            self.assertEqual(registry.active_pids(), {proc_late.pid})
            self.assertEqual(registry.terminate_all(grace_seconds=0.2), 1)
            self.assertEqual(registry.active_pids(), set())
        finally:
            allow_finish.set()
            for p in (proc_a, proc_late):
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

    def test_max_commits_per_batch_upper_bound_fail_closed(self) -> None:
        self.assertEqual(sel.resolve_max_commits(0), 0)
        self.assertEqual(sel.resolve_max_commits(500), 500)
        with mock.patch.dict(os.environ, {sel.MAX_COMMITS_ENV_VAR: "500"}, clear=False):
            self.assertEqual(sel.resolve_max_commits(), 500)
        with mock.patch.dict(os.environ, {sel.MAX_COMMITS_ENV_VAR: "0"}, clear=False):
            self.assertEqual(sel.resolve_max_commits(), 0)

        for bad in (501, 999999, -1, True, False):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    sel.resolve_max_commits(bad)  # type: ignore[arg-type]
        for bad_env in ("501", "999999", "-1", "abc", "nan", "２", "١٢"):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, {sel.MAX_COMMITS_ENV_VAR: bad_env}, clear=False):
                    with self.assertRaises(ValueError):
                        sel.resolve_max_commits()

    def test_unreaped_child_process_error_unified_identity_and_propagation(self) -> None:
        self.assertIs(sig_guard.UnreapedChildProcessError, turbo_runtime.UnreapedChildProcessError)
        self.assertIs(sig_guard.UnreapedChildProcessError, helpers.UnreapedChildProcessError)

        e_msg = sig_guard.UnreapedChildProcessError("stuck pgid")
        self.assertIsNone(e_msg.pid)
        self.assertIsNone(e_msg.timeout_seconds)
        self.assertEqual(str(e_msg), "stuck pgid")

        e_pid = sig_guard.UnreapedChildProcessError(4242, 2.5)
        self.assertEqual(e_pid.pid, 4242)
        self.assertEqual(e_pid.timeout_seconds, 2.5)
        self.assertIn("pid=4242", str(e_pid))

        class _BoomGH:
            def __init__(self, _repo: str, *, dry_run: bool = False) -> None:
                pass

            def branch_exists(self, _branch: str) -> bool:
                raise sig_guard.UnreapedChildProcessError("unreaped child during gh check")

        with mock.patch.object(sel, "load_required_checks", return_value=["ci"]):
            with self.assertRaises(sig_guard.UnreapedChildProcessError):
                helpers._reconcile_active_release_protection(
                    "oahcom/AiMemoryBrainArchitecture",
                    "release/2026-12-19",
                    self.tmp,
                    dry_run=False,
                    gh_cli_factory=_BoomGH,
                )

        sup = self._make_sup(
            run_cycle_fn=lambda _cmd, _d: (_ for _ in ()).throw(
                sig_guard.UnreapedChildProcessError("unreaped without pid")
            ),
            fetch_work_identity_fn=lambda d: turbo.WorkIdentity(d, "a" * 40, f"release/{d}", "b" * 40, (1,)),
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
        )
        stdout_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf):
            rc = sup.run_forever(max_cycles=1)
        self.assertEqual(rc, 1)
        self.assertIn("event=unreaped_child_process_fatal pid=unknown timeout_seconds=unknown", stdout_buf.getvalue())

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_run_binary_cancellable_git_register_cancel_and_unreaped_pgid(self) -> None:
        # (a) Concurrent register() raising RunCancelledError cleans up spawned proc & closes streams
        guard_a = sig_guard.ShutdownSignalGuard(install_handlers=False)
        spawned_a: list[subprocess.Popen[bytes]] = []
        real_popen = diff_fp.subprocess.Popen

        def _spy_popen_a(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            spawned_a.append(p)
            return p

        unregister_mock = mock.Mock()
        try:
            with (
                mock.patch.object(diff_fp.subprocess, "Popen", side_effect=_spy_popen_a),
                mock.patch.object(guard_a.registry, "register", side_effect=sig_guard.RunCancelledError("teardown")),
                mock.patch.object(guard_a.registry, "unregister", unregister_mock),
            ):
                with self.assertRaises(sig_guard.RunCancelledError):
                    diff_fp._run_binary_cancellable_git(
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        timeout=5.0,
                        env=None,
                        guard=guard_a,
                    )
            self.assertEqual(len(spawned_a), 1)
            self.assertIsNotNone(spawned_a[0].poll())
            self.assertTrue(spawned_a[0].stdout is None or spawned_a[0].stdout.closed)
            self.assertTrue(spawned_a[0].stderr is None or spawned_a[0].stderr.closed)
            unregister_mock.assert_not_called()
        finally:
            for p in spawned_a:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass

        # (b) Budget-bounded terminate_process_group + retains unreaped PGID in registry on UnreapedChildProcessError
        guard_b = sig_guard.ShutdownSignalGuard(install_handlers=False)
        guard_b.request_cancel(signal.SIGTERM)
        guard_b._shutdown_deadline = time.monotonic() + 0.35
        spawned_b: list[subprocess.Popen[bytes]] = []
        tpg_kwargs: list[dict[str, object]] = []
        real_tpg = sig_guard.terminate_process_group

        def _spy_popen_b(*args, **kwargs):
            p = real_popen(*args, **kwargs)
            spawned_b.append(p)
            return p

        def _spy_tpg(proc, **kwargs):
            tpg_kwargs.append(dict(kwargs))
            return real_tpg(proc, **kwargs)

        stderr_buf = io.StringIO()
        try:
            with (
                mock.patch.object(diff_fp.subprocess, "Popen", side_effect=_spy_popen_b),
                mock.patch.object(diff_fp, "terminate_process_group", side_effect=_spy_tpg),
                mock.patch.object(sig_guard, "_pgid_is_alive", return_value=True),
                mock.patch.object(diff_fp, "_pgid_is_alive", return_value=True),
                mock.patch.object(guard_b, "is_cancelled", side_effect=[False, True]),
                contextlib.redirect_stderr(stderr_buf),
            ):
                with self.assertRaises(sig_guard.UnreapedChildProcessError):
                    diff_fp._run_binary_cancellable_git(
                        [sys.executable, "-c", "import time; time.sleep(60)"],
                        timeout=5.0,
                        env=None,
                        guard=guard_b,
                    )
            self.assertEqual(len(spawned_b), 1)
            self.assertEqual(len(tpg_kwargs), 1)
            self.assertLessEqual(float(tpg_kwargs[0]["grace_seconds"]), 0.35)  # type: ignore[arg-type]
            self.assertEqual(float(tpg_kwargs[0]["sigkill_wait_seconds"]), 0.1)  # type: ignore[arg-type]
            self.assertEqual(float(tpg_kwargs[0]["pgid_reap_seconds"]), 0.05)  # type: ignore[arg-type]
            self.assertTrue(spawned_b[0].stdout is None or spawned_b[0].stdout.closed)
            self.assertTrue(spawned_b[0].stderr is None or spawned_b[0].stderr.closed)
            self.assertIn(spawned_b[0].pid, guard_b.registry.active_pids())
            self.assertEqual(guard_b.registry.terminate_all(grace_seconds=0.2, sigkill_wait_seconds=0.5, pgid_reap_seconds=0.2), 1)
            self.assertEqual(guard_b.registry.active_pids(), set())
        finally:
            for p in spawned_b:
                try:
                    os.killpg(p.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass


if __name__ == "__main__":
    unittest.main()
