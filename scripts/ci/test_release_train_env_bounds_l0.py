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
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_CI_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _release_train_turbo_helpers as helpers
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
        finally:
            try:
                os.killpg(proc2.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc2.wait(timeout=1.0)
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


if __name__ == "__main__":
    unittest.main()
