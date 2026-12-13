"""Unit tests for AIMBA_OWNER_MAX_WORKERS resolution and single-PR parallel owner dispatch."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import pr_preflight_cli
import release_train_owner_dispatch as rtod


class TestOwnerMaxWorkersConcurrency(unittest.TestCase):
    def test_resolve_owner_max_workers_bounds_and_defaults(self) -> None:
        self.assertEqual(rtod.resolve_owner_max_workers({}), rtod.DEFAULT_OWNER_MAX_WORKERS)
        self.assertEqual(rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": "11"}), 11)
        self.assertEqual(
            rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": "999"}),
            rtod.MAX_ALLOWED_OWNER_WORKERS,
        )
        for bad in ("", "0", "-3", "abc"):
            self.assertEqual(
                rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": bad}),
                rtod.DEFAULT_OWNER_MAX_WORKERS,
            )

    def test_dispatch_preflight_prompts_runs_owners_in_parallel_and_preserves_order(self) -> None:
        barrier = threading.Barrier(3, timeout=5.0)
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_run(argv, *, input_text, timeout_seconds, env, stop_requested_fn):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                barrier.wait()
            finally:
                with lock:
                    active -= 1
            return subprocess.CompletedProcess(argv, 0, stdout=f"ok:{input_text}", stderr="")

        plan = {
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "chief_owner": "A",
            "prompts": {
                "owner_B": {"prompt": "pB"},
                "owner_C": {"prompt": "pC"},
                "owner_D": {"prompt": "pD"},
            },
        }
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_MAX_WORKERS": "11"}, clear=False):
            with mock.patch(
                "scripts.ci._release_train_turbo_helpers.run_interruptible_subprocess",
                side_effect=fake_run,
            ):
                results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok")

        self.assertGreaterEqual(peak, 3)
        self.assertEqual(list(results.keys()), ["owner_B", "owner_C", "owner_D"])
        self.assertEqual(results["owner_C"]["stdout"], "ok:pC")

    def test_dispatch_preflight_prompts_respects_sequential_override(self) -> None:
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_run(argv, *, input, capture_output, text, timeout, check, env):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                return subprocess.CompletedProcess(argv, 0, stdout=f"seq:{input}", stderr="")
            finally:
                with lock:
                    active -= 1

        plan = {
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "chief_owner": "A",
            "prompts": {"owner_B": {"prompt": "pB"}, "owner_C": {"prompt": "pC"}},
        }
        with mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=fake_run):
            results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok", max_workers=1)

        self.assertEqual(peak, 1)
        self.assertEqual(list(results.keys()), ["owner_B", "owner_C"])

    def test_dispatch_stage1_module_owners_reads_env_when_omitted(self) -> None:
        captured: dict[str, int] = {}

        def fake_parallel(pending, *, owner_max_workers, abort_event, dispatch_one):
            captured["workers"] = owner_max_workers
            return {oid: (f"ok-{oid}", None) for oid, _, _ in pending}

        with mock.patch.dict(os.environ, {"AIMBA_OWNER_MAX_WORKERS": "11"}, clear=False):
            with mock.patch.object(rtod, "_execute_pending_stage1_parallel", side_effect=fake_parallel):
                out = rtod.dispatch_stage1_module_owners(
                    owner_prompts=[("B", "pB"), ("C", "pC")],
                    eval_argv=["echo"],
                    round_num=1,
                    last_good_sha="a" * 40,
                    session_db="/tmp/none.sqlite3",
                    base_forbidden_sessions=[],
                    verify_owner_session_fn=lambda *a, **k: (False, ""),
                    find_verified_owner_session_fn=lambda *a, **k: None,
                )

        self.assertEqual(captured["workers"], 11)
        self.assertEqual([oid for oid, _, _ in out], ["B", "C"])

    def _wait_for_pid_files(self, pid_dir: Path, expected: int, timeout: float = 5.0) -> list[int]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            files = sorted(pid_dir.glob("*.pid"))
            if len(files) >= expected:
                pids = [int(f.read_text(encoding="utf-8").strip()) for f in files]
                if all(p > 0 for p in pids):
                    return pids
            time.sleep(0.05)
        self.fail(f"timed out waiting for {expected} pid files in {pid_dir}")
        return []

    def _assert_pids_terminated(self, pids: list[int], timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        remaining = set(pids)
        while remaining and time.monotonic() < deadline:
            for pid in list(remaining):
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    remaining.discard(pid)
                except PermissionError:
                    remaining.discard(pid)
            if remaining:
                time.sleep(0.05)
        self.assertEqual(remaining, set(), f"child processes still alive: {remaining}")

    def test_dispatch_preflight_prompts_base_exception_aborts_real_workers_promptly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_dir = Path(tmp)
            child_script = (
                "import os, pathlib, sys, time; "
                "tag = sys.stdin.read().strip(); "
                f"pathlib.Path({str(pid_dir)!r}, tag + '.pid').write_text(str(os.getpid())); "
                "time.sleep(60)"
            )
            eval_cmd = f"{sys.executable} -c {child_script!r}"
            plan = {
                "base_sha": "a" * 40,
                "head_sha": "b" * 40,
                "chief_owner": "A",
                "prompts": {
                    "owner_B": {"prompt": "pB"},
                    "owner_C": {"prompt": "pC"},
                },
            }

            def _send_sigint_when_ready() -> None:
                self._wait_for_pid_files(pid_dir, 2)
                os.kill(os.getpid(), signal.SIGINT)

            trigger = threading.Thread(target=_send_sigint_when_ready, daemon=True)
            trigger.start()
            t0 = time.monotonic()
            try:
                with self.assertRaises(KeyboardInterrupt):
                    pr_preflight_cli.dispatch_preflight_prompts(
                        plan,
                        eval_cmd=eval_cmd,
                        timeout_seconds=7200,
                        max_workers=2,
                    )
            finally:
                trigger.join(timeout=5.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0)
            pids = self._wait_for_pid_files(pid_dir, 2)
            self._assert_pids_terminated(pids)

    def test_dispatch_preflight_prompts_stop_fn_aborts_real_parallel_workers_promptly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_dir = Path(tmp)
            child_script = (
                "import os, pathlib, sys, time; "
                "tag = sys.stdin.read().strip(); "
                f"pathlib.Path({str(pid_dir)!r}, tag + '.pid').write_text(str(os.getpid())); "
                "time.sleep(60)"
            )
            eval_cmd = f"{sys.executable} -c {child_script!r}"
            plan = {
                "base_sha": "a" * 40,
                "head_sha": "b" * 40,
                "chief_owner": "A",
                "prompts": {
                    "owner_B": {"prompt": "pB"},
                    "owner_C": {"prompt": "pC"},
                },
            }
            stop = {"flag": False}

            def _flip_stop_when_ready() -> None:
                self._wait_for_pid_files(pid_dir, 2)
                stop["flag"] = True

            trigger = threading.Thread(target=_flip_stop_when_ready, daemon=True)
            trigger.start()
            t0 = time.monotonic()
            try:
                with self.assertRaises(InterruptedError):
                    pr_preflight_cli.dispatch_preflight_prompts(
                        plan,
                        eval_cmd=eval_cmd,
                        timeout_seconds=7200,
                        stop_requested_fn=lambda: stop["flag"],
                        max_workers=2,
                    )
            finally:
                trigger.join(timeout=5.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0)
            pids = self._wait_for_pid_files(pid_dir, 2)
            self._assert_pids_terminated(pids)

    def test_dispatch_preflight_prompts_worker_timeout_cancels_peer_and_reaps_before_return(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_dir = Path(tmp)
            # pB ignores SIGTERM briefly (0.3s) so pool.shutdown(wait=False) would leave it alive at return.
            child_script = (
                "import os, pathlib, signal, sys, time; "
                "tag = sys.stdin.read().strip(); "
                "signal.signal(signal.SIGTERM, (lambda s, f: (time.sleep(0.3), sys.exit(0))) if tag == 'pB' else signal.SIG_DFL); "
                f"pathlib.Path({str(pid_dir)!r}, tag + '.pid').write_text(str(os.getpid())); "
                "time.sleep(60)"
            )
            eval_cmd = f"{sys.executable} -c {child_script!r}"
            plan = {
                "base_sha": "a" * 40,
                "head_sha": "b" * 40,
                "chief_owner": "A",
                "prompts": {
                    "owner_B": {"prompt": "pB"},
                    "owner_C": {"prompt": "pC"},
                },
            }
            t0 = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                pr_preflight_cli.dispatch_preflight_prompts(
                    plan,
                    eval_cmd=eval_cmd,
                    timeout_seconds=1,
                    max_workers=2,
                )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 8.0)
            pids = self._wait_for_pid_files(pid_dir, 2, timeout=0.5)
            for pid in pids:
                with self.assertRaises(ProcessLookupError, msg=f"child {pid} still alive at return boundary"):
                    os.kill(pid, 0)


if __name__ == "__main__":
    unittest.main()
