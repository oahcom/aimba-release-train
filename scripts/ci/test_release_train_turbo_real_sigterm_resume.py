"""Real-subprocess SIGTERM reclamation and tx_checkpoint restart-resume CI tests.

Zero pure mocks:
- Spawns real independent `release_train_turbo.TurboSupervisor` OS processes with
  POSIX SIGTERM signal handlers and bounded short-timeout environment variables.
- Uses real `fcntl.flock` lock files, real `<lock>.tx.json` checkpoints, real
  `start_new_session=True` process groups, real grandchild process trees, real
  `os.kill(..., signal.SIGTERM)`, and OS-level `os.kill(pid, 0)` / `os.killpg`
  zero-leak verification.
"""
from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from release_train_status import tx_checkpoint_path_for_lock  # noqa: E402


def _wait_for_json(path: Path, *, timeout: float = 10.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        time.sleep(0.03)
    raise AssertionError(f"timed out waiting for valid JSON at {path}")


def _assert_pid_dead(pid: int, *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        time.sleep(0.03)
    raise AssertionError(f"leaked live process detected: pid={pid}")


def _assert_pgid_dead(pgid: int, *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            return
        time.sleep(0.03)
    raise AssertionError(f"leaked live process group detected: pgid={pgid}")


def _is_flock_held(lock_path: Path) -> bool:
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _turbo_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{_REPO_ROOT}{os.pathsep}{_CI_DIR}"
    env["AIMBA_TURBO_IDLE_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_PERMANENT_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_BASE_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_MAX_SECONDS"] = "1.0"
    env["AIMBA_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS"] = "1"
    env["AIMBA_TURBO_STOP_GRACE_SECONDS"] = "5.0"
    return env


def _write_script(path: Path, body: str) -> Path:
    path.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    return path


class TestTurboRealSigtermAndResume(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="art-real-sigterm-")
        self.tmp = Path(self._td.name)
        self._spawned_procs: list[subprocess.Popen[str]] = []

    def tearDown(self) -> None:
        for proc in self._spawned_procs:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass
        self._td.cleanup()

    def _spawn_turbo_proc(self, script: Path, *args: str) -> subprocess.Popen[str]:
        proc = subprocess.Popen(
            [sys.executable, str(script), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_turbo_env(),
            start_new_session=True,
        )
        self._spawned_procs.append(proc)
        return proc

    def test_01_real_two_process_sigterm_lock_release_and_tx_checkpoint_resume(self) -> None:
        """Process 1 writes tx_checkpoint under real flock, receives SIGTERM, exits cleanly
        with zero child/grandchild leaks and released lock; Process 2 starts and resumes
        tx_checkpoint with zero lock contention."""
        lock_file = self.tmp / "release-train.lock"
        tx_file = tx_checkpoint_path_for_lock(str(lock_file))
        ready_file = self.tmp / "cycle1_ready.json"
        resume_file = self.tmp / "cycle2_resumed.json"
        digest_file = self.tmp / "baseline_digest.md"
        digest_file.write_text("head_sha: " + ("b" * 40) + "\n", encoding="utf-8")

        cycle_script = _write_script(
            self.tmp / "real_cycle_worker.py",
            """
            import fcntl, json, os, signal, subprocess, sys, time
            from pathlib import Path

            lock_path = Path(sys.argv[1])
            tx_path = Path(sys.argv[2])
            ready_path = Path(sys.argv[3])
            resume_path = Path(sys.argv[4])

            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print(json.dumps({"status": "blocked", "error_type": "LockContentionError"}), flush=True)
                raise SystemExit(99)

            try:
                if tx_path.is_file():
                    payload = json.loads(tx_path.read_text(encoding="utf-8"))
                    tx_path.unlink()
                    tmp_out = resume_path.with_suffix(".tmp")
                    tmp_out.write_text(
                        json.dumps({
                            "resumed_token": payload["token"],
                            "resumed_pid": os.getpid(),
                            "lock_acquired": True,
                        }),
                        encoding="utf-8",
                    )
                    os.replace(tmp_out, resume_path)
                    print(
                        json.dumps({
                            "status": "promoted",
                            "promoted": True,
                            "main_before": "a" * 40,
                            "main_after": "b" * 40,
                            "retry_class": "progress",
                            "retry_after_seconds": 0,
                            "blocker_kind": "none",
                        }),
                        flush=True,
                    )
                    raise SystemExit(0)

                stopped = {"flag": False}

                def _on_term(_signum, _frame):
                    stopped["flag"] = True

                signal.signal(signal.SIGTERM, _on_term)
                tmp_tx = tx_path.with_suffix(".tmp")
                tmp_tx.write_text(
                    json.dumps({"stage": "phase2_in_progress", "token": "tx-resume-280", "pid": os.getpid()}),
                    encoding="utf-8",
                )
                os.replace(tmp_tx, tx_path)

                gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
                tmp_ready = ready_path.with_suffix(".tmp")
                tmp_ready.write_text(
                    json.dumps({
                        "cycle_pid": os.getpid(),
                        "cycle_pgid": os.getpgrp(),
                        "grandchild_pid": gc.pid,
                    }),
                    encoding="utf-8",
                )
                os.replace(tmp_ready, ready_path)

                deadline = time.monotonic() + 30.0
                while not stopped["flag"] and time.monotonic() < deadline:
                    time.sleep(0.03)

                print(
                    json.dumps({
                        "status": "aborted",
                        "promoted": False,
                        "retry_class": "recovery_required",
                        "retry_after_seconds": 0,
                        "blocker_kind": "tx_checkpoint",
                    }),
                    flush=True,
                )
                raise SystemExit(0)
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
            """,
        )

        launcher_script = _write_script(
            self.tmp / "real_turbo_launcher.py",
            """
            import signal, sys
            from pathlib import Path
            from scripts.ci import release_train_turbo as turbo

            lock_file = sys.argv[1]
            digest_file = Path(sys.argv[2])
            cycle_script = sys.argv[3]
            tx_file = sys.argv[4]
            ready_file = sys.argv[5]
            resume_file = sys.argv[6]
            health_ok = sys.argv[7] == "1"

            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=[
                    sys.executable,
                    cycle_script,
                    lock_file,
                    tx_file,
                    ready_file,
                    resume_file,
                ],
                lock_file=lock_file,
                baseline_digest_path=digest_file,
                health_check_fn=lambda: turbo.HealthCheckResult(health_ok, "ok" if health_ok else "forced_unhealthy"),
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d,
                    main_sha="a" * 40,
                    today_branch=f"release/{d}",
                    today_branch_sha="c" * 40,
                    eligible_prs=(280,),
                ),
                digest_wait_fn=lambda _sha: turbo.DigestCheckResult(True, "ready", "b" * 40, 0.0),
            )
            signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
            signal.signal(signal.SIGINT, lambda s, _f: sup.request_stop(s))
            raise SystemExit(sup.run_forever(max_cycles=1))
            """,
        )

        # Process 1: runs active cycle, writes tx_checkpoint under flock, receives real SIGTERM.
        p1 = self._spawn_turbo_proc(
            launcher_script,
            str(lock_file), str(digest_file), str(cycle_script),
            str(tx_file), str(ready_file), str(resume_file), "1",
        )
        info = _wait_for_json(ready_file, timeout=10.0)
        cycle_pid = int(info["cycle_pid"])
        cycle_pgid = int(info["cycle_pgid"])
        grandchild_pid = int(info["grandchild_pid"])
        self.assertTrue(_is_flock_held(lock_file), "cycle 1 should hold flock before SIGTERM")
        self.assertTrue(tx_file.is_file(), "tx_checkpoint should exist before SIGTERM")
        os.kill(grandchild_pid, 0)

        os.kill(p1.pid, signal.SIGTERM)
        out1, err1 = p1.communicate(timeout=15.0)
        self.assertEqual(p1.returncode, 0, f"p1 failed: rc={p1.returncode}\nout={out1}\nerr={err1}")
        self.assertFalse(_is_flock_held(lock_file), "lock must be released after p1 SIGTERM exit")
        self.assertTrue(tx_file.is_file(), "tx_checkpoint must persist for Process 2 recovery")
        _assert_pid_dead(cycle_pid)
        _assert_pid_dead(grandchild_pid)
        _assert_pgid_dead(cycle_pgid)

        # Process 2: even with health_ok=0, pending tx_checkpoint overrides health wait and resumes.
        p2 = self._spawn_turbo_proc(
            launcher_script,
            str(lock_file), str(digest_file), str(cycle_script),
            str(tx_file), str(ready_file), str(resume_file), "0",
        )
        out2, err2 = p2.communicate(timeout=15.0)
        self.assertEqual(p2.returncode, 0, f"p2 failed: rc={p2.returncode}\nout={out2}\nerr={err2}")
        self.assertFalse(tx_file.is_file(), "tx_checkpoint should be cleared after Process 2 recovery")
        resumed = _wait_for_json(resume_file, timeout=5.0)
        self.assertEqual(resumed["resumed_token"], "tx-resume-280")
        self.assertTrue(resumed["lock_acquired"])
        self.assertIn("has_tx=True", out2)
        self.assertIn("action=progress_immediate", out2)
        self.assertFalse(_is_flock_held(lock_file), "lock must be released after p2 exit")

    def _run_bg_owner_gate_tree_case(
        self,
        *,
        child_ignores_sigterm: bool,
        grandchild_ignores_sigterm: bool,
    ) -> None:
        lock_file = self.tmp / f"lock-{int(child_ignores_sigterm)}-{int(grandchild_ignores_sigterm)}.lock"
        bg_ready = self.tmp / f"bg-ready-{int(child_ignores_sigterm)}-{int(grandchild_ignores_sigterm)}.json"
        cycle_ready = self.tmp / f"cycle-ready-{int(child_ignores_sigterm)}-{int(grandchild_ignores_sigterm)}.json"

        bg_worker = _write_script(
            self.tmp / f"bg_owner_gate_{int(child_ignores_sigterm)}_{int(grandchild_ignores_sigterm)}.py",
            """
            import json, os, signal, subprocess, sys, time
            from pathlib import Path

            ready_path = Path(sys.argv[1])
            child_ign = sys.argv[2] == "1"
            gc_ign = sys.argv[3] == "1"

            if child_ign:
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            else:
                signal.signal(signal.SIGTERM, lambda _s, _f: os._exit(0))

            gc_code = (
                "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"
                if gc_ign
                else "import time; time.sleep(120)"
            )
            gc = subprocess.Popen([sys.executable, "-c", gc_code])
            tmp = ready_path.with_suffix(".tmp")
            tmp.write_text(
                json.dumps({
                    "bg_pid": os.getpid(),
                    "bg_pgid": os.getpgrp(),
                    "grandchild_pid": gc.pid,
                }),
                encoding="utf-8",
            )
            os.replace(tmp, ready_path)
            time.sleep(120)
            """,
        )

        cycle_worker = _write_script(
            self.tmp / f"sleep_cycle_{int(child_ignores_sigterm)}_{int(grandchild_ignores_sigterm)}.py",
            """
            import json, os, signal, sys, time
            from pathlib import Path

            ready_path = Path(sys.argv[1])
            signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
            tmp = ready_path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"cycle_pid": os.getpid(), "cycle_pgid": os.getpgrp()}), encoding="utf-8")
            os.replace(tmp, ready_path)
            time.sleep(120)
            """,
        )

        turbo_launcher = _write_script(
            self.tmp / f"turbo_bg_launcher_{int(child_ignores_sigterm)}_{int(grandchild_ignores_sigterm)}.py",
            """
            import signal, sys
            from pathlib import Path
            from scripts.ci import _release_train_turbo_helpers as helpers
            from scripts.ci import release_train_turbo as turbo

            lock_file = sys.argv[1]
            cycle_worker = sys.argv[2]
            cycle_ready = sys.argv[3]
            bg_worker = sys.argv[4]
            bg_ready = sys.argv[5]
            child_ign = sys.argv[6]
            gc_ign = sys.argv[7]

            sup_box = []

            def _owner_gate_bg(_cst_date: str, active_branch=None):
                try:
                    helpers.run_interruptible_subprocess(
                        [sys.executable, bg_worker, bg_ready, child_ign, gc_ign],
                        timeout_seconds=120.0,
                        stop_requested_fn=lambda: bool(sup_box and sup_box[0]._stop_requested),
                        poll_interval=0.05,
                        grace_seconds=0.4,
                    )
                except InterruptedError:
                    return

            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=[sys.executable, cycle_worker, cycle_ready],
                lock_file=lock_file,
                baseline_digest_path=Path(lock_file).with_suffix(".md"),
                pre_cycle_hooks_fn=lambda _d: {"main_sync_blocked": False},
                owner_gate_bg_fn=_owner_gate_bg,
                health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d,
                    main_sha="a" * 40,
                    today_branch=f"release/{d}",
                    today_branch_sha="c" * 40,
                    eligible_prs=(280,),
                ),
            )
            sup_box.append(sup)
            signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
            signal.signal(signal.SIGINT, lambda s, _f: sup.request_stop(s))
            raise SystemExit(sup.run_forever(max_cycles=2))
            """,
        )

        proc = self._spawn_turbo_proc(
            turbo_launcher,
            str(lock_file), str(cycle_worker), str(cycle_ready),
            str(bg_worker), str(bg_ready),
            "1" if child_ignores_sigterm else "0",
            "1" if grandchild_ignores_sigterm else "0",
        )
        cycle_info = _wait_for_json(cycle_ready, timeout=10.0)
        bg_info = _wait_for_json(bg_ready, timeout=10.0)

        bg_pid = int(bg_info["bg_pid"])
        bg_pgid = int(bg_info["bg_pgid"])
        gc_pid = int(bg_info["grandchild_pid"])
        cycle_pid = int(cycle_info["cycle_pid"])
        cycle_pgid = int(cycle_info["cycle_pgid"])

        # Verify background owner-gate truly runs in its own session/process group.
        self.assertEqual(bg_pgid, bg_pid)
        self.assertNotEqual(bg_pgid, os.getpgrp())
        os.kill(bg_pid, 0)
        os.kill(gc_pid, 0)

        os.kill(proc.pid, signal.SIGTERM)
        out, err = proc.communicate(timeout=15.0)
        self.assertEqual(proc.returncode, 0, f"turbo failed: rc={proc.returncode}\nout={out}\nerr={err}")

        _assert_pid_dead(proc.pid)
        _assert_pid_dead(cycle_pid)
        _assert_pgid_dead(cycle_pgid)
        _assert_pid_dead(bg_pid)
        _assert_pid_dead(gc_pid)
        _assert_pgid_dead(bg_pgid)

    def test_02_real_bg_owner_gate_grandchild_sigterm_zero_leak(self) -> None:
        """Background owner-gate child and grandchild respond to SIGTERM -> 0 leaks."""
        self._run_bg_owner_gate_tree_case(
            child_ignores_sigterm=False,
            grandchild_ignores_sigterm=False,
        )

    def test_03_real_bg_owner_gate_child_exits_grandchild_ignores_sigterm_sigkill_zero_leak(self) -> None:
        """Background owner-gate child exits on SIGTERM while grandchild ignores SIGTERM ->
        escalates to SIGKILL on process group -> 0 leaks."""
        self._run_bg_owner_gate_tree_case(
            child_ignores_sigterm=False,
            grandchild_ignores_sigterm=True,
        )

    def test_04_real_bg_owner_gate_child_and_grandchild_ignore_sigterm_sigkill_zero_leak(self) -> None:
        """Both background owner-gate child and grandchild ignore SIGTERM ->
        escalates to SIGKILL on process group -> 0 leaks."""
        self._run_bg_owner_gate_tree_case(
            child_ignores_sigterm=True,
            grandchild_ignores_sigterm=True,
        )


if __name__ == "__main__":
    unittest.main()
