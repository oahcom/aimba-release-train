"""Real-subprocess and bounded-env tests for replay git timeout & process-group reaping."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from scripts.ci import _release_train_convergence_git as conv_git
from scripts.ci import _release_train_git_probes as replay_git
from scripts.ci import release_train_git_utils as git_utils
from scripts.ci import release_train_selection_replay as sel_replay
from scripts.ci import release_train_signal_guard as signal_guard


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # Check /proc/<pid>/stat on Linux to ensure a zombie isn't misreported or missed.
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        close = raw.rfind(")")
        if close != -1:
            fields = raw[close + 1 :].split()
            if fields and fields[0] == "Z":
                return True
    except OSError:
        pass
    return True


def _pgid_exists(pgid: int) -> bool:
    if pgid <= 0 or os.name != "posix":
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_for_file_json(path: Path, *, timeout_seconds: float = 5.0) -> dict:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if path.is_file():
            raw = path.read_text(encoding="utf-8").strip()
            if raw:
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    pass
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for JSON state file: {path}")


class ReplayGitTimeoutEnvTests(unittest.TestCase):
    def test_default_when_unset_or_blank(self) -> None:
        seen: list[float] = []

        def _fake_run(argv, **kwargs):
            seen.append(float(kwargs["timeout"]))
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        self.assertEqual(replay_git.DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, 120.0)
        with mock.patch.object(replay_git, "run_cancellable_subprocess", side_effect=_fake_run):
            replay_git.run_replay_git("/tmp", ["status"], env={})
            replay_git.run_replay_git(
                "/tmp", ["status"], env={replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: "   "}
            )
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop(replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV, None)
                self.assertTrue(sel_replay._git_is_ancestor("/tmp", "a" * 40, "b" * 40))
        self.assertEqual(seen, [120.0, 120.0, 60.0])

    def test_valid_env_values_and_bounds(self) -> None:
        seen: list[float] = []

        def _fake_run(argv, **kwargs):
            seen.append(float(kwargs["timeout"]))
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with mock.patch.object(replay_git, "run_cancellable_subprocess", side_effect=_fake_run):
            for raw, expected in (
                ("10", 10.0),
                ("10.0", 10.0),
                (" 240.5 ", 240.5),
                ("1800", 1800.0),
            ):
                with self.subTest(raw=raw):
                    seen.clear()
                    replay_git.run_replay_git(
                        "/tmp", ["status"], env={replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: raw}
                    )
                    self.assertEqual(seen, [expected])

    def test_invalid_or_out_of_bounds_env_fails_closed(self) -> None:
        for bad in (
            "abc",
            "0",
            "-1",
            "9.99",
            "1800.01",
            "999999",
            "nan",
            "inf",
            "-inf",
            "true",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    replay_git.run_replay_git(
                        "/tmp", ["status"], env={replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: bad}
                    )

    def test_explicit_override_validation(self) -> None:
        seen: list[float] = []

        def _fake_run(argv, **kwargs):
            seen.append(float(kwargs["timeout"]))
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        with mock.patch.object(replay_git, "run_cancellable_subprocess", side_effect=_fake_run):
            replay_git.run_replay_git("/tmp", ["status"], timeout=0.25, env={})
            replay_git.run_replay_git("/tmp", ["status"], timeout=1800.0, env={})
        self.assertEqual(seen, [0.25, 1800.0])
        for bad in (True, False, 0, -0.5, float("nan"), float("inf"), float("-inf"), 1800.1, "bad"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    replay_git.run_replay_git("/tmp", ["status"], timeout=bad, env={})  # type: ignore[arg-type]

    def test_invalid_env_propagates_fail_closed_across_callers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(
                os.environ,
                {replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: "not-a-number"},
                clear=False,
            ):
                with self.assertRaises(ValueError):
                    replay_git.run_replay_git(td, ["status"])
                with self.assertRaises(ValueError):
                    sel_replay._git_is_ancestor(td, "HEAD", "HEAD")
                with self.assertRaises(ValueError):
                    git_utils._run_git(td, ["status"])
                with self.assertRaises(ValueError):
                    conv_git._default_run_git(td, ["status"])


@unittest.skipUnless(os.name == "posix", "POSIX process-group reaping tests")
class ReplayGitRealSubprocessReapTests(unittest.TestCase):
    def test_timeout_reaps_parent_and_sigterm_ignoring_grandchild_via_sigterm_then_sigkill(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pids.json"
            sigterm_marker = Path(td) / "got_sigterm.txt"
            child_script = f"""
import json, os, signal, subprocess, sys, time
from pathlib import Path

sigterm_marker = Path({str(sigterm_marker)!r})
def _on_term(_signum, _frame):
    sigterm_marker.write_text("sigterm_received\\n", encoding="utf-8")

signal.signal(signal.SIGTERM, _on_term)

grandchild = subprocess.Popen(
    [
        sys.executable,
        "-c",
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
    ],
)
Path({str(state_path)!r}).write_text(
    json.dumps({{
        "parent_pid": os.getpid(),
        "parent_pgid": os.getpgrp(),
        "grandchild_pid": grandchild.pid,
        "grandchild_pgid": os.getpgid(grandchild.pid),
    }}),
    encoding="utf-8",
)
time.sleep(60)
"""
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                signal_guard.run_cancellable_subprocess(
                    [sys.executable, "-c", child_script],
                    cwd=td,
                    timeout=0.35,
                    grace_seconds=0.25,
                )
            elapsed = time.monotonic() - started
            info = _wait_for_file_json(state_path, timeout_seconds=1.0)
            parent_pid = int(info["parent_pid"])
            parent_pgid = int(info["parent_pgid"])
            grandchild_pid = int(info["grandchild_pid"])
            grandchild_pgid = int(info["grandchild_pgid"])

            self.assertEqual(parent_pgid, parent_pid)
            self.assertEqual(grandchild_pgid, parent_pgid)
            self.assertNotEqual(parent_pgid, os.getpgrp())
            self.assertTrue(
                sigterm_marker.is_file(),
                "expected SIGTERM to be delivered before SIGKILL escalation",
            )
            self.assertFalse(_pid_exists(parent_pid), f"parent pid {parent_pid} still alive/zombie")
            self.assertFalse(_pid_exists(grandchild_pid), f"grandchild pid {grandchild_pid} leaked")
            self.assertFalse(_pgid_exists(parent_pgid), f"process group {parent_pgid} still alive")
            self.assertLess(elapsed, 5.0)

    def test_timeout_reaps_orphan_grandchild_when_parent_exits_on_sigterm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "pids.json"
            child_script = f"""
import json, os, subprocess, sys, time
from pathlib import Path

grandchild = subprocess.Popen(
    [
        sys.executable,
        "-c",
        "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
    ],
)
Path({str(state_path)!r}).write_text(
    json.dumps({{
        "parent_pid": os.getpid(),
        "parent_pgid": os.getpgrp(),
        "grandchild_pid": grandchild.pid,
    }}),
    encoding="utf-8",
)
# Parent keeps default SIGTERM handler so it exits immediately on SIGTERM while grandchild survives.
time.sleep(60)
"""
            with self.assertRaises(subprocess.TimeoutExpired):
                signal_guard.run_cancellable_subprocess(
                    [sys.executable, "-c", child_script],
                    cwd=td,
                    timeout=0.35,
                    grace_seconds=0.25,
                )
            info = _wait_for_file_json(state_path, timeout_seconds=1.0)
            parent_pid = int(info["parent_pid"])
            parent_pgid = int(info["parent_pgid"])
            grandchild_pid = int(info["grandchild_pid"])

            self.assertFalse(_pid_exists(parent_pid), f"parent pid {parent_pid} still alive/zombie")
            self.assertFalse(_pid_exists(grandchild_pid), f"orphan grandchild {grandchild_pid} leaked")
            self.assertFalse(_pgid_exists(parent_pgid), f"process group {parent_pgid} still alive")

    def test_timeout_graceful_sigterm_exit_returns_before_full_grace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            child_script = (
                "import signal, sys, time; "
                "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); "
                "time.sleep(60)"
            )
            started = time.monotonic()
            with self.assertRaises(subprocess.TimeoutExpired):
                signal_guard.run_cancellable_subprocess(
                    [sys.executable, "-c", child_script],
                    cwd=td,
                    timeout=0.25,
                    grace_seconds=3.0,
                )
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 2.0, "clean SIGTERM exit should not wait full grace period")

    def test_run_replay_git_checkout_shim_reaps_grandchild_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bin_dir = Path(td) / "bin"
            bin_dir.mkdir()
            state_path = Path(td) / "git_pids.json"
            fake_git = bin_dir / "git"
            fake_git.write_text(
                f"#!{sys.executable}\n"
                "import json, os, signal, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "gc = subprocess.Popen([\n"
                "    sys.executable, '-c',\n"
                "    'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',\n"
                "])\n"
                f"Path({str(state_path)!r}).write_text(json.dumps({{\n"
                "    'pid': os.getpid(), 'pgid': os.getpgrp(), 'gc_pid': gc.pid, 'argv': sys.argv[1:]\n"
                "}), encoding='utf-8')\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            fake_git.chmod(fake_git.stat().st_mode | stat.S_IXUSR)
            env = dict(os.environ)
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

            with self.assertRaises(subprocess.TimeoutExpired):
                replay_git.run_replay_git(
                    td,
                    ["checkout", "-B", "staging", "main"],
                    timeout=0.35,
                    grace_seconds=0.25,
                    env=env,
                )
            info = _wait_for_file_json(state_path, timeout_seconds=1.0)
            self.assertEqual(info["argv"], ["checkout", "-B", "staging", "main"])
            self.assertFalse(_pid_exists(int(info["pid"])))
            self.assertFalse(_pid_exists(int(info["gc_pid"])))
            self.assertFalse(_pgid_exists(int(info["pgid"])))

    def test_real_git_repo_success_with_custom_env_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test Bot",
                "GIT_AUTHOR_EMAIL": "test@local",
                "GIT_COMMITTER_NAME": "Test Bot",
                "GIT_COMMITTER_EMAIL": "test@local",
                replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: "45",
            }
            subprocess.run(["git", "init", "-b", "main"], cwd=td, check=True, capture_output=True)
            (Path(td) / "a.txt").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "add", "a.txt"], cwd=td, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=td, env=git_env, check=True, capture_output=True)

            proc = replay_git.run_replay_git(td, ["rev-parse", "HEAD"], env=git_env)
            self.assertEqual(proc.returncode, 0)
            sha = proc.stdout.strip()
            self.assertEqual(len(sha), 40)
            with mock.patch.dict(
                os.environ,
                {replay_git.REPLAY_GIT_TIMEOUT_SECONDS_ENV: "45"},
                clear=False,
            ):
                self.assertTrue(sel_replay._git_is_ancestor(td, sha, sha))




    def test_run_binary_cancellable_git_reaps_process_group_on_timeout(self) -> None:
        from scripts.ci import _release_train_diff_fingerprint as diff_fp

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "bin_git_pids.json"
            child_script = (
                "import json, os, signal, subprocess, sys, time\n"
                "from pathlib import Path\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "gc = subprocess.Popen([\n"
                "    sys.executable, '-c',\n"
                "    'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',\n"
                "])\n"
                f"Path({str(state_path)!r}).write_text(json.dumps({{\n"
                "    'pid': os.getpid(), 'pgid': os.getpgrp(), 'gc_pid': gc.pid\n"
                "}), encoding='utf-8')\n"
                "time.sleep(60)\n"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                diff_fp._run_binary_cancellable_git(
                    [sys.executable, "-c", child_script],
                    timeout=0.35,
                    env=None,
                    guard=signal_guard.ShutdownSignalGuard(),
                )
            info = _wait_for_file_json(state_path, timeout_seconds=1.0)
            self.assertFalse(_pid_exists(int(info["pid"])))
            self.assertFalse(_pid_exists(int(info["gc_pid"])))
            self.assertFalse(_pgid_exists(int(info["pgid"])))


@unittest.skipUnless(os.name == "posix", "POSIX real SIGTERM lifecycle tests")
class TestTurboLifecycleSigtermRealExecution(unittest.TestCase):
    @staticmethod
    def _write_hanging_shim(bin_dir: Path, name: str, state_path: Path) -> Path:
        shim = bin_dir / name
        shim.write_text(
            f"#!{sys.executable}\n"
            "import json, os, signal, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "gc = subprocess.Popen([\n"
            "    sys.executable, '-c',\n"
            "    'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)',\n"
            "])\n"
            f"Path({str(state_path)!r}).write_text(json.dumps({{\n"
            "    'pid': os.getpid(), 'pgid': os.getpgrp(), 'gc_pid': gc.pid, 'argv': sys.argv[1:]\n"
            "}), encoding='utf-8')\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
        return shim

    def test_trigger_repo_root_real_sigterm_interrupts_and_reaps_git_process_group(self) -> None:
        import argparse
        import signal
        import threading
        from scripts.ci import _release_train_turbo_lifecycle as lifecycle
        from scripts.ci import owner_gate_http_trigger as http_mod
        from scripts.ci.release_train_turbo import TurboSupervisor

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bin_dir = td_path / "bin"
            bin_dir.mkdir()
            state_path = td_path / "git_shim_pids.json"
            self._write_hanging_shim(bin_dir, "git", state_path)

            sync_repo = td_path / "sync-repo"
            (sync_repo / ".git").mkdir(parents=True)

            sup = TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=[sys.executable, "-c", "pass"],
                lock_file=str(td_path / "train.lock"),
                baseline_digest_path=td_path / "digest.md",
            )
            captured: dict[str, object] = {}

            class _FakeTriggerServer:
                def __init__(self, cfg, *, attempt_state_path, dispatch_fn):
                    captured["dispatch_fn"] = dispatch_fn

                def start(self) -> None:
                    pass

            args = argparse.Namespace(chatgpt_eval_cmd="", session_db=None)
            env_patch = {
                "AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED": "1",
                "AIMBA_OWNER_GATE_ATTEMPT_STATE_PATH": str(td_path / "attempts.json"),
                "AIMBA_SYNC_REPO_DIR": str(sync_repo),
                "AIMBA_CONVERGENCE_REPO_DIR": "",
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            }
            try:
                with mock.patch.dict(os.environ, env_patch, clear=False), \
                     mock.patch.object(http_mod, "OwnerGateHttpTriggerServer", _FakeTriggerServer), \
                     mock.patch.object(http_mod, "dispatch_single_pr_owner_gate") as mock_dispatch:
                    srv, fatal = lifecycle.start_embedded_http_trigger(sup, args, stop_grace_seconds=2.0)
                    self.assertFalse(fatal)
                    self.assertIsNotNone(srv)
                    dispatch_fn = captured["dispatch_fn"]

                    def _trigger_stop() -> None:
                        _wait_for_file_json(state_path, timeout_seconds=3.0)
                        sup.request_stop(signal.SIGTERM)

                    stopper = threading.Thread(target=_trigger_stop, daemon=True)
                    stopper.start()
                    started = time.monotonic()
                    with self.assertRaises(InterruptedError):
                        dispatch_fn("oahcom/AiMemoryBrainArchitecture", 42, "a" * 40)
                    elapsed = time.monotonic() - started
                    stopper.join(timeout=2.0)

                    self.assertLess(elapsed, 3.0)
                    self.assertEqual(mock_dispatch.call_count, 0)
                    info = _wait_for_file_json(state_path, timeout_seconds=1.0)
                    self.assertFalse(_pid_exists(int(info["pid"])))
                    self.assertFalse(_pid_exists(int(info["gc_pid"])))
                    self.assertFalse(_pgid_exists(int(info["pgid"])))
            finally:
                sup.close()

    def test_owner_gate_bg_fn_real_sigterm_interrupts_gh_cli_and_reaps_process_group(self) -> None:
        import signal
        import threading
        from scripts.ci import _release_train_turbo_lifecycle as lifecycle
        from scripts.ci.release_train_turbo import TurboSupervisor

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            bin_dir = td_path / "bin"
            bin_dir.mkdir()
            state_path = td_path / "gh_shim_pids.json"
            self._write_hanging_shim(bin_dir, "gh", state_path)

            captured_sup: list[TurboSupervisor] = []

            def _capture_run_forever(self_sup, *a, **kw):
                captured_sup.append(self_sup)
                return 0

            env_patch = {
                "AIMBA_OWNER_GATE_HTTP_TRIGGER_ENABLED": "0",
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                 mock.patch.object(TurboSupervisor, "run_forever", _capture_run_forever), \
                 mock.patch.object(TurboSupervisor, "close", lambda self_sup: None):
                rc = lifecycle.run_turbo_cli(
                    [
                        "--repo", "oahcom/AiMemoryBrainArchitecture",
                        "--lock-file", str(td_path / "train.lock"),
                        "--status-file", str(td_path / "status.json"),
                        "--baseline-digest", str(td_path / "digest.md"),
                        "--max-cycles", "1",
                    ],
                    supervisor_cls=TurboSupervisor,
                    convergence_hook_builder=lambda **kw: None,
                    script_dir=Path(__file__).resolve().parent,
                )
            self.assertEqual(rc, 0)
            self.assertEqual(len(captured_sup), 1)
            sup = captured_sup[0]
            try:
                with mock.patch.dict(os.environ, env_patch, clear=False):
                    def _trigger_stop() -> None:
                        _wait_for_file_json(state_path, timeout_seconds=3.0)
                        sup.request_stop(signal.SIGTERM)

                    stopper = threading.Thread(target=_trigger_stop, daemon=True)
                    stopper.start()
                    started = time.monotonic()
                    res = sup._owner_gate_bg_fn("2026-12-23")
                    elapsed = time.monotonic() - started
                    stopper.join(timeout=2.0)

                    self.assertLess(elapsed, 3.0)
                    self.assertIsInstance(res, dict)
                    info = _wait_for_file_json(state_path, timeout_seconds=1.0)
                    self.assertFalse(_pid_exists(int(info["pid"])))
                    self.assertFalse(_pid_exists(int(info["gc_pid"])))
                    self.assertFalse(_pgid_exists(int(info["pgid"])))
            finally:
                TurboSupervisor.close(sup)


if __name__ == "__main__":
    unittest.main()
