#!/usr/bin/env python3
"""Real-subprocess SIGTERM reaping and LC_ALL=C hard-gate tests for Issue #563.

Verifies:
1. `release_train_main_sync._gh_run` runs under `run_cancellable_subprocess` and reaps both
   the child `gh` process and its grandchild `sleep 60` on SIGTERM (`leaked_pids == 0`).
2. `release_train_evidence._git` runs under `run_cancellable_subprocess` and reaps both
   the child `git` process and its grandchild `sleep 60` on SIGTERM (`leaked_pids == 0`).
3. `release_train_evidence._git` enforces `LC_ALL=C` in the real subprocess environment.
"""
from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore")
        for line in status.splitlines():
            if line.startswith("State:") and "Z" in line:
                return False
    except OSError:
        pass
    return True


def _write_fake_tool(bin_dir: Path, name: str, pid_file: Path) -> Path:
    script = bin_dir / name
    script.write_text(
        "#!/bin/sh\n"
        "sleep 60 &\n"
        "GRANDCHILD_PID=$!\n"
        f'printf "%s %s\\n" "$$" "$GRANDCHILD_PID" > "{pid_file}"\n'
        "wait $GRANDCHILD_PID\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


class AuditHardeningSigtermRealTests(unittest.TestCase):
    def _assert_sigterm_reaps_tree(self, tool_name: str, child_code: str) -> None:
        with tempfile.TemporaryDirectory(prefix=f"aimba-563-{tool_name}-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            pid_file = root / "pids.txt"
            _write_fake_tool(bin_dir, tool_name, pid_file)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["PYTHONPATH"] = str(_REPO_ROOT)

            proc = subprocess.Popen(
                [sys.executable, "-c", child_code],
                cwd=str(_REPO_ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 10.0
                pids: list[int] = []
                while time.monotonic() < deadline:
                    if pid_file.exists():
                        raw = pid_file.read_text(encoding="utf-8").strip().split()
                        if len(raw) == 2 and all(tok.isdigit() for tok in raw):
                            pids = [int(raw[0]), int(raw[1])]
                            break
                    if proc.poll() is not None:
                        out, err = proc.communicate(timeout=2)
                        self.fail(f"helper exited early (rc={proc.returncode}): stdout={out!r} stderr={err!r}")
                    time.sleep(0.05)
                self.assertEqual(len(pids), 2, f"fake {tool_name} did not record child+grandchild PIDs")

                t0 = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=10)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 8.0, f"SIGTERM shutdown too slow ({elapsed:.2f}s): {err!r}")
                self.assertIn("CANCELLED", out + err)

                reap_deadline = time.monotonic() + 3.0
                while time.monotonic() < reap_deadline:
                    if not any(_pid_alive(pid) for pid in pids):
                        break
                    time.sleep(0.05)
                leaked = [pid for pid in pids if _pid_alive(pid)]
                self.assertEqual(leaked, [], f"leaked {tool_name} process tree PIDs after SIGTERM: {leaked}")
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    proc.wait(timeout=5)
                if pid_file.exists():
                    for tok in pid_file.read_text(encoding="utf-8").strip().split():
                        if tok.isdigit():
                            try:
                                os.kill(int(tok), signal.SIGKILL)
                            except OSError:
                                pass

    def test_563_main_sync_gh_run_sigterm_reaps_child_and_grandchild(self) -> None:
        code = (
            "from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard\n"
            "from scripts.ci import release_train_main_sync as msync\n"
            "with ShutdownSignalGuard():\n"
            "    try:\n"
            "        msync._gh_run(['pr', 'list'], timeout=30)\n"
            "    except RunCancelledError:\n"
            "        print('CANCELLED', flush=True)\n"
        )
        self._assert_sigterm_reaps_tree("gh", code)

    def test_563_evidence_git_sigterm_reaps_child_and_grandchild(self) -> None:
        code = (
            "from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard\n"
            "from scripts.ci import release_train_evidence as rte\n"
            "with ShutdownSignalGuard():\n"
            "    try:\n"
            "        rte._git('.', 'status')\n"
            "    except RunCancelledError:\n"
            "        print('CANCELLED', flush=True)\n"
        )
        self._assert_sigterm_reaps_tree("git", code)

    def test_563_evidence_git_enforces_c_locale(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-563-locale-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            fake_git = bin_dir / "git"
            fake_git.write_text("#!/bin/sh\nprintf '%s\\n' \"$LC_ALL\"\n", encoding="utf-8")
            fake_git.chmod(fake_git.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["LC_ALL"] = "zh_CN.UTF-8"
            env["PYTHONPATH"] = str(_REPO_ROOT)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "from scripts.ci import release_train_evidence as rte; print(rte._git('.', '--version').stdout.strip())",
                ],
                cwd=str(_REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertEqual(proc.stdout.strip(), "C")


if __name__ == "__main__":
    unittest.main()
