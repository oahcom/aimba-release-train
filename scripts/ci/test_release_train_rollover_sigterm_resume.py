#!/usr/bin/env python3
"""Real-subprocess SIGTERM cleanup (with grandchild) and restart-resume tests for rollover retarget.

Anti-cheating guarantees (no pure mocks):
- Spawns a real child Python process running `retarget_rollover_open_prs` with a real
  `ShutdownSignalGuard` and real `GitHubCLI` invoking a real executable `gh` shim in PATH.
- On the target PR, the `gh` shim spawns a real grandchild process (`sleep 60`) in the same
  process group, records child/grandchild `(pid, starttime_ticks)` to disk, and blocks.
- Sends a real OS `SIGTERM` mid-migration, verifies OS-level elimination of parent, child,
  and grandchild via `/proc/<pid>/stat`, then launches a fresh subprocess to verify
  idempotent restart-resume completes remaining PRs without re-retargeting completed ones.
"""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci._release_train_promotion_split_helpers import (
    is_process_instance_alive,
    read_proc_starttime_ticks,
)


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _build_fake_gh_script() -> str:
    return textwrap.dedent(
        """\
        #!/usr/bin/env python3
        import json, os, subprocess, sys, time
        from pathlib import Path

        state_path = Path(os.environ["ROLLOVER_STATE_FILE"])
        pid_file = Path(os.environ["ROLLOVER_PID_FILE"])
        stall_stage = os.environ.get("ROLLOVER_STALL_STAGE", "")
        stall_pr = int(os.environ.get("ROLLOVER_STALL_PR", "0") or "0")

        def _load():
            return json.loads(state_path.read_text(encoding="utf-8"))

        def _save(data):
            tmp = state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, state_path)

        def _read_ticks(pid):
            try:
                raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
                return int(raw[raw.rfind(")") + 2:].split()[19])
            except Exception:
                return None

        def _stall_with_grandchild():
            grandchild = subprocess.Popen(["sleep", "60"])
            payload = {
                "child_pid": os.getpid(),
                "child_ticks": _read_ticks(os.getpid()),
                "grandchild_pid": grandchild.pid,
                "grandchild_ticks": _read_ticks(grandchild.pid),
            }
            tmp = pid_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp, pid_file)
            time.sleep(60)

        args = sys.argv[1:]
        state = _load()

        if len(args) >= 2 and args[0] == "api":
            endpoint = next((a for a in args[1:] if a.startswith("repos/")), args[-1])
            if "/comments" in endpoint:
                pr_num = int(endpoint.split("/issues/")[1].split("/")[0])
                if "-X" in args and "POST" in args:
                    if stall_stage == "comment" and pr_num == stall_pr:
                        _stall_with_grandchild()
                    body = json.loads(sys.stdin.read()).get("body", "")
                    state["comments"].append({"number": pr_num, "body": body})
                    _save(state)
                    print("{}")
                    sys.exit(0)
                existing = [{"body": c["body"]} for c in state["comments"] if c["number"] == pr_num]
                print(json.dumps([existing]))
                sys.exit(0)
            if "/git/ref/heads/" in endpoint or "/branches/" in endpoint:
                sep = "/git/ref/heads/" if "/git/ref/heads/" in endpoint else "/branches/"
                branch = endpoint.split(sep, 1)[1].replace("%2F", "/").replace("%2f", "/")
                if branch in state["branches"]:
                    print(json.dumps({"name": branch}))
                    sys.exit(0)
                sys.stderr.write("404 Not Found\\n")
                sys.exit(1)
            if "/compare/" in endpoint:
                print(json.dumps({"status": "identical", "ahead_by": 0, "behind_by": 0}))
                sys.exit(0)

        if len(args) >= 2 and args[0] == "pr" and args[1] == "list":
            base_filter = None
            if "--base" in args:
                base_filter = args[args.index("--base") + 1]
            prs = [
                {"number": pr["number"], "baseRefName": pr["base"]}
                for pr in state["prs"]
                if base_filter is None or pr["base"] == base_filter
            ]
            print(json.dumps(prs))
            sys.exit(0)

        if len(args) >= 3 and args[0] == "pr" and args[1] == "edit":
            pr_num = int(args[2])
            new_base = args[args.index("--base") + 1]
            if stall_stage == "retarget" and pr_num == stall_pr:
                _stall_with_grandchild()
            for pr in state["prs"]:
                if pr["number"] == pr_num:
                    pr["base"] = new_base
            state["retarget_history"].append({"number": pr_num, "new_base": new_base})
            _save(state)
            print("")
            sys.exit(0)

        sys.stderr.write(f"unexpected fake gh args: {args!r}\\n")
        sys.exit(2)
        """
    )


def _build_worker_script() -> str:
    return textwrap.dedent(
        """\
        import json, os, sys
        from pathlib import Path

        repo_root = os.environ["ROLLOVER_REPO_ROOT"]
        ci_dir = str(Path(repo_root) / "scripts" / "ci")
        for p in (repo_root, ci_dir):
            if p not in sys.path:
                sys.path.insert(0, p)

        from scripts.ci.release_train_github import GitHubCLI
        from scripts.ci.release_train_integration import retarget_rollover_open_prs
        from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

        with ShutdownSignalGuard(cleanup_budget_seconds=5.0, install_handlers=True):
            try:
                gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
                res = retarget_rollover_open_prs(gh, "release/2026-12-26")
                print(json.dumps(res))
                sys.exit(0)
            except RunCancelledError as exc:
                sys.stderr.write(f"CANCELLED:{exc}\\n")
                sys.exit(143)
        """
    )


def _wait_for_pid_payload(pid_file: Path, timeout: float = 10.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pid_file.exists():
            try:
                return json.loads(pid_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for fake gh pid file: {pid_file}")


def _wait_for_process_gone(pid: int, ticks: int | None, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ticks is not None:
            if not is_process_instance_alive(pid, ticks):
                return True
        else:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
        time.sleep(0.02)
    return False


@unittest.skipUnless(os.name == "posix", "POSIX process-group/SIGTERM integration tests require Linux/POSIX")
class TestRolloverRetargetRealSigtermAndResume(unittest.TestCase):
    def _setup_fixture(self, td: Path) -> Tuple[Path, Path, Path, Path]:
        bin_dir = td / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        _write_executable(bin_dir / "gh", _build_fake_gh_script())
        worker = td / "worker.py"
        worker.write_text(_build_worker_script(), encoding="utf-8")
        state_file = td / "state.json"
        state_file.write_text(
            json.dumps(
                {
                    "branches": ["release/2026-12-25", "release/2026-12-26"],
                    "prs": [
                        {"number": 4851, "base": "release/2026-12-25"},
                        {"number": 4852, "base": "release/2026-12-25"},
                        {"number": 4853, "base": "release/2026-12-25"},
                    ],
                    "retarget_history": [],
                    "comments": [],
                }
            ),
            encoding="utf-8",
        )
        pid_file = td / "gh_pids.json"
        return bin_dir, worker, state_file, pid_file

    def _base_env(self, bin_dir: Path, state_file: Path, pid_file: Path) -> Dict[str, str]:
        env = dict(os.environ)
        for k in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "ALL_PROXY", "all_proxy"):
            env.pop(k, None)
        env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
        env["ROLLOVER_REPO_ROOT"] = _REPO_ROOT
        env["ROLLOVER_STATE_FILE"] = str(state_file)
        env["ROLLOVER_PID_FILE"] = str(pid_file)
        env["AIMBA_ROLLOVER_RETARGET_ENABLED"] = "1"
        env["AIMBA_ROLLOVER_RETARGET_MAX_PRS"] = "20"
        env["AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED"] = "1"
        return env

    def test_sigterm_mid_retarget_reaps_child_and_grandchild_then_restart_resumes_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as raw_td:
            td = Path(raw_td)
            bin_dir, worker, state_file, pid_file = self._setup_fixture(td)
            env1 = self._base_env(bin_dir, state_file, pid_file)
            env1["ROLLOVER_STALL_STAGE"] = "retarget"
            env1["ROLLOVER_STALL_PR"] = "4852"

            proc1 = subprocess.Popen(
                [sys.executable, str(worker)],
                env=env1,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            parent_ticks = read_proc_starttime_ticks(proc1.pid)
            try:
                pids = _wait_for_pid_payload(pid_file, timeout=10.0)
                os.kill(proc1.pid, signal.SIGTERM)
                _out1, err1 = proc1.communicate(timeout=10.0)
            finally:
                if proc1.poll() is None:
                    proc1.kill()
                    proc1.wait(timeout=5.0)

            self.assertEqual(proc1.returncode, 143, f"expected clean SIGTERM exit 143, stderr={err1!r}")
            self.assertIn("CANCELLED:", err1)
            self.assertTrue(_wait_for_process_gone(proc1.pid, parent_ticks), "parent survived SIGTERM")
            self.assertTrue(
                _wait_for_process_gone(int(pids["child_pid"]), pids["child_ticks"]),
                f"fake gh child {pids['child_pid']} survived SIGTERM",
            )
            self.assertTrue(
                _wait_for_process_gone(int(pids["grandchild_pid"]), pids["grandchild_ticks"]),
                f"grandchild sleep {pids['grandchild_pid']} survived SIGTERM",
            )

            mid_state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual([h["number"] for h in mid_state["retarget_history"]], [4851])
            self.assertEqual([c["number"] for c in mid_state["comments"]], [4851])

            # Simulate service restart: remaining PRs 4852 & 4853 complete, 4851 is NOT re-retargeted.
            env2 = self._base_env(bin_dir, state_file, pid_file)
            proc2 = subprocess.run(
                [sys.executable, str(worker)],
                env=env2,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, f"restart run failed: stderr={proc2.stderr!r}")
            res2 = json.loads(proc2.stdout)
            self.assertEqual(res2["status"], "retargeted")
            self.assertEqual(res2["retargeted"], [4852, 4853])
            self.assertEqual(res2["failed"], [])

            final_state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual([h["number"] for h in final_state["retarget_history"]], [4851, 4852, 4853])
            self.assertEqual([c["number"] for c in final_state["comments"]], [4851, 4852, 4853])
            for c in final_state["comments"]:
                self.assertIn("<!-- aimba-rollover-retarget: old_base=release/2026-12-25 new_base=release/2026-12-26 -->", c["body"])

    def test_sigterm_during_audit_comment_propagates_cancellation_and_reaps_grandchild(self) -> None:
        with tempfile.TemporaryDirectory() as raw_td:
            td = Path(raw_td)
            bin_dir, worker, state_file, pid_file = self._setup_fixture(td)
            env1 = self._base_env(bin_dir, state_file, pid_file)
            env1["ROLLOVER_STALL_STAGE"] = "comment"
            env1["ROLLOVER_STALL_PR"] = "4851"

            proc1 = subprocess.Popen(
                [sys.executable, str(worker)],
                env=env1,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            try:
                pids = _wait_for_pid_payload(pid_file, timeout=10.0)
                os.kill(proc1.pid, signal.SIGTERM)
                _out1, err1 = proc1.communicate(timeout=10.0)
            finally:
                if proc1.poll() is None:
                    proc1.kill()
                    proc1.wait(timeout=5.0)

            self.assertEqual(proc1.returncode, 143, f"comment SIGTERM must propagate RunCancelledError, stderr={err1!r}")
            self.assertTrue(_wait_for_process_gone(int(pids["child_pid"]), pids["child_ticks"]))
            self.assertTrue(_wait_for_process_gone(int(pids["grandchild_pid"]), pids["grandchild_ticks"]))

            # PR 4851 was already retargeted before comment SIGTERM; restart must only retarget 4852 & 4853.
            env2 = self._base_env(bin_dir, state_file, pid_file)
            proc2 = subprocess.run(
                [sys.executable, str(worker)],
                env=env2,
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, f"restart run failed: stderr={proc2.stderr!r}")
            res2 = json.loads(proc2.stdout)
            self.assertEqual(res2["status"], "retargeted")
            self.assertEqual(res2["retargeted"], [4852, 4853])
            final_state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual([h["number"] for h in final_state["retarget_history"]], [4851, 4852, 4853])


if __name__ == "__main__":
    unittest.main()
