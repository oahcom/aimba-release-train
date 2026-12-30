#!/usr/bin/env python3
"""Unit and real-subprocess SIGTERM tests for G75 subprocess and env-cap hardening."""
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
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.ci import _release_train_attestation_helpers as ah
from scripts.ci import _release_train_attested_replay as ar
from scripts.ci import _release_train_combine_commit as cc
from scripts.ci import chatgpt_eval_dispatch as ced
from scripts.ci.release_train_signal_guard import RunCancelledError

_SHA_A = "a" * 40
_SHA_B = "b" * 40
_SHA_C = "c" * 40
_SHA_D = "d" * 40


def _cp(argv: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, rc, stdout, stderr)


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


def _write_fake_git(bin_dir: Path, pid_file: Path) -> Path:
    script = bin_dir / "git"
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


class TestOwnerDispatchTimeoutCaps(unittest.TestCase):
    def test_defaults_when_unset_or_blank(self) -> None:
        self.assertEqual(ced._resolve_owner_dispatch_timeouts({}), (1800, 1800))
        self.assertEqual(
            ced._resolve_owner_dispatch_timeouts(
                {"AIMBA_OWNER_CREATE_TIMEOUT_SECONDS": "   ", "AIMBA_OWNER_SEND_TIMEOUT_SECONDS": ""}
            ),
            (1800, 1800),
        )

    def test_valid_boundary_and_midrange_values(self) -> None:
        self.assertEqual(
            ced._resolve_owner_dispatch_timeouts(
                {"AIMBA_OWNER_CREATE_TIMEOUT_SECONDS": "1", "AIMBA_OWNER_SEND_TIMEOUT_SECONDS": "7200"}
            ),
            (1, 7200),
        )
        self.assertEqual(
            ced._resolve_owner_dispatch_timeouts(
                {"AIMBA_OWNER_CREATE_TIMEOUT_SECONDS": "300", "AIMBA_OWNER_SEND_TIMEOUT_SECONDS": "900"}
            ),
            (300, 900),
        )

    def test_rejects_negative_zero_overcap_and_non_numeric(self) -> None:
        bad_values = ["-1", "-1800", "0", "7201", "999999", "abc", "12.5", "nan", "inf"]
        for env_name in ("AIMBA_OWNER_CREATE_TIMEOUT_SECONDS", "AIMBA_OWNER_SEND_TIMEOUT_SECONDS"):
            for bad in bad_values:
                with self.subTest(env_name=env_name, bad=bad):
                    with self.assertRaises(ValueError):
                        ced._resolve_owner_dispatch_timeouts({env_name: bad})


class TestAttestationHelpersCancellableSubprocess(unittest.TestCase):
    def test_is_strict_git_ancestor_routes_through_cancellable_runner(self) -> None:
        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 0)) as spy:
            self.assertTrue(ah._is_strict_git_ancestor("/tmp/repo", _SHA_A, _SHA_B))
            spy.assert_called_once_with(
                ["git", "merge-base", "--is-ancestor", _SHA_A, _SHA_B],
                cwd="/tmp/repo",
                input_text=None,
                timeout=60,
            )

        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 1)):
            self.assertFalse(ah._is_strict_git_ancestor("/tmp/repo", _SHA_A, _SHA_B))

        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 128, stderr="fatal")):
            self.assertFalse(ah._is_strict_git_ancestor("/tmp/repo", _SHA_A, _SHA_B))

        with mock.patch.object(
            ah, "run_cancellable_subprocess", side_effect=subprocess.TimeoutExpired(["git"], 60)
        ):
            self.assertFalse(ah._is_strict_git_ancestor("/tmp/repo", _SHA_A, _SHA_B))

        with mock.patch.object(ah, "run_cancellable_subprocess", side_effect=RunCancelledError("sigterm")):
            with self.assertRaises(RunCancelledError):
                ah._is_strict_git_ancestor("/tmp/repo", _SHA_A, _SHA_B)

    def test_read_git_commit_message_routes_through_cancellable_runner(self) -> None:
        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 0, "hello\n")) as spy:
            self.assertEqual(ah._read_git_commit_message("/tmp/repo", _SHA_A), "hello\n")
            spy.assert_called_once_with(
                ["git", "show", "-s", "--format=%B", _SHA_A],
                cwd="/tmp/repo",
                input_text=None,
                timeout=60,
            )

        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 128, stderr="missing")):
            self.assertIsNone(ah._read_git_commit_message("/tmp/repo", _SHA_A))

        with mock.patch.object(
            ah, "run_cancellable_subprocess", side_effect=subprocess.TimeoutExpired(["git"], 60)
        ):
            self.assertIsNone(ah._read_git_commit_message("/tmp/repo", _SHA_A))

    def test_compute_git_patch_id_routes_through_cancellable_runner(self) -> None:
        diff_out = "diff --git a/x b/x\n+hello\n"
        with mock.patch.object(
            ah,
            "run_cancellable_subprocess",
            side_effect=[_cp(["git"], 0, diff_out), _cp(["git"], 0, f"{_SHA_C} {_SHA_A}\n")],
        ) as spy:
            self.assertEqual(ah._compute_git_patch_id("/tmp/repo", _SHA_A), _SHA_C)
            self.assertEqual(spy.call_count, 2)
            self.assertEqual(
                spy.call_args_list[0],
                mock.call(["git", "show", "--no-color", _SHA_A], cwd="/tmp/repo", input_text=None, timeout=60),
            )
            self.assertEqual(
                spy.call_args_list[1],
                mock.call(["git", "patch-id", "--stable"], cwd="/tmp/repo", input_text=diff_out, timeout=60),
            )

        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 1, "")):
            self.assertIsNone(ah._compute_git_patch_id("/tmp/repo", _SHA_A))

        with mock.patch.object(
            ah,
            "run_cancellable_subprocess",
            side_effect=[_cp(["git"], 0, diff_out), subprocess.TimeoutExpired(["git"], 60)],
        ):
            self.assertIsNone(ah._compute_git_patch_id("/tmp/repo", _SHA_A))

    def test_find_main_commits_mentioning_sha_routes_through_cancellable_runner(self) -> None:
        with mock.patch.object(
            ah, "run_cancellable_subprocess", return_value=_cp(["git"], 0, f"{_SHA_C}\n{_SHA_D}\n")
        ) as spy:
            self.assertEqual(ah._find_main_commits_mentioning_sha("/tmp/repo", _SHA_A, _SHA_B), [_SHA_C, _SHA_D])
            spy.assert_called_once_with(
                ["git", "log", "--format=%H", f"--grep={_SHA_B}", _SHA_A],
                cwd="/tmp/repo",
                input_text=None,
                timeout=60,
            )

        with mock.patch.object(ah, "run_cancellable_subprocess", return_value=_cp(["git"], 128)):
            self.assertEqual(ah._find_main_commits_mentioning_sha("/tmp/repo", _SHA_A, _SHA_B), [])

        with mock.patch.object(
            ah, "run_cancellable_subprocess", side_effect=subprocess.TimeoutExpired(["git"], 60)
        ):
            self.assertEqual(ah._find_main_commits_mentioning_sha("/tmp/repo", _SHA_A, _SHA_B), [])


class TestAttestedReplayAndCombineCommitCancellableSubprocess(unittest.TestCase):
    def test_read_tail_combine_messages_routes_through_cancellable_runner(self) -> None:
        cache: dict[str, str] = {}
        payload = f"{_SHA_A}\x00Subject A\n\x00{_SHA_B}\x00Subject B\n\x00"
        with mock.patch.object(ar, "run_cancellable_subprocess", return_value=_cp(["git"], 0, payload)) as spy:
            ar._read_tail_combine_messages("/tmp/repo", [_SHA_A, _SHA_B], cache)
            spy.assert_called_once_with(
                ["git", "log", "--no-walk", "--format=%H%x00%B%x00", _SHA_A, _SHA_B],
                cwd="/tmp/repo",
                timeout=30,
            )
        self.assertEqual(cache, {_SHA_A: "Subject A\n", _SHA_B: "Subject B\n"})

        fail_cache: dict[str, str] = {}
        with mock.patch.object(ar, "run_cancellable_subprocess", return_value=_cp(["git"], 128, "")):
            ar._read_tail_combine_messages("/tmp/repo", [_SHA_A], fail_cache)
        self.assertEqual(fail_cache, {})

        timeout_cache: dict[str, str] = {}
        with mock.patch.object(
            ar, "run_cancellable_subprocess", side_effect=subprocess.TimeoutExpired(["git"], 30)
        ):
            ar._read_tail_combine_messages("/tmp/repo", [_SHA_A], timeout_cache)
        self.assertEqual(timeout_cache, {})

        with mock.patch.object(ar, "run_cancellable_subprocess", side_effect=RunCancelledError("sigterm")):
            with self.assertRaises(RunCancelledError):
                ar._read_tail_combine_messages("/tmp/repo", [_SHA_A], {})

    def test_mktree_routes_through_cancellable_runner(self) -> None:
        entries = {"file.txt": ("100644", "blob", _SHA_A)}
        expected_payload = f"100644 blob {_SHA_A}\tfile.txt\x00"
        with mock.patch.object(cc, "run_cancellable_subprocess", return_value=_cp(["git"], 0, f"{_SHA_B}\n")) as spy:
            self.assertEqual(cc._mktree("/tmp/repo/.git", entries), _SHA_B)
            spy.assert_called_once_with(
                ["git", "--git-dir", "/tmp/repo/.git", "mktree", "-z"],
                input_text=expected_payload,
                text=True,
                timeout=60.0,
            )

        with mock.patch.object(cc, "run_cancellable_subprocess", return_value=_cp(["git"], 128, "", "bad tree")):
            self.assertIsNone(cc._mktree("/tmp/repo/.git", entries))

        with mock.patch.object(
            cc, "run_cancellable_subprocess", side_effect=subprocess.TimeoutExpired(["git"], 60.0)
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                cc._mktree("/tmp/repo/.git", entries)

        with mock.patch.object(cc, "run_cancellable_subprocess", side_effect=RunCancelledError("sigterm")):
            with self.assertRaises(RunCancelledError):
                cc._mktree("/tmp/repo/.git", entries)


class TestMigratedHelpersRealSigtermReap(unittest.TestCase):
    def _assert_sigterm_reaps_tree(self, child_code: str) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba-g75-sigterm-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            pid_file = root / "pids.txt"
            _write_fake_git(bin_dir, pid_file)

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
                self.assertEqual(len(pids), 2, "fake git did not record child+grandchild PIDs")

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
                self.assertEqual(leaked, [], f"leaked git process tree PIDs after SIGTERM: {leaked}")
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

    def test_attestation_helper_sigterm_reaps_child_and_grandchild(self) -> None:
        code = (
            "from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard\n"
            "from scripts.ci import _release_train_attestation_helpers as ah\n"
            "with ShutdownSignalGuard():\n"
            "    try:\n"
            f"        ah._is_strict_git_ancestor('.', {_SHA_A!r}, {_SHA_B!r})\n"
            "    except RunCancelledError:\n"
            "        print('CANCELLED', flush=True)\n"
        )
        self._assert_sigterm_reaps_tree(code)

    def test_attested_replay_sigterm_reaps_child_and_grandchild(self) -> None:
        code = (
            "from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard\n"
            "from scripts.ci import _release_train_attested_replay as ar\n"
            "with ShutdownSignalGuard():\n"
            "    try:\n"
            f"        ar._read_tail_combine_messages('.', [{_SHA_A!r}], {{}})\n"
            "    except RunCancelledError:\n"
            "        print('CANCELLED', flush=True)\n"
        )
        self._assert_sigterm_reaps_tree(code)

    def test_combine_commit_mktree_sigterm_reaps_child_and_grandchild(self) -> None:
        code = (
            "from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard\n"
            "from scripts.ci import _release_train_combine_commit as cc\n"
            "with ShutdownSignalGuard():\n"
            "    try:\n"
            f"        cc._mktree('.', {{'a.txt': ('100644', 'blob', {_SHA_A!r})}})\n"
            "    except RunCancelledError:\n"
            "        print('CANCELLED', flush=True)\n"
        )
        self._assert_sigterm_reaps_tree(code)


if __name__ == "__main__":
    unittest.main()
