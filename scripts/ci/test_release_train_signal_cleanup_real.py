"""Real subprocess, POSIX signal, and lightweight WAL crash-recovery integration tests.

Anti-cheating guarantees (no pure mocks):
- Uses real `git init`, real `git init --bare`, real `subprocess.Popen` 3-layer process trees,
  and real `os.kill(..., SIGTERM/SIGKILL)`.
- Verifies OS-level process/grandchild elimination via `(pid, /proc/<pid>/stat starttime)`,
  `.git/*.lock` absence, and bare remote ref cleanup with `--force-with-lease`.
"""
from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import threading
import time
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Dict, List, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import _release_train_promotion_split_helpers as split_helpers
import _release_train_turbo_helpers as turbo_helpers
import _sigterm_subprocess_test_helpers as sig_helpers
import release_train_turbo as turbo
from release_train_signal_guard import (
    ChildProcessRegistry,
    RunCancelledError,
    ShutdownSignalGuard,
    format_cancelled_run_payload,
    run_cancellable_subprocess,
)
from _release_train_promotion_split_helpers import (
    CleanupWAL,
    is_process_instance_alive,
    prune_orphaned_worktrees_and_tmp,
    read_proc_starttime_ticks,
)


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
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
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}")
    return proc


def _init_repo_with_bare_remote(root: Path) -> Tuple[Path, Path, str]:
    bare = root / "remote.git"
    bare.mkdir(parents=True, exist_ok=True)
    _git(bare, "init", "--bare")

    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "checkout", "-B", "main")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    _git(repo, "remote", "add", "origin", str(bare))
    _git(repo, "push", "-u", "origin", "main")
    base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip().lower()
    return repo, bare, base_sha


class TestActiveEnvConfigAndLegacyCompat(unittest.TestCase):
    def test_defaults_and_legacy_track_b_env_vars_ignored(self) -> None:
        legacy_env = {
            "AIMBA_SPECULATIVE_MODE": "yolo",
            "AIMBA_MAX_PARALLEL_SPLITS": "99",
            "AIMBA_MAX_CONCURRENT_CI_PROBES": "0",
        }
        self.assertEqual(split_helpers.resolve_promotion_batch_size(None, env=legacy_env), 16)
        self.assertEqual(split_helpers.resolve_shutdown_cleanup_budget_seconds(env=legacy_env), 24.0)
        self.assertEqual(split_helpers.resolve_stale_tmp_max_age_seconds(env=legacy_env), 3600.0)

    def test_active_env_invalid_bounds_fail_closed(self) -> None:
        bad_batch_cases: List[Dict[str, str]] = [
            {"AIMBA_PROMOTION_BATCH_SIZE": "0"},
            {"AIMBA_PROMOTION_BATCH_SIZE": "129"},
            {"AIMBA_PROMOTION_BATCH_SIZE": "abc"},
            {"AIMBA_PROMOTION_BATCH_SIZE": "-5"},
        ]
        for env in bad_batch_cases:
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    split_helpers.resolve_promotion_batch_size(None, env=env)
        with self.assertRaises(ValueError):
            split_helpers.resolve_promotion_batch_size(True, env={})  # type: ignore[arg-type]

        bad_shutdown_cases: List[Dict[str, str]] = [
            {"AIMBA_TURBO_STOP_GRACE_SECONDS": "2"},
            {"AIMBA_TURBO_STOP_GRACE_SECONDS": "10", "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "10"},
            {"AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "nan"},
        ]
        for env in bad_shutdown_cases:
            with self.subTest(env=env):
                with self.assertRaises(ValueError):
                    split_helpers.resolve_shutdown_cleanup_budget_seconds(env=env)

        with self.assertRaises(ValueError):
            split_helpers.resolve_stale_tmp_max_age_seconds(env={"AIMBA_STALE_TMP_MAX_AGE_SECONDS": "10"})


@unittest.skipUnless(os.name == "posix", "POSIX process-group/SIGTERM integration tests require Linux/POSIX")
class TestRealSignalAndWalCleanupIntegration(unittest.TestCase):
    def setUp(self) -> None:
        import tempfile
        self._td = tempfile.TemporaryDirectory(prefix="aimba-pr1-real-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_t1_three_layer_sigterm_zero_leak(self) -> None:
        """T1: turbo -> child (ShutdownSignalGuard + CleanupWAL) -> worker + grandchild -> SIGTERM."""
        repo, _bare, base_sha = _init_repo_with_bare_remote(self.root)
        tmp_ws = self.root / "ws_t1"
        tmp_ws.mkdir(parents=True, exist_ok=True)
        pending_dir = self.root / "pending-cleanup"
        lock_file = self.root / "train.lock"
        state_file = self.root / "pids_ready.json"

        child_script = self.root / "child_runner.py"
        child_script.write_text(
            f"""
import fcntl, json, os, shutil, sys, time
from pathlib import Path
sys.path.insert(0, {_CI_DIR!r})
from release_train_signal_guard import ShutdownSignalGuard, run_cancellable_subprocess, RunCancelledError
from _release_train_promotion_split_helpers import CleanupWAL, read_proc_starttime_ticks, _delete_remote_branch_with_lease

repo = Path({str(repo)!r})
tmp_ws = Path({str(tmp_ws)!r})
pending_dir = Path({str(pending_dir)!r})
lock_file = Path({str(lock_file)!r})
state_file = Path({str(state_file)!r})
base_sha = {base_sha!r}

lf = open(lock_file, "a+", encoding="utf-8")
fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
wal = CleanupWAL(pending_dir, repo_dir=str(repo), invocation_id="inv12345678")
wal.record_tmp_dir(tmp_ws)
br = "release-staging/split-2026-12-14-t1-serial"

with ShutdownSignalGuard(cleanup_budget_seconds=15.0, child_terminate_grace_seconds=2.0) as guard:
    wal.record_remote_branch(br, base_sha)
    proc = run_cancellable_subprocess(
        ["git", "-c", "gc.auto=0", "push", f"--force-with-lease=refs/heads/{{br}}:", "origin", f"{{base_sha}}:refs/heads/{{br}}"],
        cwd=str(repo), guard=guard, timeout=30.0,
    )
    assert proc.returncode == 0, proc.stderr
    marker = tmp_ws / "gc-0.pid"
    marker_tmp = tmp_ws / "gc-0.pid.tmp"
    sh_cmd = f"sleep 60 & gc=$!; printf '%s:%s\\n' $$ $gc > {{marker_tmp}} && mv {{marker_tmp}} {{marker}}; wait"
    import threading
    def _publish_state():
        deadline = time.monotonic() + 15.0
        while not marker.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        raw = marker.read_text(encoding="utf-8").strip()
        sh_pid, sleep_pid = (int(x) for x in raw.split(":"))
        entries = [{{"pid": p, "start": read_proc_starttime_ticks(p)}} for p in (sh_pid, sleep_pid)]
        state_file.write_text(json.dumps({{"child_pid": os.getpid(), "child_start": read_proc_starttime_ticks(os.getpid()), "descendants": entries}}), encoding="utf-8")
        print("READY_FOR_SIGTERM", flush=True)
    pub = threading.Thread(target=_publish_state, daemon=True)
    pub.start()
    try:
        try:
            run_cancellable_subprocess(["sh", "-c", sh_cmd], cwd=str(repo), guard=guard, timeout=60.0)
        except RunCancelledError:
            pass
    finally:
        guard.registry.terminate_all(grace_seconds=2.0)
        ok, _ = _delete_remote_branch_with_lease(str(repo), br, base_sha)
        if ok:
            wal.clear_remote_branch(br)
        shutil.rmtree(tmp_ws, ignore_errors=True)
        wal.clear_tmp_dir()
        wal.finalize_if_empty()
        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        lf.close()

sys.exit(143 if guard.signal_received == 15 else 0)
""",
            encoding="utf-8",
        )

        stop_flag = [False]
        active_box: List[object] = [None]

        def _send_sigterm_when_ready() -> None:
            deadline = time.monotonic() + 20.0
            while not state_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            stop_flag[0] = True
            proc = active_box[0]
            if proc is not None:
                turbo_helpers.signal_process_graceful(proc, signal.SIGTERM)

        stopper = threading.Thread(target=_send_sigterm_when_ready, daemon=True)
        stopper.start()
        t0 = time.monotonic()
        rc, out, _err = turbo_helpers.run_cycle_streaming(
            [sys.executable, str(child_script)],
            set_active_proc=lambda p: active_box.__setitem__(0, p),
            is_stop_requested=lambda: stop_flag[0],
            stop_grace_seconds=20.0,
            poll_interval_seconds=0.05,
        )
        elapsed = time.monotonic() - t0
        stopper.join(timeout=10.0)

        self.assertIn("READY_FOR_SIGTERM", out)
        self.assertEqual(rc, 143, f"expected graceful exit 143, got rc={rc}")
        self.assertLess(elapsed, 15.0, "shutdown exceeded grace window")

        recorded = json.loads(state_file.read_text(encoding="utf-8"))
        time.sleep(0.25)
        self.assertFalse(
            is_process_instance_alive(recorded["child_pid"], recorded["child_start"]),
            "child leader still alive",
        )
        for item in recorded["descendants"]:
            self.assertFalse(
                is_process_instance_alive(item["pid"], item["start"]),
                f"descendant PID {item['pid']} leaked as orphan/zombie",
            )

        locks = list((repo / ".git").rglob("*.lock"))
        self.assertEqual(locks, [], f"stale git lock files found: {locks}")
        self.assertFalse(tmp_ws.exists(), "tmp workspace leaked")

        remote_staging = _git(repo, "ls-remote", "--heads", "origin", "refs/heads/release-staging/*").stdout.strip()
        self.assertEqual(remote_staging, "", f"remote staging branches leaked: {remote_staging}")

        with open(lock_file, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def test_t2_sigkill_crash_wal_startup_gc_with_lease_guard(self) -> None:
        """T2: SIGKILL mid-flight -> WAL tombstone persists -> next startup GC cleans owned & spares foreign SHA."""
        repo, _bare, base_sha = _init_repo_with_bare_remote(self.root)
        tmp_ws = self.root / "ws_t2"
        tmp_ws.mkdir(parents=True, exist_ok=True)
        pending_dir = self.root / "pending-cleanup-t2"
        ready_file = self.root / "t2_ready.json"

        crash_script = self.root / "crash_runner.py"
        crash_script.write_text(
            f"""
import json, os, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, {_CI_DIR!r})
from _release_train_promotion_split_helpers import CleanupWAL

repo = Path({str(repo)!r})
tmp_ws = Path({str(tmp_ws)!r})
pending_dir = Path({str(pending_dir)!r})
ready_file = Path({str(ready_file)!r})
base_sha = {base_sha!r}

wal = CleanupWAL(pending_dir, repo_dir=str(repo), invocation_id="oldinv0001")
wal.record_tmp_dir(tmp_ws)
branches = []
for i in range(3):
    br = f"release-staging/split-2026-12-14-crash-{{i}}"
    wal.record_remote_branch(br, base_sha)
    p = subprocess.run(["git", "-c", "gc.auto=0", "push", f"--force-with-lease=refs/heads/{{br}}:", "origin", f"{{base_sha}}:refs/heads/{{br}}"], cwd=str(repo), capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    branches.append(br)
ready_file.write_text(json.dumps({{"pid": os.getpid(), "branches": branches}}), encoding="utf-8")
time.sleep(60)
""",
            encoding="utf-8",
        )

        proc = subprocess.Popen([sys.executable, str(crash_script)], start_new_session=True)
        deadline = time.monotonic() + 20.0
        while not ready_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready_file.is_file(), "crash child failed to reach ready state")

        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5.0)

        self.assertEqual(len(list(pending_dir.glob("*.json"))), 1)

        foreign_branch = "release-staging/split-2026-12-14-crash-2"
        (repo / "foreign.txt").write_text("external move\n", encoding="utf-8")
        _git(repo, "add", "foreign.txt")
        _git(repo, "commit", "-m", "foreign move")
        foreign_sha = _git(repo, "rev-parse", "HEAD").stdout.strip().lower()
        _git(repo, "push", "origin", f"{foreign_sha}:refs/heads/{foreign_branch}")

        report = prune_orphaned_worktrees_and_tmp(
            pending_dir, repo_dir_fallback=repo, current_invocation_id="newinv0002",
        )
        self.assertEqual(report.processed_wals, 1)
        self.assertEqual(set(report.deleted_remote_branches), {
            "release-staging/split-2026-12-14-crash-0",
            "release-staging/split-2026-12-14-crash-1",
        })
        self.assertTrue(any("remote_lease_refused:" in item for item in report.failed_items))
        self.assertFalse(tmp_ws.exists())
        self.assertEqual(list(pending_dir.glob("*.json")), [])

        ls_out = _git(repo, "ls-remote", "--heads", "origin", "refs/heads/release-staging/*").stdout.strip()
        self.assertIn(foreign_sha, ls_out)
        self.assertIn(foreign_branch, ls_out)
        self.assertEqual(len(ls_out.splitlines()), 1)

    def test_t4_cross_invocation_live_process_wal_is_never_deleted(self) -> None:
        """P0 regression: live process WAL MUST be skipped even when current_invocation_id differs."""
        repo, _bare, base_sha = _init_repo_with_bare_remote(self.root)
        tmp_ws = self.root / "ws_t4"
        tmp_ws.mkdir(parents=True, exist_ok=True)
        pending_dir = self.root / "pending-cleanup-t4"
        ready_file = self.root / "t4_ready.json"

        live_script = self.root / "live_runner.py"
        live_script.write_text(
            f"""
import json, os, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, {_CI_DIR!r})
from _release_train_promotion_split_helpers import CleanupWAL

repo = Path({str(repo)!r})
tmp_ws = Path({str(tmp_ws)!r})
pending_dir = Path({str(pending_dir)!r})
ready_file = Path({str(ready_file)!r})
base_sha = {base_sha!r}

wal = CleanupWAL(pending_dir, repo_dir=str(repo), invocation_id="inv-live-A")
wal.record_tmp_dir(tmp_ws)
br = "release-staging/split-2026-12-14-live-0"
wal.record_remote_branch(br, base_sha)
p = subprocess.run(["git", "-c", "gc.auto=0", "push", f"--force-with-lease=refs/heads/{{br}}:", "origin", f"{{base_sha}}:refs/heads/{{br}}"], cwd=str(repo), capture_output=True, text=True)
assert p.returncode == 0, p.stderr
ready_file.write_text(json.dumps({{"pid": os.getpid(), "tmp": str(tmp_ws), "br": br}}), encoding="utf-8")
time.sleep(30)
""",
            encoding="utf-8",
        )
        proc = subprocess.Popen([sys.executable, str(live_script)], start_new_session=True)
        try:
            deadline = time.monotonic() + 15.0
            while not ready_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready_file.is_file())
            info = json.loads(ready_file.read_text(encoding="utf-8"))

            report = prune_orphaned_worktrees_and_tmp(
                pending_dir, repo_dir_fallback=repo, current_invocation_id="inv-other-B",
            )
            self.assertEqual(report.processed_wals, 0)
            self.assertEqual(len(report.skipped_live_wals), 1)
            self.assertTrue(Path(info["tmp"]).is_dir(), "live tmp dir was deleted!")
            ls_out = _git(repo, "ls-remote", "--heads", "origin", f"refs/heads/{info['br']}").stdout.strip()
            self.assertIn(info["br"], ls_out, "live remote branch was deleted!")
        finally:
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5.0)
            prune_orphaned_worktrees_and_tmp(pending_dir, repo_dir_fallback=repo)

    def test_t5_corrupt_wal_unsafe_paths_and_subprocess_validation(self) -> None:
        """Verify corrupt WAL tolerance, unsafe path rejection, input_text, and timeout Fail-Closed."""
        repo, _bare, base_sha = _init_repo_with_bare_remote(self.root)
        pending_dir = self.root / "pending-cleanup-t5"
        pending_dir.mkdir(parents=True, exist_ok=True)
        (pending_dir / "bad_syntax.json").write_text("{not-json", encoding="utf-8")
        (pending_dir / "bad_pid.json").write_text(json.dumps({"pid": "not-an-int"}), encoding="utf-8")
        (pending_dir / "unsafe_tmp.json").write_text(
            json.dumps({"pid": 99999999, "remote_branches": {}, "tmp_dir": "/"}),
            encoding="utf-8",
        )

        report = prune_orphaned_worktrees_and_tmp(pending_dir, repo_dir_fallback=repo)
        self.assertTrue(any("bad_wal:bad_syntax.json" in x for x in report.failed_items))
        self.assertTrue(any("bad_wal:bad_pid.json" in x for x in report.failed_items))
        self.assertTrue(any("tmp_unsafe:/" in x for x in report.failed_items))
        self.assertTrue((pending_dir / "unsafe_tmp.json").is_file())

        res = run_cancellable_subprocess(
            [sys.executable, "-c", "import sys; print(sys.stdin.read().strip())"],
            input_text="hello\n",
            timeout=10.0,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "hello")
        for bad_to in (0, -1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                run_cancellable_subprocess([sys.executable, "-c", "pass"], timeout=bad_to)  # type: ignore[arg-type]

        wal = CleanupWAL(self.root / "wal_cancel", repo_dir=str(repo), invocation_id="inv-c")
        with self.assertRaises(ValueError):
            CleanupWAL(self.root / "wal_bad", run_id="../escape")
        with self.assertRaises(ValueError):
            wal.record_remote_branch("release-staging/split-*", base_sha)
        with self.assertRaises(ValueError):
            wal.record_remote_branch("-bad-flag", base_sha)

    def test_cancelled_payload_retry_class_parses_cleanly_in_turbo(self) -> None:
        import json as _json
        import tempfile as _tempfile
        from pathlib import Path as _Path

        from scripts.ci.release_train_signal_guard import format_cancelled_run_payload
        from scripts.ci.release_train_turbo import VALID_RETRY_CLASSES, parse_cycle_outcome

        payload = format_cancelled_run_payload(
            "oahcom/AiMemoryBrainArchitecture",
            dry_run=False,
            reason="cancelled before launching subprocess: git",
        )
        self.assertEqual(payload["status"], "cancelled")
        self.assertEqual(payload["retry_class"], "blocked_transient")
        self.assertIn(payload["retry_class"], VALID_RETRY_CLASSES)
        self.assertEqual(payload["blocker_kind"], "cancelled")
        self.assertEqual(payload["retry_after_seconds"], 0)

        with _tempfile.TemporaryDirectory() as td:
            lock_file = str(_Path(td) / "release-train.lock")
            outcome = parse_cycle_outcome(0, _json.dumps(payload, indent=2), lock_file=lock_file)
        self.assertEqual(outcome.exit_code, 0)
        self.assertEqual(outcome.retry_class, "blocked_transient")
        self.assertEqual(outcome.blocker_kind, "cancelled")
        self.assertNotEqual(outcome.blocker_kind, "invalid_cycle_output")
        self.assertEqual(outcome.retry_after_seconds, 0)


@unittest.skipUnless(os.name == "posix", "POSIX process-group/SIGTERM integration tests require Linux/POSIX")
class TestRealSignalAndSubprocessHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aimba-signal-real-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_three_layer_sigterm_zero_leak(self) -> None:
        """turbo -> child (ShutdownSignalGuard) -> 3 workers + grandchildren -> SIGTERM leaves 0 orphans."""
        work_dir = self.root / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        lock_file = self.root / "train.lock"
        state_file = self.root / "pids_ready.json"

        child_script = self.root / "child_runner.py"
        child_script.write_text(
            f"""
import concurrent.futures, fcntl, json, os, sys, threading, time
from pathlib import Path
sys.path.insert(0, {_CI_DIR!r})
from release_train_signal_guard import ShutdownSignalGuard, run_cancellable_subprocess, RunCancelledError

def _start_ticks(pid: int):
    try:
        raw = Path(f"/proc/{{pid}}/stat").read_text(encoding="utf-8")
        rparen = raw.rfind(")")
        return int(raw[rparen + 2:].split()[19])
    except Exception:
        return None

work_dir = Path({str(work_dir)!r})
lock_file = Path({str(lock_file)!r})
state_file = Path({str(state_file)!r})

lf = open(lock_file, "a+", encoding="utf-8")
fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
ready_barrier = threading.Barrier(3)

with ShutdownSignalGuard(cleanup_budget_seconds=15.0, child_terminate_grace_seconds=2.0) as guard:
    def _lane_worker(idx: int) -> None:
        marker = work_dir / f"gc-{{idx}}.pid"
        marker_tmp = work_dir / f"gc-{{idx}}.pid.tmp"
        sh_cmd = f"sleep 60 & gc=$!; printf '%s:%s\\\\n' $$ $gc > {{marker_tmp}} && mv {{marker_tmp}} {{marker}}; wait"
        ready_barrier.wait(timeout=15.0)
        try:
            run_cancellable_subprocess(["sh", "-c", sh_cmd], cwd=str(work_dir), guard=guard, timeout=60.0)
        except RunCancelledError:
            pass

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            futs = [ex.submit(_lane_worker, i) for i in range(3)]
            deadline = time.monotonic() + 15.0
            while time.monotonic() < deadline:
                if all((work_dir / f"gc-{{i}}.pid").is_file() for i in range(3)):
                    break
                time.sleep(0.05)
            entries = []
            for i in range(3):
                raw = (work_dir / f"gc-{{i}}.pid").read_text(encoding="utf-8").strip()
                sh_pid, sleep_pid = (int(x) for x in raw.split(":"))
                for p in (sh_pid, sleep_pid):
                    entries.append({{"pid": p, "start": _start_ticks(p)}})
            state_file.write_text(
                json.dumps({{"child_pid": os.getpid(), "child_start": _start_ticks(os.getpid()), "descendants": entries}}),
                encoding="utf-8",
            )
            print("READY_FOR_SIGTERM", flush=True)
            for f in futs:
                f.result()
    finally:
        guard.registry.terminate_all(grace_seconds=2.0)
        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        lf.close()

sys.exit(143 if guard.signal_received == 15 else 0)
""",
            encoding="utf-8",
        )

        stop_flag = [False]
        active_box: List[object] = [None]
        rfd, wfd = os.pipe()
        os.set_blocking(rfd, False)
        os.set_blocking(wfd, False)

        def _send_stop_when_ready() -> None:
            deadline = time.monotonic() + 20.0
            while not state_file.is_file() and time.monotonic() < deadline:
                time.sleep(0.05)
            stop_flag[0] = True
            try:
                os.write(wfd, b"\x01")
            except OSError:
                pass

        stopper = threading.Thread(target=_send_stop_when_ready, daemon=True)
        stopper.start()
        try:
            t0 = time.monotonic()
            rc, out, _err = turbo_helpers.run_cycle_streaming(
                [sys.executable, str(child_script)],
                set_active_proc=lambda p: active_box.__setitem__(0, p),
                is_stop_requested=lambda: stop_flag[0],
                stop_grace_seconds=20.0,
                poll_interval_seconds=0.05,
                wakeup_rfd=rfd,
            )
            elapsed = time.monotonic() - t0
        finally:
            stopper.join(timeout=10.0)
            os.close(rfd)
            os.close(wfd)

        self.assertIn("READY_FOR_SIGTERM", out)
        self.assertEqual(rc, 143, f"expected graceful exit 143, got rc={rc}")
        self.assertLess(elapsed, 15.0, "shutdown exceeded grace window")

        recorded = json.loads(state_file.read_text(encoding="utf-8"))
        time.sleep(0.25)
        self.assertFalse(
            is_process_instance_alive(recorded["child_pid"], recorded["child_start"]),
            "child leader still alive",
        )
        for item in recorded["descendants"]:
            self.assertFalse(
                is_process_instance_alive(item["pid"], item["start"]),
                f"descendant PID {item['pid']} leaked as orphan/zombie",
            )

        with open(lock_file, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def test_large_stdin_over_64kb_no_data_loss(self) -> None:
        """Large stdin (>64KB pipe buffer) must transfer intact across short poll slices."""
        payload = "".join(f"line-{i:06d}-{'x' * 50}\n" for i in range(4000))
        self.assertGreater(len(payload.encode("utf-8")), 200_000)

        echo_cmd = [
            sys.executable,
            "-c",
            "import hashlib, sys, time; data = sys.stdin.read(); time.sleep(0.05); "
            "print(f'{len(data)}:{hashlib.sha256(data.encode()).hexdigest()}')",
        ]
        import hashlib

        expected = f"{len(payload)}:{hashlib.sha256(payload.encode()).hexdigest()}"

        res_guard = run_cancellable_subprocess(
            echo_cmd,
            input_text=payload,
            timeout=15.0,
            poll_interval=0.01,
        )
        self.assertEqual(res_guard.returncode, 0, res_guard.stderr)
        self.assertEqual(res_guard.stdout.strip(), expected)

        res_turbo = turbo_helpers.run_interruptible_subprocess(
            echo_cmd,
            timeout_seconds=15.0,
            input_text=payload,
            poll_interval=0.01,
        )
        self.assertEqual(res_turbo.returncode, 0, res_turbo.stderr)
        self.assertEqual(res_turbo.stdout.strip(), expected)

    def test_run_cancelled_error_inherits_base_exception_and_pierces_except_exception(self) -> None:
        """RunCancelledError must inherit BaseException (not Exception) so except Exception cannot swallow SIGTERM."""
        self.assertTrue(issubclass(RunCancelledError, BaseException))
        self.assertFalse(issubclass(RunCancelledError, Exception))

        swallowed = False
        escaped = False
        try:
            try:
                raise RunCancelledError("SIGTERM received")
            except Exception:
                swallowed = True
        except RunCancelledError:
            escaped = True

        self.assertFalse(swallowed, "except Exception must NOT swallow RunCancelledError")
        self.assertTrue(escaped, "RunCancelledError must propagate past except Exception")

    def test_terminate_all_parallel_deadline_not_serial_2n(self) -> None:
        """terminate_all() must signal all process groups in parallel under a single shared deadline."""
        registry = ChildProcessRegistry()
        procs: List[subprocess.Popen[str]] = []
        ignore_sigterm_cmd = [
            sys.executable,
            "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)",
        ]
        try:
            for _ in range(4):
                p = registry.spawn_and_register(
                    ignore_sigterm_cmd,
                    {
                        "stdin": subprocess.DEVNULL,
                        "stdout": subprocess.DEVNULL,
                        "stderr": subprocess.DEVNULL,
                        "text": True,
                        "start_new_session": True,
                    },
                )
                procs.append(p)
            time.sleep(0.15)
            t0 = time.monotonic()
            terminated = registry.terminate_all(grace_seconds=0.6)
            elapsed = time.monotonic() - t0
        finally:
            for p in procs:
                if p.poll() is None:
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        p.wait(timeout=2.0)
                    except Exception:
                        pass

        self.assertEqual(terminated, 4)
        # Serial 4 * 0.6s would take >= 2.4s; parallel shared deadline should finish well under 2.0s.
        self.assertLess(elapsed, 2.0, f"terminate_all appears serial: elapsed={elapsed:.2f}s")
        for p in procs:
            self.assertIsNotNone(p.poll(), f"child pid={p.pid} still running after terminate_all")

    def test_subprocess_timeout_validation_fail_closed(self) -> None:
        res = run_cancellable_subprocess(
            [sys.executable, "-c", "import sys; print(sys.stdin.read().strip())"],
            input_text="hello\n",
            timeout=10.0,
        )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "hello")
        for bad_to in (0, -1, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                run_cancellable_subprocess([sys.executable, "-c", "pass"], timeout=bad_to)  # type: ignore[arg-type]

    def test_cancelled_payload_retry_class_parses_cleanly_in_turbo(self) -> None:
        payload = format_cancelled_run_payload(
            "oahcom/AiMemoryBrainArchitecture",
            dry_run=False,
            reason="cancelled before launching subprocess: git",
        )
        self.assertEqual(payload["status"], "cancelled")
        self.assertEqual(payload["retry_class"], "blocked_transient")
        self.assertIn(payload["retry_class"], turbo.VALID_RETRY_CLASSES)
        self.assertEqual(payload["blocker_kind"], "cancelled")
        self.assertEqual(payload["retry_after_seconds"], 0)

        with tempfile.TemporaryDirectory() as td:
            lock_file = str(Path(td) / "release-train.lock")
            outcome = turbo.parse_cycle_outcome(0, json.dumps(payload, indent=2), lock_file=lock_file)
        self.assertEqual(outcome.exit_code, 0)
        self.assertEqual(outcome.retry_class, "blocked_transient")
        self.assertEqual(outcome.blocker_kind, "cancelled")
        self.assertNotEqual(outcome.blocker_kind, "invalid_cycle_output")
        self.assertEqual(outcome.retry_after_seconds, 0)


class TestSignalSafetyAndGovernanceHardening(unittest.TestCase):
    def test_assert_pid_and_pgid_dead_do_not_treat_eperm_as_dead(self) -> None:
        with mock.patch.object(sig_helpers.os, "kill", side_effect=PermissionError(1, "Operation not permitted")):
            with self.assertRaises(AssertionError):
                sig_helpers.assert_pid_dead(12345, timeout=0.05)
        with mock.patch.object(sig_helpers.os, "killpg", side_effect=PermissionError(1, "Operation not permitted")):
            with self.assertRaises(AssertionError):
                sig_helpers.assert_pgid_dead(12345, timeout=0.05)

    def test_rollover_retarget_auth_failure_fails_closed(self) -> None:
        for stderr_msg in (
            "GH_TOKEN environment variable is invalid",
            "Please run gh auth login",
            "You are not logged into any GitHub hosts",
        ):
            with self.subTest(stderr_msg=stderr_msg):
                def _fail_auth(_repo: str, _branch: str, _msg: str = stderr_msg) -> object:
                    raise RuntimeError(_msg)

                with mock.patch.object(turbo_helpers, "run_owner_gate_hook") as mock_owner_gate:
                    result = turbo_helpers.run_pre_cycle_governance_hooks(
                        repo="oahcom/AiMemoryBrainArchitecture",
                        cst_date="2026-12-15",
                        active_release_branch="release/2026-12-15",
                        repo_dir="/tmp/repo",
                        dry_run=False,
                        run_owner_gate=True,
                        run_main_sync=False,
                        allow_rollover_retarget=True,
                        reconcile_protection_fn=lambda *_a, **_k: {"action": "reconciled"},
                        retarget_rollover_fn=_fail_auth,
                    )
                self.assertTrue(result["main_sync_blocked"])
                self.assertEqual(result["rollover_retarget"]["status"], "error")
                self.assertEqual(result["owner_gate"]["action"], "owner_gate_skipped_rollover_retarget_failed")
                mock_owner_gate.assert_not_called()

    def test_turbo_request_stop_is_strictly_signal_safe(self) -> None:
        """request_stop() must never call proc.poll() or signal_process_graceful() in signal context."""
        sup = turbo.TurboSupervisor(repo="oahcom/AiMemoryBrainArchitecture", release_train_cmd=["echo", "ok"])
        fake_proc = mock.MagicMock()
        sup._active_proc = fake_proc
        try:
            with mock.patch.object(turbo_helpers, "signal_process_graceful") as mock_sig:
                sup.request_stop()
            self.assertTrue(sup._stop_requested)
            fake_proc.poll.assert_not_called()
            mock_sig.assert_not_called()
        finally:
            sup.close()

    def test_run_owner_gate_hook_does_not_reconcile_release_protection(self) -> None:
        with (
            mock.patch.object(turbo_helpers, "_reconcile_active_release_protection") as mock_reconcile,
        ):
            res = turbo_helpers.run_owner_gate_hook(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-15",
                dry_run=True,
                repo_dir="/tmp/repo",
                active_release_branch="release/2026-12-15",
                owner_gate_fn=lambda **_k: [],
            )
        self.assertEqual(res["owner_gate"], [])
        mock_reconcile.assert_not_called()

    def test_legacy_track_b_env_vars_ignored_without_crash(self) -> None:
        with mock.patch.dict(os.environ, {"AIMBA_SPECULATIVE_MODE": "yolo", "AIMBA_MAX_PARALLEL_SPLITS": "8"}):
            with mock.patch("sys.stderr") as fake_err:
                split_helpers.warn_legacy_track_b_env_vars()
            self.assertTrue(fake_err.write.called)


if __name__ == "__main__":
    unittest.main()
