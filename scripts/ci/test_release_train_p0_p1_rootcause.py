"""Real-subprocess & real-bare-Git regression tests for Issue #82 (P0-2, P1-2, P1-3 + helper dedup)."""
from __future__ import annotations

import errno
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train
import release_train_git_utils as git_utils
import release_train_owner_rejection as owner_rej
import release_train_promotion_split as promo_split
import release_train_status as rts
from release_train_forward_fix import (
    AtomicBundleBlockedError,
    DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS,
    enforce_atomic_max_commits_prefix,
    resolve_atomic_bundle_max_commits,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_linear_repo(root: Path, count: int) -> tuple[Path, list[str]]:
    work = root / "work"
    work.mkdir()
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.email", "test@example.com")
    _git(work, "config", "user.name", "Test User")
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    _git(work, "add", "base.txt")
    _git(work, "commit", "-m", "chore: base")
    shas: list[str] = []
    for idx in range(count):
        (work / f"f{idx}.txt").write_text(f"v{idx}\n", encoding="utf-8")
        _git(work, "add", f"f{idx}.txt")
        _git(work, "commit", "-m", f"feat: commit {idx} (#{100 + idx})")
        shas.append(_git(work, "rev-parse", "HEAD"))
    return work, shas


def _marker_comment(head_sha: str, supersedes: list[str] | None = None) -> str:
    payload: dict[str, object] = {
        "head_sha": head_sha,
        "worker_session": "gemini-subagent-test",
        "reviewer_1": "11111111-1111-4111-8111-111111111111",
        "reviewer_2": "22222222-2222-4222-8222-222222222222",
        "verdict": "APPROVE_2X",
    }
    if supersedes:
        payload["supersedes_commits"] = supersedes
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->"


class P02ForwardFixBundleExpansionTests(unittest.TestCase):
    def test_max_commits_10_expands_single_bundle_and_blocks_over_hard_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work, shas = _init_linear_repo(Path(td), 15)
            # Bundle spans indices 0..11 (12 commits > max_commits=10); indices 12..14 are unrelated.
            comments = {shas[11]: [_marker_comment(shas[11], [shas[0]])]}

            # Default hard cap (64) auto-expands to exact minimal closed prefix shas[:12]
            selected = enforce_atomic_max_commits_prefix(
                shas, 10, repo_dir=str(work), fetch_commit_comments=lambda s: comments.get(s, []),
            )
            self.assertEqual(selected, shas[:12])

            # Bundle exactly at hard cap (12 == 12) succeeds
            selected_exact = enforce_atomic_max_commits_prefix(
                shas, 10, repo_dir=str(work),
                fetch_commit_comments=lambda s: comments.get(s, []),
                atomic_bundle_max_commits=12,
            )
            self.assertEqual(selected_exact, shas[:12])

            # Bundle exceeding hard cap via env raises structured AtomicBundleBlockedError
            with mock.patch.dict(os.environ, {"AIMBA_ATOMIC_BUNDLE_MAX_COMMITS": "11"}):
                with self.assertRaises(AtomicBundleBlockedError) as ctx:
                    enforce_atomic_max_commits_prefix(
                        shas, 10, repo_dir=str(work),
                        fetch_commit_comments=lambda s: comments.get(s, []),
                    )
                self.assertEqual(ctx.exception.train_state, "blocked")
                self.assertEqual(ctx.exception.bundle_size, 12)
                self.assertEqual(ctx.exception.max_commits, 10)
                self.assertEqual(ctx.exception.hard_cap, 11)

                # Explicit cap overrides env
                override_sel = enforce_atomic_max_commits_prefix(
                    shas, 10, repo_dir=str(work),
                    fetch_commit_comments=lambda s: comments.get(s, []),
                    atomic_bundle_max_commits=12,
                )
                self.assertEqual(override_sel, shas[:12])

            # Transitive overlapping bundle: c11 supersedes c0, c13 supersedes c10 -> fixed-point shas[:14]
            transitive = {
                shas[11]: [_marker_comment(shas[11], [shas[0]])],
                shas[13]: [_marker_comment(shas[13], [shas[10]])],
            }
            selected_trans = enforce_atomic_max_commits_prefix(
                shas, 10, repo_dir=str(work), fetch_commit_comments=lambda s: transitive.get(s, []),
            )
            self.assertEqual(selected_trans, shas[:14])

            # Unlimited max_commits=0 returns full list unchanged
            self.assertEqual(
                enforce_atomic_max_commits_prefix(
                    shas, 0, repo_dir=str(work), fetch_commit_comments=lambda s: transitive.get(s, []),
                ),
                shas,
            )

    def test_resolve_atomic_bundle_max_commits_validation(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_ATOMIC_BUNDLE_MAX_COMMITS", None)
            self.assertEqual(resolve_atomic_bundle_max_commits(), DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS)
        for bad in ("0", "-1", "abc"):
            with mock.patch.dict(os.environ, {"AIMBA_ATOMIC_BUNDLE_MAX_COMMITS": bad}):
                with self.assertRaises(ValueError):
                    resolve_atomic_bundle_max_commits()
        for bad_explicit in (0, -3, True):
            with self.assertRaises(ValueError):
                resolve_atomic_bundle_max_commits(bad_explicit)  # type: ignore[arg-type]

    def test_cli_main_returns_structured_blocked_json_and_status_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            status_file = str(Path(td) / "status.json")
            err = AtomicBundleBlockedError(
                "Fail-Closed: single minimal atomic forward-fix bundle exceeds hard cap 11",
                bundle_size=12,
                max_commits=10,
                hard_cap=11,
                old_sha="a" * 40,
                fix_sha="b" * 40,
            )

            def _fake_run(*args, **kwargs):
                with rts.train_status_scope(lock, status_file=status_file) as scope:
                    scope.mark_running("release/2026-12-10", "release/2026-12-11")
                    raise err

            buf = io.StringIO()
            with (
                mock.patch.object(release_train, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(release_train, "run_release_train", side_effect=_fake_run),
                redirect_stdout(buf),
            ):
                rc = release_train.main(["--lock-file", lock, "--status-file", status_file])

            self.assertEqual(rc, release_train.BLOCKED_EXIT_CODE)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "blocked")
            self.assertTrue(payload["blocked"])
            self.assertFalse(payload["promoted"])
            self.assertEqual(payload["bundle_size"], 12)
            self.assertEqual(payload["hard_cap"], 11)
            saved = rts.read_train_status(status_file)
            self.assertEqual(saved["state"], "blocked")
            self.assertEqual(saved["phase"], "blocked")


class P12StatusSignalAndStalePidTests(unittest.TestCase):
    def _run_signal_subprocess(self, sig: signal.Signals) -> tuple[int, dict]:
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "train.lock"
            status_path = Path(td) / "status.json"
            ready_path = Path(td) / "ready"
            script = (
                "import sys, time\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, { _CI_DIR!r })\n"
                "import release_train_status as rts\n"
                f"with rts.train_status_scope({str(lock)!r}, status_file={str(status_path)!r}) as scope:\n"
                "    scope.mark_running('release/2026-12-10', 'release/2026-12-11', phase='integrating')\n"
                f"    Path({str(ready_path)!r}).write_text('ok', encoding='utf-8')\n"
                "    time.sleep(30)\n"
            )
            proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 10.0
                while not ready_path.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(ready_path.exists(), "child did not reach running state")
                os.kill(proc.pid, sig)
                rc = proc.wait(timeout=10)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
            raw = json.loads(status_path.read_text(encoding="utf-8"))
            return rc, raw

    def test_real_subprocess_sigterm_persists_aborted(self) -> None:
        rc, raw = self._run_signal_subprocess(signal.SIGTERM)
        self.assertEqual(rc, 128 + int(signal.SIGTERM))
        self.assertEqual(raw["state"], "aborted")
        self.assertEqual(raw["phase"], "aborted")
        self.assertIn("SIGTERM", raw["error"])
        self.assertTrue(rts.is_non_success_state(raw["state"]))

    def test_real_subprocess_sigint_persists_interrupted(self) -> None:
        rc, raw = self._run_signal_subprocess(signal.SIGINT)
        self.assertEqual(rc, 128 + int(signal.SIGINT))
        self.assertEqual(raw["state"], "interrupted")
        self.assertEqual(raw["phase"], "interrupted")
        self.assertIn("SIGINT", raw["error"])
        self.assertTrue(rts.is_non_success_state(raw["state"]))

    def test_signal_handlers_restored_and_stale_pid_reconciliation(self) -> None:
        prev_term = signal.getsignal(signal.SIGTERM)
        prev_int = signal.getsignal(signal.SIGINT)
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            status_path = Path(td) / "status.json"
            # Spawn and reap a real short-lived process to guarantee a dead PID
            dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
            dead_pid = dead_proc.pid
            dead_proc.wait(timeout=5)

            rts.write_train_status(
                status_path,
                state="running",
                phase="integrating",
                today_branch="release/2026-12-10",
                next_branch="release/2026-12-11",
                started_at="2026-12-10T01:00:00+00:00",
                pid=dead_pid,
            )

            # Read-only read_train_status flags stale/aborted WITHOUT mutating disk
            inspected = rts.read_train_status(status_path)
            self.assertEqual(inspected["state"], "aborted")
            self.assertEqual(inspected["phase"], "stale_pid")
            self.assertTrue(inspected["stale"])
            raw_on_disk = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(raw_on_disk["state"], "running")

            # Entering train_status_scope reconciles stale running status on disk preserving metadata
            # Entering train_status_scope alone (before flock) does NOT mutate disk;
            # calling reconcile_stale() (after flock) reconciles stale status preserving metadata.
            with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                self.assertEqual(json.loads(status_path.read_text(encoding="utf-8"))["state"], "running")
                scope.reconcile_stale()
                reconciled_disk = json.loads(status_path.read_text(encoding="utf-8"))
                self.assertEqual(reconciled_disk["state"], "aborted")
                self.assertEqual(reconciled_disk["phase"], "stale_pid")
                self.assertEqual(reconciled_disk["today_branch"], "release/2026-12-10")
                self.assertEqual(reconciled_disk["started_at"], "2026-12-10T01:00:00+00:00")
                self.assertEqual(reconciled_disk["pid"], dead_pid)

            self.assertIs(signal.getsignal(signal.SIGTERM), prev_term)
            self.assertIs(signal.getsignal(signal.SIGINT), prev_int)

            # EPERM from os.kill is treated as alive
            with mock.patch("os.kill", side_effect=OSError(errno.EPERM, "Operation not permitted")):
                self.assertTrue(rts._is_pid_alive(12345))

    def test_stale_reconcile_race_cannot_overwrite_new_active_owner(self) -> None:
        """Deterministic barrier test: stale reader racing with a new live owner must not clobber running."""
        with tempfile.TemporaryDirectory() as td:
            status_path = Path(td) / "status.json"
            dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
            dead_pid = dead_proc.pid
            dead_proc.wait(timeout=5)
            rts.write_train_status(
                status_path, state="running", phase="started",
                today_branch="release/2026-12-10", next_branch="release/2026-12-11",
                pid=dead_pid,
            )

            read_done = threading.Event()
            owner_written = threading.Event()
            orig_lock = rts._status_io_lock
            first_reconcile_paused = {"done": False}

            @rts.contextlib.contextmanager
            def _paused_lock(p: Path):
                if threading.current_thread().name == "stale-reconciler" and not first_reconcile_paused["done"]:
                    first_reconcile_paused["done"] = True
                    read_done.set()
                    self.assertTrue(owner_written.wait(timeout=5.0))
                with orig_lock(p):
                    yield

            results: dict[str, object] = {}

            def _reconciler() -> None:
                results["rec"] = rts.read_train_status(status_path, check_pid=True, reconcile_stale=True)

            with mock.patch.object(rts, "_status_io_lock", side_effect=_paused_lock):
                t = threading.Thread(target=_reconciler, name="stale-reconciler")
                t.start()
                self.assertTrue(read_done.wait(timeout=5.0))
                rts.write_train_status(
                    status_path, state="running", phase="integrating",
                    today_branch="release/2026-12-10", next_branch="release/2026-12-11",
                    pid=os.getpid(),
                )
                owner_written.set()
                t.join(timeout=5.0)

            final_disk = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(final_disk["state"], "running")
            self.assertEqual(final_disk["pid"], os.getpid())
            self.assertEqual(results["rec"]["state"], "running")
            self.assertEqual(results["rec"]["pid"], os.getpid())

    def test_signal_handler_defers_status_write_to_exit_no_nested_io(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            status_path = Path(td) / "status.json"
            calls = {"n": 0}
            orig_write = rts.write_train_status

            def _counting_write(*args, **kwargs):
                calls["n"] += 1
                return orig_write(*args, **kwargs)

            with mock.patch.object(rts, "write_train_status", side_effect=_counting_write):
                with self.assertRaises(rts.TrainSignalAbort):
                    with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                        scope.mark_running("release/2026-12-10", "release/2026-12-11")
                        self.assertEqual(calls["n"], 1)
                        scope._handle_signal(signal.SIGTERM, None)

            final_disk = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(final_disk["state"], "aborted")
            self.assertEqual(calls["n"], 2)

    def test_signal_during_flock_acquire_and_release_no_deadlock(self) -> None:
        import fcntl

        orig_flock = fcntl.flock
        for sig, expected_state in (
            (signal.SIGTERM, "aborted"),
            (signal.SIGINT, "interrupted"),
        ):
            for boundary in ("after_acquire", "before_release"):
                with self.subTest(sig=sig.name, boundary=boundary):
                    with tempfile.TemporaryDirectory() as td:
                        lock = str(Path(td) / "train.lock")
                        status_path = Path(td) / "status.json"
                        injected = {"done": False}

                        def _injecting_flock(fd: int, op: int, _sig=sig, _boundary=boundary):
                            if _boundary == "before_release" and op == fcntl.LOCK_UN and not injected["done"]:
                                injected["done"] = True
                                os.kill(os.getpid(), _sig)
                            res = orig_flock(fd, op)
                            if _boundary == "after_acquire" and op == fcntl.LOCK_EX and not injected["done"]:
                                injected["done"] = True
                                os.kill(os.getpid(), _sig)
                            return res

                        with self.assertRaises(rts.TrainSignalAbort) as ctx:
                            with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                                with mock.patch.object(rts.fcntl, "flock", side_effect=_injecting_flock):
                                    scope.mark_running("release/2026-12-10", "release/2026-12-11")

                        self.assertTrue(injected["done"])
                        self.assertEqual(ctx.exception.code, 128 + int(sig))
                        self.assertEqual(ctx.exception.train_state, expected_state)
                        final_disk = json.loads(status_path.read_text(encoding="utf-8"))
                        self.assertEqual(final_disk["state"], expected_state)
                        self.assertEqual(final_disk["phase"], expected_state)
                        # Verify the companion flock was cleanly released (non-blocking acquire succeeds).
                        lock_path = status_path.parent / f".{status_path.name}.lock"
                        check_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
                        try:
                            orig_flock(check_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            orig_flock(check_fd, fcntl.LOCK_UN)
                        finally:
                            os.close(check_fd)

    def test_signal_during_exit_terminal_persistence_completes_before_delivery(self) -> None:
        import fcntl

        orig_flock = fcntl.flock
        for sig in (signal.SIGTERM, signal.SIGINT):
            with self.subTest(sig=sig.name):
                with tempfile.TemporaryDirectory() as td:
                    lock = str(Path(td) / "train.lock")
                    status_path = Path(td) / "status.json"
                    delivered: list[tuple[int, str]] = []
                    prev_outer = signal.getsignal(sig)

                    def _outer_handler(signum: int, _frame: Any) -> None:
                        disk = json.loads(status_path.read_text(encoding="utf-8"))
                        delivered.append((signum, disk["state"]))

                    signal.signal(sig, _outer_handler)
                    try:
                        in_exit = {"armed": False, "sent": False}

                        def _inject_on_exit_flock(fd: int, op: int, _sig=sig):
                            res = orig_flock(fd, op)
                            if in_exit["armed"] and op == fcntl.LOCK_EX and not in_exit["sent"]:
                                in_exit["sent"] = True
                                os.kill(os.getpid(), _sig)
                            return res

                        with mock.patch.object(rts.fcntl, "flock", side_effect=_inject_on_exit_flock):
                            with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                                scope.mark_running("release/2026-12-10", "release/2026-12-11")
                                scope.mark_finished(state="succeeded", phase="promoted")
                                in_exit["armed"] = True

                        self.assertTrue(in_exit["sent"])
                        final_disk = json.loads(status_path.read_text(encoding="utf-8"))
                        self.assertEqual(final_disk["state"], "succeeded")
                        self.assertEqual(final_disk["phase"], "promoted")
                        # Pending signal was delivered to restored outer handler AFTER status persisted.
                        self.assertEqual(delivered, [(int(sig), "succeeded")])
                    finally:
                        signal.signal(sig, prev_outer)

    def test_signal_at_exit_entry_before_sigmask_persists_terminal_status(self) -> None:
        orig_sigmask = signal.pthread_sigmask
        for sig, expected_state in (
            (signal.SIGTERM, "aborted"),
            (signal.SIGINT, "interrupted"),
        ):
            with self.subTest(sig=sig.name):
                with tempfile.TemporaryDirectory() as td:
                    lock = str(Path(td) / "train.lock")
                    status_path = Path(td) / "status.json"
                    before_handler = signal.getsignal(sig)
                    before_mask = orig_sigmask(signal.SIG_BLOCK, set())
                    injected = {"done": False}

                    def _inject_before_block(how: int, mask: Any, _sig=sig):
                        if how == signal.SIG_BLOCK and not injected["done"]:
                            injected["done"] = True
                            os.kill(os.getpid(), _sig)
                        return orig_sigmask(how, mask)

                    with self.assertRaises(rts.TrainSignalAbort) as ctx:
                        with mock.patch.object(rts.signal, "pthread_sigmask", side_effect=_inject_before_block):
                            with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                                scope.mark_running("release/2026-12-10", "release/2026-12-11")
                                scope.mark_finished(state="succeeded", phase="promoted")

                    self.assertTrue(injected["done"])
                    self.assertEqual(ctx.exception.code, 128 + int(sig))
                    self.assertEqual(ctx.exception.train_state, expected_state)
                    final_disk = json.loads(status_path.read_text(encoding="utf-8"))
                    self.assertEqual(final_disk["state"], expected_state)
                    self.assertEqual(final_disk["phase"], expected_state)
                    self.assertEqual(signal.getsignal(sig), before_handler)
                    self.assertEqual(orig_sigmask(signal.SIG_BLOCK, set()), before_mask)

    def test_signal_at_very_first_call_in_exit_persists_terminal_status(self) -> None:
        orig_current_thread = rts.threading.current_thread
        orig_sigmask = signal.pthread_sigmask
        with tempfile.TemporaryDirectory() as td:
            lock = str(Path(td) / "train.lock")
            status_path = Path(td) / "status.json"
            before_handler = signal.getsignal(signal.SIGTERM)
            before_mask = orig_sigmask(signal.SIG_BLOCK, set())
            armed = {"on": False, "sent": False}

            def _inject_on_entry():
                if armed["on"] and not armed["sent"]:
                    armed["sent"] = True
                    os.kill(os.getpid(), signal.SIGTERM)
                return orig_current_thread()

            with self.assertRaises(rts.TrainSignalAbort) as ctx:
                with mock.patch.object(rts.threading, "current_thread", side_effect=_inject_on_entry):
                    with rts.train_status_scope(lock, status_file=str(status_path)) as scope:
                        scope.mark_running("release/2026-12-10", "release/2026-12-11")
                        scope.mark_finished(state="succeeded", phase="promoted")
                        armed["on"] = True

            self.assertTrue(armed["sent"])
            self.assertEqual(ctx.exception.train_state, "aborted")
            final_disk = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(final_disk["state"], "aborted")
            self.assertEqual(signal.getsignal(signal.SIGTERM), before_handler)
            self.assertEqual(orig_sigmask(signal.SIG_BLOCK, set()), before_mask)

    def test_oversized_pid_does_not_raise_overflow_or_reconcile(self) -> None:
        for bad_pid in (2**31, 10**30):
            with self.subTest(bad_pid=bad_pid):
                self.assertTrue(rts._is_pid_alive(bad_pid))
                with tempfile.TemporaryDirectory() as td:
                    status_path = Path(td) / "status.json"
                    status_path.write_text(
                        json.dumps({"state": "running", "phase": "started", "pid": bad_pid}),
                        encoding="utf-8",
                    )
                    got = rts.read_train_status(status_path, check_pid=True, reconcile_stale=True)
                    self.assertIsNotNone(got)
                    self.assertEqual(got["state"], "running")
                    disk = json.loads(status_path.read_text(encoding="utf-8"))
                    self.assertEqual(disk["state"], "running")
                    self.assertEqual(disk["pid"], bad_pid)


class _RealGitGH:
    """Minimal real-git remote adapter for bare-Git promotion split tests."""

    def _run(self, cmd: list[str], cwd: str | None = None) -> str:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"command failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def _git_remote(self, args: list[str], cwd: str | None = None) -> str:
        return self._run(["git", *args], cwd=cwd)


class P13PromotionSplitRemoteAndDedupTests(unittest.TestCase):
    def _make_bare_and_clone(self, root: Path, *, create_today: bool) -> tuple[Path, Path, str]:
        bare = root / "origin.git"
        _git(root, "init", "--bare", str(bare))
        seed = root / "seed"
        seed.mkdir()
        _git(seed, "init", "-b", "main")
        _git(seed, "config", "user.email", "test@example.com")
        _git(seed, "config", "user.name", "Test User")
        (seed / "a.txt").write_text("init\n", encoding="utf-8")
        _git(seed, "add", "a.txt")
        _git(seed, "commit", "-m", "chore: init")
        _git(seed, "remote", "add", "origin", str(bare))
        _git(seed, "push", "-u", "origin", "main")
        main_sha = _git(seed, "rev-parse", "HEAD")
        if create_today:
            _git(seed, "checkout", "-b", "release/2026-12-10")
            (seed / "b.txt").write_text("today\n", encoding="utf-8")
            _git(seed, "add", "b.txt")
            _git(seed, "commit", "-m", "feat: today (#201)")
            _git(seed, "push", "origin", "release/2026-12-10")
        clone = root / "clone"
        _git(root, "clone", "--branch", "main", "--single-branch", str(bare), str(clone))
        return bare, clone, main_sha

    def test_real_bare_git_distinguishes_absent_exists_and_remote_failure(self) -> None:
        now = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
        gh = _RealGitGH()

        # 1) Remote today_branch genuinely absent (ls-remote exit 0 + empty stdout) -> succeeds cleanly
        with tempfile.TemporaryDirectory() as td:
            _, clone, main_sha = self._make_bare_and_clone(Path(td), create_today=False)
            res = promo_split.promote_decoupled_batch(
                gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(clone),
                lock_path=Path(td) / "train.lock", today_branch="release/2026-12-10",
                tag_base="v2026.12.10", candidates=[], required_checks=[],
                review_verifier=lambda *a, **k: (True, "ok"),
                verify_candidate_ci=lambda *a, **k: (True, []), now=now,
            )
            self.assertFalse(res.promoted)
            self.assertEqual(res.main_before, main_sha)

        # 2) Remote today_branch exists -> ls-remote + fetch succeed and populate remote tracking ref
        with tempfile.TemporaryDirectory() as td:
            _, clone, _ = self._make_bare_and_clone(Path(td), create_today=True)
            res = promo_split.promote_decoupled_batch(
                gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(clone),
                lock_path=Path(td) / "train.lock", today_branch="release/2026-12-10",
                tag_base="v2026.12.10", candidates=[], required_checks=[],
                review_verifier=lambda *a, **k: (True, "ok"),
                verify_candidate_ci=lambda *a, **k: (True, []), now=now,
            )
            self.assertFalse(res.promoted)
            ref_check = git_utils._run_git(str(clone), ["rev-parse", "--verify", "refs/remotes/origin/release/2026-12-10^{commit}"])
            self.assertEqual(ref_check.returncode, 0)

        # 3) Network/auth/remote failure during ls-remote -> MUST fail closed (NOT silently swallowed)
        with tempfile.TemporaryDirectory() as td:
            _, clone, _ = self._make_bare_and_clone(Path(td), create_today=False)
            failing_gh = _RealGitGH()
            orig_git_remote = failing_gh._git_remote

            def _fail_ls_remote(args: list[str], cwd: str | None = None) -> str:
                if args and args[0] == "ls-remote":
                    raise RuntimeError("fatal: could not read Username for 'https://github.com': auth failed")
                return orig_git_remote(args, cwd=cwd)

            failing_gh._git_remote = _fail_ls_remote  # type: ignore[method-assign]
            with self.assertRaisesRegex(RuntimeError, "auth failed"):
                promo_split.promote_decoupled_batch(
                    failing_gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(clone),
                    lock_path=Path(td) / "train.lock", today_branch="release/2026-12-10",
                    tag_base="v2026.12.10", candidates=[], required_checks=[],
                    review_verifier=lambda *a, **k: (True, "ok"),
                    verify_candidate_ci=lambda *a, **k: (True, []), now=now,
                )

        # 4) Fetch succeeds superficially but leaves remote tracking ref missing -> fail closed
        with tempfile.TemporaryDirectory() as td:
            _, clone, _ = self._make_bare_and_clone(Path(td), create_today=True)
            noop_fetch_gh = _RealGitGH()
            orig_git_remote = noop_fetch_gh._git_remote

            def _noop_today_fetch(args: list[str], cwd: str | None = None) -> str:
                if args and args[0] == "fetch" and any("release/2026-12-10" in a for a in args):
                    return ""
                return orig_git_remote(args, cwd=cwd)

            noop_fetch_gh._git_remote = _noop_today_fetch  # type: ignore[method-assign]
            with self.assertRaisesRegex(RuntimeError, "could not resolve"):
                promo_split.promote_decoupled_batch(
                    noop_fetch_gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(clone),
                    lock_path=Path(td) / "train.lock", today_branch="release/2026-12-10",
                    tag_base="v2026.12.10", candidates=[], required_checks=[],
                    review_verifier=lambda *a, **k: (True, "ok"),
                    verify_candidate_ci=lambda *a, **k: (True, []), now=now,
                )

    def test_shared_git_helpers_deduplicated(self) -> None:
        self.assertIs(owner_rej._require_hex40, git_utils._require_hex40)
        self.assertIs(promo_split._require_hex40, git_utils._require_hex40)
        self.assertIs(owner_rej._run_git, git_utils._run_git)
        self.assertIs(promo_split._run_git, git_utils._run_git)
        self.assertEqual(git_utils._require_hex40("A" * 40, "test"), "a" * 40)
        with self.assertRaises(RuntimeError):
            git_utils._require_hex40("not-a-sha", "test")

    def test_unknown_oserror_pid_alive_is_conservative_and_float_cap_rejected(self) -> None:
        with mock.patch.object(rts.os, "kill", side_effect=OSError(errno.EINVAL, "einval")):
            self.assertTrue(rts._is_pid_alive(12345))
        with mock.patch.object(rts.os, "kill", side_effect=OSError(errno.ESRCH, "esrch")):
            self.assertFalse(rts._is_pid_alive(12345))
        for malformed_pid in ("not-a-pid", True, False, 0, -7, 1.5, None):
            with tempfile.TemporaryDirectory() as td:
                sp = Path(td) / "status.json"
                sp.write_text(json.dumps({"state": "running", "pid": malformed_pid, "phase": "init"}), encoding="utf-8")
                loaded = rts.read_train_status(sp, reconcile_stale=True)
                self.assertEqual(loaded["state"], "running", f"malformed pid {malformed_pid!r} must not reconcile to aborted")
                on_disk = json.loads(sp.read_text(encoding="utf-8"))
                self.assertEqual(on_disk["state"], "running")
        with self.assertRaises(ValueError):
            resolve_atomic_bundle_max_commits(1.5)  # type: ignore[arg-type]
        for bad_cap in (True, 1.5, 0, -1):
            with self.assertRaises(ValueError):
                enforce_atomic_max_commits_prefix(
                    ["a" * 40], 10, repo_dir=".", fetch_commit_comments=lambda _s: [],
                    atomic_bundle_max_commits=bad_cap,  # type: ignore[arg-type]
                )
            with self.assertRaises(ValueError):
                enforce_atomic_max_commits_prefix(
                    ["a" * 40], 0, repo_dir=".", fetch_commit_comments=lambda _s: [],
                    atomic_bundle_max_commits=bad_cap,  # type: ignore[arg-type]
                )
        self.assertEqual(
            enforce_atomic_max_commits_prefix(
                ["a" * 40], 10, repo_dir=".", fetch_commit_comments=lambda _s: [],
                atomic_bundle_max_commits=32,
            ),
            ["a" * 40],
        )
        self.assertEqual(
            enforce_atomic_max_commits_prefix(
                ["a" * 40], 0, repo_dir=".", fetch_commit_comments=lambda _s: [],
                atomic_bundle_max_commits=32,
            ),
            ["a" * 40],
        )


if __name__ == "__main__":
    unittest.main()
