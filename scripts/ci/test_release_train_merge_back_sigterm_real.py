"""Real-subprocess SIGTERM reaping and restart-resume hard-gate tests for Phase 2 DAG merge-back."""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.ci._sigterm_subprocess_test_helpers import (
    assert_pid_dead,
    is_flock_held,
    read_proc_starttime,
    wait_for_json,
    wait_until,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _create_diverged_repo_with_cherry_pick(root: Path, today: str) -> tuple[Path, Path, str, str]:
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "Test User")
    _git(work, "config", "user.email", "test@example.com")
    _git(work, "checkout", "-b", "main")
    (work / "base.txt").write_text("base\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "chore: init")
    _git(work, "push", "-u", "origin", "main")

    _git(work, "checkout", "-b", today)
    (work / "rel.txt").write_text("rel-v1\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: rel-v1 (#101)")
    c1 = _git(work, "rev-parse", "HEAD")
    (work / "rel.txt").write_text("rel-v2\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "feat: rel-v2 (#102)")
    rel_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "-u", "origin", today)

    _git(work, "checkout", "main")
    _git(work, "cherry-pick", "-x", c1)
    main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "main")
    return bare, work, main_sha, rel_sha


class RealSubprocessMergeBackSigtermResumeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="p2-mb-sigterm-"))
        self.today = "release/2026-12-29"
        self.bare, self.work, self.main_sha, self.rel_sha = _create_diverged_repo_with_cherry_pick(self.root, self.today)

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_1_sigterm_during_git_plumbing_reaps_grandchild_and_restart_converges_idempotently(self) -> None:
        real_git = shutil.which("git")
        self.assertTrue(real_git)
        fake_bin = self.root / "fake_bin"
        fake_bin.mkdir()
        ready_file = self.root / "git_ready.json"
        lock_file = self.root / "release-train.lock"

        wrapper = fake_bin / "git"
        wrapper.write_text(
            f"""#!/usr/bin/env bash
if [ "$1" = "commit-tree" ] && [ "${{AIMBA_TEST_STALL_COMMIT_TREE:-0}}" = "1" ]; then
  sleep 60 &
  gc_pid=$!
  printf '{{"wrapper_pid": %d, "grandchild_pid": %d}}\\n' "$$" "$gc_pid" > "{ready_file}"
  wait "$gc_pid"
  exit 143
fi
exec "{real_git}" "$@"
""",
            encoding="utf-8",
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        worker_script = self.root / "worker_converge.py"
        worker_script.write_text(
            f"""import contextlib, json, os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT)!r})
sys.path.insert(0, {str(REPO_ROOT / 'scripts' / 'ci')!r})
import release_train_phase2 as p2
from release_train_signal_guard import RunCancelledError, ShutdownSignalGuard

class _LocalGH:
    repo = "oahcom/AiMemoryBrainArchitecture"
    def _git_remote(self, subargs, *, cwd=None, **kwargs):
        p = subprocess.run(["git", *subargs], cwd=cwd, capture_output=True, text=True, check=True)
        return p.stdout
    def _run(self, args, *, cwd):
        p = subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True)
        return p.stdout
    @contextlib.contextmanager
    def brief_unlock(self, branch, *, allow_force_push=False, allow_merge_commit=False, restore_locked=True):
        yield

try:
    with ShutdownSignalGuard():
        ok = p2.converge_diverged_today_branch(
            _LocalGH(),
            {str(self.work)!r},
            {self.today!r},
            {self.main_sha!r},
            lock_path=Path({str(lock_file)!r}),
            zero_diff_only=True,
        )
    print(json.dumps({{"ok": ok}}))
    sys.exit(0 if ok else 2)
except (RunCancelledError, InterruptedError):
    sys.exit(143)
""",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
        env["AIMBA_TEST_STALL_COMMIT_TREE"] = "1"
        proc = subprocess.Popen(
            [sys.executable, str(worker_script)],
            cwd=str(self.work),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            pids = wait_for_json(ready_file, timeout=15.0)
            wrapper_pid = int(pids["wrapper_pid"])
            grandchild_pid = int(pids["grandchild_pid"])
            self.assertIsNotNone(read_proc_starttime(grandchild_pid))

            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=20.0)
            self.assertEqual(proc.returncode, 143, f"expected rc=143, got {proc.returncode}; stderr={stderr}")
            assert_pid_dead(wrapper_pid, timeout=10.0)
            assert_pid_dead(grandchild_pid, timeout=10.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        _git(self.work, "fetch", "origin", self.today)
        self.assertEqual(_git(self.work, "rev-parse", f"origin/{self.today}"), self.rel_sha)
        self.assertEqual(_git(self.work, "status", "--porcelain"), "")

        env_resume = os.environ.copy()
        env_resume["AIMBA_TEST_STALL_COMMIT_TREE"] = "0"
        res1 = subprocess.run([sys.executable, str(worker_script)], cwd=str(self.work), env=env_resume, capture_output=True, text=True, timeout=30)
        self.assertEqual(res1.returncode, 0, f"resume failed: {res1.stdout} {res1.stderr}")
        _git(self.work, "fetch", "origin", self.today)
        bridged = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "rev-list", "--parents", "-n", "1", bridged).split(), [bridged, self.rel_sha, self.main_sha])
        self.assertEqual(_git(self.work, "merge-base", self.main_sha, bridged), self.main_sha)
        self.assertEqual(_git(self.work, "show", f"{bridged}:rel.txt"), "rel-v2")

        res2 = subprocess.run([sys.executable, str(worker_script)], cwd=str(self.work), env=env_resume, capture_output=True, text=True, timeout=30)
        self.assertEqual(res2.returncode, 2)
        _git(self.work, "fetch", "origin", self.today)
        self.assertEqual(_git(self.work, "rev-parse", f"origin/{self.today}"), bridged)

    def test_2_sigterm_during_push_releases_ref_update_lock_restores_protection_and_resumes(self) -> None:
        lock_file = self.root / "release-train.lock"
        ref_lock_file = Path(f"{lock_file}.ref-update.lock")
        fake_bin = self.root / "fake_gh_bin"
        fake_bin.mkdir()
        state_file = self.root / "protection_state.json"
        audit_file = self.root / "gh_api_audit.jsonl"
        ready_file = self.root / "push_ready.flag"

        state_file.write_text(
            json.dumps(
                {
                    "required_status_checks": {"strict": True, "checks": []},
                    "enforce_admins": {"enabled": True},
                    "required_linear_history": {"enabled": True},
                    "allow_force_pushes": {"enabled": False},
                    "allow_deletions": {"enabled": False},
                    "block_creations": {"enabled": False},
                    "required_conversation_resolution": {"enabled": False},
                    "lock_branch": {"enabled": False},
                    "allow_fork_syncing": {"enabled": False},
                }
            ),
            encoding="utf-8",
        )

        fake_gh = fake_bin / "gh"
        fake_gh.write_text(
            f"""#!{sys.executable}
import json, sys
from pathlib import Path

state_path = Path({str(state_file)!r})
audit_path = Path({str(audit_file)!r})
args = sys.argv[1:]
if len(args) >= 2 and args[0] == "api":
    if "-X" in args and "PUT" in args:
        payload = json.loads(sys.stdin.read())
        cur = json.loads(state_path.read_text(encoding="utf-8"))
        for key in (
            "enforce_admins",
            "required_linear_history",
            "allow_force_pushes",
            "allow_deletions",
            "block_creations",
            "required_conversation_resolution",
            "lock_branch",
            "allow_fork_syncing",
        ):
            if key in payload:
                cur[key] = {{"enabled": bool(payload[key])}}
        state_path.write_text(json.dumps(cur), encoding="utf-8")
        with audit_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({{"op": "PUT", "payload": payload}}) + "\\n")
        print("{{}}")
        sys.exit(0)
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"op": "GET", "args": args}}) + "\\n")
    print(state_path.read_text(encoding="utf-8"))
    sys.exit(0)
sys.stderr.write(f"unexpected fake gh args: {{args}}\\n")
sys.exit(1)
""",
            encoding="utf-8",
        )
        fake_gh.chmod(fake_gh.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        worker_script = self.root / "worker_push_sigterm.py"
        worker_script.write_text(
            f"""import os, subprocess, sys
from pathlib import Path
sys.path.insert(0, {str(REPO_ROOT)!r})
sys.path.insert(0, {str(REPO_ROOT / 'scripts' / 'ci')!r})
import release_train_phase2 as p2
from release_train_github import GitHubCLI
from release_train_signal_guard import RunCancelledError, ShutdownSignalGuard, run_cancellable_subprocess

ready_path = Path({str(ready_file)!r})
stall_push = os.environ.get("AIMBA_TEST_STALL_PUSH") == "1"

class _RealBriefUnlockGH(GitHubCLI):
    def _git_remote(self, subargs, *, cwd):
        if subargs and subargs[0] == "push" and stall_push:
            ready_path.write_text("pushing\\n", encoding="utf-8")
            run_cancellable_subprocess(["sleep", "60"], cwd=cwd, timeout=60.0)
        p = subprocess.run(["git", *subargs], cwd=cwd, capture_output=True, text=True, check=True)
        return p.stdout

try:
    with ShutdownSignalGuard():
        gh = _RealBriefUnlockGH("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        ok = p2.converge_diverged_today_branch(
            gh,
            {str(self.work)!r},
            {self.today!r},
            {self.main_sha!r},
            lock_path=Path({str(lock_file)!r}),
            zero_diff_only=True,
        )
    sys.exit(0 if ok else 2)
except (RunCancelledError, InterruptedError):
    sys.exit(143)
""",
            encoding="utf-8",
        )

        env = os.environ.copy()
        env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
        env["AIMBA_TEST_STALL_PUSH"] = "1"
        proc = subprocess.Popen(
            [sys.executable, str(worker_script)],
            cwd=str(self.work),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            self.assertTrue(wait_until(lambda: ready_file.is_file() or proc.poll() is not None, timeout=15.0) and ready_file.is_file(), f"worker did not enter push critical section (poll={proc.poll()}, stderr={proc.stderr.read() if proc.poll() is not None else ''})")
            proc.send_signal(signal.SIGTERM)
            _, stderr = proc.communicate(timeout=20.0)
            self.assertEqual(proc.returncode, 143, f"expected rc=143, got {proc.returncode}; stderr={stderr}")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        # Real GitHubCLI.brief_unlock finally must have run PUT restore with allow_during_cleanup=True
        # even after SIGTERM set ShutdownSignalGuard's cancellation flag.
        prot = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertTrue(prot["required_linear_history"]["enabled"], f"linear history not restored: {prot}")
        self.assertTrue(prot["enforce_admins"]["enabled"], f"enforce_admins not restored: {prot}")
        self.assertFalse(prot["allow_force_pushes"]["enabled"], f"allow_force_pushes leaked: {prot}")
        audit_entries = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        put_payloads = [e["payload"] for e in audit_entries if e["op"] == "PUT"]
        self.assertGreaterEqual(len(put_payloads), 2, f"expected unlock+relock PUTs, got: {audit_entries}")
        self.assertFalse(put_payloads[0]["required_linear_history"])
        self.assertTrue(put_payloads[-1]["required_linear_history"])
        self.assertTrue(put_payloads[-1]["enforce_admins"])

        self.assertFalse(is_flock_held(ref_lock_file))
        with open(ref_lock_file, "a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

        env_resume = os.environ.copy()
        env_resume["PATH"] = f"{fake_bin}{os.pathsep}{env_resume.get('PATH', '')}"
        env_resume["AIMBA_TEST_STALL_PUSH"] = "0"
        res = subprocess.run([sys.executable, str(worker_script)], cwd=str(self.work), env=env_resume, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, f"resume failed: {res.stdout} {res.stderr}")
        _git(self.work, "fetch", "origin", self.today)
        bridged = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "merge-base", self.main_sha, bridged), self.main_sha)
        prot_after = json.loads(state_file.read_text(encoding="utf-8"))
        self.assertTrue(prot_after["required_linear_history"]["enabled"])
        self.assertTrue(prot_after["enforce_admins"]["enabled"])


if __name__ == "__main__":
    unittest.main()
