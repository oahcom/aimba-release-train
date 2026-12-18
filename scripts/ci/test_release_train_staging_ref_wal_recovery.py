"""Focused real bare-remote SIGKILL recovery tests for lightweight CleanupWAL staging refs."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scripts.ci._release_train_promotion_split_helpers import (
    CleanupWAL,
    prune_orphaned_worktrees_and_tmp,
)
from scripts.ci.release_train_promotion_entry import _StagingRefManager


def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=20, check=False,
    )
    assert result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr}"
    return result.stdout.strip()


class _BareRemoteGit:
    def _git_remote(self, args, *, cwd: str, timeout: int = 120, **_kwargs):
        result = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or f"git {' '.join(args)} exited {result.returncode}")
        return result.stdout


@pytest.mark.skipif(os.name != "posix" or not Path("/proc").exists(), reason="Linux /proc and SIGKILL required")
def test_sigkill_staging_wal_recovers_orphan_but_preserves_live_and_moved_refs(tmp_path: Path) -> None:
    bare = tmp_path / "remote.git"
    seed = tmp_path / "seed"
    child_repo = tmp_path / "child-repo"
    recovery_repo = tmp_path / "recovery-repo"
    pending_dir = tmp_path / "pending-cleanup"
    marker = tmp_path / "child-branches.json"
    seed.mkdir()

    _git(tmp_path, "init", "--bare", "--initial-branch=main", str(bare))
    _git(seed, "init", "--initial-branch=main")
    _git(seed, "config", "user.name", "WAL Test")
    _git(seed, "config", "user.email", "wal-test@example.invalid")
    (seed / "tracked.txt").write_text("one\n", encoding="utf-8")
    _git(seed, "add", "tracked.txt")
    _git(seed, "commit", "-m", "one")
    sha1 = _git(seed, "rev-parse", "HEAD")
    (seed / "tracked.txt").write_text("two\n", encoding="utf-8")
    _git(seed, "commit", "-am", "two")
    sha2 = _git(seed, "rev-parse", "HEAD")
    (seed / "tracked.txt").write_text("three\n", encoding="utf-8")
    _git(seed, "commit", "-am", "three")
    sha3 = _git(seed, "rev-parse", "HEAD")
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "-u", "origin", "main")
    _git(tmp_path, "clone", str(bare), str(child_repo))
    _git(tmp_path, "clone", str(bare), str(recovery_repo))

    repo_root = Path(__file__).resolve().parents[2]
    child_code = f"""
import json, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, {str(repo_root / 'scripts' / 'ci')!r})
sys.path.insert(0, {str(repo_root)!r})
from scripts.ci._release_train_promotion_split_helpers import CleanupWAL
from scripts.ci.release_train_promotion_entry import _StagingRefManager

class GH:
    def _git_remote(self, args, *, cwd, timeout=120, **kwargs):
        p = subprocess.run(['git', *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)
        if p.returncode:
            raise RuntimeError(p.stderr)
        return p.stdout

wal = CleanupWAL(Path({str(pending_dir)!r}), repo_dir={str(child_repo)!r})
mgr = _StagingRefManager(
    GH(),
    repo_dir={str(child_repo)!r},
    staging_prefix='release-staging/split-2026-12-14',
    required_checks=(),
    timeout_per_pr=5,
    wait_for_checks=lambda *_a, **_k: (True, []),
    preverified_ci_shas=(),
    wal=wal,
)
b1 = mgr._push_lane_branch({sha1!r}, set_as_active=False)
b2 = mgr._push_lane_branch({sha2!r}, set_as_active=False)
Path({str(marker)!r}).write_text(json.dumps([b1, b2]), encoding='utf-8')
while True:
    time.sleep(1)
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join((str(repo_root / "scripts" / "ci"), str(repo_root)))
    child = subprocess.Popen([sys.executable, "-c", child_code], cwd=str(child_repo), env=env)
    live_wal = CleanupWAL(pending_dir, repo_dir=str(recovery_repo))
    live_mgr = _StagingRefManager(
        _BareRemoteGit(),
        repo_dir=str(recovery_repo),
        staging_prefix="release-staging/split-2026-12-14",
        required_checks=(),
        timeout_per_pr=5,
        wait_for_checks=lambda *_a, **_k: (True, []),
        preverified_ci_shas=(),
        wal=live_wal,
    )
    live_branch = ""
    try:
        deadline = time.monotonic() + 15
        while not marker.exists() and time.monotonic() < deadline:
            if child.poll() is not None:
                pytest.fail(f"staging subprocess exited before pushing branches: {child.returncode}")
            time.sleep(0.05)
        assert marker.exists(), "child did not persist branch marker after remote pushes"
        orphan_branch, moved_branch = json.loads(marker.read_text(encoding="utf-8"))
        assert _git(recovery_repo, "ls-remote", "--heads", "origin", f"refs/heads/{orphan_branch}").split()[0] == sha1
        assert _git(recovery_repo, "ls-remote", "--heads", "origin", f"refs/heads/{moved_branch}").split()[0] == sha2

        child.send_signal(signal.SIGKILL)
        child.wait(timeout=5)
        assert child.returncode == -signal.SIGKILL

        _git(seed, "push", "--force", "origin", f"{sha3}:refs/heads/{moved_branch}")
        live_branch = live_mgr._push_lane_branch(sha3, set_as_active=False)

        report = prune_orphaned_worktrees_and_tmp(pending_dir, repo_dir_fallback=recovery_repo)
        assert report.processed_wals == 1
        assert len(report.skipped_live_wals) == 1
        assert report.deleted_remote_branches == (orphan_branch,)
        assert any(f"remote_lease_refused:{moved_branch}:" in item for item in report.failed_items)
        assert not _git(recovery_repo, "ls-remote", "--heads", "origin", f"refs/heads/{orphan_branch}")
        assert _git(recovery_repo, "ls-remote", "--heads", "origin", f"refs/heads/{moved_branch}").split()[0] == sha3
        assert _git(recovery_repo, "ls-remote", "--heads", "origin", f"refs/heads/{live_branch}").split()[0] == sha3
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        if live_branch:
            live_mgr._delete_remote_staging_branch(live_branch, {sha3})
            live_wal.finalize_if_empty()
