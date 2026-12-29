#!/usr/bin/env python3
"""Real cross-process mutex & SIGTERM release tests for #487 P1-3 ref-update.lock."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CI_DIR.parents[1]
for _p in (str(_REPO_ROOT), str(_CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci.release_train_phase2 import (
    RefUpdateLockBusyError,
    acquire_ref_update_lock,
    derive_ref_update_lock_path,
    run_phase2_promotion,
)

_REAL_SUBPROCESS_RUN = subprocess.run


_HOLDER_SCRIPT = r"""
import os, signal, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts.ci.release_train_phase2 import acquire_ref_update_lock

lock_path = Path(sys.argv[2])
ready_file = Path(sys.argv[3])
spawn_grandchild = sys.argv[4] == "1"
gc_pid_file = Path(sys.argv[5]) if len(sys.argv) > 5 and sys.argv[5] else None

def _on_term(signum, _frame):
    raise SystemExit(128 + signum)

signal.signal(signal.SIGTERM, _on_term)

with acquire_ref_update_lock(lock_path, blocking=True, timeout_seconds=10.0) as fd:
    assert not os.get_inheritable(fd), "ref-update lock FD must have CLOEXEC (non-inheritable)"
    if spawn_grandchild:
        gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(15)"])
        if gc_pid_file is not None:
            gc_pid_file.write_text(str(gc.pid), encoding="utf-8")
    ready_file.write_text(str(os.getpid()), encoding="utf-8")
    time.sleep(15)
"""

_CONTENDER_SCRIPT = r"""
import json, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from scripts.ci.release_train_phase2 import RefUpdateLockBusyError, acquire_ref_update_lock

lock_path = Path(sys.argv[2])
t0 = time.monotonic()
try:
    with acquire_ref_update_lock(lock_path, blocking=False):
        print(json.dumps({"acquired": True, "elapsed": time.monotonic() - t0}))
except RefUpdateLockBusyError as exc:
    print(json.dumps({"acquired": False, "skip_reason": "ref_update_lock_busy", "detail": str(exc), "elapsed": time.monotonic() - t0}))
"""


def _wait_for_file(path: Path, timeout: float = 5.0) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file() and path.read_text(encoding="utf-8").strip():
            return path.read_text(encoding="utf-8").strip()
        time.sleep(0.02)
    raise TimeoutError(f"timed out waiting for {path}")


class RefUpdateMutexMultiprocessTests(unittest.TestCase):
    def test_cross_process_contention_sigterm_release_and_cloexec(self) -> None:
        """Two real subprocesses contend on ref-update.lock; SIGTERM releases lock even if grandchild lives."""
        with tempfile.TemporaryDirectory(prefix="art_ref_mutex_") as td:
            root = Path(td)
            main_lock = root / "release-train.lock"
            ref_lock = derive_ref_update_lock_path(main_lock)
            ready_file = root / "holder.ready"
            gc_pid_file = root / "gc.pid"

            holder = subprocess.Popen(
                [
                    sys.executable, "-c", _HOLDER_SCRIPT,
                    str(_REPO_ROOT), str(ref_lock), str(ready_file), "1", str(gc_pid_file),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            gc_pid: int | None = None
            try:
                _wait_for_file(ready_file, timeout=5.0)
                gc_pid = int(_wait_for_file(gc_pid_file, timeout=5.0))

                # Real second subprocess tries non-blocking acquire while holder holds lock -> must fail fast.
                contender = subprocess.run(
                    [sys.executable, "-c", _CONTENDER_SCRIPT, str(_REPO_ROOT), str(ref_lock)],
                    capture_output=True, text=True, timeout=5.0, check=True,
                )
                c_out = json.loads(contender.stdout)
                self.assertFalse(c_out["acquired"])
                self.assertEqual(c_out["skip_reason"], "ref_update_lock_busy")
                self.assertLess(c_out["elapsed"], 1.0)

                # Send real SIGTERM to holder while grandchild is still alive.
                holder.send_signal(signal.SIGTERM)
                holder.wait(timeout=5.0)

                # Because CLOEXEC prevented grandchild from inheriting lock FD, a new subprocess
                # MUST immediately acquire ref-update.lock after holder exits on SIGTERM.
                after = subprocess.run(
                    [sys.executable, "-c", _CONTENDER_SCRIPT, str(_REPO_ROOT), str(ref_lock)],
                    capture_output=True, text=True, timeout=5.0, check=True,
                )
                a_out = json.loads(after.stdout)
                self.assertTrue(a_out["acquired"], f"Expected lock release after SIGTERM, got {a_out}")
                self.assertLess(a_out["elapsed"], 1.0)
            finally:
                if holder.poll() is None:
                    holder.kill()
                    holder.wait(timeout=5.0)
                if gc_pid is not None:
                    try:
                        os.kill(gc_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_auto_merge_skips_nonblocking_with_ref_update_lock_busy_when_other_process_holds_lock(self) -> None:
        """maybe_auto_squash_merge skips immediately with skip_reason=ref_update_lock_busy when Phase 2 holds lock."""
        with tempfile.TemporaryDirectory(prefix="art_am_mutex_") as td:
            root = Path(td)
            main_lock = root / "release-train.lock"
            ref_lock = derive_ref_update_lock_path(main_lock)
            ready_file = root / "holder.ready"

            holder = subprocess.Popen(
                [sys.executable, "-c", _HOLDER_SCRIPT, str(_REPO_ROOT), str(ref_lock), str(ready_file), "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                _wait_for_file(ready_file, timeout=5.0)
                head_sha = "a" * 40
                base_sha = "b" * 40
                pr_payload = {
                    "number": 503,
                    "title": "feat: test ref lock skip",
                    "body": "Clean PR body",
                    "state": "OPEN",
                    "isDraft": False,
                    "mergeable": "MERGEABLE",
                    "mergeStateStatus": "CLEAN",
                    "baseRefName": "release/2026-12-27",
                    "baseRefOid": base_sha,
                    "headRefOid": head_sha,
                    "createdAt": "2026-12-27T01:00:00Z",
                    "isCrossRepository": False,
                    "labels": [{"name": "ready-for-release"}],
                    "reviewDecision": "APPROVED",
                }
                receipt_comment = {
                    "user": {"login": "oahcom"},
                    "author": {"login": "oahcom"},
                    "body": (
                        f"<!-- aimba-owner-gate: run=1/2 head={head_sha} status=passed -->"
                    ),
                }
                merge_called = False

                def _fake_merge(*_a, **_kw):
                    nonlocal merge_called
                    merge_called = True
                    return subprocess.CompletedProcess(["gh"], 0, "", "")

                with mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")):
                    res = auto_merge.maybe_auto_squash_merge(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_payload,
                        comments=[receipt_comment],
                        active_release_branch="release/2026-12-27",
                        trusted_logins=frozenset({"oahcom"}),
                        repo_root=root,
                        required_checks=("ci-check",),
                        session_verifier=lambda _m, _s: (True, "ok"),
                        get_pr_fn=lambda *_a, **_kw: pr_payload,
                        get_comments_fn=lambda *_a, **_kw: [receipt_comment],
                        get_pr_files_fn=lambda *_a, **_kw: [{"filename": "src/app.py", "status": "modified"}],
                        get_check_runs_fn=lambda *_a, **_kw: [{
                            "id": 101,
                            "name": "ci-check",
                            "status": "completed",
                            "conclusion": "success",
                            "created_at": "2026-12-27T01:02:00Z",
                            "app": {"id": 15368},
                        }],
                        run_merge_fn=_fake_merge,
                        ref_update_lock_path=ref_lock,
                    )
                self.assertEqual(res.status, "skipped")
                self.assertFalse(res.merged)
                self.assertIn("skip_reason=ref_update_lock_busy", res.reason)
                self.assertFalse(merge_called, "gh pr merge must not run while ref-update.lock is held")
            finally:
                holder.send_signal(signal.SIGTERM)
                holder.wait(timeout=5.0)

    def test_phase2_holds_ref_update_lock_only_during_push_not_release_creation(self) -> None:
        """Phase 2 holds ref-update.lock narrowly during git push and releases it before create_github_release."""
        with tempfile.TemporaryDirectory(prefix="art_p2_mutex_") as td:
            root = Path(td)
            main_lock = root / "release-train.lock"
            ref_lock = derive_ref_update_lock_path(main_lock)
            target_sha = "1" * 40
            main_before = "2" * 40

            def _probe_locked() -> bool:
                proc = _REAL_SUBPROCESS_RUN(
                    [sys.executable, "-c", _CONTENDER_SCRIPT, str(_REPO_ROOT), str(ref_lock)],
                    capture_output=True, text=True, timeout=5.0, check=True,
                )
                return not json.loads(proc.stdout)["acquired"]

            observations: dict[str, bool] = {}

            class _FakeGH:
                repo = "oahcom/AiMemoryBrainArchitecture"

                def _git_remote(self, args, cwd=None):
                    if args and args[0] == "push":
                        ref_target = args[2]
                        if ref_target.endswith("refs/heads/main"):
                            observations["locked_during_main_push"] = _probe_locked()
                        elif "refs/heads/release/" in ref_target:
                            observations["locked_during_today_push"] = _probe_locked()
                    return ""

                def _run(self, args, cwd=None):
                    return main_before

                def ensure_branch(self, *_a, **_kw):
                    return False

                def reconcile_integration_release_protection(self, *_a, **_kw):
                    return None

                def brief_unlock(self, *_a, **_kw):
                    from contextlib import nullcontext
                    return nullcontext()

                def create_github_release(self, tag_base, *_a, **_kw):
                    observations["locked_during_release_create"] = _probe_locked()
                    return tag_base

            tx = {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "today_branch": "release/2026-12-27",
                "next_branch": "release/2026-12-28",
                "tag_base": "v2026.12.27",
                "main_before": main_before,
                "target_sha": target_sha,
                "accepted": [],
                "partial_batch": True,
                "release_notes": "notes",
                "completed_stages": [],
            }

            def _fake_subproc_run(cmd, **_kw):
                if cmd[:3] == ["git", "merge-base", "--is-ancestor"]:
                    # main does not contain target (rc=1); today_branch is ancestor of target (rc=0)
                    if cmd[3] == target_sha:
                        return subprocess.CompletedProcess(cmd, 1, "", "")
                    return subprocess.CompletedProcess(cmd, 0, "", "")
                return subprocess.CompletedProcess(cmd, 0, "", "")

            from datetime import datetime, timezone
            now = datetime(2026, 12, 27, 4, 0, tzinfo=timezone.utc)
            with mock.patch("scripts.ci.release_train_phase2.subprocess.run", side_effect=_fake_subproc_run):
                tag = run_phase2_promotion(
                    _FakeGH(), str(root), tx, main_lock, ("ci-check",),
                    lambda _lp, _tx: None, lambda _lp: None, now=now,
                )
            self.assertEqual(tag, "v2026.12.27")
            self.assertTrue(observations.get("locked_during_main_push"))
            self.assertTrue(observations.get("locked_during_today_push"))
            self.assertFalse(observations.get("locked_during_release_create"))


if __name__ == "__main__":
    unittest.main()
