#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_main_sync.py."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import release_train_main_sync as msync

REQUIRED_CHECKS = (
    "BMCP conformance suite (hard gate)",
    "GOV-DOC-001 structural checks",
    "Test reachability",
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_test_repos() -> tuple[Path, Path, Path]:
    root = Path(tempfile.mkdtemp(prefix="test-main-sync-"))
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "tester")
    _git(work, "config", "user.email", "tester@example.com")
    _git(work, "checkout", "-B", "main")
    (work / "app.txt").write_text("line1\nline2\n", encoding="utf-8")
    _git(work, "add", "app.txt")
    _git(work, "commit", "-m", "init")
    _git(work, "push", "-u", "origin", "main")
    _git(work, "checkout", "-b", "release/2026-12-13")
    _git(work, "push", "-u", "origin", "release/2026-12-13")
    _git(work, "checkout", "main")
    return root, bare, work


class TestMainSyncLogic(unittest.TestCase):
    def setUp(self) -> None:
        self.root, self.bare, self.work = _init_test_repos()

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_protected_branch_push_guard(self) -> None:
        with self.assertRaises(ValueError):
            msync._assert_safe_sync_branch("main")
        with self.assertRaises(ValueError):
            msync._assert_safe_sync_branch("release/2026-12-13")
        with self.assertRaises(ValueError):
            msync._assert_safe_sync_branch("feature/foo")
        msync._assert_safe_sync_branch("sync/main-to-release-2026-12-13")

    def test_main_pure_ahead_creates_sync_pr_and_squash_trailer_prevents_loop(self) -> None:
        # Commit hotfix on main while release/2026-12-13 stays behind.
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", "fix: emergency hotfix")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        created_prs: list[dict[str, Any]] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture",
            self.work,
            active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: None,
            create_or_update_pr_fn=lambda repo, **kw: (created_prs.append(kw), 501)[1],
        )
        self.assertEqual(res.action, "pr_created")
        self.assertEqual(res.pr_number, 501)
        self.assertFalse(res.had_conflicts)
        self.assertEqual(created_prs[0]["sync_branch"], "sync/main-to-release-2026-12-13")

        # Verify sync branch pushed to bare origin has single parent (linear) and Synced-Main-SHA trailer.
        _git(self.work, "fetch", "origin", "sync/main-to-release-2026-12-13")
        parents = _git(self.work, "rev-list", "--parents", "-n", "1", "origin/sync/main-to-release-2026-12-13").split()
        self.assertEqual(len(parents), 2)
        msg = _git(self.work, "log", "-n", "1", "--format=%B", "origin/sync/main-to-release-2026-12-13")
        self.assertIn(f"Synced-Main-SHA: {main_sha}", msg)

        # Simulate GitHub --squash merge onto release/2026-12-13 (not an ancestor of main_sha).
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", f"squash sync\n\nSynced-Main-SHA: {main_sha}")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        # Next cycle MUST detect Synced-Main-SHA trailer and skip without looping!
        res2 = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture",
            self.work,
            active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: None,
        )
        self.assertEqual(res2.action, "already_synced")

    def test_existing_open_sync_pr_check_states_and_auto_squash_merge(self) -> None:
        (self.work / "hotfix2.txt").write_text("hotfix=2\n", encoding="utf-8")
        _git(self.work, "add", "hotfix2.txt")
        _git(self.work, "commit", "-m", "fix: hotfix 2")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        def _rollup(conclusions: list[tuple[str, str]]) -> list[dict[str, str]]:
            return [{"name": n, "status": "COMPLETED", "conclusion": c} for n, c in conclusions]

        # Pending case.
        open_pending = {
            "number": 601, "body": f"Synced-Main-SHA: {main_sha}", "mergeable": "MERGEABLE",
            "statusCheckRollup": _rollup([(REQUIRED_CHECKS[0], "SUCCESS")]),
        }
        r_pending = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: open_pending,
        )
        self.assertEqual(r_pending.action, "pr_pending")

        # Failed case.
        open_failed = {
            "number": 601, "body": f"Synced-Main-SHA: {main_sha}", "mergeable": "MERGEABLE",
            "statusCheckRollup": _rollup([(c, "FAILURE" if i == 1 else "SUCCESS") for i, c in enumerate(REQUIRED_CHECKS)]),
        }
        r_failed = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: open_failed,
        )
        self.assertEqual(r_failed.action, "pr_checks_failed")

        # Ready to merge case -> auto squash merge!
        merged_prs: list[int] = []
        open_green = {
            "number": 601, "body": f"Synced-Main-SHA: {main_sha}", "mergeable": "MERGEABLE",
            "statusCheckRollup": _rollup([(c, "SUCCESS") for c in REQUIRED_CHECKS]),
        }
        r_merged = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: open_green,
            merge_sync_pr_fn=lambda _r, n: merged_prs.append(n),
        )
        self.assertEqual(r_merged.action, "merged")
        self.assertEqual(merged_prs, [601])

    def test_conflict_ai_resolution_preserves_hotfix_and_rejects_dirty_markers(self) -> None:
        # Diverge both main (hotfix) and release/2026-12-13 on app.txt.
        (self.work / "app.txt").write_text("line1-hotfix\nline2\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "fix: hotfix line1")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "app.txt").write_text("line1-release\nline2\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "feat: release line1")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        # 1) Dirty AI output with conflict markers MUST fail closed and never push.
        pushed: list[str] = []
        r_dirty = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _ctx: {"app.txt": "<<<<<<< HEAD\na\n=======\nb\n>>>>>>> main\n"},
            push_sync_branch_fn=lambda _d, **kw: pushed.append(kw["sync_branch"]),
        )
        self.assertEqual(r_dirty.action, "conflict_resolution_failed")
        self.assertTrue(r_dirty.had_conflicts)
        self.assertEqual(pushed, [])

        # 2) Clean AI resolution preserving hotfix + release changes succeeds and creates PR.
        seen_ctx: list[msync.ConflictContext] = []

        def _clean_resolver(ctx: msync.ConflictContext) -> dict[str, str]:
            seen_ctx.append(ctx)
            return {"app.txt": "line1-hotfix-and-release\nline2\n"}

        r_ok = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=_clean_resolver,
            create_or_update_pr_fn=lambda _r, **kw: 707,
        )
        self.assertEqual(r_ok.action, "pr_created")
        self.assertTrue(r_ok.had_conflicts)
        self.assertEqual(r_ok.pr_number, 707)
        self.assertIn("app.txt", seen_ctx[0].conflict_files)
        self.assertIn("line1-hotfix", seen_ctx[0].main_hotfix_diff)
        _git(self.work, "fetch", "origin", "sync/main-to-release-2026-12-13")
        resolved_blob = _git(self.work, "show", "origin/sync/main-to-release-2026-12-13:app.txt")
        self.assertEqual(resolved_blob, "line1-hotfix-and-release\nline2")


if __name__ == "__main__":
    unittest.main()
