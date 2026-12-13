#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_main_sync.py."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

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

    def test_protected_branch_and_calendar_date_guards(self) -> None:
        for bad in ("main", "release/2026-12-13", "feature/foo", "sync/main-to-release-2026-02-30"):
            with self.assertRaises(ValueError):
                msync._assert_safe_sync_branch(bad)
        with self.assertRaises(ValueError):
            msync.sync_branch_for_release("release/2026-02-30")
        msync._assert_safe_sync_branch("sync/main-to-release-2026-12-13")

    def test_main_pure_ahead_creates_sync_pr_and_unbounded_squash_trailer_prevents_loop(self) -> None:
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", "fix: emergency hotfix")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        created_prs: list[dict[str, Any]] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS,
            find_open_sync_pr_fn=lambda *_a: None,
            create_or_update_pr_fn=lambda _repo, **kw: (created_prs.append(kw), 501)[1],
        )
        self.assertEqual(res.action, "pr_created")
        self.assertEqual(res.pr_number, 501)
        self.assertFalse(res.had_conflicts)

        # Simulate --squash merge onto release/2026-12-13 followed by 60 more commits (>50 lookback!).
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", f"squash sync\n\nSynced-Main-SHA: {main_sha}")
        for idx in range(55):
            (self.work / "noise.txt").write_text(f"n={idx}\n", encoding="utf-8")
            _git(self.work, "add", "noise.txt")
            _git(self.work, "commit", "-m", f"chore: release commit {idx}")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        # Unbounded --grep lookup still detects Synced-Main-SHA and prevents loop!
        res2 = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
        )
        self.assertEqual(res2.action, "already_synced")

    def test_untrusted_sync_pr_not_auto_merged_and_default_merge_passes_explicit_body(self) -> None:
        (self.work / "hotfix2.txt").write_text("hotfix=2\n", encoding="utf-8")
        _git(self.work, "add", "hotfix2.txt")
        _git(self.work, "commit", "-m", "fix: hotfix 2")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        green_rollup = [{"name": c, "status": "COMPLETED", "conclusion": "SUCCESS"} for c in REQUIRED_CHECKS]
        # Untrusted author spoofing sync PR must NOT be auto-merged!
        untrusted_pr = {
            "number": 600, "author": {"login": "random-dev"}, "body": f"Synced-Main-SHA: {main_sha}",
            "mergeable": "MERGEABLE", "statusCheckRollup": green_rollup,
            "commits": [{"messageBody": f"Synced-Main-SHA: {main_sha}"}],
        }
        merged: list[int] = []
        r_untrusted = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a: untrusted_pr,
            merge_sync_pr_fn=lambda _r, n, **_k: merged.append(n),
            create_or_update_pr_fn=lambda _r, **_k: 602,
        )
        self.assertEqual(merged, [])
        self.assertEqual(r_untrusted.action, "pr_created")

        # Trusted author with matching commit trailer IS auto-merged.
        trusted_pr = dict(untrusted_pr, number=601, author={"login": "oahcom"})
        r_trusted = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a: trusted_pr,
            merge_sync_pr_fn=lambda _r, n, **_k: merged.append(n),
        )
        self.assertEqual(r_trusted.action, "merged")
        self.assertEqual(merged, [601])

        # Verify _default_merge_sync_pr passes explicit --body with Synced-Main-SHA.
        seen_cmd: list[list[str]] = []
        with mock.patch("subprocess.run", side_effect=lambda cmd, **_kw: (seen_cmd.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, "", ""))[1]):
            msync._default_merge_sync_pr("oahcom/AiMemoryBrainArchitecture", 601, main_sha=main_sha)
        self.assertIn("--squash", seen_cmd[0])
        self.assertIn("--body", seen_cmd[0])
        self.assertIn(f"Synced-Main-SHA: {main_sha}", seen_cmd[0][seen_cmd[0].index("--body") + 1])

    def test_conflict_fail_closed_oversized_binary_and_modify_delete(self) -> None:
        # 1) Oversized conflict file -> conflict_file_too_large (0 AI calls).
        (self.work / "app.txt").write_text("hotfix-" + ("x" * 200) + "\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "fix: big hotfix")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "app.txt").write_text("release-" + ("y" * 200) + "\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "feat: big release")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        ai_calls: list[int] = []
        r_big = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=100,
            find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
        )
        self.assertEqual(r_big.action, "conflict_file_too_large")
        self.assertEqual(ai_calls, [])

        # 2) modify/delete conflict -> unsupported_conflict_type (0 AI calls).
        _git(self.work, "rm", "app.txt")
        _git(self.work, "commit", "-m", "fix: delete app.txt")
        _git(self.work, "push", "origin", "main")
        r_md = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
        )
        self.assertEqual(r_md.action, "unsupported_conflict_type")
        self.assertEqual(ai_calls, [])

        # 3) Binary conflict -> unsupported_conflict_type (0 AI calls).
        (self.work / "bin.dat").write_bytes(b"\x00\x01\x02hotfix")
        _git(self.work, "add", "bin.dat")
        _git(self.work, "commit", "-m", "fix: binary hotfix")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "bin.dat").write_bytes(b"\x00\x03\x04release")
        _git(self.work, "add", "bin.dat")
        _git(self.work, "commit", "-m", "feat: binary release")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")
        r_bin = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
        )
        self.assertEqual(r_bin.action, "unsupported_conflict_type")
        self.assertEqual(ai_calls, [])

    def test_default_ai_conflict_resolver_sets_expected_main_sha(self) -> None:
        captured_env: dict[str, str] = {}
        ctx = msync.ConflictContext(
            repo="oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-13",
            main_sha="a" * 40,
            release_sha="b" * 40,
            conflict_files={"a.txt": "conflict"},
            main_hotfix_diff="diff",
        )

        def _fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            captured_env.update(kw.get("env") or {})
            return subprocess.CompletedProcess(cmd, 0, json.dumps({"files": {"a.txt": "clean\n"}}), "")

        with mock.patch("subprocess.run", side_effect=_fake_run):
            out = msync.default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")
        self.assertEqual(out, {"a.txt": "clean\n"})
        self.assertEqual(captured_env.get("AIMBA_EXPECTED_MAIN_SHA"), "a" * 40)


if __name__ == "__main__":
    unittest.main()
