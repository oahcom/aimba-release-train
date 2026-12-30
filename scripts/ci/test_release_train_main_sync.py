#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_main_sync.py and phase2 squash-trailer alignment."""
from __future__ import annotations

import contextlib
import json
import os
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

from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import release_train_git_utils as git_utils
from scripts.ci import release_train_main_sync as msync
from scripts.ci import release_train_phase2 as phase2
from scripts.ci.test_git_gh_helpers_support import run_git

REQUIRED_CHECKS = (
    "BMCP conformance suite (hard gate)",
    "GOV-DOC-001 structural checks",
    "Test reachability",
)


def _git(cwd: Path, *args: str) -> str:
    return run_git(cwd, *args, check=True).stdout.strip()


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


class _DummyPhase2GH:
    repo = "oahcom/AiMemoryBrainArchitecture"

    def _git_remote(self, subargs: list[str], *, cwd: str) -> str:
        return _git(Path(cwd), *subargs)

    def _run(self, args: list[str], *, cwd: str) -> str:
        return _git(Path(cwd), *args[1:])

    @contextlib.contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False, allow_merge_commit: bool = False, restore_locked: bool = True):
        yield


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

    def test_strict_trailer_dedup_and_phase2_converge_recognizes_squash_sync(self) -> None:
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", "fix: emergency hotfix")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        # Body mention (NOT a real trailer) must NOT trick is_main_already_synced!
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "rel.txt").write_text("rel=1\n", encoding="utf-8")
        _git(self.work, "add", "rel.txt")
        _git(self.work, "commit", "-m", f"feat: note mentions Synced-Main-SHA: {main_sha} mid-line")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")
        rel_sha_before = _git(self.work, "rev-parse", "origin/release/2026-12-13")
        self.assertFalse(msync.is_main_already_synced(self.work, main_sha=main_sha, release_sha=rel_sha_before))

        # P1-1: Untrusted author (or spoofed name with untrusted email) forging Synced-Main-SHA MUST be rejected!
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "spoof.txt").write_text("spoof=1\n", encoding="utf-8")
        _git(self.work, "add", "spoof.txt")
        _git(self.work, "-c", "user.name=oahcom", "-c", "user.email=evil@attacker.invalid", "commit", "-m", f"chore: spoof\n\nSynced-Main-SHA: {main_sha}")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")
        rel_sha_spoof = _git(self.work, "rev-parse", "origin/release/2026-12-13")
        self.assertFalse(msync.is_main_already_synced(self.work, main_sha=main_sha, release_sha=rel_sha_spoof))

        # Real --squash commit by trusted author (oahcom noreply) IS recognized by both Module B & phase2!
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "hotfix.txt").write_text("hotfix=1\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(
            self.work,
            "-c", "user.name=oahcom",
            "-c", "user.email=81014746+oahcom@users.noreply.github.com",
            "commit", "-m", f"chore: squash sync\n\nSynced-Main-SHA: {main_sha}",
        )
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        # P1-1: Without GitHub REST verification (e.g. API returns 404/null author), fail-closed!
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["gh"], 0, json.dumps({"author": None, "committer": None}), "")):
            self.assertFalse(msync._default_verify_commit_trusted("oahcom/AiMemoryBrainArchitecture", main_sha, frozenset({"oahcom"})))
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["gh"], 0, json.dumps({"author": {"login": "oahcom"}, "committer": {"login": "web-flow"}}), "")):
            self.assertTrue(msync._default_verify_commit_trusted("oahcom/AiMemoryBrainArchitecture", main_sha, frozenset({"oahcom"})))

        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda _sha: True,
        )
        self.assertEqual(res.action, "already_synced")

        # P1-1: has_synced_main_trailer MUST fail-closed (False) when verify_commit_trusted_fn is None!
        rel_sha_after = _git(self.work, "rev-parse", "origin/release/2026-12-13")
        self.assertFalse(git_utils.has_synced_main_trailer(str(self.work), rel_sha_after, main_sha))

        # Contract evolution: spoofed Synced-Main-SHA (REST rejects) MUST NOT use zero-diff bridge (hotfix would be lost);
        # REST-verified trusted Synced-Main-SHA closes the 2-parent DAG with zero tree diff so merge-base advances to main_sha!
        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=False):
            converged_reject = phase2.converge_diverged_today_branch(
                _DummyPhase2GH(), str(self.work), "release/2026-12-13", main_sha, zero_diff_only=True,
            )
        self.assertFalse(converged_reject)

        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True):
            converged = phase2.converge_diverged_today_branch(
                _DummyPhase2GH(), str(self.work), "release/2026-12-13", main_sha, zero_diff_only=True,
            )
        self.assertTrue(converged)
        _git(self.work, "fetch", "origin", "release/2026-12-13")
        bridged_rel = _git(self.work, "rev-parse", "origin/release/2026-12-13")
        parents = _git(self.work, "rev-list", "--parents", "-n", "1", bridged_rel).split()
        self.assertEqual(parents, [bridged_rel, rel_sha_after, main_sha])
        self.assertEqual(_git(self.work, "merge-base", main_sha, bridged_rel), main_sha)
        self.assertEqual(_git(self.work, "rev-parse", f"{bridged_rel}^{{tree}}"), _git(self.work, "rev-parse", f"{rel_sha_after}^{{tree}}"))

    def test_fork_shadowing_and_empty_commits_rejected_and_merge_body_trailer(self) -> None:
        main_sha = "a" * 40
        head_oid = "b" * 40
        prev_oid = "c" * 40
        trusted = frozenset({"oahcom", "aimba-release-train"})
        good_commit = {"oid": head_oid, "authors": [{"login": "oahcom"}], "messageBody": f"Synced-Main-SHA: {main_sha}"}
        empty_login_local_commit = {"oid": head_oid, "authors": [{"login": "", "name": "aimba-release-train", "email": "release-train@aimba.local"}], "messageBody": f"Synced-Main-SHA: {main_sha}"}
        fork_pr = {
            "number": 700, "isCrossRepository": True, "author": {"login": "oahcom"}, "headRefOid": head_oid,
            "body": f"Synced-Main-SHA: {main_sha}", "commits": [good_commit],
        }
        empty_commits_pr = {
            "number": 701, "isCrossRepository": False, "author": {"login": "oahcom"}, "headRefOid": head_oid,
            "body": f"Synced-Main-SHA: {main_sha}", "commits": [],
        }
        empty_login_pr = {
            "number": 705, "isCrossRepository": False, "author": {"login": "oahcom"}, "headRefOid": head_oid,
            "body": f"Synced-Main-SHA: {main_sha}", "commits": [empty_login_local_commit],
        }
        good_pr = {
            "number": 702, "isCrossRepository": False, "author": {"login": "oahcom"}, "headRefOid": head_oid,
            "body": f"Synced-Main-SHA: {main_sha}", "commits": [good_commit],
        }
        hijacked_pr = {
            "number": 703, "isCrossRepository": False, "author": {"login": "oahcom"}, "headRefOid": head_oid,
            "body": f"Synced-Main-SHA: {main_sha}",
            "commits": [
                {"oid": prev_oid, "authors": [{"login": "oahcom"}], "messageBody": f"Synced-Main-SHA: {main_sha}"},
                {"oid": head_oid, "authors": [{"login": "attacker"}], "messageBody": f"Synced-Main-SHA: {main_sha}"},
            ],
        }
        mismatched_head_pr = {
            "number": 704, "isCrossRepository": False, "author": {"login": "oahcom"}, "headRefOid": "d" * 40,
            "body": f"Synced-Main-SHA: {main_sha}", "commits": [good_commit],
        }
        self.assertFalse(msync.is_trusted_sync_pr_for_main(fork_pr, main_sha=main_sha, trusted_logins=trusted))
        self.assertFalse(msync.is_trusted_sync_pr_for_main(empty_commits_pr, main_sha=main_sha, trusted_logins=trusted))
        self.assertFalse(msync.is_trusted_sync_pr_for_main(hijacked_pr, main_sha=main_sha, trusted_logins=trusted))
        self.assertFalse(msync.is_trusted_sync_pr_for_main(empty_login_pr, main_sha=main_sha, trusted_logins=trusted))
        self.assertFalse(msync.is_trusted_sync_pr_for_main(mismatched_head_pr, main_sha=main_sha, trusted_logins=trusted))
        self.assertTrue(msync.is_trusted_sync_pr_for_main(good_pr, main_sha=main_sha, trusted_logins=trusted))

        # _default_find_open_sync_pr skips Fork PR at items[0] and picks same-repo trusted PR!
        with mock.patch("subprocess.run", return_value=subprocess.CompletedProcess(["gh"], 0, json.dumps([fork_pr, good_pr]), "")):
            found = msync._default_find_open_sync_pr("oahcom/AiMemoryBrainArchitecture", "sync/main-to-release-2026-12-13", "release/2026-12-13", trusted_logins=trusted)
        self.assertIsNotNone(found)
        self.assertEqual(found["number"], 702)

        # Verify _default_merge_sync_pr passes explicit --body with Synced-Main-SHA.
        seen_cmd: list[list[str]] = []
        with mock.patch("subprocess.run", side_effect=lambda cmd, **_kw: (seen_cmd.append(list(cmd)), subprocess.CompletedProcess(cmd, 0, "", ""))[1]):
            msync._default_merge_sync_pr("oahcom/AiMemoryBrainArchitecture", 702, main_sha=main_sha)
        self.assertIn("--squash", seen_cmd[0])
        self.assertIn(f"Synced-Main-SHA: {main_sha}", seen_cmd[0][seen_cmd[0].index("--body") + 1])

    def test_conflict_fail_closed_oversized_binary_and_modify_delete(self) -> None:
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
            repo="oahcom/AiMemoryBrainArchitecture", active_release_branch="release/2026-12-13",
            main_sha="a" * 40, release_sha="b" * 40, conflict_files={"a.txt": "conflict"}, main_hotfix_diff="diff",
        )
        with mock.patch("subprocess.run", side_effect=lambda cmd, **kw: (captured_env.update(kw.get("env") or {}), subprocess.CompletedProcess(cmd, 0, json.dumps({"files": {"a.txt": "clean\n"}}), ""))[1]):
            out = msync.default_ai_conflict_resolver(ctx, eval_cmd="fake-eval")
        self.assertEqual(out, {"a.txt": "clean\n"})
        self.assertEqual(captured_env.get("AIMBA_EXPECTED_MAIN_SHA"), "a" * 40)


    def test_ensure_managed_target_repo_cold_clone_and_rev_parse_guard(self) -> None:
        # P0-1: Real cold clone from local bare repo via run_git_clone_with_retry MUST succeed end-to-end!
        dest = self.root / "cold-clone"
        cloned = turbo_helpers.ensure_managed_target_repo(
            "oahcom/AiMemoryBrainArchitecture", target_dir=dest, remote_url=str(self.bare), env={},
        )
        self.assertEqual(cloned, dest)
        self.assertTrue((dest / ".git").is_dir())
        self.assertEqual(_git(dest, "rev-parse", "--is-bare-repository"), "false")

        # P2-1 & P2-3: Transient rc=2 AND rc=128 dubious ownership MUST NOT delete existing repo dir!
        marker = dest / "keep-me.txt"
        marker.write_text("alive\n", encoding="utf-8")
        for rc, err in ((2, "transient error"), (128, "fatal: detected dubious ownership in repository")):
            with self.assertRaises(RuntimeError):
                turbo_helpers.ensure_managed_target_repo(
                    "oahcom/AiMemoryBrainArchitecture", target_dir=dest, remote_url=str(self.bare), env={},
                    run_fn=lambda cmd, _rc=rc, _err=err, **_kw: subprocess.CompletedProcess(cmd, _rc, "", _err),
                )
            self.assertTrue(marker.exists())

    def test_midnight_rollover_missing_release_branch_is_non_blocking(self) -> None:
        # P0-2: release/2026-12-14 does not exist yet on origin -> branch_missing & turbo hook unblocked!
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-14",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
        )
        self.assertEqual(res.action, "branch_missing")
        summary = turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture", cst_date="2026-12-14", repo_dir=self.work,
            main_sync_fn=lambda **_k: res, owner_gate_fn=lambda **_k: [],
        )
        self.assertFalse(summary["main_sync_blocked"])
        self.assertEqual(summary["main_sync_wait_mode"], "none")

    def test_managed_repo_lock_timeout_and_released_during_ai_resolver(self) -> None:
        # P2-2: Non-blocking flock times out cleanly instead of hanging forever.
        with git_utils.managed_repo_lock(self.work, timeout_seconds=1.0):
            with self.assertRaises(TimeoutError):
                with git_utils.managed_repo_lock(self.work, timeout_seconds=0.15):
                    pass

        # P2-2: Lock MUST be released while ai_conflict_resolver runs!
        (self.work / "app.txt").write_text("hotfix-side\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "fix: hotfix conflict")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "app.txt").write_text("release-side\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "feat: release conflict")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        lock_acquired_in_ai: list[bool] = []

        def _ai_resolver(_ctx: msync.ConflictContext) -> dict[str, str]:
            with git_utils.managed_repo_lock(self.work, timeout_seconds=0.2):
                lock_acquired_in_ai.append(True)
            return {"app.txt": "resolved-both\n"}

        pushed: list[str] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=_ai_resolver,
            push_sync_branch_fn=lambda _wt, *, sync_branch, commit_sha: pushed.append(f"{sync_branch}:{commit_sha}"),
            create_or_update_pr_fn=lambda *_a, **_k: 999,
        )
        self.assertEqual(lock_acquired_in_ai, [True])
        self.assertEqual(res.action, "pr_created")
        self.assertEqual(res.pr_number, 999)
        self.assertEqual(len(pushed), 1)


    def test_linear_sync_commit_uses_verified_noreply_email_and_snapshot_drift_aborts_push(self) -> None:
        # P0-1: Default sync commit author email MUST be verified GitHub noreply (never .local).
        (self.work / "app.txt").write_text("hotfix-v1\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "fix: hotfix v1")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")
        _git(self.work, "checkout", "release/2026-12-13")
        rel_sha = _git(self.work, "rev-parse", "HEAD")
        commit_sha = msync._create_linear_sync_commit(self.work, release_sha=rel_sha, main_sha=main_sha, active_release_branch="release/2026-12-13")
        author_email = _git(self.work, "show", "-s", "--format=%ae", commit_sha)
        self.assertTrue(author_email.endswith("@users.noreply.github.com"))
        self.assertNotIn(".local", author_email)
        # P2-1: Non-routable or empty AIMBA_SYNC_GIT_EMAIL MUST raise ValueError fail-closed!
        for bad_email in ("", "   ", "not-an-email", "@example.com", "foo@@example.com", "foo bar@example.com", "bot@aimba.local", "x@y.invalid", "x@dev.localhost"):
            with mock.patch.dict("os.environ", {"AIMBA_SYNC_GIT_EMAIL": bad_email}):
                with self.assertRaises(ValueError):
                    msync._create_linear_sync_commit(self.work, release_sha=rel_sha, main_sha=main_sha, active_release_branch="release/2026-12-13")
        _git(self.work, "checkout", "main")

        # P2-1: If origin/main advances while ai_conflict_resolver runs, push MUST be aborted with snapshot_drifted!
        (self.work / "app.txt").write_text("hotfix-conflict\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "fix: hotfix conflict")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "app.txt").write_text("release-conflict\n", encoding="utf-8")
        _git(self.work, "add", "app.txt")
        _git(self.work, "commit", "-m", "feat: release conflict")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")

        other = self.root / "other-clone"
        _git(self.root, "clone", str(self.bare), str(other))
        _git(other, "config", "user.name", "oahcom")
        _git(other, "config", "user.email", "81014746+oahcom@users.noreply.github.com")
        _git(other, "checkout", "main")

        pushed: list[str] = []

        def _drifting_resolver(_ctx: msync.ConflictContext) -> dict[str, str]:
            (other / "extra.txt").write_text("concurrent-main-commit\n", encoding="utf-8")
            _git(other, "add", "extra.txt")
            _git(other, "commit", "-m", "fix: concurrent hotfix")
            _git(other, "push", "origin", "main")
            return {"app.txt": "resolved\n"}

        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=_drifting_resolver,
            push_sync_branch_fn=lambda _wt, *, sync_branch, commit_sha: pushed.append(commit_sha),
        )
        self.assertEqual(res.action, "snapshot_drifted")
        self.assertEqual(pushed, [])


    def test_phase2_script_direct_import_without_pythonpath(self) -> None:
        # P1-1: Running release_train_phase2 directly with NO PYTHONPATH must NOT raise ModuleNotFoundError!
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        code = (
            "import sys; sys.path.insert(0, 'scripts/ci'); "
            "import release_train_phase2 as p2; "
            "from release_train_git_utils import has_synced_main_trailer; "
            "from release_train_main_sync import _default_verify_commit_trusted; "
            "from owner_gate_state import resolve_trusted_logins; "
            "assert callable(has_synced_main_trailer) and callable(_default_verify_commit_trusted) and bool(resolve_trusted_logins())"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=_REPO_ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")

    def test_mid_relay_cherry_pick_only_skips_and_fails_closed(self) -> None:
        self.assertIn("skipped_mid_relay_cherry_pick", turbo_helpers.MAIN_SYNC_PASS_ACTIONS)
        _git(self.work, "checkout", "main")
        (self.work / "hist.txt").write_text("h0\n", encoding="utf-8")
        _git(self.work, "add", "hist.txt")
        _git(self.work, "commit", "-m", "feat: hist")
        h0 = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "revert", "--no-edit", h0)
        _git(self.work, "checkout", "release/2026-12-13")
        _git(self.work, "merge", "--ff-only", "main")
        (self.work / "app.txt").write_text("v1\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: v1")
        c1 = _git(self.work, "rev-parse", "HEAD")
        (self.work / "app.txt").write_text("v2\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: v2")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        cp1 = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")
        created: list[int] = []
        _sync = lambda **kw: msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _c: {"app.txt": "resolved\n"},
            push_sync_branch_fn=lambda *_a, **_k: None, **kw,
        )
        r0 = _sync(create_or_update_pr_fn=lambda *_a, **_k: (created.append(1), 777)[1])
        self.assertEqual((r0.action, created), ("skipped_mid_relay_cherry_pick", []))
        # Fail-Closed: tampered patch-id with forged cherry-pick footer.
        (self.work / "app.txt").write_text("tampered\n", encoding="utf-8")
        _git(self.work, "commit", "-am", f"fake\n\n(cherry picked from commit {c1})")
        _git(self.work, "push", "origin", "main")
        self.assertEqual(_sync(create_or_update_pr_fn=lambda *_a, **_k: 888).action, "pr_created")
        # Fail-Closed: whitespace/indentation change with forged footer must not match (--verbatim).
        _git(self.work, "reset", "--hard", f"{cp1}~1")
        (self.work / "app.txt").write_text("  v1\n", encoding="utf-8")
        _git(self.work, "commit", "-am", f"ws-fake\n\n(cherry picked from commit {c1})")
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync(create_or_update_pr_fn=lambda *_a, **_k: 887).action, "pr_created")
        # Fail-Closed: external hotfix on top of clean cherry-pick.
        _git(self.work, "reset", "--hard", cp1)
        (self.work / "hotfix.txt").write_text("hf\n", encoding="utf-8")
        _git(self.work, "add", "hotfix.txt")
        _git(self.work, "commit", "-m", "fix: external hotfix")
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync(create_or_update_pr_fn=lambda *_a, **_k: 889).action, "pr_created")
        # Fail-Closed: historical commit at/before merge-base re-cherry-picked onto main.
        _git(self.work, "reset", "--hard", f"{cp1}~1")
        _git(self.work, "cherry-pick", "-x", h0)
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync(create_or_update_pr_fn=lambda *_a, **_k: 890).action, "pr_created")

    def test_mid_relay_two_footer_context_drift_and_combine_skip_and_fail_closed(self) -> None:
        _git(self.work, "checkout", "main")
        (self.work / "ctx.txt").write_text("1\n2\n3\n4\n5\n6\n7\n", encoding="utf-8")
        _git(self.work, "add", "ctx.txt")
        _git(self.work, "commit", "-m", "chore: seed ctx")
        seed = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", "release/2026-12-13")
        _git(self.work, "merge", "--ff-only", "main")
        (self.work / "ctx.txt").write_text("1\n2\n3_REL\n4\n5\n6\n7\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: rel context")
        (self.work / "ctx.txt").write_text("1\n2\n3_REL\n4\n5\n6_TGT\n7\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: target")
        r_tgt = _git(self.work, "rev-parse", "HEAD")
        (self.work / "cb.txt").write_text("a\n", encoding="utf-8")
        _git(self.work, "add", "cb.txt")
        _git(self.work, "commit", "-m", "feat: cb1")
        cb1 = _git(self.work, "rev-parse", "HEAD")
        (self.work / "cb.txt").write_text("a\nb\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: cb2")
        cb2 = _git(self.work, "rev-parse", "HEAD")
        (self.work / "cb.txt").write_text("a\nb\nc\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: cb3")
        _git(self.work, "push", "origin", "release/2026-12-13")

        _sync = lambda: msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            ai_conflict_resolver=lambda _c: {"ctx.txt": "resolved\n", "cb.txt": "resolved\n"},
            push_sync_branch_fn=lambda *_a, **_k: None,
            create_or_update_pr_fn=lambda *_a, **_k: 901,
        )

        # (a) 2-footer staged cherry-pick with context drift -> skip
        _git(self.work, "checkout", "main")
        (self.work / "ctx.txt").write_text("1\n2\n3\n4\n5\n6_TGT\n7\n", encoding="utf-8")
        _git(self.work, "commit", "-am", f"feat: target\n\n(cherry picked from commit {'a' * 40})\n(cherry picked from commit {r_tgt})\n")
        _git(self.work, "push", "origin", "main")
        self.assertEqual(_sync().action, "skipped_mid_relay_cherry_pick")

        # (b) valid feat(combine) on main -> allow_combine=False preserves main_sync Stage-0B6b contract (pr_created)
        _git(self.work, "reset", "--hard", seed)
        (self.work / "cb.txt").write_text("a\nb\n", encoding="utf-8")
        _git(self.work, "add", "cb.txt")
        _git(
            self.work, "commit", "-m",
            f"feat(combine): combine net diff\n\n(cherry picked from commit {'b' * 40})\n"
            f"(cherry picked from commit {cb1})\n(cherry picked from commit {cb2})\n",
        )
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync().action, "pr_created")

        # (c) Staging-only footer (rel_footers == []) -> Fail-Closed pr_created
        _git(self.work, "reset", "--hard", seed)
        (self.work / "only_staging.txt").write_text("s\n", encoding="utf-8")
        _git(self.work, "add", "only_staging.txt")
        _git(self.work, "commit", "-m", f"docs(attestation): staging only\n\n(cherry picked from commit {'c' * 40})\n")
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync().action, "pr_created")

        # (d) Tampered combine -> Fail-Closed pr_created
        _git(self.work, "reset", "--hard", seed)
        (self.work / "cb.txt").write_text("a\nb\nTAMPER\n", encoding="utf-8")
        _git(self.work, "add", "cb.txt")
        _git(
            self.work, "commit", "-m",
            f"feat(combine): tampered\n\n(cherry picked from commit {cb1})\n(cherry picked from commit {cb2})\n",
        )
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync().action, "pr_created")

        # (e) 2-parent merge commit on main -> Fail-Closed pr_created
        _git(self.work, "checkout", "-B", "side-ms", seed)
        (self.work / "side_ms.txt").write_text("side\n", encoding="utf-8")
        _git(self.work, "add", "side_ms.txt")
        _git(self.work, "commit", "-m", "feat: side")
        side_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "main")
        _git(self.work, "reset", "--hard", seed)
        (self.work / "m_base.txt").write_text("mb\n", encoding="utf-8")
        _git(self.work, "add", "m_base.txt")
        _git(self.work, "commit", "-m", "chore: base")
        _git(self.work, "merge", "--no-ff", side_sha, "-m", "merge side into main")
        _git(self.work, "push", "--force", "origin", "main")
        self.assertEqual(_sync().action, "pr_created")

    def _setup_diverged_large_file_with_squash_sync(self) -> tuple[str, str]:
        """Create base -> conflicting large-file hotfix on main + refactor on release -> squash sync on release."""
        pad = "\n".join(f"line-{i:03d}: " + ("x" * 30) for i in range(12))
        _git(self.work, "checkout", "main")
        (self.work / "pr-gate.yml").write_text(f"header: base\n{pad}\n", encoding="utf-8")
        _git(self.work, "add", "pr-gate.yml")
        _git(self.work, "commit", "-m", "chore: add large workflow")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", "release/2026-12-13")
        _git(self.work, "merge", "--ff-only", "main")
        _git(self.work, "push", "origin", "release/2026-12-13")

        _git(self.work, "checkout", "main")
        (self.work / "pr-gate.yml").write_text(f"header: main-hotfix-4209\n{pad}\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "fix: hotfix pr-gate (#4209)")
        _git(self.work, "push", "origin", "main")
        hotfix_sha = _git(self.work, "rev-parse", "origin/main")

        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "pr-gate.yml").write_text(f"header: release-refactored\n{pad}\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "refactor: release pr-gate")
        (self.work / "pr-gate.yml").write_text(f"header: release-merged-with-hotfix\n{pad}\n", encoding="utf-8")
        _git(
            self.work,
            "-c", "user.name=oahcom",
            "-c", "user.email=81014746+oahcom@users.noreply.github.com",
            "commit", "-am", f"chore(release-train): sync main\n\nSynced-Main-SHA: {hotfix_sha}",
        )
        sync_commit_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "release/2026-12-13")
        _git(self.work, "checkout", "main")
        return hotfix_sha, sync_commit_sha

    def test_incremental_replay_skips_ancient_large_file_conflict_and_handles_merges_empty_and_multicommit(self) -> None:
        _hotfix_sha, sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        # Also land an identical file on release so we test already-applied no-op cherry-pick on main.
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "already.txt").write_text("same-content\n", encoding="utf-8")
        _git(self.work, "add", "already.txt")
        _git(self.work, "commit", "-m", "chore: pre-existing change on release")
        _git(self.work, "push", "origin", "release/2026-12-13")
        rel_sha = _git(self.work, "rev-parse", "origin/release/2026-12-13")

        _git(self.work, "checkout", "main")
        # 1) Empty commit on main.
        _git(self.work, "commit", "--allow-empty", "-m", "chore: empty marker")
        # 2) Already-applied commit on main.
        (self.work / "already.txt").write_text("same-content\n", encoding="utf-8")
        _git(self.work, "add", "already.txt")
        _git(self.work, "commit", "-m", "chore: identical change on main")
        # 3) Mainline merge commit (--no-ff) to exercise -m 1 replay.
        _git(self.work, "checkout", "-b", "feat/side-branch")
        (self.work / "merged_feat.txt").write_text("from-merge\n", encoding="utf-8")
        _git(self.work, "add", "merged_feat.txt")
        _git(self.work, "commit", "-m", "feat: side branch commit")
        _git(self.work, "checkout", "main")
        _git(self.work, "merge", "--no-ff", "feat/side-branch", "-m", "Merge branch 'feat/side-branch'")
        # 4) Two sequential commits touching the same file.
        (self.work / "feature.txt").write_text("v1\n", encoding="utf-8")
        _git(self.work, "add", "feature.txt")
        _git(self.work, "commit", "-m", "feat: add feature v1")
        (self.work / "feature.txt").write_text("v1\nv2\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: update feature v2")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")

        ai_calls: list[int] = []
        pushed: list[tuple[str, str]] = []

        def _push(wt: Path, *, sync_branch: str, commit_sha: str) -> None:
            pushed.append((sync_branch, commit_sha))
            _git(wt, "push", "origin", f"{commit_sha}:refs/heads/{sync_branch}")

        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=150,
            find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda sha: sha == sync_commit_sha,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            push_sync_branch_fn=_push,
            create_or_update_pr_fn=lambda *_a, **_k: 4540,
        )
        self.assertEqual(res.action, "pr_created")
        self.assertFalse(res.had_conflicts)
        self.assertEqual(res.pr_number, 4540)
        self.assertEqual(ai_calls, [])
        self.assertEqual(len(pushed), 1)
        pushed_sha = pushed[0][1]
        _git(self.work, "fetch", "origin", "sync/main-to-release-2026-12-13")
        self.assertEqual(_git(self.work, "rev-parse", f"{pushed_sha}^"), rel_sha)
        self.assertEqual(_git(self.work, "show", f"{pushed_sha}:feature.txt"), "v1\nv2")
        self.assertEqual(_git(self.work, "show", f"{pushed_sha}:merged_feat.txt"), "from-merge")
        self.assertEqual(_git(self.work, "show", f"{pushed_sha}:already.txt"), "same-content")
        self.assertTrue(_git(self.work, "show", f"{pushed_sha}:pr-gate.yml").startswith("header: release-merged-with-hotfix"))
        self.assertIn(f"Synced-Main-SHA: {new_main_sha}", _git(self.work, "show", "-s", "--format=%B", pushed_sha))

    def test_incremental_replay_untrusted_and_ambiguous_trailers_fail_closed(self) -> None:
        hotfix_sha, _sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        (self.work / "feature.txt").write_text("new\n", encoding="utf-8")
        _git(self.work, "add", "feature.txt")
        _git(self.work, "commit", "-m", "feat: unrelated")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")

        ai_calls: list[int] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=150,
            find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda _sha: False,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
        )
        self.assertEqual(res.action, "conflict_file_too_large")
        self.assertTrue(res.had_conflicts)
        self.assertIn("pr-gate.yml", res.detail)
        self.assertEqual(ai_calls, [])

        # Ambiguous multiple distinct Synced-Main-SHA trailers on a trusted commit must fail closed (None).
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "ambig.txt").write_text("x\n", encoding="utf-8")
        _git(self.work, "add", "ambig.txt")
        _git(
            self.work, "commit", "-m",
            f"chore: ambiguous\n\nSynced-Main-SHA: {hotfix_sha}\nSynced-Main-SHA: {new_main_sha}",
        )
        ambig_rel_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "main")
        self.assertIsNone(
            msync._find_latest_trusted_synced_main_sha(
                self.work, release_sha=ambig_rel_sha, main_sha=new_main_sha, verify_commit_trusted_fn=lambda _s: True,
            )
        )

    def test_incremental_replay_non_ancestor_and_side_branch_prev_sha_fail_closed(self) -> None:
        _hotfix_sha, sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        # 1) Force-push main so hotfix_sha is no longer an ancestor of origin/main.
        _git(self.work, "checkout", "main")
        _git(self.work, "reset", "--hard", "HEAD~1")
        pad = "\n".join(f"line-{i:03d}: " + ("x" * 30) for i in range(12))
        (self.work / "pr-gate.yml").write_text(f"header: force-pushed-hotfix\n{pad}\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "fix: rewritten main history")
        _git(self.work, "push", "--force", "origin", "main")

        ai_calls: list[int] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=150,
            find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda sha: sha == sync_commit_sha,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
        )
        self.assertEqual(res.action, "conflict_file_too_large")
        self.assertTrue(res.had_conflicts)
        self.assertIn("pr-gate.yml", res.detail)
        self.assertEqual(ai_calls, [])

        # 2) Side-branch commit merged into main is an ancestor of main (not release),
        #    but NOT on main's first-parent line -> must fail closed (None).
        _git(self.work, "checkout", "-b", "side/non-first-parent")
        (self.work / "side.txt").write_text("side\n", encoding="utf-8")
        _git(self.work, "add", "side.txt")
        _git(self.work, "commit", "-m", "feat: side commit")
        side_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "main")
        _git(self.work, "merge", "--no-ff", "side/non-first-parent", "-m", "Merge side")
        main_after_merge = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "side_trailer.txt").write_text("t\n", encoding="utf-8")
        _git(self.work, "add", "side_trailer.txt")
        _git(self.work, "commit", "-m", f"chore: side trailer\n\nSynced-Main-SHA: {side_sha}")
        rel_side_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "main")
        self.assertIsNone(
            msync._find_latest_trusted_synced_main_sha(
                self.work, release_sha=rel_side_sha, main_sha=main_after_merge, verify_commit_trusted_fn=lambda _s: True,
            )
        )

    def test_incremental_replay_real_conflict_in_range_aborts_cleanly_and_reports(self) -> None:
        hotfix_sha, sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "conflict_new.txt").write_text("release-" + ("r" * 200) + "\n", encoding="utf-8")
        _git(self.work, "add", "conflict_new.txt")
        _git(self.work, "commit", "-m", "feat: release conflict_new")
        _git(self.work, "push", "origin", "release/2026-12-13")
        rel_sha = _git(self.work, "rev-parse", "origin/release/2026-12-13")

        _git(self.work, "checkout", "main")
        (self.work / "clean_before.txt").write_text("before\n", encoding="utf-8")
        _git(self.work, "add", "clean_before.txt")
        _git(self.work, "commit", "-m", "feat: clean commit before conflict")
        (self.work / "conflict_new.txt").write_text("main-" + ("m" * 200) + "\n", encoding="utf-8")
        _git(self.work, "add", "conflict_new.txt")
        _git(self.work, "commit", "-m", "fix: conflicting main commit")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")

        ai_calls: list[int] = []
        pushed: list[str] = []
        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=150,
            find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda sha: sha == sync_commit_sha,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            push_sync_branch_fn=lambda _wt, *, sync_branch, commit_sha: pushed.append(commit_sha),
        )
        self.assertEqual(res.action, "conflict_file_too_large")
        self.assertTrue(res.had_conflicts)
        self.assertIn("conflict_new.txt", res.detail)
        self.assertEqual(ai_calls, [])
        self.assertEqual(pushed, [])

        # Direct helper check: abort leaves worktree/index completely clean at release_sha with no CHERRY_PICK_HEAD.
        wt_dir = self.root / "wt-abort-check"
        _git(self.work, "worktree", "add", "--detach", str(wt_dir), rel_sha)
        try:
            had_c, err_res = msync._replay_incremental_main_commits(
                wt_dir, prev_sha=hotfix_sha, main_sha=new_main_sha, release_sha=rel_sha,
                repo="oahcom/AiMemoryBrainArchitecture", active_release_branch="release/2026-12-13",
                sync_branch="sync/main-to-release-2026-12-13", max_conflict_file_chars=150,
                eval_cmd="", ai_conflict_resolver=lambda _c: {},
            )
            self.assertTrue(had_c)
            self.assertIsNotNone(err_res)
            self.assertEqual(err_res.action, "conflict_file_too_large")
            self.assertEqual(_git(wt_dir, "status", "--porcelain"), "")
            self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), rel_sha)
            self.assertFalse((wt_dir / "clean_before.txt").exists())
            self.assertNotEqual(run_git(wt_dir, "rev-parse", "--verify", "--quiet", "CHERRY_PICK_HEAD").returncode, 0)
        finally:
            _git(self.work, "worktree", "remove", "--force", str(wt_dir))

        # Within size limit: AI conflict resolver resolves conflict_new.txt and preserves clean_before.txt.
        resolved_pushed: list[str] = []

        def _push_ok(wt: Path, *, sync_branch: str, commit_sha: str) -> None:
            resolved_pushed.append(commit_sha)
            _git(wt, "push", "origin", f"{commit_sha}:refs/heads/{sync_branch}")

        res_ok = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-13",
            required_checks=REQUIRED_CHECKS, max_conflict_file_chars=2000,
            find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda sha: sha == sync_commit_sha,
            ai_conflict_resolver=lambda ctx: {"conflict_new.txt": "resolved-incremental\n"} if "conflict_new.txt" in ctx.conflict_files else {},
            push_sync_branch_fn=_push_ok,
            create_or_update_pr_fn=lambda *_a, **_k: 4541,
        )
        self.assertEqual(res_ok.action, "pr_created")
        self.assertTrue(res_ok.had_conflicts)
        self.assertEqual(len(resolved_pushed), 1)
        _git(self.work, "fetch", "origin", "sync/main-to-release-2026-12-13")
        self.assertEqual(_git(self.work, "show", f"{resolved_pushed[0]}:clean_before.txt"), "before")
        self.assertEqual(_git(self.work, "show", f"{resolved_pushed[0]}:conflict_new.txt"), "resolved-incremental")

    def test_main_sync_git_timeout_env_bounds_and_timeout_reaping(self) -> None:
        with mock.patch.dict("os.environ", {}, clear=False):
            os.environ.pop(msync.MAIN_SYNC_GIT_TIMEOUT_ENV, None)
            self.assertEqual(msync._resolve_main_sync_git_timeout(), msync.DEFAULT_MAIN_SYNC_GIT_TIMEOUT_SECONDS)
        for good in ("5", "120", "300"):
            with mock.patch.dict("os.environ", {msync.MAIN_SYNC_GIT_TIMEOUT_ENV: good}):
                self.assertEqual(msync._resolve_main_sync_git_timeout(), int(good))
        for bad in ("abc", "5.5", "0", "4", "301", "-10"):
            with mock.patch.dict("os.environ", {msync.MAIN_SYNC_GIT_TIMEOUT_ENV: bad}):
                with self.assertRaises(ValueError):
                    msync._resolve_main_sync_git_timeout()
        # Verify _run_git routes through run_cancellable_subprocess and reaps timed-out git aliases cleanly.
        with self.assertRaises(subprocess.TimeoutExpired):
            msync._run_git(["-c", "alias.hang=!sleep 30", "hang"], cwd=self.work, timeout=1)

    def test_fresh_release_branch_ignores_historical_synced_main_sha_in_main_and_merges_cleanly(self) -> None:
        _git(self.work, "checkout", "main")
        (self.work / "file.txt").write_text("base\n", encoding="utf-8")
        _git(self.work, "add", "file.txt")
        _git(self.work, "commit", "-m", "feat: base file")
        base_main_sha = _git(self.work, "rev-parse", "HEAD")

        (self.work / "file.txt").write_text("prior-day-synced\n", encoding="utf-8")
        _git(
            self.work,
            "-c", "user.name=oahcom",
            "-c", "user.email=81014746+oahcom@users.noreply.github.com",
            "commit", "-am", f"chore(release-train): prior sync\n\nSynced-Main-SHA: {base_main_sha}",
        )
        (self.work / "file.txt").write_text("day1-evolved\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "feat: evolve file.txt on main")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", "-b", "release/2026-12-14")
        _git(self.work, "push", "-u", "origin", "release/2026-12-14")
        rel14_sha = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "checkout", "main")
        (self.work / "file.txt").write_text("day2-hotfix\n", encoding="utf-8")
        _git(self.work, "commit", "-am", "fix: day2 hotfix on file.txt")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")

        # Must NOT walk past merge-base into main history.
        self.assertIsNone(
            msync._find_latest_trusted_synced_main_sha(
                self.work, release_sha=rel14_sha, main_sha=new_main_sha, verify_commit_trusted_fn=lambda _s: True,
            )
        )

        ai_calls: list[int] = []
        pushed: list[str] = []

        def _push(wt: Path, *, sync_branch: str, commit_sha: str) -> None:
            pushed.append(commit_sha)
            _git(wt, "push", "origin", f"{commit_sha}:refs/heads/{sync_branch}")

        res = msync.sync_main_to_active_release(
            "oahcom/AiMemoryBrainArchitecture", self.work, active_release_branch="release/2026-12-14",
            required_checks=REQUIRED_CHECKS, find_open_sync_pr_fn=lambda *_a: None,
            verify_commit_trusted_fn=lambda _s: True,
            ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
            push_sync_branch_fn=_push,
            create_or_update_pr_fn=lambda *_a, **_k: 4550,
        )
        self.assertEqual(res.action, "pr_created")
        self.assertFalse(res.had_conflicts)
        self.assertEqual(res.pr_number, 4550)
        self.assertEqual(ai_calls, [])
        self.assertEqual(len(pushed), 1)
        _git(self.work, "fetch", "origin", "sync/main-to-release-2026-12-14")
        self.assertEqual(_git(self.work, "show", f"{pushed[0]}:file.txt"), "day2-hotfix")
        self.assertIn(f"Synced-Main-SHA: {new_main_sha}", _git(self.work, "show", "-s", "--format=%B", pushed[0]))

        # Also fail closed if a commit unique to release_sha carries a Synced-Main-SHA already ancestor of release_sha.
        _git(self.work, "checkout", "release/2026-12-14")
        (self.work / "rel_note.txt").write_text("note\n", encoding="utf-8")
        _git(self.work, "add", "rel_note.txt")
        _git(self.work, "commit", "-m", f"chore: stale trailer\n\nSynced-Main-SHA: {base_main_sha}")
        rel14_stale_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "main")
        self.assertIsNone(
            msync._find_latest_trusted_synced_main_sha(
                self.work, release_sha=rel14_stale_sha, main_sha=new_main_sha, verify_commit_trusted_fn=lambda _s: True,
            )
        )

    def test_replay_incremental_fails_closed_on_cached_diff_error(self) -> None:
        hotfix_sha, _sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        (self.work / "inc.txt").write_text("inc\n", encoding="utf-8")
        _git(self.work, "add", "inc.txt")
        _git(self.work, "commit", "-m", "feat: inc")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")
        rel_sha = _git(self.work, "rev-parse", "origin/release/2026-12-13")

        wt_dir = self.root / "wt-cached-diff-err"
        _git(self.work, "worktree", "add", "--detach", str(wt_dir), rel_sha)
        real_run_git = msync._run_git
        try:
            def _fake_run_git(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if list(args) == ["diff", "--cached", "--quiet"]:
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: simulated index error")
                return real_run_git(args, **kw)

            with mock.patch.object(msync, "_run_git", side_effect=_fake_run_git):
                had_c, err_res = msync._replay_incremental_main_commits(
                    wt_dir, prev_sha=hotfix_sha, main_sha=new_main_sha, release_sha=rel_sha,
                    repo="oahcom/AiMemoryBrainArchitecture", active_release_branch="release/2026-12-13",
                    sync_branch="sync/main-to-release-2026-12-13", max_conflict_file_chars=2000,
                    eval_cmd="", ai_conflict_resolver=lambda _c: {},
                )
            self.assertFalse(had_c)
            self.assertIsNotNone(err_res)
            self.assertEqual(err_res.action, "conflict_resolution_failed")
            self.assertIn("rc=128", err_res.detail)
            self.assertEqual(_git(wt_dir, "status", "--porcelain"), "")
            self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), rel_sha)
        finally:
            _git(self.work, "worktree", "remove", "--force", str(wt_dir))

    def test_sync_main_to_active_release_invalid_timeout_fails_at_entry_without_leak(self) -> None:
        wt_before = _git(self.work, "worktree", "list", "--porcelain")
        for bad in ("abc", "4", "301"):
            with mock.patch.dict("os.environ", {msync.MAIN_SYNC_GIT_TIMEOUT_ENV: bad}):
                with mock.patch("tempfile.mkdtemp", wraps=tempfile.mkdtemp) as mkdtemp_spy:
                    with self.assertRaises(ValueError) as ctx:
                        msync.sync_main_to_active_release(
                            "oahcom/AiMemoryBrainArchitecture",
                            self.work,
                            active_release_branch="release/2026-12-13",
                            required_checks=REQUIRED_CHECKS,
                            find_open_sync_pr_fn=lambda *_a: None,
                        )
                    self.assertEqual(mkdtemp_spy.call_count, 0)
                    self.assertIn(msync.MAIN_SYNC_GIT_TIMEOUT_ENV, str(ctx.exception))
        self.assertEqual(_git(self.work, "worktree", "list", "--porcelain"), wt_before)

        # Also verify finally: cleanup uses fixed _CLEANUP_GIT_TIMEOUT_SECONDS and never raises ValueError
        # even if AIMBA_MAIN_SYNC_GIT_TIMEOUT_SECONDS is mutated to an invalid value mid-run.
        _git(self.work, "checkout", "main")
        (self.work / "cleanup_probe.txt").write_text("probe\n", encoding="utf-8")
        _git(self.work, "add", "cleanup_probe.txt")
        _git(self.work, "commit", "-m", "feat: cleanup probe")
        _git(self.work, "push", "origin", "main")
        wt_after_commit = _git(self.work, "worktree", "list", "--porcelain")
        created_dirs: list[Path] = []
        orig_mkdtemp = tempfile.mkdtemp

        def _track_mkdtemp(*args: Any, **kwargs: Any) -> str:
            d = orig_mkdtemp(*args, **kwargs)
            created_dirs.append(Path(d))
            return d

        def _corrupt_env_and_fail_push(_wt: Path, *, sync_branch: str, commit_sha: str) -> None:
            os.environ[msync.MAIN_SYNC_GIT_TIMEOUT_ENV] = "invalid-mid-run"
            raise RuntimeError("simulated push failure")

        with mock.patch.dict("os.environ", {msync.MAIN_SYNC_GIT_TIMEOUT_ENV: "30"}):
            with mock.patch("tempfile.mkdtemp", side_effect=_track_mkdtemp):
                res = msync.sync_main_to_active_release(
                    "oahcom/AiMemoryBrainArchitecture",
                    self.work,
                    active_release_branch="release/2026-12-13",
                    required_checks=REQUIRED_CHECKS,
                    find_open_sync_pr_fn=lambda *_a: None,
                    push_sync_branch_fn=_corrupt_env_and_fail_push,
                )
        self.assertEqual(res.action, "push_failed")
        self.assertEqual(len(created_dirs), 1)
        self.assertFalse(created_dirs[0].exists())
        self.assertEqual(_git(self.work, "worktree", "list", "--porcelain"), wt_after_commit)

    def test_is_empty_cherry_pick_rejects_unrelated_empty_word_and_uses_c_locale(self) -> None:
        bad_stderr_procs = [
            subprocess.CompletedProcess(["git", "cherry-pick"], 128, "", "fatal: empty ident name (for <>) not allowed\n"),
            subprocess.CompletedProcess(["git", "cherry-pick"], 1, "", "error: could not apply deadbee... handle empty input\n"),
        ]
        for proc in bad_stderr_procs:
            self.assertFalse(msync._is_empty_cherry_pick(self.work, proc))

        good_procs = [
            subprocess.CompletedProcess(
                ["git", "cherry-pick"],
                1,
                "The previous cherry-pick is now empty, possibly due to conflict resolution.\n",
                "",
            ),
            subprocess.CompletedProcess(["git", "cherry-pick"], 1, "nothing to commit, working tree clean\n", ""),
        ]
        for proc in good_procs:
            self.assertTrue(msync._is_empty_cherry_pick(self.work, proc))

        # Verify _run_git forces LC_ALL=C even under a non-C locale environment.
        captured_env: dict[str, str] = {}
        with mock.patch.dict("os.environ", {"LC_ALL": "zh_CN.UTF-8"}):
            with mock.patch(
                "subprocess.run",
                side_effect=lambda cmd, **kw: (
                    captured_env.update(kw.get("env") or {}),
                    subprocess.CompletedProcess(cmd, 0, "", ""),
                )[1],
            ):
                msync._run_git(["status"], cwd=self.work, timeout=10)
        self.assertEqual(captured_env.get("LC_ALL"), "C")

    def test_resolve_worktree_conflicts_fails_closed_when_git_show_fails(self) -> None:
        hotfix_sha, _sync_commit_sha = self._setup_diverged_large_file_with_squash_sync()
        _git(self.work, "checkout", "release/2026-12-13")
        (self.work / "conflict_show.txt").write_text("release-side\n", encoding="utf-8")
        _git(self.work, "add", "conflict_show.txt")
        _git(self.work, "commit", "-m", "feat: release conflict_show")
        _git(self.work, "push", "origin", "release/2026-12-13")
        rel_sha = _git(self.work, "rev-parse", "origin/release/2026-12-13")

        _git(self.work, "checkout", "main")
        (self.work / "conflict_show.txt").write_text("main-side\n", encoding="utf-8")
        _git(self.work, "add", "conflict_show.txt")
        _git(self.work, "commit", "-m", "fix: main conflict_show")
        _git(self.work, "push", "origin", "main")
        new_main_sha = _git(self.work, "rev-parse", "origin/main")

        wt_dir = self.root / "wt-show-err"
        _git(self.work, "worktree", "add", "--detach", str(wt_dir), rel_sha)
        real_run_git = msync._run_git
        ai_calls: list[int] = []
        try:
            def _fake_run_git(args: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                if args and args[0] == "show":
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: simulated git show error")
                return real_run_git(args, **kw)

            with mock.patch.object(msync, "_run_git", side_effect=_fake_run_git):
                had_c, err_res = msync._replay_incremental_main_commits(
                    wt_dir,
                    prev_sha=hotfix_sha,
                    main_sha=new_main_sha,
                    release_sha=rel_sha,
                    repo="oahcom/AiMemoryBrainArchitecture",
                    active_release_branch="release/2026-12-13",
                    sync_branch="sync/main-to-release-2026-12-13",
                    max_conflict_file_chars=2000,
                    eval_cmd="",
                    ai_conflict_resolver=lambda _c: (ai_calls.append(1), {})[1],
                )
            self.assertTrue(had_c)
            self.assertIsNotNone(err_res)
            self.assertEqual(err_res.action, "conflict_resolution_failed")
            self.assertIn("rc=128", err_res.detail)
            self.assertEqual(ai_calls, [])
            self.assertEqual(_git(wt_dir, "status", "--porcelain"), "")
            self.assertEqual(_git(wt_dir, "rev-parse", "HEAD"), rel_sha)
        finally:
            _git(self.work, "worktree", "remove", "--force", str(wt_dir))

    def test_phase0_structural_skip_strict_fail_closed(self) -> None:
        import release_train_integration as rti

        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: main target")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")
        main_short = main_sha[:12]

        _git(self.work, "checkout", "release/2026-12-13")
        base_sha = _git(self.work, "rev-parse", "HEAD")
        audit_paths = [
            f"14-ai-development/reports/main-sync-{main_short}-to-release-2026-12-13.md",
            f"docs/en/14-ai-development/reports/main-sync-{main_short}-to-release-2026-12-13.md",
            f"docs/zh-CN/14-ai-development/reports/main-sync-{main_short}-to-release-2026-12-13.md",
        ]
        for rel_path in audit_paths:
            p = self.work / rel_path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# Historical Main Sync Record\n", encoding="utf-8", newline="\n")
        _git(self.work, "add", "--", *audit_paths)
        _git(self.work, "commit", "-m", f"chore(release-train): sync main\n\nSynced-Main-SHA: {main_sha}")
        good_sync_sha = _git(self.work, "rev-parse", "HEAD")
        good_commits = [{"sha": good_sync_sha, "subject": "chore(release-train): sync main"}]

        verified, unverified = rti.audit_integrated_commits(
            good_commits,
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            verify_commit_trusted_fn=lambda _s: True,
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertTrue(unverified[0].get("structural_skip"))
        self.assertEqual(unverified[0].get("reason"), "trusted_main_sync_commit:structural_skip")

        v_u, u_u = rti.audit_integrated_commits(
            good_commits,
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            verify_commit_trusted_fn=lambda _s: False,
        )
        self.assertEqual(v_u, [])
        self.assertEqual(len(u_u), 1)
        self.assertFalse(u_u[0].get("structural_skip", False))

        def _raise_transient(_sha: str) -> bool:
            raise RuntimeError("503 rate limit")

        v_e, u_e = rti.audit_integrated_commits(
            good_commits,
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            verify_commit_trusted_fn=_raise_transient,
        )
        self.assertEqual(v_e, [])
        self.assertEqual(len(u_e), 1)
        self.assertIn("503 rate limit", str(u_e[0].get("metadata_validation_error") or ""))

        _git(self.work, "checkout", "-B", "release/2026-12-13", base_sha)
        for rel_path in audit_paths:
            p = self.work / rel_path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# Historical Main Sync Record\n", encoding="utf-8", newline="\n")
        smuggled = self.work / "crates" / "foo.rs"
        smuggled.parent.mkdir(parents=True, exist_ok=True)
        smuggled.write_text("pub fn smuggled() {}\n", encoding="utf-8")
        _git(self.work, "add", "--", *audit_paths, "crates/foo.rs")
        _git(self.work, "commit", "-m", f"chore(release-train): sync main\n\nSynced-Main-SHA: {main_sha}")
        bad_sync_sha = _git(self.work, "rev-parse", "HEAD")
        bad_commits = [{"sha": bad_sync_sha, "subject": "chore(release-train): sync main"}]

        v_s, u_s = rti.audit_integrated_commits(
            bad_commits,
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            verify_commit_trusted_fn=lambda _s: True,
        )
        self.assertEqual(v_s, [])
        self.assertEqual(len(u_s), 1)
        self.assertFalse(u_s[0].get("structural_skip", False))

        # Zero-diff single-parent Synced-Main-SHA commit on AMBA must pass structural_skip,
        # while a repo without sync_pr_compliance configured must stay 100% Fail-Closed.
        _git(self.work, "checkout", "-B", "release/2026-12-13", base_sha)
        _git(self.work, "commit", "--allow-empty", "-m", f"chore(release-train): sync main\n\nSynced-Main-SHA: {main_sha}")
        zero_diff_sync_sha = _git(self.work, "rev-parse", "HEAD")
        v_z, u_z = rti.audit_integrated_commits(
            [{"sha": zero_diff_sync_sha, "subject": "chore(release-train): sync main"}],
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
            verify_commit_trusted_fn=lambda _s: True,
        )
        self.assertEqual(v_z, [])
        self.assertTrue(u_z[0].get("structural_skip"))
        self.assertEqual(u_z[0].get("reason"), "trusted_main_sync_commit:structural_skip")

        # Non-single-parent merge commit must fail closed even with Synced-Main-SHA trailer.
        _git(self.work, "checkout", "-B", "release/2026-12-13", base_sha)
        _git(self.work, "merge", "--no-ff", "origin/main", "-m", f"merge main\n\nSynced-Main-SHA: {main_sha}")
        merge_sync_sha = _git(self.work, "rev-parse", "HEAD")
        import repo_profile as rp

        self.assertFalse(
            rti._is_trusted_main_sync_commit(
                merge_sync_sha,
                repo_dir=str(self.work),
                main_sha=main_sha,
                verify_commit_trusted_fn=lambda _s: True,
                compliance=rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture").sync_pr_compliance,
            )
        )

        self.assertFalse(
            rti._is_trusted_main_sync_commit(
                zero_diff_sync_sha,
                repo_dir=str(self.work),
                main_sha=main_sha,
                verify_commit_trusted_fn=lambda _s: True,
                compliance=None,
            )
        )
        v_n, u_n = rti.audit_integrated_commits(
            [{"sha": zero_diff_sync_sha, "subject": "chore(release-train): sync main"}],
            fetch_pr_meta=lambda _n: {},
            verify_evidence=lambda _p: (False, "no_evidence"),
            repo_dir=str(self.work),
            integration_branch="release/2026-12-13",
            main_sha=main_sha,
            repo="oahcom/unconfigured-repo",
            verify_commit_trusted_fn=lambda _s: True,
        )
        self.assertEqual(v_n, [])
        self.assertEqual(len(u_n), 1)
        self.assertFalse(u_n[0].get("structural_skip", False))

    def test_make_rest_commit_trust_verifier_uses_profile_trusted_logins_and_fail_closes(self) -> None:
        import release_train_integration as rti

        sha = "a" * 40

        class _FakeGh:
            def __init__(self, payload: str | Exception) -> None:
                self.payload = payload

            def _run(self, _argv: list[str]) -> str:
                if isinstance(self.payload, Exception):
                    raise self.payload
                return self.payload

        # 1. Profile review_gate.trusted_logins ("oahcom0831-design") must be honored.
        ok_payload = json.dumps({"author": {"login": "oahcom0831-design"}, "committer": {"login": "web-flow"}})
        verifier_ok = rti.make_rest_commit_trust_verifier(_FakeGh(ok_payload), "oahcom/AiMemoryBrainArchitecture")
        self.assertTrue(verifier_ok(sha))

        # 2. Untrusted author or untrusted committer must Fail-Closed to False.
        bad_author = json.dumps({"author": {"login": "random-stranger"}, "committer": {"login": "web-flow"}})
        self.assertFalse(rti.make_rest_commit_trust_verifier(_FakeGh(bad_author), "oahcom/AiMemoryBrainArchitecture")(sha))
        bad_committer = json.dumps({"author": {"login": "oahcom0831-design"}, "committer": {"login": "random-stranger"}})
        self.assertFalse(rti.make_rest_commit_trust_verifier(_FakeGh(bad_committer), "oahcom/AiMemoryBrainArchitecture")(sha))

        # 3. REST 5xx / rate limit / transient errors must propagate (never swallowed as False).
        for err_msg in ("HTTP 503 Service Unavailable", "API rate limit exceeded", "connection reset by peer"):
            verifier_err = rti.make_rest_commit_trust_verifier(_FakeGh(RuntimeError(err_msg)), "oahcom/AiMemoryBrainArchitecture")
            with self.assertRaises(RuntimeError):
                verifier_err(sha)

        # 4. P2-1: prefer gh._run_with_transient_retry when available, falling back to gh._run.
        class _RetryGh:
            def __init__(self, payload: str | Exception) -> None:
                self.payload = payload
                self.retry_calls = 0
                self.raw_calls = 0

            def _run_with_transient_retry(self, _argv: list[str]) -> str:
                self.retry_calls += 1
                if isinstance(self.payload, Exception):
                    raise self.payload
                return self.payload

            def _run(self, _argv: list[str]) -> str:
                self.raw_calls += 1
                return self.payload if isinstance(self.payload, str) else ""

        retry_ok = _RetryGh(ok_payload)
        self.assertTrue(rti.make_rest_commit_trust_verifier(retry_ok, "oahcom/AiMemoryBrainArchitecture")(sha))
        self.assertEqual((retry_ok.retry_calls, retry_ok.raw_calls), (1, 0))
        retry_err = _RetryGh(RuntimeError("HTTP 503 Service Unavailable"))
        with self.assertRaises(RuntimeError):
            rti.make_rest_commit_trust_verifier(retry_err, "oahcom/AiMemoryBrainArchitecture")(sha)
        self.assertEqual((retry_err.retry_calls, retry_err.raw_calls), (1, 0))


class TestMainSyncMergeStateAndConcurrentChecks(unittest.TestCase):
    def test_default_find_open_sync_pr_requests_merge_state_status(self) -> None:
        seen_cmds: list[list[str]] = []

        def _fake_gh(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "[]", "")

        res = msync._default_find_open_sync_pr(
            "oahcom/AiMemoryBrainArchitecture",
            "sync/main-to-release-2026-12-27",
            "release/2026-12-27",
            trusted_logins=frozenset({"oahcom"}),
            gh_run_fn=_fake_gh,
        )
        self.assertIsNone(res)
        self.assertEqual(len(seen_cmds), 1)
        json_arg = seen_cmds[0][seen_cmds[0].index("--json") + 1]
        self.assertIn("mergeStateStatus", json_arg.split(","))

    def test_evaluate_sync_pr_checks_requires_merge_state_clean(self) -> None:
        green_checks = [
            {"name": c, "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-27T07:05:00Z"}
            for c in REQUIRED_CHECKS
        ]
        clean_pr = {"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN", "statusCheckRollup": green_checks}
        self.assertEqual(msync._evaluate_sync_pr_checks(clean_pr, required_checks=REQUIRED_CHECKS), "ready_to_merge")

        for non_clean in ("BLOCKED", "BEHIND", "UNKNOWN", "UNSTABLE", "HAS_HOOKS", ""):
            with self.subTest(mergeStateStatus=non_clean):
                pr = {"mergeable": "MERGEABLE", "mergeStateStatus": non_clean, "statusCheckRollup": green_checks}
                self.assertEqual(msync._evaluate_sync_pr_checks(pr, required_checks=REQUIRED_CHECKS), "pending")

        dirty_pr = {"mergeable": "MERGEABLE", "mergeStateStatus": "DIRTY", "statusCheckRollup": green_checks}
        self.assertEqual(msync._evaluate_sync_pr_checks(dirty_pr, required_checks=REQUIRED_CHECKS), "failed")

    def test_evaluate_sync_pr_checks_concurrent_old_success_and_new_in_flight(self) -> None:
        base_green = [
            {"name": REQUIRED_CHECKS[1], "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-27T07:05:00Z"},
            {"name": REQUIRED_CHECKS[2], "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-27T07:05:00Z"},
        ]
        for in_flight_entry in (
            {"name": REQUIRED_CHECKS[0], "status": "IN_PROGRESS", "conclusion": "", "startedAt": "2026-12-27T07:04:00Z", "completedAt": None},
            {"name": REQUIRED_CHECKS[0], "status": "QUEUED", "conclusion": "", "startedAt": None, "completedAt": None},
            {"name": REQUIRED_CHECKS[0], "status": "PENDING", "conclusion": "", "startedAt": None, "completedAt": None},
            {"context": REQUIRED_CHECKS[0], "state": "PENDING", "startedAt": None, "completedAt": None},
        ):
            with self.subTest(in_flight=in_flight_entry):
                pr = {
                    "mergeable": "MERGEABLE",
                    "mergeStateStatus": "CLEAN",
                    "statusCheckRollup": [
                        {"name": REQUIRED_CHECKS[0], "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-27T07:05:00Z"},
                        in_flight_entry,
                        *base_green,
                    ],
                }
                self.assertEqual(msync._evaluate_sync_pr_checks(pr, required_checks=REQUIRED_CHECKS), "pending")

        # Old FAILURE + new IN_PROGRESS rerun must also stay pending (not premature failed).
        pr_rerun = {
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"name": REQUIRED_CHECKS[0], "status": "COMPLETED", "conclusion": "FAILURE", "completedAt": "2026-12-27T07:05:00Z"},
                {"name": REQUIRED_CHECKS[0], "status": "IN_PROGRESS", "conclusion": "", "startedAt": "2026-12-27T07:04:00Z", "completedAt": None},
                *base_green,
            ],
        }
        self.assertEqual(msync._evaluate_sync_pr_checks(pr_rerun, required_checks=REQUIRED_CHECKS), "pending")

    def test_handle_existing_open_sync_pr_does_not_merge_when_blocked(self) -> None:
        merge_calls: list[int] = []
        pr = {
            "number": 4892,
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "BLOCKED",
            "statusCheckRollup": [
                {"name": c, "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-27T07:05:00Z"}
                for c in REQUIRED_CHECKS
            ],
        }
        res = msync._handle_existing_open_sync_pr(
            pr,
            repo="oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-27",
            sync_branch="sync/main-to-release-2026-12-27",
            main_sha="a" * 40,
            release_sha="b" * 40,
            req_checks=REQUIRED_CHECKS,
            merge_sync_pr_fn=lambda _r, n, **_kw: merge_calls.append(n),
            gh_run_fn=None,
        )
        self.assertEqual(res.action, "pr_pending")
        self.assertEqual(merge_calls, [])

    def test_563_evaluate_sync_pr_checks_empty_required_checks_fails_closed(self) -> None:
        clean_pr = {
            "number": 4893,
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [],
        }
        for bad_reqs in ([], (), ["", "   "], "BMCP conformance suite (hard gate)"):
            with self.subTest(required_checks=bad_reqs):
                self.assertEqual(msync._evaluate_sync_pr_checks(clean_pr, required_checks=bad_reqs), "failed")  # type: ignore[arg-type]
        merge_calls: list[int] = []
        res = msync._handle_existing_open_sync_pr(
            clean_pr,
            repo="oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-30",
            sync_branch="sync/main-to-release-2026-12-30",
            main_sha="a" * 40,
            release_sha="b" * 40,
            req_checks=[],
            merge_sync_pr_fn=lambda _r, n, **_kw: merge_calls.append(n),
            gh_run_fn=None,
        )
        self.assertEqual(res.action, "pr_checks_failed")
        self.assertEqual(merge_calls, [])

    def test_563_create_sync_pr_retries_without_label_only_on_missing_label_error(self) -> None:
        calls: list[list[str]] = []

        def _fake_gh_missing_label(argv: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if "--label" in argv:
                return subprocess.CompletedProcess(argv, 1, "", "could not add label: 'sync-main-to-release' not found")
            return subprocess.CompletedProcess(argv, 0, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/5100\n", "")

        pr_num = msync._default_create_or_update_sync_pr(
            "oahcom/AiMemoryBrainArchitecture",
            sync_branch="sync/main-to-release-2026-12-30",
            active_release_branch="release/2026-12-30",
            main_sha="a" * 40,
            had_conflicts=False,
            existing_pr_number=None,
            gh_run_fn=_fake_gh_missing_label,
        )
        self.assertEqual(pr_num, 5100)
        self.assertEqual(len(calls), 2)

        for err_msg in (
            "HTTP 429: secondary rate limit exceeded",
            "HTTP 403: resource not accessible by integration",
            "Post https://api.github.com/graphql: context deadline exceeded",
            "a pull request for branch \"sync/main-to-release-2026-12-30\" already exists",
            "warning: custom label sync\nHTTP 404: repository not found",
        ):
            with self.subTest(stderr=err_msg):
                non_label_calls: list[list[str]] = []

                def _fake_gh_err(argv: list[str], *, timeout: int = 30, _msg: str = err_msg) -> subprocess.CompletedProcess[str]:
                    non_label_calls.append(list(argv))
                    return subprocess.CompletedProcess(argv, 1, "", _msg)

                with self.assertRaises(RuntimeError) as ctx:
                    msync._default_create_or_update_sync_pr(
                        "oahcom/AiMemoryBrainArchitecture",
                        sync_branch="sync/main-to-release-2026-12-30",
                        active_release_branch="release/2026-12-30",
                        main_sha="a" * 40,
                        had_conflicts=False,
                        existing_pr_number=None,
                        gh_run_fn=_fake_gh_err,
                    )
                self.assertEqual(len(non_label_calls), 1)
                self.assertIn(err_msg[:30], str(ctx.exception))

    def test_563_handle_existing_open_sync_pr_returns_merge_failed_and_propagates_cancel(self) -> None:
        from scripts.ci.release_train_signal_guard import RunCancelledError

        clean_pr = {
            "number": 4894,
            "mergeable": "MERGEABLE",
            "mergeStateStatus": "CLEAN",
            "statusCheckRollup": [
                {"name": c, "status": "COMPLETED", "conclusion": "SUCCESS", "completedAt": "2026-12-30T07:05:00Z"}
                for c in REQUIRED_CHECKS
            ],
        }

        def _boom(_r: str, _n: int, **_kw: Any) -> None:
            raise RuntimeError("HTTP 405 merge conflict race")

        res = msync._handle_existing_open_sync_pr(
            clean_pr,
            repo="oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-30",
            sync_branch="sync/main-to-release-2026-12-30",
            main_sha="a" * 40,
            release_sha="b" * 40,
            req_checks=REQUIRED_CHECKS,
            merge_sync_pr_fn=_boom,
            gh_run_fn=None,
        )
        self.assertEqual(res.action, "merge_failed")
        self.assertEqual(res.pr_number, 4894)
        self.assertIn("HTTP 405", res.detail)

        def _cancel(_r: str, _n: int, **_kw: Any) -> None:
            raise RunCancelledError("sigterm")

        with self.assertRaises(RunCancelledError):
            msync._handle_existing_open_sync_pr(
                clean_pr,
                repo="oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-30",
                sync_branch="sync/main-to-release-2026-12-30",
                main_sha="a" * 40,
                release_sha="b" * 40,
                req_checks=REQUIRED_CHECKS,
                merge_sync_pr_fn=_cancel,
                gh_run_fn=None,
            )

    def test_563_cleanup_sync_worktree_logs_timeout_and_prunes_orphans_on_next_run(self) -> None:
        import io
        from contextlib import redirect_stderr

        with tempfile.TemporaryDirectory(prefix="aimba-563-wt-") as td:
            work = Path(td) / "repo"
            work.mkdir()
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "Test")
            _git(work, "config", "user.email", "test@example.com")
            (work / "f.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", "f.txt")
            _git(work, "commit", "-m", "base")
            rel_sha = _git(work, "rev-parse", "HEAD")

            wt_parent = Path(tempfile.mkdtemp(prefix="aimba-test-orphan-"))
            wt_dir = wt_parent / "wt"
            _git(work, "worktree", "add", "--detach", str(wt_dir), rel_sha)
            self.assertTrue(wt_dir.is_dir())

            # Simulate lock TimeoutError during finally cleanup: must log warning and remove wt_parent
            stderr_buf = io.StringIO()
            with mock.patch.object(msync, "managed_repo_lock", side_effect=TimeoutError("lock busy")):
                with redirect_stderr(stderr_buf):
                    msync._cleanup_sync_worktree(work, wt_dir, wt_parent)
            self.assertFalse(wt_parent.exists())
            self.assertIn("worktree cleanup lock timeout", stderr_buf.getvalue())
            self.assertIn("prunable", _git(work, "worktree", "list", "--porcelain"))

            # Next worktree cleanup with failing `worktree remove` must prune orphan metadata under lock
            wt_parent2 = Path(tempfile.mkdtemp(prefix="aimba-test-orphan2-"))
            wt_dir2 = wt_parent2 / "wt"
            _git(work, "worktree", "add", "--detach", str(wt_dir2), rel_sha)
            orig_run_git = msync._run_git

            def _fail_remove_only(args: list[str], **kw: Any) -> subprocess.CompletedProcess[Any]:
                if args[:2] == ["worktree", "remove"]:
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: simulated remove failure")
                return orig_run_git(args, **kw)

            stderr_buf2 = io.StringIO()
            with mock.patch.object(msync, "_run_git", side_effect=_fail_remove_only):
                with redirect_stderr(stderr_buf2):
                    msync._cleanup_sync_worktree(work, wt_dir2, wt_parent2)
            self.assertFalse(wt_parent2.exists())
            self.assertIn("worktree remove failed", stderr_buf2.getvalue())
            self.assertNotIn("prunable", _git(work, "worktree", "list", "--porcelain"))



if __name__ == "__main__":
    unittest.main()
