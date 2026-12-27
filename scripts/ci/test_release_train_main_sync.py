#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_main_sync.py and phase2 squash-trailer alignment."""
from __future__ import annotations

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

        # P1-1: phase2 passes REST verifier; when REST rejects -> does NOT skip merge; when REST verifies -> skips merge!
        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=False),              mock.patch.object(phase2, "_merge_main_into_today_branch", return_value=True) as merge_mock_reject:
            converged_reject = phase2.converge_diverged_today_branch(_DummyPhase2GH(), str(self.work), "release/2026-12-13", main_sha)
        self.assertTrue(converged_reject)
        merge_mock_reject.assert_called_once()

        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True),              mock.patch.object(phase2, "_merge_main_into_today_branch") as merge_mock:
            converged = phase2.converge_diverged_today_branch(_DummyPhase2GH(), str(self.work), "release/2026-12-13", main_sha)
        self.assertFalse(converged)
        merge_mock.assert_not_called()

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

    def test_zero_diff_sync_generates_trilingual_audit_files_and_compliance_metadata(self) -> None:
        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: empty main advance")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        gh_calls: list[list[str]] = []

        def _fake_gh(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            gh_calls.append(list(args))
            if args[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(args, 0, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4862\n", "")
            return subprocess.CompletedProcess(args, 0, "[]", "")

        res = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            find_open_sync_pr_fn=lambda *_a, **_k: None,
            gh_run_fn=_fake_gh,
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(res.action, "pr_created")
        self.assertEqual(res.pr_number, 4862)
        create_args = next(c for c in gh_calls if c[:3] == ["gh", "pr", "create"])
        self.assertIn("no-issue-required", create_args)
        self.assertIn("sync-main-to-release", create_args)
        body = create_args[create_args.index("--body") + 1]
        self.assertIn("BILINGUAL-MANIFEST: COMPLETE", body)
        self.assertIn("Related issue(s): NONE", body)
        self.assertIn(f"Synced-Main-SHA: {main_sha}", body)
        self.assertNotIn("#", body)

        _git(self.work, "fetch", "origin")
        sync_ref = f"origin/{res.sync_branch}"
        parents = _git(self.work, "rev-list", "--parents", "-n", "1", sync_ref).split()
        self.assertEqual(len(parents), 2)
        changed = _git(self.work, "diff", "--name-only", "origin/release/2026-12-13", sync_ref).splitlines()
        self.assertEqual(len(changed), 3)
        for path in changed:
            content = _git(self.work, "show", f"{sync_ref}:{path}")
            self.assertNotIn("\r", content)
            self.assertIn("document_metadata:", content)

    def test_nonzero_hotfix_sync_skips_zero_diff_files_but_keeps_compliance_metadata(self) -> None:
        _git(self.work, "checkout", "main")
        (self.work / "hotfix_real.txt").write_text("hotfix-body\n", encoding="utf-8")
        _git(self.work, "add", "hotfix_real.txt")
        _git(self.work, "commit", "-m", "fix: real hotfix")
        _git(self.work, "push", "origin", "main")

        gh_calls: list[list[str]] = []

        def _fake_gh(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            gh_calls.append(list(args))
            if args[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(args, 0, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4863\n", "")
            return subprocess.CompletedProcess(args, 0, "[]", "")

        res = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            find_open_sync_pr_fn=lambda *_a, **_k: None,
            gh_run_fn=_fake_gh,
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(res.action, "pr_created")
        create_args = next(c for c in gh_calls if c[:3] == ["gh", "pr", "create"])
        self.assertIn("no-issue-required", create_args)
        body = create_args[create_args.index("--body") + 1]
        self.assertIn("Related issue(s): NONE", body)
        self.assertNotIn("BILINGUAL-MANIFEST: COMPLETE", body)
        self.assertNotIn("- Semantic parity reviewed by:", body)
        self.assertNotIn("- Pairs covered:", body)
        self.assertNotIn("- Audit record files:", body)
        self.assertNotIn("hotfix_real.txt", body)
        _git(self.work, "fetch", "origin")
        changed = _git(self.work, "diff", "--name-only", "origin/release/2026-12-13", f"origin/{res.sync_branch}").splitlines()
        self.assertEqual(changed, ["hotfix_real.txt"])

    def test_compliance_kill_switch_disables_zero_diff_files(self) -> None:
        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: empty under kill switch")
        _git(self.work, "push", "origin", "main")

        gh_calls: list[list[str]] = []

        def _fake_gh(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            gh_calls.append(list(args))
            if args[:3] == ["gh", "pr", "create"]:
                return subprocess.CompletedProcess(args, 0, "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4864\n", "")
            return subprocess.CompletedProcess(args, 0, "[]", "")

        with mock.patch.dict(os.environ, {"AIMBA_SYNC_PR_COMPLIANCE": "0"}):
            res = msync.sync_main_to_active_release(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=self.work,
                active_release_branch="release/2026-12-13",
                required_checks=("PR Gate",),
                find_open_sync_pr_fn=lambda *_a, **_k: None,
                gh_run_fn=_fake_gh,
                merge_sync_pr_fn=lambda *_a, **_k: None,
            )
        self.assertEqual(res.action, "pr_created")
        create_args = next(c for c in gh_calls if c[:3] == ["gh", "pr", "create"])
        self.assertNotIn("no-issue-required", create_args)
        _git(self.work, "fetch", "origin")
        changed = _git(self.work, "diff", "--name-only", "origin/release/2026-12-13", f"origin/{res.sync_branch}").splitlines()
        self.assertEqual(changed, [])

    def test_open_sync_pr_idempotent_repair_and_busy_ci_non_interruption(self) -> None:
        import repo_profile as rp

        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: empty for repair")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")
        rel_sha = _git(self.work, "rev-parse", "origin/release/2026-12-13")

        prof = rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture")
        assert prof.sync_pr_compliance is not None
        rendered = rp.render_zero_diff_audit_files(
            prof.sync_pr_compliance,
            main_sha=main_sha,
            release_branch="release/2026-12-13",
            release_sha=rel_sha,
        )
        good_paths = [p for p, _ in rendered]
        good_body = rp.build_sync_pr_body("release/2026-12-13", main_sha, False, prof.sync_pr_compliance, good_paths)

        edit_calls: list[int] = []
        head_oid = "f" * 40
        trusted_commits = [{
            "oid": head_oid,
            "authors": [{"login": "oahcom"}],
            "messageHeadline": "chore(release-train): sync main",
            "messageBody": f"Synced-Main-SHA: {main_sha}",
        }]
        compliant_pr = {
            "number": 4865,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4865",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "commits": trusted_commits,
            "body": good_body,
            "labels": [{"name": "sync-main-to-release"}, {"name": "no-issue-required"}],
            "files": [{"path": p} for p in good_paths],
            "statusCheckRollup": [{"name": "PR Gate", "status": "IN_PROGRESS", "conclusion": ""}],
        }
        res_ok = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a, **_k: compliant_pr,
            create_or_update_pr_fn=lambda *a, **k: (edit_calls.append(1), 4865)[1],
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(res_ok.action, "pr_pending")
        self.assertEqual(edit_calls, [])

        broken_pr = {
            "number": 4866,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4866",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "commits": trusted_commits,
            "body": f"Synced-Main-SHA: {main_sha}",
            "labels": [{"name": "sync-main-to-release"}],
            "files": [],
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
        }
        repair_calls: list[list[str]] = []

        def _fake_gh_repair(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            repair_calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, "", "")

        with mock.patch.dict(os.environ, {"AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS": "1"}):
            res_rep = msync.sync_main_to_active_release(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=self.work,
                active_release_branch="release/2026-12-13",
                required_checks=("PR Gate",),
                trusted_logins=("oahcom",),
                find_open_sync_pr_fn=lambda *_a, **_k: broken_pr,
                gh_run_fn=_fake_gh_repair,
                merge_sync_pr_fn=lambda *_a, **_k: None,
            )
            self.assertEqual(res_rep.action, "pr_updated")
            self.assertEqual(len(repair_calls), 1)
            self.assertIn("--add-label", repair_calls[0])
            self.assertIn("no-issue-required", repair_calls[0])

            res_cap = msync.sync_main_to_active_release(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=self.work,
                active_release_branch="release/2026-12-13",
                required_checks=("PR Gate",),
                trusted_logins=("oahcom",),
                find_open_sync_pr_fn=lambda *_a, **_k: broken_pr,
                gh_run_fn=_fake_gh_repair,
                merge_sync_pr_fn=lambda *_a, **_k: None,
            )
            self.assertEqual(res_cap.action, "pr_checks_failed")
            self.assertEqual(len(repair_calls), 1)

    def test_phase0_structural_skip_strict_fail_closed(self) -> None:
        import release_train_integration as rti
        import repo_profile as rp

        _git(self.work, "checkout", "main")
        _git(self.work, "commit", "--allow-empty", "-m", "chore: main target")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        _git(self.work, "checkout", "release/2026-12-13")
        base_sha = _git(self.work, "rev-parse", "HEAD")
        prof = rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture")
        assert prof.sync_pr_compliance is not None
        rendered = rp.render_zero_diff_audit_files(
            prof.sync_pr_compliance,
            main_sha=main_sha,
            release_branch="release/2026-12-13",
            release_sha=base_sha,
        )
        for rel_path, content in rendered:
            p = self.work / rel_path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")
        _git(self.work, "add", "--", *[p for p, _ in rendered])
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
        for rel_path, content in rendered:
            p = self.work / rel_path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")
        smuggled = self.work / "crates" / "foo.rs"
        smuggled.parent.mkdir(parents=True, exist_ok=True)
        smuggled.write_text("pub fn smuggled() {}\n", encoding="utf-8")
        _git(self.work, "add", "--", *[p for p, _ in rendered], "crates/foo.rs")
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

        # Repo without sync_pr_compliance configured must stay 100% Fail-Closed even for 0-diff Synced-Main-SHA.
        _git(self.work, "checkout", "-B", "release/2026-12-13", base_sha)
        _git(self.work, "commit", "--allow-empty", "-m", f"chore(release-train): sync main\n\nSynced-Main-SHA: {main_sha}")
        zero_diff_sync_sha = _git(self.work, "rev-parse", "HEAD")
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

    def test_open_sync_pr_merges_when_green_and_hotfix_meta_repair_outside_lock_without_audit_pollution(self) -> None:
        import fcntl

        _git(self.work, "checkout", "main")
        (self.work / "hotfix_meta.txt").write_text("hotfix-meta\n", encoding="utf-8")
        _git(self.work, "add", "hotfix_meta.txt")
        _git(self.work, "commit", "-m", "fix: hotfix meta")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")

        head_oid = "c" * 40
        trusted_commits = [{
            "oid": head_oid,
            "authors": [{"login": "oahcom"}],
            "messageHeadline": "chore(release-train): sync main",
            "messageBody": f"Synced-Main-SHA: {main_sha}",
        }]
        green_missing_meta_pr = {
            "number": 4870,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4870",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "mergeable": "MERGEABLE",
            "commits": trusted_commits,
            "body": f"Synced-Main-SHA: {main_sha}",
            "labels": [{"name": "sync-main-to-release"}],
            "files": [{"path": "hotfix_meta.txt"}],
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        }
        merged_prs: list[int] = []
        edit_calls: list[list[str]] = []

        def _fake_gh(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            # Verify repo lock is NOT held while network PR edit runs.
            lock_path = Path(f"{self.work}.lock")
            if lock_path.exists():
                with lock_path.open("a+") as fh:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            edit_calls.append(list(args))
            return subprocess.CompletedProcess(args, 0, "", "")

        res_green = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a, **_k: green_missing_meta_pr,
            gh_run_fn=_fake_gh,
            merge_sync_pr_fn=lambda _r, pr_num, **_k: merged_prs.append(pr_num),
        )
        self.assertEqual(res_green.action, "merged")
        self.assertEqual(merged_prs, [4870])
        self.assertEqual(edit_calls, [])

        failing_hotfix_pr = {
            **green_missing_meta_pr,
            "number": 4871,
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
        }
        res_fix = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a, **_k: failing_hotfix_pr,
            gh_run_fn=_fake_gh,
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(res_fix.action, "pr_updated")
        self.assertEqual(res_fix.detail, "compliance_metadata_repaired")
        self.assertEqual(len(edit_calls), 1)
        body = edit_calls[0][edit_calls[0].index("--body") + 1]
        self.assertIn("Related issue(s): NONE", body)
        self.assertNotIn("hotfix_meta.txt", body)
        self.assertNotIn("- Audit record files:", body)
        self.assertNotIn("BILINGUAL-MANIFEST: COMPLETE", body)
        self.assertNotIn("- Pairs covered:", body)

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

    def test_pr_4870_architecture_governance_compliant_zero_diff_needs_no_repair(self) -> None:
        import repo_profile as rp

        prof = rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture")
        assert prof.sync_pr_compliance is not None
        self.assertIn(
            "- Semantic parity reviewed by: Architecture Governance",
            prof.sync_pr_compliance.zero_diff_body_required_lines,
        )
        main_sha = "a" * 40
        audit_files = [
            "14-ai-development/reports/main-sync-aaaaaaaaaaaa-to-2026-12-26.md",
            "docs/en/14-ai-development/reports/main-sync-aaaaaaaaaaaa-to-2026-12-26.md",
            "docs/zh-CN/14-ai-development/reports/main-sync-aaaaaaaaaaaa-to-2026-12-26.md",
        ]
        pr_4870_style = {
            "number": 4870,
            "labels": [{"name": "sync-main-to-release"}, {"name": "no-issue-required"}],
            "files": [{"path": p} for p in audit_files],
            "body": (
                f"Automated back-sync of `main` (`{main_sha[:12]}`) into `release/2026-12-26`.\n\n"
                "- Mode: Clean merge with zero conflicts.\n"
                "- Linear history safe: merge via `--squash` after required PR Gate checks pass.\n\n"
                f"- Audit record files: {', '.join(f'`{p}`' for p in audit_files)}\n\n"
                "BILINGUAL-MANIFEST: COMPLETE\n"
                "- Semantic parity reviewed by: Architecture Governance\n"
                f"- Pairs covered: {audit_files[0]} (en/zh-CN)\n"
                "Related issue(s): NONE\n\n"
                f"Synced-Main-SHA: {main_sha}\n"
            ),
        }
        self.assertEqual(
            rp.open_sync_pr_needs_compliance_repair(pr_4870_style, compliance=prof.sync_pr_compliance),
            (False, False),
        )

    def test_compliance_metadata_repair_preserves_conflict_mode_and_fail_closes(self) -> None:
        _git(self.work, "checkout", "main")
        (self.work / "conflict_meta.txt").write_text("hotfix\n", encoding="utf-8")
        _git(self.work, "add", "conflict_meta.txt")
        _git(self.work, "commit", "-m", "fix: hotfix for conflict mode test")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")
        head_oid = "d" * 40
        trusted_commits = [{"oid": head_oid, "authors": [{"login": "oahcom"}], "messageBody": f"Synced-Main-SHA: {main_sha}"}]

        def _run_repair_with_body(pr_num: int, orig_body: str) -> tuple[msync.MainSyncResult, str]:
            edit_calls: list[list[str]] = []
            pr = {
                "number": pr_num,
                "url": f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/{pr_num}",
                "author": {"login": "oahcom"},
                "isCrossRepository": False,
                "headRefOid": head_oid,
                "mergeable": "MERGEABLE",
                "commits": trusted_commits,
                "body": orig_body,
                "labels": [{"name": "sync-main-to-release"}],
                "files": [{"path": "conflict_meta.txt"}],
                "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
            }

            def _fake_gh(args: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                edit_calls.append(list(args))
                return subprocess.CompletedProcess(args, 0, "", "")

            res = msync.sync_main_to_active_release(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=self.work,
                active_release_branch="release/2026-12-13",
                required_checks=("PR Gate",),
                trusted_logins=("oahcom",),
                find_open_sync_pr_fn=lambda *_a, **_k: pr,
                gh_run_fn=_fake_gh,
                merge_sync_pr_fn=lambda *_a, **_k: None,
            )
            self.assertEqual(len(edit_calls), 1)
            return res, edit_calls[0][edit_calls[0].index("--body") + 1]

        # 1) Conflict back-sync PR must preserve conflict Mode line (never rewritten to Clean merge).
        res_conflict, body_conflict = _run_repair_with_body(
            4880,
            "- Mode: Resolved merge conflicts via AI conflict resolver (preserving main hotfix logic).\n"
            f"Synced-Main-SHA: {main_sha}\n",
        )
        self.assertEqual(res_conflict.action, "pr_updated")
        self.assertTrue(res_conflict.had_conflicts)
        self.assertIn("- Mode: Resolved merge conflicts via AI conflict resolver (preserving main hotfix logic).", body_conflict)
        self.assertNotIn("Clean merge with zero conflicts.", body_conflict)

        # 2) Missing Mode line fails closed to had_conflicts=True.
        res_unknown, body_unknown = _run_repair_with_body(4881, f"Synced-Main-SHA: {main_sha}\n")
        self.assertTrue(res_unknown.had_conflicts)
        self.assertIn("Resolved merge conflicts via AI conflict resolver", body_unknown)

        # 3) Explicit Clean merge line preserves had_conflicts=False.
        res_clean, body_clean = _run_repair_with_body(
            4882,
            f"- Mode: Clean merge with zero conflicts.\nSynced-Main-SHA: {main_sha}\n",
        )
        self.assertFalse(res_clean.had_conflicts)
        self.assertIn("- Mode: Clean merge with zero conflicts.", body_clean)

    def test_corrupt_compliance_repair_ledger_returns_structured_permanent_block(self) -> None:
        from scripts.ci import _release_train_turbo_helpers as turbo_helpers

        _git(self.work, "checkout", "main")
        (self.work / "ledger_corrupt.txt").write_text("hotfix\n", encoding="utf-8")
        _git(self.work, "add", "ledger_corrupt.txt")
        _git(self.work, "commit", "-m", "fix: trigger compliance ledger read")
        _git(self.work, "push", "origin", "main")
        main_sha = _git(self.work, "rev-parse", "origin/main")
        head_oid = "e" * 40
        ledger_path = Path(f"{self.work}.sync-compliance-repairs.json")
        corrupt_raw = "{corrupt-json-not-auto-reset"
        ledger_path.write_text(corrupt_raw, encoding="utf-8")

        broken_pr = {
            "number": 4890,
            "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4890",
            "author": {"login": "oahcom"},
            "isCrossRepository": False,
            "headRefOid": head_oid,
            "mergeable": "MERGEABLE",
            "commits": [{"oid": head_oid, "authors": [{"login": "oahcom"}], "messageBody": f"Synced-Main-SHA: {main_sha}"}],
            "body": f"Synced-Main-SHA: {main_sha}",
            "labels": [{"name": "sync-main-to-release"}],
            "files": [{"path": "ledger_corrupt.txt"}],
            "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}],
        }
        res = msync.sync_main_to_active_release(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=self.work,
            active_release_branch="release/2026-12-13",
            required_checks=("PR Gate",),
            trusted_logins=("oahcom",),
            find_open_sync_pr_fn=lambda *_a, **_k: broken_pr,
            merge_sync_pr_fn=lambda *_a, **_k: None,
        )
        self.assertEqual(res.action, "compliance_ledger_corrupt")
        self.assertTrue(res.blocked)
        self.assertEqual(res.wait_mode, "permanent")
        self.assertEqual(res.pr_number, 4890)
        self.assertIn("compliance repair ledger corrupt or unreadable", res.detail)
        # Must NOT swallow or auto-reset the corrupted file on disk.
        self.assertEqual(ledger_path.read_text(encoding="utf-8"), corrupt_raw)

        summary = turbo_helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-13",
            repo_dir=self.work,
            main_sync_fn=lambda **_kw: res,
            run_owner_gate=False,
            run_release_protection=False,
            allow_rollover_retarget=False,
        )
        self.assertTrue(summary["main_sync_blocked"])
        self.assertEqual(summary["main_sync_wait_mode"], "permanent")
        self.assertEqual(summary["main_sync"]["action"], "compliance_ledger_corrupt")


if __name__ == "__main__":
    unittest.main()
