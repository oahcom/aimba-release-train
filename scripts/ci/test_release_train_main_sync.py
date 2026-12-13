#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train_main_sync.py and phase2 squash-trailer alignment."""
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

from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import release_train_git_utils as git_utils
from scripts.ci import release_train_main_sync as msync
from scripts.ci import release_train_phase2 as phase2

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
        env = {k: v for k, v in subprocess.os.environ.items() if k != "PYTHONPATH"}
        code = (
            "import sys; sys.path.insert(0, 'scripts/ci'); "
            "import release_train_phase2 as p2; "
            "from release_train_git_utils import has_synced_main_trailer; "
            "from release_train_main_sync import _default_verify_commit_trusted; "
            "from release_train_pr_owner_gate import resolve_trusted_logins; "
            "assert callable(has_synced_main_trailer) and callable(_default_verify_commit_trusted) and bool(resolve_trusted_logins())"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=_REPO_ROOT, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")

    def test_turbo_direct_script_imports_and_pre_cycle_hooks_without_pythonpath(self) -> None:
        # Direct script invocation outside repo root with NO PYTHONPATH must never raise ModuleNotFoundError.
        env = {k: v for k, v in subprocess.os.environ.items() if k != "PYTHONPATH"}
        turbo_script = Path(_REPO_ROOT) / "scripts" / "ci" / "release_train_turbo.py"
        ci_dir = str(turbo_script.parent)
        with tempfile.TemporaryDirectory() as td:
            help_proc = subprocess.run(
                [sys.executable, str(turbo_script), "--help"],
                cwd=td, env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(help_proc.returncode, 0, msg=f"stderr={help_proc.stderr}")

            clone_dest = Path(td) / "managed-sync-repo"
            code = (
                f"import sys; sys.path.insert(0, {ci_dir!r}); "
                "import _release_train_turbo_helpers as th; "
                "import release_train_turbo as rt; "
                "import release_train_main_sync as ms; "
                "import release_train_pr_owner_gate as og; "
                f"dest = th.ensure_managed_target_repo('oahcom/AiMemoryBrainArchitecture', target_dir={str(clone_dest)!r}, remote_url={str(self.bare)!r}); "
                "assert (dest / '.git').exists(); "
                "ms.sync_main_to_active_release = lambda **kw: ms.MainSyncResult('in_sync', kw['active_release_branch'], 'sync/main-to-release-2026-12-13'); "
                "og.scan_release_prs_for_owner_gate = lambda **kw: []; "
                "summary = th.run_pre_cycle_governance_hooks(repo='oahcom/AiMemoryBrainArchitecture', cst_date='2026-12-13', repo_dir=dest); "
                "assert summary['main_sync'] == {'action': 'in_sync', 'pr_number': None}, summary; "
                "assert summary['owner_gate'] == [], summary; "
                "assert summary['main_sync_blocked'] is False, summary\n"
                "from pathlib import Path\n"
                f"ci_root = Path({ci_dir!r}).resolve()\n"
                "by_file = {}\n"
                "for m in list(sys.modules.values()):\n"
                "    f = getattr(m, '__file__', None)\n"
                "    if not f: continue\n"
                "    p = Path(f).resolve()\n"
                "    if p.parent == ci_root and p.suffix == '.py':\n"
                "        by_file.setdefault(str(p), set()).add(id(m))\n"
                "dups = {k: len(v) for k, v in by_file.items() if len(v) != 1}\n"
                "assert by_file and not dups, f'dual-loaded scripts/ci modules: {dups}'\n"
            )
            proc = subprocess.run([sys.executable, "-c", code], cwd=td, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")


    def test_flat_snapshot_dir_without_scripts_ci_parent_imports_and_runs(self) -> None:
        # Copies scripts/ci/*.py (non-test) into a flat temp directory with NO scripts/ci/ parent
        # hierarchy and verifies direct script execution + transitive imports with NO PYTHONPATH.
        env = {k: v for k, v in subprocess.os.environ.items() if k != "PYTHONPATH"}
        src_ci_dir = Path(_REPO_ROOT) / "scripts" / "ci"
        with tempfile.TemporaryDirectory() as td:
            flat_dir = Path(td) / "flat-snapshot"
            flat_dir.mkdir(parents=True, exist_ok=True)
            for py_file in src_ci_dir.glob("*.py"):
                if py_file.name.startswith("test_"):
                    continue
                shutil.copy2(py_file, flat_dir / py_file.name)

            help_proc = subprocess.run(
                [sys.executable, str(flat_dir / "release_train_turbo.py"), "--help"],
                cwd=td, env=env, capture_output=True, text=True, check=False,
            )
            self.assertEqual(help_proc.returncode, 0, msg=f"stderr={help_proc.stderr}")

            clone_dest = Path(td) / "managed-sync-repo"
            code = (
                f"import sys; sys.path.insert(0, {str(flat_dir)!r}); "
                "import _release_train_turbo_helpers as th; "
                "import release_train_turbo as rt; "
                "import release_train_main_sync as ms; "
                "import release_train_pr_owner_gate as og; "
                "import pr_preflight_cli as ppc; "
                "import release_train_check_runs as cr; "
                "import chatgpt_eval_dispatch as ced; "
                "assert callable(ppc.main) and callable(cr.parse_check_runs) and callable(ced.main); "
                f"dest = th.ensure_managed_target_repo('oahcom/AiMemoryBrainArchitecture', target_dir={str(clone_dest)!r}, remote_url={str(self.bare)!r}); "
                "assert (dest / '.git').exists(); "
                "ms.sync_main_to_active_release = lambda **kw: ms.MainSyncResult('in_sync', kw['active_release_branch'], 'sync/main-to-release-2026-12-13'); "
                "og.scan_release_prs_for_owner_gate = lambda **kw: []; "
                "summary = th.run_pre_cycle_governance_hooks(repo='oahcom/AiMemoryBrainArchitecture', cst_date='2026-12-13', repo_dir=dest); "
                "assert summary['main_sync'] == {'action': 'in_sync', 'pr_number': None}, summary; "
                "assert summary['owner_gate'] == [], summary; "
                "assert summary['main_sync_blocked'] is False, summary"
            )
            proc = subprocess.run([sys.executable, "-c", code], cwd=td, env=env, capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")


if __name__ == "__main__":
    unittest.main()
