#!/usr/bin/env python3
"""Regression tests for Issue #56: fail-closed non-zero exit & blocked status on audit/ownership blocks."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_train as rt
import release_train_status as rts
from release_train_integration import IntegrationAuditBlockedError
from release_train_integration_evidence import UnsupportedGitVersionError


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, text=True, capture_output=True
    ).stdout.strip()


def _init_repo_with_integrated_commit(root: Path, *, today: str, subject: str) -> tuple[Path, str, str]:
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", "-b", "main", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "test")
    _git(work, "config", "user.email", "test@local")
    (work / "README.md").write_text("base\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "init")
    _git(work, "push", "origin", "main")
    main_sha = _git(work, "rev-parse", "HEAD")

    _git(work, "checkout", "-b", today)
    (work / "feature.txt").write_text("change\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", subject)
    _git(work, "push", "origin", today)
    commit_sha = _git(work, "rev-parse", "HEAD")
    return bare, main_sha, commit_sha


def _local_remote_run(bare: Path):
    real_run = rt.GitHubCLI._run

    def _runner(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
        rewritten = [
            str(bare) if str(arg).startswith("https://github.com/") else arg
            for arg in args
        ]
        return real_run(self_gh, rewritten, input_text=input_text, cwd=cwd, env=env, timeout=timeout)

    return _runner


class ReleaseTrainAuditBlockedStatusTests(unittest.TestCase):
    def test_is_non_success_state_recognizes_blocked_and_failed(self) -> None:
        self.assertTrue(rts.is_non_success_state("blocked"))
        self.assertTrue(rts.is_non_success_state("BLOCKED"))
        self.assertTrue(rts.is_non_success_state("failed"))
        self.assertFalse(rts.is_non_success_state("promoted"))
        self.assertFalse(rts.is_non_success_state("idle"))
        self.assertFalse(rts.is_non_success_state(""))

    def test_cli_unresolved_pr_association_exits_nonzero_and_writes_blocked_status(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _main_sha, commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="chore: unassociated direct commit"
            )
            db = root / "session.sqlite3"
            db.touch()
            lock_file = root / "train.lock"
            status_file = root / "status.json"

            buf = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "list_open_prs_for_diagnostics", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", return_value=None),
                mock.patch.object(rt, "resolve_pr_number_by_commit_sha", return_value=None),
                redirect_stdout(buf),
            ):
                rc = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_file),
                    "--status-file", str(status_file),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "blocked")
            self.assertTrue(payload["blocked"])
            self.assertFalse(payload["promoted"])
            self.assertIn(commit_sha[:9], payload["blocking_reason"])
            self.assertEqual(len(payload["unverified_commits"]), 1)
            self.assertEqual(payload["unverified_commits"][0]["commit_sha"], commit_sha)
            self.assertIsNone(payload["unverified_commits"][0]["pr_number"])

            saved = rts.read_train_status(status_file)
            self.assertIsNotNone(saved)
            self.assertEqual(saved["state"], "blocked")
            self.assertEqual(saved["phase"], "blocked")
            self.assertTrue(rts.is_non_success_state(saved["state"]))
            self.assertIn(commit_sha[:9], saved["error"])

    def test_cli_missing_review_evidence_exits_nonzero_with_pr_and_commit_diagnostics(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _main_sha, commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="feat: missing evidence (#3051)"
            )
            db = root / "session.sqlite3"
            db.touch()
            lock_file = root / "train.lock"
            status_file = root / "status.json"

            pr_meta = {
                "number": 3051,
                "title": "feat: missing evidence",
                "state": "MERGED",
                "mergedAt": "2026-12-09T06:50:00Z",
                "baseRefName": today,
                "headRefOid": commit_sha,
                "mergeCommit": {"oid": commit_sha},
                "comments": [],
                "labels": [],
                "statusCheckRollup": [],
            }

            buf = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "list_open_prs_for_diagnostics", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "get_pr_metadata_for_integration_audit", return_value=pr_meta),
                redirect_stdout(buf),
            ):
                rc = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_file),
                    "--status-file", str(status_file),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "blocked")
            self.assertTrue(payload["blocked"])
            self.assertFalse(payload["promoted"])
            self.assertEqual(payload["unverified_commits"][0]["pr_number"], 3051)
            self.assertEqual(payload["unverified_commits"][0]["commit_sha"], commit_sha)
            self.assertIn("missing valid AIMBA_REVIEW_EVIDENCE", payload["unverified_commits"][0]["reason"])
            self.assertIn("#3051", payload["blocking_reason"])

            saved = rts.read_train_status(status_file)
            self.assertEqual(saved["state"], "blocked")
            self.assertEqual(saved["phase"], "blocked")

    def test_cli_audit_exception_in_metadata_fetch_blocks_fail_closed(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _main_sha, commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="fix: broken api (#3052)"
            )
            db = root / "session.sqlite3"
            db.touch()
            lock_file = root / "train.lock"
            status_file = root / "status.json"

            buf = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "list_open_prs_for_diagnostics", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", return_value=None),
                mock.patch.object(
                    rt.GitHubCLI,
                    "get_pr_metadata_for_integration_audit",
                    side_effect=RuntimeError("gh 502 bad gateway"),
                ),
                redirect_stdout(buf),
            ):
                rc = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_file),
                    "--status-file", str(status_file),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "blocked")
            self.assertIn("audit error: gh 502 bad gateway", payload["blocking_reason"])
            self.assertEqual(payload["unverified_commits"][0]["commit_sha"], commit_sha)
            saved = rts.read_train_status(status_file)
            self.assertEqual(saved["state"], "blocked")

    def test_uncaught_fatal_audit_exception_marks_failed_and_propagates(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _main_sha, _commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="fix: git version check (#3053)"
            )
            db = root / "session.sqlite3"
            db.touch()
            lock_file = root / "train.lock"
            status_file = root / "status.json"

            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", return_value=None),
                mock.patch.object(
                    rt,
                    "audit_integrated_commits",
                    side_effect=UnsupportedGitVersionError("git < 2.40"),
                ),
            ):
                with self.assertRaises(UnsupportedGitVersionError):
                    rt.main([
                        "--repo", "oahcom/AiMemoryBrainArchitecture",
                        "--lock-file", str(lock_file),
                        "--status-file", str(status_file),
                        "--session-db", str(db),
                    ])

            saved = rts.read_train_status(status_file)
            self.assertEqual(saved["state"], "failed")
            self.assertTrue(rts.is_non_success_state(saved["state"]))

    def test_cli_owner_gate_denial_marks_blocked_and_exits_nonzero(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, main_sha, commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="feat: owner denied (#3054)"
            )
            db = root / "session.sqlite3"
            db.touch()
            lock_file = root / "train.lock"
            status_file = root / "status.json"

            denied = SimpleNamespace(approved=False, reason="Missing Owner B approval")
            buf = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt, "run_staging_integration_batches", return_value=(commit_sha, [])),
                mock.patch.object(
                    rt,
                    "run_decoupled_promotion_with_owner_gate",
                    return_value=(commit_sha, [], denied, [], ["B"], "A", None, False),
                ),
                redirect_stdout(buf),
            ):
                rc = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_file),
                    "--status-file", str(status_file),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc, 1)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["status"], "blocked")
            self.assertTrue(payload["blocked"])
            self.assertFalse(payload["promoted"])
            self.assertIn("Missing Owner B approval", payload["blocking_reason"])
            self.assertEqual(payload["main_after"], main_sha)

            saved = rts.read_train_status(status_file)
            self.assertEqual(saved["state"], "blocked")
            self.assertEqual(saved["phase"], "blocked")
            self.assertIn("Missing Owner B approval", saved["error"])

    def test_cli_positive_promoted_and_idle_still_exit_zero(self) -> None:
        today, nxt = "release/2026-12-09", "release/2026-12-10"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, main_sha, commit_sha = _init_repo_with_integrated_commit(
                root, today=today, subject="feat: ok (#3055)"
            )
            db = root / "session.sqlite3"
            db.touch()

            # Case A: genuine idle (no changes, no ejections, no denied approval)
            lock_idle = root / "idle.lock"
            status_idle = root / "idle-status.json"
            buf_idle = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt, "run_staging_integration_batches", return_value=(main_sha, [])),
                mock.patch.object(
                    rt,
                    "run_decoupled_promotion_with_owner_gate",
                    return_value=(main_sha, [], None, [], [], "A", None, False),
                ),
                redirect_stdout(buf_idle),
            ):
                rc_idle = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_idle),
                    "--status-file", str(status_idle),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc_idle, 0)
            idle_payload = json.loads(buf_idle.getvalue())
            self.assertEqual(idle_payload["status"], "idle")
            self.assertFalse(idle_payload["blocked"])
            self.assertEqual(rts.read_train_status(status_idle)["state"], "idle")

            # Case B: promoted success
            lock_ok = root / "ok.lock"
            status_ok = root / "ok-status.json"
            approved = SimpleNamespace(approved=True, reason="all owners approved")
            buf_ok = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.09"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_k: (True, "ok")),
                mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_release_branches", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 1}),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt, "run_staging_integration_batches", return_value=(commit_sha, [])),
                mock.patch.object(
                    rt,
                    "run_decoupled_promotion_with_owner_gate",
                    return_value=(commit_sha, [3055], approved, [], ["B"], "A", "v2026.12.09", True),
                ),
                redirect_stdout(buf_ok),
            ):
                rc_ok = rt.main([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--lock-file", str(lock_ok),
                    "--status-file", str(status_ok),
                    "--session-db", str(db),
                ])

            self.assertEqual(rc_ok, 0)
            ok_payload = json.loads(buf_ok.getvalue())
            self.assertEqual(ok_payload["status"], "promoted")
            self.assertFalse(ok_payload["blocked"])
            self.assertTrue(ok_payload["promoted"])
            self.assertEqual(rts.read_train_status(status_ok)["state"], "promoted")


if __name__ == "__main__":
    unittest.main()
