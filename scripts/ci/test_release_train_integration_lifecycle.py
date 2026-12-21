"""Unit tests for release integration watchdog and lock lifecycle (#2802)."""
from __future__ import annotations

from datetime import datetime, timezone
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts.ci import release_train as rt


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class IntegrationWatchdogTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_watchdog_keeps_main_locked_but_today_and_next_writable_before_promotion(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = True
        fake.list_release_branches.return_value = []
        fake.reconcile_main_protection.side_effect = lambda checks, locked=True: calls.append(("main", locked))
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, locked=False: calls.append((branch, locked))
        )
        with mock.patch.object(rt, "GitHubCLI", return_value=fake), \
             mock.patch.object(rt, "load_required_checks", return_value=("required",)):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now)
        self.assertEqual(calls, [("main", True), (today, False), (nxt, False)])
        self.assertEqual(result["locked_branches"], ["main"])

    def test_watchdog_archives_today_only_when_daily_tag_exists(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = True
        fake.branch_exists.return_value = True
        fake.list_release_branches.return_value = []
        fake.reconcile_main_protection.return_value = None
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, locked=False: calls.append((branch, locked))
        )
        with mock.patch.object(rt, "GitHubCLI", return_value=fake), \
             mock.patch.object(rt, "load_required_checks", return_value=("required",)):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now)
        self.assertEqual(calls, [(today, False), (nxt, False)])
        self.assertEqual(result["locked_branches"], ["main"])


class ReleaseTrainLockLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_dry_run_scans_existing_today_branch_without_freezing_it(self) -> None:
        today, nxt = "release/2026-12-05", "release/2026-12-06"
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "session.sqlite3"
            db.touch()
            gh = mock.Mock()
            gh.branch_exists.return_value = True
            gh.list_ready_prs.return_value = []

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.05"),
                mock.patch.object(rt, "GitHubCLI", return_value=gh),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=True,
                    lock_file=str(Path(td) / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertEqual(result["mode"], "dry_run")
            gh.branch_exists.assert_called_once_with(today)
            gh.list_ready_prs.assert_called_once_with(today_branch=today)
            gh.reconcile_integration_release_protection.assert_not_called()

    def test_noop_rerun_keeps_already_released_today_branch_locked(self) -> None:
        today, nxt = "release/2026-12-05", "release/2026-12-06"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            work.mkdir()

            def git(cwd: Path, *args: str) -> str:
                proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
                if proc.returncode:
                    raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
                return proc.stdout.strip()

            git(root, "init", "--bare", str(bare))
            git(work, "init", "-b", "main")
            git(work, "config", "user.name", "Test")
            git(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n")
            git(work, "add", ".")
            git(work, "commit", "-m", "base")
            git(work, "remote", "add", "origin", str(bare))
            git(work, "push", "origin", "main")
            git(work, "branch", today)
            git(work, "push", "origin", today)

            db = root / "session.sqlite3"
            db.touch()
            protection_calls = []

            def record_protection(branch, _checks, *, locked=False):
                protection_calls.append((branch, locked))

            real_run = rt.GitHubCLI._run

            def local_remote_run(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
                rewritten = [str(bare) if str(arg).startswith("https://github.com/") else arg for arg in args]
                return real_run(
                    self_gh, rewritten, input_text=input_text, cwd=cwd, env=env,
                    timeout=timeout,
                )

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.05"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={}),
                mock.patch.object(rt.GitHubCLI, "_run", new=local_remote_run),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
                mock.patch.object(rt.GitHubCLI, "ensure_branch", return_value=None) as ensure_branch_mock,
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertNotIn((today, True), protection_calls)
            self.assertIn((today, False), protection_calls)
            self.assertNotIn((nxt, False), protection_calls)
            ensure_branch_mock.assert_not_called()

    def test_watchdog_syncs_unlocked_branch_and_reports_divergence_without_force_push(self) -> None:
        now = datetime(2026, 12, 5, 12, tzinfo=timezone.utc)
        today, nxt = rt.daily_release_branches(now)
        stderr = io.StringIO()

        class FakeGitHub:
            def __init__(self, _repo, dry_run=False):
                self.dry_run = dry_run
                self.fast_forward_calls = []
                self.comparisons = []

            def tag_exists(self, _tag):
                return False

            def list_release_branches(self):
                return []

            def branch_exists(self, _branch):
                return True

            def reconcile_main_protection(self, _checks, locked=True):
                pass

            def reconcile_integration_release_protection(self, _branch, _checks, locked=False):
                pass

            def get_branch_sha(self, branch):
                self.target_branches = getattr(self, "target_branches", [])
                self.target_branches.append(branch)
                return "main-target-sha"

            def compare_branches(self, base, head):
                self.comparisons.append((base, head))
                if base == today:
                    return {
                        "status": "ahead", "ahead_by": 1, "behind_by": 0,
                        "commits": [{"sha": "different-paginated-sha"}],
                    }
                return {"status": "diverged", "ahead_by": 2, "behind_by": 13}

            def fast_forward_branch(self, branch, sha):
                self.fast_forward_calls.append((branch, sha))

        fake = FakeGitHub("oahcom/AiMemoryBrainArchitecture")
        with (
            mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            mock.patch.object(rt.sys, "stderr", stderr),
        ):
            result = rt.ensure_branch_locks(
                "oahcom/AiMemoryBrainArchitecture", now=now,
            )

        self.assertEqual(fake.fast_forward_calls, [(today, "main-target-sha")])
        self.assertIn((today, "main-target-sha"), fake.comparisons)
        self.assertIn((nxt, "main-target-sha"), fake.comparisons)
        self.assertEqual(fake.target_branches, ["main", "main"])
        self.assertIn("diverged from main", stderr.getvalue())
        self.assertIn("(ahead_by=13, behind_by=2)", stderr.getvalue())
        self.assertNotIn("(ahead_by=2, behind_by=13)", stderr.getvalue())
        diverged = next(
            item for item in result["branch_sync"]
            if item.get("status") == "diverged_warning"
        )
        self.assertIn("(ahead_by=13, behind_by=2)", diverged["warning"])
        self.assertIn("no force-push attempted", stderr.getvalue())
        self.assertTrue(
            any(item.get("status") == "diverged_warning" for item in result["branch_sync"])
        )


if __name__ == "__main__":
    unittest.main()
