"""Fault-injection and fail-closed tests for Issue #37:
daily branch protection setup failure compensation.
"""
from __future__ import annotations

import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train as rt  # noqa: E402
import release_train_github as rtg  # noqa: E402
import release_train_integration as rti  # noqa: E402
import release_train_phase2 as rtp2  # noqa: E402
import release_train_status as rts  # noqa: E402


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class DailyBranchProtectionFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def _make_watchdog_gh(
        self,
        *,
        prior: str = "release/2026-12-07",
        main_sha: str = "1" * 40,
        ensure_return: bool = True,
    ) -> mock.Mock:
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.return_value = [prior]
        fake.get_branch_sha.return_value = main_sha
        fake.compare_branches.return_value = {
            "status": "identical",
            "ahead_by": 0,
            "behind_by": 0,
        }
        fake.ensure_branch.return_value = ensure_return
        return fake

    def test_protection_put_failure_locks_newly_created_branch_and_blocks_preflight(self) -> None:
        now = dt.datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        prior = "release/2026-12-07"
        main_sha = "1" * 40
        fake = self._make_watchdog_gh(prior=prior, main_sha=main_sha, ensure_return=True)

        calls: list[tuple[str, bool]] = []

        def _reconcile(br: str, _checks, *, locked: bool = False) -> None:
            calls.append((br, bool(locked)))
            if br == today and not locked:
                raise RuntimeError("HTTP 500: protection PUT failed")

        fake.reconcile_integration_release_protection.side_effect = _reconcile

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        self.assertIn("fail-closed compensation locked branch", str(ctx.exception))
        self.assertIn((today, False), calls)
        self.assertIn((today, True), calls)
        fake.delete_branch.assert_not_called()

    def test_protection_put_and_lock_failure_rolls_back_newly_created_branch(self) -> None:
        now = dt.datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        prior = "release/2026-12-07"
        main_sha = "2" * 40
        fake = self._make_watchdog_gh(prior=prior, main_sha=main_sha, ensure_return=True)

        def _reconcile(br: str, _checks, *, locked: bool = False) -> None:
            if br == today:
                raise RuntimeError(f"HTTP 503: protection PUT failed (locked={locked})")

        fake.reconcile_integration_release_protection.side_effect = _reconcile

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        self.assertIn("rolled back newly created branch", str(ctx.exception))
        fake.delete_branch.assert_called_once_with(today, expected_sha=main_sha)

    def test_preexisting_branch_is_never_deleted_when_protection_and_lock_fail(self) -> None:
        now = dt.datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        fake = self._make_watchdog_gh(ensure_return=False)

        def _reconcile(br: str, _checks, *, locked: bool = False) -> None:
            if br == today:
                raise RuntimeError(f"HTTP 502: protection PUT failed (locked={locked})")

        fake.reconcile_integration_release_protection.side_effect = _reconcile

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        self.assertIn("skipped rollback deletion", str(ctx.exception))
        fake.delete_branch.assert_not_called()

    def test_legacy_none_return_from_ensure_branch_never_deletes_on_compensation_failure(self) -> None:
        now = dt.datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        fake = self._make_watchdog_gh(ensure_return=None)

        def _reconcile(br: str, _checks, *, locked: bool = False) -> None:
            if br == today:
                raise RuntimeError(f"HTTP 502: protection PUT failed (locked={locked})")

        fake.reconcile_integration_release_protection.side_effect = _reconcile

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        self.assertIn("skipped rollback deletion", str(ctx.exception))
        fake.delete_branch.assert_not_called()

    def test_double_failure_protection_and_rollback_fails_closed(self) -> None:
        now = dt.datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        main_sha = "3" * 40
        fake = self._make_watchdog_gh(main_sha=main_sha, ensure_return=True)

        def _reconcile(br: str, _checks, *, locked: bool = False) -> None:
            if br == today:
                raise RuntimeError("HTTP 500: protection PUT failed")

        fake.reconcile_integration_release_protection.side_effect = _reconcile
        fake.delete_branch.side_effect = RuntimeError("HTTP 500: DELETE ref failed")

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        msg = str(ctx.exception)
        self.assertIn("rollback deletion failed", msg)
        self.assertIn("fail-closed", msg)
        fake.delete_branch.assert_called_once_with(today, expected_sha=main_sha)

    def test_github_cli_ensure_branch_and_delete_branch_safety(self) -> None:
        gh = rtg.GitHubCLI("oahcom/test", dry_run=False)
        sha = "a" * 40

        # Newly created -> returns True
        with (
            mock.patch.object(gh, "branch_exists", return_value=False),
            mock.patch.object(gh, "_run_with_transient_retry", return_value="{}"),
        ):
            self.assertTrue(gh.ensure_branch("release/2026-12-08", sha))

        # Already exists -> returns False
        with mock.patch.object(gh, "branch_exists", return_value=True):
            self.assertFalse(gh.ensure_branch("release/2026-12-08", sha))

        # dry_run=True -> returns False without touching API
        gh_dry = rtg.GitHubCLI("oahcom/test", dry_run=True)
        self.assertFalse(gh_dry.ensure_branch("release/2026-12-08", sha))

        # 422 Reference already exists with matching SHA -> returns False (not confirmed newly created)
        with (
            mock.patch.object(gh, "branch_exists", return_value=False),
            mock.patch.object(
                gh,
                "_run_with_transient_retry",
                side_effect=RuntimeError("HTTP 422: Reference already exists"),
            ),
            mock.patch.object(gh, "get_branch_sha", return_value=sha),
        ):
            self.assertFalse(gh.ensure_branch("release/2026-12-08", sha))

        # delete_branch refuses when live SHA moved
        with (
            mock.patch.object(gh, "get_branch_sha", return_value="b" * 40),
            mock.patch.object(gh, "_run_with_transient_retry") as run_mock,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                gh.delete_branch("release/2026-12-08", expected_sha=sha)
            self.assertIn("Refusing to delete", str(ctx.exception))
            run_mock.assert_not_called()

        # delete_branch issues DELETE when live SHA matches expected_sha
        with (
            mock.patch.object(gh, "get_branch_sha", return_value=sha),
            mock.patch.object(gh, "_run_with_transient_retry", return_value="") as run_mock,
        ):
            gh.delete_branch("release/2026-12-08", expected_sha=sha)
            run_mock.assert_called_once()
            self.assertIn("DELETE", run_mock.call_args[0][0])

        # delete_branch is idempotent on 404
        with (
            mock.patch.object(gh, "get_branch_sha", return_value=sha),
            mock.patch.object(
                gh,
                "_run_with_transient_retry",
                side_effect=RuntimeError("HTTP 404: Not Found"),
            ),
        ):
            gh.delete_branch("release/2026-12-08", expected_sha=sha)

        # delete_branch is idempotent when pre-check get_branch_sha raises 404
        with (
            mock.patch.object(
                gh,
                "get_branch_sha",
                side_effect=RuntimeError("HTTP 404: Not Found"),
            ),
            mock.patch.object(gh, "_run_with_transient_retry") as run_mock,
        ):
            self.assertIsNone(gh.delete_branch("release/2026-12-08", expected_sha=sha))
            run_mock.assert_not_called()

    def test_legacy_placeholder_assignments_removed_without_breaking_callers(self) -> None:
        p2_src = Path(rtp2.__file__).read_text(encoding="utf-8")
        st_src = Path(rts.__file__).read_text(encoding="utf-8")
        ig_src = Path(rti.__file__).read_text(encoding="utf-8")
        self.assertNotIn("_ = retarget_open_prs", p2_src)
        self.assertNotIn("_ = promoted_today", st_src)
        self.assertNotIn("_ = promoted_today", ig_src)

        # Callers passing legacy keyword arguments continue to work cleanly.
        self.assertFalse(
            rti.should_keep_release_branch_locked(
                "release/2026-12-08",
                today_branch="release/2026-12-08",
                next_branch="release/2026-12-09",
                promoted_today=True,
            )
        )


if __name__ == "__main__":
    unittest.main()
