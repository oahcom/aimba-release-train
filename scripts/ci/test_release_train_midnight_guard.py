"""Focused regressions for explicit release-day catch-up and midnight locks."""
from __future__ import annotations

import fcntl
import os
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock

import sys
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
import scripts.ci.release_train as rt  # noqa: E402


class MidnightReleaseGuardTests(unittest.TestCase):
    def test_historical_locks_use_real_cst_date_even_without_lock_file(self) -> None:
        today = datetime(2026, 12, 8, 2, tzinfo=timezone.utc)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake._git_remote.return_value = (
            "a" * 40 + "\trefs/heads/release/2026-12-07\n"
            + "b" * 40 + "\trefs/heads/release/2026-12-06\n"
        )
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, *, locked=False: calls.append((branch, locked))
        )
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            rt.ensure_branch_locks("oahcom/aimba-release-train", now=today, lock_file=None)
        self.assertEqual(calls, [("release/2026-12-07", True), ("release/2026-12-06", True)])
        fake._git_remote.assert_called_once_with(
            ["ls-remote", "--heads", "https://github.com/oahcom/aimba-release-train.git", "refs/heads/release/*"]
        )

    def test_busy_flock_skips_watchdog_before_remote_reconciliation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            fd = rt._open_lock_file(lock_path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(rt, "GitHubCLI") as github:
                    result = rt.ensure_branch_locks("oahcom/aimba-release-train", lock_file=str(lock_path))
                self.assertEqual(result["status"], "skipped_train_active")
                github.assert_not_called()
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def test_phase2_checkpoint_branch_is_exempt_but_other_history_is_locked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {
                "repo": "oahcom/aimba-release-train",
                "target_sha": "c" * 40,
                "main_before": "d" * 40,
                "today_branch": "release/2026-12-07",
                "next_branch": "release/2026-12-08",
                "tag_base": "v2026.12.07",
            })
            calls = []
            fake = mock.Mock()
            fake.tag_exists.return_value = False
            fake.branch_exists.return_value = False
            fake._git_remote.return_value = "".join(
                f"{sha * 40}\trefs/heads/{branch}\n"
                for sha, branch in (("a", "release/2026-12-07"), ("b", "release/2026-12-06"))
            )
            fake.reconcile_integration_release_protection.side_effect = (
                lambda branch, checks, *, locked=False: calls.append((branch, locked))
            )
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake),
                mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            ):
                rt.ensure_branch_locks(
                    "oahcom/aimba-release-train",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=str(lock_path),
                )
            self.assertEqual(calls, [("release/2026-12-06", True)])

    def test_corrupt_phase2_checkpoint_fails_closed_without_exempting_history(self) -> None:
        base_cp = {
            "repo": "oahcom/aimba-release-train",
            "target_sha": "c" * 40,
            "main_before": "d" * 40,
            "today_branch": "release/2026-12-07",
            "next_branch": "release/2026-12-08",
            "tag_base": "v2026.12.07",
        }
        bad_cases = {
            "invalid-sha": {**base_cp, "target_sha": "not-a-sha"},
            "missing-main-before": {k: v for k, v in base_cp.items() if k != "main_before"},
            "wrong-repo": {**base_cp, "repo": "oahcom/other-repo"},
            "invalid-calendar-date": {**base_cp, "today_branch": "release/2026-02-30"},
            "missing-tag-base": {k: v for k, v in base_cp.items() if k != "tag_base"},
            "invalid-tag-base-date": {**base_cp, "tag_base": "v2026.02.30"},
            "mismatched-tag-base": {**base_cp, "tag_base": "v2026.12.06"},
            "mismatched-next-branch": {**base_cp, "next_branch": "release/2026-12-09"},
        }
        for name, payload in bad_cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                lock_path = Path(td) / "train.lock"
                rt._write_tx_checkpoint(lock_path, payload)
                fake = mock.Mock()
                fake.tag_exists.return_value = False
                fake.branch_exists.return_value = False
                fake._git_remote.return_value = "a" * 40 + "\trefs/heads/release/2026-12-07\n"
                with (
                    mock.patch.object(rt, "GitHubCLI", return_value=fake),
                    mock.patch.object(rt, "load_required_checks", return_value=("required",)),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                        rt.ensure_branch_locks(
                            "oahcom/aimba-release-train",
                            now=datetime(2026, 12, 8, tzinfo=rt.CST),
                            lock_file=str(lock_path),
                        )
                fake.reconcile_main_protection.assert_called_once_with(("required",), locked=True)
                fake.reconcile_integration_release_protection.assert_called_once_with(
                    "release/2026-12-07", ("required",), locked=True
                )

    def test_ensure_locks_cli_ignores_explicit_yesterday_release_date(self) -> None:
        with mock.patch.object(rt, "ensure_branch_locks", return_value={"status": "ok"}) as ensure:
            self.assertEqual(rt.main([
                "--ensure-locks", "--release-date", "2026-12-07",
                "--lock-file", "/tmp/ignored-release-date.lock",
            ]), 0)
        ensure.assert_called_once_with(
            "oahcom/AiMemoryBrainArchitecture", lock_file="/tmp/ignored-release-date.lock"
        )

    def test_release_train_cli_passes_explicit_target_date(self) -> None:
        with (
            mock.patch.object(rt, "check_github_rate_limit_budget"),
            mock.patch.object(rt, "GitHubCLI"),
            mock.patch.object(rt, "run_release_train", return_value={}) as run,
        ):
            self.assertEqual(rt.main([
                "--release-date", "2026-12-07", "--allow-missing-review-evidence",
            ]), 0)
        self.assertEqual(run.call_args.kwargs["release_date"], date(2026, 12, 7))

    def test_future_release_date_fails_before_lock_or_github_access(self) -> None:
        with (
            mock.patch.object(rt, "_open_lock_file") as open_lock,
            mock.patch.object(rt, "GitHubCLI") as github,
        ):
            with self.assertRaisesRegex(ValueError, "cannot be in the future"):
                rt.run_release_train("oahcom/aimba-release-train", release_date=date(9999, 12, 31))
        open_lock.assert_not_called()
        github.assert_not_called()

    def test_cli_rejects_non_calendar_date_formats(self) -> None:
        for value in ("20261207", "2026-W50-1", "2026-02-30"):
            with self.subTest(value=value), self.assertRaises(SystemExit):
                rt.main(["--release-date", value])

    def test_unpromoted_yesterday_must_remain_locked_after_midnight(self) -> None:
        target = date(2026, 12, 7)
        self.assertFalse(rt._may_unlock_unpromoted_release(
            target, datetime(2026, 12, 8, 0, 1, tzinfo=rt.CST)
        ))
        self.assertTrue(rt._may_unlock_unpromoted_release(
            target, datetime(2026, 12, 7, 23, 59, tzinfo=rt.CST)
        ))

    def test_malformed_nonempty_ls_remote_row_fails_closed(self) -> None:
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake._git_remote.return_value = "not-a-valid-ref-row\n"
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            with self.assertRaisesRegex(RuntimeError, "Malformed ls-remote"):
                rt.ensure_branch_locks(
                    "oahcom/aimba-release-train",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=None,
                )


    def test_malformed_or_failing_historical_branch_does_not_block_other_historical_locks(self) -> None:
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake._git_remote.return_value = (
            "not-a-valid-ref-row\n"
            + "a" * 40 + "\trefs/heads/release/2026-12-07\n"
            + "b" * 40 + "\trefs/heads/release/2026-12-06\n"
            + "c" * 40 + "\trefs/heads/release/2026-12-05\n"
        )

        def _reconcile(branch, checks, *, locked=False):
            calls.append((branch, locked))
            if branch == "release/2026-12-06":
                raise RuntimeError("transient 502 on 2026-12-06")

        fake.reconcile_integration_release_protection.side_effect = _reconcile
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                rt.ensure_branch_locks(
                    "oahcom/aimba-release-train",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=None,
                )
        msg = str(ctx.exception)
        self.assertIn("Malformed ls-remote", msg)
        self.assertIn("transient 502 on 2026-12-06", msg)
        self.assertEqual(
            calls,
            [("release/2026-12-07", True), ("release/2026-12-06", True), ("release/2026-12-05", True)],
        )

    def test_corrupt_checkpoint_still_locks_main_and_all_historical_branches_before_failing_loud(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {"repo": "oahcom/aimba-release-train", "target_sha": "bad"})
            calls = []
            fake = mock.Mock()
            fake.tag_exists.return_value = False
            fake.branch_exists.return_value = False
            fake._git_remote.return_value = (
                "a" * 40 + "\trefs/heads/release/2026-12-07\n"
                + "b" * 40 + "\trefs/heads/release/2026-12-06\n"
            )
            fake.reconcile_integration_release_protection.side_effect = (
                lambda branch, checks, *, locked=False: calls.append((branch, locked))
            )
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake),
                mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            ):
                with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                    rt.ensure_branch_locks(
                        "oahcom/aimba-release-train",
                        now=datetime(2026, 12, 8, tzinfo=rt.CST),
                        lock_file=str(lock_path),
                    )
            fake.reconcile_main_protection.assert_called_once_with(("required",), locked=True)
            self.assertEqual(calls, [("release/2026-12-07", True), ("release/2026-12-06", True)])


    def test_ensure_branch_locks_refreshes_lock_metadata_upon_flock_acquire(self) -> None:
        import json
        import time

        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            lock_path.write_text(
                json.dumps({"pid": 999999, "acquired_at": time.time() - 7200}),
                encoding="utf-8",
            )
            observed_age = []
            fake = mock.Mock()
            fake.tag_exists.return_value = False
            fake.branch_exists.return_value = False
            fake._git_remote.return_value = ""
            fake.reconcile_main_protection.side_effect = lambda *_a, **_kw: observed_age.append(
                rt._read_lock_hold_age(lock_path)
            )
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake),
                mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            ):
                rt.ensure_branch_locks(
                    "oahcom/aimba-release-train",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=str(lock_path),
                )
            self.assertEqual(len(observed_age), 1)
            self.assertLess(observed_age[0], 60.0)


if __name__ == "__main__":
    unittest.main()
