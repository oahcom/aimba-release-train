"""Focused regressions for explicit release-day catch-up and midnight locks."""
from __future__ import annotations

import fcntl
import json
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


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class MidnightReleaseGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_historical_locks_use_real_cst_date_even_without_lock_file(self) -> None:
        today = datetime(2026, 12, 8, 2, tzinfo=timezone.utc)
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.return_value = [
            "release/2026-12-07",
            "release/2026-12-06",
        ]
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, checks, *, locked=False: calls.append((branch, locked))
        )
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=today, lock_file=None)
        self.assertEqual(calls, [("release/2026-12-07", True), ("release/2026-12-06", True)])
        fake.list_release_branches.assert_called_once_with()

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
                "repo": "oahcom/AiMemoryBrainArchitecture",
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
            fake.list_release_branches.return_value = [
                "release/2026-12-07",
                "release/2026-12-06",
            ]
            fake.reconcile_integration_release_protection.side_effect = (
                lambda branch, checks, *, locked=False: calls.append((branch, locked))
            )
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake),
                mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            ):
                rt.ensure_branch_locks(
                    "oahcom/AiMemoryBrainArchitecture",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=str(lock_path),
                )
            self.assertEqual(
                calls,
                [("release/2026-12-07", True), ("release/2026-12-06", True)],
            )

    def test_corrupt_phase2_checkpoint_fails_closed_without_exempting_history(self) -> None:
        base_cp = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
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
                fake.list_release_branches.return_value = ["release/2026-12-07"]
                with (
                    mock.patch.object(rt, "GitHubCLI", return_value=fake),
                    mock.patch.object(rt, "load_required_checks", return_value=("required",)),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                        rt.ensure_branch_locks(
                            "oahcom/AiMemoryBrainArchitecture",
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

    def test_malformed_release_branch_name_fails_closed(self) -> None:
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.return_value = ["release/not-a-date"]
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            with self.assertRaisesRegex(RuntimeError, "Malformed remote release branch name"):
                rt.ensure_branch_locks(
                    "oahcom/AiMemoryBrainArchitecture",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=None,
                )

    def test_malformed_or_failing_historical_branch_does_not_block_other_historical_locks(self) -> None:
        calls = []
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.return_value = [
            "release/not-a-date",
            "release/2026-12-07",
            "release/2026-12-06",
            "release/2026-12-05",
        ]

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
                    "oahcom/AiMemoryBrainArchitecture",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=None,
                )
        msg = str(ctx.exception)
        self.assertIn("Malformed remote release branch name", msg)
        self.assertIn("transient 502 on 2026-12-06", msg)
        self.assertEqual(
            calls,
            [("release/2026-12-07", True), ("release/2026-12-06", True), ("release/2026-12-05", True)],
        )

    def test_corrupt_checkpoint_still_locks_main_and_all_historical_branches_before_failing_loud(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {"repo": "oahcom/AiMemoryBrainArchitecture", "target_sha": "bad"})
            calls = []
            fake = mock.Mock()
            fake.tag_exists.return_value = False
            fake.branch_exists.return_value = False
            fake.list_release_branches.return_value = [
                "release/2026-12-07",
                "release/2026-12-06",
            ]
            fake.reconcile_integration_release_protection.side_effect = (
                lambda branch, checks, *, locked=False: calls.append((branch, locked))
            )
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake),
                mock.patch.object(rt, "load_required_checks", return_value=("required",)),
            ):
                with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                    rt.ensure_branch_locks(
                        "oahcom/AiMemoryBrainArchitecture",
                        now=datetime(2026, 12, 8, tzinfo=rt.CST),
                        lock_file=str(lock_path),
                    )
            fake.reconcile_main_protection.assert_called_once_with(("required",), locked=True)
            self.assertEqual(calls, [("release/2026-12-07", True), ("release/2026-12-06", True)])


    def test_ensure_branch_locks_refreshes_lock_metadata_upon_flock_acquire(self) -> None:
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
            fake.list_release_branches.return_value = []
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

    def test_list_release_branches_merges_paginated_matching_refs_and_handles_empty(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        paginated_payload = json.dumps([
            [
                {"ref": "refs/heads/release/2026-12-04"},
                {"ref": "refs/heads/release/2026-12-05"},
            ],
            [
                {"ref": "refs/heads/release/2026-12-05"},
                {"ref": "refs/heads/release/2026-12-06"},
            ],
        ])
        with mock.patch.object(gh, "_run_with_transient_retry", return_value=paginated_payload) as runner:
            branches = gh.list_release_branches()
        self.assertEqual(branches, ["release/2026-12-04", "release/2026-12-05", "release/2026-12-06"])
        runner.assert_called_once_with([
            "gh", "api", "--paginate", "--slurp",
            "repos/oahcom/AiMemoryBrainArchitecture/git/matching-refs/heads/release/?per_page=100",
        ])

        for empty_payload in ("[]", "[[]]"):
            with self.subTest(payload=empty_payload):
                with mock.patch.object(gh, "_run_with_transient_retry", return_value=empty_payload):
                    self.assertEqual(gh.list_release_branches(), [])

    def test_list_release_branches_accepts_single_page_flat_object_list(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        flat_payload = json.dumps([
            {"ref": "refs/heads/release/2026-12-04"},
            {"ref": "refs/heads/release/2026-12-05"},
            {"ref": "refs/heads/release/2026-12-04"},
        ])
        with mock.patch.object(gh, "_run_with_transient_retry", return_value=flat_payload):
            branches = gh.list_release_branches()
        self.assertEqual(branches, ["release/2026-12-04", "release/2026-12-05"])

    def test_list_release_branches_fails_closed_on_api_or_payload_error(self) -> None:
        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run_with_transient_retry", side_effect=RuntimeError("HTTP 502")):
            with self.assertRaisesRegex(RuntimeError, "HTTP 502"):
                gh.list_release_branches()

        bad_payloads = (
            "not-json",
            '{"message": "error"}',
            '["bad-entry"]',
            "[[1]]",
            '[{"ref": null}]',
            '[[{"ref": "refs/heads/main"}]]',
            '[[{"ref": "refs/heads/release/"}]]',
        )
        for bad_payload in bad_payloads:
            with self.subTest(payload=bad_payload):
                with mock.patch.object(gh, "_run_with_transient_retry", return_value=bad_payload):
                    with self.assertRaisesRegex(RuntimeError, "Malformed"):
                        gh.list_release_branches()

        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.side_effect = RuntimeError("gh api failed: HTTP 500")
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required",)),
        ):
            with self.assertRaisesRegex(RuntimeError, "historical release locks: gh api failed: HTTP 500"):
                rt.ensure_branch_locks(
                    "oahcom/AiMemoryBrainArchitecture",
                    now=datetime(2026, 12, 8, tzinfo=rt.CST),
                    lock_file=None,
                )

    def test_invalid_calendar_date_release_branch_fails_closed(self) -> None:
        for invalid_branch in ("release/2026-02-30", "release/2026-13-01"):
            with self.subTest(branch=invalid_branch):
                fake = mock.Mock()
                fake.tag_exists.return_value = False
                fake.branch_exists.return_value = False
                fake.list_release_branches.return_value = [invalid_branch]
                with (
                    mock.patch.object(rt, "GitHubCLI", return_value=fake),
                    mock.patch.object(rt, "load_required_checks", return_value=("required",)),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Watchdog reconciliation failed"):
                        rt.ensure_branch_locks(
                            "oahcom/AiMemoryBrainArchitecture",
                            now=datetime(2026, 12, 8, tzinfo=rt.CST),
                            lock_file=None,
                        )

    def test_ensure_branch_locks_succeeds_from_non_git_cwd_without_git_ls_remote(self) -> None:
        seen_commands = []

        def fake_retry(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None, attempts=4):
            seen_commands.append(list(args))
            if args[:2] == ["gh", "api"] and any("matching-refs/heads/release/" in a for a in args):
                return json.dumps([[{"ref": "refs/heads/release/2026-12-06"}, {"ref": "refs/heads/release/2026-12-08"}]])
            return "{}"

        orig_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as non_git_dir:
            try:
                os.chdir(non_git_dir)
                with (
                    mock.patch.object(rt, "load_required_checks", return_value=("required",)),
                    mock.patch.object(rt.GitHubCLI, "_gh_exists", return_value=False),
                    mock.patch.object(rt.GitHubCLI, "_run_with_transient_retry", new=fake_retry),
                    mock.patch.object(
                        rt.GitHubCLI,
                        "_git_remote",
                        side_effect=AssertionError("ensure_branch_locks must not invoke _git_remote"),
                    ),
                ):
                    result = rt.ensure_branch_locks(
                        "oahcom/AiMemoryBrainArchitecture",
                        now=datetime(2026, 12, 8, 10, tzinfo=rt.CST),
                        lock_file=None,
                    )
            finally:
                os.chdir(orig_cwd)
        self.assertEqual(result["status"], "reconciled")
        self.assertEqual(result["locked_branches"], ["main", "release/2026-12-06"])
        self.assertFalse(any(cmd and cmd[0] == "git" for cmd in seen_commands))
        self.assertTrue(any("matching-refs/heads/release/" in " ".join(cmd) for cmd in seen_commands))


if __name__ == "__main__":
    unittest.main()
