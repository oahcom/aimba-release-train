"""Regression tests for prefix_truncated vs has_isolated_commits split and BLOCKED_EXIT_CODE=2."""
from __future__ import annotations

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train as rt
import release_train_phase2 as rtp2
import release_train_selection_replay as rtsr


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class PrefixTruncatedVsIsolatedTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_slice_preserves_batch_state_schema_and_isolation_preserves_prefix_truncated(self) -> None:
        gh = mock.MagicMock()
        gh._run.return_value = "2"
        state_full: dict = {}
        commits, pb, cut = rtsr._slice_and_verify_batch_prefix(
            gh, "/tmp", "0" * 40, ["a" * 40, "b" * 40], set(),
            effective_max=10, bridge_expanded=False,
            get_subject=lambda s: "fix (#1)", get_pr_meta=lambda n: {},
            resolve_pr_num=lambda s: 1, is_bridge=lambda s: False,
            batch_state=state_full,
        )
        self.assertEqual(len(commits), 2)
        self.assertFalse(pb)
        self.assertIsNone(cut)
        self.assertEqual(
            state_full,
            {"partial_batch": False, "total_pending_commits": 2, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )

        verified = [{"pr_meta": {"number": 101}, "commit": {"sha": "a" * 40}}]
        unverified = [{"pr_meta": {"number": 102}, "commit": {"sha": "b" * 40}, "reason": "bad evidence"}]
        ejected: list = []
        with mock.patch(
            "release_train_common.isolate_unverified_with_atomic_bundles",
            return_value=(verified, unverified),
        ):
            kept, iso, pb_after = rtsr._resolve_unverified_isolation(
                verified, unverified, isolate_unverified=True,
                get_pr_meta=lambda n: {}, ejected=ejected,
                partial_batch=False, batch_state=state_full,
            )
        self.assertEqual(len(kept), 1)
        self.assertEqual(len(iso), 1)
        self.assertTrue(pb_after)
        self.assertFalse(state_full["prefix_truncated"])
        self.assertTrue(state_full["has_isolated_commits"])
        self.assertTrue(state_full["partial_batch"])

    def test_isolation_after_prefix_truncation_keeps_prefix_truncated_true(self) -> None:
        state_trunc = {"partial_batch": True, "total_pending_commits": 5, "selected_commits": 2}
        verified = [{"pr_meta": {"number": 101}, "commit": {"sha": "a" * 40}}]
        unverified = [{"pr_meta": {"number": 102}, "commit": {"sha": "b" * 40}, "reason": "bad evidence"}]
        with mock.patch(
            "release_train_common.isolate_unverified_with_atomic_bundles",
            return_value=(verified, unverified),
        ):
            rtsr._resolve_unverified_isolation(
                verified, unverified, isolate_unverified=True,
                get_pr_meta=lambda n: {}, ejected=[],
                partial_batch=True, batch_state=state_trunc,
            )
        self.assertTrue(state_trunc["prefix_truncated"])
        self.assertTrue(state_trunc["has_isolated_commits"])
        self.assertTrue(state_trunc["partial_batch"])

    def _run_with_batch_state(self, fake_state: dict) -> tuple[list, bool]:
        captured_eligible: list = []
        captured_partial: list[bool] = []
        cand = rt.CandidatePR(
            number=901, title="open pr", head_sha="c" * 40, created_at="2026-12-11T00:00:00Z",
            is_draft=False, labels=["ready-for-release"], checks={}, comments=[],
            base_branch="release/2026-12-11",
        )
        main_sha = "1" * 40
        integ_sha = "2" * 40

        def fake_audit(*args, **kwargs):
            kwargs["batch_state"].update(fake_state)
            return integ_sha, []

        def fake_staging(gh, tmpdir, eligible, *args, **kwargs):
            captured_eligible.extend(eligible)
            return integ_sha, list(eligible)

        def fake_promote(*args, **kwargs):
            captured_partial.append(bool(kwargs.get("partial_batch")))
            return integ_sha, [901], None, [], [], "A", None, False

        with tempfile.TemporaryDirectory() as td:
            lock_file = str(Path(td) / "train.lock")
            status_file = str(Path(td) / "status.json")
            dummy_db = Path(td) / "dummy.sqlite3"
            dummy_db.write_bytes(b"")
            gh = mock.MagicMock()
            gh.repo = "oahcom/AiMemoryBrainArchitecture"
            gh.dry_run = False
            gh.get_branch_sha.return_value = main_sha
            gh.list_open_prs.return_value = [cand]
            gh.get_check_runs.return_value = []
            gh._run.return_value = main_sha
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=gh),
                mock.patch.object(rt, "load_required_checks", return_value=["GOV-DOC-001 structural checks"]),
                mock.patch.object(
                    rt, "resolve_target_release_branch",
                    return_value=rtp2.BranchSelection(
                        target_date=date(2026, 12, 11),
                        today_branch="release/2026-12-11",
                        next_branch="release/2026-12-12",
                        today_branch_exists=True,
                        selection_status="today_branch",
                    ),
                ),
                mock.patch.object(rt, "audit_and_replay_integration_branch", side_effect=fake_audit),
                mock.patch.object(rt, "select_eligible_prs", return_value=([cand], [])),
                mock.patch.object(rt, "run_staging_integration_batches", side_effect=fake_staging),
                mock.patch.object(rt, "run_decoupled_promotion_with_owner_gate", side_effect=fake_promote),
                mock.patch.object(rt, "stage_promotion_and_rotation", return_value=mock.MagicMock(promoted=False, release_tag=None)),
                mock.patch.object(rt, "run_git_clone_with_retry", return_value=None),
            ):
                rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=lock_file,
                    status_file=status_file,
                    require_review_evidence=True,
                    session_db=str(dummy_db),
                )
        return captured_eligible, captured_partial[-1]

    def test_isolated_commits_do_not_starve_open_prs_while_preserving_partial_batch(self) -> None:
        eligible, partial = self._run_with_batch_state(
            {"prefix_truncated": False, "has_isolated_commits": True, "partial_batch": True}
        )
        self.assertEqual([c.number for c in eligible], [901])
        self.assertTrue(partial)

    def test_prefix_truncated_still_defers_open_prs(self) -> None:
        eligible, partial = self._run_with_batch_state(
            {"prefix_truncated": True, "has_isolated_commits": False, "partial_batch": True}
        )
        self.assertEqual(eligible, [])
        self.assertTrue(partial)

    def test_legacy_partial_batch_without_prefix_truncated_defers_open_prs(self) -> None:
        eligible, partial = self._run_with_batch_state({"partial_batch": True})
        self.assertEqual(eligible, [])
        self.assertTrue(partial)


class BlockedExitCodeTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_main_distinguishes_blocked_exit_2_from_failed_exit_1_and_success_0(self) -> None:
        cases = [
            ({"status": "blocked", "blocked": True}, False, rt.BLOCKED_EXIT_CODE),
            ({"status": "failed", "blocked": False}, False, 1),
            ({"status": "promoted", "blocked": False}, False, 0),
            ({"status": "blocked", "blocked": True}, True, 0),
        ]
        for summary, dry_run, expected_rc in cases:
            buf = io.StringIO()
            argv = ["--dry-run"] if dry_run else []
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_release_train", return_value=summary),
                redirect_stdout(buf),
            ):
                rc = rt.main(argv)
            self.assertEqual(rc, expected_rc, f"summary={summary} dry_run={dry_run}")


if __name__ == "__main__":
    unittest.main()
