from __future__ import annotations

import io
import os
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _release_train_batch_floor import (
    BATCH_FLOOR_BLOCKER_KIND,
    READY_FOR_RELEASE_LABEL,
    REASON_BATCH_FULL_30,
    REASON_EMPTY_BATCH,
    REASON_EXHAUSTED_WITH_BLOCKERS,
    REASON_FLOOR_DISABLED,
    REASON_PRIORITY_HOTFIX,
    REASON_TAIL_DRAIN,
    REASON_UNDERFILLED_WAITING,
    batch_floor_result_fields,
    classify_run_with_batch_floor,
    count_net_effective_commits,
    deferred_promotion_stub,
    evaluate_batch_floor,
    evaluate_run_batch_floor,
    resolve_min_commits,
    resolve_tail_drain_seconds,
)
from _release_train_turbo_helpers import (
    STALL_BREAKER_BOUNDED_THRESHOLDS,
    STALL_BREAKER_EXEMPT_BLOCKERS,
    resolve_stall_breaker_threshold,
    SameStateStallBreaker,
    classify_retry_outcome_impl,
)


def _prs(count: int, *, start: int = 1, labels: tuple[str, ...] = ()) -> list[dict]:
    return [{"number": start + i, "labels": list(labels)} for i in range(count)]


class _FakeGH:
    def __init__(self, output: str = "1700000000", exc: Exception | None = None) -> None:
        self.output = output
        self.exc = exc

    def _run(self, cmd: list[str], cwd: str | None = None) -> str:
        if self.exc is not None:
            raise self.exc
        return self.output


class TestBatchFloorResolvers(unittest.TestCase):
    def test_defaults_to_max_commits_when_gt_1(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_MIN_COMMITS_PER_BATCH", None)
            self.assertEqual(resolve_min_commits(30), 30)
            self.assertEqual(resolve_min_commits(2), 2)
            self.assertEqual(resolve_min_commits(1), 0)
            self.assertEqual(resolve_min_commits(0), 0)

    def test_explicit_and_env_overrides_and_clamping(self) -> None:
        self.assertEqual(resolve_min_commits(30, min_commits=0), 0)
        self.assertEqual(resolve_min_commits(30, env_value="0"), 0)
        self.assertEqual(resolve_min_commits(10, min_commits=30), 10)
        with self.assertRaises(ValueError):
            resolve_min_commits(30, min_commits=-1)
        with self.assertRaises(ValueError):
            resolve_min_commits(30, env_value="abc")

    def test_tail_drain_seconds(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_BATCH_TAIL_DRAIN_SECONDS", None)
            self.assertEqual(resolve_tail_drain_seconds(), 300)
            self.assertEqual(resolve_tail_drain_seconds(env_value="120"), 120)
            self.assertEqual(resolve_tail_drain_seconds(60, env_value="120"), 60)


class TestBatchFloorEvaluation(unittest.TestCase):
    def test_net_effective_excludes_skips_and_deduplicates_by_default(self) -> None:
        integrated = [{"number": 1}, {"number": 2, "tree_equivalent_skip": True}, {"number": 5}]
        surviving = [
            {"number": 3, "zero_diff": True},
            {"number": 4, "empty_commit": True},
            SimpleNamespace(number=5),  # overlaps integrated PR #5 across dict/object forms
            {"number": 6},
        ]
        self.assertEqual(count_net_effective_commits(integrated, surviving), 3)
        self.assertEqual(count_net_effective_commits(integrated, surviving, deduplicate=False), 4)
        self.assertEqual(count_net_effective_commits(_prs(10), _prs(5, start=100), net_replayed_count=7), 7)

    def test_full_batch_30_promotes(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(18, start=1), surviving_prs=_prs(12, start=101),
            remaining_eligible_prs=_prs(3, start=201),
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_BATCH_FULL_30)
        self.assertEqual(d.net_effective_commits, 30)

    def test_underfilled_with_queued_ready_prs_defers(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(5),
            pending_check_prs=[{"number": 99, "reason": "pr head checks not all green: CI", "labels": [READY_FOR_RELEASE_LABEL]}],
            open_pr_count_on_today_branch=1,
        )
        self.assertFalse(d.allow_promotion)
        self.assertEqual(d.reason, REASON_UNDERFILLED_WAITING)
        self.assertEqual(d.blocker_kind, BATCH_FLOOR_BLOCKER_KIND)
        self.assertGreaterEqual(d.retry_after_seconds or 0, 1)

    def test_priority_hotfix_only_checks_batch_members_not_candidates(self) -> None:
        d_candidate_only = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(2, start=1),
            candidate_prs=_prs(1, start=99, labels=("Priority:P0-Hotfix",)),
            remaining_eligible_prs=_prs(1, start=99),
            open_pr_count_on_today_branch=1,
        )
        self.assertFalse(d_candidate_only.allow_promotion)
        self.assertEqual(d_candidate_only.reason, REASON_UNDERFILLED_WAITING)

        d_integrated = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(1, labels=("Priority:P0-Hotfix",)),
            remaining_eligible_prs=_prs(5, start=50),
        )
        self.assertTrue(d_integrated.allow_promotion)
        self.assertEqual(d_integrated.reason, REASON_PRIORITY_HOTFIX)

    def test_tail_drain_requires_both_zero_open_prs_and_quiet_window(self) -> None:
        # Zero open PRs but quiet_elapsed < tail_drain_seconds -> MUST defer (no premature drain)
        d_fresh = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
            latest_commit_timestamp=1000, now_epoch=1010, tail_drain_seconds=300,
        )
        self.assertFalse(d_fresh.allow_promotion)
        self.assertEqual(d_fresh.reason, REASON_UNDERFILLED_WAITING)

        # Zero open PRs + quiet_elapsed is None (git log failed) -> MUST fail-closed
        d_none = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
            latest_commit_timestamp=None,
        )
        self.assertFalse(d_none.allow_promotion)
        self.assertEqual(d_none.reason, REASON_UNDERFILLED_WAITING)

        # Zero open PRs + quiet_elapsed >= tail_drain_seconds -> tail_drain
        d_quiet = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
            latest_commit_timestamp=1000, now_epoch=1305, tail_drain_seconds=300,
        )
        self.assertTrue(d_quiet.allow_promotion)
        self.assertEqual(d_quiet.reason, REASON_TAIL_DRAIN)

        # Even with quiet_elapsed >= tail_drain_seconds, prefix_truncated or cap_deferred MUST block tail_drain
        d_trunc = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
            latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300,
            has_unscanned_commits=True,
        )
        self.assertFalse(d_trunc.allow_promotion)
        d_cap = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
            latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300,
            cap_deferred=True,
        )
        self.assertFalse(d_cap.allow_promotion)

    def test_exhausted_with_blockers_allows_and_reports_diagnostics(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(6), skipped_open_prs=[{"number": 101, "reason": "missing review evidence"}],
            open_pr_count_on_today_branch=1,
            cap_deferred=False, has_unscanned_commits=False,
            blocked_commits=[{"sha": "a" * 40}], ejected_commits=[{"number": 4023}],
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_EXHAUSTED_WITH_BLOCKERS)
        self.assertEqual(d.blocker_summary["blocked_count"], 1)
        self.assertEqual(d.blocker_summary["ejected_count"], 1)

    def test_floor_disabled_and_empty_batch_distinct_reasons(self) -> None:
        d1 = evaluate_batch_floor(effective_max_commits=30, effective_min_commits=0, integrated_prs=_prs(1), remaining_eligible_prs=_prs(5, start=50))
        d2 = evaluate_batch_floor(effective_max_commits=30, effective_min_commits=30, integrated_prs=[], surviving_prs=[])
        self.assertTrue(d1.allow_promotion and d1.reason == REASON_FLOOR_DISABLED)
        self.assertTrue(d2.allow_promotion and d2.reason == REASON_EMPTY_BATCH)


class TestRunBatchFloorWiring(unittest.TestCase):
    def test_non_ready_skipped_prs_do_not_starve_tail_drain(self) -> None:
        skipped = [
            (10, "draft"),
            (11, "disallowed base branch: 'main' (expected release/2026-12-21)"),
            (12, "blocked by label: do-not-merge"),
            (13, "missing label ready-for-release"),
        ]
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            dec = evaluate_run_batch_floor(
                _FakeGH("1700000000"), "/tmp", "release/2026-12-21", True,
                effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300,
                integrated_prs=_prs(4), surviving_prs=[], eligible=[],
                skipped=skipped, prefix_truncated=False, batch_state={}, ejected=[],
            )
        self.assertTrue(dec.allow_promotion)
        self.assertEqual(dec.reason, REASON_TAIL_DRAIN)

    def test_unknown_skip_reason_does_not_forge_ready_label_or_block_exhausted_bypass(self) -> None:
        skipped = [
            (20, "missing AIMBA_REVIEW_EVIDENCE"),
            (21, "missing linked issue"),
        ]
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            dec = evaluate_run_batch_floor(
                _FakeGH("1700000000"), "/tmp", "release/2026-12-21", True,
                effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300,
                integrated_prs=_prs(4), surviving_prs=[], eligible=[],
                skipped=skipped, prefix_truncated=False,
                batch_state={"deferred_issue_bundle_commits": [{"sha": "b" * 40}]},
                ejected=[],
            )
        self.assertTrue(dec.allow_promotion)
        self.assertEqual(dec.reason, REASON_EXHAUSTED_WITH_BLOCKERS)
        self.assertEqual(dec.blocker_summary.get("blocked_count"), 1)

    def test_pending_head_checks_pr_defers_underfilled_batch(self) -> None:
        skipped = [(30, "pr head checks not all green: Fast-Track Unit Tests (pending)")]
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            dec = evaluate_run_batch_floor(
                _FakeGH("1700000000"), "/tmp", "release/2026-12-21", True,
                effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300,
                integrated_prs=_prs(4), surviving_prs=[], eligible=[],
                skipped=skipped, prefix_truncated=False, batch_state={}, ejected=[],
            )
        self.assertFalse(dec.allow_promotion)
        self.assertEqual(dec.reason, REASON_UNDERFILLED_WAITING)

    def test_git_log_failure_logs_warning_and_does_not_swallow_silently(self) -> None:
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            dec = evaluate_run_batch_floor(
                _FakeGH(exc=RuntimeError("git log boom")), "/tmp", "release/2026-12-21", True,
                effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300,
                integrated_prs=_prs(4), surviving_prs=[],
                eligible=[{"number": 50}], skipped=[],
                prefix_truncated=False, batch_state={}, ejected=[],
            )
        self.assertFalse(dec.allow_promotion)
        self.assertIn("event=batch_floor_git_log_failed", stderr_buf.getvalue())

    def test_rem_elig_dedups_by_identifier_and_respects_ejected_and_batch_state_truncation(self) -> None:
        eligible = [{"number": 1}, {"number": 2}, {"number": 3}]
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            dec = evaluate_run_batch_floor(
                _FakeGH("1700000000"), "/tmp", "release/2026-12-21", True,
                effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300,
                integrated_prs=[SimpleNamespace(number=1)],
                surviving_prs=[SimpleNamespace(number=2)],
                eligible=eligible, skipped=[],
                prefix_truncated=False,
                batch_state={"prefix_truncated": True, "deferred_issue_bundle_commits": [{"sha": "c" * 40}]},
                ejected=[SimpleNamespace(number=3)],
            )
        self.assertFalse(dec.allow_promotion)
        self.assertEqual(dec.reason, REASON_UNDERFILLED_WAITING)

    def test_classify_run_and_stub_contract(self) -> None:
        dec = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(3),
            pending_check_prs=[{"number": 77, "reason": "pr head checks not all green: CI", "labels": [READY_FOR_RELEASE_LABEL]}],
            open_pr_count_on_today_branch=1,
        )
        stub = deferred_promotion_stub()
        self.assertFalse(stub.promoted)
        self.assertIsNone(stub.release_tag)
        self.assertEqual(stub.issue_close_summary, {})
        rs, blk, br, wait = classify_run_with_batch_floor(
            dec, SimpleNamespace(), promoted=False, main_sha="a", last_good_sha="b", approval_decision=None, ejected=[],
        )
        self.assertEqual((rs, blk, br), ("waiting_for_batch_fill", True, REASON_UNDERFILLED_WAITING))
        self.assertGreaterEqual(wait or 0, 1)
        fields = batch_floor_result_fields(dec)
        self.assertEqual(fields["batch_admission_reason"], REASON_UNDERFILLED_WAITING)
        self.assertEqual(fields["net_effective_commits"], 3)

    def test_turbo_stall_breaker_bounded_not_unconditionally_exempt(self) -> None:
        self.assertNotIn(BATCH_FLOOR_BLOCKER_KIND, STALL_BREAKER_EXEMPT_BLOCKERS)
        cap = STALL_BREAKER_BOUNDED_THRESHOLDS[BATCH_FLOOR_BLOCKER_KIND]
        self.assertGreaterEqual(cap, 5)
        rc, wait, bk = classify_retry_outcome_impl(
            status="waiting_for_batch_fill", promoted=False,
            blocking_reason=REASON_UNDERFILLED_WAITING, wait_seconds=45,
        )
        self.assertEqual((rc, wait, bk), ("blocked_transient", 45, BATCH_FLOOR_BLOCKER_KIND))

        breaker = SameStateStallBreaker(threshold=2)
        for _ in range(cap - 1):
            self.assertFalse(breaker.record("fp-batch-floor", threshold_override=cap))
        self.assertTrue(breaker.record("fp-batch-floor", threshold_override=cap))
        with mock.patch.dict(os.environ, {"AIMBA_BATCH_TAIL_DRAIN_SECONDS": "1800"}, clear=False):
            dyn_cap = resolve_stall_breaker_threshold(BATCH_FLOOR_BLOCKER_KIND, poll_seconds=60)
            self.assertGreaterEqual(dyn_cap or 0, 33)


if __name__ == "__main__":
    unittest.main()
