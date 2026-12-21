from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _release_train_batch_floor import (
    BATCH_FLOOR_BLOCKER_KIND,
    REASON_BATCH_FULL_30,
    REASON_EXHAUSTED_WITH_BLOCKERS,
    REASON_FLOOR_DISABLED,
    REASON_PRIORITY_HOTFIX,
    REASON_TAIL_DRAIN,
    REASON_UNDERFILLED_WAITING,
    count_net_effective_commits,
    evaluate_batch_floor,
    resolve_min_commits,
    resolve_tail_drain_seconds,
)
from _release_train_turbo_helpers import STALL_BREAKER_EXEMPT_BLOCKERS, classify_retry_outcome_impl


def _prs(count: int, *, labels: tuple[str, ...] = ()) -> list[dict]:
    return [{"number": i + 1, "labels": list(labels)} for i in range(count)]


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
    def test_net_effective_excludes_skips(self) -> None:
        integrated = [{"number": 1}, {"number": 2, "tree_equivalent_skip": True}]
        surviving = [{"number": 3, "zero_diff": True}, {"number": 4, "empty_commit": True}, {"number": 5}]
        self.assertEqual(count_net_effective_commits(integrated, surviving), 2)
        self.assertEqual(count_net_effective_commits(_prs(10), _prs(5), net_replayed_count=7), 7)

    def test_full_batch_30_promotes(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(18), surviving_prs=_prs(12),
            remaining_eligible_prs=_prs(3),
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_BATCH_FULL_30)
        self.assertEqual(d.net_effective_commits, 30)

    def test_underfilled_with_queued_prs_defers(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(5), skipped_open_prs=[{"number": 99, "reason": "checks pending"}],
            open_pr_count_on_today_branch=1,
        )
        self.assertFalse(d.allow_promotion)
        self.assertEqual(d.reason, REASON_UNDERFILLED_WAITING)
        self.assertEqual(d.blocker_kind, BATCH_FLOOR_BLOCKER_KIND)
        self.assertGreaterEqual(d.retry_after_seconds or 0, 1)

    def test_priority_hotfix_bypasses_floor(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(1, labels=("Priority:P0-Hotfix",)),
            remaining_eligible_prs=_prs(5),
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_PRIORITY_HOTFIX)

    def test_tail_drain_when_zero_open_prs(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(4), open_pr_count_on_today_branch=0,
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_TAIL_DRAIN)

    def test_exhausted_with_blockers_allows_and_reports_diagnostics(self) -> None:
        d = evaluate_batch_floor(
            effective_max_commits=30, effective_min_commits=30,
            integrated_prs=_prs(6), skipped_open_prs=[{"number": 101, "reason": "no label"}],
            open_pr_count_on_today_branch=1,
            cap_deferred=False, has_unscanned_commits=False,
            blocked_commits=[{"sha": "a" * 40}], ejected_commits=[{"number": 4023}],
        )
        self.assertTrue(d.allow_promotion)
        self.assertEqual(d.reason, REASON_EXHAUSTED_WITH_BLOCKERS)
        self.assertEqual(d.blocker_summary["blocked_count"], 1)
        self.assertEqual(d.blocker_summary["ejected_count"], 1)

    def test_turbo_stall_breaker_exempt_and_retry_classification(self) -> None:
        self.assertIn(BATCH_FLOOR_BLOCKER_KIND, STALL_BREAKER_EXEMPT_BLOCKERS)
        rc, wait, bk = classify_retry_outcome_impl(
            status="waiting_for_batch_fill", promoted=False,
            blocking_reason=REASON_UNDERFILLED_WAITING, wait_seconds=45,
        )
        self.assertEqual((rc, wait, bk), ("blocked_transient", 45, BATCH_FLOOR_BLOCKER_KIND))

    def test_floor_disabled_and_empty_pass_through(self) -> None:
        d1 = evaluate_batch_floor(effective_max_commits=30, effective_min_commits=0, integrated_prs=_prs(1), remaining_eligible_prs=_prs(5))
        d2 = evaluate_batch_floor(effective_max_commits=30, effective_min_commits=30, integrated_prs=[], surviving_prs=[])
        self.assertTrue(d1.allow_promotion and d1.reason == REASON_FLOOR_DISABLED)
        self.assertTrue(d2.allow_promotion and d2.reason == REASON_FLOOR_DISABLED)


if __name__ == "__main__":
    unittest.main()
