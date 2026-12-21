from __future__ import annotations

import io
import os
import sys
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _release_train_batch_floor import (
    BATCH_FLOOR_BLOCKER_KIND, READY_FOR_RELEASE_LABEL, REASON_BATCH_CAPACITY_PACKED,
    REASON_BATCH_FULL_30, REASON_EMPTY_BATCH, REASON_EXHAUSTED_WITH_BLOCKERS,
    REASON_FLOOR_DISABLED, REASON_PRIORITY_HOTFIX, REASON_TAIL_DRAIN,
    REASON_UNDERFILLED_WAITING, _classify_skipped_prs, _latest_timestamp,
    _parse_epoch_seconds, _resolve_quiet_elapsed, batch_floor_result_fields,
    classify_run_with_batch_floor, count_net_effective_commits, deferred_promotion_stub,
    evaluate_batch_floor, evaluate_run_batch_floor, resolve_min_commits, resolve_tail_drain_seconds,
)
from _release_train_turbo_helpers import (
    STALL_BREAKER_BOUNDED_THRESHOLDS, STALL_BREAKER_EXEMPT_BLOCKERS,
    SameStateStallBreaker, classify_retry_outcome_impl, resolve_stall_breaker_threshold,
)


def _prs(count: int, *, start: int = 1, labels: tuple[str, ...] = ()) -> list[dict]:
    return [{"number": start + i, "labels": list(labels)} for i in range(count)]


class _FakeGH:
    def __init__(self, output: str = "1700000000", exc: Exception | None = None) -> None:
        self.output, self.exc = output, exc

    def _run(self, cmd: list[str], cwd: str | None = None) -> str:
        if self.exc is not None:
            raise self.exc
        return self.output


def _eval(**overrides):
    return evaluate_batch_floor(**{**dict(effective_max_commits=30, effective_min_commits=30), **overrides})


def _eval_run(gh_output: str = "1700000000", *, exc: Exception | None = None, **overrides):
    kw = dict(effective_max_commits=30, effective_min_commits=30, tail_drain_seconds=300, integrated_prs=_prs(4), surviving_prs=[], eligible=[], skipped=[], prefix_truncated=False, batch_state={}, ejected=[])
    return evaluate_run_batch_floor(_FakeGH(gh_output, exc), "/tmp", "release/2026-12-21", True, **{**kw, **overrides})


class TestBatchFloorResolvers(unittest.TestCase):
    def test_resolvers_defaults_overrides_and_validation(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_MIN_COMMITS_PER_BATCH", None)
            os.environ.pop("AIMBA_BATCH_TAIL_DRAIN_SECONDS", None)
            for max_c, exp in ((30, 30), (2, 2), (1, 0), (0, 0)):
                with self.subTest(max_c=max_c):
                    self.assertEqual(resolve_min_commits(max_c), exp)
            self.assertEqual(resolve_tail_drain_seconds(), 300)
        self.assertEqual((resolve_min_commits(30, min_commits=0), resolve_min_commits(30, env_value="0"), resolve_min_commits(10, min_commits=30)), (0, 0, 10))
        self.assertEqual((resolve_tail_drain_seconds(env_value="120"), resolve_tail_drain_seconds(60, env_value="120")), (120, 60))
        for bad in (dict(min_commits=-1), dict(env_value="abc")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve_min_commits(30, **bad)


class TestBatchFloorEvaluation(unittest.TestCase):
    def test_net_effective_excludes_skips_and_deduplicates(self) -> None:
        integrated = [{"number": 1}, {"number": 2, "tree_equivalent_skip": True}, {"number": 5}]
        surviving = [{"number": 3, "zero_diff": True}, {"number": 4, "empty_commit": True}, SimpleNamespace(number=5), {"number": 6}]
        self.assertEqual(count_net_effective_commits(integrated, surviving), 3)
        self.assertEqual(count_net_effective_commits(integrated, surviving, deduplicate=False), 4)

    def test_basic_promotion_and_deferral_reasons(self) -> None:
        cases = [
            ("full_30", dict(integrated_prs=_prs(18, start=1), surviving_prs=_prs(12, start=101), remaining_eligible_prs=_prs(3, start=201)), True, REASON_BATCH_FULL_30, 30),
            ("disabled", dict(effective_min_commits=0, integrated_prs=_prs(1), remaining_eligible_prs=_prs(5, start=50)), True, REASON_FLOOR_DISABLED, 1),
            ("empty", dict(integrated_prs=[], surviving_prs=[]), True, REASON_EMPTY_BATCH, 0),
            ("hotfix_member", dict(integrated_prs=_prs(1, labels=("Priority:P0-Hotfix",)), remaining_eligible_prs=_prs(5, start=50)), True, REASON_PRIORITY_HOTFIX, 1),
            ("hotfix_non_member", dict(integrated_prs=_prs(2, start=1), remaining_eligible_prs=_prs(1, start=99, labels=("Priority:P0-Hotfix",)), open_pr_count_on_today_branch=1), False, REASON_UNDERFILLED_WAITING, 2),
        ]
        for name, kw, allow, reason, net in cases:
            with self.subTest(case=name):
                d = _eval(**kw)
                self.assertEqual((d.allow_promotion, d.reason, d.net_effective_commits), (allow, reason, net))
        d_pending = _eval(integrated_prs=_prs(5), pending_check_prs=[{"number": 99, "reason": "pr head checks not all green: CI", "labels": [READY_FOR_RELEASE_LABEL]}], open_pr_count_on_today_branch=1)
        self.assertFalse(d_pending.allow_promotion)
        self.assertEqual((d_pending.reason, d_pending.blocker_kind), (REASON_UNDERFILLED_WAITING, BATCH_FLOOR_BLOCKER_KIND))
        self.assertGreaterEqual(d_pending.retry_after_seconds or 0, 1)

    def test_tail_drain_cap_deferred_and_fail_closed_matrix(self) -> None:
        cases = [
            ("fresh_defers", dict(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=1000, now_epoch=1010, tail_drain_seconds=300), False, REASON_UNDERFILLED_WAITING),
            ("none_ts_fails_closed", dict(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=None), False, REASON_UNDERFILLED_WAITING),
            ("quiet_promotes", dict(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=1000, now_epoch=1305, tail_drain_seconds=300), True, REASON_TAIL_DRAIN),
            ("truncated_blocks", dict(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300, has_unscanned_commits=True), False, REASON_UNDERFILLED_WAITING),
            ("open_none_fails_closed", dict(integrated_prs=_prs(4), open_pr_count_on_today_branch=None, latest_commit_timestamp=1000, now_epoch=2000, tail_drain_seconds=300), False, REASON_UNDERFILLED_WAITING),
            ("cap_deferred_packed", dict(integrated_prs=_prs(28), open_pr_count_on_today_branch=0, latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300, cap_deferred=True), True, REASON_BATCH_CAPACITY_PACKED),
            ("cap_deferred_beats_unscanned_and_open", dict(integrated_prs=_prs(28), remaining_eligible_prs=_prs(2, start=100), open_pr_count_on_today_branch=2, has_unscanned_commits=True, cap_deferred=True), True, REASON_BATCH_CAPACITY_PACKED),
        ]
        for name, kw, allow, reason in cases:
            with self.subTest(case=name):
                d = _eval(**kw)
                self.assertEqual((d.allow_promotion, d.reason), (allow, reason))

    def test_future_timestamp_non_finite_and_epoch_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stderr(buf):
            d = _eval(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=2000, now_epoch=1000, tail_drain_seconds=0)
        self.assertEqual((d.allow_promotion, d.reason), (False, REASON_UNDERFILLED_WAITING))
        self.assertIn("event=batch_floor_future_commit_timestamp", buf.getvalue())
        for bad in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(bad=bad):
                self.assertIsNone(_parse_epoch_seconds(bad))
        self.assertEqual(_resolve_quiet_elapsed(surviving_prs=[{"number": 1, "commit_timestamp": 1000}], latest_commit_timestamp=None, latest_surviving_timestamp=0.0, now_epoch=10), 10.0)

    def test_exhausted_with_blockers_and_surviving_timestamps(self) -> None:
        d = _eval(integrated_prs=_prs(6), skipped_open_prs=[{"number": 101, "reason": "missing review evidence"}], open_pr_count_on_today_branch=0, blocked_commits=[{"sha": "a" * 40}], ejected_commits=[{"number": 4023}])
        self.assertEqual((d.allow_promotion, d.reason, d.blocker_summary["blocked_count"], d.blocker_summary["ejected_count"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 1, 1))
        self.assertEqual(d.to_dict()["batch_admission_reason"], REASON_EXHAUSTED_WITH_BLOCKERS)
        surv = [{"number": 99, "commit_timestamp": 1000}]
        cases = [
            ("wait", dict(surviving_prs=surv, now_epoch=1010), False, REASON_UNDERFILLED_WAITING, 10.0),
            ("tail_drain", dict(surviving_prs=surv, now_epoch=1305), True, REASON_TAIL_DRAIN, 305.0),
            ("exhausted", dict(surviving_prs=surv, now_epoch=1305, blocked_commits=[{"sha": "a" * 40}]), True, REASON_EXHAUSTED_WITH_BLOCKERS, 305.0),
            ("bare_dict_fails_closed", dict(surviving_prs=[{"number": 99}], now_epoch=2000), False, REASON_UNDERFILLED_WAITING, 0.0),
        ]
        for name, extra, allow, reason, quiet in cases:
            with self.subTest(case=name):
                res = _eval(integrated_prs=_prs(4), open_pr_count_on_today_branch=0, latest_commit_timestamp=900, tail_drain_seconds=300, **extra)
                self.assertEqual((res.allow_promotion, res.reason, res.quiet_elapsed_seconds), (allow, reason, quiet))


class TestRunBatchFloorAndTurbo(unittest.TestCase):
    def test_skip_classification_real_prefixes_and_unknown_no_forged_label(self) -> None:
        skipped = [
            (101, "missing_linked_issue: PR body must reference an issue"),
            (102, "schema v2 required for review evidence"),
            (103, "totally unrecognized gate failure"),
        ]
        buf = io.StringIO()
        with redirect_stderr(buf):
            pending, blocked = _classify_skipped_prs(skipped)
        self.assertEqual([x["number"] for x in blocked], [101, 102])
        self.assertEqual(pending, [{"number": 103, "reason": "totally unrecognized gate failure"}])
        self.assertNotIn("labels", pending[0])
        self.assertIn("event=batch_floor_unknown_skip_reason", buf.getvalue())

        dec_blk = _eval_run(skipped=skipped[:2])
        self.assertEqual((dec_blk.allow_promotion, dec_blk.reason, dec_blk.blocker_summary["skipped_blocked_count"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 2))
        dec_unk = _eval_run(skipped=[(101, "transient github api timeout")], batch_state={"deferred_issue_bundle_commits": [{"sha": "d" * 40}]})
        self.assertEqual((dec_unk.allow_promotion, dec_unk.reason), (False, REASON_UNDERFILLED_WAITING))

    def test_deferred_attested_commits_and_selected_commits_ignored(self) -> None:
        dec = _eval_run(skipped=[(201, "missing_linked_issue: missing")], batch_state={"deferred_attested_commits": [{"sha": "f" * 40}]})
        self.assertEqual((dec.allow_promotion, dec.reason, dec.blocker_summary["blocked_count"], dec.blocker_summary["skipped_blocked_count"], dec.blocker_summary["skipped_blocked_sample"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 1, 1, ["pr:201"]))
        now = int(time.time())
        dec_wait = _eval_run(str(now - 10), integrated_prs=_prs(1), surviving_prs=[{"number": 50, "commit_timestamp": now - 10}], batch_state={"selected_commits": 29})
        self.assertEqual((dec_wait.allow_promotion, dec_wait.reason, dec_wait.net_effective_commits), (False, REASON_UNDERFILLED_WAITING, 2))

    def test_surviving_git_log_failure_logs_and_falls_back(self) -> None:
        buf = io.StringIO()
        with redirect_stderr(buf):
            ts = _latest_timestamp([{"number": 7, "head_sha": "deadbeef1234567890", "commit_timestamp": 1234}], _FakeGH(exc=RuntimeError("surv git boom")), "/tmp")
        self.assertEqual(ts, 1234.0)
        self.assertIn("event=batch_floor_surviving_git_log_failed", buf.getvalue())
        self.assertIn("sha=deadbeef1234", buf.getvalue())

    def test_turbo_retry_and_stall_breaker_contract(self) -> None:
        self.assertNotIn(BATCH_FLOOR_BLOCKER_KIND, STALL_BREAKER_EXEMPT_BLOCKERS)
        self.assertIn(BATCH_FLOOR_BLOCKER_KIND, STALL_BREAKER_BOUNDED_THRESHOLDS)
        with mock.patch.dict(os.environ, {"AIMBA_BATCH_TAIL_DRAIN_SECONDS": "600"}, clear=False):
            self.assertEqual(resolve_stall_breaker_threshold(BATCH_FLOOR_BLOCKER_KIND, poll_seconds=15), 43)
        with mock.patch.dict(os.environ, {"AIMBA_BATCH_TAIL_DRAIN_SECONDS": "3600"}, clear=False):
            os.environ.pop("AIMBA_STALL_BREAKER_BATCH_FLOOR_MAX_THRESHOLD", None)
            for p, exp in ((0, 120), (1, 120), (3600, 30), ("bad", 63), (float("nan"), 63), (float("inf"), 63)):
                with self.subTest(poll=p):
                    self.assertEqual(resolve_stall_breaker_threshold(BATCH_FLOOR_BLOCKER_KIND, poll_seconds=p), exp)
        with mock.patch.dict(os.environ, {"AIMBA_BATCH_TAIL_DRAIN_SECONDS": "3600", "AIMBA_STALL_BREAKER_BATCH_FLOOR_MAX_THRESHOLD": "999"}, clear=False):
            self.assertEqual(resolve_stall_breaker_threshold(BATCH_FLOOR_BLOCKER_KIND, poll_seconds=1), 360)

        rc, wait, bk = classify_retry_outcome_impl(status="waiting_for_batch_fill", promoted=False, blocking_reason=REASON_UNDERFILLED_WAITING, wait_seconds=45)
        self.assertEqual((rc, wait, bk), ("blocked_transient", 45, BATCH_FLOOR_BLOCKER_KIND))

        import release_train_turbo as rtt
        dummy = SimpleNamespace(_stall_breaker=SameStateStallBreaker(threshold=2), _last_blocked_identity=None, permanent_poll_seconds=60.0)
        post_id = SimpleNamespace(main_sha="m1", today_branch_sha="b1")
        outcome = SimpleNamespace(blocker_kind=BATCH_FLOOR_BLOCKER_KIND, retry_after_seconds=1, summary={"promoted": False, "blocking_reason": REASON_UNDERFILLED_WAITING})
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"AIMBA_BATCH_TAIL_DRAIN_SECONDS": "300"}, clear=False), redirect_stderr(buf):
            for _ in range(29):
                self.assertIsNone(rtt.TurboSupervisor._check_same_state_stall(dummy, outcome, post_id))
            res = rtt.TurboSupervisor._check_same_state_stall(dummy, outcome, post_id)
        self.assertEqual(res, ("wait_blocked:same_state_stall", 60.0))
        self.assertIsNone(dummy._last_blocked_identity)
        self.assertIn("ALERT [STALL_CIRCUIT_OPEN]", buf.getvalue())

        stub = deferred_promotion_stub()
        self.assertFalse(stub.promoted)
        self.assertIn("batch_admission_reason", batch_floor_result_fields(_eval(integrated_prs=_prs(1))))
        rs, blk, br, retry = classify_run_with_batch_floor(_eval(integrated_prs=_prs(1), open_pr_count_on_today_branch=1), SimpleNamespace(), promoted=False, main_sha="m", last_good_sha="g", approval_decision=None, ejected=[])
        self.assertEqual((rs, blk, br), ("waiting_for_batch_fill", True, REASON_UNDERFILLED_WAITING))
        self.assertGreaterEqual(retry or 0, 1)


    def test_transient_skip_prefixes_stay_pending_and_status_normalized(self) -> None:
        from _release_train_batch_floor import _classify_skipped_prs
        from _release_train_turbo_helpers import classify_retry_outcome_impl
        for reason in ("api_error:502", "verifier_error:timeout", "linked_issue_verifier_unavailable:down", "gate_error:retry"):
            with self.subTest(reason=reason):
                pending, blocked = _classify_skipped_prs(((99, reason),))
                self.assertEqual(len(pending), 1)
                self.assertEqual(blocked, [])
        outcome, wait, kind = classify_retry_outcome_impl(status="  WAITING_FOR_BATCH_FILL  ", promoted=False, blocking_reason="", wait_seconds=45, ejected=(), error_type="", partial_batch=False)
        self.assertEqual((outcome, wait, kind), ("blocked_transient", 45, "batch_underfilled_waiting"))


    def test_evidence_prefixes_str_sha_and_invalid_iso_fail_closed(self) -> None:
        from _release_train_batch_floor import _classify_skipped_prs, _item_identifier, _parse_epoch_seconds
        pending, blocked = _classify_skipped_prs(((1, "review verification error: 502"), (2, "rebase tree mismatch: foo"), (3, "replay patch verification failed")))
        self.assertEqual([p["number"] for p in pending], [1])
        self.assertEqual([b["number"] for b in blocked], [2, 3])
        self.assertEqual(_item_identifier("  ABC123  "), "sha:abc123")
        self.assertIsNone(_parse_epoch_seconds("not-an-iso-timestamp"))


if __name__ == "__main__":
    unittest.main()

