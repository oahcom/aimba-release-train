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
    BATCH_FLOOR_BLOCKER_KIND, MIN_COMMITS_ENV_VAR, MIN_ISSUES_ENV_VAR, REASON_BATCH_CAPACITY_PACKED,
    REASON_BATCH_FULL_30, REASON_BATCH_FULL_50, REASON_EMPTY_BATCH, REASON_EXHAUSTED_WITH_BLOCKERS,
    REASON_FLOOR_DISABLED, REASON_PRIORITY_HOTFIX, REASON_TAIL_DRAIN,
    REASON_UNDERFILLED_WAITING, _latest_timestamp,
    _parse_epoch_seconds, _resolve_hard_max_commits, _resolve_quiet_elapsed, batch_floor_result_fields,
    classify_run_with_batch_floor, count_net_effective_commits, count_net_effective_issues, deferred_promotion_stub,
    evaluate_batch_floor, evaluate_run_batch_floor, extract_item_issue_keys, resolve_min_commits, resolve_tail_drain_seconds,
)
from release_train_selection import MAX_COMMITS_ENV_VAR, MAX_ISSUES_ENV_VAR, CandidatePR, resolve_max_commits
from release_train_selection_replay import _build_replayed_candidate_prs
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
    return evaluate_batch_floor(**{**dict(effective_max_commits=50, effective_min_commits=50), **overrides})


def _eval_run(gh_output: str = "1700000000", *, exc: Exception | None = None, **overrides):
    kw = dict(effective_max_commits=50, effective_min_commits=50, tail_drain_seconds=300, integrated_prs=_prs(4), surviving_prs=[], prefix_truncated=False, batch_state={}, ejected=[])
    return evaluate_run_batch_floor(_FakeGH(gh_output, exc), "/tmp", "release/2026-12-21", True, **{**kw, **overrides})


class TestBatchFloorResolvers(unittest.TestCase):
    def test_resolvers_defaults_overrides_and_validation(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_MIN_COMMITS_PER_BATCH", None)
            os.environ.pop("AIMBA_BATCH_TAIL_DRAIN_SECONDS", None)
            for max_c, exp in ((50, 50), (30, 30), (2, 2), (1, 0), (0, 0)):
                with self.subTest(max_c=max_c):
                    self.assertEqual(resolve_min_commits(max_c), exp)
            self.assertEqual(_resolve_hard_max_commits(50), 200)
            self.assertEqual(resolve_tail_drain_seconds(), 300)
        self.assertEqual((resolve_min_commits(50, min_commits=0), resolve_min_commits(50, env_value="0"), resolve_min_commits(10, min_commits=50)), (0, 0, 10))
        self.assertEqual((resolve_tail_drain_seconds(env_value="120"), resolve_tail_drain_seconds(60, env_value="120")), (120, 60))
        for bad in (dict(min_commits=-1), dict(env_value="abc")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve_min_commits(50, **bad)


class TestBatchFloorEvaluation(unittest.TestCase):
    def test_net_effective_excludes_skips_and_deduplicates(self) -> None:
        integrated = [{"number": 1}, {"number": 2, "tree_equivalent_skip": True}, {"number": 5}]
        surviving = [{"number": 3, "zero_diff": True}, {"number": 4, "empty_commit": True}, SimpleNamespace(number=5), {"number": 6}]
        self.assertEqual(count_net_effective_commits(integrated, surviving), 3)
        self.assertEqual(count_net_effective_commits(integrated, surviving, deduplicate=False), 4)

    def test_basic_promotion_and_deferral_reasons(self) -> None:
        cases = [
            ("full_50", dict(integrated_prs=_prs(30, start=1), surviving_prs=_prs(20, start=101)), True, REASON_BATCH_FULL_50, 50),
            ("full_30_explicit", dict(effective_max_commits=30, effective_min_commits=30, integrated_prs=_prs(18, start=1), surviving_prs=_prs(12, start=101)), True, REASON_BATCH_FULL_30, 30),
            ("underfilled_49_fresh", dict(integrated_prs=_prs(49, start=1), latest_commit_timestamp=1000, now_epoch=1010, tail_drain_seconds=300), False, REASON_UNDERFILLED_WAITING, 49),
            ("disabled", dict(effective_min_commits=0, integrated_prs=_prs(1)), True, REASON_FLOOR_DISABLED, 1),
            ("empty", dict(integrated_prs=[], surviving_prs=[]), True, REASON_EMPTY_BATCH, 0),
            ("hotfix_member", dict(integrated_prs=_prs(1, labels=("Priority:P0-Hotfix",))), True, REASON_PRIORITY_HOTFIX, 1),
            ("underfilled_fresh_wait", dict(integrated_prs=_prs(2, start=1), latest_commit_timestamp=1000, now_epoch=1010), False, REASON_UNDERFILLED_WAITING, 2),
        ]
        for name, kw, allow, reason, net in cases:
            with self.subTest(case=name):
                d = _eval(**kw)
                self.assertEqual((d.allow_promotion, d.reason, d.net_effective_commits), (allow, reason, net))
        d_fresh = _eval(
            integrated_prs=_prs(5),
            latest_commit_timestamp=1000,
            now_epoch=1285,
            tail_drain_seconds=300,
        )
        self.assertFalse(d_fresh.allow_promotion)
        self.assertEqual((d_fresh.reason, d_fresh.blocker_kind, d_fresh.retry_after_seconds), (REASON_UNDERFILLED_WAITING, BATCH_FLOOR_BLOCKER_KIND, 15))

    def test_tail_drain_cap_deferred_and_open_pr_decoupling_matrix(self) -> None:
        cases = [
            ("fresh_defers", dict(integrated_prs=_prs(4), latest_commit_timestamp=1000, now_epoch=1010, tail_drain_seconds=300), False, REASON_UNDERFILLED_WAITING),
            ("none_ts_fails_closed", dict(integrated_prs=_prs(4), latest_commit_timestamp=None), False, REASON_UNDERFILLED_WAITING),
            ("quiet_promotes", dict(integrated_prs=_prs(4), latest_commit_timestamp=1000, now_epoch=1305, tail_drain_seconds=300), True, REASON_TAIL_DRAIN),
            ("truncated_blocks", dict(integrated_prs=_prs(4), latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300, has_unscanned_commits=True), False, REASON_UNDERFILLED_WAITING),
            ("cap_deferred_packed", dict(integrated_prs=_prs(48), latest_commit_timestamp=1000, now_epoch=1500, tail_drain_seconds=300, cap_deferred=True), True, REASON_BATCH_CAPACITY_PACKED),
            ("cap_deferred_beats_unscanned", dict(integrated_prs=_prs(48), has_unscanned_commits=True, cap_deferred=True), True, REASON_BATCH_CAPACITY_PACKED),
        ]
        for name, kw, allow, reason in cases:
            with self.subTest(case=name):
                d = _eval(**kw)
                self.assertEqual((d.allow_promotion, d.reason), (allow, reason))

    def test_future_timestamp_non_finite_and_epoch_zero(self) -> None:
        buf = io.StringIO()
        with redirect_stderr(buf):
            d = _eval(integrated_prs=_prs(4), latest_commit_timestamp=2000, now_epoch=1000, tail_drain_seconds=0)
        self.assertEqual((d.allow_promotion, d.reason), (False, REASON_UNDERFILLED_WAITING))
        self.assertIn("event=batch_floor_future_commit_timestamp", buf.getvalue())
        for bad in (float("nan"), float("inf"), float("-inf"), True, False):
            with self.subTest(bad=bad):
                self.assertIsNone(_parse_epoch_seconds(bad))
        self.assertEqual(_resolve_quiet_elapsed(surviving_prs=[{"number": 1, "commit_timestamp": 1000}], latest_commit_timestamp=None, latest_surviving_timestamp=0.0, now_epoch=10), 10.0)

    def test_exhausted_with_blockers_and_surviving_timestamps(self) -> None:
        # Commit-level blockers promote immediately as exhausted_with_blockers.
        d = _eval(
            integrated_prs=_prs(6),
            blocked_commits=[{"sha": "a" * 40}],
            ejected_commits=[{"number": 4023}],
        )
        self.assertEqual((d.allow_promotion, d.reason, d.blocker_summary["blocked_count"], d.blocker_summary["ejected_count"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 1, 1))
        self.assertNotIn("skipped_blocked_count", d.blocker_summary)
        self.assertEqual(d.to_dict()["batch_admission_reason"], REASON_EXHAUSTED_WITH_BLOCKERS)
        d_quiet = _eval(
            integrated_prs=_prs(6),
            latest_commit_timestamp=1000,
            now_epoch=1305,
            tail_drain_seconds=300,
        )
        self.assertEqual((d_quiet.allow_promotion, d_quiet.reason), (True, REASON_TAIL_DRAIN))
        surv = [{"number": 99, "commit_timestamp": 1000}]
        cases = [
            ("wait", dict(surviving_prs=surv, now_epoch=1010), False, REASON_UNDERFILLED_WAITING, 10.0),
            ("tail_drain", dict(surviving_prs=surv, now_epoch=1305), True, REASON_TAIL_DRAIN, 305.0),
            ("exhausted", dict(surviving_prs=surv, now_epoch=1305, blocked_commits=[{"sha": "a" * 40}]), True, REASON_EXHAUSTED_WITH_BLOCKERS, 305.0),
            ("bare_dict_fails_closed", dict(surviving_prs=[{"number": 99}], now_epoch=2000), False, REASON_UNDERFILLED_WAITING, 0.0),
        ]
        for name, extra, allow, reason, quiet in cases:
            with self.subTest(case=name):
                res = _eval(integrated_prs=_prs(4), latest_commit_timestamp=900, tail_drain_seconds=300, **extra)
                self.assertEqual((res.allow_promotion, res.reason, res.quiet_elapsed_seconds), (allow, reason, quiet))


class TestRunBatchFloorAndTurbo(unittest.TestCase):
    def test_run_batch_floor_tail_drain_and_commit_blockers(self) -> None:
        # Stale release branch promotes via tail_drain.
        dec_tail = _eval_run()
        self.assertEqual((dec_tail.allow_promotion, dec_tail.reason), (True, REASON_TAIL_DRAIN))
        # Commit-level blocker promotes via exhausted_with_blockers.
        dec_blk = _eval_run(
            batch_state={"deferred_issue_bundle_commits": [{"sha": "d" * 40}]},
        )
        self.assertEqual((dec_blk.allow_promotion, dec_blk.reason, dec_blk.blocker_summary["blocked_count"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 1))

    def test_deferred_attested_commits_and_selected_commits_ignored(self) -> None:
        dec = _eval_run(batch_state={"deferred_attested_commits": [{"sha": "f" * 40}]})
        self.assertEqual((dec.allow_promotion, dec.reason, dec.blocker_summary["blocked_count"]), (True, REASON_EXHAUSTED_WITH_BLOCKERS, 1))
        now = int(time.time())
        dec_wait = _eval_run(str(now - 10), integrated_prs=_prs(1), surviving_prs=[{"number": 50, "commit_timestamp": now - 10}], batch_state={"selected_commits": 49})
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
        rs, blk, br, retry = classify_run_with_batch_floor(_eval(integrated_prs=_prs(1), latest_commit_timestamp=1000, now_epoch=1010), SimpleNamespace(), promoted=False, main_sha="m", last_good_sha="g", approval_decision=None, ejected=[])
        self.assertEqual((rs, blk, br), ("waiting_for_batch_fill", True, REASON_UNDERFILLED_WAITING))
        self.assertGreaterEqual(retry or 0, 1)


    def test_status_normalized_str_sha_and_invalid_iso_fail_closed(self) -> None:
        from _release_train_batch_floor import _item_identifier, _parse_epoch_seconds
        from _release_train_turbo_helpers import classify_retry_outcome_impl
        outcome, wait, kind = classify_retry_outcome_impl(status="  WAITING_FOR_BATCH_FILL  ", promoted=False, blocking_reason="", wait_seconds=45, ejected=(), error_type="", partial_batch=False)
        self.assertEqual((outcome, wait, kind), ("blocked_transient", 45, "batch_underfilled_waiting"))
        self.assertEqual(_item_identifier("  ABC123  "), "sha:abc123")
        self.assertIsNone(_parse_epoch_seconds("not-an-iso-timestamp"))


class TestBatchFloorByIssueContract(unittest.TestCase):
    def test_extract_item_issue_keys_all_sources_and_non_matching_unit_id(self) -> None:
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:101,102"}), frozenset({"issue:101", "issue:102"}))
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:101,202"}), frozenset({"issue:101", "issue:202"}))
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:v2.1"}), frozenset())
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:sha123"}), frozenset())
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:101,v2.1,sha123,202"}), frozenset({"issue:101", "issue:202"}))
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "issue:4200"}), frozenset({"issue:4200"}))
        self.assertEqual(extract_item_issue_keys({"issue_bundle_keys": ["issue:7", 8], "closing_issues": [8, 9], "issue_ids": ["10"]}), frozenset({"issue:7", "issue:8", "issue:9", "issue:10"}))
        self.assertEqual(extract_item_issue_keys({"pr_meta": {"closingIssuesReferences": [{"number": 55}, {"number": 56}]}}), frozenset({"issue:55", "issue:56"}))
        self.assertEqual(extract_item_issue_keys({"pr_meta": {"closingIssuesReferences": {"nodes": [{"number": 77}]}}}), frozenset({"issue:77"}))
        self.assertEqual(extract_item_issue_keys({"number": 1}), frozenset())
        # Issue #474: extract linked Issue numbers from top-level and pr_meta title/body, excluding self-PR refs.
        self.assertEqual(
            extract_item_issue_keys({"pr_number": 500, "title": "fix: handle refs #1234", "body": "Fixes #500 and Closes #5678"}),
            frozenset({"issue:1234", "issue:5678"}),
        )
        self.assertEqual(
            extract_item_issue_keys({
                "pr_number": 501,
                "pr_meta": {"number": 501, "title": "feat: (Issue #888)", "body": "Refs #501, #999", "closingIssuesReferences": []},
            }),
            frozenset({"issue:888", "issue:999"}),
        )
        # Non-string or missing title/body handled safely without raising.
        self.assertEqual(
            extract_item_issue_keys({"pr_number": 502, "title": 123, "body": None, "pr_meta": {"title": ["bad"], "body": {"k": "v"}}}),
            frozenset(),
        )

    def test_extract_item_issue_keys_infers_repo_from_pr_url_and_accepts_repo_param(self) -> None:
        item_from_url = {
            "pr_number": 510,
            "pr_meta": {
                "number": 510,
                "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/510",
                "title": "fix: resolve oahcom/AiMemoryBrainArchitecture#4202",
                "body": (
                    "Closes https://github.com/oahcom/AiMemoryBrainArchitecture/issues/4201\n"
                    "Refs https://github.com/other/repo/issues/999 and Fixes other/repo#998"
                ),
                "closingIssuesReferences": [],
            },
        }
        self.assertEqual(
            extract_item_issue_keys(item_from_url),
            frozenset({"issue:4201", "issue:4202"}),
        )
        item_with_param = {
            "pr_number": 511,
            "title": "feat: part of oahcom/aimba-release-train#474",
            "body": "Tracks https://github.com/oahcom/aimba-release-train/issues/475 and other/repo#123",
        }
        self.assertEqual(
            extract_item_issue_keys(item_with_param, repo_name="oahcom/aimba-release-train"),
            frozenset({"issue:474", "issue:475"}),
        )

    def test_15_issues_times_2_commits_waits_and_logs_net_issues(self) -> None:
        items = [
            {"number": i * 2 + j + 1, "closing_issues": [1000 + i]}
            for i in range(15)
            for j in range(2)
        ]
        d = _eval(integrated_prs=items, latest_commit_timestamp=1000, now_epoch=1010)
        self.assertEqual((d.allow_promotion, d.reason, d.net_effective_commits, d.net_effective_issues), (False, REASON_UNDERFILLED_WAITING, 30, 15))
        self.assertEqual(d.to_dict()["net_effective_issues"], 15)
        self.assertEqual(batch_floor_result_fields(d)["net_effective_issues"], 15)

        now = int(time.time())
        buf = io.StringIO()
        with redirect_stderr(buf):
            dec_run = _eval_run(str(now - 10), integrated_prs=items, surviving_prs=[])
        self.assertEqual((dec_run.allow_promotion, dec_run.reason, dec_run.net_effective_issues, dec_run.net_effective_commits), (False, REASON_UNDERFILLED_WAITING, 15, 30))
        self.assertIn("net_issues=15 net=30", buf.getvalue())

    def test_attested_pair_same_issue_counts_as_one_and_orphan_fallback(self) -> None:
        items = [
            {"commit": {"sha": "a" * 40}, "pr_number": None, "attested_by_pr": 200},
            {"commit": {"sha": "b" * 40}, "pr_number": 200, "closing_issues": [42]},
            {"commit": {"sha": "c" * 40}, "pr_number": 201, "closing_issues": [42]},
            {"commit": {"sha": "d" * 40}, "pr_number": 202},
            {"commit": {"sha": "e" * 40}, "pr_number": 203, "tree_equivalent_skip": True},
        ]
        self.assertEqual(count_net_effective_commits(items), 4)
        self.assertEqual(count_net_effective_issues(items), 2)

    def test_50_issues_75_commits_promotes_and_four_bypasses_preserved(self) -> None:
        full_items = []
        pr_id = 1
        for issue_idx in range(50):
            cnt = 2 if issue_idx < 25 else 1
            for _ in range(cnt):
                full_items.append({"number": pr_id, "closing_issues": [5000 + issue_idx]})
                pr_id += 1
        self.assertEqual(len(full_items), 75)
        d_full = _eval(integrated_prs=full_items)
        self.assertEqual((d_full.allow_promotion, d_full.reason, d_full.net_effective_commits, d_full.net_effective_issues), (True, REASON_BATCH_FULL_50, 75, 50))

        under = [{"number": i * 2 + j + 1, "closing_issues": [6000 + i]} for i in range(15) for j in range(2)]
        under_hotfix = [dict(under[0], labels=["priority:p0-hotfix"]), *under[1:]]
        bypass_cases = [
            ("hotfix", dict(integrated_prs=under_hotfix), REASON_PRIORITY_HOTFIX),
            ("cap_packed", dict(integrated_prs=under, cap_deferred=True), REASON_BATCH_CAPACITY_PACKED),
            ("tail_drain", dict(integrated_prs=under, latest_commit_timestamp=1000, now_epoch=1305, tail_drain_seconds=300), REASON_TAIL_DRAIN),
            ("exhausted_blockers", dict(integrated_prs=under, blocked_commits=[{"sha": "f" * 40}]), REASON_EXHAUSTED_WITH_BLOCKERS),
        ]
        for name, kw, expected_reason in bypass_cases:
            with self.subTest(bypass=name):
                dec = _eval(**kw)
                self.assertEqual((dec.allow_promotion, dec.reason, dec.net_effective_issues), (True, expected_reason, 15))

    def test_issues_env_vars_precedence_over_commits_env_vars(self) -> None:
        with mock.patch.dict(os.environ, {MIN_ISSUES_ENV_VAR: "12", MIN_COMMITS_ENV_VAR: "25"}, clear=False):
            self.assertEqual(resolve_min_commits(30), 12)
        with mock.patch.dict(os.environ, {MIN_ISSUES_ENV_VAR: "", MIN_COMMITS_ENV_VAR: "25"}, clear=False):
            self.assertEqual(resolve_min_commits(30), 25)
        with mock.patch.dict(os.environ, {MIN_ISSUES_ENV_VAR: "bad"}, clear=False):
            with self.assertRaises(ValueError):
                resolve_min_commits(30)
        with mock.patch.dict(os.environ, {MAX_ISSUES_ENV_VAR: "18", MAX_COMMITS_ENV_VAR: "30"}, clear=False):
            self.assertEqual(resolve_max_commits(), 18)
        with mock.patch.dict(os.environ, {MAX_ISSUES_ENV_VAR: "", MAX_COMMITS_ENV_VAR: "30"}, clear=False):
            self.assertEqual(resolve_max_commits(), 30)
        with mock.patch.dict(os.environ, {MAX_ISSUES_ENV_VAR: "bad"}, clear=False):
            with self.assertRaises(ValueError):
                resolve_max_commits()

    def test_build_replayed_candidate_prs_preserves_attested_and_atomic_unit(self) -> None:
        replayed = [
            {"commit": {"sha": "1" * 40}, "pr_number": 10, "attested_by_pr": 11, "atomic_unit_id": "unit:issue:88", "pr_meta": {"number": 10, "title": "a", "headRefOid": "1" * 40, "createdAt": "2026-12-23T00:00:00Z"}},
            {"commit": {"sha": "2" * 40}, "pr_number": 11, "atomic_unit_id": "unit:issue:88", "pr_meta": {"number": 11, "title": "b", "headRefOid": "2" * 40, "createdAt": "2026-12-23T00:01:00Z", "closingIssuesReferences": [{"number": 88, "repository": {"nameWithOwner": "oahcom/aimba-release-train"}}]}},
        ]
        prs = _build_replayed_candidate_prs(replayed, "release/2026-12-23", {}, CandidatePR, repo_name="oahcom/aimba-release-train")
        self.assertEqual((prs[0].attested_by_pr, prs[0].atomic_unit_id, prs[1].closing_issues), (11, "unit:issue:88", [88]))
        self.assertEqual(count_net_effective_issues(prs), 1)

    def test_ssot_upper_and_lower_issue_quota_parity(self) -> None:
        from scripts.ci._release_train_attested_replay import _atomic_batch_units
        from scripts.ci._release_train_batch_floor import bill_unit_issue_quota

        def _upper_cost(items: list[dict]) -> int:
            seen: set[str] = set()
            return sum(bill_unit_issue_quota([items[i] for i in unit], seen) for unit in _atomic_batch_units(items))

        mega_ids_1 = ",".join(str(991 + i) for i in range(15))
        mega_ids_2 = ",".join(str(4210 + i) for i in range(15))
        cases = [
            ("mega_15_single", [{"commit": {"sha": "1" * 40}, "pr_number": 9001, "atomic_unit_id": f"unit:issue:{mega_ids_1}"}], 15),
            ("mega_15_double", [
                {"commit": {"sha": "1" * 40}, "pr_number": 9001, "atomic_unit_id": f"unit:issue:{mega_ids_1}"},
                {"commit": {"sha": "2" * 40}, "pr_number": 9002, "atomic_unit_id": f"unit:issue:{mega_ids_2}"},
            ], 30),
            ("attested_no_issue_pair", [
                {"commit": {"sha": "a" * 40}, "pr_number": None, "attested_by_pr": 804},
                {"commit": {"sha": "b" * 40}, "pr_number": 804},
            ], 1),
            ("attested_same_issue_pair", [
                {"commit": {"sha": "a" * 40}, "pr_number": None, "attested_by_pr": 805, "closing_issues": [101]},
                {"commit": {"sha": "b" * 40}, "pr_number": 805},
            ], 1),
            ("15_issues_x_2_commits", [{"commit": {"sha": f"{i * 2 + j + 1:040x}"}, "pr_number": 1000 + i * 2 + j, "atomic_unit_id": f"unit:issue:{100 + i}"} for i in range(15) for j in range(2)], 15),
            ("30_issues_55_commits", [{"commit": {"sha": f"{k:040x}"}, "pr_number": 2000 + k, "atomic_unit_id": f"unit:issue:{1 + (k - 1) // 2 if k <= 50 else 26 + (k - 51)}"} for k in range(1, 56)], 30),
        ]
        for name, items, expected in cases:
            with self.subTest(case=name):
                self.assertEqual(_upper_cost(items), expected)
                self.assertEqual(count_net_effective_issues(items), expected)
                self.assertEqual(_upper_cost(items), count_net_effective_issues(items))

    def test_unified_union_find_merges_shared_closing_issues_with_empty_or_distinct_unit_ids(self) -> None:
        from scripts.ci._release_train_attested_replay import _atomic_batch_units
        from scripts.ci._release_train_batch_floor import bill_unit_issue_quota, count_net_effective_issues

        items = [
            {"commit": {"sha": "a" * 40}, "pr_number": 9501, "atomic_unit_id": "", "closing_issues": [101]},
            {"commit": {"sha": "b" * 40}, "pr_number": 9502, "atomic_unit_id": "unit:solo:pr:9502", "closing_issues": [101]},
        ]
        units = _atomic_batch_units(items)
        self.assertEqual(units, [[0, 1]])
        seen: set[str] = set()
        upper_cost = sum(bill_unit_issue_quota([items[i] for i in u], seen) for u in units)
        lower_cost = count_net_effective_issues(items)
        self.assertEqual(upper_cost, 1)
        self.assertEqual(lower_cost, 1)

    def test_open_pr_and_unknown_kwargs_rejected_by_strict_signature(self) -> None:
        from scripts.ci._release_train_batch_floor import evaluate_run_batch_floor

        for bad_kw in (
            {"open_pr_count_on_today_branch": 3},
            {"remaining_eligible_prs": [{"number": 2}]},
            {"has_unscanned_commit": True},
        ):
            with self.subTest(bad_kw=bad_kw):
                with self.assertRaises(TypeError):
                    evaluate_batch_floor(
                        effective_max_commits=50,
                        effective_min_commits=50,
                        integrated_prs=[{"number": 1}],
                        **bad_kw,
                    )
        with self.assertRaises(TypeError):
            evaluate_run_batch_floor(
                mock.MagicMock(), "/tmp", "release/2026-12-26", False,
                effective_max_commits=50, effective_min_commits=50, tail_drain_seconds=300,
                integrated_prs=[{"number": 1}], surviving_prs=[], prefix_truncated=False,
                batch_state={}, ejected=[], eligible=[],
            )


class TestIdempotentNoopClassification(unittest.TestCase):
    def test_all_idempotent_skip_classifies_idle_instead_of_blocked_ejected_prs(self) -> None:
        def _boom(**_kwargs: object) -> object:
            raise AssertionError("classify_execute_outcome must not run for an idempotent no-op")

        dec = _eval(effective_min_commits=0, integrated_prs=_prs(1))
        ejected = [{"number": 7, "reason": "audit"}]
        rs, blk, br, retry = classify_run_with_batch_floor(
            dec, SimpleNamespace(classify_execute_outcome=_boom), promoted=False, main_sha="m",
            last_good_sha="m", approval_decision=None, ejected=ejected, idempotent_noop=True,
        )
        self.assertEqual((rs, blk, br, retry), ("idle", False, "", None))
        self.assertEqual(
            classify_retry_outcome_impl(status=rs, promoted=False, main_before="m", main_after="m", ejected=ejected, blocking_reason=br),
            ("idle", 120, "none"),
        )

    def test_idempotent_noop_false_still_classifies_blocked(self) -> None:
        dec = _eval(effective_min_commits=0, integrated_prs=_prs(1))
        ejected = [{"number": 7, "reason": "audit"}]
        rs, blk, br, retry = classify_run_with_batch_floor(
            dec, SimpleNamespace(classify_execute_outcome=lambda **_k: ("blocked", True, "#7: audit")),
            promoted=False, main_sha="m", last_good_sha="m", approval_decision=None, ejected=ejected,
        )
        self.assertEqual((rs, blk, br, retry), ("blocked", True, "#7: audit", None))


if __name__ == "__main__":
    unittest.main()

