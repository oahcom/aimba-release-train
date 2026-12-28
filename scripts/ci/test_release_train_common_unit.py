"""Boundary unit tests for release_train_common single-turn create extraction and exports."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train_common as rtc


class TestExtractSingleTurnGeminiCreateRow(unittest.TestCase):
    def test_rejects_wrong_turn_count_or_non_succeeded_status(self) -> None:
        args = json.dumps({"prompt": "audit sha", "provider": "gemini"})
        res = json.dumps({"provider": "gemini"})
        self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", args, res)], 1))
        self.assertIsNone(rtc.extract_single_turn_gemini_create_row([], 0))
        self.assertIsNone(
            rtc.extract_single_turn_gemini_create_row(
                [("succeeded", args, res), ("succeeded", args, res)],
                0,
            )
        )
        self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("failed", args, res)], 0))

    def test_rejects_corrupt_or_non_dict_payloads(self) -> None:
        valid_args = json.dumps({"prompt": "audit sha", "provider": "gemini"})
        valid_res = json.dumps({"provider": "gemini"})
        for bad in ("{not-json", b"\xff\xfe", 123, "[]", '"scalar"'):
            self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", bad, valid_res)], 0))
            self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", valid_args, bad)], 0))

    def test_rejects_blank_or_ping_prompt(self) -> None:
        res = json.dumps({"provider": "gemini"})
        for prompt in (None, "", "   ", "ping", " PING "):
            args = json.dumps({"prompt": prompt, "provider": "gemini"})
            self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", args, res)], 0))

    def test_accepts_durable_receipt_with_reply_or_archive_sha256(self) -> None:
        args = json.dumps({"prompt": "audit sha", "provider": "openai"})
        res_reply = json.dumps(
            {"reply_state": "captured", "receipt_durable": True, "reply_sha256": "abc123"}
        )
        res_archive = json.dumps(
            {"reply_state": "captured", "receipt_durable": True, "reply_sha256": "", "archive_sha256": "def456"}
        )
        self.assertEqual(
            rtc.extract_single_turn_gemini_create_row([("succeeded", args, res_reply)], 0),
            [(args, res_reply)],
        )
        self.assertEqual(
            rtc.extract_single_turn_gemini_create_row([("succeeded", args, res_archive)], 0),
            [(args, res_archive)],
        )

    def test_rejects_incomplete_durable_receipt_and_whitespace_reply_sha(self) -> None:
        args = json.dumps({"prompt": "audit sha", "provider": "openai"})
        cases = [
            {"reply_state": "pending", "receipt_durable": True, "reply_sha256": "abc"},
            {"reply_state": "captured", "receipt_durable": False, "reply_sha256": "abc"},
            {"reply_state": "captured", "receipt_durable": True, "reply_sha256": "   ", "archive_sha256": "def"},
            {"reply_state": "captured", "receipt_durable": True, "reply_sha256": "", "archive_sha256": "   "},
        ]
        for payload in cases:
            res = json.dumps(payload)
            self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", args, res)], 0))

    def test_requires_both_args_and_res_gemini_provider_when_not_durable(self) -> None:
        ok_args = json.dumps({"prompt": "audit sha", "provider": " Gemini "})
        ok_res = json.dumps({"provider": "GEMINI"})
        self.assertEqual(
            rtc.extract_single_turn_gemini_create_row([("succeeded", ok_args, ok_res)], 0),
            [(ok_args, ok_res)],
        )
        only_args = json.dumps({"prompt": "audit sha", "provider": "gemini"})
        non_gemini_res = json.dumps({"provider": "openai"})
        self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", only_args, non_gemini_res)], 0))
        non_gemini_args = json.dumps({"prompt": "audit sha", "provider": "openai"})
        self.assertIsNone(rtc.extract_single_turn_gemini_create_row([("succeeded", non_gemini_args, ok_res)], 0))

    def test_exported_public_symbols_remain_present(self) -> None:
        expected = (
            "extract_comment_body",
            "extract_pr_comment_bodies",
            "resolve_outcome_unknown_retries",
            "make_outcome_unknown_retry_resolver",
            "IntegrationLookupCache",
            "enrich_prs_parallel",
            "parse_ordered_status_check_rollup",
            "rollup_entry_timestamp",
            "extract_single_turn_gemini_create_row",
            "isolate_unverified_with_atomic_bundles",
        )
        for name in expected:
            self.assertTrue(hasattr(rtc, name), f"Missing exported symbol: {name}")


class TestParseOrderedStatusCheckRollupSentinel(unittest.TestCase):
    def test_in_progress_with_0001_completed_at_beats_older_cancelled_run(self) -> None:
        # Exact regression from AMBA PR #4942 (2026-12-28 13:09 CST).
        raw_checks = [
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:09:12Z",
                "conclusion": "CANCELLED",
                "status": "COMPLETED",
            },
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:38Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "IN_PROGRESS",
            },
        ]
        # Must hold regardless of GitHub payload order.
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(raw_checks)["GOV-DOC-001 structural checks"],
            "",
        )
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(list(reversed(raw_checks)))["GOV-DOC-001 structural checks"],
            "",
        )

    def test_newer_success_beats_older_cancelled_and_dual_sentinel_returns_empty(self) -> None:
        raw_checks = [
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:38Z",
                "completedAt": "2026-12-28T05:14:47Z",
                "conclusion": "SUCCESS",
            },
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:09:12Z",
                "conclusion": "CANCELLED",
            },
        ]
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(raw_checks)["GOV-DOC-001 structural checks"],
            "success",
        )
        self.assertEqual(
            rtc.rollup_entry_timestamp({"completedAt": "0001-01-01T00:00:00Z", "startedAt": "0001-01-01T00:00:00Z"}),
            "",
        )
        self.assertEqual(
            rtc.rollup_entry_timestamp({"completedAt": "0001-01-01T00:00:00Z", "startedAt": "2026-12-28T05:09:38Z"}),
            "2026-12-28T05:09:38Z",
        )

    def test_main_sync_treats_0001_in_progress_as_pending_not_failed(self) -> None:
        import release_train_main_sync as rms
        pr = {
            "mergeable": "MERGEABLE",
            "statusCheckRollup": [
                {
                    "name": "GOV-DOC-001 structural checks",
                    "startedAt": "2026-12-28T05:09:38Z",
                    "completedAt": "0001-01-01T00:00:00Z",
                    "conclusion": "",
                    "status": "IN_PROGRESS",
                },
                {
                    "name": "GOV-DOC-001 structural checks",
                    "startedAt": "2026-12-28T05:09:12Z",
                    "completedAt": "2026-12-28T05:09:12Z",
                    "conclusion": "CANCELLED",
                    "status": "COMPLETED",
                },
            ],
        }
        self.assertEqual(
            rms._evaluate_sync_pr_checks(pr, required_checks=["GOV-DOC-001 structural checks"]),
            "pending",
        )

    def test_dual_0001_queued_and_slow_cancel_teardown_beat_older_cancelled(self) -> None:
        from scripts.ci._release_train_auto_merge_helpers import has_non_failing_pr_gate_rollup
        queued_cases = [
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:09:12Z",
                "conclusion": "CANCELLED",
                "status": "COMPLETED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304415/job/1",
            },
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "0001-01-01T00:00:00Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "QUEUED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419/job/2",
            },
        ]
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(queued_cases)["GOV-DOC-001 structural checks"],
            "",
        )
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(list(reversed(queued_cases)))["GOV-DOC-001 structural checks"],
            "",
        )
        # Slow-cancel teardown (old cancelled completedAt > new startedAt), without run IDs.
        slow_cancel = [
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:09:40Z",
                "conclusion": "CANCELLED",
                "status": "COMPLETED",
            },
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:09:38Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "IN_PROGRESS",
            },
        ]
        self.assertEqual(rtc.parse_ordered_status_check_rollup(slow_cancel)["PR Gate"], "")
        self.assertEqual(rtc.parse_ordered_status_check_rollup(list(reversed(slow_cancel)))["PR Gate"], "")
        self.assertTrue(has_non_failing_pr_gate_rollup({"statusCheckRollup": slow_cancel}))

        # Mixed timezone offsets and fractional seconds compare by UTC instant, not lexicographic text.
        tz_checks = [
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T05:09:38Z",
                "completedAt": "2026-12-28T05:09:38Z",
                "conclusion": "FAILURE",
            },
            {
                "name": "GOV-DOC-001 structural checks",
                "startedAt": "2026-12-28T13:09:38.500+08:00",
                "completedAt": "2026-12-28T13:09:38.500+08:00",
                "conclusion": "SUCCESS",
            },
        ]
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(tz_checks)["GOV-DOC-001 structural checks"],
            "success",
        )
        self.assertEqual(
            rtc.parse_ordered_status_check_rollup(list(reversed(tz_checks)))["GOV-DOC-001 structural checks"],
            "success",
        )

    def test_same_run_id_rerun_mixed_details_url_and_case_folding(self) -> None:
        import release_train_main_sync as rms
        from scripts.ci._release_train_auto_merge_helpers import has_non_failing_pr_gate_rollup

        # Case 1: Same run_id (no job_id) old SUCCESS vs new QUEUED (dual 0001-01-01) -> pending, NOT ready_to_merge.
        same_run_succ = [
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:10:00Z",
                "conclusion": "SUCCESS",
                "status": "COMPLETED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419",
            },
            {
                "name": "PR Gate",
                "startedAt": "0001-01-01T00:00:00Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "QUEUED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419",
            },
        ]
        for payload in (same_run_succ, list(reversed(same_run_succ))):
            self.assertEqual(rtc.parse_ordered_status_check_rollup(payload)["PR Gate"], "")
            self.assertEqual(
                rms._evaluate_sync_pr_checks(
                    {"mergeable": "MERGEABLE", "statusCheckRollup": payload},
                    required_checks=["PR Gate"],
                ),
                "pending",
            )

        # Case 2: Same run_id (no job_id) old CANCELLED vs new QUEUED, and same-second CANCELLED vs IN_PROGRESS.
        same_run_cancel = [dict(same_run_succ[0], conclusion="CANCELLED"), same_run_succ[1]]
        same_sec = [
            dict(same_run_succ[0], completedAt="2026-12-28T05:09:12Z", conclusion="CANCELLED"),
            dict(same_run_succ[1], startedAt="2026-12-28T05:09:12Z", status="IN_PROGRESS"),
        ]
        for pair in (same_run_cancel, list(reversed(same_run_cancel)), same_sec, list(reversed(same_sec))):
            self.assertEqual(rtc.parse_ordered_status_check_rollup(pair)["PR Gate"], "")

        # Case 3: Same run_id with distinct job_ids: old ghostly IN_PROGRESS vs newer FAILURE -> failure wins.
        ghost_in_progress = [
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:09:00Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "IN_PROGRESS",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419/job/100",
            },
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:10:00Z",
                "completedAt": "2026-12-28T05:10:05Z",
                "conclusion": "FAILURE",
                "status": "COMPLETED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419/job/200",
            },
        ]
        for payload in (ghost_in_progress, list(reversed(ghost_in_progress))):
            self.assertEqual(rtc.parse_ordered_status_check_rollup(payload)["PR Gate"], "failure")
            self.assertFalse(has_non_failing_pr_gate_rollup({"statusCheckRollup": payload}))

        # Case 4: Mixed detailsUrl (one with run_id, one without): old SUCCESS/CANCELLED vs new QUEUED -> pending.
        mixed_succ = [
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:09:12Z",
                "completedAt": "2026-12-28T05:10:00Z",
                "conclusion": "SUCCESS",
                "status": "COMPLETED",
            },
            same_run_succ[1],
        ]
        mixed_cancel = [dict(mixed_succ[0], conclusion="CANCELLED"), mixed_succ[1]]
        for payload in (mixed_succ, list(reversed(mixed_succ)), mixed_cancel, list(reversed(mixed_cancel))):
            self.assertEqual(rtc.parse_ordered_status_check_rollup(payload)["PR Gate"], "")
            self.assertEqual(
                rms._evaluate_sync_pr_checks(
                    {"mergeable": "MERGEABLE", "statusCheckRollup": payload},
                    required_checks=["PR Gate"],
                ),
                "pending",
            )

        # Case 5: Case-variant check names keep both keys synced to the newest verdict (no stale success).
        case_checks = [
            {"name": "PR Gate", "startedAt": "2026-12-28T05:09:00Z", "completedAt": "2026-12-28T05:09:05Z", "conclusion": "SUCCESS"},
            {"name": "pr gate", "startedAt": "2026-12-28T05:10:00Z", "completedAt": "2026-12-28T05:10:05Z", "conclusion": "FAILURE"},
        ]
        res_case = rtc.parse_ordered_status_check_rollup(case_checks)
        self.assertEqual(res_case, {"PR Gate": "failure", "pr gate": "failure"})
        self.assertFalse(has_non_failing_pr_gate_rollup({"statusCheckRollup": case_checks}))
        for req_name in ("PR Gate", "pr gate"):
            self.assertEqual(
                rms._evaluate_sync_pr_checks(
                    {"mergeable": "MERGEABLE", "statusCheckRollup": case_checks},
                    required_checks=[req_name],
                ),
                "failed",
            )
        # Contract lock: PR Gate(FAILURE) + pr gate(SUCCESS) intentionally retains both exact-case keys
        # synced to the newest verdict (len=2) so exact-case dict.get(req) callers never deadlock.
        case_recovered = [
            {"name": "PR Gate", "startedAt": "2026-12-28T05:09:00Z", "completedAt": "2026-12-28T05:09:05Z", "conclusion": "FAILURE"},
            {"name": "pr gate", "startedAt": "2026-12-28T05:10:00Z", "completedAt": "2026-12-28T05:10:05Z", "conclusion": "SUCCESS"},
        ]
        for payload in (case_recovered, list(reversed(case_recovered))):
            res_rec = rtc.parse_ordered_status_check_rollup(payload)
            self.assertEqual(res_rec, {"PR Gate": "success", "pr gate": "success"})
            self.assertEqual(len(res_rec), 2)
            for req_name in ("PR Gate", "pr gate"):
                self.assertEqual(
                    rms._evaluate_sync_pr_checks(
                        {"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN", "statusCheckRollup": payload},
                        required_checks=[req_name],
                    ),
                    "ready_to_merge",
                )

        # Case 6: createdAt fallback, invalid timestamp, and TZ-offset 0001-01-01 sentinel.
        fallback_checks = [
            {"name": "PR Gate", "startedAt": "0001-01-01T00:00:00+00:00", "createdAt": "2026-12-28T05:11:00Z", "completedAt": "not-a-ts", "conclusion": "FAILURE"},
            {"name": "PR Gate", "startedAt": "2026-12-28T05:09:00Z", "completedAt": "2026-12-28T05:09:05Z", "conclusion": "SUCCESS"},
        ]
        self.assertEqual(rtc.parse_ordered_status_check_rollup(fallback_checks)["PR Gate"], "failure")
        self.assertEqual(rtc.parse_ordered_status_check_rollup(list(reversed(fallback_checks)))["PR Gate"], "failure")

    def test_status_context_pending_expected_and_ghost_queued_job_id_order(self) -> None:
        import release_train_main_sync as rms
        from scripts.ci._release_train_auto_merge_helpers import has_non_failing_pr_gate_rollup

        # StatusContext PENDING/EXPECTED without createdAt or with 0001-01-01 must beat older SUCCESS (no false green).
        for active_state in ("PENDING", "EXPECTED"):
            no_ts = [
                {"context": "PR Gate", "state": "SUCCESS", "createdAt": "2026-12-28T05:09:12Z"},
                {"context": "PR Gate", "state": active_state},
            ]
            sentinel_ts = [no_ts[0], {"context": "PR Gate", "state": active_state, "createdAt": "0001-01-01T00:00:00Z"}]
            same_sec = [
                {"name": "PR Gate", "startedAt": "2026-12-28T05:09:12Z", "completedAt": "2026-12-28T05:09:12Z", "conclusion": "SUCCESS", "status": "COMPLETED"},
                {"context": "PR Gate", "state": active_state, "createdAt": "2026-12-28T05:09:12Z"},
            ]
            for base in (no_ts, sentinel_ts, same_sec):
                for payload in (base, list(reversed(base))):
                    self.assertEqual(rtc.parse_ordered_status_check_rollup(payload)["PR Gate"], active_state.lower())
                    self.assertEqual(
                        rms._evaluate_sync_pr_checks(
                            {"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN", "statusCheckRollup": payload},
                            required_checks=["PR Gate"],
                        ),
                        "pending",
                    )

        # Dual 0001-01-01 ghost QUEUED (older job/100) must lose to newer FAILURE (job/200) via job_id priority.
        ghost_queued = [
            {
                "name": "PR Gate",
                "startedAt": "0001-01-01T00:00:00Z",
                "completedAt": "0001-01-01T00:00:00Z",
                "conclusion": "",
                "status": "QUEUED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419/job/100",
            },
            {
                "name": "PR Gate",
                "startedAt": "2026-12-28T05:10:00Z",
                "completedAt": "2026-12-28T05:10:05Z",
                "conclusion": "FAILURE",
                "status": "COMPLETED",
                "detailsUrl": "https://github.com/o/r/actions/runs/52229304419/job/200",
            },
        ]
        for payload in (ghost_queued, list(reversed(ghost_queued))):
            self.assertEqual(rtc.parse_ordered_status_check_rollup(payload)["PR Gate"], "failure")
            self.assertFalse(has_non_failing_pr_gate_rollup({"statusCheckRollup": payload}))


if __name__ == "__main__":
    unittest.main()
