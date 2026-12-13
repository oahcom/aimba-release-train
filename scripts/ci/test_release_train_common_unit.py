"""Boundary unit tests for release_train_common single-turn create extraction and exports."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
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
            "extract_single_turn_gemini_create_row",
            "isolate_unverified_with_atomic_bundles",
        )
        for name in expected:
            self.assertTrue(hasattr(rtc, name), f"Missing exported symbol: {name}")


if __name__ == "__main__":
    unittest.main()
