#!/usr/bin/env python3
"""Edge-case tests for rate-limit header token parsing and budget validation."""
from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from scripts.ci.gh_transient_retry import (
    _format_reset_utc,
    check_github_rate_limit_budget,
    parse_rate_limit_info,
)


class RateLimitEdgeTests(unittest.TestCase):
    def test_rejects_malformed_and_overlong_header_tokens(self) -> None:
        bad_tokens = ("12.5", "-123", "+123", "12abc", "1" * 21, "\u0661\u0662\u0663")
        for token in bad_tokens:
            with self.subTest(reset_token=token):
                exc = RuntimeError(
                    f"HTTP 403: API rate limit exceeded; X-RateLimit-Reset: {token}"
                )
                info = parse_rate_limit_info(exc, clock_fn=lambda: 1000.0)
                self.assertIsNone(info["reset_epoch"])
                self.assertIsNone(info["wait_seconds"])
            with self.subTest(remaining_token=token):
                exc = RuntimeError(
                    f"HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: {token}"
                )
                info = parse_rate_limit_info(exc, clock_fn=lambda: 1000.0)
                self.assertIsNone(info["remaining"])

    def test_accepts_20_digit_leading_zero_and_uint64_boundaries(self) -> None:
        cases = (
            ("00000000000000001050", 1050, 52.0, "1970-01-01T00:17:30Z"),
            ("9" * 20, int("9" * 20), None, "epoch:overflow"),
            (str(2**64 - 1), 2**64 - 1, None, f"epoch:{2**64 - 1}"),
            (str(2**64), 2**64, None, "epoch:overflow"),
        )
        for token, expected_epoch, expected_wait, expected_utc in cases:
            with self.subTest(token=token):
                self.assertEqual(len(token), 20)
                exc = RuntimeError(
                    f"HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: {'0' * 20}; X-RateLimit-Reset: {token}"
                )
                info = parse_rate_limit_info(
                    exc, clock_fn=lambda: 1000.0, reset_buffer_seconds=2.0,
                )
                self.assertEqual(info["remaining"], 0)
                self.assertEqual(info["reset_epoch"], expected_epoch)
                self.assertIsNotNone(info["wait_seconds"])
                if expected_wait is not None:
                    self.assertAlmostEqual(info["wait_seconds"], expected_wait)
                self.assertEqual(_format_reset_utc(info["reset_epoch"]), expected_utc)

    def test_budget_explicit_invalid_thresholds_fail_fast_without_side_effects(self) -> None:
        bad_int_values = (True, False, -1, 1.5, 1.0, float("nan"), float("inf"), float("-inf"), "10")
        bad_float_values = (True, False, -0.1, -1, float("nan"), float("inf"), float("-inf"), 10**10000, "10")

        def _forbid_run(_cmd: object) -> str:
            raise AssertionError("run_fn must not be called on invalid threshold")

        def _forbid_sleep(_sec: float) -> None:
            raise AssertionError("sleep_fn must not be called on invalid threshold")

        for bad in bad_int_values:
            for kw in ({"min_core_remaining": bad}, {"min_graphql_remaining": bad}):
                with self.subTest(kwargs=kw), self.assertRaises(ValueError):
                    check_github_rate_limit_budget(
                        _forbid_run, sleep_fn=_forbid_sleep, **kw,  # type: ignore[arg-type]
                    )

        for bad in bad_float_values:
            for kw in ({"max_wait_seconds": bad}, {"reset_buffer_seconds": bad}):
                with self.subTest(kwargs=kw), self.assertRaises(ValueError):
                    check_github_rate_limit_budget(
                        _forbid_run, sleep_fn=_forbid_sleep, **kw,  # type: ignore[arg-type]
                    )

    def test_budget_env_vars_still_fallback_safely_when_explicit_args_omitted(self) -> None:
        ok_payload = json.dumps({
            "resources": {
                "core": {"limit": 5000, "remaining": 200, "reset": 2000},
                "graphql": {"limit": 5000, "remaining": 200, "reset": 2000},
            }
        })
        bad_env = {
            "AIMBA_MIN_CORE_RATE_LIMIT": "-5",
            "AIMBA_MIN_GRAPHQL_RATE_LIMIT": "not-an-int",
            "AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS": "nan",
        }
        with mock.patch.dict(os.environ, bad_env, clear=False):
            result = check_github_rate_limit_budget(lambda _cmd: ok_payload)
        self.assertTrue(result["ok"])
        self.assertEqual(result["waited_seconds"], 0.0)


if __name__ == "__main__":
    unittest.main()
