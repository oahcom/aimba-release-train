#!/usr/bin/env python3
"""Unit tests for GitHub rate-limit recovery and budget preflight in release_train."""
from __future__ import annotations

import json
import os
import unittest
from datetime import datetime, timezone
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.gh_transient_retry import (
    DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
    RateLimitExceededError,
    _env_float,
    check_github_rate_limit_budget,
    enrich_pr_with_rest_fallback,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_info,
    run_with_transient_retry,
)


class TestRateLimitRecoveryAndBudgetPreflight(unittest.TestCase):
    def test_reset_aware_short_wait_via_headers_and_rate_limit_query(self) -> None:
        sleeps: list[float] = []
        logs: list[str] = []
        calls = 0

        def header_op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1050")
            return "recovered"

        res = run_with_transient_retry(
            header_op,
            attempts=2,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 1000.0,
            max_rate_limit_wait_seconds=120.0,
            reset_buffer_seconds=2.0,
            log_fn=logs.append,
        )
        self.assertEqual(res, "recovered")
        self.assertEqual(calls, 2)
        self.assertEqual(sleeps, [52.0])
        self.assertTrue(any("decision=wait" in line for line in logs))

        sleeps.clear()
        q_calls = 0

        def no_header_op() -> str:
            nonlocal q_calls
            q_calls += 1
            if q_calls == 1:
                raise RuntimeError("HTTP 403: API rate limit exceeded")
            return "ok-via-query"

        res2 = run_with_transient_retry(
            no_header_op,
            attempts=2,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 2000.0,
            max_rate_limit_wait_seconds=60.0,
            reset_buffer_seconds=2.0,
            rate_limit_query_fn=lambda: {
                "resources": {
                    "core": {"limit": 5000, "remaining": 0, "reset": 2030},
                    "graphql": {"limit": 5000, "remaining": 4000, "reset": 2500},
                }
            },
            log_fn=logs.append,
        )
        self.assertEqual(res2, "ok-via-query")
        self.assertEqual(sleeps, [32.0])

    def test_long_reset_fails_fast_without_sleep_and_exposes_metadata(self) -> None:
        sleeps: list[float] = []
        logs: list[str] = []
        calls = 0

        def exhausted_op() -> str:
            nonlocal calls
            calls += 1
            raise RuntimeError("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 2800")

        with self.assertRaises(RateLimitExceededError) as ctx:
            run_with_transient_retry(
                exhausted_op,
                attempts=3,
                sleep_fn=sleeps.append,
                clock_fn=lambda: 1000.0,
                max_rate_limit_wait_seconds=120.0,
                log_fn=logs.append,
            )
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx.exception.reset_epoch, 2800)
        self.assertEqual(ctx.exception.remaining, 0)
        self.assertAlmostEqual(ctx.exception.wait_seconds or 0.0, 1802.0)
        self.assertTrue(any("decision=fail_fast" in line for line in logs))

    def test_enrich_pr_with_rest_fallback_blocks_rate_limit_and_allows_502(self) -> None:
        rest_mock = mock.Mock(return_value={"headRefOid": "abc"})
        with self.assertRaisesRegex(RuntimeError, "rate limit"):
            enrich_pr_with_rest_fallback(
                lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: API rate limit exceeded")),
                rest_mock,
            )
        rest_mock.assert_not_called()

        res = enrich_pr_with_rest_fallback(
            lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502: Bad Gateway")),
            rest_mock,
        )
        self.assertEqual(res, {"headRefOid": "abc"})
        rest_mock.assert_called_once()

    def test_check_github_rate_limit_budget_pass_wait_and_fail_fast(self) -> None:
        ok_payload = json.dumps({"resources": {
            "core": {"limit": 5000, "remaining": 4500, "reset": 2000},
            "graphql": {"limit": 5000, "remaining": 4800, "reset": 2000},
        }})
        sleeps: list[float] = []
        result = check_github_rate_limit_budget(
            lambda _cmd: ok_payload,
            min_core_remaining=100,
            min_graphql_remaining=50,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 1000.0,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["waited_seconds"], 0.0)
        self.assertEqual(sleeps, [])

        low_short = json.dumps({"resources": {
            "core": {"limit": 5000, "remaining": 10, "reset": 1040},
            "graphql": {"limit": 5000, "remaining": 4000, "reset": 2000},
        }})
        responses = iter([low_short, ok_payload])
        logs: list[str] = []
        recovered = check_github_rate_limit_budget(
            lambda _cmd: next(responses),
            min_core_remaining=100,
            min_graphql_remaining=50,
            max_wait_seconds=120.0,
            reset_buffer_seconds=2.0,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 1000.0,
            log_fn=logs.append,
        )
        self.assertTrue(recovered["ok"])
        self.assertEqual(sleeps, [42.0])
        self.assertTrue(any("decision=wait" in line for line in logs))

        sleeps.clear()
        low_long = json.dumps({"resources": {
            "core": {"limit": 5000, "remaining": 4000, "reset": 2000},
            "graphql": {"limit": 5000, "remaining": 5, "reset": 3600},
        }})
        with self.assertRaises(RateLimitExceededError) as ctx:
            check_github_rate_limit_budget(
                lambda _cmd: low_long,
                min_core_remaining=100,
                min_graphql_remaining=50,
                max_wait_seconds=120.0,
                sleep_fn=sleeps.append,
                clock_fn=lambda: 1000.0,
                log_fn=logs.append,
            )
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx.exception.resource, "graphql")
        self.assertEqual(ctx.exception.reset_epoch, 3600)

    def test_main_blocks_before_run_release_train_when_rate_limit_budget_exhausted(self) -> None:
        with mock.patch.object(
            rt,
            "check_github_rate_limit_budget",
            side_effect=RateLimitExceededError("budget exhausted", resource="core", remaining=0, reset_epoch=9999),
        ) as budget_mock, mock.patch.object(rt, "run_release_train") as train_mock:
            with self.assertRaises(RateLimitExceededError):
                rt.main(["--dry-run"])
        budget_mock.assert_called_once()
        train_mock.assert_not_called()

    def test_graphql_already_exceeded_detected_as_primary_and_recovers(self) -> None:
        err = RuntimeError("gh: API rate limit already exceeded for user ID 12345 (graphql)")
        self.assertTrue(is_rate_limit_error(err))
        self.assertFalse(is_transient_error(err))
        info = parse_rate_limit_info(err, clock_fn=lambda: 1000.0)
        self.assertTrue(info["is_primary"])
        self.assertFalse(info["is_secondary"])
        self.assertEqual(info["resource"], "graphql")

        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise err
            return "ok"

        res = run_with_transient_retry(
            op,
            attempts=2,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 1000.0,
            max_rate_limit_wait_seconds=60.0,
            reset_buffer_seconds=2.0,
            rate_limit_query_fn=lambda: {
                "resources": {
                    "core": {"limit": 5000, "remaining": 4000, "reset": 2000},
                    "graphql": {"limit": 5000, "remaining": 0, "reset": 1025},
                }
            },
        )
        self.assertEqual(res, "ok")
        self.assertEqual(sleeps, [27.0])

    def test_rate_limit_substring_in_branch_or_argv_not_misclassified(self) -> None:
        false_positives = [
            "HTTP 403: Resource not accessible by integration (branch fix/6-rate-limit-recovery)",
            "gh pr view --branch fix/rate-limit: HTTP 403 Forbidden",
            "error: failed to push some refs to 'origin': ! [remote rejected] fix/6-rate-limit-recovery -> fix/6-rate-limit-recovery (protected branch hook declined)",
            "fatal: couldn't find remote ref fix/rate_limit_test",
        ]
        for msg in false_positives:
            with self.subTest(msg=msg):
                exc = RuntimeError(msg)
                self.assertFalse(is_rate_limit_error(exc))
                self.assertFalse(is_transient_error(exc))

    def test_retry_after_rfc7231_http_date_with_comma_parsed_accurately(self) -> None:
        target_ts = int(datetime(2026, 10, 21, 7, 28, 0, tzinfo=timezone.utc).timestamp())
        now = float(target_ts - 30)
        exc = RuntimeError("HTTP 429: Too Many Requests\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT")
        info = parse_rate_limit_info(exc, clock_fn=lambda: now, reset_buffer_seconds=2.0)
        self.assertEqual(info["reset_epoch"], target_ts)
        self.assertAlmostEqual(info["wait_seconds"], 32.0)

        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise exc
            return "ok-http-date"

        res = run_with_transient_retry(
            op,
            attempts=2,
            sleep_fn=sleeps.append,
            clock_fn=lambda: now,
            max_rate_limit_wait_seconds=60.0,
            reset_buffer_seconds=2.0,
        )
        self.assertEqual(res, "ok-http-date")
        self.assertEqual(sleeps, [32.0])

    def test_non_finite_env_and_retry_after_inf_are_rejected(self) -> None:
        for raw_val in ("inf", "-inf", "nan", "-10"):
            with mock.patch.dict(os.environ, {"AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS": raw_val}):
                self.assertEqual(
                    _env_float("AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS", DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS),
                    DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
                )
        for bad_retry in ("Retry-After: inf", "Retry-After: nan", "Retry-After: -inf"):
            with self.subTest(bad_retry=bad_retry):
                info = parse_rate_limit_info(
                    RuntimeError(f"HTTP 429: Too Many Requests; {bad_retry}"),
                    clock_fn=lambda: 1000.0,
                )
                self.assertIsNone(info["wait_seconds"])
                self.assertIsNone(info["reset_epoch"])


if __name__ == "__main__":
    unittest.main()
