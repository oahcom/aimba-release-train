#!/usr/bin/env python3
"""Behavioral contract tests for transient retry, rate-limit recovery, REST fallback, clone safety, and so-mcp cooldown."""
from __future__ import annotations

import io
import json
import math
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp
import owner_gate_state as ra
from scripts.ci import release_train as rt
from scripts.ci import release_train_status
import scripts.ci.gh_transient_retry as gtr
from scripts.ci.gh_transient_retry import (
    DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_JITTER_RATIO,
    RateLimitExceededError,
    check_github_rate_limit_budget,
    enrich_pr_with_rest_fallback,
    is_not_found_error,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_info,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
from scripts.ci.release_train import GitHubCLI, wait_for_required_checks
from scripts.ci.release_train_selection import bisect_batch

_REPO = "oahcom/AiMemoryBrainArchitecture"


class _RunCancelledError(BaseException):
    """Simulated BaseException cancellation signal that must never be swallowed."""


def _fail_once(msg: str):
    calls = 0

    def _op() -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError(msg)
        return "ok"

    return _op


def _budget_json(core_rem: int, core_reset: int, gql_rem: int, gql_reset: int) -> str:
    return json.dumps({
        "resources": {
            "core": {"limit": 5000, "remaining": core_rem, "reset": core_reset},
            "graphql": {"limit": 5000, "remaining": gql_rem, "reset": gql_reset},
        }
    })


class TestRetryClassifierAndBackoff(unittest.TestCase):
    def test_transient_rate_limit_not_found_and_never_retry_matrix(self) -> None:
        transient_msgs = (
            'Post "https://api.github.com/graphql": EOF',
            'Get "https://api.github.com/repos/oahcom/repo/commits/abc/check-runs?per_page=100": EOF',
            "unexpected EOF",
            "net/http: TLS handshake timeout",
            "GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
            "read tcp 127.0.0.1:12345->127.0.0.1:7897: connection reset by peer",
            "write: broken pipe",
            "HTTP 502: Bad Gateway",
            "HTTP 503 Service Unavailable",
            "HTTP 504 Gateway Timeout",
            "http2: GOAWAY received from api.github.com",
            "TLS connection error",
            "request timeout",
            "unexpected end of JSON input",
            "Command failed (1): gh api --paginate --slurp repos/oahcom/repo/pulls\nunexpected end of JSON input",
            "UNEXPECTED END OF JSON INPUT",
            "unexpected end of stream",
        )
        for msg in transient_msgs:
            with self.subTest(transient=msg):
                self.assertTrue(is_transient_error(RuntimeError(msg)))
                self.assertFalse(is_rate_limit_error(RuntimeError(msg)))
        self.assertTrue(is_transient_error(subprocess.TimeoutExpired(["gh"], 10)))
        self.assertFalse(is_rate_limit_error(subprocess.TimeoutExpired(["gh"], 10)))

        rate_limit_msgs = (
            "HTTP 429: Too Many Requests",
            "429 Too Many Requests",
            "too many requests",
            "HTTP 403: API rate limit exceeded",
            "HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0",
            "HTTP 403: You have exceeded a secondary rate limit",
            "HTTP 403: abuse detection",
            "gh: API rate limit already exceeded for user ID 12345 (graphql)",
        )
        for msg in rate_limit_msgs:
            with self.subTest(rate_limit=msg):
                self.assertTrue(is_rate_limit_error(RuntimeError(msg)))
                self.assertFalse(is_transient_error(RuntimeError(msg)))

        never_retry = (
            "gh: Bad Request (HTTP 400)",
            "HTTP 401: Unauthorized",
            "gh: Resource not accessible by integration (HTTP 403)",
            "Resource not accessible by personal access token (HTTP 403)",
            "HTTP 403: Forbidden",
            "Must have admin rights (HTTP 403)",
            "gh: Not Found (HTTP 404)",
            "HTTP 422: Unprocessable Entity",
            "x509: certificate signed by unknown authority",
            "GnuTLS: certificate verification failed: untrusted issuer",
            "thereof no match",
            "invalid timeout value in config",
            "tls option requires cert path",
            "remote: Permission to oahcom/repo.git denied",
            "failed to push some refs: non-fast-forward",
            "rejected: stale info",
            "GH006: Protected branch update failed",
            "invalid character '<' looking for beginning of value",
            "json: cannot unmarshal string into Go value of type int",
            "Expecting value: line 1 column 1 (char 0)",
            "HTTP 422: Unprocessable Entity: unexpected end of JSON input",
            "HTTP 403: Resource not accessible by integration (branch fix/6-rate-limit-recovery)",
            "gh pr view --branch fix/rate-limit: HTTP 403 Forbidden",
            "HTTP 404: branch fix/rate-limit-bug not found",
            "fatal: couldn't find remote ref fix/rate_limit_test",
        )
        for msg in never_retry:
            with self.subTest(never_retry=msg):
                exc = RuntimeError(msg)
                self.assertFalse(is_transient_error(exc))
                self.assertFalse(is_rate_limit_error(exc))

        self.assertTrue(is_not_found_error("gh: Not Found (HTTP 404)"))
        self.assertTrue(is_not_found_error("release not found"))
        for non_404 in (
            'Post "https://api.github.com/graphql": EOF',
            "HTTP 500: Internal Server Error - not found",
            "HTTP 502 Bad Gateway: resource not found",
            "HTTP 403 Forbidden: endpoint not found",
            "HTTP 429: Not Found",
            "HTTP 403: API rate limit exceeded",
            "HTTP 403: secondary rate limit",
            "connection reset by peer: Not Found",
        ):
            self.assertFalse(is_not_found_error(non_404))

    def test_backoff_jitter_param_validation_and_cancellation_passthrough(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def flaky() -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise RuntimeError("unexpected EOF")
            return "ok"

        self.assertEqual(
            run_with_transient_retry(flaky, attempts=3, backoff_seconds=0.5, jitter_ratio=0.2, sleep_fn=sleeps.append, rand_fn=lambda: 0.5),
            "ok",
        )
        self.assertEqual((calls, sleeps), (3, [0.55, 1.1]))

        # Truncated JSON recovers on retry; non-transient 422 and JSON syntax fail immediately
        sleeps.clear()
        self.assertEqual(
            run_with_transient_retry(_fail_once("unexpected end of JSON input"), attempts=3, backoff_seconds=0.1, sleep_fn=sleeps.append, rand_fn=lambda: 0.5),
            "ok",
        )
        self.assertEqual(len(sleeps), 1)
        for fatal in ("gh: Unprocessable Entity (HTTP 422)", "invalid character '<' looking for beginning of value"):
            sleeps.clear()
            with self.assertRaises(RuntimeError):
                run_with_transient_retry(lambda m=fatal: (_ for _ in ()).throw(RuntimeError(m)), attempts=3, sleep_fn=sleeps.append)
            self.assertEqual(sleeps, [])

        # Invalid attempts fail fast with ValueError
        for bad_att in (True, False, 0, -1, 101, 1.5):
            with self.assertRaises(ValueError):
                run_with_transient_retry(lambda: "ok", attempts=bad_att)  # type: ignore[arg-type]

        # Non-finite / negative / bool / huge backoff, jitter, rand_fn fall back safely; extreme backoff caps cleanly
        for bad_b in (float("inf"), float("-inf"), float("nan"), -1.0, True, False, 10**10000):
            sleeps = []
            self.assertEqual(run_with_transient_retry(_fail_once("unexpected EOF"), attempts=2, backoff_seconds=bad_b, jitter_ratio=0.0, sleep_fn=sleeps.append), "ok")
            self.assertEqual(sleeps, [DEFAULT_TRANSIENT_BACKOFF_SECONDS])
        for bad_j in (float("nan"), float("inf"), float("-inf"), -0.5, True, False, 10**10000):
            sleeps = []
            self.assertEqual(run_with_transient_retry(_fail_once("HTTP 502: Bad Gateway"), attempts=2, backoff_seconds=1.0, jitter_ratio=bad_j, sleep_fn=sleeps.append, rand_fn=lambda: 0.5), "ok")
            self.assertEqual(sleeps, [1.0 + DEFAULT_TRANSIENT_JITTER_RATIO * 0.5])
        for bad_r in (lambda: True, lambda: False, lambda: 10**10000):
            sleeps = []
            self.assertEqual(run_with_transient_retry(_fail_once("unexpected EOF"), attempts=2, backoff_seconds=1.0, jitter_ratio=0.5, sleep_fn=sleeps.append, rand_fn=bad_r), "ok")
            self.assertEqual(sleeps, [1.0])
        sleeps = []
        with self.assertRaisesRegex(RuntimeError, "EOF"):
            run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError("unexpected EOF")), attempts=3, backoff_seconds=1e308, jitter_ratio=0.5, sleep_fn=sleeps.append, rand_fn=lambda: 0.5)
        self.assertEqual(sleeps, [DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS, DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS])

        # BaseException cancellation propagates without retry or REST fallback
        cancel_calls = 0

        def _cancelled() -> str:
            nonlocal cancel_calls
            cancel_calls += 1
            raise _RunCancelledError("cancelled")

        with self.assertRaises(_RunCancelledError):
            run_with_transient_retry(_cancelled, attempts=5, sleep_fn=lambda _s: None)
        self.assertEqual(cancel_calls, 1)
        fb = mock.Mock(return_value={})
        with self.assertRaises(_RunCancelledError):
            enrich_pr_with_rest_fallback(_cancelled, fb)
        fb.assert_not_called()


class TestRateLimitRecoveryAndBudget(unittest.TestCase):
    def test_reset_aware_wait_long_reset_fail_fast_and_cumulative_budget(self) -> None:
        sleeps: list[float] = []
        logs: list[str] = []
        res = run_with_transient_retry(
            _fail_once("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1050"),
            attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0,
            max_rate_limit_wait_seconds=120.0, reset_buffer_seconds=2.0, log_fn=logs.append,
        )
        self.assertEqual((res, sleeps), ("ok", [52.0]))
        self.assertTrue(any("decision=wait" in line for line in logs))

        # No-header primary + GraphQL primary recover via rate_limit_query_fn
        sleeps.clear()
        res2 = run_with_transient_retry(
            _fail_once("HTTP 403: API rate limit exceeded"),
            attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: 2000.0,
            max_rate_limit_wait_seconds=60.0, reset_buffer_seconds=2.0,
            rate_limit_query_fn=lambda: {"resources": {"core": {"limit": 5000, "remaining": 0, "reset": 2030}, "graphql": {"limit": 5000, "remaining": 4000, "reset": 2500}}},
        )
        self.assertEqual((res2, sleeps), ("ok", [32.0]))

        gql_err = RuntimeError("gh: API rate limit already exceeded for user ID 12345 (graphql)")
        gql_info = parse_rate_limit_info(gql_err, clock_fn=lambda: 1000.0)
        self.assertEqual((gql_info["is_primary"], gql_info["is_secondary"], gql_info["resource"]), (True, False, "graphql"))
        sleeps.clear()
        res3 = run_with_transient_retry(
            _fail_once(str(gql_err)),
            attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0,
            max_rate_limit_wait_seconds=60.0, reset_buffer_seconds=2.0,
            rate_limit_query_fn=lambda: {"resources": {"core": {"limit": 5000, "remaining": 4000, "reset": 2000}, "graphql": {"limit": 5000, "remaining": 0, "reset": 1025}}},
        )
        self.assertEqual((res3, sleeps), ("ok", [27.0]))

        # Long reset fails fast without sleep and exposes metadata
        sleeps.clear()
        logs.clear()
        with self.assertRaises(RateLimitExceededError) as ctx:
            run_with_transient_retry(
                lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 2800")),
                attempts=3, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, max_rate_limit_wait_seconds=120.0, log_fn=logs.append,
            )
        self.assertEqual((sleeps, ctx.exception.reset_epoch, ctx.exception.remaining), ([], 2800, 0))
        self.assertAlmostEqual(ctx.exception.wait_seconds or 0.0, 1802.0)
        self.assertTrue(any("decision=fail_fast" in line for line in logs))

        # Cumulative wait exceeding budget fails fast on second wait
        sleeps.clear()
        seq = iter([RuntimeError("HTTP 429: Too Many Requests; Retry-After: 60"), RuntimeError("HTTP 429: Too Many Requests; Retry-After: 50")])
        with self.assertRaises(RateLimitExceededError) as ctx2:
            run_with_transient_retry(lambda: (_ for _ in ()).throw(next(seq)), attempts=4, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, max_rate_limit_wait_seconds=100.0)
        self.assertEqual(sleeps, [60.0])
        self.assertAlmostEqual(ctx2.exception.wait_seconds or 0.0, 110.0)

        # Secondary rate limit without header uses safe baseline and respects budget / extreme values
        sleeps.clear()
        self.assertEqual(
            run_with_transient_retry(_fail_once("HTTP 403: You have exceeded a secondary rate limit"), attempts=2, backoff_seconds=0.5, sleep_fn=sleeps.append, rand_fn=lambda: 0.0, max_rate_limit_wait_seconds=120.0),
            "ok",
        )
        self.assertEqual(sleeps, [DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS])
        sleeps.clear()
        with self.assertRaises(RateLimitExceededError):
            run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: You have exceeded a secondary rate limit")), attempts=4, secondary_backoff_seconds=15.0, max_rate_limit_wait_seconds=40.0, sleep_fn=sleeps.append, rand_fn=lambda: 0.0)
        self.assertEqual(sleeps, [15.0])
        with self.assertRaises(RateLimitExceededError):
            run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: secondary rate limit")), attempts=2, secondary_backoff_seconds=1e308, max_rate_limit_wait_seconds=120.0, sleep_fn=lambda _s: None)

    def test_header_parsing_rfc7231_and_numeric_boundaries(self) -> None:
        # RFC 7231 HTTP-date Retry-After
        target_ts = int(datetime(2026, 10, 21, 7, 28, 0, tzinfo=timezone.utc).timestamp())
        now = float(target_ts - 30)
        msg = "HTTP 429: Too Many Requests\nRetry-After: Wed, 21 Oct 2026 07:28:00 GMT"
        info = parse_rate_limit_info(RuntimeError(msg), clock_fn=lambda: now, reset_buffer_seconds=2.0)
        self.assertEqual(info["reset_epoch"], target_ts)
        self.assertAlmostEqual(info["wait_seconds"], 32.0)
        sleeps: list[float] = []
        self.assertEqual(run_with_transient_retry(_fail_once(msg), attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: now, max_rate_limit_wait_seconds=60.0, reset_buffer_seconds=2.0), "ok")
        self.assertEqual(sleeps, [32.0])

        # Reject malformed, overlong, and non-finite header tokens
        for bad in ("12.5", "-123", "+123", "12abc", "1" * 21, "\u0661\u0662\u0663", "9" * 5000):
            info_r = parse_rate_limit_info(RuntimeError(f"HTTP 403: API rate limit exceeded; X-RateLimit-Reset: {bad}"), clock_fn=lambda: 1000.0)
            self.assertEqual((info_r["reset_epoch"], info_r["wait_seconds"]), (None, None))
            info_rem = parse_rate_limit_info(RuntimeError(f"HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: {bad}"), clock_fn=lambda: 1000.0)
            self.assertIsNone(info_rem["remaining"])
        for bad_ra in ("inf", "nan", "-inf"):
            info_ra = parse_rate_limit_info(RuntimeError(f"HTTP 429: Too Many Requests; Retry-After: {bad_ra}"), clock_fn=lambda: 1000.0)
            self.assertEqual((info_ra["wait_seconds"], info_ra["reset_epoch"]), (None, None))

        # 20-digit leading-zero and uint64 boundaries + out-of-range reset never overflow
        for token, exp_epoch, exp_wait in (("00000000000000001050", 1050, 52.0), ("9" * 20, int("9" * 20), None), (str(2**64 - 1), 2**64 - 1, None), (str(2**64), 2**64, None)):
            info_b = parse_rate_limit_info(RuntimeError(f"HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: {'0' * 20}; X-RateLimit-Reset: {token}"), clock_fn=lambda: 1000.0, reset_buffer_seconds=2.0)
            self.assertEqual((info_b["remaining"], info_b["reset_epoch"]), (0, exp_epoch))
            self.assertIsNotNone(info_b["wait_seconds"])
            if exp_wait is not None:
                self.assertAlmostEqual(info_b["wait_seconds"], exp_wait)
        for extreme in ("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1700000000000", "HTTP 429: Too Many Requests; Retry-After: 1e308"):
            sleeps, logs = [], []
            with self.assertRaises(RateLimitExceededError):
                run_with_transient_retry(lambda m=extreme: (_ for _ in ()).throw(RuntimeError(m)), attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, max_rate_limit_wait_seconds=120.0, log_fn=logs.append)
            self.assertEqual(sleeps, [])
            self.assertTrue(any("epoch:" in line for line in logs))

        # Abnormal reset_buffer_seconds and abnormal/raising clock_fn fall back safely
        exc_reset = RuntimeError("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1050")
        for bad_buf in (float("inf"), float("nan"), -3.0, True, False, 10**10000):
            info_buf = parse_rate_limit_info(exc_reset, clock_fn=lambda: 1000.0, reset_buffer_seconds=bad_buf)
            self.assertAlmostEqual(info_buf["wait_seconds"], 50.0 + DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)
        abnormal_clocks = (
            lambda: float("inf"), lambda: float("-inf"), lambda: float("nan"), lambda: True, lambda: False, lambda: 10**10000,
            lambda: (_ for _ in ()).throw(RuntimeError("clock unavailable")),
        )
        with mock.patch("scripts.ci.gh_transient_retry.time.time", return_value=1000.0):
            for bad_clock in abnormal_clocks:
                info_c = parse_rate_limit_info(exc_reset, clock_fn=bad_clock, reset_buffer_seconds=float("inf"))
                self.assertTrue(math.isfinite(info_c["wait_seconds"]))
                self.assertAlmostEqual(info_c["wait_seconds"], 52.0)

    def test_rate_limit_budget_preflight_validation_and_main_gate(self) -> None:
        ok_p = _budget_json(4500, 2000, 4800, 2000)
        low_short = _budget_json(10, 1040, 4000, 2000)
        low_long = _budget_json(4000, 2000, 5, 3600)

        sleeps: list[float] = []
        r_ok = check_github_rate_limit_budget(lambda _c: ok_p, min_core_remaining=100, min_graphql_remaining=50, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0)
        self.assertEqual((r_ok["ok"], r_ok["waited_seconds"], sleeps), (True, 0.0, []))

        responses = iter([low_short, ok_p])
        logs: list[str] = []
        r_wait = check_github_rate_limit_budget(lambda _c: next(responses), min_core_remaining=100, min_graphql_remaining=50, max_wait_seconds=120.0, reset_buffer_seconds=2.0, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, log_fn=logs.append)
        self.assertEqual((r_wait["ok"], sleeps), (True, [42.0]))
        self.assertTrue(any("decision=wait" in line for line in logs))

        sleeps.clear()
        with self.assertRaises(RateLimitExceededError) as ctx:
            check_github_rate_limit_budget(lambda _c: low_long, min_core_remaining=100, min_graphql_remaining=50, max_wait_seconds=120.0, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0)
        self.assertEqual((sleeps, ctx.exception.resource, ctx.exception.reset_epoch), ([], "graphql", 3600))

        # Invalid explicit thresholds fail fast without calling run_fn or sleep_fn
        def _forbid(*_a: object, **_k: object) -> str:
            raise AssertionError("side effect forbidden on invalid threshold")

        for bad in (True, False, -1, 1.5, 1.0, float("nan"), float("inf"), float("-inf"), "10"):
            for kw in ({"min_core_remaining": bad}, {"min_graphql_remaining": bad}):
                with self.assertRaises(ValueError):
                    check_github_rate_limit_budget(_forbid, sleep_fn=_forbid, **kw)  # type: ignore[arg-type]
        for bad in (True, False, -0.1, -1, float("nan"), float("inf"), float("-inf"), 10**10000, "10"):
            for kw in ({"max_wait_seconds": bad}, {"reset_buffer_seconds": bad}):
                with self.assertRaises(ValueError):
                    check_github_rate_limit_budget(_forbid, sleep_fn=_forbid, **kw)  # type: ignore[arg-type]

        # Bad env vars fall back safely when explicit args are omitted
        bad_env = {"AIMBA_MIN_CORE_RATE_LIMIT": "-5", "AIMBA_MIN_GRAPHQL_RATE_LIMIT": "bad", "AIMBA_MAX_RATE_LIMIT_WAIT_SECONDS": "nan"}
        with mock.patch.dict(os.environ, bad_env, clear=False):
            r_env = check_github_rate_limit_budget(lambda _c: _budget_json(200, 2000, 200, 2000))
        self.assertEqual((r_env["ok"], r_env["waited_seconds"]), (True, 0.0))

        # main() blocks before run_release_train when budget exhausted
        with mock.patch.object(rt, "check_github_rate_limit_budget", side_effect=RateLimitExceededError("budget exhausted", resource="core", remaining=0, reset_epoch=9999)) as b_mock, \
             mock.patch.object(rt, "run_release_train") as t_mock:
            self.assertEqual(rt.main(["--dry-run"]), rt.BLOCKED_EXIT_CODE)
        b_mock.assert_called_once()
        t_mock.assert_not_called()

        # Dual-alias singleton holds and legacy helpers module is absent
        self.assertIs(sys.modules["gh_transient_retry"], sys.modules["scripts.ci.gh_transient_retry"])
        self.assertNotIn("gh_transient_retry_helpers", sys.modules)
        self.assertNotIn("scripts.ci.gh_transient_retry_helpers", sys.modules)


class TestGitHubCLIStatusRestAndCloneRetry(unittest.TestCase):
    def test_check_runs_and_polling_5xx_backoff_timeout_reset_and_4xx_fail_closed(self) -> None:
        gh = GitHubCLI(_REPO)
        payload = json.dumps({"total_count": 1, "check_runs": [{"id": 7, "name": "rt-gates", "status": "completed", "conclusion": "success"}]})
        for errs in (
            [RuntimeError('Get "...": EOF')],
            [RuntimeError("gh: HTTP 503")] * 4,
            [RuntimeError("HTTP 429: Too Many Requests")],
            [RuntimeError("HTTP 403: API rate limit exceeded; Retry-After: 5")],
        ):
            with mock.patch.object(gh, "_run", side_effect=[*errs, payload]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                runs = gh.get_check_runs("a" * 40)
            self.assertEqual((runs[0]["name"], rm.call_count, sm.call_count), ("rt-gates", len(errs) + 1, len(errs)))
        for fatal in ("gh: Not Found (HTTP 404)", "HTTP 403: Resource not accessible by integration"):
            with mock.patch.object(gh, "_run", side_effect=RuntimeError(fatal)) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                with self.assertRaises(RuntimeError):
                    gh.get_check_runs("a" * 40)
            self.assertEqual(rm.call_count, 1)
            sm.assert_not_called()

        # wait_for_required_checks: 503/502 backoff, pending resets counter, 504 recovers
        pending = [{"id": 1, "name": "rt-gates", "status": "in_progress", "conclusion": None, "app": {"id": 15368}}]
        passed = [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        now, sleeps = [0.0], []
        seq = iter([RuntimeError("gh: HTTP 503"), RuntimeError("gh: HTTP 502"), pending, RuntimeError("gh: HTTP 504"), passed])

        def fetch_seq(_sha: str):
            item = next(seq)
            if isinstance(item, Exception):
                raise item
            return item

        ok, details = wait_for_required_checks(
            fetch_seq, "a" * 40, required=("rt-gates",), timeout_seconds=600, poll_interval_seconds=20,
            max_transient_timeouts=3, sleep_fn=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)), clock_fn=lambda: now[0],
        )
        self.assertEqual((ok, details, sleeps), (True, [], [20.0, 40.0, 20.0, 20.0]))

        # Exhausting max_transient_timeouts fails closed
        now, sleeps = [0.0], []
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(RuntimeError, r"transient timeout limit exceeded \(3\)"):
            wait_for_required_checks(
                lambda _s: (_ for _ in ()).throw(RuntimeError("gh: HTTP 503")), "b" * 40, required=("rt-gates",),
                timeout_seconds=1000, poll_interval_seconds=20, max_transient_timeouts=3,
                sleep_fn=lambda s: (sleeps.append(s), now.__setitem__(0, now[0] + s)), clock_fn=lambda: now[0],
            )
        self.assertEqual(sleeps, [20.0, 40.0, 80.0])

        # Non-transient 4xx and unreadable check-runs fail immediately without sleep
        for msg in ("gh: Unauthorized (HTTP 401)", "gh: Forbidden (HTTP 403)", "gh: Not Found (HTTP 404)", "gh: Unprocessable Entity (HTTP 422)"):
            sleeps = []
            with self.assertRaisesRegex(RuntimeError, r"HTTP 4(01|03|04|22)"):
                wait_for_required_checks(lambda _s, m=msg: (_ for _ in ()).throw(RuntimeError(m)), "c" * 40, required=("rt-gates",), sleep_fn=sleeps.append, clock_fn=lambda: 0.0)
            self.assertEqual(sleeps, [])
        with self.assertRaisesRegex(RuntimeError, "unreadable check-runs"):
            wait_for_required_checks(lambda _s: (_ for _ in ()).throw(ValueError("Malformed")), "abc1234deadbe", sleep_fn=lambda _s: None, clock_fn=lambda: 0.0)

        # bisect_batch propagates unreadable check-runs and transport/deadline timeouts without ejecting
        with self.assertRaisesRegex(RuntimeError, "unreadable check-runs"):
            bisect_batch([1, 2], lambda _items: (_ for _ in ()).throw(RuntimeError("unreadable check-runs: boom")))
        for max_t, t_sec in ((1, 600), (10, 5)):
            t = [0.0]
            ejected: list[int] = []
            with redirect_stderr(io.StringIO()), self.assertRaisesRegex(RuntimeError, "timeout"):
                _ok, bad = bisect_batch(
                    [42],
                    lambda _items: wait_for_required_checks(
                        lambda _s: (_ for _ in ()).throw(TimeoutError("timed out")), "c" * 40, required=("rt-gates",),
                        timeout_seconds=t_sec, poll_interval_seconds=5, max_transient_timeouts=max_t,
                        sleep_fn=lambda s: t.__setitem__(0, t[0] + s), clock_fn=lambda: t[0],
                    ),
                )
                ejected.extend(p for p, _ in bad)
            self.assertEqual(ejected, [])

    def test_branch_tag_release_protection_and_eject_retry_contracts(self) -> None:
        gh = GitHubCLI(_REPO, dry_run=False)
        # branch_exists / tag_exists: 404 -> False, EOF/429/secondary retry, permission 403 fail-closed
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("gh: Not Found (HTTP 404)")), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            self.assertFalse(gh.branch_exists("release/2026-12-07"))
        sm.assert_not_called()
        for msg in ("HTTP 429: Too Many Requests", "HTTP 403: You have exceeded a secondary rate limit"):
            with mock.patch.object(gh, "_run", side_effect=[RuntimeError(msg), "{}"]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                self.assertTrue(gh.tag_exists("v2026.12.07"))
            self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Must have admin rights")), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.tag_exists("v2026.12.07")
        sm.assert_not_called()

        # ensure_branch: never POST on EOF lookup; retries POST EOF; 422 idempotency match/mismatch/reread-fail
        with mock.patch.object(gh, "_run", side_effect=RuntimeError('Get "...": EOF')) as rm, mock.patch("scripts.ci.release_train.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertTrue(all("POST" not in c.args[0] for c in rm.call_args_list))
        with mock.patch.object(gh, "branch_exists", return_value=False), mock.patch.object(gh, "_run", side_effect=[RuntimeError('Post "...": EOF'), "{}"]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
            gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        with mock.patch.object(gh, "branch_exists", return_value=False), mock.patch.object(gh, "_run", side_effect=[RuntimeError('Post "...": EOF'), RuntimeError("gh: Reference already exists (HTTP 422)"), json.dumps({"object": {"sha": "deadbeef"}})]), mock.patch("scripts.ci.release_train.time.sleep"):
            gh.ensure_branch("release/2026-12-07", "deadbeef")
        with mock.patch.object(gh, "branch_exists", return_value=False), mock.patch.object(gh, "_run", side_effect=[RuntimeError("gh: Reference already exists (HTTP 422)"), json.dumps({"object": {"sha": "other123"}})]), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "already exists at other123, expected deadbeef"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        sm.assert_not_called()
        with mock.patch.object(gh, "branch_exists", return_value=False), mock.patch.object(gh, "_run", side_effect=[RuntimeError("gh: Reference already exists (HTTP 422)"), RuntimeError('Get "...": EOF'), RuntimeError('Get "...": EOF'), RuntimeError('Get "...": EOF')]), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(sm.call_count, 2)

        # retarget_pr_base, fast_forward_branch, protection PUTs preserve payload and retry transient errors
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), ""]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
            gh.retarget_pr_base(42, "release/2026-12-07")
        self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), "{}"]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
            gh.fast_forward_branch("main", "deadbeef")
        self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        self.assertEqual(json.loads(rm.call_args.kwargs["input_text"]), {"sha": "deadbeef", "force": False})
        for op in (
            lambda: gh.reconcile_main_protection(["rt-gates"]),
            lambda: gh._update_protection("main", allow_force=None, locked=True),
            lambda: gh.reconcile_integration_release_protection("release/2026-12-07", ["rt-gates"], locked=False),
        ):
            with mock.patch.object(gh, "get_branch_protection", return_value={}), mock.patch.object(gh, "_run", side_effect=[RuntimeError("HTTP 429: Too Many Requests"), "{}"]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                op()
            bodies = [c.kwargs.get("input_text") for c in rm.call_args_list]
            self.assertEqual((rm.call_count, sm.call_count, bodies[0] == bodies[1]), (2, 1, True))
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Forbidden")), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.reconcile_integration_release_protection("release/2026-12-07", ["rt-gates"], locked=False)
        sm.assert_not_called()

        # create_github_release: never creates on EOF lookup; never retries gh release create
        with mock.patch.object(gh, "_run", side_effect=RuntimeError('Get "...": EOF')) as rm, mock.patch("scripts.ci.release_train.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.07", "deadbeef", "notes")
        self.assertEqual(rm.call_count, 3)
        calls: list[list[str]] = []

        def fake_rel(args, **_kw):
            calls.append(list(args))
            raise RuntimeError("unexpected EOF" if args[:3] == ["gh", "release", "create"] else "gh: Not Found (HTTP 404)")

        with mock.patch.object(gh, "_run", side_effect=fake_rel), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.07", "deadbeef", "notes")
        self.assertEqual(sum(c[:3] == ["gh", "release", "create"] for c in calls), 1)
        sm.assert_not_called()

        # eject_pr removes ready-for-release, adds release-ejected, comments reason
        with mock.patch("scripts.ci.release_train.subprocess.run") as pm, mock.patch.object(gh, "_run", return_value="") as rm:
            gh.eject_pr(42, "checks failed")
        self.assertIn("ready-for-release", " ".join(str(x) for x in pm.call_args.args[0]))
        self.assertEqual(json.loads(rm.call_args_list[0].kwargs["input_text"]), {"labels": ["release-ejected"]})
        self.assertIn("checks failed", json.loads(rm.call_args_list[1].kwargs["input_text"])["body"])

    def test_status_cli_and_list_ready_prs_rest_fallback_contracts(self) -> None:
        eof = subprocess.CompletedProcess(["gh", "api", "x"], 1, "", 'Get "https://api.github.com/x": EOF')
        ok = subprocess.CompletedProcess(["gh", "api", "x"], 0, '{"number": 1}', "")
        nf = subprocess.CompletedProcess(["gh", "api", "x"], 1, "", "gh: Not Found (HTTP 404)")
        with mock.patch("scripts.ci.release_train_status.subprocess.run", side_effect=[eof, ok]) as rm, mock.patch("scripts.ci.release_train_status.time.sleep") as sm:
            self.assertEqual(release_train_status._gh_api("x"), {"number": 1})
        self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        with mock.patch("scripts.ci.release_train_status.subprocess.run", return_value=nf), mock.patch("scripts.ci.release_train_status.time.sleep") as sm:
            self.assertIsNone(release_train_status._gh_optional("x"))
        sm.assert_not_called()
        for err_s in ("HTTP 502 Bad Gateway: resource not found", 'Get "https://api.github.com/x": EOF'):
            ep = subprocess.CompletedProcess(["gh", "api", "x"], 1, "", err_s)
            with mock.patch("scripts.ci.release_train_status.subprocess.run", return_value=ep) as rm, mock.patch("scripts.ci.release_train_status.time.sleep") as sm:
                with self.assertRaises(RuntimeError):
                    release_train_status._gh_optional("x")
            self.assertEqual((rm.call_count, sm.call_count), (3, 2))

        # enrich_pr_with_rest_fallback blocks rate limit and allows 502
        rest_fn = mock.Mock(return_value={"headRefOid": "abc"})
        with self.assertRaisesRegex(RuntimeError, "rate limit"):
            enrich_pr_with_rest_fallback(lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: API rate limit exceeded")), rest_fn)
        rest_fn.assert_not_called()
        self.assertEqual(enrich_pr_with_rest_fallback(lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502: Bad Gateway")), rest_fn), {"headRefOid": "abc"})

        # list_ready_prs: REST fallback on transient GraphQL; NO REST amplification on rate limit or permission 403
        gh = GitHubCLI(_REPO)
        meta = json.dumps([{"number": 2959, "title": "c", "headRefOid": "old", "baseRefName": "main", "isDraft": False, "labels": []}])
        rest_map = {
            "pulls/2959": json.dumps({"head": {"sha": "newsha"}}),
            "check-runs?per_page=100": json.dumps([{"check_runs": [{"name": "CI", "conclusion": "success", "status": "completed"}]}, {"check_runs": [{"name": "build", "conclusion": None, "status": "in_progress"}]}]),
            "commits/newsha/status": json.dumps([{"statuses": [{"context": "legacy", "state": "success"}]}]),
            "issues/2959/comments?per_page=100": json.dumps([[{"body": "c1"}], [{"body": "c2"}]]),
        }

        def fake_transient(args, **_kw):
            if args[1:3] == ["pr", "list"]:
                return meta
            if args[1:3] == ["pr", "view"]:
                raise RuntimeError("HTTP 502: Bad Gateway")
            for k, v in rest_map.items():
                if k in args[-1]:
                    return v
            raise AssertionError(f"Unexpected REST call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_transient), mock.patch("scripts.ci.release_train.time.sleep") as sm:
            prs = gh.list_ready_prs()
        self.assertEqual((len(prs), prs[0].head_sha, prs[0].comments, sm.call_count), (1, "newsha", ["c1", "c2"], 2))
        self.assertEqual(prs[0].checks, {"CI": "success", "build": "in_progress", "legacy": "success"})

        for rl_err in ("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0", "HTTP 429: Too Many Requests; Retry-After: 300", "HTTP 403: You have exceeded a secondary rate limit; Retry-After: 300"):
            def fake_rl(args, e=rl_err, **_kw):
                if args[1:3] == ["pr", "list"]:
                    return meta
                if args[1:3] == ["pr", "view"]:
                    raise RuntimeError(e)
                if args[:3] == ["gh", "api", "rate_limit"]:
                    return _budget_json(5000, 1800000000, 0, 1800003600)
                raise AssertionError(f"REST amplification forbidden on rate limit: {args}")

            with mock.patch.object(gh, "_run", side_effect=fake_rl), mock.patch("scripts.ci.release_train.time.sleep") as sm:
                with self.assertRaises(RateLimitExceededError):
                    gh.list_ready_prs()
            sm.assert_not_called()

        with mock.patch.object(gh, "_run", side_effect=[meta, RuntimeError("HTTP 403: Resource not accessible by personal access token")]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.list_ready_prs()
        self.assertEqual(rm.call_count, 2)
        sm.assert_not_called()

    def test_git_remote_and_clone_staging_safety(self) -> None:
        gh = GitHubCLI(_REPO)
        for cmd in (["fetch", "origin", "main"], ["push", "--force", "origin", "s:refs/heads/s"]):
            with mock.patch.object(gh, "_run", side_effect=[RuntimeError("GnuTLS recv error (-110)"), ""]) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                gh._git_remote(cmd)
            self.assertEqual((rm.call_count, sm.call_count), (2, 1))
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("! [rejected] main -> main (non-fast-forward)")) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
            with self.assertRaisesRegex(RuntimeError, "non-fast-forward"):
                gh._git_remote(["push", "origin", "abc:refs/heads/main"])
        self.assertEqual(rm.call_count, 1)
        sm.assert_not_called()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Partial staging dir cleaned and retried cleanly
            dest, calls, stages = root / "repo", 0, []

            def fake_clone(args, **_kw):
                nonlocal calls
                calls += 1
                st = Path(args[-1])
                stages.append(st)
                self.assertNotEqual(st, dest)
                if calls == 1:
                    (st / "partial.tmp").write_text("p", encoding="utf-8")
                    raise RuntimeError("GnuTLS recv error (-110): unexpected EOF")
                self.assertEqual(list(st.iterdir()), [])
                (st / "ok.txt").write_text("ok", encoding="utf-8")
                return ""

            with mock.patch.object(gh, "_run", side_effect=fake_clone), mock.patch("scripts.ci.release_train.time.sleep") as sm:
                gh._git_remote(["clone", "--branch", "main", "https://github.com/o/r.git", str(dest)])
            self.assertEqual((calls, sm.call_count, (dest / "ok.txt").is_file()), (2, 1, True))
            self.assertTrue(all(not s.exists() for s in stages))

            # 2. Non-empty dest never retried or deleted
            non_empty = root / "existing"
            non_empty.mkdir()
            (non_empty / "keep.txt").write_text("keep", encoding="utf-8")
            with mock.patch.object(gh, "_run", side_effect=RuntimeError("unexpected EOF")) as rm, mock.patch("scripts.ci.release_train.time.sleep") as sm:
                with self.assertRaisesRegex(RuntimeError, "EOF"):
                    gh._git_remote(["clone", "https://github.com/o/r.git", str(non_empty)])
            self.assertEqual((rm.call_count, (non_empty / "keep.txt").is_file()), (1, True))
            sm.assert_not_called()

            # 3. Concurrent dest creation fails closed without deleting external files
            dest2, st2 = root / "repo2", []

            def concurrent_clone(args, **_kw):
                st = Path(args[-1])
                st2.append(st)
                (st / "cloned.txt").write_text("c", encoding="utf-8")
                dest2.mkdir(parents=True, exist_ok=True)
                (dest2 / "ext.txt").write_text("keep", encoding="utf-8")
                return ""

            with mock.patch.object(gh, "_run", side_effect=concurrent_clone), mock.patch("scripts.ci.release_train.time.sleep") as sm:
                with self.assertRaises(OSError):
                    gh._git_remote(["clone", "https://github.com/o/r.git", str(dest2)])
            self.assertEqual((dest2 / "ext.txt").read_text(encoding="utf-8"), "keep")
            self.assertFalse(st2[0].exists())
            sm.assert_not_called()

            # 4. Staging cleanup failure fails closed (ignore_errors=False)
            sleeps: list[float] = []
            with mock.patch("scripts.ci.gh_transient_retry.shutil.rmtree", side_effect=PermissionError("locked")) as rm_mock:
                with self.assertRaisesRegex(PermissionError, "locked"):
                    run_git_clone_with_retry(["clone", "https://github.com/o/r.git", str(root / "repo3")], lambda _a: (_ for _ in ()).throw(RuntimeError("unexpected EOF")), sleep_fn=sleeps.append)
            self.assertEqual(sleeps, [])
            self.assertFalse(rm_mock.call_args.kwargs.get("ignore_errors", True))

            # 5. Dangling symlink dest never retries or cleans
            dangling = root / "dangling"
            dangling.symlink_to(root / "missing")
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                run_git_clone_with_retry(["clone", "https://github.com/o/r.git", str(dangling)], lambda: (_ for _ in ()).throw(RuntimeError("unexpected EOF")), sleep_fn=sleeps.append)
            self.assertEqual((sleeps, dangling.is_symlink()), ([], True))


class _FakeSoMcpClient:
    def __init__(self, outcomes: list[dict], pages: dict[tuple[str, int | None], dict] | None = None):
        self._outcomes, self._pages = list(outcomes), dict(pages or {})
        self.enqueued: list[dict] = []
        self._jobs: dict[str, dict] = {}

    def enqueue(self, *, principal_id: str, tenant_id: str, operation: str, arguments: dict, idempotency_key: str) -> dict:
        jid = f"job-{len(self.enqueued) + 1}"
        self.enqueued.append({"job_id": jid, "operation": operation, "arguments": dict(arguments)})
        self._jobs[jid] = self._outcomes.pop(0)
        return {"job_id": jid}

    def get_job(self, *, principal_id: str, tenant_id: str, job_id: str) -> dict:
        return self._jobs[job_id]

    def read_session(self, *, principal_id: str, tenant_id: str, conversation_id: str, limit: int = 10, message_id: str | None = None, content_offset: int | None = None) -> dict:
        return self._pages[(conversation_id, content_offset)]


class TestSoMcpRetryableCooldown(unittest.TestCase):
    def test_retryable_cooldown_schedule_retry_after_clamp_and_cid_reuse(self) -> None:
        # Default cooldown schedule [65.0, 80.0] and recovery
        sleeps: list[float] = []
        c1 = _FakeSoMcpClient(
            [{"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}}] * 2
            + [{"status": "succeeded", "result": {"conversation_id": "conv-ok", "account": "acct-2"}}, {"status": "succeeded", "result": {}}],
            {("conv-ok", None): {"messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVE"}]}},
        )
        self.assertEqual(disp._dispatch_with_retry(c1, "p", env={}, create_timeout=60, send_timeout=60, sleep_fn=sleeps.append), ("conv-ok", "acct-2", "APPROVE"))
        self.assertEqual((sleeps, [e["operation"] for e in c1.enqueued]), ([65.0, 80.0], ["session.create"] * 3 + ["session.send"]))

        # Explicit retry_after + nested cooldown_seconds clamp
        sleeps.clear()
        c2 = _FakeSoMcpClient(
            [{"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True, "retry_after": 72}},
             {"status": "failed", "error": {"code": "DEPENDENCY_UNAVAILABLE", "retryable": True, "details": {"cooldown_seconds": 9999}}},
             {"status": "succeeded", "result": {"conversation_id": "conv-ra", "account": "acct-1"}}, {"status": "succeeded", "result": {}}],
            {("conv-ra", None): {"messages": [{"role": "assistant", "message_id": "m1", "content": "OK"}]}},
        )
        self.assertEqual(disp._dispatch_with_retry(c2, "p", env={}, create_timeout=60, send_timeout=60, sleep_fn=sleeps.append), ("conv-ra", "acct-1", "OK"))
        self.assertEqual(sleeps, [72.0, disp.MAX_RETRYABLE_DELAY_SECONDS])

        # session.send retryable error reuses existing cid without new session.create
        sleeps.clear()
        c3 = _FakeSoMcpClient(
            [{"status": "succeeded", "result": {"conversation_id": "conv-reuse", "account": "acct-4"}},
             {"status": "failed", "error": {"code": "DEPENDENCY_UNAVAILABLE", "retryable": True, "retry_after": 45}},
             {"status": "succeeded", "result": {}}],
            {("conv-reuse", None): {"messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVED"}]}},
        )
        self.assertEqual(disp._dispatch_with_retry(c3, "p", env={}, create_timeout=60, send_timeout=60, sleep_fn=sleeps.append), ("conv-reuse", "acct-4", "APPROVED"))
        self.assertEqual((sleeps, [e["operation"] for e in c3.enqueued]), ([45.0], ["session.create", "session.send", "session.send"]))
        self.assertEqual([c3.enqueued[1]["arguments"]["conversation_id"], c3.enqueued[2]["arguments"]["conversation_id"]], ["conv-reuse", "conv-reuse"])

    def test_exhaustion_fatal_codes_outcome_unknown_and_owner_eval_classifier(self) -> None:
        sleeps: list[float] = []
        c_ex = _FakeSoMcpClient([{"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}}] * 3)
        with self.assertRaisesRegex(RuntimeError, r"failed after 3 attempt\(s\).*RESOURCE_EXHAUSTED"):
            disp._dispatch_with_retry(c_ex, "p", env={}, create_timeout=60, send_timeout=60, max_retryable_retries=2, sleep_fn=sleeps.append)
        self.assertEqual((sleeps, len(c_ex.enqueued)), ([65.0, 80.0], 3))

        for err in (
            {"code": "RESOURCE_EXHAUSTED", "retryable": False}, {"code": "RESOURCE_EXHAUSTED"},
            {"code": "UNAUTHENTICATED", "retryable": True}, {"code": "PERMISSION_DENIED", "retryable": True},
            {"code": "INVALID_ARGUMENT", "retryable": True}, {"code": "AUTH_REQUIRED", "retryable": True},
        ):
            sleeps = []
            c_f = _FakeSoMcpClient([{"status": "failed", "error": err}])
            with self.assertRaises(RuntimeError):
                disp._dispatch_with_retry(c_f, "p", env={}, create_timeout=60, send_timeout=60, max_retryable_retries=3, sleep_fn=sleeps.append)
            self.assertEqual((len(c_f.enqueued), sleeps), (1, []))

        sleeps = []
        c_unk = _FakeSoMcpClient([{"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "retryable": True}}])
        with self.assertRaisesRegex(RuntimeError, "OUTCOME_UNKNOWN"):
            disp._dispatch_with_retry(c_unk, "p", env={}, create_timeout=60, send_timeout=60, reuse_session_id="conv-pinned", allow_new_session_on_retry=False, max_retries=3, max_retryable_retries=3, sleep_fn=sleeps.append)
        self.assertEqual(([e["operation"] for e in c_unk.enqueued], sleeps), (["session.send"], []))

        self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "RESOURCE_EXHAUSTED", "retryable": true}')))
        self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "DEPENDENCY_UNAVAILABLE", "retryable": true}')))
        for non_r in (
            '{"code": "RESOURCE_EXHAUSTED", "retryable": false}', '{"code": "RESOURCE_EXHAUSTED"}',
            '{"code": "DEPENDENCY_UNAVAILABLE", "retryable": false}', '{"code": "DEPENDENCY_UNAVAILABLE"}',
            "HTTP 403 Forbidden: RESOURCE_EXHAUSTED", "PermissionError: denied",
        ):
            self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError(non_r)))
            sleeps = []
            with mock.patch.object(ra, "_call_owner_eval_single_attempt", side_effect=RuntimeError(non_r)) as m_call:
                with self.assertRaises(RuntimeError):
                    ra.dispatch_owner_eval_with_retry(["python3", "eval.py"], "p", max_attempts=3, retry_delay_seconds=1.0, sleep_fn=sleeps.append)
            self.assertEqual((m_call.call_count, sleeps), (1, []))


if __name__ == "__main__":
    unittest.main()
