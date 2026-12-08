"""Unit tests for the unified GitHub rate-limit guard and SHA->PR cache in gh_transient_retry."""
from __future__ import annotations

import json
import unittest

from scripts.ci.gh_transient_retry import (
    RateLimitExceededError,
    RateLimitExhaustedError,
    check_github_rate_limit_budget,
    check_rate_limit_budget,
    clear_commit_pr_cache,
    enrich_pr_with_rest_fallback,
    get_commit_pr_cache_stats,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_hints,
    resolve_pr_number_by_commit_sha,
    run_with_transient_retry,
)


class UnifiedRateLimitGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        clear_commit_pr_cache()

    def test_exception_alias_and_classification(self) -> None:
        self.assertIs(RateLimitExceededError, RateLimitExhaustedError)
        self.assertTrue(is_rate_limit_error(RuntimeError("HTTP 429: Too Many Requests")))
        self.assertTrue(is_rate_limit_error(RuntimeError("HTTP 403: API rate limit exceeded")))
        self.assertFalse(is_rate_limit_error(RuntimeError("HTTP 403: Resource not accessible by integration")))
        self.assertFalse(is_rate_limit_error(RuntimeError("HTTP 401 Unauthorized")))
        err = RateLimitExhaustedError("capped", retry_after_seconds=120.0, resource="core")
        self.assertTrue(is_rate_limit_error(err))
        self.assertFalse(is_transient_error(err))

    def test_http_429_classified_as_secondary_with_backoff_floor(self) -> None:
        hints = parse_rate_limit_hints("HTTP 429: Too Many Requests")
        self.assertTrue(hints["is_secondary"])
        sleeps: list[float] = []
        calls = 0

        def flaky() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 429: Too Many Requests")
            return "ok"

        res = run_with_transient_retry(
            flaky, attempts=3, backoff_seconds=0.5, jitter_ratio=0.0,
            secondary_rate_limit_backoff_seconds=15.0, rate_limit_max_wait_seconds=90.0,
            sleep_fn=sleeps.append, rand_fn=lambda: 0.0,
        )
        self.assertEqual(res, "ok")
        self.assertEqual(sleeps, [15.0])

    def test_fail_fast_when_retry_after_or_reset_exceeds_cap(self) -> None:
        sleeps: list[float] = []
        with self.assertRaises(RateLimitExhaustedError) as ctx:
            run_with_transient_retry(
                lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: API rate limit exceeded (Retry-After: 300)")),
                attempts=3, rate_limit_max_wait_seconds=60.0, sleep_fn=sleeps.append,
            )
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx.exception.retry_after_seconds, 300.0)
        self.assertEqual(ctx.exception.wait_seconds, 300.0)

    def test_cumulative_wait_budget_enforced_across_attempts(self) -> None:
        sleeps: list[float] = []
        with self.assertRaises(RateLimitExhaustedError):
            run_with_transient_retry(
                lambda: (_ for _ in ()).throw(RuntimeError("HTTP 429: Too Many Requests")),
                attempts=4, backoff_seconds=0.5, jitter_ratio=0.0,
                secondary_rate_limit_backoff_seconds=20.0, rate_limit_max_wait_seconds=50.0,
                sleep_fn=sleeps.append, rand_fn=lambda: 0.0,
            )
        # Attempt 1 sleeps 20s; attempt 2 needs 40s (cumulative 60s > 50s cap) -> fail fast
        self.assertEqual(sleeps, [20.0])

    def test_reset_aware_recovery_with_rate_limit_probe(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 403: API rate limit exceeded")
            return "recovered"

        res = run_with_transient_retry(
            op, attempts=3, backoff_seconds=0.5, jitter_ratio=0.0,
            rate_limit_max_wait_seconds=60.0, reset_buffer_seconds=2.0,
            rate_limit_query_fn=lambda: {"resources": {"core": {"remaining": 0, "reset": 1020}}},
            clock_fn=lambda: 1000.0, sleep_fn=sleeps.append, rand_fn=lambda: 0.0,
        )
        self.assertEqual(res, "recovered")
        self.assertEqual(sleeps, [22.0])

    def test_rest_amplification_blocked_on_secondary_and_core_rate_limit(self) -> None:
        rest_calls = 0

        def rest_fn() -> dict:
            nonlocal rest_calls
            rest_calls += 1
            return {"headRefOid": "a" * 40}

        with self.assertRaises(RateLimitExhaustedError):
            enrich_pr_with_rest_fallback(
                lambda: (_ for _ in ()).throw(RateLimitExhaustedError("429", is_secondary=True)),
                rest_fn,
            )
        with self.assertRaises(RateLimitExhaustedError):
            enrich_pr_with_rest_fallback(
                lambda: (_ for _ in ()).throw(RateLimitExhaustedError("core exhausted", resource="core", is_secondary=False)),
                rest_fn,
            )
        self.assertEqual(rest_calls, 0)

        # GraphQL-only primary rate limit still allows single REST fallback
        result = enrich_pr_with_rest_fallback(
            lambda: (_ for _ in ()).throw(RateLimitExhaustedError("gql exhausted", resource="graphql", is_secondary=False)),
            rest_fn,
        )
        self.assertEqual(result["headRefOid"], "a" * 40)
        self.assertEqual(rest_calls, 1)

    def test_preflight_budget_check_waits_or_fails_fast(self) -> None:
        sleeps: list[float] = []
        low_payload = json.dumps({"resources": {"core": {"remaining": 10, "reset": 1025}, "graphql": {"remaining": 200, "reset": 1050}}})
        ok_payload = json.dumps({"resources": {"core": {"remaining": 5000, "reset": 4625}, "graphql": {"remaining": 5000, "reset": 4650}}})
        probes = iter([low_payload, ok_payload])
        snap = check_github_rate_limit_budget(
            lambda _cmd: next(probes), min_core_remaining=100, min_graphql_remaining=50,
            max_wait_seconds=60.0, reset_buffer_seconds=1.0, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, log_fn=lambda _m: None,
        )
        self.assertIsNotNone(snap)
        self.assertEqual(snap["core"]["remaining"], 5000)
        self.assertEqual(sleeps, [26.0])

        # Fail closed when post-wait re-query still shows exhausted quota
        with self.assertRaises(RateLimitExhaustedError):
            check_github_rate_limit_budget(
                lambda _cmd: low_payload, min_core_remaining=100, min_graphql_remaining=50,
                max_wait_seconds=60.0, reset_buffer_seconds=1.0, sleep_fn=lambda _s: None, clock_fn=lambda: 1000.0, log_fn=lambda _m: None,
            )

        with self.assertRaises(RateLimitExhaustedError):
            check_rate_limit_budget(
                lambda _cmd: low_payload, resource="core", min_remaining=100,
                max_wait_seconds=10.0, sleep_fn=sleeps.append, now_fn=lambda: 1000.0,
            )

        # Fail closed on probe transport error or missing required bucket
        with self.assertRaises(RuntimeError):
            check_github_rate_limit_budget(
                lambda _cmd: (_ for _ in ()).throw(RuntimeError("HTTP 401 Unauthorized")),
                sleep_fn=lambda _s: None, log_fn=lambda _m: None,
            )
        with self.assertRaisesRegex(ValueError, "missing graphql bucket"):
            check_github_rate_limit_budget(
                lambda _cmd: json.dumps({"resources": {"core": {"remaining": 5000, "reset": 2000}}}),
                sleep_fn=lambda _s: None, log_fn=lambda _m: None,
            )

    def test_github_cli_production_adapter_probes_rate_limit_on_primary_403(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/test")
        sleeps: list[float] = []
        calls: list[list[str]] = []
        op_attempts = 0

        def fake_run(args, **_kw):
            nonlocal op_attempts
            cmd = list(args)
            calls.append(cmd)
            if cmd == ["gh", "api", "rate_limit"]:
                return json.dumps({"resources": {"core": {"remaining": 0, "reset": 1020}}})
            op_attempts += 1
            if op_attempts == 1:
                raise RuntimeError("HTTP 403: API rate limit exceeded")
            return json.dumps({"check_runs": []})

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append), \
             mock.patch("scripts.ci.gh_transient_retry.time.time", return_value=1000.0):
            self.assertEqual(gh.get_check_runs("abc"), [])
        self.assertIn(["gh", "api", "rate_limit"], calls)
        self.assertEqual(sleeps, [21.0])

    def test_commit_pr_cache_normalizes_key_and_avoids_duplicate_calls(self) -> None:
        sha = "A" * 40
        calls = 0

        def fake_run(_cmd) -> str:
            nonlocal calls
            calls += 1
            return json.dumps([[{"number": 2949, "merged_at": "2026-12-08T00:00:00Z", "merge_commit_sha": sha.lower()}]])

        pr1 = resolve_pr_number_by_commit_sha("OahCom/Repo", sha, fake_run, use_cache=True)
        pr2 = resolve_pr_number_by_commit_sha("oahcom/repo", sha.lower(), fake_run, use_cache=True)
        self.assertEqual((pr1, pr2), (2949, 2949))
        self.assertEqual(calls, 1)
        self.assertEqual(get_commit_pr_cache_stats(), {"hits": 1, "misses": 1, "size": 1})


if __name__ == "__main__":
    unittest.main()
