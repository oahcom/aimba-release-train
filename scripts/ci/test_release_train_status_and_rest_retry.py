#!/usr/bin/env python3
"""Unit tests for release_train_status and REST fallback transient retry."""
from __future__ import annotations

import json
import subprocess
import unittest
from unittest import mock

from scripts.ci import release_train_status
from scripts.ci.gh_transient_retry import RateLimitExceededError
from scripts.ci.release_train import GitHubCLI


class TestReleaseTrainStatusTransientRetry(unittest.TestCase):
    def test_gh_api_retries_transient_eof_and_succeeds(self) -> None:
        eof_proc = subprocess.CompletedProcess(
            ["gh", "api", "repos/o/r/pulls/1"],
            1,
            stdout="",
            stderr='Get "https://api.github.com/repos/o/r/pulls/1": EOF',
        )
        ok_proc = subprocess.CompletedProcess(
            ["gh", "api", "repos/o/r/pulls/1"],
            0,
            stdout='{"number": 1}',
            stderr="",
        )
        with mock.patch("scripts.ci.release_train_status.subprocess.run", side_effect=[eof_proc, ok_proc]) as run_mock, \
             mock.patch("scripts.ci.release_train_status.time.sleep") as sleep_mock:
            data = release_train_status._gh_api("repos/o/r/pulls/1")
        self.assertEqual(data, {"number": 1})
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)

    def test_gh_optional_404_returns_none_while_502_not_found_and_eof_raise(self) -> None:
        not_found = subprocess.CompletedProcess(
            ["gh", "api", "x"], 1, stdout="", stderr="gh: Not Found (HTTP 404)"
        )
        with mock.patch("scripts.ci.release_train_status.subprocess.run", return_value=not_found) as run_mock, \
             mock.patch("scripts.ci.release_train_status.time.sleep") as sleep_mock:
            self.assertIsNone(release_train_status._gh_optional("x"))
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

        for stderr_msg in (
            "HTTP 502 Bad Gateway: resource not found",
            'Get "https://api.github.com/repos/o/r/git/ref/tags/v1": EOF',
        ):
            err_proc = subprocess.CompletedProcess(["gh", "api", "x"], 1, stdout="", stderr=stderr_msg)
            with mock.patch("scripts.ci.release_train_status.subprocess.run", return_value=err_proc) as run_mock, \
                 mock.patch("scripts.ci.release_train_status.time.sleep") as sleep_mock:
                with self.assertRaises(RuntimeError):
                    release_train_status._gh_optional("x")
            self.assertEqual(run_mock.call_count, 3)
            self.assertEqual(sleep_mock.call_count, 2)

    def test_get_check_runs_retries_rate_limits_and_fails_closed_on_permission_403(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        payload = json.dumps({"total_count": 1, "check_runs": [{"id": 11, "name": "CI", "status": "completed", "conclusion": "success"}]})
        for message in ("HTTP 429: Too Many Requests", "HTTP 403: API rate limit exceeded; Retry-After: 5"):
            with self.subTest(message=message):
                with mock.patch.object(gh, "_run", side_effect=[RuntimeError(message), payload]) as run_mock, \
                     mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                    self.assertEqual(gh.get_check_runs("abc")[0]["name"], "CI")
                self.assertEqual(run_mock.call_count, 2)
                self.assertEqual(sleep_mock.call_count, 1)
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Resource not accessible by integration")) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.get_check_runs("abc")
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_cleanup_unlock_protection_put_retries_and_preserves_payload(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        for message in ("unexpected EOF", "HTTP 429: Too Many Requests", "HTTP 403: API rate limit exceeded; Retry-After: 3"):
            with self.subTest(message=message):
                with mock.patch.object(gh, "_run", side_effect=[RuntimeError(message), "{}"]) as run_mock, \
                     mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                    gh.reconcile_integration_release_protection(
                        "release/2026-12-07", ["rt-gates"], locked=False,
                    )
                self.assertEqual(run_mock.call_count, 2)
                self.assertEqual(sleep_mock.call_count, 1)
                args, kwargs = run_mock.call_args
                self.assertIn("PUT", args[0])
                self.assertFalse(json.loads(kwargs["input_text"])["lock_branch"])
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Forbidden")) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.reconcile_integration_release_protection(
                    "release/2026-12-07", ["rt-gates"], locked=False,
                )
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_tag_exists_retries_rate_limits_and_fails_closed_on_permission_403(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        for message in ("HTTP 429: Too Many Requests", "HTTP 403: You have exceeded a secondary rate limit"):
            with self.subTest(message=message):
                with mock.patch.object(gh, "_run", side_effect=[RuntimeError(message), "{}"]) as run_mock, \
                     mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                    self.assertTrue(gh.tag_exists("v2026.12.07"))
                self.assertEqual(run_mock.call_count, 2)
                self.assertEqual(sleep_mock.call_count, 1)
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Must have admin rights")) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.tag_exists("v2026.12.07")
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_main_and_update_protection_puts_retry_transient_errors(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        operations = (
            lambda: gh.reconcile_main_protection(["rt-gates"]),
            lambda: gh._update_protection("main", allow_force=None, locked=True),
            lambda: gh.reconcile_integration_release_protection("release/2026-12-07", ["rt-gates"], locked=True),
        )
        for operation in operations:
            with mock.patch.object(gh, "get_branch_protection", return_value={}), \
                 mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), ""]) as run_mock, \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                operation()
            self.assertEqual(run_mock.call_count, 2)
            self.assertEqual(sleep_mock.call_count, 1)
            bodies = [call.kwargs.get("input_text") for call in run_mock.call_args_list]
            self.assertTrue(all(bodies))
            self.assertEqual(bodies[0], bodies[1])

    def test_list_ready_prs_uses_rest_fallback_after_transient_graphql_exhaustion(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        metadata = json.dumps([{
            "number": 2959, "title": "candidate", "headRefOid": "oldsha",
            "baseRefName": "main", "isDraft": False, "labels": [],
        }])
        responses = {
            "pulls/2959": json.dumps({"head": {"sha": "newsha"}}),
            "check-runs?per_page=100": json.dumps({
                "check_runs": [
                    {"name": "CI", "conclusion": "success", "status": "completed"},
                    {"name": "build", "conclusion": None, "status": "in_progress"},
                ],
            }),
            "commits/newsha/status": json.dumps({
                "statuses": [{"context": "legacy-ci", "state": "success"}],
            }),
            "issues/2959/comments?per_page=100": json.dumps([
                [{"body": "first comment"}], [{"body": "second comment"}],
            ]),
        }
        for graphql_error in ("Post https://api.github.com/graphql: EOF", "HTTP 502: Bad Gateway"):
            with self.subTest(graphql_error=graphql_error):
                calls = []

                def fake_run(args, **kwargs):
                    calls.append(args)
                    if args[1:3] == ["pr", "list"]:
                        return metadata
                    if args[1:3] == ["pr", "view"]:
                        raise RuntimeError(graphql_error)
                    for suffix, response in responses.items():
                        if suffix in args[-1]:
                            return response
                    raise AssertionError(f"Unexpected REST request: {args}")

                with mock.patch.object(gh, "_run", side_effect=fake_run), \
                     mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                    prs = gh.list_ready_prs()
                self.assertEqual(len(prs), 1)
                self.assertEqual(prs[0].head_sha, "newsha")
                self.assertEqual(prs[0].checks, {"CI": "success", "build": "in_progress", "legacy-ci": "success"})
                self.assertEqual(prs[0].comments, ["first comment", "second comment"])
                self.assertEqual(sum(call[1:3] == ["pr", "view"] for call in calls), 3)
                self.assertEqual(len([call for call in calls if "pulls/2959" in call[-1]]), 1)
                self.assertEqual(sleep_mock.call_count, 2)

    def test_list_ready_prs_does_not_amplify_rest_on_graphql_rate_limit(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        metadata = json.dumps([{
            "number": 2959, "title": "candidate", "headRefOid": "oldsha",
            "baseRefName": "main", "isDraft": False, "labels": [],
        }])
        for graphql_error in (
            "HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0",
            "HTTP 429: Too Many Requests; Retry-After: 300",
            "HTTP 403: You have exceeded a secondary rate limit; Retry-After: 300",
        ):
            with self.subTest(graphql_error=graphql_error):
                calls: list[list[str]] = []

                def fake_run(args, **kwargs):
                    calls.append(list(args))
                    if args[1:3] == ["pr", "list"]:
                        return metadata
                    if args[1:3] == ["pr", "view"]:
                        raise RuntimeError(graphql_error)
                    if args[:3] == ["gh", "api", "rate_limit"]:
                        return json.dumps({"resources": {
                            "core": {"limit": 5000, "remaining": 5000, "reset": 1800000000},
                            "graphql": {"limit": 5000, "remaining": 0, "reset": 1800003600},
                        }})
                    raise AssertionError(f"REST amplification must not run on rate limit: {args}")

                with mock.patch.object(gh, "_run", side_effect=fake_run), \
                     mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                    with self.assertRaises(RateLimitExceededError):
                        gh.list_ready_prs()
                self.assertEqual([c for c in calls if "pulls/2959" in c[-1]], [])
                sleep_mock.assert_not_called()

    def test_list_ready_prs_does_not_use_rest_fallback_for_permission_403(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        metadata = json.dumps([{
            "number": 2959, "title": "candidate", "headRefOid": "oldsha",
            "baseRefName": "main", "isDraft": False, "labels": [],
        }])

        def fake_run(args, **kwargs):
            if args[1:3] == ["pr", "list"]:
                return metadata
            raise RuntimeError("HTTP 403: Resource not accessible by personal access token")

        with mock.patch.object(gh, "_run", side_effect=fake_run) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.list_ready_prs()
        self.assertEqual(run_mock.call_count, 2)
        sleep_mock.assert_not_called()

    def test_enrich_pr_via_rest_paginates_check_runs_and_statuses(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        seen_calls: list[list[str]] = []

        def fake_run(args, **kwargs):
            seen_calls.append(list(args))
            url = args[-1]
            if "pulls/2962" in url:
                return json.dumps({"head": {"sha": "abc123"}})
            if "check-runs?per_page=100" in url:
                self.assertIn("--paginate", args)
                self.assertIn("--slurp", args)
                return json.dumps([
                    {"total_count": 2, "check_runs": [{"id": 21, "name": "check-p1", "conclusion": "success", "status": "completed"}]},
                    {"total_count": 2, "check_runs": [{"id": 22, "name": "check-p2", "conclusion": "failure", "status": "completed"}]},
                ])
            if "commits/abc123/status?per_page=100" in url:
                self.assertIn("--paginate", args)
                self.assertIn("--slurp", args)
                return json.dumps([
                    {"state": "success", "statuses": [{"context": "status-p1", "state": "success"}]},
                    {"state": "success", "statuses": [{"context": "status-p2", "state": "pending"}]},
                ])
            if "issues/2962/comments?per_page=100" in url:
                return json.dumps([[{"body": "c1"}], [{"body": "c2"}]])
            raise AssertionError(f"Unexpected REST call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            details = gh._enrich_pr_via_rest(2962)
        self.assertEqual(details["headRefOid"], "abc123")
        self.assertEqual(
            details["statusCheckRollup"],
            [
                {"name": "check-p1", "conclusion": "success", "state": "completed"},
                {"name": "check-p2", "conclusion": "failure", "state": "completed"},
                {"context": "status-p1", "state": "success"},
                {"context": "status-p2", "state": "pending"},
            ],
        )
        self.assertEqual(details["comments"], [{"body": "c1"}, {"body": "c2"}])
        self.assertEqual(len(seen_calls), 4)


if __name__ == "__main__":
    unittest.main()
