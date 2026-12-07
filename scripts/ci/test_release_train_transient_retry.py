#!/usr/bin/env python3
"""Deterministic coverage for transient GitHub and git retry behavior."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train_status
from scripts.ci.gh_transient_retry import (
    is_not_found_error,
    is_transient_error,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
from scripts.ci.release_train import GitHubCLI


class ErrorClassifierTests(unittest.TestCase):
    def test_transient_and_fail_closed_classification(self):
        transient = [
            "EOF",
            "TLS connection error",
            "TLS connection reset",
            "TLS connection closed",
            "connection reset by peer",
            "request timeout",
            "HTTP 502: Bad Gateway",
            "HTTP 503: Service Unavailable",
            "HTTP 504: Gateway Timeout",
            "HTTP 429: Too Many Requests",
            "HTTP 403: API rate limit exceeded",
            "HTTP 403: secondary rate-limit exceeded",
            "HTTP 403: abuse detection mechanism",
        ]
        for message in transient:
            with self.subTest(message=message):
                self.assertTrue(is_transient_error(RuntimeError(message)))
        self.assertTrue(is_transient_error(subprocess.TimeoutExpired(["gh"], 1)))

        fail_closed = [
            "HTTP 403: Resource not accessible by integration",
            "HTTP 400: Bad Request",
            "HTTP 401: Unauthorized",
            "HTTP 404: Not Found",
            "HTTP 422: Validation Failed",
            "x509: certificate signed by unknown authority",
            "invalid timeout value in config",
            "tls option requires cert path",
        ]
        for message in fail_closed:
            with self.subTest(message=message):
                self.assertFalse(is_transient_error(RuntimeError(message)))

    def test_not_found_classifier_excludes_other_failures(self):
        self.assertTrue(is_not_found_error("HTTP 404: Not Found"))
        self.assertTrue(is_not_found_error("resource not found"))
        self.assertTrue(is_not_found_error('{"status":404,"message":"Not Found"}'))
        for message in (
            "HTTP 500: Internal Server Error",
            "HTTP 502: Bad Gateway",
            "HTTP 403: Forbidden",
            "HTTP 429: Too Many Requests",
            "403 Forbidden: endpoint not found",
            "429: resource not found",
            "500: upstream failure; resource not found",
            "502: upstream failure; resource not found",
            "403 endpoint not found",
            "500 upstream failure; resource not found",
            "status=403 endpoint not found",
            "status:403 endpoint not found",
            '{"status":403,"message":"not found"}',
            "EOF",
        ):
            with self.subTest(message=message):
                self.assertFalse(is_not_found_error(message))


class RetryPrimitiveTests(unittest.TestCase):
    def test_exponential_backoff_and_deterministic_jitter(self):
        calls = []
        sleeps = []

        def operation():
            calls.append(1)
            if len(calls) < 3:
                raise RuntimeError("EOF")
            return "ok"

        result = run_with_transient_retry(
            operation,
            attempts=3,
            backoff_seconds=2,
            jitter_ratio=0.25,
            rand_fn=lambda: 0.5,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(result, "ok")
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [2.25, 4.5])

    def test_four_x_and_permission_403_fail_without_sleep(self):
        for message in ("HTTP 400: Bad Request", "HTTP 403: Resource not accessible"):
            sleeps = []
            calls = []

            def operation():
                calls.append(1)
                raise RuntimeError(message)

            with self.subTest(message=message):
                with self.assertRaisesRegex(RuntimeError, message.split(":")[0]):
                    run_with_transient_retry(operation, sleep_fn=sleeps.append)
                self.assertEqual(len(calls), 1)
                self.assertEqual(sleeps, [])

    def test_clone_retries_and_cleans_only_partial_new_directory(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "clone"
            calls = []
            sleeps = []

            def clone():
                calls.append(1)
                if len(calls) == 1:
                    dest.mkdir()
                    (dest / "partial").write_text("partial")
                    raise RuntimeError("EOF")
                self.assertFalse(dest.exists())
                return "cloned"

            result = run_git_clone_with_retry(
                ["clone", "https://example.invalid/repo", str(dest)],
                clone,
                sleep_fn=sleeps.append,
            )
            self.assertEqual(result, "cloned")
            self.assertEqual(len(calls), 2)
            self.assertEqual(len(sleeps), 1)

    def test_clone_preserves_existing_nonempty_directory(self):
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "existing"
            dest.mkdir()
            marker = dest / "keep"
            marker.write_text("preserve")
            calls = []

            def clone():
                calls.append(1)
                raise RuntimeError("EOF")

            with self.assertRaisesRegex(RuntimeError, "EOF"):
                run_git_clone_with_retry(
                    ["clone", "https://example.invalid/repo", str(dest)],
                    clone,
                    sleep_fn=lambda _: self.fail("must not sleep"),
                )
            self.assertEqual(len(calls), 1)
            self.assertEqual(marker.read_text(), "preserve")

    def test_clone_symlink_is_never_cleaned_or_retried(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            target.mkdir()
            marker = target / "keep"
            marker.write_text("preserve")
            link = root / "link"
            link.symlink_to(target, target_is_directory=True)
            calls = []

            def clone():
                calls.append(1)
                raise RuntimeError("EOF")

            with self.assertRaisesRegex(RuntimeError, "EOF"):
                run_git_clone_with_retry(
                    ["clone", "https://example.invalid/repo", str(link)],
                    clone,
                    sleep_fn=lambda _: self.fail("must not sleep"),
                )
            self.assertEqual(len(calls), 1)
            self.assertTrue(link.is_symlink())
            self.assertEqual(marker.read_text(), "preserve")


class GitHubCLIRetryTests(unittest.TestCase):
    def setUp(self):
        self.gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")

    def _retry_read_method(self, method, *args):
        calls = []
        sleeps = []

        def run(_args, **_kwargs):
            calls.append(1)
            if len(calls) < 3:
                raise RuntimeError("HTTP 429: rate limit exceeded")
            return json.dumps({"check_runs": [{"name": "CI"}]})

        with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep", side_effect=sleeps.append
        ):
            result = method(*args)
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(sleeps), 2)
        return result

    def test_get_check_runs_retries_eof_429_and_rate_limited_403(self):
        for failure in ("EOF", "HTTP 429: Too Many Requests", "HTTP 403: API rate limit exceeded"):
            calls = []

            def run(_args, **_kwargs):
                calls.append(1)
                if len(calls) == 1:
                    raise RuntimeError(failure)
                return '{"check_runs":[{"name":"CI"}]}'

            with self.subTest(failure=failure):
                with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
                    "scripts.ci.release_train.time.sleep"
                ) as sleep:
                    self.assertEqual(self.gh.get_check_runs("a" * 40), [{"name": "CI"}])
                self.assertEqual(len(calls), 2)
                sleep.assert_called_once()

    def test_get_check_runs_permission_403_fails_closed(self):
        with mock.patch.object(
            self.gh, "_run", side_effect=RuntimeError("HTTP 403: Resource not accessible")
        ) as run, mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                self.gh.get_check_runs("a" * 40)
        run.assert_called_once()
        sleep.assert_not_called()

    def test_branch_and_tag_existence_404_and_transient_failures(self):
        for method, value in (
            (self.gh.branch_exists, "feature/test"),
            (self.gh.tag_exists, "v2026.12.07"),
        ):
            with self.subTest(method=method.__name__):
                with mock.patch.object(
                    self.gh, "_run", side_effect=RuntimeError("HTTP 404: Not Found")
                ):
                    self.assertFalse(method(value))
                calls = []

                def run(_args, **_kwargs):
                    calls.append(1)
                    if len(calls) == 1:
                        raise RuntimeError("EOF")
                    return "{}"

                with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
                    "scripts.ci.release_train.time.sleep"
                ) as sleep:
                    self.assertTrue(method(value))
                self.assertEqual(len(calls), 2)
                sleep.assert_called_once()

    def test_branch_and_tag_existence_permission_403_fails_closed(self):
        for method, value in (
            (self.gh.branch_exists, "feature/test"),
            (self.gh.tag_exists, "v2026.12.07"),
        ):
            with self.subTest(method=method.__name__):
                with mock.patch.object(
                    self.gh, "_run", side_effect=RuntimeError("HTTP 403: Forbidden")
                ) as run, mock.patch("scripts.ci.release_train.time.sleep") as sleep:
                    with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                        method(value)
                run.assert_called_once()
                sleep.assert_not_called()

    def test_ensure_branch_retries_read_and_never_posts_after_eof(self):
        calls = []

        def run(args, **_kwargs):
            calls.append(list(args))
            raise RuntimeError("EOF")

        with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                self.gh.ensure_branch("release/test", "a" * 40)
        self.assertEqual(len(calls), 3)
        self.assertTrue(all("-X" not in call for call in calls))

    def test_create_release_does_not_create_after_eof_tag_lookup(self):
        calls = []

        def run(args, **_kwargs):
            calls.append(list(args))
            raise RuntimeError("EOF")

        with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                self.gh.create_github_release("v2026.12.07", "a" * 40, "notes")
        self.assertEqual(len(calls), 3)
        self.assertFalse(any(call[1:3] == ["release", "create"] for call in calls))

    def test_create_release_retries_lookup_but_creates_once_without_retry(self):
        calls = []

        def run(args, **_kwargs):
            calls.append(list(args))
            if args[1:2] == ["api"]:
                if sum(call[1:2] == ["api"] for call in calls) == 1:
                    raise RuntimeError("EOF")
                raise RuntimeError("HTTP 404: Not Found")
            if args[1:3] == ["release", "create"]:
                return "created"
            raise AssertionError(args)

        with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ) as sleep:
            self.assertEqual(
                self.gh.create_github_release("v2026.12.07", "a" * 40, "notes"),
                "v2026.12.07",
            )
        self.assertEqual(sum(call[1:2] == ["api"] for call in calls), 2)
        self.assertEqual(sum(call[1:3] == ["release", "create"] for call in calls), 1)
        sleep.assert_called_once()

    def test_git_remote_retries_fetch_and_clone_but_never_push(self):
        with mock.patch.dict("os.environ", {"GH_TOKEN": "test-token"}):
            fetch_calls = []

            def fetch_run(args, **_kwargs):
                fetch_calls.append(list(args))
                if len(fetch_calls) == 1:
                    raise RuntimeError("EOF")
                return "fetched"

            with mock.patch.object(self.gh, "_run", side_effect=fetch_run), mock.patch(
                "scripts.ci.release_train.time.sleep"
            ) as sleep:
                self.assertEqual(self.gh._git_remote(["fetch", "origin"]), "fetched")
            self.assertEqual(len(fetch_calls), 2)
            sleep.assert_called_once()

            with tempfile.TemporaryDirectory() as td:
                dest = Path(td) / "clone"
                clone_calls = []

                def clone_run(args, **_kwargs):
                    clone_calls.append(list(args))
                    if len(clone_calls) == 1:
                        dest.mkdir()
                        (dest / "partial").write_text("partial")
                        raise RuntimeError("EOF")
                    self.assertFalse(dest.exists())
                    return "cloned"

                with mock.patch.object(self.gh, "_run", side_effect=clone_run), mock.patch(
                    "scripts.ci.release_train.time.sleep"
                ):
                    self.assertEqual(
                        self.gh._git_remote(["clone", "https://example.invalid/repo", str(dest)]),
                        "cloned",
                    )
                self.assertEqual(len(clone_calls), 2)

            push_calls = []

            def push_run(args, **_kwargs):
                push_calls.append(list(args))
                raise RuntimeError("EOF")

            with mock.patch.object(self.gh, "_run", side_effect=push_run), mock.patch(
                "scripts.ci.release_train.time.sleep"
            ) as sleep:
                with self.assertRaisesRegex(RuntimeError, "EOF"):
                    self.gh._git_remote(["push", "origin", "main"])
            self.assertEqual(len(push_calls), 1)
            sleep.assert_not_called()

    def test_protection_reconciliation_retries_put_and_preserves_payload(self):
        for method, args, expected_lock in (
            (self.gh.reconcile_main_protection, (["CI"],), True),
            (self.gh.reconcile_integration_release_protection, ("release/test", ["CI"]), False),
        ):
            calls = []

            def run(command, **kwargs):
                calls.append((list(command), kwargs))
                if len(calls) < 3:
                    raise RuntimeError("HTTP 403: API rate limit exceeded")
                return "{}"

            with self.subTest(method=method.__name__), mock.patch.object(
                self.gh, "_run", side_effect=run
            ), mock.patch("scripts.ci.release_train.time.sleep") as sleep:
                method(*args)
            self.assertEqual(len(calls), 3)
            self.assertEqual(json.loads(calls[-1][1]["input_text"])["lock_branch"], expected_lock)
            self.assertEqual(calls[-1][0][2:4], ["-X", "PUT"])
            sleep.assert_has_calls([mock.call(mock.ANY), mock.call(mock.ANY)])

    def test_protection_reconciliation_fails_closed_on_permission_403(self):
        with mock.patch.object(
            self.gh, "_run", side_effect=RuntimeError("HTTP 403: Forbidden")
        ) as run, mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                self.gh.reconcile_integration_release_protection("release/test", ["CI"], locked=False)
        run.assert_called_once()
        sleep.assert_not_called()

    def test_update_protection_retries_put_and_preserves_input_payload(self):
        calls = []
        current = {"required_status_checks": None, "lock_branch": {"enabled": True}}

        def run(args, **kwargs):
            calls.append((list(args), kwargs))
            if "-X" in args:
                if sum("-X" in call[0] for call in calls) < 3:
                    raise RuntimeError("EOF")
                return "{}"
            return json.dumps(current)

        with mock.patch.object(self.gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ) as sleep:
            self.gh._update_protection("release/test", allow_force=None, locked=False)
        puts = [call for call in calls if "-X" in call[0]]
        self.assertEqual(len(puts), 3)
        self.assertFalse(json.loads(puts[-1][1]["input_text"])["lock_branch"])
        self.assertEqual(puts[-1][0][2:4], ["-X", "PUT"])
        self.assertEqual(sleep.call_count, 2)


class ReadyPRRestFallbackTests(unittest.TestCase):
    def test_transient_pr_view_falls_back_to_single_attempt_rest_enrichment(self):
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        head = "a" * 40
        calls = []
        view_calls = []
        rest_calls = []

        metadata = [{
            "number": 42,
            "title": "PR 42",
            "headRefOid": "b" * 40,
            "baseRefName": "main",
            "isDraft": False,
            "labels": [],
            "createdAt": "2026-12-07T00:00:00Z",
        }]

        def run(args, **_kwargs):
            calls.append(list(args))
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            if args[1:3] == ["pr", "view"]:
                view_calls.append(list(args))
                raise RuntimeError("EOF" if len(view_calls) == 1 else "HTTP 403: API rate limit exceeded")
            rest_calls.append(list(args))
            path = args[-1]
            if path == "repos/oahcom/AiMemoryBrainArchitecture/pulls/42":
                return json.dumps({"head": {"sha": head}})
            if path.endswith("/check-runs?per_page=100"):
                return json.dumps({"check_runs": [{
                    "name": "pending-check",
                    "status": "in_progress",
                    "conclusion": None,
                }]})
            if path.endswith("/status"):
                return json.dumps({"statuses": [{"context": "legacy-check", "state": "pending"}]})
            if path.endswith("/comments?per_page=100"):
                return json.dumps([[{"body": "review evidence comment"}]])
            raise AssertionError(args)

        with mock.patch.object(gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ) as sleep:
            prs = gh.list_ready_prs()

        self.assertEqual(len(prs), 1)
        self.assertEqual(prs[0].head_sha, head)
        self.assertEqual(prs[0].checks["pending-check"], "in_progress")
        self.assertEqual(prs[0].checks["legacy-check"], "pending")
        self.assertEqual(prs[0].comments, ["review evidence comment"])
        self.assertEqual(len(view_calls), 3)
        self.assertEqual(len(rest_calls), 4)
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(sum(call[1:3] == ["pr", "view"] for call in calls), 3)

    def test_permission_403_does_not_trigger_rest_fallback_or_sleep(self):
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        calls = []
        metadata = [{
            "number": 42, "title": "PR 42", "headRefOid": "a" * 40,
            "baseRefName": "main", "isDraft": False, "labels": [],
        }]

        def run(args, **_kwargs):
            calls.append(list(args))
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            raise RuntimeError("HTTP 403: Resource not accessible by integration")

        with mock.patch.object(gh, "_run", side_effect=run), mock.patch(
            "scripts.ci.release_train.time.sleep"
        ) as sleep:
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.list_ready_prs()
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][1:3], ["pr", "view"])
        sleep.assert_not_called()


class ReleaseTrainStatusRetryTests(unittest.TestCase):
    def test_gh_api_retries_eof(self):
        calls = []

        def run(*_args, **_kwargs):
            calls.append(1)
            if len(calls) < 3:
                return subprocess.CompletedProcess([], 1, "", "EOF")
            return subprocess.CompletedProcess([], 0, '{"ok":true}', "")

        with mock.patch.object(release_train_status.subprocess, "run", side_effect=run), mock.patch(
            "scripts.ci.release_train_status.time.sleep"
        ) as sleep:
            self.assertEqual(release_train_status._gh_api("repos/example/repo"), {"ok": True})
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleep.call_count, 2)

    def test_gh_optional_returns_none_only_for_404(self):
        with mock.patch.object(
            release_train_status, "_gh_api", side_effect=RuntimeError("HTTP 404: Not Found")
        ):
            self.assertIsNone(release_train_status._gh_optional("repos/example/repo"))

    def test_gh_optional_propagates_502_and_eof_after_three_attempts(self):
        for message in ("HTTP 502: Bad Gateway", "EOF"):
            calls = []

            def fail(_path):
                calls.append(1)
                raise RuntimeError(message)

            with self.subTest(message=message), mock.patch.object(
                release_train_status, "_gh_api", side_effect=fail
            ):
                with self.assertRaisesRegex(RuntimeError, message.split(":")[0]):
                    release_train_status._gh_optional("repos/example/repo")
            self.assertEqual(len(calls), 1)

        for message in ("HTTP 502: Bad Gateway", "EOF"):
            calls = []

            def subprocess_fail(*_args, **_kwargs):
                calls.append(1)
                return subprocess.CompletedProcess([], 1, "", message)

            with self.subTest(retried_message=message), mock.patch.object(
                release_train_status.subprocess, "run", side_effect=subprocess_fail
            ), mock.patch("scripts.ci.release_train_status.time.sleep"):
                with self.assertRaises(RuntimeError):
                    release_train_status._gh_optional("repos/example/repo")
            self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()
