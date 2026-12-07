#!/usr/bin/env python3
"""Deterministic unit tests for transient EOF/TLS/reset retry in release_train."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train_status
from scripts.ci.gh_transient_retry import (
    RateLimitExhaustedError,
    check_rate_limit_budget,
    enrich_pr_with_rest_fallback,
    is_not_found_error,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_hints,
    probe_github_rate_limit,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
from scripts.ci.release_train import GitHubCLI


class TestTransientRetryClassifier(unittest.TestCase):
    def test_transient_patterns_and_non_transient_4xx(self) -> None:
        transient_msgs = [
            'Post "https://api.github.com/graphql": EOF',
            'Get "https://api.github.com/repos/oahcom/repo/commits/abc/check-runs?per_page=100": EOF',
            "unexpected EOF",
            "net/http: TLS handshake timeout",
            "GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
            "read tcp 127.0.0.1:12345->127.0.0.1:7897: connection reset by peer",
            "write: broken pipe",
            "HTTP 502: Bad Gateway",
            "http2: GOAWAY received from api.github.com",
            "TLS connection error",
            "request timeout",
            "HTTP 429: Too Many Requests",
            "429 Too Many Requests",
            "too many requests",
            "HTTP 403: API rate limit exceeded",
            "HTTP 403: You have exceeded a secondary rate limit",
            "HTTP 403: abuse detection",
        ]
        for msg in transient_msgs:
            with self.subTest(msg=msg):
                self.assertTrue(is_transient_error(RuntimeError(msg)))

        self.assertTrue(is_transient_error(subprocess.TimeoutExpired(["gh"], 10)))

        non_transient_msgs = [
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
        ]
        for msg in non_transient_msgs:
            with self.subTest(msg=msg):
                self.assertFalse(is_transient_error(RuntimeError(msg)))

        self.assertTrue(is_not_found_error("gh: Not Found (HTTP 404)"))
        self.assertTrue(is_not_found_error("release not found"))
        self.assertFalse(is_not_found_error('Post "https://api.github.com/graphql": EOF'))
        self.assertFalse(is_not_found_error("HTTP 500: Internal Server Error - not found"))
        self.assertFalse(is_not_found_error("HTTP 502 Bad Gateway: resource not found"))
        self.assertFalse(is_not_found_error("HTTP 403 Forbidden: endpoint not found"))
        self.assertFalse(is_not_found_error("HTTP 429: Too Many Requests"))
        self.assertFalse(is_not_found_error("HTTP 403: API rate limit exceeded"))
        self.assertFalse(is_not_found_error("HTTP 403: secondary rate limit"))

    def test_exponential_backoff_with_deterministic_jitter(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            if calls < 3:
                raise RuntimeError("unexpected EOF")
            return "ok"

        res = run_with_transient_retry(
            op,
            attempts=3,
            backoff_seconds=0.5,
            jitter_ratio=0.2,
            sleep_fn=sleeps.append,
            rand_fn=lambda: 0.5,
        )
        self.assertEqual(res, "ok")
        self.assertEqual(calls, 3)
        self.assertEqual(sleeps, [0.55, 1.1])

    def test_non_transient_4xx_fails_immediately_without_sleep(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            raise RuntimeError("gh: Unprocessable Entity (HTTP 422)")

        with self.assertRaisesRegex(RuntimeError, "HTTP 422"):
            run_with_transient_retry(op, attempts=3, sleep_fn=sleeps.append)
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])


class TestGitHubCLITransientRetry(unittest.TestCase):
    def test_get_check_runs_retries_eof_and_succeeds(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        payload = json.dumps({"check_runs": [{"name": "rt-gates", "status": "completed", "conclusion": "success"}]})
        with mock.patch.object(
            gh, "_run",
            side_effect=[
                RuntimeError('Command failed (1): gh api ...\nGet "https://api.github.com/repos/oahcom/AiMemoryBrainArchitecture/commits/abc/check-runs?per_page=100": EOF'),
                payload,
            ],
        ) as run_mock, mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            runs = gh.get_check_runs("abc")
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["name"], "rt-gates")
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)

    def test_branch_and_tag_exists_404_vs_eof(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("gh: Not Found (HTTP 404)")) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            self.assertFalse(gh.branch_exists("release/2026-12-07"))
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

        with mock.patch.object(gh, "_run", side_effect=RuntimeError('Get "...": EOF')) as eof_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.tag_exists("v2026.12.07")
        self.assertEqual(eof_mock.call_count, 3)
        self.assertEqual(sleep_mock.call_count, 2)

    def test_ensure_branch_never_posts_on_eof(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=RuntimeError('Get "...": EOF')) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 3)
        for call in run_mock.call_args_list:
            self.assertNotIn("POST", call.args[0])

        with mock.patch.object(
            gh, "_run",
            side_effect=[RuntimeError("gh: Not Found (HTTP 404)"), "{}"],
        ) as run_mock, mock.patch("scripts.ci.release_train.time.sleep"):
            gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 2)
        self.assertIn("POST", run_mock.call_args_list[1].args[0])

    def test_create_github_release_never_creates_on_eof_lookup(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=RuntimeError('Get "...": EOF')) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep"):
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.07", "deadbeef", "notes")
        self.assertEqual(run_mock.call_count, 3)

        tag_ref = json.dumps({"object": {"type": "commit", "sha": "deadbeef"}})
        with mock.patch.object(
            gh, "_run",
            side_effect=[tag_ref, RuntimeError("release not found"), "https://github.com/o/r/releases/tag/v2026.12.07"],
        ) as run_mock, mock.patch("scripts.ci.release_train.time.sleep"):
            tag = gh.create_github_release("v2026.12.07", "deadbeef", "notes")
        self.assertEqual(tag, "v2026.12.07")
        self.assertEqual(run_mock.call_count, 3)
        self.assertEqual(run_mock.call_args_list[2].args[0][:3], ["gh", "release", "create"])

    def test_git_remote_retries_fetch_but_never_push(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("GnuTLS recv error"), ""]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh._git_remote(["fetch", "origin", "main"])
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("connection reset by peer")) as push_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "connection reset"):
                gh._git_remote(["push", "origin", "abc:refs/heads/main"])
        self.assertEqual(push_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_git_remote_clone_cleans_partial_dir_and_retries(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "repo"
            calls = 0
            seen_staging: list[Path] = []

            def fake_run(args, *, cwd=None, env=None, timeout=None):
                nonlocal calls
                calls += 1
                clone_target = Path(args[-1])
                seen_staging.append(clone_target)
                self.assertNotEqual(clone_target, dest)
                self.assertFalse(dest.exists())
                if calls == 1:
                    (clone_target / ".git").mkdir(exist_ok=True)
                    (clone_target / "partial.tmp").write_text("partial", encoding="utf-8")
                    raise RuntimeError("GnuTLS recv error (-110): unexpected EOF")
                self.assertEqual(list(clone_target.iterdir()), [])
                (clone_target / "cloned.txt").write_text("ok", encoding="utf-8")
                return ""

            with mock.patch.object(gh, "_run", side_effect=fake_run), \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                gh._git_remote(["clone", "--branch", "main", "https://github.com/o/r.git", str(dest)])
            self.assertEqual(calls, 2)
            self.assertEqual(sleep_mock.call_count, 1)
            self.assertTrue((dest / "cloned.txt").is_file())
            self.assertFalse(seen_staging[0].exists())
            self.assertFalse(seen_staging[1].exists())

            non_empty = Path(td) / "existing"
            non_empty.mkdir()
            (non_empty / "keep.txt").write_text("keep", encoding="utf-8")
            with mock.patch.object(gh, "_run", side_effect=RuntimeError("unexpected EOF")) as run_mock, \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                with self.assertRaisesRegex(RuntimeError, "EOF"):
                    gh._git_remote(["clone", "https://github.com/o/r.git", str(non_empty)])
            self.assertEqual(run_mock.call_count, 1)
            sleep_mock.assert_not_called()
            self.assertTrue((non_empty / "keep.txt").is_file())

    def test_git_clone_concurrent_dest_write_fails_closed_without_deleting_external_files(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "repo"
            staging_paths: list[Path] = []

            def fake_run(args, *, cwd=None, env=None, timeout=None):
                clone_target = Path(args[-1])
                staging_paths.append(clone_target)
                (clone_target / "cloned.txt").write_text("from-clone", encoding="utf-8")
                # Simulate a concurrent writer populating dest before os.replace().
                dest.mkdir(parents=True, exist_ok=True)
                (dest / "external.txt").write_text("keep-external", encoding="utf-8")
                return ""

            with mock.patch.object(gh, "_run", side_effect=fake_run) as run_mock, \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                with self.assertRaises(OSError):
                    gh._git_remote(["clone", "https://github.com/o/r.git", str(dest)])
            self.assertEqual(run_mock.call_count, 1)
            sleep_mock.assert_not_called()
            self.assertEqual((dest / "external.txt").read_text(encoding="utf-8"), "keep-external")
            self.assertFalse((dest / "cloned.txt").exists())
            self.assertFalse(staging_paths[0].exists())

    def test_git_clone_staging_cleanup_failure_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "repo"
            calls = 0

            def fail_clone(args) -> str:
                nonlocal calls
                calls += 1
                (Path(args[-1]) / "partial.tmp").write_text("partial", encoding="utf-8")
                raise RuntimeError("unexpected EOF")

            sleeps: list[float] = []
            with mock.patch("scripts.ci.gh_transient_retry.shutil.rmtree", side_effect=PermissionError("locked")) as rmtree_mock:
                with self.assertRaisesRegex(PermissionError, "locked"):
                    run_git_clone_with_retry(
                        ["clone", "https://github.com/o/r.git", str(dest)],
                        fail_clone,
                        sleep_fn=sleeps.append,
                    )
            self.assertEqual(calls, 1)
            self.assertEqual(sleeps, [])
            rmtree_mock.assert_called_once()
            self.assertFalse(rmtree_mock.call_args.kwargs.get("ignore_errors", True))

    def test_git_clone_symlink_dest_never_retries_or_cleans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dangling_link = Path(td) / "dangling_repo"
            dangling_link.symlink_to(Path(td) / "missing_target")
            sleeps: list[float] = []
            calls = 0

            def fail_clone() -> str:
                nonlocal calls
                calls += 1
                raise RuntimeError("unexpected EOF")

            with self.assertRaisesRegex(RuntimeError, "EOF"):
                run_git_clone_with_retry(
                    ["clone", "https://github.com/o/r.git", str(dangling_link)],
                    fail_clone,
                    sleep_fn=sleeps.append,
                )
            self.assertEqual(calls, 1)
            self.assertEqual(sleeps, [])
            self.assertTrue(dangling_link.is_symlink())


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
        payload = json.dumps({"check_runs": [{"name": "CI", "status": "completed", "conclusion": "success"}]})
        for message in ("HTTP 429: Too Many Requests", "HTTP 403: API rate limit exceeded"):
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
        for message in ("unexpected EOF", "HTTP 429: Too Many Requests", "HTTP 403: API rate limit exceeded"):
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
        )
        for operation in operations:
            with mock.patch.object(gh, "get_branch_protection", return_value={}), \
                 mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), ""]) as run_mock, \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                operation()
            self.assertEqual(run_mock.call_count, 2)
            self.assertEqual(sleep_mock.call_count, 1)
            self.assertTrue(all(call.kwargs.get("input_text") for call in run_mock.call_args_list))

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
        for graphql_error in ("Post https://api.github.com/graphql: EOF", "HTTP 403: API rate limit exceeded"):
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
                    {"total_count": 2, "check_runs": [{"name": "check-p1", "conclusion": "success", "status": "completed"}]},
                    {"total_count": 2, "check_runs": [{"name": "check-p2", "conclusion": "failure", "status": "completed"}]},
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


class TestRateLimitGuard(unittest.TestCase):
    def test_parse_rate_limit_hints_delta_http_date_and_headers(self) -> None:
        hints = parse_rate_limit_hints(
            "HTTP 403: You have exceeded a secondary rate limit\n"
            "Retry-After: 42\n"
            "X-RateLimit-Remaining: 0\n"
            "X-RateLimit-Reset: 1796672000\n"
            "X-RateLimit-Resource: core",
            now_epoch=1796671900.0,
        )
        self.assertEqual(hints["retry_after_seconds"], 42.0)
        self.assertEqual(hints["remaining"], 0)
        self.assertEqual(hints["reset_epoch"], 1796672000)
        self.assertEqual(hints["resource"], "core")
        self.assertTrue(hints["is_secondary"])

        http_date_hints = parse_rate_limit_hints(
            "HTTP 429: Too Many Requests; Retry-After: Mon, 08 Dec 2026 00:01:00 GMT",
            now_epoch=1796688000.0,
        )
        self.assertEqual(http_date_hints["retry_after_seconds"], 60.0)
        self.assertTrue(http_date_hints["is_secondary"])

        malformed = parse_rate_limit_hints("HTTP 403: rate limit; Retry-After: not-a-date")
        self.assertIsNone(malformed["retry_after_seconds"])
        self.assertIsNone(malformed["remaining"])

    def test_run_with_transient_retry_respects_retry_after_and_recovers(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 403: secondary rate limit; Retry-After: 12")
            return "ok"

        res = run_with_transient_retry(
            op,
            attempts=3,
            backoff_seconds=0.5,
            rate_limit_max_wait_seconds=60.0,
            sleep_fn=sleeps.append,
            rand_fn=lambda: 0.0,
        )
        self.assertEqual(res, "ok")
        self.assertEqual(calls, 2)
        self.assertEqual(sleeps, [12.0])

    def test_run_with_transient_retry_fails_fast_when_wait_exceeds_cap(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def op() -> str:
            nonlocal calls
            calls += 1
            raise RuntimeError(
                "HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1796675000"
            )

        with self.assertRaises(RateLimitExhaustedError) as ctx:
            run_with_transient_retry(
                op,
                attempts=3,
                rate_limit_max_wait_seconds=90.0,
                sleep_fn=sleeps.append,
                now_fn=lambda: 1796671000.0,
            )
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(ctx.exception.remaining, 0)
        self.assertEqual(ctx.exception.reset_epoch, 1796675000)
        self.assertFalse(is_transient_error(ctx.exception))
        self.assertTrue(is_rate_limit_error(ctx.exception))

    def test_rate_limit_exhausted_never_re_retried_by_outer_wrapper(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def inner() -> str:
            nonlocal calls
            calls += 1
            raise RateLimitExhaustedError("budget exhausted", remaining=0, resource="core")

        with self.assertRaises(RateLimitExhaustedError):
            run_with_transient_retry(inner, attempts=3, sleep_fn=sleeps.append)
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])

        rest_calls = 0
        def rest_fallback() -> dict:
            nonlocal rest_calls
            rest_calls += 1
            return {}

        with self.assertRaises(RateLimitExhaustedError):
            enrich_pr_with_rest_fallback(inner, rest_fallback)
        self.assertEqual(rest_calls, 0)

    def test_secondary_rate_limit_without_headers_uses_secondary_backoff_and_blocks_rest_fallback(self) -> None:
        for err_msg in (
            "HTTP 403: You have exceeded a secondary rate limit",
            "HTTP 429: Too Many Requests",
        ):
            with self.subTest(err_msg=err_msg):
                sleeps: list[float] = []
                calls = 0

                def op() -> str:
                    nonlocal calls
                    calls += 1
                    raise RuntimeError(err_msg)

                with self.assertRaises(RateLimitExhaustedError) as ctx:
                    run_with_transient_retry(
                        op,
                        attempts=3,
                        backoff_seconds=0.5,
                        secondary_rate_limit_backoff_seconds=15.0,
                        jitter_ratio=0.0,
                        rate_limit_max_wait_seconds=90.0,
                        sleep_fn=sleeps.append,
                    )
                self.assertEqual(calls, 3)
                self.assertEqual(sleeps, [15.0, 30.0])
                self.assertTrue(ctx.exception.is_secondary)

                rest_calls = 0
                def rest_fallback() -> dict:
                    nonlocal rest_calls
                    rest_calls += 1
                    return {}

                with self.assertRaises(RateLimitExhaustedError):
                    enrich_pr_with_rest_fallback(
                        lambda: (_ for _ in ()).throw(ctx.exception),
                        rest_fallback,
                    )
                self.assertEqual(rest_calls, 0)

    def test_probe_and_check_rate_limit_budget(self) -> None:
        def fake_run(_cmd) -> str:
            return json.dumps({"resources": {"core": {"limit": 5000, "remaining": 20, "reset": 1050}}})

        snap = probe_github_rate_limit(fake_run, resource="core")
        self.assertEqual(snap, {"resource": "core", "remaining": 20, "reset_epoch": 1050, "limit": 5000})

        sleeps: list[float] = []
        check_rate_limit_budget(
            fake_run,
            min_remaining=100,
            max_wait_seconds=90.0,
            sleep_fn=sleeps.append,
            now_fn=lambda: 1000.0,
        )
        self.assertEqual(sleeps, [51.0])

        with self.assertRaises(RateLimitExhaustedError):
            check_rate_limit_budget(
                fake_run,
                min_remaining=100,
                max_wait_seconds=30.0,
                sleep_fn=sleeps.append,
                now_fn=lambda: 1000.0,
            )


if __name__ == "__main__":
    unittest.main()
