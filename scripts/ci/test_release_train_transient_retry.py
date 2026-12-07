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
    is_not_found_error,
    is_transient_error,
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
        ]
        for msg in transient_msgs:
            with self.subTest(msg=msg):
                self.assertTrue(is_transient_error(RuntimeError(msg)))

        self.assertTrue(is_transient_error(subprocess.TimeoutExpired(["gh"], 10)))

        non_transient_msgs = [
            "gh: Bad Request (HTTP 400)",
            "HTTP 401: Unauthorized",
            "gh: Resource not accessible by integration (HTTP 403)",
            "gh: Not Found (HTTP 404)",
            "HTTP 422: Unprocessable Entity",
            "x509: certificate signed by unknown authority",
            "GnuTLS: certificate verification failed: untrusted issuer",
            "thereof no match",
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

            def fake_run(args, *, cwd=None, env=None, timeout=None):
                nonlocal calls
                calls += 1
                if calls == 1:
                    dest.mkdir(parents=True, exist_ok=True)
                    (dest / ".git").mkdir(exist_ok=True)
                    (dest / "partial.tmp").write_text("partial", encoding="utf-8")
                    raise RuntimeError("GnuTLS recv error (-110): unexpected EOF")
                self.assertFalse(dest.exists())
                return ""

            with mock.patch.object(gh, "_run", side_effect=fake_run), \
                 mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
                gh._git_remote(["clone", "--branch", "main", "https://github.com/o/r.git", str(dest)])
            self.assertEqual(calls, 2)
            self.assertEqual(sleep_mock.call_count, 1)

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


if __name__ == "__main__":
    unittest.main()
