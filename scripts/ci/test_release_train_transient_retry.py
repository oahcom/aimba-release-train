#!/usr/bin/env python3
"""Deterministic unit tests for transient EOF/TLS/reset retry in release_train."""
from __future__ import annotations

import json
import math
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from scripts.ci import release_train_status
from scripts.ci.gh_transient_retry import (
    DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
    DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS,
    DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_BACKOFF_SECONDS,
    DEFAULT_TRANSIENT_JITTER_RATIO,
    RateLimitExceededError,
    _compute_backoff_delay,
    _env_float,
    _format_reset_utc,
    check_github_rate_limit_budget,
    enrich_pr_with_rest_fallback,
    is_not_found_error,
    is_rate_limit_error,
    is_transient_error,
    parse_rate_limit_info,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
from scripts.ci import release_train as rt
from scripts.ci.release_train import GitHubCLI, wait_for_required_checks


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
        ]
        for msg in transient_msgs:
            with self.subTest(msg=msg):
                self.assertTrue(is_transient_error(RuntimeError(msg)))
                self.assertFalse(is_rate_limit_error(RuntimeError(msg)))

        self.assertTrue(is_transient_error(subprocess.TimeoutExpired(["gh"], 10)))
        self.assertFalse(is_rate_limit_error(subprocess.TimeoutExpired(["gh"], 10)))

        rate_limit_msgs = [
            "HTTP 429: Too Many Requests",
            "429 Too Many Requests",
            "too many requests",
            "HTTP 403: API rate limit exceeded",
            "HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0",
            "HTTP 403: You have exceeded a secondary rate limit",
            "HTTP 403: abuse detection",
        ]
        for msg in rate_limit_msgs:
            with self.subTest(rate_limit_msg=msg):
                self.assertTrue(is_rate_limit_error(RuntimeError(msg)))
                self.assertFalse(is_transient_error(RuntimeError(msg)))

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
                self.assertFalse(is_rate_limit_error(RuntimeError(msg)))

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
        payload = json.dumps({"total_count": 1, "check_runs": [{"id": 7, "name": "rt-gates", "status": "completed", "conclusion": "success"}]})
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

    def test_ensure_branch_does_not_post_when_exists_lookup_fails(self) -> None:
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

    def test_ensure_branch_retries_transient_post_eof(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "branch_exists", return_value=False), \
             mock.patch.object(gh, "_run", side_effect=[RuntimeError('Post "...": EOF'), "{}"]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)
        for call in run_mock.call_args_list:
            args = call.args[0]
            self.assertIn("POST", args)
            self.assertIn("ref=refs/heads/release/2026-12-07", args)
            self.assertIn("sha=deadbeef", args)

    def test_ensure_branch_does_not_retry_reference_already_exists(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "branch_exists", return_value=False), \
             mock.patch.object(gh, "_run", side_effect=RuntimeError("gh: Unprocessable Entity (HTTP 422)")) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "HTTP 422"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()

    def test_ensure_branch_422_reference_already_exists_matches_target_sha_after_eof_replay(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        ref_payload = json.dumps({"object": {"sha": "deadbeef"}})
        with mock.patch.object(gh, "branch_exists", return_value=False), \
             mock.patch.object(
                 gh, "_run",
                 side_effect=[
                     RuntimeError('Post "...": EOF'),
                     RuntimeError("gh: Reference already exists (HTTP 422)"),
                     ref_payload,
                 ],
             ) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 3)
        self.assertEqual(sleep_mock.call_count, 1)
        self.assertIn("POST", run_mock.call_args_list[0].args[0])
        self.assertIn("POST", run_mock.call_args_list[1].args[0])
        self.assertIn("repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/release/2026-12-07", run_mock.call_args_list[2].args[0])

    def test_ensure_branch_422_reference_already_exists_mismatched_sha_fails_closed(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        ref_payload = json.dumps({"object": {"sha": "other123"}})
        with mock.patch.object(gh, "branch_exists", return_value=False), \
             mock.patch.object(
                 gh, "_run",
                 side_effect=[
                     RuntimeError("gh: Reference already exists (HTTP 422)"),
                     ref_payload,
                 ],
             ) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "already exists at other123, expected deadbeef"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 2)
        sleep_mock.assert_not_called()

    def test_ensure_branch_422_reference_already_exists_reread_failure_fails_closed(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "branch_exists", return_value=False), \
             mock.patch.object(
                 gh, "_run",
                 side_effect=[
                     RuntimeError("gh: Reference already exists (HTTP 422)"),
                     RuntimeError('Get "...": EOF'),
                     RuntimeError('Get "...": EOF'),
                     RuntimeError('Get "...": EOF'),
                 ],
             ) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.ensure_branch("release/2026-12-07", "deadbeef")
        self.assertEqual(run_mock.call_count, 4)
        self.assertEqual(sleep_mock.call_count, 2)

    def test_retarget_pr_base_retries_transient_eof(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), ""]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh.retarget_pr_base(42, "release/2026-12-07")
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)
        for call in run_mock.call_args_list:
            args = call.args[0]
            self.assertEqual(args[:3], ["gh", "pr", "edit"])
            self.assertIn("--base", args)
            self.assertEqual(args[args.index("--base") + 1], "release/2026-12-07")

    def test_fast_forward_branch_retries_transient_eof_and_keeps_payload(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), "{}"]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh.fast_forward_branch("main", "deadbeef")
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)
        for call in run_mock.call_args_list:
            self.assertIn("PATCH", call.args[0])
            self.assertEqual(json.loads(call.kwargs["input_text"]), {"sha": "deadbeef", "force": False})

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

    def test_release_create_never_retries_after_transient(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:3] == ["gh", "release", "create"]:
                raise RuntimeError("unexpected EOF")
            raise RuntimeError("gh: Not Found (HTTP 404)")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.07", "deadbeef", "notes")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertIn("--target", creates[0])
        self.assertEqual(creates[0][creates[0].index("--target") + 1], "deadbeef")
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.07")
        self.assertEqual(creates[0][creates[0].index("--notes") + 1], "notes")
        sleep_mock.assert_not_called()

    def test_wait_for_required_checks_aborts_on_unreadable_check_runs(self) -> None:
        calls = []

        def fetch(sha):
            calls.append(sha)
            raise ValueError("Malformed check-runs payload for abc1234deadbe: boom")

        with self.assertRaisesRegex(RuntimeError, "unreadable check-runs for abc1234deadb"):
            wait_for_required_checks(
                fetch, "abc1234deadbe", sleep_fn=lambda _seconds: None, clock_fn=lambda: 1000.0,
            )
        self.assertEqual(calls, ["abc1234deadbe"])

    def test_bisect_batch_propagates_unreadable_check_runs_instead_of_ejecting(self) -> None:
        from scripts.ci.release_train_selection import bisect_batch

        def test_subset(_items):
            raise RuntimeError("unreadable check-runs for abc1234deadbe: boom")

        with self.assertRaisesRegex(RuntimeError, "unreadable check-runs"):
            bisect_batch([1, 2], test_subset)

    def test_check_fetch_timeouts_abort_bisect_without_ejecting_pr(self) -> None:
        from contextlib import redirect_stderr
        import io
        from scripts.ci.release_train_selection import bisect_batch

        class EjectionRecorder:
            def __init__(self) -> None:
                self.calls = []

            def eject_pr(self, number, reason) -> None:
                self.calls.append((number, reason))

        scenarios = (
            ("consecutive-limit", 1, 600),
            ("poll-deadline", 10, 5),
        )
        for name, max_timeouts, timeout_seconds in scenarios:
            with self.subTest(name=name):
                now = {"t": 0.0}
                gh = EjectionRecorder()

                def fetch(_sha):
                    raise TimeoutError("check-runs transport timed out")

                def sleep(seconds):
                    now["t"] += seconds

                def test_subset(_items):
                    return wait_for_required_checks(
                        fetch, "c" * 40, required=("rt-gates",),
                        timeout_seconds=timeout_seconds, poll_interval_seconds=5,
                        max_transient_timeouts=max_timeouts,
                        sleep_fn=sleep, clock_fn=lambda: now["t"],
                    )

                # This is the production ordering: bisect first, then eject only
                # returned bad_items. A transport exception must unwind before it.
                with redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(RuntimeError, "timeout"):
                        _ok_items, bad_items = bisect_batch([42], test_subset)
                        for bad_pr, reasons in bad_items:
                            gh.eject_pr(bad_pr, "; ".join(reasons))
                self.assertEqual(gh.calls, [])

    def test_wait_for_required_checks_resets_timeout_budget_after_pending_read(self) -> None:
        # A pending read also has to clear the budget; a success would end the loop.
        script = iter(["timeout"] * 5 + ["pending"] + ["timeout"] * 5 + ["ok"])
        pending_runs = [{
            "id": 1, "name": "gate", "status": "in_progress", "conclusion": None, "app": {"id": 15368},
        }]
        ok_runs = [{
            "id": 1, "name": "gate", "status": "completed", "conclusion": "success", "app": {"id": 15368},
        }]

        def fetch(_sha):
            kind = next(script)
            if kind == "timeout":
                raise TimeoutError("slow")
            return pending_runs if kind == "pending" else ok_runs

        ok, details = wait_for_required_checks(
            fetch, "abc1234deadbe", required=("gate",),
            sleep_fn=lambda _seconds: None, clock_fn=lambda: 0.0,
        )
        self.assertTrue(ok, details)

    def test_eject_pr_removes_ready_and_records_ejected(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        with mock.patch("scripts.ci.release_train.subprocess.run") as proc_mock, \
             mock.patch.object(gh, "_run", return_value="") as run_mock:
            gh.eject_pr(42, "checks failed")
        joined = " ".join(str(part) for part in proc_mock.call_args.args[0])
        self.assertIn("DELETE", joined)
        self.assertIn("ready-for-release", joined)
        label_call, comment_call = run_mock.call_args_list[:2]
        self.assertEqual(json.loads(label_call.kwargs["input_text"]), {"labels": ["release-ejected"]})
        self.assertIn("checks failed", json.loads(comment_call.kwargs["input_text"])["body"])
        self.assertGreaterEqual(len(run_mock.call_args_list), 3)
        self.assertIn("closingIssuesReferences,title,body", " ".join(run_mock.call_args_list[2].args[0]))

    def test_git_remote_retries_fetch_and_transient_push_but_never_deterministic_push_errors(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("GnuTLS recv error"), ""]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh._git_remote(["fetch", "origin", "main"])
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)

        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("GnuTLS recv error (-110): The TLS connection was non-properly terminated."), ""]) as push_ok_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh._git_remote(["push", "--force", "origin", "release-staging/2026-12-08:refs/heads/release-staging/2026-12-08"])
        self.assertEqual(push_ok_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("! [rejected] main -> main (non-fast-forward)")) as push_rej_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "non-fast-forward"):
                gh._git_remote(["push", "origin", "abc:refs/heads/main"])
        self.assertEqual(push_rej_mock.call_count, 1)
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
            rc = rt.main(["--dry-run"])
        self.assertEqual(rc, rt.BLOCKED_EXIT_CODE)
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

    def test_cumulative_rate_limit_wait_exceeding_budget_fails_fast(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def multi_wait_op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 429: Too Many Requests; Retry-After: 60")
            raise RuntimeError("HTTP 429: Too Many Requests; Retry-After: 50")

        with self.assertRaises(RateLimitExceededError) as ctx:
            run_with_transient_retry(
                multi_wait_op,
                attempts=4,
                sleep_fn=sleeps.append,
                clock_fn=lambda: 1000.0,
                max_rate_limit_wait_seconds=100.0,
            )
        self.assertEqual(calls, 2)
        self.assertEqual(sleeps, [60.0])
        self.assertAlmostEqual(ctx.exception.wait_seconds or 0.0, 110.0)

    def test_secondary_rate_limit_without_header_uses_safe_backoff_baseline_and_budget(self) -> None:
        sleeps: list[float] = []
        calls = 0

        def secondary_op() -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 403: You have exceeded a secondary rate limit")
            return "ok-secondary"

        res = run_with_transient_retry(
            secondary_op,
            attempts=2,
            backoff_seconds=0.5,
            sleep_fn=sleeps.append,
            rand_fn=lambda: 0.0,
            max_rate_limit_wait_seconds=120.0,
        )
        self.assertEqual(res, "ok-secondary")
        self.assertEqual(sleeps, [DEFAULT_SECONDARY_RATE_LIMIT_BACKOFF_SECONDS])

        sleeps.clear()
        with self.assertRaises(RateLimitExceededError):
            run_with_transient_retry(
                lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: You have exceeded a secondary rate limit")),
                attempts=4,
                secondary_backoff_seconds=15.0,
                max_rate_limit_wait_seconds=40.0,
                sleep_fn=sleeps.append,
                rand_fn=lambda: 0.0,
            )
        self.assertEqual(sleeps, [15.0])

    def test_non_finite_retry_params_and_abnormal_clock_fallback_safely(self) -> None:
        def _fail_once(err_msg: str):
            calls = 0

            def _op() -> str:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError(err_msg)
                return "ok"

            return _op

        for bad_backoff in (float("inf"), float("-inf"), float("nan"), -1.0, True, False, 10**10000):
            with self.subTest(bad_backoff=bad_backoff):
                sleeps: list[float] = []
                self.assertEqual(run_with_transient_retry(_fail_once("unexpected EOF"), attempts=2, backoff_seconds=bad_backoff, jitter_ratio=0.0, sleep_fn=sleeps.append), "ok")
                self.assertEqual(sleeps, [DEFAULT_TRANSIENT_BACKOFF_SECONDS])

        for bad_jitter in (float("nan"), float("inf"), float("-inf"), -0.5, True, False, 10**10000):
            with self.subTest(bad_jitter=bad_jitter):
                sleeps = []
                self.assertEqual(run_with_transient_retry(_fail_once("HTTP 502: Bad Gateway"), attempts=2, backoff_seconds=1.0, jitter_ratio=bad_jitter, sleep_fn=sleeps.append, rand_fn=lambda: 0.5), "ok")
                self.assertEqual(sleeps, [1.0 + 1.0 * DEFAULT_TRANSIENT_JITTER_RATIO * 0.5])

        for bad_rand in (lambda: True, lambda: False, lambda: 10**10000):
            sleeps = []
            self.assertEqual(run_with_transient_retry(_fail_once("unexpected EOF"), attempts=2, backoff_seconds=1.0, jitter_ratio=0.5, sleep_fn=sleeps.append, rand_fn=bad_rand), "ok")
            self.assertEqual(sleeps, [1.0])

        exc_reset = RuntimeError("HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1050")
        for bad_buf in (float("inf"), float("nan"), -3.0, True, False, 10**10000):
            with self.subTest(bad_buf=bad_buf):
                info = parse_rate_limit_info(exc_reset, clock_fn=lambda: 1000.0, reset_buffer_seconds=bad_buf)
                self.assertAlmostEqual(info["wait_seconds"], 50.0 + DEFAULT_RATE_LIMIT_RESET_BUFFER_SECONDS)

        low_payload = json.dumps({"resources": {"core": {"limit": 5000, "remaining": 10, "reset": 1040}, "graphql": {"limit": 5000, "remaining": 4000, "reset": 2000}}})
        ok_payload = json.dumps({"resources": {"core": {"limit": 5000, "remaining": 4500, "reset": 2000}, "graphql": {"limit": 5000, "remaining": 4800, "reset": 2000}}})
        abnormal_clocks = (
            lambda: float("inf"), lambda: float("-inf"), lambda: float("nan"), lambda: True, lambda: False, lambda: 10**10000,
            lambda: (_ for _ in ()).throw(RuntimeError("clock unavailable")),
        )
        with mock.patch("scripts.ci.gh_transient_retry.time.time", return_value=1000.0):
            for idx, bad_clock in enumerate(abnormal_clocks):
                with self.subTest(clock_case=idx):
                    info = parse_rate_limit_info(exc_reset, clock_fn=bad_clock, reset_buffer_seconds=float("inf"))
                    self.assertTrue(math.isfinite(info["wait_seconds"]))
                    self.assertAlmostEqual(info["wait_seconds"], 52.0)
                    sleeps = []
                    responses = iter([low_payload, ok_payload])
                    res_budget = check_github_rate_limit_budget(lambda _cmd: next(responses), min_core_remaining=100, min_graphql_remaining=50, max_wait_seconds=120.0, reset_buffer_seconds=2.0, sleep_fn=sleeps.append, clock_fn=bad_clock)
                    self.assertTrue(res_budget["ok"])
                    self.assertEqual(sleeps, [42.0])

    def test_out_of_range_reset_epoch_and_extreme_backoff_never_overflow(self) -> None:
        self.assertEqual((_format_reset_utc(1700000000000), _format_reset_utc(True), _format_reset_utc(10**10000)), ("epoch:1700000000000", "unknown", "epoch:overflow"))
        huge_info = parse_rate_limit_info(RuntimeError(f"HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: {'9' * 5000}"), clock_fn=lambda: 1000.0)
        self.assertEqual((huge_info["reset_epoch"], huge_info["wait_seconds"]), (None, None))
        for err_msg in (
            "HTTP 403: API rate limit exceeded; X-RateLimit-Remaining: 0; X-RateLimit-Reset: 1700000000000",
            "HTTP 429: Too Many Requests; Retry-After: 1e308",
        ):
            sleeps: list[float] = []
            logs: list[str] = []
            with self.subTest(err_msg=err_msg), self.assertRaises(RateLimitExceededError):
                run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError(err_msg)), attempts=2, sleep_fn=sleeps.append, clock_fn=lambda: 1000.0, max_rate_limit_wait_seconds=120.0, log_fn=logs.append)
            self.assertEqual(sleeps, [])
            self.assertTrue(any("epoch:" in line for line in logs))

        sleeps = []
        with self.assertRaisesRegex(RuntimeError, "EOF"):
            run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError("unexpected EOF")), attempts=3, backoff_seconds=1e308, jitter_ratio=0.5, sleep_fn=sleeps.append, rand_fn=lambda: 0.5)
        self.assertEqual(sleeps, [DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS, DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS])
        self.assertEqual((_compute_backoff_delay(1.0, 2000, 0.25, lambda: 0.5, cap_seconds=DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS), _compute_backoff_delay(1.0, 10**30, 0.25, lambda: 0.5, cap_seconds=DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS), _compute_backoff_delay(1.0, True, 0.0, lambda: 0.0, cap_seconds=300.0)), (DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS, DEFAULT_MAX_TRANSIENT_BACKOFF_SECONDS, 1.0))
        with self.assertRaises(RateLimitExceededError):
            run_with_transient_retry(lambda: (_ for _ in ()).throw(RuntimeError("HTTP 403: secondary rate limit")), attempts=2, secondary_backoff_seconds=1e308, max_rate_limit_wait_seconds=120.0, sleep_fn=sleeps.append)
        for bad_att in (True, False, 0, 101):
            with self.assertRaises(ValueError): run_with_transient_retry(lambda: "ok", attempts=bad_att)
        low_core = json.dumps({"resources": {"core": {"limit": 5000, "remaining": 50, "reset": 9999}, "graphql": {"limit": 5000, "remaining": 4000, "reset": 2000}}})
        for bad_min in (True, False, float("inf"), float("nan")):
            with self.subTest(bad_min=bad_min), self.assertRaises(ValueError): check_github_rate_limit_budget(lambda _cmd: low_core, min_core_remaining=bad_min, min_graphql_remaining=bad_min, max_wait_seconds=10.0, clock_fn=lambda: 1000.0)


    def test_wait_for_required_checks_tolerates_transient_http_5xx_and_fails_closed_on_403_or_limit(self) -> None:
        from contextlib import redirect_stderr
        import io

        # 3 consecutive HTTP 503 errors then success -> recovers cleanly
        calls = {"n": 0}
        now = {"t": 0.0}

        def fetch_503_then_ok(_sha):
            calls["n"] += 1
            if calls["n"] <= 3:
                raise RuntimeError("Command failed (1): gh api ...\ngh: HTTP 503 Service Unavailable")
            return [{"name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]

        buf = io.StringIO()
        with redirect_stderr(buf):
            ok, details = wait_for_required_checks(
                fetch_503_then_ok, "d" * 40, required=("rt-gates",),
                timeout_seconds=600, poll_interval_seconds=10,
                sleep_fn=lambda dt: now.__setitem__("t", now["t"] + dt),
                clock_fn=lambda: now["t"],
            )
        self.assertTrue(ok, details)
        self.assertEqual(calls["n"], 4)
        self.assertIn("transient timeout (3/5)", buf.getvalue())

        # Exceeding max_transient_timeouts on HTTP 503 fails closed
        now2 = {"t": 0.0}
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "transient timeout limit exceeded"):
                wait_for_required_checks(
                    lambda _sha: (_ for _ in ()).throw(RuntimeError("gh: HTTP 503 Service Unavailable")),
                    "e" * 40, required=("rt-gates",),
                    timeout_seconds=600, poll_interval_seconds=10,
                    max_transient_timeouts=5,
                    sleep_fn=lambda dt: now2.__setitem__("t", now2["t"] + dt),
                    clock_fn=lambda: now2["t"],
                )

        # Non-transient HTTP 403 fails closed immediately on attempt 1
        err_calls = {"n": 0}

        def fetch_403(_sha):
            err_calls["n"] += 1
            raise RuntimeError("gh: HTTP 403 Forbidden")

        with self.assertRaisesRegex(RuntimeError, "HTTP 403 Forbidden"):
            wait_for_required_checks(
                fetch_403, "f" * 40, required=("rt-gates",),
                sleep_fn=lambda _dt: None, clock_fn=lambda: 0.0,
            )
        self.assertEqual(err_calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
