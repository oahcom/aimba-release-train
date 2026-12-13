#!/usr/bin/env python3
"""Deterministic unit tests for transient EOF/TLS/reset retry in release_train."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci.gh_transient_retry import (
    is_not_found_error,
    is_rate_limit_error,
    is_transient_error,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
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


    def test_truncated_json_and_stream_retry_and_non_transient_json_syntax_fails_closed(self) -> None:
        transient_truncated = [
            "unexpected end of JSON input",
            "Command failed (1): gh api --paginate --slurp repos/oahcom/repo/pulls\nunexpected end of JSON input",
            "UNEXPECTED END OF JSON INPUT",
            "unexpected end of stream",
        ]
        for msg in transient_truncated:
            with self.subTest(transient_truncated=msg):
                self.assertTrue(is_transient_error(RuntimeError(msg)))
                self.assertFalse(is_rate_limit_error(RuntimeError(msg)))

        non_transient_json = [
            "invalid character '<' looking for beginning of value",
            "json: cannot unmarshal string into Go value of type int",
            "JSONDecodeError: Expecting property name enclosed in double quotes",
            "HTTP 422: Unprocessable Entity: unexpected end of JSON input",
        ]
        for msg in non_transient_json:
            with self.subTest(non_transient_json=msg):
                self.assertFalse(is_transient_error(RuntimeError(msg)))
                self.assertFalse(is_rate_limit_error(RuntimeError(msg)))

        # End-to-end retry recovers when gh api --paginate --slurp hits truncated JSON once
        attempts = {"n": 0}
        sleeps: list[float] = []

        def flaky_slurp() -> list[dict[str, int]]:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise RuntimeError(
                    "Command failed (1): gh api --paginate --slurp repos/oahcom/repo/pulls\n"
                    "unexpected end of JSON input"
                )
            return [{"number": 42}]

        result = run_with_transient_retry(
            flaky_slurp,
            attempts=3,
            backoff_seconds=0.1,
            sleep_fn=sleeps.append,
            rand_fn=lambda: 0.5,
        )
        self.assertEqual(result, [{"number": 42}])
        self.assertEqual(attempts["n"], 2)
        self.assertEqual(len(sleeps), 1)

        # Non-transient JSON syntax error fails closed on attempt 1 without sleeping
        bad_attempts = {"n": 0}
        bad_sleeps: list[float] = []

        def bad_json() -> None:
            bad_attempts["n"] += 1
            raise RuntimeError("invalid character '<' looking for beginning of value")

        with self.assertRaisesRegex(RuntimeError, "invalid character"):
            run_with_transient_retry(
                bad_json,
                attempts=3,
                backoff_seconds=0.1,
                sleep_fn=bad_sleeps.append,
                rand_fn=lambda: 0.5,
            )
        self.assertEqual(bad_attempts["n"], 1)
        self.assertEqual(bad_sleeps, [])


if __name__ == "__main__":
    unittest.main()
