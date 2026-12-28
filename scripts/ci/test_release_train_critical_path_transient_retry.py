#!/usr/bin/env python3
"""Targeted tests for bounded transient-error retries on critical release-train gh paths.

Covers:
1. Integration-branch evidence audit (`GitHubCLI.get_pr_metadata` / `get_pr_metadata_for_integration_audit`)
2. Protection unlock/reconcile PUT (`GitHubCLI.reconcile_integration_release_protection` / `reconcile_main_protection`)
3. Turbo work-identity queries (`fetch_work_identity` for main ref, release ref, and PR list)
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parent.parent
for _p in (str(REPO_ROOT), str(CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _release_train_turbo_lifecycle as lifecycle
from scripts.ci import release_train_evidence as evidence
from scripts.ci.gh_transient_retry import fail_closed_on_transient_errors
from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_integration import TransientAuditError
from scripts.ci.release_train_signal_guard import RunCancelledError, ShutdownSignalGuard


REPO = "oahcom/AiMemoryBrainArchitecture"
SHA_MAIN = "a" * 40
SHA_REL = "b" * 40


class TestCriticalPathGhTransientRetry(unittest.TestCase):
    def test_get_pr_metadata_survives_four_proxy_resets_and_succeeds_on_fifth(self) -> None:
        gh = GitHubCLI(REPO)
        payload = json.dumps({"number": 4325, "title": "test", "headRefOid": SHA_MAIN})
        errors = [
            RuntimeError('Post "https://api.github.com/graphql": read tcp 127.0.0.1:57088->127.0.0.1:7897: read: connection reset by peer'),
            RuntimeError('Post "https://api.github.com/graphql": EOF'),
            RuntimeError('Post "https://api.github.com/graphql": net/http: TLS handshake timeout'),
            RuntimeError('Post "https://api.github.com/graphql": dial tcp 127.0.0.1:7897: i/o timeout'),
            payload,
        ]
        sleeps: list[float] = []
        with mock.patch.object(gh, "_run", side_effect=errors) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            meta = gh.get_pr_metadata_for_integration_audit(4325)
        self.assertEqual(meta, {"number": 4325, "title": "test", "headRefOid": SHA_MAIN})
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(len(sleeps), 4)
        self.assertGreaterEqual(sleeps[0], 1.0)
        self.assertGreater(sleeps[3], sleeps[0])

    def test_get_pr_metadata_exhausted_remains_fail_closed_transient_audit_error(self) -> None:
        gh = GitHubCLI(REPO)
        err = RuntimeError('Post "https://api.github.com/graphql": read tcp 127.0.0.1:57088->127.0.0.1:7897: read: connection reset by peer')
        sleeps: list[float] = []
        with mock.patch.object(gh, "_run", side_effect=err) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            with self.assertRaises(TransientAuditError) as ctx:
                with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                    gh.get_pr_metadata_for_integration_audit(4325)
        self.assertIn("connection reset by peer", str(ctx.exception))
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(len(sleeps), 4)

    def test_get_pr_metadata_non_transient_403_and_404_zero_retries(self) -> None:
        gh = GitHubCLI(REPO)
        sleeps: list[float] = []
        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 403: Forbidden")) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
                gh.get_pr_metadata_for_integration_audit(4325)
        self.assertEqual(run_mock.call_count, 1)
        self.assertEqual(sleeps, [])

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 404: Not Found")) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            self.assertIsNone(gh.get_pr_metadata_for_integration_audit(4325))
        self.assertEqual(run_mock.call_count, 1)
        self.assertEqual(sleeps, [])

    def test_protection_unlock_put_survives_proxy_resets_and_preserves_payload(self) -> None:
        gh = GitHubCLI(REPO)
        responses = [
            RuntimeError('Put "https://api.github.com/repos/.../protection": read: connection reset by peer'),
            RuntimeError('Put "https://api.github.com/repos/.../protection": EOF'),
            RuntimeError('Put "https://api.github.com/repos/.../protection": i/o timeout'),
            "{}",
        ]
        sleeps: list[float] = []
        with mock.patch.object(gh, "_run", side_effect=responses) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            gh.reconcile_integration_release_protection(
                "release/2026-12-28", ["rt-gates"], locked=False, allow_during_cleanup=True,
            )
        self.assertEqual(run_mock.call_count, 4)
        self.assertEqual(len(sleeps), 3)
        payloads = [c.kwargs.get("input_text") for c in run_mock.call_args_list]
        self.assertEqual(len(set(payloads)), 1)
        self.assertFalse(json.loads(payloads[0])["lock_branch"])
        self.assertTrue(all(c.kwargs.get("allow_during_cleanup") is True for c in run_mock.call_args_list))

    def test_protection_unlock_put_exhausted_fail_closed_and_403_404_zero_retries(self) -> None:
        gh = GitHubCLI(REPO)
        sleeps: list[float] = []
        with mock.patch.object(
            gh, "_run", side_effect=RuntimeError('Put ".../protection": connection reset by peer'),
        ) as run_mock, mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            with self.assertRaisesRegex(RuntimeError, "connection reset by peer"):
                gh.reconcile_integration_release_protection(
                    "release/2026-12-28", ["rt-gates"], locked=False, allow_during_cleanup=True,
                )
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(len(sleeps), 4)

        for permanent in ("HTTP 403: Forbidden", "HTTP 404: Not Found"):
            sleeps.clear()
            with mock.patch.object(gh, "_run", side_effect=RuntimeError(permanent)) as run_mock, \
                 mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
                with self.assertRaisesRegex(RuntimeError, permanent[:8]):
                    gh.reconcile_integration_release_protection("release/2026-12-28", ["rt-gates"], locked=False)
            self.assertEqual(run_mock.call_count, 1)
            self.assertEqual(sleeps, [])

    def test_cleanup_retry_backoff_aborts_when_signal_guard_cleanup_budget_exhausted(self) -> None:
        gh = GitHubCLI(REPO)
        guard = ShutdownSignalGuard(cleanup_budget_seconds=0.01)
        guard.request_cancel(15)
        with mock.patch("scripts.ci.release_train_github.get_active_signal_guard", return_value=guard), \
             mock.patch.object(guard, "remaining_cleanup_budget", return_value=0.0), \
             mock.patch.object(gh, "_run", side_effect=RuntimeError('Put ".../protection": EOF')) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep") as sleep_mock:
            with self.assertRaises(RunCancelledError):
                gh.reconcile_integration_release_protection(
                    "release/2026-12-28", ["rt-gates"], locked=False, allow_during_cleanup=True,
                )
        self.assertEqual(run_mock.call_count, 1)
        sleep_mock.assert_not_called()


class TestWorkIdentityTransientRetry(unittest.TestCase):
    def _fake_selection(self, branch: str = "release/2026-12-28", exists: bool = True) -> SimpleNamespace:
        return SimpleNamespace(today_branch=branch, today_branch_exists=exists)

    def test_fetch_work_identity_retries_transient_errors_and_succeeds(self) -> None:
        calls: list[list[str]] = []
        main_attempts = 0
        rel_attempts = 0
        pr_attempts = 0

        def fake_run_gh(argv: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal main_attempts, rel_attempts, pr_attempts
            calls.append(list(argv))
            if "git/ref/heads/main" in argv[2]:
                main_attempts += 1
                if main_attempts <= 2:
                    return subprocess.CompletedProcess(
                        argv, 1, "", 'Get "https://api.github.com/.../main": read tcp 127.0.0.1:57142->127.0.0.1:7897: read: connection reset by peer',
                    )
                return subprocess.CompletedProcess(argv, 0, f"{SHA_MAIN}\n", "")
            if "git/ref/heads/release/2026-12-28" in argv[2]:
                rel_attempts += 1
                if rel_attempts == 1:
                    return subprocess.CompletedProcess(argv, 1, "", 'Get "https://api.github.com/...": EOF')
                return subprocess.CompletedProcess(argv, 0, f"{SHA_REL}\n", "")
            if argv[:3] == ["gh", "pr", "list"]:
                pr_attempts += 1
                if pr_attempts == 1:
                    return subprocess.CompletedProcess(argv, 1, "", "net/http: TLS handshake timeout")
                return subprocess.CompletedProcess(argv, 0, json.dumps([{"number": 4948}, {"number": 4951}]), "")
            raise AssertionError(f"unexpected argv: {argv}")

        sleeps: list[float] = []
        with mock.patch.object(lifecycle, "resolve_target_release_branch", return_value=self._fake_selection()):
            wid = lifecycle.fetch_work_identity(
                REPO,
                "2026-12-28",
                gh_pr_list_limit=100,
                run_gh_fn=fake_run_gh,
                build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                gh_query_timeout_seconds=30.0,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(wid.main_sha, SHA_MAIN)
        self.assertEqual(wid.today_branch_sha, SHA_REL)
        self.assertEqual(wid.eligible_prs, (4948, 4951))
        self.assertEqual((main_attempts, rel_attempts, pr_attempts), (3, 2, 2))
        self.assertEqual(len(sleeps), 4)

    def test_fetch_work_identity_exhausted_raises_work_identity_fetch_error(self) -> None:
        calls = 0

        def always_eof(argv: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal calls
            calls += 1
            return subprocess.CompletedProcess(argv, 1, "", 'Get "https://api.github.com/.../main": EOF')

        sleeps: list[float] = []
        with self.assertRaisesRegex(lifecycle.WorkIdentityFetchError, "EOF"):
            lifecycle.fetch_work_identity(
                REPO,
                "2026-12-28",
                gh_pr_list_limit=100,
                run_gh_fn=always_eof,
                build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                gh_query_timeout_seconds=30.0,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(calls, 4)
        self.assertEqual(len(sleeps), 3)

    def test_fetch_work_identity_non_transient_403_and_404_zero_retries(self) -> None:
        for stderr in ("gh: Forbidden (HTTP 403)", "gh: Not Found (HTTP 404)"):
            calls = 0

            def fail_perm(argv: list[str], msg: str = stderr) -> subprocess.CompletedProcess[str]:
                nonlocal calls
                calls += 1
                return subprocess.CompletedProcess(argv, 1, "", msg)

            sleeps: list[float] = []
            with self.assertRaises(lifecycle.WorkIdentityFetchError):
                lifecycle.fetch_work_identity(
                    REPO,
                    "2026-12-28",
                    gh_pr_list_limit=100,
                    run_gh_fn=fail_perm,
                    build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                    gh_query_timeout_seconds=30.0,
                    sleep_fn=sleeps.append,
                )
            self.assertEqual(calls, 1)
            self.assertEqual(sleeps, [])

        # Missing release branch (404) must preserve existing empty branch_sha behavior with 0 retries.
        rel_calls = 0

        def missing_rel(argv: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal rel_calls
            if "git/ref/heads/main" in argv[2]:
                return subprocess.CompletedProcess(argv, 0, f"{SHA_MAIN}\n", "")
            if "git/ref/heads/release/" in argv[2]:
                rel_calls += 1
                return subprocess.CompletedProcess(argv, 1, "", "gh: Not Found (HTTP 404)")
            return subprocess.CompletedProcess(argv, 0, "[]", "")

        sleeps = []
        with mock.patch.object(lifecycle, "resolve_target_release_branch", return_value=self._fake_selection()):
            wid = lifecycle.fetch_work_identity(
                REPO,
                "2026-12-28",
                gh_pr_list_limit=100,
                run_gh_fn=missing_rel,
                build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                gh_query_timeout_seconds=30.0,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(wid.today_branch_sha, "")
        self.assertEqual(rel_calls, 1)
        self.assertEqual(sleeps, [])

    def test_fetch_work_identity_stop_requested_aborts_retry_immediately(self) -> None:
        calls = 0
        stop = False

        def fail_then_stop(argv: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal calls, stop
            calls += 1
            stop = True
            return subprocess.CompletedProcess(argv, 1, "", 'Get "...": connection reset by peer')

        sleeps: list[float] = []
        with self.assertRaises(InterruptedError):
            lifecycle.fetch_work_identity(
                REPO,
                "2026-12-28",
                gh_pr_list_limit=100,
                run_gh_fn=fail_then_stop,
                build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                gh_query_timeout_seconds=30.0,
                stop_requested_fn=lambda: stop,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])

    def test_fetch_work_identity_port_54044_not_misclassified_as_http_404(self) -> None:
        rel_calls = 0

        def fake_run_gh(argv: list[str]) -> subprocess.CompletedProcess[str]:
            nonlocal rel_calls
            if "git/ref/heads/main" in argv[2]:
                return subprocess.CompletedProcess(argv, 0, f"{SHA_MAIN}\n", "")
            if "git/ref/heads/release/2026-12-28" in argv[2]:
                rel_calls += 1
                if rel_calls == 1:
                    return subprocess.CompletedProcess(
                        argv, 1, "",
                        'Get "https://api.github.com/.../release/2026-12-28": read tcp 127.0.0.1:54044->127.0.0.1:7897: read: connection reset by peer',
                    )
                return subprocess.CompletedProcess(argv, 0, f"{SHA_REL}\n", "")
            return subprocess.CompletedProcess(argv, 0, "[]", "")

        sleeps: list[float] = []
        with mock.patch.object(lifecycle, "resolve_target_release_branch", return_value=self._fake_selection()):
            wid = lifecycle.fetch_work_identity(
                REPO,
                "2026-12-28",
                gh_pr_list_limit=100,
                run_gh_fn=fake_run_gh,
                build_gh_cli_fn=lambda: GitHubCLI(REPO, dry_run=True),
                gh_query_timeout_seconds=30.0,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(wid.today_branch_sha, SHA_REL)
        self.assertEqual(rel_calls, 2)
        self.assertEqual(len(sleeps), 1)


class TestGitFetchAndEvidenceTransientRetry(unittest.TestCase):
    def test_git_remote_fetch_survives_proxy_reset_gnutls_and_tls_handshake_errors(self) -> None:
        gh = GitHubCLI(REPO)
        responses = [
            RuntimeError("fatal: unable to access 'https://github.com/o/r.git/': Recv failure: Connection reset by peer"),
            RuntimeError("fatal: unable to access 'https://github.com/o/r.git/': GnuTLS recv error (-110): The TLS connection was non-properly terminated."),
            RuntimeError("fatal: unable to access 'https://github.com/o/r.git/': TLS handshake failed"),
            RuntimeError("fatal: unable to access 'https://github.com/o/r.git/': Recv failure"),
            "",
        ]
        sleeps: list[float] = []
        with mock.patch.object(gh, "_run", side_effect=responses) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            out = gh._git_remote(["fetch", "--no-tags", "origin", SHA_MAIN])
        self.assertEqual(out, "")
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(len(sleeps), 4)
        self.assertGreaterEqual(sum(sleeps), 15.0)

    def test_git_remote_fetch_exhausted_fail_closed_and_cert_error_zero_retries(self) -> None:
        gh = GitHubCLI(REPO)
        sleeps: list[float] = []
        with mock.patch.object(
            gh, "_run", side_effect=RuntimeError("fatal: Recv failure: Connection reset by peer"),
        ) as run_mock, mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            with self.assertRaisesRegex(RuntimeError, "Connection reset by peer"):
                gh._git_remote(["fetch", "--no-tags", "origin", SHA_MAIN])
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(len(sleeps), 4)

        sleeps.clear()
        with mock.patch.object(
            gh, "_run", side_effect=RuntimeError("TLS handshake failed: x509: certificate verify failed"),
        ) as run_mock, mock.patch("scripts.ci.release_train_github.time.sleep", side_effect=sleeps.append):
            with self.assertRaisesRegex(RuntimeError, "certificate verify failed"):
                gh._git_remote(["fetch", "--no-tags", "origin", SHA_MAIN])
        self.assertEqual(run_mock.call_count, 1)
        self.assertEqual(sleeps, [])

    def test_git_remote_clone_passes_hardened_retry_budget(self) -> None:
        gh = GitHubCLI(REPO)
        with mock.patch("scripts.ci.release_train_github.run_git_clone_with_retry", return_value="") as clone_mock:
            gh._git_remote(["clone", "https://github.com/o/r.git", "/tmp/dest"])
        self.assertEqual(clone_mock.call_count, 1)
        self.assertEqual(clone_mock.call_args.kwargs.get("attempts"), 5)
        self.assertEqual(clone_mock.call_args.kwargs.get("backoff_seconds"), 1.0)

    def test_evidence_ensure_commit_fallback_retries_transient_fetch_and_fails_closed_on_exhaustion(self) -> None:
        fetch_calls = 0

        def fake_git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
            nonlocal fetch_calls
            if args[:2] == ("rev-parse", "--verify"):
                if fetch_calls >= 3:
                    return subprocess.CompletedProcess(["git", *args], 0, f"{SHA_MAIN}\n", "")
                return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: Needed a single revision")
            if args[0] == "fetch":
                fetch_calls += 1
                if fetch_calls == 1:
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: Recv failure: Connection reset by peer")
                if fetch_calls == 2:
                    return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: GnuTLS recv error (-110)")
                return subprocess.CompletedProcess(["git", *args], 0, "", "")
            raise AssertionError(f"unexpected git args: {args}")

        sleeps: list[float] = []
        with mock.patch.object(evidence, "_git", side_effect=fake_git), \
             mock.patch("scripts.ci.release_train_evidence.time.sleep", side_effect=sleeps.append):
            got = evidence._ensure_commit(SHA_MAIN, "/tmp/repo", None)
        self.assertEqual(got, SHA_MAIN)
        self.assertEqual(fetch_calls, 3)
        self.assertEqual(len(sleeps), 2)
        self.assertGreaterEqual(sleeps[0], 1.0)

        exhaust_calls = 0

        def always_reset(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
            nonlocal exhaust_calls
            if args[:2] == ("rev-parse", "--verify"):
                return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: Needed a single revision")
            exhaust_calls += 1
            return subprocess.CompletedProcess(["git", *args], 128, "", "fatal: TLS handshake failed")

        sleeps.clear()
        with mock.patch.object(evidence, "_git", side_effect=always_reset), \
             mock.patch("scripts.ci.release_train_evidence.time.sleep", side_effect=sleeps.append):
            self.assertIsNone(evidence._ensure_commit(SHA_MAIN, "/tmp/repo", None))
        self.assertEqual(exhaust_calls, 5)
        self.assertEqual(len(sleeps), 4)


if __name__ == "__main__":
    unittest.main()
