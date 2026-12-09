"""Regression tests for Fix 1 (git push transient retry), Fix 2a (per-owner transient retry
& optional fallback dispatcher), and Fix 2b (Stage 1 parallel Module Owner dispatch with
PR #28 SQLite resume compatibility and no .owner-cache.json).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train_owner_gate as og
from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_owner_gate import run_owner_approval_gate
from scripts.ci.release_train_selection import CandidatePR

ra = og.ra


def _approval_reply(
    owner: str, sha: str, sid: str, verdict: str = "APPROVE", rejected_prs: list[int] | None = None
) -> str:
    rej = ",".join(str(n) for n in (rejected_prs or [])) if rejected_prs else "none"
    return (
        "Review complete.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rej}\n"
        f"summary: Owner {owner} {verdict}\n"
    )


class _FakeGH:
    def __init__(self, changed_files: list[str], head_sha: str = "1" * 40) -> None:
        self._changed = changed_files
        self._head_sha = head_sha
        self.ejected: list[tuple[int, str]] = []

    def _run(self, args: list[str], *, cwd: str | None = None) -> str:
        if "diff" in args and "--name-only" in args:
            return "\x00".join(self._changed) + "\x00"
        if "diff" in args and "--stat" in args:
            return " 3 files changed, 10 insertions(+)\n"
        if len(args) >= 4 and args[:3] == ["git", "reset", "--hard"]:
            self._head_sha = args[3]
            return ""
        if len(args) >= 3 and args[:3] == ["git", "rev-parse", "HEAD"]:
            return f"{self._head_sha}\n"
        return ""

    def _git_remote(self, subargs: list[str], *, cwd: str | None = None, timeout: int = 120) -> str:
        if len(subargs) >= 3 and subargs[0] == "ls-remote":
            return f"{self._head_sha}\t{subargs[2]}\n"
        return ""

    def eject_pr(self, pr_num: int, reason: str) -> None:
        self.ejected.append((pr_num, reason))

    def get_check_runs(self, sha: str) -> list[dict]:
        return []


class TestGitPushTransientRetry(unittest.TestCase):
    def test_git_push_retries_transient_network_errors_and_succeeds(self) -> None:
        transient_errors = [
            "fatal: unable to access '...': GnuTLS recv error (-110): The TLS connection was non-properly terminated.",
            "fatal: unable to access '...': Could not resolve host: github.com",
            "fatal: the remote end hung up unexpectedly; Connection reset by peer",
            "error: RPC failed; HTTP 503 curl 22 The requested URL returned error: 503",
            "fatal: unexpected EOF while reading from remote",
        ]
        for msg in transient_errors:
            with self.subTest(err=msg):
                gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
                with mock.patch.object(gh, "_run", side_effect=[RuntimeError(msg), ""]) as run_mock, \
                     mock.patch("scripts.ci.release_train_github.time.sleep") as sleep_mock:
                    gh._git_remote(["push", "--force-with-lease", "origin", "release-staging/2026-12-08:refs/heads/release-staging/2026-12-08"])
                self.assertEqual(run_mock.call_count, 2)
                self.assertEqual(sleep_mock.call_count, 1)

    def test_git_push_exhausted_transient_retries_raises(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        msg = "fatal: unable to access '...': Could not resolve host: github.com"
        with mock.patch.object(gh, "_run", side_effect=RuntimeError(msg)) as run_mock, \
             mock.patch("scripts.ci.release_train_github.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "Could not resolve host"):
                gh._git_remote(["push", "origin", "abc:refs/heads/release-staging/2026-12-08"])
        self.assertGreater(run_mock.call_count, 1)
        self.assertEqual(sleep_mock.call_count, run_mock.call_count - 1)

    def test_git_push_never_retries_deterministic_errors(self) -> None:
        deterministic_errors = [
            "! [rejected] release/2026-12-08 -> release/2026-12-08 (non-fast-forward)",
            "remote: Permission to oahcom/repo.git denied; HTTP 403",
            "gh: HTTP 422 Unprocessable Entity: branch is protected",
            "fatal: unable to access '...': x509: certificate signed by unknown authority",
            "! [rejected] feat/timeout-fix -> feat/timeout-fix (non-fast-forward)",
            "! [rejected] release-staging/eof -> release-staging/eof (stale info)",
            "remote: Permission to oahcom/aimba-release-train.git denied (timeout hook)",
            "error: The requested URL returned error: 403 (timed out)",
            "remote: error: GH006: Protected branch update failed due to timeout check",
        ]
        for msg in deterministic_errors:
            with self.subTest(err=msg):
                gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
                with mock.patch.object(gh, "_run", side_effect=RuntimeError(msg)) as run_mock, \
                     mock.patch("scripts.ci.release_train_github.time.sleep") as sleep_mock:
                    with self.assertRaises(RuntimeError):
                        gh._git_remote(["push", "origin", "abc:refs/heads/main"])
                self.assertEqual(run_mock.call_count, 1)
                sleep_mock.assert_not_called()


class TestOwnerGateRetryAndParallelDispatch(unittest.TestCase):
    def setUp(self) -> None:
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self.main_sha = "1" * 40
        self.target_sha = "a" * 40
        self.owners_cfg = {"chief": "A", "owners": {"A": {}, "B": {}, "C": {}, "D": {}}}

    def _run_gate(
        self,
        tmpdir: str,
        session_db: Path,
        *,
        target_sha: str | None = None,
        owners: tuple[str, ...] | list[str] = ("B", "C", "D"),
        fallback_eval_cmd: str | None = None,
        max_workers: int = 4,
        find_verified_owner_session_fn=None,
        verify_owner_session_fn=None,
    ):
        sha = target_sha or self.target_sha
        gh = _FakeGH([f"mod_{o}/lib.rs" for o in owners])
        cand = CandidatePR(
            number=101,
            title="feat: test",
            head_sha=sha,
            created_at="2026-12-08T00:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            comments=[],
            base_branch="release/2026-12-08",
        )
        kwargs = {}
        if find_verified_owner_session_fn is not None:
            kwargs["find_verified_owner_session_fn"] = find_verified_owner_session_fn
        else:
            kwargs["find_verified_owner_session_fn"] = lambda *_a, **_k: None
        if verify_owner_session_fn is not None:
            kwargs["verify_owner_session_fn"] = verify_owner_session_fn
        else:
            kwargs["verify_owner_session_fn"] = lambda *_a, **_k: (True, "ok")
        with (
            mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
            mock.patch.object(ra, "resolve_impacted_owners", return_value=(list(owners), "A")),
            mock.patch.object(ra, "build_owner_review_prompt", side_effect=lambda _r, oid, *_a, **_k: f"PROMPT_FOR_{oid}"),
        ):
            return run_owner_approval_gate(
                gh,
                self.repo,
                tmpdir,
                self.main_sha,
                self.main_sha,
                sha,
                "release/2026-12-08",
                "release-staging/2026-12-08",
                [],
                [cand],
                ("rust-workspace-test",),
                timeout_per_pr=60,
                chatgpt_eval_cmd="primary-dispatcher --mode review",
                approval_issue=None,
                session_db=str(session_db),
                push_staging_fn=lambda: None,
                wait_for_checks_fn=lambda *_a, **_k: (True, []),
                ejected=[],
                owner_max_workers=max_workers,
                owner_retry_attempts=3,
                owner_retry_delay_seconds=0.0,
                fallback_eval_cmd=fallback_eval_cmd,
                sleep_fn=lambda _s: None,
                **kwargs,
            )

    def test_owner_timeout_retries_in_step_and_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            attempts = {"B": 0, "A": 0}

            def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                attempts[oid] += 1
                if oid == "B" and attempts["B"] == 1:
                    raise subprocess.TimeoutExpired(cmd=list(argv), timeout=1800)
                if oid == "B" and attempts["B"] == 2:
                    raise RuntimeError("Dispatcher HTTP 429 transient failure")
                sid = f"sid-{oid}-{attempts[oid]}"
                return _approval_reply(oid, self.target_sha, sid, "APPROVE"), sid

            with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                _, _, decision, _, _, _ = self._run_gate(td, db, owners=["B"])

            self.assertIsNotNone(decision)
            self.assertTrue(decision.approved)
            self.assertEqual(attempts["B"], 3)
            self.assertEqual(attempts["A"], 1)

    def test_owner_explicit_reject_never_retries_or_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            calls: list[tuple[list[str], str]] = []

            def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                calls.append((list(argv), oid))
                sid = f"sid-reject-{oid}"
                return _approval_reply(oid, self.target_sha, sid, "REJECT", rejected_prs=[101]), sid

            with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                _, _, decision, _, _, _ = self._run_gate(
                    td, db, owners=["B"], fallback_eval_cmd="gemini-fallback --mode review"
                )

            self.assertIsNotNone(decision)
            self.assertFalse(decision.approved)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0][0], "primary-dispatcher")

    def test_owner_exhausted_retries_uses_optional_fallback_or_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            seen_cmds: list[str] = []

            def fail_primary_succeed_fallback(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                seen_cmds.append(argv[0])
                if argv[0] == "primary-dispatcher":
                    raise RuntimeError("primary HTTP 429 starved")
                sid = f"sid-gemini-{oid}"
                return _approval_reply(oid, self.target_sha, sid, "APPROVE"), sid

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AIMBA_OWNER_FALLBACK_DISPATCHER_CMD", None)
                with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fail_primary_succeed_fallback):
                    with self.assertRaisesRegex(RuntimeError, "primary HTTP 429 starved"):
                        self._run_gate(td, db, owners=["B"])
            self.assertEqual(seen_cmds, ["primary-dispatcher"] * 3)

            seen_cmds.clear()
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_FALLBACK_DISPATCHER_CMD": "gemini-dispatcher --fast"}):
                with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fail_primary_succeed_fallback):
                    _, _, decision, _, _, _ = self._run_gate(td, db, owners=["B"])
            self.assertTrue(decision.approved)
            self.assertEqual(
                seen_cmds,
                ["primary-dispatcher", "primary-dispatcher", "primary-dispatcher", "gemini-dispatcher"] * 2,
            )

    def test_module_owners_dispatch_concurrently_before_chief_and_preserve_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            barrier = threading.Barrier(3, timeout=5.0)
            stage_order: list[str] = []
            order_lock = threading.Lock()
            seen_prior_owners: list[str] = []

            def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                if oid in ("B", "C", "D"):
                    barrier.wait()
                    # Force out-of-order completion: D finishes first, B finishes last.
                    time.sleep({"D": 0.0, "C": 0.02, "B": 0.04}[oid])
                with order_lock:
                    stage_order.append(oid)
                sid = f"sid-par-{oid}"
                return _approval_reply(oid, self.target_sha, sid, "APPROVE"), sid

            def fake_build_prompt(_r, oid, *_a, prior_module_approvals=None, **_k):
                if oid == "A" and prior_module_approvals:
                    seen_prior_owners.extend(ap.owner for ap in prior_module_approvals)
                return f"PROMPT_FOR_{oid}"

            with (
                mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch),
                mock.patch.object(ra, "load_release_owners_from_git", return_value=self.owners_cfg),
                mock.patch.object(ra, "resolve_impacted_owners", return_value=(["B", "C", "D"], "A")),
                mock.patch.object(ra, "build_owner_review_prompt", side_effect=fake_build_prompt),
            ):
                gh = _FakeGH(["mod_B/lib.rs", "mod_C/lib.rs", "mod_D/lib.rs"])
                cand = CandidatePR(
                    number=101, title="feat: test", head_sha=self.target_sha,
                    created_at="2026-12-08T00:00:00Z", is_draft=False,
                    labels=["ready-for-release"], comments=[], base_branch="release/2026-12-08",
                )
                _, _, decision, _, _, _ = run_owner_approval_gate(
                    gh, self.repo, td, self.main_sha, self.main_sha, self.target_sha,
                    "release/2026-12-08", "release-staging/2026-12-08", [], [cand],
                    ("rust-workspace-test",), timeout_per_pr=60,
                    chatgpt_eval_cmd="primary-dispatcher --mode review",
                    approval_issue=None, session_db=str(db),
                    push_staging_fn=lambda: None, wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[], verify_owner_session_fn=lambda *_a, **_k: (True, "ok"),
                    find_verified_owner_session_fn=lambda *_a, **_k: None,
                    owner_max_workers=4, owner_retry_attempts=3, owner_retry_delay_seconds=0.0,
                    sleep_fn=lambda _s: None,
                )

            self.assertTrue(decision.approved)
            self.assertEqual(stage_order[-1], "A")
            self.assertEqual(set(stage_order[:3]), {"B", "C", "D"})
            self.assertEqual(seen_prior_owners, ["B", "C", "D"])

    def test_parallel_stage1_respects_sqlite_resume_and_isolates_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            reused_b = ra.OwnerApproval(
                owner="B", release_sha=self.target_sha, session_id="sid-sqlite-B",
                verdict="APPROVE", rejected_prs=(), summary="reused B",
            )
            forbidden_seen: dict[str, list[str]] = {}
            dispatched: list[str] = []

            def fake_find(_db, _sha, *, expected_owner, forbidden_sessions, **_k):
                forbidden_seen[expected_owner] = list(forbidden_sessions)
                if expected_owner == "B":
                    return reused_b
                return None

            def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                dispatched.append(oid)
                if oid == "C":
                    return "unparseable garbage", "sid-bad-C"
                sid = f"sid-live-{oid}"
                return _approval_reply(oid, self.target_sha, sid, "APPROVE"), sid

            with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                _, _, decision, diags, _, _ = self._run_gate(
                    td, db, owners=["B", "C", "D"], max_workers=4,
                    find_verified_owner_session_fn=fake_find,
                )

            self.assertIsNotNone(decision)
            self.assertFalse(decision.approved)
            # B was reused from SQLite; C and D were dispatched; Chief A was NOT dispatched because C failed.
            self.assertEqual(set(dispatched), {"C", "D"})
            self.assertIn("sid-sqlite-B", forbidden_seen["C"])
            self.assertIn("sid-sqlite-B", forbidden_seen["D"])
            self.assertEqual(len(diags), 1)
            self.assertEqual(diags[0]["owner"], "C")
            self.assertEqual(diags[0]["phase"], "parse")
            # Ensure no .owner-cache.json file was created (Fix 3 removed).
            self.assertEqual(list(Path(td).glob("*.owner-cache.json")), [])

    def test_owner_non_transient_runtime_error_fails_closed_without_retry_or_fallback(self) -> None:
        non_transient_errors = [
            "logic invariant broken: unknown owner mode",
            "AssertionError: prompt checksum mismatch",
            "Dispatcher did not emit verified_conversation_id on stderr (Fail-Closed)",
            "Dispatcher exited with status 1: HTTP 401 Unauthorized",
            "Dispatcher exited with status 1: HTTP 403 Forbidden",
            "Dispatcher exited with status 1: x509: certificate signed by unknown authority",
            "Dispatcher exited with status 1: authentication failed after timeout",
            "Dispatcher exited with status 1: failed on PR #429",
            "Dispatcher exited with status 1: failed on line 429",
            "TypeError: unexpected keyword 'timeout'",
            "KeyError: 'timeout'",
            "AttributeError: 'NoneType' object has no attribute 'timeout'",
            "NameError: name 'timeout' is not defined",
            "ModuleNotFoundError: No module named 'timeout_helper'",
        ]
        for msg in non_transient_errors:
            with self.subTest(err=msg):
                seen_cmds: list[str] = []
                sleeps: list[float] = []

                def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                    seen_cmds.append(argv[0])
                    raise RuntimeError(msg)

                with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                    with self.assertRaises(RuntimeError) as ctx:
                        ra.dispatch_owner_eval_with_retry(
                            ["primary-dispatcher"],
                            "PROMPT",
                            max_attempts=3,
                            fallback_eval_cmd="gemini-fallback --mode review",
                            retry_delay_seconds=1.0,
                            sleep_fn=sleeps.append,
                        )
                self.assertEqual(str(ctx.exception), msg)
                self.assertEqual(seen_cmds, ["primary-dispatcher"])
                self.assertEqual(sleeps, [])

    def test_owner_explicit_transient_runtime_errors_retry_and_recover(self) -> None:
        transient_errors = [
            "Dispatcher exited with status 1: HTTP 503 Service Unavailable",
            "Dispatcher exited with status 1: HTTP 500 Internal Server Error",
            "Dispatcher exited with status 1: unexpected EOF",
            "Dispatcher exited with status 1: Connection reset by peer",
            "Dispatcher exited with status 1: Could not resolve host: api.openai.com",
            "Dispatcher OUTCOME_UNKNOWN after 3 attempts: poll interrupted",
            "Dispatcher exited with status 1: rate limit exceeded",
        ]
        for msg in transient_errors:
            with self.subTest(err=msg):
                sleeps: list[float] = []
                with mock.patch.object(
                    ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=[RuntimeError(msg), ("OK", "sid-ok")]
                ) as dispatch_mock:
                    out, sid = ra.dispatch_owner_eval_with_retry(
                        ["primary-dispatcher"],
                        "PROMPT",
                        max_attempts=3,
                        retry_delay_seconds=1.0,
                        sleep_fn=sleeps.append,
                    )
                self.assertEqual((out, sid), ("OK", "sid-ok"))
                self.assertEqual(dispatch_mock.call_count, 2)
                self.assertEqual(sleeps, [1.0])

    def test_outcome_unknown_retry_budget_is_bounded_without_nested_amplification(self) -> None:
        # End-to-end: do NOT mock dispatch_chatgpt_owner_eval_with_session; only mock subprocess.run.
        called_cmds: list[list[str]] = []

        def fake_subprocess_run(cmd, **_kw):
            called_cmds.append(list(cmd))
            raise subprocess.CalledProcessError(
                returncode=1,
                cmd=cmd,
                output="",
                stderr="OUTCOME_UNKNOWN: poll interrupted before terminal state",
            )

        sleeps: list[float] = []
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_OWNER_FALLBACK_DISPATCHER_CMD", None)
            with mock.patch.object(ra.subprocess, "run", side_effect=fake_subprocess_run):
                with self.assertRaisesRegex(RuntimeError, "OUTCOME_UNKNOWN"):
                    ra.dispatch_owner_eval_with_retry(
                        ["primary-dispatcher", "--mode", "review"],
                        "PROMPT",
                        max_attempts=3,
                        retry_delay_seconds=1.0,
                        sleep_fn=sleeps.append,
                    )
        # Must be strictly 3 subprocess invocations (not 3x3=9).
        self.assertEqual(len(called_cmds), 3)
        self.assertEqual(sleeps, [1.0, 2.0])

        # With fallback configured, total subprocess invocations must be 3 primary + 1 fallback = 4 (not 12).
        called_cmds.clear()
        sleeps.clear()
        with mock.patch.object(ra.subprocess, "run", side_effect=fake_subprocess_run):
            with self.assertRaisesRegex(RuntimeError, "OUTCOME_UNKNOWN"):
                ra.dispatch_owner_eval_with_retry(
                    ["primary-dispatcher", "--mode", "review"],
                    "PROMPT",
                    max_attempts=3,
                    fallback_eval_cmd="fallback-dispatcher --fast",
                    retry_delay_seconds=1.0,
                    sleep_fn=sleeps.append,
                )
        self.assertEqual([c[0] for c in called_cmds], ["primary-dispatcher"] * 3 + ["fallback-dispatcher"])

    def test_parallel_stage1_cancels_queued_owners_on_first_fatal_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.db"
            db.write_bytes(b"")
            started: list[str] = []
            started_lock = threading.Lock()
            c_started = threading.Event()
            b_failed = threading.Event()

            def fake_dispatch(argv, prompt, require_session_id=True, **_kw):
                oid = prompt.removeprefix("PROMPT_FOR_")
                with started_lock:
                    started.append(oid)
                if oid == "C":
                    c_started.set()
                    # Hold worker slot 2 briefly so B fails and cancels queued D/E before slot 2 frees up.
                    b_failed.wait(timeout=3.0)
                    time.sleep(0.08)
                    sid = "sid-C"
                    return _approval_reply("C", self.target_sha, sid, "APPROVE"), sid
                if oid == "B":
                    c_started.wait(timeout=3.0)
                    b_failed.set()
                    raise RuntimeError("Dispatcher exited with status 1: HTTP 401 Unauthorized")
                sid = f"sid-{oid}"
                return _approval_reply(oid, self.target_sha, sid, "APPROVE"), sid

            owners_cfg = {"chief": "A", "owners": {"A": {}, "B": {}, "C": {}, "D": {}, "E": {}}}
            self.owners_cfg = owners_cfg
            with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_dispatch):
                with self.assertRaisesRegex(RuntimeError, "HTTP 401 Unauthorized"):
                    self._run_gate(td, db, owners=["B", "C", "D", "E"], max_workers=2)

            # B and C started in the 2 worker slots; queued D/E must be cancelled (at least E never started),
            # and Chief A must never be dispatched.
            self.assertIn("B", started)
            self.assertIn("C", started)
            self.assertNotIn("A", started)
            self.assertNotIn("E", started)


if __name__ == "__main__":
    unittest.main()
