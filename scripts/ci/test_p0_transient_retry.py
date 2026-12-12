#!/usr/bin/env python3
"""Deterministic regression tests for P0 transient retry root causes:
1) so-mcp retryable transient cooldown errors (RESOURCE_EXHAUSTED / DEPENDENCY_UNAVAILABLE)
2) GitHub API HTTP 502/503/504 check-runs polling bounded backoff vs 4xx fail-closed.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp
import release_approval as ra
from release_train_github import GitHubCLI, wait_for_required_checks


class _FakeSoMcpClient:
    def __init__(self, job_outcomes: list[dict], session_pages: dict[tuple[str, int | None], dict]):
        self.job_outcomes = list(job_outcomes)
        self.session_pages = dict(session_pages)
        self.enqueued: list[dict] = []
        self._jobs: dict[str, dict] = {}
        self._seq = 0

    def enqueue(self, *, principal_id: str, tenant_id: str, operation: str, arguments: dict, idempotency_key: str) -> dict:
        self._seq += 1
        job_id = f"job-{self._seq}"
        self.enqueued.append({
            "job_id": job_id,
            "operation": operation,
            "arguments": dict(arguments),
            "idempotency_key": idempotency_key,
        })
        self._jobs[job_id] = self.job_outcomes.pop(0)
        return {"job_id": job_id}

    def get_job(self, *, principal_id: str, tenant_id: str, job_id: str) -> dict:
        return self._jobs[job_id]

    def read_session(
        self,
        *,
        principal_id: str,
        tenant_id: str,
        conversation_id: str,
        limit: int = 10,
        message_id: str | None = None,
        content_offset: int | None = None,
    ) -> dict:
        return self.session_pages[(conversation_id, content_offset)]


class TestSoMcpRetryableCooldown(unittest.TestCase):
    def test_resource_exhausted_retryable_uses_default_cooldown_schedule_and_recovers(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}},
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}},
                {"status": "succeeded", "result": {"conversation_id": "conv-ok", "account": "acct-2"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-ok", None): {
                    "messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVE"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "owner review prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("conv-ok", "acct-2", "APPROVE"))
        self.assertEqual(sleeps, [65.0, 80.0])
        self.assertEqual(
            [e["operation"] for e in client.enqueued],
            ["session.create", "session.create", "session.create", "session.send"],
        )

    def test_honors_explicit_retry_after_and_clamps_nested_cooldown(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True, "retry_after": 72}},
                {"status": "failed", "error": {"code": "DEPENDENCY_UNAVAILABLE", "retryable": True, "details": {"cooldown_seconds": 9999}}},
                {"status": "succeeded", "result": {"conversation_id": "conv-ra", "account": "acct-1"}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-ra", None): {
                    "messages": [{"role": "assistant", "message_id": "m1", "content": "OK"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("conv-ra", "acct-1", "OK"))
        self.assertEqual(sleeps, [72.0, disp.MAX_RETRYABLE_DELAY_SECONDS])

    def test_session_send_retryable_error_reuses_existing_cid_without_new_session_create(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "succeeded", "result": {"conversation_id": "conv-reuse", "account": "acct-4"}},
                {"status": "failed", "error": {"code": "DEPENDENCY_UNAVAILABLE", "retryable": True, "retry_after": 45}},
                {"status": "succeeded", "result": {}},
            ],
            session_pages={
                ("conv-reuse", None): {
                    "messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVED"}]
                }
            },
        )
        cid, acct, reply = disp._dispatch_with_retry(
            client,
            "prompt",
            env={},
            create_timeout=60,
            send_timeout=60,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("conv-reuse", "acct-4", "APPROVED"))
        self.assertEqual(sleeps, [45.0])
        self.assertEqual([e["operation"] for e in client.enqueued], ["session.create", "session.send", "session.send"])
        self.assertEqual(client.enqueued[1]["arguments"]["conversation_id"], "conv-reuse")
        self.assertEqual(client.enqueued[2]["arguments"]["conversation_id"], "conv-reuse")

    def test_retryable_exhaustion_fails_closed_explicitly(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}},
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}},
                {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True}},
            ],
            session_pages={},
        )
        with self.assertRaisesRegex(RuntimeError, r"failed after 3 attempt\(s\).*RESOURCE_EXHAUSTED"):
            disp._dispatch_with_retry(
                client,
                "prompt",
                env={},
                create_timeout=60,
                send_timeout=60,
                max_retryable_retries=2,
                sleep_fn=sleeps.append,
            )
        self.assertEqual(sleeps, [65.0, 80.0])
        self.assertEqual(len(client.enqueued), 3)

    def test_non_retryable_and_fatal_codes_fail_immediately_with_zero_retries(self) -> None:
        cases = [
            {"code": "RESOURCE_EXHAUSTED", "retryable": False},
            {"code": "RESOURCE_EXHAUSTED"},
            {"code": "UNAUTHENTICATED", "retryable": True},
            {"code": "PERMISSION_DENIED", "retryable": True},
            {"code": "INVALID_ARGUMENT", "retryable": True},
            {"code": "AUTH_REQUIRED", "retryable": True},
        ]
        for err in cases:
            with self.subTest(err=err):
                sleeps: list[float] = []
                client = _FakeSoMcpClient(
                    job_outcomes=[{"status": "failed", "error": err}],
                    session_pages={},
                )
                with self.assertRaises(RuntimeError):
                    disp._dispatch_with_retry(
                        client,
                        "prompt",
                        env={},
                        create_timeout=60,
                        send_timeout=60,
                        max_retryable_retries=3,
                        sleep_fn=sleeps.append,
                    )
                self.assertEqual(len(client.enqueued), 1)
                self.assertEqual(sleeps, [])

    def test_outcome_unknown_with_retryable_true_does_not_spam_session_create_when_disallowed(self) -> None:
        sleeps: list[float] = []
        client = _FakeSoMcpClient(
            job_outcomes=[
                {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "retryable": True}},
            ],
            session_pages={},
        )
        with self.assertRaisesRegex(RuntimeError, "OUTCOME_UNKNOWN"):
            disp._dispatch_with_retry(
                client,
                "prompt",
                env={},
                create_timeout=60,
                send_timeout=60,
                reuse_session_id="conv-pinned",
                allow_new_session_on_retry=False,
                max_retries=3,
                max_retryable_retries=3,
                sleep_fn=sleeps.append,
            )
        self.assertEqual([e["operation"] for e in client.enqueued], ["session.send"])
        self.assertEqual(sleeps, [])

    def test_release_approval_transient_classifier_matches_resource_exhausted_not_403(self) -> None:
        self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "RESOURCE_EXHAUSTED", "retryable": true}')))
        self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "DEPENDENCY_UNAVAILABLE", "retryable": true}')))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "RESOURCE_EXHAUSTED", "retryable": false}')))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "RESOURCE_EXHAUSTED"}')))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "DEPENDENCY_UNAVAILABLE", "retryable": false}')))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError('{"code": "DEPENDENCY_UNAVAILABLE"}')))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError("DEPENDENCY_UNAVAILABLE without retryable flag")))
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError("HTTP 403 Forbidden: RESOURCE_EXHAUSTED")))

    def test_dispatch_owner_eval_with_retry_zero_retries_on_non_retryable_so_mcp_errors(self) -> None:
        for payload in (
            '{"code": "DEPENDENCY_UNAVAILABLE", "retryable": false}',
            '{"code": "DEPENDENCY_UNAVAILABLE"}',
            '{"code": "RESOURCE_EXHAUSTED", "retryable": false}',
            '{"code": "RESOURCE_EXHAUSTED"}',
        ):
            with self.subTest(payload=payload):
                calls = [0]
                sleeps: list[float] = []

                def fake_single(_argv, _prompt, msg=payload):
                    calls[0] += 1
                    raise RuntimeError(msg)

                with mock.patch.object(ra, "_call_owner_eval_single_attempt", side_effect=fake_single):
                    with self.assertRaises(RuntimeError):
                        ra.dispatch_owner_eval_with_retry(
                            ["python3", "eval.py"], "prompt", max_attempts=3, retry_delay_seconds=1.0, sleep_fn=sleeps.append,
                        )
                self.assertEqual(calls[0], 1)
                self.assertEqual(sleeps, [])
        self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError("PermissionError: denied")))


class TestGitHubCheckRunsTransientRetry(unittest.TestCase):
    def test_wait_for_required_checks_recovers_from_transient_503_with_exponential_backoff(self) -> None:
        now = [0.0]
        sleeps: list[float] = []

        def fake_sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        outcomes: list[object] = [
            RuntimeError("Command failed (1): gh api ...\ngh: HTTP 503"),
            RuntimeError("Command failed (1): gh api ...\ngh: HTTP 502"),
            [{"id": 1, "name": "rt-gates", "status": "in_progress", "conclusion": None, "app": {"id": 15368}}],
            RuntimeError("Command failed (1): gh api ...\ngh: HTTP 504"),
            [{"id": 1, "name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}],
        ]
        idx = [0]

        def fetch_runs(_sha: str) -> list[dict]:
            item = outcomes[idx[0]]
            idx[0] += 1
            if isinstance(item, Exception):
                raise item
            return item  # type: ignore[return-value]

        ok, details = wait_for_required_checks(
            fetch_runs,
            "a" * 40,
            required=("rt-gates",),
            timeout_seconds=600,
            poll_interval_seconds=20,
            max_transient_timeouts=3,
            sleep_fn=fake_sleep,
            clock_fn=lambda: now[0],
        )
        self.assertTrue(ok)
        self.assertEqual(details, [])
        # 503 (#1 -> 20s), 502 (#2 -> 40s), pending (reset counter -> 20s), 504 (#1 -> 20s)
        self.assertEqual(sleeps, [20.0, 40.0, 20.0, 20.0])

    def test_wait_for_required_checks_fails_closed_after_max_consecutive_503(self) -> None:
        now = [0.0]
        sleeps: list[float] = []

        def fake_sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        calls = [0]

        def always_503(_sha: str) -> list[dict]:
            calls[0] += 1
            raise RuntimeError("Command failed (1): gh api ...\ngh: HTTP 503")

        with self.assertRaisesRegex(RuntimeError, r"transient timeout limit exceeded \(3\)"):
            wait_for_required_checks(
                always_503,
                "b" * 40,
                required=("rt-gates",),
                timeout_seconds=1000,
                poll_interval_seconds=20,
                max_transient_timeouts=3,
                sleep_fn=fake_sleep,
                clock_fn=lambda: now[0],
            )
        self.assertEqual(calls[0], 4)
        self.assertEqual(sleeps, [20.0, 40.0, 80.0])

    def test_wait_for_required_checks_fails_immediately_on_non_transient_4xx(self) -> None:
        for msg in (
            "Command failed (1): gh api ...\ngh: Unauthorized (HTTP 401)",
            "Command failed (1): gh api ...\ngh: Forbidden (HTTP 403)",
            "Command failed (1): gh api ...\ngh: Not Found (HTTP 404)",
            "Command failed (1): gh api ...\ngh: Unprocessable Entity (HTTP 422)",
        ):
            with self.subTest(msg=msg):
                sleeps: list[float] = []
                calls = [0]

                def fail_4xx(_sha: str, m: str = msg) -> list[dict]:
                    calls[0] += 1
                    raise RuntimeError(m)

                with self.assertRaisesRegex(RuntimeError, r"HTTP 4(01|03|04|22)"):
                    wait_for_required_checks(
                        fail_4xx,
                        "c" * 40,
                        required=("rt-gates",),
                        timeout_seconds=300,
                        poll_interval_seconds=20,
                        max_transient_timeouts=5,
                        sleep_fn=sleeps.append,
                        clock_fn=lambda: 0.0,
                    )
                self.assertEqual(calls[0], 1)
                self.assertEqual(sleeps, [])

    def test_get_check_runs_retries_four_503s_and_fails_immediately_on_404(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        payload = json.dumps({
            "total_count": 1,
            "check_runs": [{"id": 99, "name": "rt-gates", "status": "completed", "conclusion": "success"}],
        })
        err_503 = RuntimeError("Command failed (1): gh api ...\ngh: HTTP 503")
        with mock.patch.object(gh, "_run", side_effect=[err_503, err_503, err_503, err_503, payload]) as run_mock, \
             mock.patch("release_train_github.time.sleep") as sleep_mock:
            runs = gh.get_check_runs("d" * 40)
        self.assertEqual(len(runs), 1)
        self.assertEqual(run_mock.call_count, 5)
        self.assertEqual(sleep_mock.call_count, 4)

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("gh: Not Found (HTTP 404)")) as run_404, \
             mock.patch("release_train_github.time.sleep") as sleep_404:
            with self.assertRaisesRegex(RuntimeError, "HTTP 404"):
                gh.get_check_runs("e" * 40)
        self.assertEqual(run_404.call_count, 1)
        sleep_404.assert_not_called()


if __name__ == "__main__":
    unittest.main()
