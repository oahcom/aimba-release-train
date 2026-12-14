"""Unit tests for so_mcp transport routing_policy forwarding and no-double-fallback."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci.chatgpt_eval_dispatch as ced


class _FakeClient:
    def __init__(self, *, reply_path: Path | None = None, fail_job: bool = False) -> None:
        self.database_path = Path("/tmp/fake.sqlite3")
        self.enqueued: list[dict] = []
        self.reply_path = reply_path
        self.fail_job = fail_job

    def enqueue(self, **kwargs):
        self.enqueued.append(kwargs)
        return {"job_id": "cgj_test_1"}

    def get_job(self, **_kwargs):
        if self.fail_job:
            return {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "retryable": False}}
        return {
            "status": "succeeded",
            "result": {
                "conversation_id": "11111111-1111-4111-8111-111111111111",
                "resolved_provider": "gemini",
                "archive_path": str(self.reply_path) if self.reply_path else "",
            },
        }


class ChatGPTEvalDispatchSoMCPTests(unittest.TestCase):
    def test_so_mcp_forwards_gemini_first_and_reads_archive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "reply.md"
            arch.write_text("VERDICT: APPROVE", encoding="utf-8")
            client = _FakeClient(reply_path=arch)
            env = {
                "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
                "AIMBA_GEMINI_TRANSPORT": "so_mcp",
            }
            cid, acct, reply = ced._dispatch_gemini_single_turn(
                client, "review prompt", send_timeout=60, env=env, sleep_fn=lambda _s: None
            )
            self.assertEqual(cid, "11111111-1111-4111-8111-111111111111")
            self.assertEqual(acct, "gemini")
            self.assertEqual(reply, "VERDICT: APPROVE")
            args = client.enqueued[0]["arguments"]
            self.assertEqual(args["provider"], "gemini")
            self.assertEqual(args["routing_policy"], "gemini_first")
            self.assertTrue(args["idempotent_read_only"])

    def test_so_mcp_forwards_gemini_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "reply.md"
            arch.write_text("VERDICT: APPROVE", encoding="utf-8")
            client = _FakeClient(reply_path=arch)
            env = {
                "AIMBA_EVAL_PROVIDER": "gemini",
                "AIMBA_GEMINI_TRANSPORT": "so_mcp",
            }
            cid, acct, reply = ced._dispatch_gemini_single_turn(
                client, "review prompt", send_timeout=60, env=env, sleep_fn=lambda _s: None
            )
            self.assertEqual(cid, "11111111-1111-4111-8111-111111111111")
            self.assertEqual(acct, "gemini")
            self.assertEqual(reply, "VERDICT: APPROVE")
            args = client.enqueued[0]["arguments"]
            self.assertEqual(args["routing_policy"], "gemini_only")
            self.assertTrue(args["idempotent_read_only"])

    def test_so_mcp_never_double_falls_back_on_outcome_unknown(self) -> None:
        client = _FakeClient(fail_job=True)
        env = {
            "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
            "AIMBA_GEMINI_TRANSPORT": "so_mcp",
        }
        with self.assertRaises(ced._OutcomeUnknownError):
            ced._try_gemini_primary(
                client, "review prompt", fixed_cid="", send_timeout=60, env=env, sleep_fn=lambda _s: None
            )
        self.assertEqual(len(client.enqueued), 1)
        self.assertEqual(client.enqueued[0]["arguments"]["routing_policy"], "gemini_first")

    def test_direct_transport_still_falls_back_to_chatgpt(self) -> None:
        client = _FakeClient()
        env = {
            "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
            "AIMBA_GEMINI_TRANSPORT": "direct",
        }
        with mock.patch.object(ced, "dispatch_gemini_bridge_with_receipt", side_effect=RuntimeError("bridge down")):
            res = ced._try_gemini_primary(
                client, "review prompt", fixed_cid="", send_timeout=60, env=env, sleep_fn=lambda _s: None
            )
        self.assertIsNone(res)


if __name__ == "__main__":
    unittest.main()
