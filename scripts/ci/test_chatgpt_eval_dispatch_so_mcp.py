"""Unit tests for so_mcp transport capability guard, routing_policy forwarding, and no-double-fallback."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import scripts.ci.chatgpt_eval_dispatch as ced


class _FakeClient:
    supports_gemini_routing = True

    def __init__(
        self,
        *,
        reply_path: Path | None = None,
        fail_job: bool = False,
        resolved_provider: str | None = "gemini",
        account: str = "",
    ) -> None:
        self.database_path = Path("/tmp/fake.sqlite3")
        self.enqueued: list[dict] = []
        self.reply_path = reply_path
        self.fail_job = fail_job
        self.resolved_provider = resolved_provider
        self.account = account

    def enqueue(self, **kwargs):
        self.enqueued.append(kwargs)
        return {"job_id": f"cgj_test_{len(self.enqueued)}"}

    def get_job(self, **_kwargs):
        if self.fail_job:
            return {"status": "failed", "error": {"code": "OUTCOME_UNKNOWN", "retryable": False}}
        result: dict[str, object] = {
            "conversation_id": "11111111-1111-4111-8111-111111111111",
            "archive_path": str(self.reply_path) if self.reply_path else "",
        }
        if self.resolved_provider is not None:
            result["resolved_provider"] = self.resolved_provider
        if self.account:
            result["account"] = self.account
        return {"status": "succeeded", "result": result}

    def read_session(self, **_kwargs):
        return {"messages": [{"role": "assistant", "content": "CHATGPT_EXPLICIT_FALLBACK"}]}


class _LegacySoMCPClient:
    """Simulates Wave 1 ChatGPTDirectClient that does not advertise or consume gemini_routing."""

    def __init__(self, *, supports_gemini_routing: bool | None = None) -> None:
        self.database_path = Path("/tmp/legacy.sqlite3")
        self.enqueued: list[dict] = []
        if supports_gemini_routing is not None:
            self.supports_gemini_routing = supports_gemini_routing

    def enqueue(self, **kwargs):
        self.enqueued.append(kwargs)
        return {"job_id": f"cgj_legacy_{len(self.enqueued)}"}

    def get_job(self, **_kwargs):
        return {
            "status": "succeeded",
            "result": {
                "conversation_id": "22222222-2222-4222-8222-222222222222",
                "account": "acct-chatgpt-1",
            },
        }

    def read_session(self, **_kwargs):
        return {"messages": [{"role": "assistant", "content": "CHATGPT_EXPLICIT_FALLBACK"}]}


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

    def test_so_mcp_gemini_only_fail_closed_when_client_lacks_capability(self) -> None:
        """Wave 1 client without gemini_routing capability must fail closed BEFORE enqueue()."""
        for client in (_LegacySoMCPClient(), _LegacySoMCPClient(supports_gemini_routing=False)):
            env = {
                "AIMBA_EVAL_PROVIDER": "gemini",
                "AIMBA_GEMINI_TRANSPORT": "so_mcp",
            }
            with self.assertRaises(ced._SoMCPCapabilityError) as ctx:
                ced._dispatch_with_retry(
                    client,
                    "review prompt",
                    env=env,
                    create_timeout=30,
                    send_timeout=60,
                    sleep_fn=lambda _s: None,
                )
            self.assertIn("Fail-Closed", str(ctx.exception))
            self.assertIn("gemini_only", str(ctx.exception))
            self.assertEqual(client.enqueued, [], "enqueue() must never be called when capability is absent")

    def test_so_mcp_gemini_only_allowed_via_callable_or_capabilities_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "reply.md"
            arch.write_text("VERDICT: APPROVE", encoding="utf-8")
            env = {
                "AIMBA_EVAL_PROVIDER": "gemini",
                "AIMBA_GEMINI_TRANSPORT": "so_mcp",
            }

            class _CallableCapClient(_FakeClient):
                def supports_gemini_routing(self) -> bool:
                    return True

            class _DictCapClient(_FakeClient):
                supports_gemini_routing = None

                def get_capabilities(self) -> dict[str, object]:
                    return {"gemini_routing": True}

            for cls in (_CallableCapClient, _DictCapClient):
                client = cls(reply_path=arch)
                cid, acct, reply = ced._dispatch_gemini_single_turn(
                    client, "review prompt", send_timeout=60, env=env, sleep_fn=lambda _s: None
                )
                self.assertEqual((cid, acct, reply), ("11111111-1111-4111-8111-111111111111", "gemini", "VERDICT: APPROVE"))
                self.assertEqual(len(client.enqueued), 1)
                self.assertEqual(client.enqueued[0]["arguments"]["routing_policy"], "gemini_only")

    def test_so_mcp_gemini_only_rejects_missing_resolved_provider_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "reply.md"
            arch.write_text("VERDICT: APPROVE", encoding="utf-8")
            client = _FakeClient(reply_path=arch, resolved_provider=None, account="acct-chatgpt-1")
            env = {
                "AIMBA_EVAL_PROVIDER": "gemini",
                "AIMBA_GEMINI_TRANSPORT": "so_mcp",
            }
            with self.assertRaises(RuntimeError) as ctx:
                ced._dispatch_gemini_single_turn(
                    client, "review prompt", send_timeout=60, env=env, sleep_fn=lambda _s: None
                )
            self.assertIn("rejected non-gemini channel", str(ctx.exception))
            self.assertIn("gemini_only", str(ctx.exception))

    def test_so_mcp_gemini_first_explicit_observable_fallback_when_client_lacks_capability(self) -> None:
        """When so-mcp lacks gemini_routing capability, gemini_first must NOT silently enqueue
        provider='gemini'; it must log an explicit fallback warning and run the ChatGPT path."""
        client = _LegacySoMCPClient()
        env = {
            "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
            "AIMBA_GEMINI_TRANSPORT": "so_mcp",
        }
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            cid, acct, reply = ced._dispatch_with_retry(
                client,
                "review prompt",
                env=env,
                create_timeout=30,
                send_timeout=60,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(cid, "22222222-2222-4222-8222-222222222222")
        self.assertEqual(acct, "acct-chatgpt-1")
        self.assertEqual(reply, "CHATGPT_EXPLICIT_FALLBACK")
        self.assertIn("explicitly falling back to ChatGPT", stderr_buf.getvalue())
        self.assertEqual([call["operation"] for call in client.enqueued], ["session.create", "session.send"])
        self.assertNotIn("provider", client.enqueued[0]["arguments"])
        self.assertNotIn("routing_policy", client.enqueued[0]["arguments"])

    def test_so_mcp_get_capabilities_exception_gemini_first_falls_back_and_gemini_only_fail_closed(self) -> None:
        """When get_capabilities() raises RuntimeError, gemini_first falls back to ChatGPT
        explicitly while gemini_only fails closed with _SoMCPCapabilityError."""

        class _RaisingCapsClient(_LegacySoMCPClient):
            def get_capabilities(self):
                raise RuntimeError("caps probe boom")

        fallback_client = _RaisingCapsClient()
        fallback_env = {
            "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
            "AIMBA_GEMINI_TRANSPORT": "so_mcp",
        }
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            cid, acct, reply = ced._dispatch_with_retry(
                fallback_client,
                "review prompt",
                env=fallback_env,
                create_timeout=30,
                send_timeout=60,
                sleep_fn=lambda _s: None,
            )
        self.assertEqual(cid, "22222222-2222-4222-8222-222222222222")
        self.assertEqual(acct, "acct-chatgpt-1")
        self.assertEqual(reply, "CHATGPT_EXPLICIT_FALLBACK")
        self.assertIn("explicitly falling back to ChatGPT", stderr_buf.getvalue())
        self.assertIn("get_capabilities() probe failed", stderr_buf.getvalue())
        self.assertEqual([call["operation"] for call in fallback_client.enqueued], ["session.create", "session.send"])
        self.assertNotIn("provider", fallback_client.enqueued[0]["arguments"])
        self.assertNotIn("routing_policy", fallback_client.enqueued[0]["arguments"])

        strict_client = _RaisingCapsClient()
        strict_env = {
            "AIMBA_EVAL_PROVIDER": "gemini",
            "AIMBA_GEMINI_TRANSPORT": "so_mcp",
        }
        with self.assertRaises(ced._SoMCPCapabilityError) as ctx:
            ced._dispatch_with_retry(
                strict_client,
                "review prompt",
                env=strict_env,
                create_timeout=30,
                send_timeout=60,
                sleep_fn=lambda _s: None,
            )
        self.assertIn("Fail-Closed", str(ctx.exception))
        self.assertIn("gemini_only", str(ctx.exception))
        self.assertIn("get_capabilities() probe failed", str(ctx.exception))
        self.assertEqual(strict_client.enqueued, [], "enqueue() must never be called when caps probe fails")

    def test_so_mcp_property_getattr_exceptions_fail_closed_and_fallback(self) -> None:
        """Property access raising RuntimeError on supports_gemini_routing, get_capabilities,
        or capabilities must fail closed: gemini_first falls back to ChatGPT explicitly while
        gemini_only raises _SoMCPCapabilityError before enqueue()."""

        class _RaisingSupportsPropClient(_LegacySoMCPClient):
            @property
            def supports_gemini_routing(self):
                raise RuntimeError("supports_gemini_routing attr boom")

        class _RaisingGetCapsPropClient(_LegacySoMCPClient):
            @property
            def get_capabilities(self):
                raise RuntimeError("get_capabilities attr boom")

        class _RaisingCapsPropClient(_LegacySoMCPClient):
            @property
            def capabilities(self):
                raise RuntimeError("capabilities attr boom")

        cases = (
            (_RaisingSupportsPropClient, "supports_gemini_routing probe failed"),
            (_RaisingGetCapsPropClient, "get_capabilities probe failed"),
            (_RaisingCapsPropClient, "capabilities probe failed"),
        )
        for cls, expected_fragment in cases:
            with self.subTest(client_cls=cls.__name__):
                fallback_client = cls()
                fallback_env = {
                    "AIMBA_EVAL_PROVIDER": "gemini_with_chatgpt_fallback",
                    "AIMBA_GEMINI_TRANSPORT": "so_mcp",
                }
                stderr_buf = io.StringIO()
                with redirect_stderr(stderr_buf):
                    cid, acct, reply = ced._dispatch_with_retry(
                        fallback_client,
                        "review prompt",
                        env=fallback_env,
                        create_timeout=30,
                        send_timeout=60,
                        sleep_fn=lambda _s: None,
                    )
                self.assertEqual(cid, "22222222-2222-4222-8222-222222222222")
                self.assertEqual(acct, "acct-chatgpt-1")
                self.assertEqual(reply, "CHATGPT_EXPLICIT_FALLBACK")
                self.assertIn("explicitly falling back to ChatGPT", stderr_buf.getvalue())
                self.assertIn(expected_fragment, stderr_buf.getvalue())
                self.assertEqual(
                    [call["operation"] for call in fallback_client.enqueued],
                    ["session.create", "session.send"],
                )
                self.assertNotIn("provider", fallback_client.enqueued[0]["arguments"])
                self.assertNotIn("routing_policy", fallback_client.enqueued[0]["arguments"])

                strict_client = cls()
                strict_env = {
                    "AIMBA_EVAL_PROVIDER": "gemini",
                    "AIMBA_GEMINI_TRANSPORT": "so_mcp",
                }
                with self.assertRaises(ced._SoMCPCapabilityError) as ctx:
                    ced._dispatch_with_retry(
                        strict_client,
                        "review prompt",
                        env=strict_env,
                        create_timeout=30,
                        send_timeout=60,
                        sleep_fn=lambda _s: None,
                    )
                self.assertIn("Fail-Closed", str(ctx.exception))
                self.assertIn("gemini_only", str(ctx.exception))
                self.assertIn(expected_fragment, str(ctx.exception))
                self.assertEqual(
                    strict_client.enqueued,
                    [],
                    "enqueue() must never be called when attribute probe fails",
                )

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
