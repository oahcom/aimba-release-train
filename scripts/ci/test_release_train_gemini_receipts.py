"""Fail-Closed regression tests for Gemini bridge failover classification and HTTP error body handling."""
from __future__ import annotations

import io
import json
import os
import socket
import tempfile
import unittest
import urllib.error
from email.message import Message
from pathlib import Path
from unittest import mock

import scripts.ci.release_train_gemini_receipts as gr


def _http_err(code: int, body: bytes | None, msg: str = "Error", url: str = "http://127.0.0.1:3391/send") -> urllib.error.HTTPError:
    fp = io.BytesIO(body) if body is not None else None
    return urllib.error.HTTPError(url, code, msg, Message(), fp)


class _FakeOkResp:
    status = 200

    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def __enter__(self) -> "_FakeOkResp":
        return self

    def __exit__(self, *args: object) -> bool:
        return False

    def read(self) -> bytes:
        return self._raw


class TestGeminiBridgeSafeFailoverContract(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.session_db = self.root / "work-items.sqlite3"
        self.session_db.write_bytes(b"")
        os.chmod(self.session_db, 0o600)
        self.sha = "d" * 40
        self.prompt = f"Owner B review\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {self.sha}\n"
        self.valid_reply = (
            f"Verified.\n\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {self.sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified all Owner B invariants and rollback paths cleanly.\n"
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_safe_failover_exception_classification_matrix(self) -> None:
        # 1) Timeouts and HTTP 504 NEVER fail over
        for exc in (
            TimeoutError("read timed out"),
            socket.timeout("timed out"),
            urllib.error.URLError(TimeoutError("read timed out")),
            urllib.error.URLError(socket.timeout("socket timeout")),
            _http_err(504, b'{"ok":false,"error":"Gateway Timeout"}', "Gateway Timeout"),
            _http_err(504, None, "Gateway Timeout"),
            _http_err(503, b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT","error":"timed out"}', "Service Unavailable"),
            _http_err(503, b'{"ok":false,"errorCode":"BRIDGE_ACTION_TIMEOUT","error":"action timeout"}', "Service Unavailable"),
            _http_err(503, b"upstream request timed out", "Service Unavailable"),
            RuntimeError("HTTP 503 GEMINI_REPLY_TIMEOUT"),
            RuntimeError("BRIDGE_ACTION_TIMEOUT waiting for extension"),
            RuntimeError("Gemini bridge /send failed or empty reply: malformed"),
            RuntimeError("Gemini bridge /send failed or empty reply: empty reply"),
            RuntimeError("empty reply"),
            RuntimeError("HTTP Error 502: Bad Gateway"),
            RuntimeError("Gemini bridge /send returned HTTP 502"),
        ):
            with self.subTest(unsafe_exc=repr(exc)):
                self.assertFalse(gr._is_safe_failover_exception(exc))

        # 2) HTTP 502 ONLY fails over on explicit proven pre-dispatch / refusal codes
        for code in (
            "EXTENSION_DISCONNECTED",
            "SEND_BUTTON_NOT_READY",
            "TAB_NOT_FOUND",
            "GEMINI_CLIENTS_BUSY",
            "GEMINI_TASK_LIMIT",
            "GEMINI_ERROR_BANNER",
        ):
            with self.subTest(safe_502_errorCode=code):
                self.assertTrue(
                    gr._is_safe_failover_exception(
                        _http_err(502, json.dumps({"ok": False, "errorCode": code, "error": "pre-dispatch"}).encode(), "Bad Gateway")
                    )
                )
            with self.subTest(safe_502_code=code):
                self.assertTrue(
                    gr._is_safe_failover_exception(
                        _http_err(502, json.dumps({"ok": False, "code": code, "error": "pre-dispatch"}).encode(), "Bad Gateway")
                    )
                )

        # Unsafe HTTP 502 bodies MUST NOT fail over
        for body in (
            b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT","error":"Timed out waiting for Gemini reply"}',
            b'{"ok":false,"errorCode":"BRIDGE_ACTION_TIMEOUT","error":"Timeout waiting for extension action"}',
            b'{"ok":false,"errorCode":"BRIDGE_ERROR","error":"Unexpected DOM error"}',
            b'{"ok":false,"errorCode":"BRIDGE_ERROR","error":"mentions TAB_NOT_FOUND inside generic error"}',
            b"",
            None,
            b"<html>502 Bad Gateway</html>",
        ):
            with self.subTest(unsafe_502_body=body):
                self.assertFalse(gr._is_safe_failover_exception(_http_err(502, body, "Bad Gateway")))
        for body in (b'{"ok":false,"error":"busy"}', None, b"Service Temporarily Unavailable"):
            with self.subTest(unsafe_503_body=body):
                self.assertFalse(gr._is_safe_failover_exception(_http_err(503, body, "Service Unavailable")))

        # 3) HTTP 429 and explicit GEMINI_CLIENTS_BUSY 503 ARE safe failover
        for exc in (
            _http_err(429, b'{"ok":false,"error":"rate limited"}', "Too Many Requests"),
            _http_err(429, None, "Too Many Requests"),
            _http_err(503, b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY","error":"busy"}', "Service Unavailable"),
            _http_err(503, b'{"ok":false,"code":"GEMINI_CLIENTS_BUSY","error":"busy"}', "Service Unavailable"),
            ConnectionRefusedError("connection refused"),
            urllib.error.URLError(ConnectionRefusedError("connection refused")),
            RuntimeError("HTTP 429 Too Many Requests"),
            RuntimeError("HTTP 503 Service Unavailable"),
            RuntimeError("EXTENSION_DISCONNECTED: no chrome client"),
            RuntimeError("GEMINI_TASK_LIMIT reached"),
        ):
            with self.subTest(safe_exc=repr(exc)):
                self.assertTrue(gr._is_safe_failover_exception(exc))

    def test_http_error_body_read_is_bounded_cached_and_safe_when_fp_none(self) -> None:
        huge = (b'{"ok":false,"errorCode":"EXTENSION_DISCONNECTED","pad":"' + (b"x" * 10000) + b'"}')
        err = _http_err(502, huge, "Bad Gateway")
        body1 = gr._read_http_error_body(err)
        body2 = gr._read_http_error_body(err)
        self.assertEqual(len(body1), gr._MAX_HTTP_ERROR_BODY_BYTES)
        self.assertEqual(body1, body2)
        self.assertTrue(gr._is_safe_failover_exception(err))

        err_none = _http_err(502, None, "Bad Gateway")
        self.assertEqual(gr._read_http_error_body(err_none), "")
        self.assertFalse(gr._is_safe_failover_exception(err_none))

    def test_dispatch_failover_on_safe_502_and_abort_on_unsafe_502_or_empty_reply(self) -> None:
        env = {"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"}
        probe = lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0}

        valid_reply = self.valid_reply

        # 1) Safe pre-dispatch 502 (EXTENSION_DISCONNECTED), 429, and explicit GEMINI_CLIENTS_BUSY 503 -> fail over to :3392
        for code, body, reason in (
            (502, b'{"ok":false,"errorCode":"EXTENSION_DISCONNECTED","error":"extension offline"}', "Bad Gateway"),
            (429, b'{"ok":false,"error":"rate limited"}', "Too Many Requests"),
            (503, b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY","error":"temporarily busy"}', "Service Unavailable"),
        ):
            tried_safe: list[str] = []

            class _SafeFailoverOpener:
                def open(self, req, timeout=None, c=code, b=body, r=reason):
                    tried_safe.append(req.full_url)
                    if ":3391" in req.full_url:
                        raise _http_err(c, b, r, url=req.full_url)
                    return _FakeOkResp({"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "c2"})

            with self.subTest(safe_http_code=code):
                with mock.patch.object(gr, "_no_proxy_opener", return_value=_SafeFailoverOpener()):
                    _sid, prov, rep = gr.dispatch_gemini_bridge_with_receipt(
                        self.prompt, session_db=self.session_db, env=env, probe_fn=probe,
                    )
                self.assertEqual(prov, "gemini")
                self.assertIn("verdict: APPROVE", rep)
                self.assertEqual(tried_safe, ["http://127.0.0.1:3391/send", "http://127.0.0.1:3392/send"])

        # 2) Unsafe 502s/503-timeout/504 MUST abort immediately on :3391 without touching :3392
        unsafe_cases = [
            (
                502,
                b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT","error":"Timed out waiting for Gemini reply"}',
                "aborted failover to prevent duplicate submission",
            ),
            (
                502,
                b'{"ok":false,"errorCode":"BRIDGE_ACTION_TIMEOUT","error":"Timeout waiting for extension action"}',
                "aborted failover to prevent duplicate submission",
            ),
            (
                502,
                b'{"ok":false,"errorCode":"BRIDGE_ERROR","error":"post-click state unknown"}',
                "non-failover error",
            ),
            (
                502,
                b"",
                "non-failover error",
            ),
            (
                502,
                None,
                "non-failover error",
            ),
            (
                503,
                b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT","error":"timed out"}',
                "aborted failover to prevent duplicate submission",
            ),
            (
                504,
                b'{"ok":false,"error":"Gateway Timeout"}',
                "aborted failover to prevent duplicate submission",
            ),
        ]
        for code, body, expected_msg in unsafe_cases:
            tried_unsafe: list[str] = []

            class _UnsafeOpener:
                def open(self, req, timeout=None, c=code, raw_body=body):
                    tried_unsafe.append(req.full_url)
                    raise _http_err(c, raw_body, "Gateway Error", url=req.full_url)

            with self.subTest(code=code, body=body):
                with mock.patch.object(gr, "_no_proxy_opener", return_value=_UnsafeOpener()):
                    with self.assertRaisesRegex(RuntimeError, expected_msg):
                        gr.dispatch_gemini_bridge_with_receipt(
                            self.prompt, session_db=self.session_db, env=env, probe_fn=probe,
                        )
                self.assertEqual(tried_unsafe, ["http://127.0.0.1:3391/send"])

        # 3) HTTP 200 with empty reply MUST NOT failover to :3392 (ambiguous outcome)
        tried_empty: list[str] = []

        class _Empty200Opener:
            def open(self, req, timeout=None):
                tried_empty.append(req.full_url)
                return _FakeOkResp({"ok": True, "reply": "   ", "model": "Neon", "mode": "task"})

        with mock.patch.object(gr, "_no_proxy_opener", return_value=_Empty200Opener()):
            with self.assertRaisesRegex(RuntimeError, "non-failover error"):
                gr.dispatch_gemini_bridge_with_receipt(
                    self.prompt, session_db=self.session_db, env=env, probe_fn=probe,
                )
        self.assertEqual(tried_empty, ["http://127.0.0.1:3391/send"])




class StrictStructured502ClassifierTests(unittest.TestCase):
    def test_rejects_free_text_error_mentioning_allowlisted_code(self) -> None:
        exc = _http_err(
            502,
            b'{"error": "The request failed after dispatch; GEMINI_TASK_LIMIT was also reported."}',
            "Bad Gateway",
        )
        self.assertFalse(gr._is_safe_failover_exception(exc))

    def test_rejects_unrelated_json_field_mentioning_allowlisted_code(self) -> None:
        exc = _http_err(502, b'{"detail": "EXTENSION_DISCONNECTED", "note": "TAB_NOT_FOUND"}', "Bad Gateway")
        self.assertFalse(gr._is_safe_failover_exception(exc))

    def test_rejects_non_json_plain_text_mentioning_allowlisted_code(self) -> None:
        exc = _http_err(502, b"502 Bad Gateway: EXTENSION_DISCONNECTED after possible dispatch", "Bad Gateway")
        self.assertFalse(gr._is_safe_failover_exception(exc))

    def test_rejects_empty_and_malformed_json_bodies(self) -> None:
        self.assertFalse(gr._is_safe_failover_exception(_http_err(502, b"", "Bad Gateway")))
        self.assertFalse(
            gr._is_safe_failover_exception(_http_err(502, b'{"errorCode": "EXTENSION_DISCONNECTED"', "Bad Gateway"))
        )
        self.assertFalse(gr._is_safe_failover_exception(_http_err(502, b'["EXTENSION_DISCONNECTED"]', "Bad Gateway")))

    def test_accepts_only_exact_structured_errorCode_or_code(self) -> None:
        self.assertTrue(gr._is_safe_failover_exception(_http_err(502, b'{"errorCode": "EXTENSION_DISCONNECTED"}', "Bad Gateway")))
        self.assertTrue(gr._is_safe_failover_exception(_http_err(502, b'{"code": "send_button_not_ready"}', "Bad Gateway")))
        self.assertFalse(gr._is_safe_failover_exception(_http_err(502, b'{"errorCode": "BRIDGE_ERROR"}', "Bad Gateway")))
        self.assertFalse(
            gr._is_safe_failover_exception(_http_err(502, b'{"errorCode": "EXTENSION_DISCONNECTED_EXTRA"}', "Bad Gateway"))
        )


if __name__ == "__main__":
    unittest.main()


def test_default_gemini_bridge_urls_prioritizes_3394_with_3393_fallback():
    import scripts.ci.release_train_gemini_receipts as gr
    assert gr.DEFAULT_GEMINI_BRIDGE_URLS == "http://127.0.0.1:3394,http://127.0.0.1:3393"
    assert gr.parse_gemini_bridge_urls({}) == ["http://127.0.0.1:3394", "http://127.0.0.1:3393"]
