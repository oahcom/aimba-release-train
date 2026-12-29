"""Fail-Closed HTTP deadline & pre-connect failover regression tests for _release_train_http_deadline."""
from __future__ import annotations

import errno
import http.client
import http.server
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

import scripts.ci._release_train_http_deadline as hd
import scripts.ci.release_train_receipt_ledger as gr


class TestHttpDeadlinePreConnectFailover(unittest.TestCase):
    def test_midstream_and_ambiguous_errors_never_failover_while_preconnect_errors_do(self) -> None:
        unsafe_os = (
            ConnectionResetError(errno.ECONNRESET, "reset"),
            ConnectionAbortedError(errno.ECONNABORTED, "aborted"),
            BrokenPipeError(errno.EPIPE, "broken pipe"),
            http.client.RemoteDisconnected("remote closed"),
            OSError("generic socket error"),
            OSError(errno.EIO, "i/o error"),
            OSError(errno.EHOSTUNREACH, "no route"),
            OSError(errno.ENETUNREACH, "net unreachable"),
            OSError(errno.EHOSTDOWN, "host down"),
            OSError(errno.ENETDOWN, "net down"),
        )
        for err in unsafe_os:
            self.assertFalse(hd._is_safe_failover_exception(err), repr(err))
            self.assertFalse(hd._is_safe_failover_exception(urllib.error.URLError(err)), repr(err))
        for msg in ("connection reset by peer", "connection aborted", "HTTP 503 Service Unavailable"):
            self.assertFalse(hd._is_safe_failover_exception(RuntimeError(msg)), msg)

        safe_os = (
            ConnectionRefusedError(errno.ECONNREFUSED, "refused"),
            socket.gaierror(-2, "name or service not known"),
            socket.herror(1, "unknown host"),
            OSError(errno.EADDRNOTAVAIL, "cannot assign requested address"),
        )
        for err in safe_os:
            self.assertTrue(hd._is_safe_failover_exception(err), repr(err))
            self.assertTrue(hd._is_safe_failover_exception(urllib.error.URLError(err)), repr(err))
        self.assertTrue(hd._is_safe_failover_exception(RuntimeError("HTTP 503 GEMINI_CLIENTS_BUSY")))

    def test_real_post_body_reset_and_eof_never_failover_while_conn_refused_does(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            sha = "d" * 40
            prompt = f"Owner B review\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\n"
            reply = f"Verified.\n\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all Owner B invariants and rollback paths cleanly.\n"
            ok_body = json.dumps({"ok": True, "reply": reply, "model": "Neon", "mode": "task", "chatId": "c2"}).encode()
            probe = lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0}

            def _start(received: list[dict], *, drop_rst: bool | None = None):
                class _H(http.server.BaseHTTPRequestHandler):
                    def do_POST(self_h) -> None:
                        n = int(self_h.headers.get("Content-Length") or 0)
                        received.append(json.loads((self_h.rfile.read(n) if n else b"{}").decode("utf-8")))
                        if drop_rst is not None:
                            if drop_rst:
                                self_h.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                            self_h.connection.close()
                            return
                        self_h.send_response(200)
                        self_h.send_header("Content-Type", "application/json")
                        self_h.send_header("Content-Length", str(len(ok_body)))
                        self_h.end_headers()
                        self_h.wfile.write(ok_body)
                    def log_message(self_h, fmt: str, *args: object) -> None:
                        return
                srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                return srv, th, f"http://127.0.0.1:{srv.server_address[1]}"

            for mode, send_rst in (("tcp_rst", True), ("clean_eof", False)):
                n1, n2 = [], []
                s1, t1, u1 = _start(n1, drop_rst=send_rst)
                s2, t2, u2 = _start(n2)
                try:
                    with self.assertRaisesRegex(RuntimeError, "non-failover error"):
                        gr.dispatch_gemini_bridge_with_receipt(prompt, session_db=session_db, env={"AIMBA_GEMINI_BRIDGE_URLS": f"{u1},{u2}"}, probe_fn=probe)
                finally:
                    for s, t in ((s1, t1), (s2, t2)):
                        s.shutdown()
                        s.server_close()
                        t.join(timeout=2.0)
                self.assertEqual((len(n1), n1[0].get("newChat"), n2), (1, True, []), mode)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                unused_port = sock.getsockname()[1]
            n2 = []
            s2, t2, u2 = _start(n2)
            try:
                from scripts.ci._test_pr_preflight_receipt_reuse_helpers import create_test_hmac_key_file
                hmac_key = create_test_hmac_key_file(Path(td))
                _, prov, rep = gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={
                        "AIMBA_GEMINI_BRIDGE_URLS": f"http://127.0.0.1:{unused_port},{u2}",
                        "AIMBA_OWNER_APPROVAL_HMAC_KEY_FILE": str(hmac_key),
                    },
                    probe_fn=probe,
                )
            finally:
                s2.shutdown()
                s2.server_close()
                t2.join(timeout=2.0)
            self.assertEqual((prov, len(n2), n2[0].get("newChat")), ("gemini", 1, True))
            self.assertIn("verdict: APPROVE", rep)


if __name__ == "__main__":
    unittest.main()
