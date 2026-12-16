"""Consolidated Fail-Closed contract tests for receipt ledger, rebase evidence, and Gemini bridge failover."""
from __future__ import annotations

import hashlib
import http.server
import io
import json
import os
import socket
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.error
from contextlib import closing
from email.message import Message
from pathlib import Path
from unittest import mock

import scripts.ci._release_train_http_deadline as hd
import scripts.ci.release_train as rt
import scripts.ci.release_train_evidence as ev
import scripts.ci.release_train_receipt_ledger as gr


def _http_err(code: int, body: bytes | None, msg: str = "Error", url: str = "http://127.0.0.1:3391/send") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, msg, Message(), io.BytesIO(body) if body is not None else None)


class _GitFixture:
    def __init__(self, root: str) -> None:
        self.path = Path(root)
        self.git("init", "-q")
        self.git("config", "user.email", "evidence@example.invalid")
        self.git("config", "user.name", "Evidence Test")

    def git(self, *args: str, input: str | None = None) -> str:
        return subprocess.run(["git", *args], cwd=self.path, input=input, text=True, capture_output=True, check=True).stdout.strip()

    def commit_file(self, name: str, content: str, message: str) -> str:
        (self.path / name).write_text(content, encoding="utf-8")
        self.git("add", name)
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")


class ReceiptLedgerAndIntegrationEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.git = _GitFixture(self._tmp.name)
        self.base = self.git.commit_file("base.txt", "base\n", "base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _real_session_fixture(self, head: str):
        db = self.root / "session-provenance.sqlite3"
        worker, rev1, rev2 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
        replies = ("Independent review completed.\nVerdict: APPROVE\n", "Separate adversarial review completed.\nVerdict: APPROVE\n")
        digests = [hashlib.sha256(r.encode()).hexdigest() for r in replies]
        with closing(sqlite3.connect(db)) as con:
            con.execute("CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (worker,))
            for idx, (sid, digest, reply) in enumerate(zip((rev1, rev2), digests, replies)):
                arc = self.root / f"review-{idx}.txt"
                arc.write_text(reply, encoding="utf-8")
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                res = {"reply_state": "captured", "receipt_durable": True, "reply_sha256": digest, "archive_path": str(arc)}
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (sid, json.dumps({"prompt": f"Review PR #2847 for example/repo at commit {head}"}), json.dumps(res)))
            con.commit()
        marker = "<!-- AIMBA_REVIEW_EVIDENCE: " + json.dumps({"head_sha": head, "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2, "reviewer_1_reply_sha256": digests[0], "reviewer_2_reply_sha256": digests[1], "verdict": "APPROVE_2X"}) + " -->"
        return marker, rt.make_sqlite_session_verifier(db, repo="example/repo")

    def test_replay_patch_id_and_rebased_review_evidence_contracts(self) -> None:
        commit = self.git.commit_file("change.txt", "same\n", "change")
        parent, tree = self.git.git("rev-parse", f"{commit}^"), self.git.git("rev-parse", f"{commit}^{{tree}}")
        replay = self.git.git("commit-tree", tree, "-p", parent, input="replayed\n")
        ok_rep, reason_rep = ev.verify_replay_patch_id(commit, replay, "MERGED", repo_dir=self._tmp.name)
        self.assertTrue(ok_rep, reason_rep)
        forged = self.git.commit_file("change.txt", "same!\n", "altered")
        self.assertFalse(ev.verify_replay_patch_id(commit, forged, "MERGED", repo_dir=self._tmp.name)[0])

        # Pure rebase passes real 3-session verification; post-review whitespace change fails closed.
        self.git.git("checkout", "--force", self.base)
        reviewed = self.git.commit_file("feature.txt", "reviewed\n", "reviewed")
        self.git.git("checkout", "--force", self.base)
        self.git.commit_file("upstream.txt", "upstream\n", "advance upstream")
        self.git.git("cherry-pick", reviewed)
        rebased = self.git.git("rev-parse", "HEAD")
        marker, verifier = self._real_session_fixture(reviewed)
        comments = [{"body": marker, "createdAt": "2026-12-01T00:00:00Z"}]
        ok_rb, reason_rb, _ = ev.verify_rebased_review_evidence(comments, "f" * 40, rebased, review_verifier=rt.verify_review_evidence, session_verifier=verifier, pr_number=2847, repo="example/repo", repo_dir=self._tmp.name)
        self.assertTrue(ok_rb, reason_rb)
        tampered = self.git.commit_file("feature.txt", "reviewed\n\n", "whitespace tamper")
        self.assertFalse(ev.verify_rebased_review_evidence(comments, "f" * 40, tampered, review_verifier=rt.verify_review_evidence, session_verifier=verifier, pr_number=2847, repo="example/repo", repo_dir=self._tmp.name)[0])

    def test_flag_injection_invalid_sha_and_git_version_floor(self) -> None:
        for bad in ("--upload-pack=touch", f" {self.base} ", "f" * 40):
            self.assertFalse(ev.verify_replay_patch_id(bad, bad, "MERGED", repo_dir=self._tmp.name)[0])
        with mock.patch.object(ev, "_git", return_value=subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.43.0\n", "")):
            self.assertEqual(ev.ensure_git_supports_merge_tree_base(self._tmp.name), (2, 43))
        with mock.patch.object(ev, "_git", return_value=subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.39.5\n", "")):
            with self.assertRaises(ev.UnsupportedGitVersionError):
                ev.ensure_git_supports_merge_tree_base(self._tmp.name)

    def test_safe_failover_classification_and_http_error_body(self) -> None:
        for unsafe in (
            TimeoutError("read timed out"),
            socket.timeout("timed out"),
            urllib.error.URLError(TimeoutError("read timed out")),
            _http_err(504, b'{"ok":false,"error":"Gateway Timeout"}'),
            _http_err(503, b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT"}'),
            _http_err(503, b"Service Temporarily Unavailable"),
            _http_err(502, b'{"errorCode":"BRIDGE_ERROR","error":"mentions TAB_NOT_FOUND"}'),
            _http_err(502, b"502 Bad Gateway: EXTENSION_DISCONNECTED after dispatch"),
            _http_err(502, b""),
            _http_err(502, None),
            RuntimeError("empty reply"),
            RuntimeError("HTTP Error 502: Bad Gateway"),
        ):
            self.assertFalse(hd._is_safe_failover_exception(unsafe), repr(unsafe))
        for safe in (
            _http_err(502, b'{"ok":false,"errorCode":"EXTENSION_DISCONNECTED"}'),
            _http_err(502, b'{"ok":false,"code":"send_button_not_ready"}'),
            _http_err(429, b'{"ok":false,"error":"rate limited"}'),
            _http_err(503, b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY"}'),
            ConnectionRefusedError("connection refused"),
            urllib.error.URLError(ConnectionRefusedError("connection refused")),
            RuntimeError("EXTENSION_DISCONNECTED: no chrome client"),
        ):
            self.assertTrue(hd._is_safe_failover_exception(safe), repr(safe))
        huge = b'{"ok":false,"errorCode":"EXTENSION_DISCONNECTED","pad":"' + (b"x" * 10000) + b'"}'
        err = _http_err(502, huge)
        b1, b2 = hd._read_http_error_body(err), hd._read_http_error_body(err)
        self.assertEqual((len(b1), b1), (hd._MAX_HTTP_ERROR_BODY_BYTES, b2))
        self.assertEqual(hd._read_http_error_body(_http_err(502, None)), "")

    def test_dispatch_failover_safe_vs_unsafe_and_default_bridge_urls(self) -> None:
        self.assertEqual(gr.DEFAULT_GEMINI_BRIDGE_URLS, "http://127.0.0.1:3394,http://127.0.0.1:3393")
        self.assertEqual(gr.parse_gemini_bridge_urls({}), ["http://127.0.0.1:3394", "http://127.0.0.1:3393"])
        session_db = self.root / "work-items.sqlite3"
        session_db.write_bytes(b"")
        os.chmod(session_db, 0o600)
        sha = "d" * 40
        prompt = f"Owner B review\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\n"
        ok_reply = f"Verified.\n\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all Owner B invariants and rollback paths cleanly.\n"
        ok_body = json.dumps({"ok": True, "reply": ok_reply, "model": "Neon", "mode": "task", "chatId": "c2"}).encode()
        probe = lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0}

        def _serve(code: int, raw: bytes, label: str, hits: list[str]):
            class _H(http.server.BaseHTTPRequestHandler):
                def do_POST(self_h) -> None:
                    n = int(self_h.headers.get("Content-Length") or 0)
                    if n:
                        self_h.rfile.read(n)
                    hits.append(label)
                    self_h.send_response(code)
                    self_h.send_header("Content-Type", "application/json")
                    self_h.send_header("Content-Length", str(len(raw)))
                    self_h.end_headers()
                    if raw:
                        self_h.wfile.write(raw)
                def log_message(self_h, fmt: str, *args: object) -> None:
                    return
            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            return srv, th, f"http://127.0.0.1:{srv.server_address[1]}"

        for code, body, expect_failover in (
            (502, b'{"ok":false,"errorCode":"EXTENSION_DISCONNECTED"}', True),
            (429, b'{"ok":false,"error":"rate limited"}', True),
            (503, b'{"ok":false,"errorCode":"GEMINI_CLIENTS_BUSY"}', True),
            (502, b'{"ok":false,"errorCode":"GEMINI_REPLY_TIMEOUT"}', False),
            (504, b'{"ok":false,"error":"Gateway Timeout"}', False),
            (200, json.dumps({"ok": True, "reply": "   ", "model": "Neon", "mode": "task"}).encode(), False),
        ):
            hits: list[str] = []
            s1, t1, u1 = _serve(code, body, "n1", hits)
            s2, t2, u2 = _serve(200, ok_body, "n2", hits)
            try:
                env = {"AIMBA_GEMINI_BRIDGE_URLS": f"{u1},{u2}"}
                if expect_failover:
                    _, prov, rep = gr.dispatch_gemini_bridge_with_receipt(prompt, session_db=session_db, env=env, probe_fn=probe)
                    self.assertEqual((prov, hits), ("gemini", ["n1", "n2"]))
                    self.assertIn("verdict: APPROVE", rep)
                else:
                    with self.assertRaises(RuntimeError):
                        gr.dispatch_gemini_bridge_with_receipt(prompt, session_db=session_db, env=env, probe_fn=probe)
                    self.assertEqual(hits, ["n1"])
            finally:
                for s, t in ((s1, t1), (s2, t2)):
                    s.shutdown()
                    s.server_close()
                    t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
