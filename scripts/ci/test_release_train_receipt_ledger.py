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
                from scripts.ci._test_pr_preflight_receipt_reuse_helpers import create_test_hmac_key_file
                env = {
                    "AIMBA_GEMINI_BRIDGE_URLS": f"{u1},{u2}",
                    "AIMBA_OWNER_APPROVAL_HMAC_KEY_FILE": str(create_test_hmac_key_file(self.root)),
                }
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

    def test_security_regression_contracts(self) -> None:
        # 1) compute_commit_patch_id uses git patch-id --verbatim to catch Python indentation-only tampering.
        self.git.git("checkout", "--force", self.base)
        orig = self.git.commit_file("guard.py", "def allow(ok):\n    if ok:\n        return True\n    return False\n", "orig")
        self.git.git("checkout", "--force", self.base)
        reindented = self.git.commit_file("guard.py", "def allow(ok):\n    if ok:\n        return True\n        return False\n", "reindented")
        pid_orig = ev.compute_commit_patch_id(orig, self._tmp.name)
        pid_reindented = ev.compute_commit_patch_id(reindented, self._tmp.name)
        self.assertTrue(pid_orig and pid_reindented and pid_orig != pid_reindented)
        self.assertFalse(ev.verify_replay_patch_id(orig, reindented, "MERGED", repo_dir=self._tmp.name)[0])

        # 2) commit_sha == merge_sha with pr_state != "MERGED" fails closed.
        for state in ("OPEN", "CLOSED", ""):
            ok_state, reason_state = ev.verify_replay_patch_id(orig, orig, state, repo_dir=self._tmp.name)
            self.assertFalse(ok_state, f"expected fail-closed for pr_state={state!r}")
            self.assertIn("merged", reason_state.lower())

        # 3) Equal git tree MUST still block when session_verifier rejects.
        marker_orig, real_verifier = self._real_session_fixture(orig)
        comments_orig = [{"body": marker_orig, "createdAt": "2026-12-01T00:00:00Z"}]
        reject_verifier = lambda *_a, **_kw: (False, "session_verifier rejected receipt")
        ok_sv, reason_sv, via_sv = ev.verify_rebased_review_evidence(
            comments_orig, orig, orig,
            review_verifier=rt.verify_review_evidence, session_verifier=reject_verifier,
            pr_number=2847, repo="example/repo", repo_dir=self._tmp.name,
        )
        self.assertFalse(ok_sv)
        self.assertEqual(via_sv, "")
        self.assertIn("session_verifier rejected receipt", reason_sv)

        # 4) Valid head_sha evidence MUST be rejected when head^{tree} != commit_sha^{tree}.
        ok_tree, reason_tree, via_tree = ev.verify_rebased_review_evidence(
            comments_orig, orig, reindented,
            review_verifier=rt.verify_review_evidence, session_verifier=real_verifier,
            pr_number=2847, repo="example/repo", repo_dir=self._tmp.name,
        )
        self.assertFalse(ok_tree)
        self.assertEqual(via_tree, "")
        self.assertIn("does not match reviewed head tree", reason_tree)

        # 5) verify_rebased_review_evidence propagates UnsupportedGitVersionError end-to-end instead of swallowing it.
        self.git.git("checkout", "--force", self.base)
        self.git.commit_file("other.txt", "other\n", "other")
        self.git.git("cherry-pick", orig)
        rebased_orig = self.git.git("rev-parse", "HEAD")
        real_git = ev._git

        def _old_git(repo_dir: str, *args: str):
            if args == ("--version",):
                return subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.39.5\n", "")
            return real_git(repo_dir, *args)

        with mock.patch.object(ev, "_git", side_effect=_old_git):
            with self.assertRaises(ev.UnsupportedGitVersionError):
                ev.verify_rebased_review_evidence(
                    comments_orig, "f" * 40, rebased_orig,
                    review_verifier=rt.verify_review_evidence, session_verifier=real_verifier,
                    pr_number=2847, repo="example/repo", repo_dir=self._tmp.name,
                )

        # 6) Reject malformed / truncated JSON HTTP error bodies fail-closed.
        for bad_err in (
            _http_err(502, b'{"errorCode":"EXTENSION_DISCONNECTED"'),
            _http_err(503, b'{"errorCode":"GEMINI_CLIENTS_BUSY"'),
            _http_err(502, b'not-json {"errorCode":"EXTENSION_DISCONNECTED"}'),
        ):
            self.assertFalse(hd._is_safe_failover_exception(bad_err), repr(bad_err))
        self.assertFalse(hd._has_safe_502_error_code('{"errorCode":"EXTENSION_DISCONNECTED"'))
        self.assertEqual(hd._extract_strict_top_level_error_code('{"errorCode":"GEMINI_CLIENTS_BUSY"'), "")

    def test_verify_review_sessions_forwards_strict_verdict_fn_to_sqlite_extractor(self) -> None:
        head = "a" * 40
        _, _ = self._real_session_fixture(head)
        db = self.root / "session-provenance.sqlite3"
        evidence = {
            "worker_session": "11111111-1111-4111-8111-111111111111",
            "reviewer_1": "22222222-2222-4222-8222-222222222222",
            "reviewer_2": "33333333-3333-4333-8333-333333333333",
            "pr_number": "2847",
            "repo": "example/repo",
        }
        seen: list[object] = []
        custom_verdict = lambda text: (seen.append(text) or True, "ok")
        ok, reason = gr.verify_review_sessions_with_providers(
            evidence, head, db_path=db, repo="example/repo", strict_verdict_fn=custom_verdict,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(len(seen), 2)

        # Legacy/custom callable without strict_verdict_fn parameter remains compatible.
        legacy_calls: list[str] = []
        def _legacy_extract(con, db_path, *, role, sid, head_sha, pr_number=None, repo=None,
                            supersedes_commits=(), integration_commit_sha=None,
                            expected_prompt_sha256="", expected_reply_sha256="", inline_reply=""):
            legacy_calls.append(role)
            return {"reply_sha256": f"{role}-digest"}, "ok"

        ok_leg, reason_leg = gr.verify_review_sessions_with_providers(
            evidence, head, db_path=db, repo="example/repo",
            extract_sqlite_fn=_legacy_extract, strict_verdict_fn=custom_verdict,
        )
        self.assertTrue(ok_leg, reason_leg)
        self.assertEqual(legacy_calls, ["reviewer_1", "reviewer_2"])


if __name__ == "__main__":
    unittest.main()
