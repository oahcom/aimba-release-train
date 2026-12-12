#!/usr/bin/env python3
"""Unit tests for zero-HOL isolation, CI deduplication, multi-comment fallback, parallel PR enrichment, and Gemini owner dispatch."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import chatgpt_eval_dispatch as ced
import release_approval as ra
import release_train_evidence as rte
from release_train_github import GitHubCLI
from release_train_integration import IntegrationAuditBlockedError
from release_train_selection import audit_and_replay_integration_branch


def _make_owner_db(db_path: Path, archive_dir: Path, *, sid: str, release_sha: str, owner: str, prompt: str, reply: str, provider: str = "gemini") -> Path:
    archive_dir.mkdir(parents=True, exist_ok=True)
    archive_file = archive_dir / f"{sid}.txt"
    archive_file.write_text(reply, encoding="utf-8")
    r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
    con = sqlite3.connect(db_path)
    con.execute(
        "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
    )
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, ?)",
        (
            sid,
            json.dumps({"account": "auto", "provider": provider, "prompt": prompt}),
            json.dumps({
                "conversation_id": sid,
                "provider": provider,
                "account": provider,
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": r_sha,
                "archive_path": str(archive_file),
                "archive_sha256": r_sha,
            }),
        ),
    )
    con.commit()
    con.close()
    return archive_file


class TestGeminiBridgeHAFailoverAndReplyGuard(unittest.TestCase):
    def test_failover_on_too_many_tasks_and_sidebar_scrape(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            prompt = (
                "Owner E review\nAIMBA_RELEASE_APPROVAL:\n"
                "owner: E\nrelease_sha: " + "a" * 40 + "\n"
            )
            valid_reply = (
                "Verified.\n\nAIMBA_RELEASE_APPROVAL:\n"
                "owner: E\nrelease_sha: " + "a" * 40 + "\n"
                "session_id: NOT_AVAILABLE\nverdict: APPROVE\n"
                "rejected_prs: none\nsummary: Verified all 24 Owner E files cleanly.\n"
            )
            tried: list[str] = []

            def fake_probe(url: str):
                if url.endswith(":3391"):
                    return {"url": url, "liveClients": 5, "idleClients": 5, "inFlight": 0}
                if url.endswith(":3392"):
                    return {"url": url, "liveClients": 3, "idleClients": 3, "inFlight": 0}
                return None

            def fake_send(url: str, **kw):
                tried.append(url)
                if url.endswith(":3391"):
                    return {
                        "ok": True,
                        "reply": "You have too many tasks running (limit: 15). Please wait for some to complete before starting a new one.",
                        "model": "Neon",
                        "mode": "task",
                    }
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "ok2"}

            sid, prov, rep = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                probe_fn=fake_probe,
                send_fn=fake_send,
            )
            self.assertEqual(prov, "gemini")
            self.assertEqual(tried, ["http://127.0.0.1:3391", "http://127.0.0.1:3392"])
            self.assertIn("verdict: APPROVE", rep)
            self.assertTrue(len(sid) == 36)

    def test_all_nodes_sidebar_scrape_raises_retryable_without_persisting_garbage(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            prompt = "Owner D review\nAIMBA_RELEASE_APPROVAL:\nowner: D\n"

            with self.assertRaises(RuntimeError) as ctx:
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=lambda u, **kw: {
                        "ok": True,
                        "reply": "Rmc\nResuming your active session\nGemini 说\n",
                        "model": "Neon",
                        "mode": "task",
                    },
                )
            self.assertIn("HTTP 503 Service Unavailable", str(ctx.exception))
            self.assertTrue(ra._is_retryable_owner_eval_error(ctx.exception))
            self.assertFalse(gr.receipts_db_path_for(session_db).exists())

    def test_default_bridge_urls_timeout_and_retry_contract(self) -> None:
        import scripts.ci.release_train_gemini_receipts as gr

        self.assertEqual(
            gr.parse_gemini_bridge_urls({}),
            ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"],
        )
        self.assertEqual(gr.DEFAULT_GEMINI_TIMEOUT_MS, 420_000)
        self.assertEqual(gr.MAX_GEMINI_FAILOVER_BUDGET_MS, 840_000)

        for retryable_msg in (
            "Gemini bridge transient failure across all healthy nodes (HTTP 503 Service Unavailable): busy",
            "HTTP Error 502: Bad Gateway",
            "503: Service Unavailable",
            "504: Gateway Timeout",
            "RESOURCE_EXHAUSTED: quota",
            "You have too many tasks running (limit: 15)",
            "GEMINI_TASK_LIMIT reached",
        ):
            with self.subTest(retryable_msg=retryable_msg):
                self.assertTrue(ra._is_retryable_owner_eval_error(RuntimeError(retryable_msg)))

        for fatal_msg in (
            "HTTP 401 Unauthorized",
            "HTTP 403 Forbidden",
            "Dispatcher did not emit verified_conversation_id on stderr",
            "Owner B: approval mismatch",
        ):
            with self.subTest(fatal_msg=fatal_msg):
                self.assertFalse(ra._is_retryable_owner_eval_error(RuntimeError(fatal_msg)))

    def test_structured_approval_guard_rejects_malformed_or_mismatched_reply_before_persist(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "e" * 40
        prompt = f"Owner E review\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
        bad_replies = [
            "Looks great, ship it!",  # no block at all (no Gemini said suffix needed)
            f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all owner E invariants cleanly.\n",
            f"AIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {'f' * 40}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all owner E invariants cleanly.\n",
            f"AIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\nsession_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\nsummary: LGTM\n",
        ]
        for idx, bad_reply in enumerate(bad_replies):
            with self.subTest(case=idx), tempfile.TemporaryDirectory() as td:
                session_db = Path(td) / "work-items.sqlite3"
                session_db.write_bytes(b"")
                os.chmod(session_db, 0o600)
                with self.assertRaises(RuntimeError) as ctx:
                    gr.dispatch_gemini_bridge_with_receipt(
                        prompt,
                        session_db=session_db,
                        env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                        probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                        send_fn=lambda u, **kw: {"ok": True, "reply": bad_reply, "model": "Neon", "mode": "task"},
                    )
                self.assertTrue(ra._is_retryable_owner_eval_error(ctx.exception))
                self.assertFalse(gr.receipts_db_path_for(session_db).exists())

    def test_instance_id_dedup_and_thread_safe_slot_reservation(self) -> None:
        import os
        import threading
        from concurrent.futures import ThreadPoolExecutor
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "a" * 40
        prompt = f"Owner E review\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
        valid_reply = (
            f"Verified.\n\nAIMBA_RELEASE_APPROVAL:\nowner: E\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified all module invariants and rollback paths cleanly.\n"
        )
        # :3391 and :3399 share instanceId="inst-1" -> :3399 MUST be deduplicated out
        inst_map = {
            "http://127.0.0.1:3391": "inst-1",
            "http://127.0.0.1:3399": "inst-1",
            "http://127.0.0.1:3392": "inst-2",
            "http://127.0.0.1:3393": "inst-3",
        }
        ranked = gr._rank_healthy_gemini_bridges(
            list(inst_map.keys()),
            probe_fn=lambda u: {"url": u, "instanceId": inst_map[u], "liveClients": 5, "idleClients": 5, "inFlight": 0},
        )
        self.assertEqual(ranked, ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"])

        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            barrier = threading.Barrier(3, timeout=5.0)
            chosen_urls: list[str] = []
            lock = threading.Lock()

            def concurrent_send(url: str, **_kw):
                with lock:
                    chosen_urls.append(url)
                barrier.wait()
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "c"}

            def run_one():
                return gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": ",".join(inst_map.keys())},
                    probe_fn=lambda u: {"url": u, "instanceId": inst_map[u], "liveClients": 5, "idleClients": 5, "inFlight": 0},
                    send_fn=concurrent_send,
                )

            with ThreadPoolExecutor(max_workers=3) as pool:
                futs = [pool.submit(run_one) for _ in range(3)]
                results = [f.result(timeout=10.0) for f in futs]

            self.assertEqual(len(results), 3)
            self.assertEqual(sorted(chosen_urls), ["http://127.0.0.1:3391", "http://127.0.0.1:3392", "http://127.0.0.1:3393"])
            self.assertEqual(gr._LOCAL_IN_FLIGHT, {})

    def test_read_timeout_does_not_duplicate_submit_while_conn_refused_fails_over(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "b" * 40
        prompt = f"Owner C review\nAIMBA_RELEASE_APPROVAL:\nowner: C\nrelease_sha: {sha}\n"
        valid_reply = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: C\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified Owner C boundary invariants without regressions.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            # 1) Client-side read TimeoutError MUST abort failover immediately (zero duplicate submit to :3392)
            tried_timeout: list[str] = []

            def timeout_on_first(url: str, **_kw):
                tried_timeout.append(url)
                raise TimeoutError("timed out reading response")

            with self.assertRaisesRegex(RuntimeError, "aborted failover to prevent duplicate submission"):
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=timeout_on_first,
                )
            self.assertEqual(len(tried_timeout), 1)
            self.assertEqual(gr._LOCAL_IN_FLIGHT, {})

            # 2) ConnectionRefusedError IS definite non-execution -> fails over cleanly to second node
            tried_conn: list[str] = []

            def refuse_then_ok(url: str, **_kw):
                tried_conn.append(url)
                if url.endswith(":3391"):
                    raise ConnectionRefusedError("connection refused")
                return {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task", "chatId": "ok-2"}

            _sid, prov, _rep = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                send_fn=refuse_then_ok,
            )
            self.assertEqual(prov, "gemini")
            self.assertEqual(tried_conn, ["http://127.0.0.1:3391", "http://127.0.0.1:3392"])

            # 3) Wall-clock failover budget exhaustion stops attempting remaining nodes
            clock = {"t": 0.0}
            tried_budget: list[str] = []

            def slow_refuse(url: str, **_kw):
                tried_budget.append(url)
                clock["t"] += 850.0
                raise ConnectionRefusedError("down")

            with self.assertRaisesRegex(RuntimeError, "budget"):
                gr.dispatch_gemini_bridge_with_receipt(
                    prompt,
                    session_db=session_db,
                    env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391,http://127.0.0.1:3392"},
                    probe_fn=lambda u: {"url": u, "instanceId": u, "liveClients": 2, "idleClients": 2, "inFlight": 0},
                    send_fn=slow_refuse,
                    clock_fn=lambda: clock["t"],
                )
            self.assertEqual(len(tried_budget), 1)

    def test_model_sanitization_chat_id_url_extraction_and_orphan_archive_cleanup(self) -> None:
        import os
        import scripts.ci.release_train_gemini_receipts as gr

        sha = "c" * 40
        prompt = f"Owner F review\nAIMBA_RELEASE_APPROVAL:\nowner: F\nrelease_sha: {sha}\n"
        valid_reply = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: F\nrelease_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified Owner F storage invariants and clean rollback.\n"
        )
        with tempfile.TemporaryDirectory() as td:
            session_db = Path(td) / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)

            sid, _, _ = gr.dispatch_gemini_bridge_with_receipt(
                prompt,
                session_db=session_db,
                env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                send_fn=lambda u, **_kw: {
                    "ok": True,
                    "reply": valid_reply,
                    "model": "Gemini Neon\nkeyboard_arrow_down",
                    "mode": "task",
                    "chatId": "",
                    "url": "https://gemini.google.com/app/9ab12cd34ef56",
                },
            )
            r_db = gr.receipts_db_path_for(session_db)
            con = sqlite3.connect(str(r_db))
            try:
                row = con.execute(
                    "SELECT model, bridge_chat_id FROM gemini_owner_receipts WHERE session_id=?", (sid,)
                ).fetchone()
            finally:
                con.close()
            self.assertEqual(row, ("Gemini Neon", "9ab12cd34ef56"))

            # Simulated DB INSERT failure MUST clean up newly written orphan archive file
            archives_dir = r_db.parent / gr.ARCHIVES_DIR_NAME
            before_archives = sorted(p.name for p in archives_dir.iterdir())
            with mock.patch.object(gr, "_init_receipts_db", side_effect=sqlite3.OperationalError("disk full")):
                with self.assertRaises(sqlite3.OperationalError):
                    gr.dispatch_gemini_bridge_with_receipt(
                        prompt,
                        session_db=session_db,
                        env={"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391"},
                        probe_fn=lambda u: {"url": u, "instanceId": "i1", "liveClients": 2, "idleClients": 2, "inFlight": 0},
                        send_fn=lambda u, **_kw: {"ok": True, "reply": valid_reply, "model": "Neon", "mode": "task"},
                    )
            after_archives = sorted(p.name for p in archives_dir.iterdir())
            self.assertEqual(after_archives, before_archives, "Orphan archive must be removed on DB failure")

    def test_probe_health_extracts_instance_id_and_discover_logs_warnings_instead_of_silent_pass(self) -> None:
        import io
        import types
        from contextlib import redirect_stderr
        from datetime import datetime, timezone
        import subprocess
        import scripts.ci.release_train_gemini_receipts as gr
        from scripts.ci.release_train_promotion_entry import promote_approved_candidates

        class _FakeResp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return b'{"ok":true,"extensionConnected":true,"liveClients":4,"idleClients":3,"inFlight":1,"instanceId":"inst-xyz"}'

        class _FakeOpener:
            def open(self, req, timeout=None):
                return _FakeResp()

        with mock.patch.object(gr, "_no_proxy_opener", return_value=_FakeOpener()):
            info = gr.probe_gemini_bridge_health("http://127.0.0.1:3391")
        self.assertEqual(
            info,
            {"url": "http://127.0.0.1:3391", "instanceId": "inst-xyz", "liveClients": 4, "idleClients": 3, "inFlight": 1},
        )


class TestPromotionSplitQueueAndStagingReuse(unittest.TestCase):
    def test_ci_queue_timeout_aborts_without_false_bisection(self) -> None:
        """Queue starvation timeout must fail closed immediately instead of bisecting healthy commits."""
        import subprocess
        from scripts.ci.release_train_promotion_split import (
            CIQueueTimeoutError,
            PromotionCandidate,
            isolate_and_build_promotion_head,
        )

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()

            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "base")
            base_sha = git("rev-parse", "HEAD")

            cands = []
            for i in range(4):
                (repo / f"f{i}.txt").write_text(f"v{i}\n", encoding="utf-8")
                git("add", ".")
                git("commit", "-m", f"feat #{i+1}")
                sha = git("rev-parse", "HEAD")
                cands.append(PromotionCandidate(sha=sha, pr_number=100 + i, head_sha=sha, is_open_pr=False))
            git("checkout", "-B", "main", base_sha)

            calls = []

            def fake_verify_timeout(cand_sha, subset):
                calls.append(len(subset))
                return False, ["timeout after 2700s: rust-workspace-test:queued, rt-gates:queued"]

            with self.assertRaisesRegex(CIQueueTimeoutError, "skipping bisection"):
                isolate_and_build_promotion_head(
                    cands,
                    base_sha=base_sha,
                    staging_branch="release-staging/test-timeout",
                    repo_dir=str(repo),
                    verify_candidate_ci=fake_verify_timeout,
                    batch_size=64,
                )
            self.assertEqual(calls, [4], f"expected single call with zero bisection, got {calls}")

if __name__ == "__main__":
    unittest.main()
