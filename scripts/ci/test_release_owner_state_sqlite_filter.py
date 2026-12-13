"""Regression tests for read-only filtered SQLite owner-state queries under active WAL writes."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_train_owner_state as ros
import release_train_gemini_receipts as rgr


def _make_reply(owner: str, sha: str, session_id: str) -> str:
    return (
        "Reviewed independently.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        "verdict: APPROVE\n"
        "rejected_prs: none\n"
        "summary: Verified SQLite owner-state filter under active WAL writer.\n"
    )


class OwnerStateSqliteFilterTests(unittest.TestCase):
    def test_owner_state_query_filters_in_sqlite_and_reads_under_active_wal_writer(self) -> None:
        release_sha = "a" * 40
        other_sha = "b" * 40
        match_sid = "11111111-2222-3333-4444-555555555557"
        match_prompt = f"Owner A review {release_sha}"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "work-items.sqlite3"
            arch_path = root / "chatgpt-archives" / f"{match_sid}.txt"
            arch_path.parent.mkdir(parents=True, exist_ok=True)
            reply_text = _make_reply("A", release_sha, match_sid)
            arch_path.write_text(reply_text, encoding="utf-8")
            reply_sha = hashlib.sha256(reply_text.encode("utf-8")).hexdigest()
            con = sqlite3.connect(str(db_path))
            con.execute("PRAGMA journal_mode=WAL")
            con.execute(
                """
                CREATE TABLE chatgpt_jobs (
                    job_id TEXT PRIMARY KEY,
                    operation TEXT NOT NULL,
                    conversation_id TEXT,
                    status TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    result_json TEXT,
                    completed_at TEXT,
                    created_at TEXT
                )
                """
            )
            # Insert unrelated historical rows, a failed row, and one valid succeeded row for release_sha.
            for idx in range(50):
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?,?)",
                    (
                        f"job_hist_{idx}",
                        "session.send",
                        "11111111-2222-3333-4444-555555555555",
                        "succeeded",
                        json.dumps({"prompt": f"Owner A review {other_sha} " + ("x" * 2000)}),
                        json.dumps({"reply_state": "captured", "receipt_durable": True}),
                        "2026-12-11T00:00:00Z",
                        "2026-12-11T00:00:00Z",
                    ),
                )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?,?)",
                (
                    "job_failed",
                    "session.send",
                    "11111111-2222-3333-4444-555555555556",
                    "failed",
                    json.dumps({"prompt": match_prompt}),
                    "{}",
                    "2026-12-11T00:00:01Z",
                    "2026-12-11T00:00:01Z",
                ),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?,?)",
                (
                    "job_match",
                    "session.send",
                    match_sid,
                    "succeeded",
                    json.dumps({"prompt": match_prompt}),
                    json.dumps({
                        "conversation_id": match_sid,
                        "reply_state": "captured",
                        "receipt_durable": True,
                        "reply_sha256": reply_sha,
                        "archive_path": str(arch_path),
                        "archive_sha256": reply_sha,
                    }),
                    "2026-12-11T00:00:02Z",
                    "2026-12-11T00:00:02Z",
                ),
            )
            con.commit()
            con.close()
            os.chmod(db_path, 0o600)

            # Hold a real WAL write lock concurrently while reading owner state.
            writer = sqlite3.connect(str(db_path), isolation_level=None, timeout=5.0)
            writer.execute("BEGIN IMMEDIATE")
            try:
                records, err = ros._scan_chatgpt_jobs_canonical(
                    db_path,
                    release_sha=release_sha,
                    oid="A",
                    canon_sha=ros.canonical_prompt_sha256(match_prompt),
                    owner_prompt_matcher=lambda p, o: True,
                    verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                )
                self.assertFalse(err)
                self.assertEqual(len(records), 1)
                src, approval, _ts, _rowid = records[0]
                self.assertEqual(src, "chatgpt")
                self.assertEqual(approval.session_id, match_sid)
                self.assertEqual(approval.release_sha, release_sha)
                self.assertEqual(approval.verdict, "APPROVE")
            finally:
                writer.execute("ROLLBACK")
                writer.close()

    def test_empty_needle_returns_empty_without_scanning_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "work-items.sqlite3"
            con = sqlite3.connect(str(db_path))
            con.execute(
                "CREATE TABLE chatgpt_jobs ("
                "job_id TEXT PRIMARY KEY, operation TEXT NOT NULL, conversation_id TEXT, "
                "status TEXT NOT NULL, arguments_json TEXT NOT NULL, result_json TEXT, "
                "completed_at TEXT, created_at TEXT)"
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?,?)",
                (
                    "job_any",
                    "session.send",
                    "11111111-2222-3333-4444-555555555558",
                    "succeeded",
                    json.dumps({"prompt": "Owner A review"}),
                    json.dumps({"reply_state": "captured", "receipt_durable": True}),
                    "2026-12-11T00:00:00Z",
                    "2026-12-11T00:00:00Z",
                ),
            )
            con.commit()
            con.close()

            with mock.patch.object(ros.sqlite3, "connect", side_effect=AssertionError("empty needle must not scan sqlite")):
                records, err = ros._scan_chatgpt_jobs_canonical(
                    db_path,
                    release_sha="",
                    oid="A",
                    canon_sha="c" * 64,
                    owner_prompt_matcher=lambda p, o: True,
                    verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                )
                self.assertFalse(err)
                self.assertEqual(records, [])

                scope_records, scope_err = ros._scan_chatgpt_jobs_canonical(
                    db_path,
                    release_sha="a" * 40,
                    oid="A",
                    canon_sha="c" * 64,
                    owner_prompt_matcher=lambda p, o: True,
                    verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                    scope_match=("b" * 40, "", "d" * 64, False),
                )
                self.assertFalse(scope_err)
                self.assertEqual(scope_records, [])

    def test_gemini_receipts_empty_needle_short_circuit_and_readonly_pragma(self) -> None:
        release_sha = "c" * 40
        match_sid = "22222222-3333-4444-5555-666666666666"
        match_prompt = f"Owner A review {release_sha}"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            r_db = rgr.receipts_db_path_for(session_db)
            reply_text = _make_reply("A", release_sha, match_sid)
            arch_path, reply_sha, arch_size = rgr._write_immutable_archive(
                r_db.parent / rgr.ARCHIVES_DIR_NAME, match_sid, reply_text
            )
            prompt_sha = hashlib.sha256(match_prompt.encode("utf-8")).hexdigest()
            con = rgr._init_receipts_db(r_db)
            try:
                con.execute(
                    "INSERT INTO gemini_owner_receipts "
                    "(session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,"
                    "provider,model,mode,bridge_url,bridge_chat_id,created_at) "
                    "VALUES(?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','',?)",
                    (
                        match_sid, match_prompt, prompt_sha, reply_sha, arch_path, reply_sha, arch_size,
                        "2026-12-11T00:00:05Z",
                    ),
                )
                con.commit()
            finally:
                con.close()

            with mock.patch.object(
                ros.sqlite3, "connect", side_effect=AssertionError("empty needle must not scan sqlite")
            ):
                recs, err = ros._scan_gemini_receipts_canonical(
                    session_db,
                    release_sha="",
                    oid="A",
                    canon_sha=ros.canonical_prompt_sha256(match_prompt),
                    owner_prompt_matcher=lambda p, o: True,
                )
                self.assertFalse(err)
                self.assertEqual(recs, [])

                scope_recs, scope_err = ros._scan_gemini_receipts_canonical(
                    session_db,
                    release_sha=release_sha,
                    oid="A",
                    canon_sha=ros.canonical_prompt_sha256(match_prompt),
                    owner_prompt_matcher=lambda p, o: True,
                    scope_match=("d" * 40, "", "e" * 64, False),
                )
                self.assertFalse(scope_err)
                self.assertEqual(scope_recs, [])

            real_connect = sqlite3.connect
            connect_calls = []
            executed_sql = []

            class _SpyConnection:
                def __init__(self, inner: sqlite3.Connection) -> None:
                    self._inner = inner

                def execute(self, sql: str, *args, **kwargs):
                    executed_sql.append(sql)
                    return self._inner.execute(sql, *args, **kwargs)

                def close(self) -> None:
                    self._inner.close()

            def _spy_connect(target, *args, **kwargs):
                connect_calls.append((target, kwargs))
                return _SpyConnection(real_connect(target, *args, **kwargs))

            with mock.patch.object(ros.sqlite3, "connect", side_effect=_spy_connect):
                recs, err = ros._scan_gemini_receipts_canonical(
                    session_db,
                    release_sha=release_sha,
                    oid="A",
                    canon_sha=ros.canonical_prompt_sha256(match_prompt),
                    owner_prompt_matcher=lambda p, o: True,
                )
            self.assertFalse(err)
            self.assertEqual(len(recs), 1)
            self.assertEqual(recs[0][0], "gemini")
            self.assertEqual(recs[0][1].session_id, match_sid)
            self.assertEqual(len(connect_calls), 1)
            self.assertEqual(connect_calls[0][0], f"file:{r_db}?mode=ro")
            self.assertTrue(connect_calls[0][1].get("uri"))
            self.assertIn("PRAGMA query_only = ON", executed_sql)
            self.assertIn("PRAGMA busy_timeout = 5000", executed_sql)
            self.assertTrue(any("WHERE instr(prompt_text, ?) > 0" in sql for sql in executed_sql))


if __name__ == "__main__":
    unittest.main()
