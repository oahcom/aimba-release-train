"""Regression tests for read-only filtered SQLite owner-state queries under active WAL writes."""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_train_owner_state as ros


class OwnerStateSqliteFilterTests(unittest.TestCase):
    def test_owner_state_query_filters_in_sqlite_and_reads_under_active_wal_writer(self) -> None:
        release_sha = "a" * 40
        other_sha = "b" * 40
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "work-items.sqlite3"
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
            # Insert unrelated historical rows and a non-succeeded row for release_sha.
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
                    json.dumps({"prompt": f"Owner A review {release_sha}"}),
                    "{}",
                    "2026-12-11T00:00:01Z",
                    "2026-12-11T00:00:01Z",
                ),
            )
            con.commit()
            con.close()

            # Hold a real WAL write lock concurrently while reading owner state.
            writer = sqlite3.connect(str(db_path), isolation_level=None, timeout=5.0)
            writer.execute("BEGIN IMMEDIATE")
            try:
                records, err = ros._scan_chatgpt_jobs_canonical(
                    db_path,
                    release_sha=release_sha,
                    oid="A",
                    canon_sha="c" * 64,
                    owner_prompt_matcher=lambda p, o: True,
                )
                self.assertFalse(err)
                self.assertEqual(records, [])
            finally:
                writer.execute("ROLLBACK")
                writer.close()


if __name__ == "__main__":
    unittest.main()
