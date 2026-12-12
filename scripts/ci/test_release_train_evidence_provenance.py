#!/usr/bin/env python3
"""Review evidence and SQLite provenance tests split from test_release_train.py (Part of #105)."""
from __future__ import annotations

import unittest
import json
from datetime import datetime, timezone

from scripts.ci.release_train import (
    CandidatePR,
    READY_LABEL,
    REQUIRED_CHECKS,
    select_eligible_prs,
    verify_review_evidence,
)
from scripts.ci.test_release_train import _ev_comment


class ReleaseTrainEvidenceProvenanceTests(unittest.TestCase):
    def test_verify_review_evidence_accepts_distinct_3_sessions_and_rejects_self_review_or_stale_sha(self) -> None:
        ok, _ = verify_review_evidence([_ev_comment("abcdef123456")], "abcdef1234567890")
        self.assertTrue(ok)

        # Self-review (worker == reviewer_1) must fail
        ok_self, reason_self = verify_review_evidence([_ev_comment("abcdef123456", w="s1", r1="s1", r2="s2")], "abcdef123456")
        self.assertFalse(ok_self)
        self.assertIn("distinct", reason_self)

        # Stale SHA must fail
        ok_stale, _ = verify_review_evidence([_ev_comment("0000000000001111")], "0000000000002222")
        self.assertFalse(ok_stale)

    def test_select_eligible_prs_enforces_review_evidence_and_sorts_oldest_first(self) -> None:
        all_green = {n: "success" for n in REQUIRED_CHECKS}
        prs = [
            CandidatePR(102, "newer ok", "2222222222222222", "2026-12-04T02:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("2222222222222222")], closing_issues=[9102]),
            CandidatePR(101, "older ok", "1111111111111111", "2026-12-04T01:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("1111111111111111")], closing_issues=[9101]),
            CandidatePR(103, "no evidence", "3333333333333333", "2026-12-04T00:30:00Z", False, [READY_LABEL], all_green, [], closing_issues=[9103]),
        ]
        eligible, skipped = select_eligible_prs(
            prs,
            require_review_evidence=True,
            issue_verifier=lambda _n: (True, "ok"),
            now=datetime(2026, 12, 4, 3, 0, tzinfo=timezone.utc),
        )
        self.assertEqual([p.number for p in eligible], [101, 102])
        self.assertEqual([n for n, _ in skipped], [103])

    def test_r7_01_end_to_end_review_evidence_provenance_all_7_negative_cases(self) -> None:
        import hashlib, sqlite3, tempfile
        from pathlib import Path
        from scripts.ci.release_train import make_sqlite_session_verifier

        w_id = "11111111-1111-4111-8111-111111111111"
        r1_id = "22222222-2222-4222-8222-222222222222"
        r2_id = "33333333-3333-4333-8333-333333333333"
        fake_w = "99999999-9999-4999-8999-999999999999"
        head = "abcdef1234567890abcdef1234567890abcdef12"

        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            db = tdir / "work-items.sqlite3"
            r1_file = tdir / "r1.md"
            r2_file = tdir / "r2.md"
            rej_file = tdir / "rej.md"
            r1_file.write_text("Review 1 complete.\nVerdict: APPROVE", encoding="utf-8")
            r2_file.write_text("Review 2 independent pass.\nVerdict: APPROVE", encoding="utf-8")
            rej_file.write_text("Found blocker.\nVerdict: REJECT", encoding="utf-8")
            h1 = hashlib.sha256(r1_file.read_bytes()).hexdigest()
            h2 = hashlib.sha256(r2_file.read_bytes()).hexdigest()
            h_rej = hashlib.sha256(rej_file.read_bytes()).hexdigest()

            def init_db():
                if db.exists():
                    db.unlink()
                con = sqlite3.connect(db)
                con.execute(
                    "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
                )
                return con

            # Positive baseline: all 3 real sessions, cold-start session.create, distinct captured APPROVE replies bound to head
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            for sid, ap, h in ((r1_id, str(r1_file), h1), (r2_id, str(r2_file), h2)):
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                    (sid, json.dumps({"prompt": f"Audit head {head}"}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h, "archive_path": ap})),
                )
            con.commit()
            con.close()
            verifier = make_sqlite_session_verifier(db)

            ok, reason = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertTrue(ok, reason)

            # Negative 1: fabricated worker UUID
            ok1, _ = verify_review_evidence([_ev_comment(head, w=fake_w, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok1)

            # Negative 7: malicious short SHA prefix (< 12 hex chars)
            ok7, _ = verify_review_evidence([_ev_comment("a", w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok7)

            # Negative 2: reviewer has input but no captured durable reply
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r1_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r1_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "empty", "receipt_durable": False})))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r2_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r2_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h2, "archive_path": str(r2_file)})))
            con.commit(); con.close()
            ok2, _ = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok2)

            # Negative 3: duplicated single review output (identical reply_sha256)
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            for sid in (r1_id, r2_id):
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (sid,))
                con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (sid, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h1, "archive_path": str(r1_file)})))
            con.commit(); con.close()
            ok3, _ = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok3)

            # Negative 4: different SHA mixed in reviewer prompt (or cross-row splicing)
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, '{}')", (r1_id, json.dumps({"prompt": head})))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r1_id, json.dumps({"prompt": "other sha 000000000000"}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h1, "archive_path": str(r1_file)})))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r2_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r2_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h2, "archive_path": str(r2_file)})))
            con.commit(); con.close()
            ok4, _ = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok4)

            # Negative 5: missing cold-start session.create for reviewer_2
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r1_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r1_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h1, "archive_path": str(r1_file)})))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r2_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h2, "archive_path": str(r2_file)})))
            con.commit(); con.close()
            ok5, _ = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok5)

            # Negative 6: APPROVE_2X in PR comment when archived reviewer reply actually says REJECT
            con = init_db()
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')", (w_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r1_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r1_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h1, "archive_path": str(r1_file)})))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (r2_id,))
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)", (r2_id, json.dumps({"prompt": head[:12]}), json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": h_rej, "archive_path": str(rej_file)})))
            con.commit(); con.close()
            ok6, _ = verify_review_evidence([_ev_comment(head, w=w_id, r1=r1_id, r2=r2_id)], head, session_verifier=verifier)
            self.assertFalse(ok6)

    def test_r12_backup_approval_issue_owner_session_sqlite_provenance(self) -> None:
        import hashlib, json, sqlite3, tempfile
        from pathlib import Path
        from scripts.ci.release_approval import OwnerApproval
        from scripts.ci.release_train import verify_owner_session_in_sqlite

        sha = "0019079f8a2066873917ba0f2d59ad53e986c514"
        good_sid = "11111111-1111-4111-8111-111111111111"
        fake_sid = "99999999-9999-4999-8999-999999999999"
        good_reply = (
            "Owner B review complete.\n\n"
            f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\n"
            f"session_id: {good_sid}\nverdict: APPROVE\nrejected_prs: none\nsummary: Storage transaction and rollback invariants verified.\n"
        )
        good_hash = hashlib.sha256(good_reply.encode("utf-8")).hexdigest()
        good_ap = OwnerApproval(owner="B", release_sha=sha, session_id=good_sid, verdict="APPROVE", summary="ok")
        fake_ap = OwnerApproval(owner="B", release_sha=sha, session_id=fake_sid, verdict="APPROVE", summary="ok")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            rep_file = root / "owner_b.md"
            rep_file.write_text(good_reply, encoding="utf-8")
            con = sqlite3.connect(str(db))
            con.execute("CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)")
            con.execute("INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')", (good_sid,))
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (
                    good_sid,
                    json.dumps({"prompt": f"- Role: Owner B — Core\nowner: B\nCandidate HEAD SHA: {sha}"}),
                    json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": good_hash, "archive_path": str(rep_file)}),
                ),
            )
            con.commit(); con.close()
            self.assertTrue(verify_owner_session_in_sqlite(db, good_sid, sha, expected_owner="B", expected_approval=good_ap)[0])
            self.assertFalse(verify_owner_session_in_sqlite(db, fake_sid, sha, expected_owner="B", expected_approval=fake_ap)[0])
            # Wrong owner role reuse MUST fail
            wrong_owner_ap = OwnerApproval(owner="A", release_sha=sha, session_id=good_sid, verdict="APPROVE", summary="ok")
            self.assertFalse(verify_owner_session_in_sqlite(db, good_sid, sha, expected_owner="A", expected_approval=wrong_owner_ap)[0])


if __name__ == "__main__":
    unittest.main()
