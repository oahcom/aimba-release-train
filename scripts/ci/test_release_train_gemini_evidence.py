"""Comprehensive unit tests for independent Gemini / gemini-subagent dual-review evidence."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import publish_review_evidence as pub
import release_train_evidence as rte
import release_train_pr_gate as pr_gate

HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
REPO = "oahcom/aimba-release-train"
PR_NUM = 158
WORKER_ID = "gemini-worker-pr158"
REV1_ID = "gemini-subagent-rev-1"
REV2_ID = "gemini-subagent-rev-2"
WORKER_UUID = "11111111-1111-4111-8111-111111111111"
REV1_UUID = "22222222-2222-4222-8222-222222222222"
REV2_UUID = "33333333-3333-4333-8333-333333333333"

PROMPT_1 = f"Independent adversarial review for {REPO} PR #{PR_NUM} head {HEAD_SHA}."
PROMPT_2 = f"Independent security & regression audit for {REPO} PR #{PR_NUM} head {HEAD_SHA}."
REPLY_1 = "Reviewer 1 checked schema, isolation, and fail-closed paths.\nFINAL VERDICT: APPROVE\n"
REPLY_2 = "Reviewer 2 verified tests and backward compatibility.\nFINAL VERDICT: APPROVE\n"


def _make_gemini_payload(**overrides) -> dict:
    p1 = overrides.pop("_prompt_1", PROMPT_1)
    p2 = overrides.pop("_prompt_2", PROMPT_2)
    r1 = overrides.pop("reviewer_1_reply", REPLY_1)
    r2 = overrides.pop("reviewer_2_reply", REPLY_2)
    payload = {
        "head_sha": HEAD_SHA,
        "review_provider": "gemini-subagent",
        "worker_session": WORKER_ID,
        "reviewer_1": REV1_ID,
        "reviewer_2": REV2_ID,
        "verdict": "APPROVE_2X",
        "reviewer_1_prompt_sha256": rte.sha256_text(p1),
        "reviewer_2_prompt_sha256": rte.sha256_text(p2),
        "reviewer_1_reply_sha256": rte.sha256_text(r1),
        "reviewer_2_reply_sha256": rte.sha256_text(r2),
        "reviewer_1_reply": r1,
        "reviewer_2_reply": r2,
    }
    payload.update(overrides)
    return payload


def _make_marker(**overrides) -> str:
    return rte.render_review_evidence_marker(_make_gemini_payload(**overrides))


class TestGeminiDualReviewEvidence(unittest.TestCase):
    def test_valid_gemini_and_gemini_subagent_dual_review_passes_without_so_mcp_db(self) -> None:
        for provider in ("gemini", "gemini-subagent", "GEMINI", "Gemini-Subagent"):
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as td:
                missing_db = Path(td) / "nonexistent-so-mcp.sqlite3"
                marker = _make_marker(review_provider=provider)
                verifier = rte.make_sqlite_session_verifier(missing_db, repo=REPO)
                ok, reason = rte.verify_review_evidence(
                    [marker],
                    HEAD_SHA,
                    session_verifier=verifier,
                    pr_number=PR_NUM,
                    repo=REPO,
                    min_schema_version=rte.EVIDENCE_SCHEMA_V2,
                )
                self.assertTrue(ok, reason)

    def test_valid_gemini_reviewers_with_chatgpt_uuid_worker_checks_worker_row(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            con = sqlite3.connect(str(db))
            con.execute(
                "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
            )
            con.commit()
            con.close()
            marker = _make_marker(worker_session=WORKER_UUID)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            # Without worker row in so-mcp, UUID worker fails closed
            ok_missing, reason_missing = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_missing)
            self.assertIn("no succeeded execution record", reason_missing)

            # With worker row in so-mcp, passes
            con = sqlite3.connect(str(db))
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')",
                (WORKER_UUID,),
            )
            con.commit()
            con.close()
            ok_present, reason_present = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertTrue(ok_present, reason_present)

    def test_mismatched_or_short_head_sha_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            verifier = rte.make_sqlite_session_verifier(Path(td) / "absent.db", repo=REPO)
            # Completely different 40-char SHA
            ok_diff, _ = rte.verify_review_evidence(
                [_make_marker(head_sha=OTHER_SHA)],
                HEAD_SHA,
                session_verifier=verifier,
                pr_number=PR_NUM,
                repo=REPO,
            )
            self.assertFalse(ok_diff)

            # Short prefix SHA must fail even with V1 floor because Gemini always enforces V2
            ok_short, reason_short = rte.verify_review_evidence(
                [_make_marker(head_sha=HEAD_SHA[:16])],
                HEAD_SHA,
                session_verifier=verifier,
                pr_number=PR_NUM,
                repo=REPO,
                min_schema_version=rte.EVIDENCE_SCHEMA_V1,
            )
            self.assertFalse(ok_short)
            self.assertIn("40-char", reason_short)

            # Direct verifier call with mismatched head_sha in evidence dict
            ev = _make_gemini_payload(head_sha=OTHER_SHA)
            ok_direct, reason_direct = verifier(ev, HEAD_SHA)
            self.assertFalse(ok_direct)
            self.assertIn("does not match", reason_direct)

    def test_mismatched_and_duplicate_reply_sha256_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            verifier = rte.make_sqlite_session_verifier(Path(td) / "absent.db", repo=REPO)

            # Tampered reply_sha256 for reviewer_1
            ok_tamper1, reason1 = rte.verify_review_evidence(
                [_make_marker(reviewer_1_reply_sha256="f" * 64)],
                HEAD_SHA,
                session_verifier=verifier,
                pr_number=PR_NUM,
                repo=REPO,
            )
            self.assertFalse(ok_tamper1)
            self.assertIn("does not match", reason1)

            # Tampered reply_sha256 for reviewer_2 (direct verifier call)
            ev_tamper2 = _make_gemini_payload(reviewer_2_reply_sha256="e" * 64)
            ok_tamper2, reason2 = verifier(ev_tamper2, HEAD_SHA)
            self.assertFalse(ok_tamper2)
            self.assertIn("reply_sha256 mismatch", reason2)

            # Duplicated reply text across reviewer_1 and reviewer_2
            ok_dup, reason_dup = rte.verify_review_evidence(
                [_make_marker(reviewer_2_reply=REPLY_1)],
                HEAD_SHA,
                session_verifier=verifier,
                pr_number=PR_NUM,
                repo=REPO,
            )
            self.assertFalse(ok_dup)
            self.assertIn("identical reply_sha256", reason_dup)

    def test_duplicate_reviewer_ids_and_self_review_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            verifier = rte.make_sqlite_session_verifier(Path(td) / "absent.db", repo=REPO)
            cases = [
                ("reviewer_1 == reviewer_2", {"reviewer_2": REV1_ID}),
                ("reviewer_1 == reviewer_2 case-insensitive", {"reviewer_2": REV1_ID.upper()}),
                ("worker == reviewer_1 (self-review)", {"reviewer_1": WORKER_ID}),
                ("worker == reviewer_2 (self-review)", {"reviewer_2": WORKER_ID}),
                ("worker == reviewer_1 case-insensitive", {"worker_session": REV1_ID.upper()}),
            ]
            for label, overrides in cases:
                with self.subTest(label=label):
                    ok, reason = rte.verify_review_evidence(
                        [_make_marker(**overrides)],
                        HEAD_SHA,
                        session_verifier=verifier,
                        pr_number=PR_NUM,
                        repo=REPO,
                    )
                    self.assertFalse(ok, label)
                    self.assertIn("distinct", reason)

    def test_missing_or_non_approve_final_verdict_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            verifier = rte.make_sqlite_session_verifier(Path(td) / "absent.db", repo=REPO)
            bad_replies = [
                ("missing verdict", "Looks good overall, nice cleanup.\n"),
                ("reject verdict", "Found P0 bug.\nFINAL VERDICT: REJECT\n"),
                ("request changes", "Please fix tests.\nFINAL VERDICT: REQUEST_CHANGES\n"),
                ("conditional conflict", "Cannot approve until fixed.\nFINAL VERDICT: APPROVE\n"),
            ]
            for label, bad_reply in bad_replies:
                with self.subTest(label=label):
                    ok, reason = rte.verify_review_evidence(
                        [_make_marker(reviewer_1_reply=bad_reply)],
                        HEAD_SHA,
                        session_verifier=verifier,
                        pr_number=PR_NUM,
                        repo=REPO,
                    )
                    self.assertFalse(ok, label)
                    self.assertIn("strict verdict", reason)

                    # Also verify direct verifier rejects it
                    ev = _make_gemini_payload(reviewer_2_reply=bad_reply)
                    ok_d, reason_d = verifier(ev, HEAD_SHA)
                    self.assertFalse(ok_d, label)
                    self.assertIn("strict verdict", reason_d)

    def test_invalid_review_provider_and_non_gemini_reviewer_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            verifier = rte.make_sqlite_session_verifier(Path(td) / "absent.db", repo=REPO)
            for bad_provider in ("claude", "unknown", "", 123):
                with self.subTest(bad_provider=bad_provider):
                    ok, reason = rte.verify_review_evidence(
                        [_make_marker(review_provider=bad_provider)],
                        HEAD_SHA,
                        session_verifier=verifier,
                        pr_number=PR_NUM,
                        repo=REPO,
                    )
                    self.assertFalse(ok)
                    self.assertIn("review_provider", reason)

            # opencode-* or claude-* or malformed IDs are NOT allowed as Gemini reviewers
            for bad_rev in ("opencode-rev-1", "claude-rev-1", "gemini-", "gemini-ab", "`gemini-rev-1`"):
                with self.subTest(bad_rev=bad_rev):
                    ok, _ = rte.verify_review_evidence(
                        [_make_marker(reviewer_1=bad_rev)],
                        HEAD_SHA,
                        session_verifier=verifier,
                        pr_number=PR_NUM,
                        repo=REPO,
                    )
                    self.assertFalse(ok)

    def test_default_chatgpt_mode_backward_compatibility_still_requires_uuid_reviewers(self) -> None:
        ok, reason, _ = rte.validate_session_ids(WORKER_ID, REV1_ID, REV2_ID)
        self.assertFalse(ok)
        self.assertIn("not a valid UUID", reason)

        ok_explicit, reason_explicit, _ = rte.validate_session_ids(
            WORKER_ID, REV1_ID, REV2_ID, review_provider="chatgpt"
        )
        self.assertFalse(ok_explicit)
        self.assertIn("not a valid UUID", reason_explicit)

        ok_somcp, reason_somcp, _ = rte.validate_session_ids(
            WORKER_ID, REV1_ID, REV2_ID, review_provider="so-mcp"
        )
        self.assertFalse(ok_somcp)
        self.assertIn("not a valid UUID", reason_somcp)

    def test_pr_gate_extract_evidence_accepts_valid_gemini_and_rejects_violations(self) -> None:
        valid_comment = _make_marker(review_provider="gemini-subagent")
        extracted = pr_gate._extract_evidence([valid_comment], HEAD_SHA, PR_NUM)
        self.assertEqual(extracted["head_ref_oid"], HEAD_SHA)
        self.assertEqual(extracted["review_provider"], "gemini-subagent")
        self.assertEqual(extracted["reviewer_1"], REV1_ID)
        self.assertEqual(extracted["reviewer_2"], REV2_ID)

        fail_cases = [
            ("mismatched reply_sha256", _make_marker(reviewer_1_reply_sha256="c" * 64), "EVIDENCE_DIGEST_INVALID"),
            ("missing final verdict", _make_marker(reviewer_2_reply="No verdict here."), "EVIDENCE_VERDICT_INVALID"),
            ("duplicate reviewer", _make_marker(reviewer_2=REV1_ID), "SESSION_ISOLATION_VIOLATION"),
            ("invalid reviewer id", _make_marker(reviewer_1="opencode-rev-1"), "REVIEWER_ID_INVALID"),
            ("invalid provider", _make_marker(review_provider="claude"), "EVIDENCE_FIELDS_INVALID"),
        ]
        for label, comment, expected_code in fail_cases:
            with self.subTest(label=label):
                with self.assertRaises(pr_gate.GateError) as ctx:
                    pr_gate._extract_evidence([comment], HEAD_SHA, PR_NUM)
                self.assertEqual(str(ctx.exception), expected_code)

    def test_publish_review_evidence_gemini_dry_run_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            p1_file = root / "p1.txt"
            r1_file = root / "r1.txt"
            p2_file = root / "p2.txt"
            r2_file = root / "r2.txt"
            p1_file.write_text(PROMPT_1, encoding="utf-8")
            r1_file.write_text(REPLY_1, encoding="utf-8")
            p2_file.write_text(PROMPT_2, encoding="utf-8")
            r2_file.write_text(REPLY_2, encoding="utf-8")

            res = pub.publish_review_evidence(
                db_path=root / "absent-so-mcp.sqlite3",
                repo=REPO,
                pr_number=PR_NUM,
                head_sha=HEAD_SHA,
                worker_session=WORKER_ID,
                reviewer_1=REV1_ID,
                reviewer_2=REV2_ID,
                review_provider="gemini-subagent",
                reviewer_1_prompt=PROMPT_1,
                reviewer_1_reply=REPLY_1,
                reviewer_2_prompt=PROMPT_2,
                reviewer_2_reply=REPLY_2,
                dry_run=True,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["payload"]["review_provider"], "gemini-subagent")
            self.assertIn("- Review provider: gemini-subagent", res["comment_body"])

            rc = pub.main([
                "--repo", REPO,
                "--pr", str(PR_NUM),
                "--head-sha", HEAD_SHA,
                "--worker-session", WORKER_ID,
                "--reviewer-1", REV1_ID,
                "--reviewer-2", REV2_ID,
                "--review-provider", "gemini",
                "--reviewer-1-prompt-file", str(p1_file),
                "--reviewer-1-reply-file", str(r1_file),
                "--reviewer-2-prompt-file", str(p2_file),
                "--reviewer-2-reply-file", str(r2_file),
                "--session-db", str(root / "absent-so-mcp.sqlite3"),
                "--dry-run",
            ])
            self.assertEqual(rc, 0)

    def test_uuid_gemini_reviewer_verifies_immutable_receipt_archive_when_present(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            session_db.write_bytes(b"")
            os.chmod(session_db, 0o600)
            r_dir = root / "aimba-gemini-receipts"
            a_dir = r_dir / "archives"
            a_dir.mkdir(parents=True)
            os.chmod(r_dir, 0o700)
            os.chmod(a_dir, 0o700)

            arch1 = a_dir / f"reply-{REV1_UUID}.md"
            arch1.write_text(REPLY_1, encoding="utf-8")
            os.chmod(arch1, 0o600)

            r_db = r_dir / "receipts.sqlite3"
            con = sqlite3.connect(str(r_db))
            con.execute(
                """CREATE TABLE gemini_owner_receipts (
                    session_id TEXT PRIMARY KEY NOT NULL,
                    prompt_text TEXT NOT NULL,
                    prompt_sha256 TEXT NOT NULL,
                    reply_sha256 TEXT NOT NULL,
                    archive_path TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    archive_size INTEGER NOT NULL,
                    provider TEXT NOT NULL DEFAULT 'gemini',
                    model TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    bridge_url TEXT NOT NULL,
                    bridge_chat_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )"""
            )
            con.execute(
                "INSERT INTO gemini_owner_receipts VALUES (?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','','2026-12-12T00:00:00Z')",
                (
                    REV1_UUID,
                    PROMPT_1,
                    rte.sha256_text(PROMPT_1),
                    rte.sha256_text(REPLY_1),
                    str(arch1),
                    rte.sha256_text(REPLY_1),
                    len(REPLY_1.encode("utf-8")),
                ),
            )
            con.commit()
            con.close()
            os.chmod(r_db, 0o600)

            verifier = rte.make_sqlite_session_verifier(session_db, repo=REPO)
            marker = _make_marker(review_provider="gemini", reviewer_1=REV1_UUID, reviewer_2=REV2_ID)
            ok, reason = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertTrue(ok, reason)

            # Tampering with immutable archive must fail closed
            arch1.write_text("TAMPERED\nFINAL VERDICT: APPROVE\n", encoding="utf-8")
            ok_tampered, reason_tampered = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_tampered)
            self.assertIn("tampered", reason_tampered)


if __name__ == "__main__":
    unittest.main()
