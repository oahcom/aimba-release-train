"""Comprehensive unit tests for independent Gemini / gemini-subagent & mixed dual-review evidence."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import publish_review_evidence as pub
import release_train_evidence as rte
import release_train_receipt_ledger as gr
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


def _init_so_mcp_db(db: Path) -> None:
    con = sqlite3.connect(str(db))
    con.execute(
        "CREATE TABLE IF NOT EXISTS chatgpt_jobs "
        "(conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
    )
    con.commit()
    con.close()
    os.chmod(db, 0o600)


def _insert_so_mcp_reviewer(db: Path, sid: str, prompt: str, reply: str) -> None:
    arch_dir = db.parent / "so-mcp-archives"
    arch_dir.mkdir(parents=True, exist_ok=True)
    arch_file = arch_dir / f"reply-{sid}.md"
    arch_file.write_text(reply, encoding="utf-8")
    con = sqlite3.connect(str(db))
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')",
        (sid,),
    )
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
        (
            sid,
            json.dumps({"prompt": prompt}),
            json.dumps({
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": rte.sha256_text(reply),
                "archive_path": str(arch_file),
            }),
        ),
    )
    con.commit()
    con.close()


def _seed_gemini_receipts(
    session_db: Path,
    *,
    rev1: str = REV1_ID,
    rev2: str = REV2_ID,
    p1: str = PROMPT_1,
    r1: str = REPLY_1,
    p2: str = PROMPT_2,
    r2: str = REPLY_2,
    repo: str = REPO,
    pr_number: int = PR_NUM,
    head_sha: str = HEAD_SHA,
) -> None:
    if not session_db.is_file():
        _init_so_mcp_db(session_db)
    if rev1:
        gr.record_gemini_pr_review_receipt(
            session_db=session_db,
            review_id=rev1,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            reviewer_slot="reviewer_1",
            prompt=p1,
            reply=r1,
        )
    if rev2:
        gr.record_gemini_pr_review_receipt(
            session_db=session_db,
            review_id=rev2,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            reviewer_slot="reviewer_2",
            prompt=p2,
            reply=r2,
        )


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
    def setUp(self) -> None:
        self._key_dir = tempfile.TemporaryDirectory()
        self._hmac_key_file = Path(self._key_dir.name) / "gemini-receipt-hmac.key"
        self._hmac_key_file.write_bytes(b"unit-test-gemini-receipt-hmac-secret-key-0123456789\n")
        os.chmod(self._hmac_key_file, 0o600)
        self._env_patch = mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(self._hmac_key_file)})
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._key_dir.cleanup()

    def test_valid_gemini_dual_review_passes_with_persisted_receipts(self) -> None:
        for provider in ("gemini", "gemini-subagent", "GEMINI", "Gemini-Subagent"):
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as td:
                db = Path(td) / "work-items.sqlite3"
                _seed_gemini_receipts(db)
                marker = _make_marker(review_provider=provider)
                verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
                ok, reason = rte.verify_review_evidence(
                    [marker],
                    HEAD_SHA,
                    session_verifier=verifier,
                    pr_number=PR_NUM,
                    repo=REPO,
                    min_schema_version=rte.EVIDENCE_SCHEMA_V2,
                )
                self.assertTrue(ok, reason)

    def test_fail_closed_when_db_or_receipts_or_table_or_row_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            marker = _make_marker()

            # 1. Missing session_db
            missing_db = root / "nonexistent-so-mcp.sqlite3"
            ok_no_db, reason_no_db = rte.verify_review_evidence(
                [marker], HEAD_SHA,
                session_verifier=rte.make_sqlite_session_verifier(missing_db, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_no_db)
            self.assertIn("missing", reason_no_db)

            # 2. session_db exists, receipts.sqlite3 missing
            db = root / "work-items.sqlite3"
            _init_so_mcp_db(db)
            ok_no_rdb, reason_no_rdb = rte.verify_review_evidence(
                [marker], HEAD_SHA,
                session_verifier=rte.make_sqlite_session_verifier(db, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_no_rdb)
            self.assertIn("absent", reason_no_rdb)

            # 3. receipts.sqlite3 exists, but table missing
            r_dir = root / "aimba-gemini-receipts"
            r_dir.mkdir(parents=True)
            os.chmod(r_dir, 0o700)
            r_db = r_dir / "receipts.sqlite3"
            sqlite3.connect(str(r_db)).close()
            os.chmod(r_db, 0o600)
            ok_no_tbl, reason_no_tbl = rte.verify_review_evidence(
                [marker], HEAD_SHA,
                session_verifier=rte.make_sqlite_session_verifier(db, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_no_tbl)
            self.assertIn("table missing", reason_no_tbl)

            # 4. Table exists, but reviewer_2 row is missing (row is None)
            _seed_gemini_receipts(db, rev2="")
            ok_no_row, reason_no_row = rte.verify_review_evidence(
                [marker], HEAD_SHA,
                session_verifier=rte.make_sqlite_session_verifier(db, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_no_row)
            self.assertIn("not found in trusted gemini receipts DB", reason_no_row)

    def test_gemini_pr_review_receipts_table_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            r_db = gr.receipts_db_path_for(db)
            con = sqlite3.connect(str(r_db))
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("UPDATE gemini_pr_review_receipts SET reply='tampered' WHERE review_id=?", (REV1_ID,))
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("DELETE FROM gemini_pr_review_receipts WHERE review_id=?", (REV1_ID,))
            finally:
                con.close()

    def test_missing_declared_sha_or_verdict_explicitly_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            ev_no_sha = _make_gemini_payload()
            ev_no_sha.pop("head_sha")
            ev_no_sha["pr_number"] = str(PR_NUM)
            ev_no_sha["repo"] = REPO
            ok_sha, reason_sha = verifier(ev_no_sha, HEAD_SHA)
            self.assertFalse(ok_sha)
            self.assertIn("missing required head_sha", reason_sha)

            ev_no_verdict = _make_gemini_payload()
            ev_no_verdict.pop("verdict")
            ev_no_verdict["pr_number"] = str(PR_NUM)
            ev_no_verdict["repo"] = REPO
            ok_ver, reason_ver = verifier(ev_no_verdict, HEAD_SHA)
            self.assertFalse(ok_ver)
            self.assertIn("missing required verdict", reason_ver)

    def test_receipt_sha_and_context_mismatch_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            # Different PR number in verification context
            ok_pr, reason_pr = rte.verify_review_evidence(
                [_make_marker()], HEAD_SHA, session_verifier=verifier, pr_number=999, repo=REPO
            )
            self.assertFalse(ok_pr)
            self.assertIn("pr_number", reason_pr)

            # Different repo in verification context
            ok_repo, reason_repo = rte.verify_review_evidence(
                [_make_marker()], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo="oahcom/other-repo"
            )
            self.assertFalse(ok_repo)
            self.assertIn("repo", reason_repo)

            # Swapped reviewer slots (reviewer_1 receipt replayed as reviewer_2)
            ok_swap, reason_swap = rte.verify_review_evidence(
                [_make_marker(
                    reviewer_1=REV2_ID,
                    reviewer_2=REV1_ID,
                    reviewer_1_prompt_sha256=rte.sha256_text(PROMPT_2),
                    reviewer_2_prompt_sha256=rte.sha256_text(PROMPT_1),
                    reviewer_1_reply_sha256=rte.sha256_text(REPLY_2),
                    reviewer_2_reply_sha256=rte.sha256_text(REPLY_1),
                    reviewer_1_reply=REPLY_2,
                    reviewer_2_reply=REPLY_1,
                )],
                HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_swap)
            self.assertIn("slot", reason_swap)

            # Prompt SHA mismatch against receipt
            ok_psha, reason_psha = rte.verify_review_evidence(
                [_make_marker(reviewer_1_prompt_sha256="f" * 64)],
                HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_psha)
            self.assertIn("prompt_sha256 mismatch", reason_psha)

    def test_mixed_dual_review_per_reviewer_provider_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_so_mcp_db(db)
            _insert_so_mcp_reviewer(db, REV1_UUID, PROMPT_1, REPLY_1)
            _seed_gemini_receipts(db, rev1="", rev2=REV2_ID)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            # Valid mixed: reviewer_1=chatgpt (in so-mcp), reviewer_2=gemini-subagent (in receipts.sqlite3)
            mixed_marker = _make_marker(
                review_provider="chatgpt",
                reviewer_1_provider="chatgpt",
                reviewer_2_provider="gemini-subagent",
                reviewer_1=REV1_UUID,
                reviewer_2=REV2_ID,
            )
            ok, reason = rte.verify_review_evidence(
                [mixed_marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertTrue(ok, reason)

            # Forged ChatGPT UUID on reviewer_1 MUST fail closed even when reviewer_2 is Gemini
            forged_uuid = "99999999-9999-4999-8999-999999999999"
            forged_mixed = _make_marker(
                review_provider="chatgpt",
                reviewer_1_provider="chatgpt",
                reviewer_2_provider="gemini-subagent",
                reviewer_1=forged_uuid,
                reviewer_2=REV2_ID,
            )
            ok_forged, reason_forged = rte.verify_review_evidence(
                [forged_mixed], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_forged)
            self.assertIn("lacks cold-start session.create", reason_forged)

            # Attack: setting global review_provider=gemini to bypass ChatGPT UUID check fails closed
            bypass_marker = _make_marker(
                review_provider="gemini",
                reviewer_1=forged_uuid,
                reviewer_2=REV2_ID,
            )
            ok_bypass, reason_bypass = rte.verify_review_evidence(
                [bypass_marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_bypass)
            self.assertIn("not found in trusted gemini receipts DB", reason_bypass)

            # Non-UUID gemini-* ID in a ChatGPT slot rejected
            bad_slot = _make_marker(
                review_provider="chatgpt",
                reviewer_1_provider="chatgpt",
                reviewer_2_provider="gemini-subagent",
                reviewer_1=REV1_ID,
                reviewer_2=REV2_ID,
            )
            ok_bad_slot, reason_bad_slot = rte.verify_review_evidence(
                [bad_slot], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_bad_slot)
            self.assertIn("not a valid UUID", reason_bad_slot)

    def test_valid_gemini_reviewers_with_chatgpt_uuid_worker_checks_worker_row(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            marker = _make_marker(worker_session=WORKER_UUID)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            ok_missing, reason_missing = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok_missing)
            self.assertIn("no succeeded execution record", reason_missing)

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

    def test_prompt_binding_enforced_in_collector_and_receipt_recorder(self) -> None:
        bad_prompts = [
            ("missing head_sha", f"Review {REPO} PR #{PR_NUM} without sha."),
            ("missing pr_number", f"Review {REPO} head {HEAD_SHA} without pr."),
            ("missing repo", f"Review PR #{PR_NUM} head {HEAD_SHA} without repo."),
            ("missing review intent", f"Hello {REPO} #{PR_NUM} head {HEAD_SHA}."),
        ]
        for label, bad_prompt in bad_prompts:
            with self.subTest(label=label):
                payload, err = pub.collect_gemini_review_evidence(
                    head_sha=HEAD_SHA,
                    worker_session=WORKER_ID,
                    reviewer_1=REV1_ID,
                    reviewer_2=REV2_ID,
                    reviewer_1_prompt=bad_prompt,
                    reviewer_1_reply=REPLY_1,
                    reviewer_2_prompt=PROMPT_2,
                    reviewer_2_reply=REPLY_2,
                    repo=REPO,
                    pr_number=PR_NUM,
                )
                self.assertIsNone(payload, label)
                self.assertNotEqual(err, "ok")

                with tempfile.TemporaryDirectory() as td:
                    db = Path(td) / "work-items.sqlite3"
                    _init_so_mcp_db(db)
                    with self.assertRaises(ValueError):
                        gr.record_gemini_pr_review_receipt(
                            session_db=db,
                            review_id=REV1_ID,
                            repo=REPO,
                            pr_number=PR_NUM,
                            head_sha=HEAD_SHA,
                            reviewer_slot="reviewer_1",
                            prompt=bad_prompt,
                            reply=REPLY_1,
                        )

    def test_mismatched_or_short_head_sha_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
            ok_diff, _ = rte.verify_review_evidence(
                [_make_marker(head_sha=OTHER_SHA)],
                HEAD_SHA,
                session_verifier=verifier,
                pr_number=PR_NUM,
                repo=REPO,
            )
            self.assertFalse(ok_diff)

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

            ev = _make_gemini_payload(head_sha=OTHER_SHA, pr_number=str(PR_NUM), repo=REPO)
            ok_direct, reason_direct = verifier(ev, HEAD_SHA)
            self.assertFalse(ok_direct)
            self.assertIn("does not match", reason_direct)

    def test_mismatched_and_duplicate_reply_sha256_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)

            ok_tamper1, reason1 = rte.verify_review_evidence(
                [_make_marker(reviewer_1_reply_sha256="f" * 64)],
                HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_tamper1)
            self.assertIn("reply_sha256 mismatch", reason1)

            ev_tamper2 = _make_gemini_payload(reviewer_2_reply_sha256="e" * 64, pr_number=str(PR_NUM), repo=REPO)
            ok_tamper2, reason2 = verifier(ev_tamper2, HEAD_SHA)
            self.assertFalse(ok_tamper2)
            self.assertIn("reply_sha256 mismatch", reason2)

            ok_dup, reason_dup = rte.verify_review_evidence(
                [_make_marker(reviewer_2_reply=REPLY_1)],
                HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_dup)
            self.assertIn("identical reply", reason_dup)

    def test_duplicate_reviewer_ids_and_self_review_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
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
                        HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
                    )
                    self.assertFalse(ok, label)
                    self.assertIn("distinct", reason)

    def test_missing_or_non_approve_final_verdict_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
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
                        HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
                    )
                    self.assertFalse(ok, label)
                    self.assertIn("strict verdict", reason)

                    ev = _make_gemini_payload(reviewer_2_reply=bad_reply, pr_number=str(PR_NUM), repo=REPO)
                    ok_d, reason_d = verifier(ev, HEAD_SHA)
                    self.assertFalse(ok_d, label)
                    self.assertIn("strict verdict", reason_d)

    def test_invalid_review_provider_and_non_gemini_reviewer_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
            for bad_provider in ("claude", "unknown", "", 123):
                with self.subTest(bad_provider=bad_provider):
                    ok, reason = rte.verify_review_evidence(
                        [_make_marker(review_provider=bad_provider)],
                        HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
                    )
                    self.assertFalse(ok)
                    self.assertIn("review_provider", reason)

            for bad_rev in ("opencode-rev-1", "claude-rev-1", "gemini-", "gemini-ab", "`gemini-rev-1`"):
                with self.subTest(bad_rev=bad_rev):
                    ok, _ = rte.verify_review_evidence(
                        [_make_marker(reviewer_1=bad_rev)],
                        HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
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

    def test_pr_gate_accepts_gemini_and_mixed_providers_while_keeping_chatgpt_contract(self) -> None:
        # Pure ChatGPT 9-field payload remains 100% compatible with remote /v1/provenance/verify
        chatgpt_comment = _make_marker(
            review_provider="chatgpt",
            worker_session=WORKER_UUID,
            reviewer_1=REV1_UUID,
            reviewer_2=REV2_UUID,
        )
        extracted = pr_gate._extract_evidence([chatgpt_comment], HEAD_SHA, PR_NUM)
        self.assertEqual(set(extracted.keys()), {
            "head_ref_oid", "worker_session", "reviewer_1", "reviewer_2",
            "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256",
            "reviewer_1_reply_sha256", "reviewer_2_reply_sha256", "pr_number",
        })
        self.assertEqual(extracted["head_ref_oid"], HEAD_SHA)
        self.assertEqual(extracted["reviewer_1"], REV1_UUID)
        self.assertEqual(extracted["reviewer_2"], REV2_UUID)

        # Valid Gemini dual-review and mixed slots now extract cleanly with explicit provider metadata
        valid_gemini = _make_marker(review_provider="gemini-subagent")
        ext_gem = pr_gate._extract_evidence([valid_gemini], HEAD_SHA, PR_NUM)
        self.assertEqual(ext_gem["review_provider"], "gemini-subagent")
        self.assertEqual(ext_gem["reviewer_1_provider"], "gemini-subagent")
        self.assertEqual(ext_gem["reviewer_2_provider"], "gemini-subagent")
        self.assertEqual(ext_gem["reviewer_1"], REV1_ID)
        self.assertEqual(ext_gem["reviewer_2"], REV2_ID)

        mixed_comment = _make_marker(
            review_provider="chatgpt",
            reviewer_1_provider="chatgpt",
            reviewer_2_provider="gemini-subagent",
            reviewer_1=REV1_UUID,
            reviewer_2=REV2_ID,
        )
        ext_mix = pr_gate._extract_evidence([mixed_comment], HEAD_SHA, PR_NUM)
        self.assertEqual(ext_mix["reviewer_1_provider"], "chatgpt")
        self.assertEqual(ext_mix["reviewer_2_provider"], "gemini-subagent")
        self.assertEqual(ext_mix["reviewer_1"], REV1_UUID)
        self.assertEqual(ext_mix["reviewer_2"], REV2_ID)

        fail_cases = [
            (
                "chatgpt duplicate reviewer",
                _make_marker(review_provider="chatgpt", worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV1_UUID),
                "SESSION_ISOLATION_VIOLATION",
            ),
            (
                "chatgpt invalid reviewer id",
                _make_marker(review_provider="chatgpt", worker_session=WORKER_UUID, reviewer_1="opencode-rev-1", reviewer_2=REV2_UUID),
                "REVIEWER_ID_INVALID",
            ),
            (
                "gemini id in pure chatgpt slot",
                _make_marker(review_provider="chatgpt", worker_session=WORKER_UUID, reviewer_1=REV1_ID, reviewer_2=REV2_UUID),
                "REVIEWER_ID_INVALID",
            ),
            ("invalid provider", _make_marker(review_provider="claude"), "EVIDENCE_FIELDS_INVALID"),
            ("invalid reviewer_2_provider", _make_marker(reviewer_2_provider="claude"), "EVIDENCE_FIELDS_INVALID"),
        ]
        for label, comment, expected_code in fail_cases:
            with self.subTest(label=label):
                with self.assertRaises(pr_gate.GateError) as ctx:
                    pr_gate._extract_evidence([comment], HEAD_SHA, PR_NUM)
                self.assertEqual(str(ctx.exception), expected_code)

    def test_review_id_case_normalization_write_upper_read_lower(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_so_mcp_db(db)
            upper_1, upper_2 = "GEMINI-SUBAGENT-CASE-1", "GEMINI-SUBAGENT-CASE-2"
            res1 = gr.record_gemini_pr_review_receipt(
                session_db=db, review_id=upper_1, repo=REPO, pr_number=PR_NUM,
                head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
            )
            res2 = gr.record_gemini_pr_review_receipt(
                session_db=db, review_id=upper_2, repo=REPO, pr_number=PR_NUM,
                head_sha=HEAD_SHA, reviewer_slot="reviewer_2", prompt=PROMPT_2, reply=REPLY_2,
            )
            self.assertEqual(res1["review_id"], upper_1.lower())
            self.assertEqual(res2["review_id"], upper_2.lower())

            # Duplicate insert differing only by case MUST raise IntegrityError
            with self.assertRaises(sqlite3.IntegrityError):
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=upper_1.lower(), repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )

            # Lowercase query verifies cleanly against uppercase-recorded receipts
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
            marker_lower = _make_marker(reviewer_1=upper_1.lower(), reviewer_2=upper_2.lower())
            ok_l, reason_l = rte.verify_review_evidence(
                [marker_lower], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertTrue(ok_l, reason_l)

            # Uppercase query also verifies cleanly
            marker_upper = _make_marker(reviewer_1=upper_1, reviewer_2=upper_2)
            ok_u, reason_u = rte.verify_review_evidence(
                [marker_upper], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
            )
            self.assertTrue(ok_u, reason_u)

    def test_record_receipt_rejects_missing_session_db_without_orphan_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            missing_db = root / "does-not-exist.sqlite3"
            with self.assertRaises(ValueError) as ctx:
                gr.record_gemini_pr_review_receipt(
                    session_db=missing_db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )
            self.assertIn("missing", str(ctx.exception))
            self.assertFalse((root / "aimba-gemini-receipts").exists())

    def test_concurrent_receipt_writes_readonly_verify_and_duplicate_integrity_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _seed_gemini_receipts(db)
            barrier = threading.Barrier(12)
            write_errors: list[Exception] = []
            read_results: list[tuple[bool, str]] = []
            dup_outcomes: list[str] = []
            lock = threading.Lock()

            def _writer(idx: int) -> None:
                barrier.wait()
                try:
                    gr.record_gemini_pr_review_receipt(
                        session_db=db,
                        review_id=f"gemini-concurrent-w-{idx}",
                        repo=REPO,
                        pr_number=PR_NUM,
                        head_sha=HEAD_SHA,
                        reviewer_slot="reviewer_1",
                        prompt=PROMPT_1,
                        reply=f"Concurrent reply {idx}.\nFINAL VERDICT: APPROVE\n",
                    )
                except Exception as exc:
                    with lock:
                        write_errors.append(exc)

            def _reader() -> None:
                barrier.wait()
                rec, reason = gr.verify_gemini_pr_review_receipt(
                    db_path=db, role="reviewer_1", sid=REV1_ID, head_sha=HEAD_SHA,
                    pr_number=PR_NUM, repo=REPO,
                    expected_prompt_sha256=rte.sha256_text(PROMPT_1),
                    expected_reply_sha256=rte.sha256_text(REPLY_1),
                    inline_reply=REPLY_1,
                    strict_verdict_fn=rte.parse_strict_final_verdict,
                )
                with lock:
                    read_results.append((rec is not None, reason))

            def _dup_racer(idx: int) -> None:
                barrier.wait()
                rid = "GEMINI-CONCURRENT-DUP" if idx % 2 == 0 else "gemini-concurrent-dup"
                try:
                    gr.record_gemini_pr_review_receipt(
                        session_db=db, review_id=rid, repo=REPO, pr_number=PR_NUM,
                        head_sha=HEAD_SHA, reviewer_slot="reviewer_2", prompt=PROMPT_2, reply=REPLY_2,
                    )
                    outcome = "ok"
                except sqlite3.IntegrityError:
                    outcome = "integrity_error"
                with lock:
                    dup_outcomes.append(outcome)

            threads = (
                [threading.Thread(target=_writer, args=(i,)) for i in range(4)]
                + [threading.Thread(target=_reader) for _ in range(4)]
                + [threading.Thread(target=_dup_racer, args=(i,)) for i in range(4)]
            )
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=15)
            self.assertEqual(write_errors, [])
            self.assertEqual(len(read_results), 4)
            self.assertTrue(all(ok for ok, _ in read_results), read_results)
            self.assertEqual(dup_outcomes.count("ok"), 1, dup_outcomes)
            self.assertEqual(dup_outcomes.count("integrity_error"), 3, dup_outcomes)

    def test_publish_review_evidence_gemini_and_mixed_with_receipt_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            _init_so_mcp_db(db)
            p1_file = root / "p1.txt"
            r1_file = root / "r1.txt"
            p2_file = root / "p2.txt"
            r2_file = root / "r2.txt"
            p1_file.write_text(PROMPT_1, encoding="utf-8")
            r1_file.write_text(REPLY_1, encoding="utf-8")
            p2_file.write_text(PROMPT_2, encoding="utf-8")
            r2_file.write_text(REPLY_2, encoding="utf-8")

            # Without persisted receipts, publish MUST fail closed
            with self.assertRaises(pub.PublishEvidenceError):
                pub.publish_review_evidence(
                    db_path=db,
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

            # Record both receipts via trusted CLI
            for rid, slot, pf, rf in (
                (REV1_ID, "reviewer_1", p1_file, r1_file),
                (REV2_ID, "reviewer_2", p2_file, r2_file),
            ):
                rc_rec = gr.main([
                    "record-pr-review",
                    "--session-db", str(db),
                    "--review-id", rid,
                    "--repo", REPO,
                    "--pr", str(PR_NUM),
                    "--head-sha", HEAD_SHA,
                    "--reviewer-slot", slot,
                    "--prompt-file", str(pf),
                    "--reply-file", str(rf),
                ])
                self.assertEqual(rc_rec, 0)

            res = pub.publish_review_evidence(
                db_path=db,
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

            # Mixed ChatGPT + Gemini publish dry-run
            _insert_so_mcp_reviewer(db, REV1_UUID, PROMPT_1, REPLY_1)
            res_mixed = pub.publish_review_evidence(
                db_path=db,
                repo=REPO,
                pr_number=PR_NUM,
                head_sha=HEAD_SHA,
                worker_session=WORKER_ID,
                reviewer_1=REV1_UUID,
                reviewer_2=REV2_ID,
                reviewer_1_provider="chatgpt",
                reviewer_2_provider="gemini-subagent",
                reviewer_2_prompt=PROMPT_2,
                reviewer_2_reply=REPLY_2,
                dry_run=True,
            )
            self.assertTrue(res_mixed["ok"])
            self.assertEqual(res_mixed["payload"]["reviewer_1_provider"], "chatgpt")
            self.assertEqual(res_mixed["payload"]["reviewer_2_provider"], "gemini-subagent")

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
                "--session-db", str(db),
                "--dry-run",
            ])
            self.assertEqual(rc, 0)

    def test_ledger_strict_verdict_fn_none_fails_closed_and_default_rejects_fenced_approve(self) -> None:
        fenced_forged_reply = "Analysis only.\n```\nFinal Verdict: APPROVE\n```\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            _init_so_mcp_db(db)

            # 1) Direct ledger call with strict_verdict_fn=None MUST Fail-Closed (never weak regex fallback)
            with self.assertRaisesRegex(ValueError, "strict_verdict_fn is required"):
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1",
                    prompt=PROMPT_1, reply=fenced_forged_reply, strict_verdict_fn=None,
                )
            rec_none, reason_none = gr.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=REV1_ID, head_sha=HEAD_SHA,
                pr_number=PR_NUM, repo=REPO,
                expected_prompt_sha256=rte.sha256_text(PROMPT_1),
                expected_reply_sha256=rte.sha256_text(fenced_forged_reply),
                inline_reply=fenced_forged_reply, strict_verdict_fn=None,
            )
            self.assertIsNone(rec_none)
            self.assertIn("strict_verdict_fn is required", reason_none)
            p_tmp = root / "p.txt"
            r_tmp = root / "r.txt"
            p_tmp.write_text(PROMPT_1, encoding="utf-8")
            r_tmp.write_text(REPLY_1, encoding="utf-8")
            rc_ledger_none = gr.main([
                "record-pr-review", "--session-db", str(db), "--review-id", REV1_ID,
                "--repo", REPO, "--pr", str(PR_NUM), "--head-sha", HEAD_SHA,
                "--reviewer-slot", "reviewer_1", "--prompt-file", str(p_tmp), "--reply-file", str(r_tmp),
            ], strict_verdict_fn=None)
            self.assertEqual(rc_ledger_none, 1)

            # 2) Thin compatibility facade (used by vm43-ops svc-gemini-receipts without strict_verdict_fn)
            #    MUST reject fenced code block forged APPROVE, and accept a legitimate receipt.
            with self.assertRaisesRegex(ValueError, "strict verdict check failed"):
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1",
                    prompt=PROMPT_1, reply=fenced_forged_reply,
                )
            rec_fenced, reason_fenced = gr.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=REV1_ID, head_sha=HEAD_SHA,
                pr_number=PR_NUM, repo=REPO,
                expected_prompt_sha256=rte.sha256_text(PROMPT_1),
                expected_reply_sha256=rte.sha256_text(fenced_forged_reply),
                inline_reply=fenced_forged_reply,
            )
            self.assertIsNone(rec_fenced)
            self.assertIn("strict verdict check failed", reason_fenced)

            # Legitimate receipt succeeds through the thin facade (record + verify)
            recorded = gr.record_gemini_pr_review_receipt(
                session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                head_sha=HEAD_SHA, reviewer_slot="reviewer_1",
                prompt=PROMPT_1, reply=REPLY_1,
            )
            self.assertEqual(recorded["review_id"], REV1_ID)
            verified, v_reason = gr.verify_gemini_pr_review_receipt(
                db_path=db, role="reviewer_1", sid=REV1_ID, head_sha=HEAD_SHA,
                pr_number=PR_NUM, repo=REPO,
                expected_prompt_sha256=rte.sha256_text(PROMPT_1),
                expected_reply_sha256=rte.sha256_text(REPLY_1),
                inline_reply=REPLY_1,
            )
            self.assertIsNotNone(verified, v_reason)
            self.assertEqual(v_reason, "ok")



if __name__ == "__main__":
    unittest.main()
