"""Comprehensive unit tests for dual-format (gemini:<id> & gemini-<id>) so-mcp SQLite PR review provenance."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import publish_review_evidence as pub
import release_train_common as rtc
import release_train_evidence as rte
import release_train_receipt_ledger as gr

HEAD_SHA = "a" * 40
OTHER_SHA = "b" * 40
COMBINE_SHA = "c" * 40
REPO = "oahcom/aimba-release-train"
PR_NUM = 435

WORKER_COLON = "gemini:1111222233334444"
REV1_COLON = "gemini:abcdef1234567890"
REV1_HYPHEN = "gemini-abcdef1234567890"
REV2_COLON = "gemini:0987654321fedcba"
REV2_HYPHEN = "gemini-0987654321fedcba"
REV1_UUID = "22222222-2222-4222-8222-222222222222"

PROMPT_1 = f"Independent adversarial review for {REPO} PR #{PR_NUM} head {HEAD_SHA}."
PROMPT_2 = f"Independent security & regression audit for {REPO} PR #{PR_NUM} head {HEAD_SHA}."
REPLY_1 = "Reviewer 1 audited all invariants and tests.\nFINAL VERDICT: APPROVE\n"
REPLY_2 = "Reviewer 2 verified fail-closed provenance and fallback.\nFINAL VERDICT: APPROVE\n"
REPLY_REJECT = "Reviewer found blocking security flaw.\nFINAL VERDICT: REJECT\n"


def _init_somcp_db(db: Path) -> None:
    con = sqlite3.connect(str(db))
    con.execute(
        "CREATE TABLE IF NOT EXISTS chatgpt_jobs "
        "(conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
    )
    con.execute(
        "CREATE TABLE IF NOT EXISTS chatgpt_conversation_snapshots "
        "(conversation_id TEXT PRIMARY KEY, messages_json TEXT)"
    )
    con.commit()
    con.close()
    os.chmod(db, 0o600)


def _write_archive(db: Path, name: str, reply: str) -> Path:
    arch_dir = db.parent / "so-mcp-archives"
    arch_dir.mkdir(parents=True, exist_ok=True)
    safe = name.replace(":", "_")
    arch = arch_dir / f"reply-{safe}.md"
    arch.write_text(reply, encoding="utf-8")
    return arch


def _insert_single_turn_gemini_create(
    db: Path,
    cid: str,
    prompt: str,
    reply: str,
    *,
    receipt_durable: bool = True,
    reply_state: str = "captured",
    provider: str = "gemini",
    use_snapshot: bool = False,
) -> None:
    res: dict = {
        "provider": provider,
        "reply_state": reply_state,
        "receipt_durable": receipt_durable,
        "reply_sha256": gr.sha256_text(reply),
    }
    if not use_snapshot:
        res["archive_path"] = str(_write_archive(db, cid, reply))
    con = sqlite3.connect(str(db))
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, ?)",
        (cid, json.dumps({"provider": provider, "prompt": prompt}), json.dumps(res)),
    )
    if use_snapshot:
        con.execute(
            "INSERT OR REPLACE INTO chatgpt_conversation_snapshots VALUES (?, ?)",
            (cid, json.dumps([{"role": "assistant", "content": reply}])),
        )
    con.commit()
    con.close()


def _insert_two_step_gemini_session(
    db: Path,
    cid: str,
    prompt: str,
    reply: str,
    *,
    receipt_durable: bool = True,
    reply_state: str = "captured",
    create_provider: str = "gemini",
    send_provider: str = "gemini",
    use_snapshot: bool = False,
) -> None:
    create_args = {"provider": create_provider} if create_provider else {}
    create_res = {"provider": create_provider} if create_provider else {}
    send_res: dict = {
        "reply_state": reply_state,
        "receipt_durable": receipt_durable,
        "reply_sha256": gr.sha256_text(reply),
    }
    if send_provider:
        send_res["provider"] = send_provider
    if not use_snapshot:
        send_res["archive_path"] = str(_write_archive(db, cid, reply))
    con = sqlite3.connect(str(db))
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', ?, ?)",
        (cid, json.dumps(create_args), json.dumps(create_res)),
    )
    con.execute(
        "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
        (cid, json.dumps({"prompt": prompt}), json.dumps(send_res)),
    )
    if use_snapshot:
        con.execute(
            "INSERT OR REPLACE INTO chatgpt_conversation_snapshots VALUES (?, ?)",
            (cid, json.dumps([{"role": "assistant", "content": reply}])),
        )
    con.commit()
    con.close()


def _make_evidence(
    *,
    worker: str = WORKER_COLON,
    rev1: str = REV1_COLON,
    rev2: str = REV2_COLON,
    p1: str = PROMPT_1,
    r1: str = REPLY_1,
    p2: str = PROMPT_2,
    r2: str = REPLY_2,
    head_sha: str = HEAD_SHA,
    provider: str = "gemini",
    **extra,
) -> dict:
    ev = {
        "head_sha": head_sha,
        "review_provider": provider,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "verdict": "APPROVE_2X",
        "pr_number": str(PR_NUM),
        "repo": REPO,
        "reviewer_1_prompt_sha256": gr.sha256_text(p1),
        "reviewer_2_prompt_sha256": gr.sha256_text(p2),
        "reviewer_1_reply_sha256": gr.sha256_text(r1),
        "reviewer_2_reply_sha256": gr.sha256_text(r2),
        "reviewer_1_reply": r1,
        "reviewer_2_reply": r2,
    }
    ev.update(extra)
    return ev


class TestGeminiSoMcpDualFormatProvenance(unittest.TestCase):
    def setUp(self) -> None:
        self._key_dir = tempfile.TemporaryDirectory()
        self._hmac_key_file = Path(self._key_dir.name) / "gemini-receipt-hmac.key"
        self._hmac_key_file.write_bytes(b"unit-test-gemini-somcp-hmac-secret-key-0123456789\n")
        os.chmod(self._hmac_key_file, 0o600)
        self._env_patch = mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(self._hmac_key_file)})
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()
        self._key_dir.cleanup()

    def test_validate_session_ids_accepts_colon_and_hyphen_formats(self) -> None:
        for worker, r1, r2 in (
            (WORKER_COLON, REV1_COLON, REV2_COLON),
            ("gemini-worker-001", REV1_HYPHEN, REV2_HYPHEN),
            (WORKER_COLON, REV1_COLON, REV2_HYPHEN),
            ("GEMINI:AaBbCc123456", "GEMINI:112233445566", "gemini-778899aabbcc"),
        ):
            ok, reason, worker_is_uuid = rtc.validate_session_ids(
                worker, r1, r2, review_provider="gemini",
            )
            self.assertTrue(ok, msg=f"{(worker, r1, r2)} failed: {reason}")
            self.assertFalse(worker_is_uuid)

    def test_validate_session_ids_rejects_colon_hyphen_alias_collision(self) -> None:
        # Reviewer 1 vs Reviewer 2 alias bypass attempt
        ok_rev, reason_rev, _ = rtc.validate_session_ids(
            WORKER_COLON, REV1_COLON, REV1_HYPHEN, review_provider="gemini",
        )
        self.assertFalse(ok_rev)
        self.assertIn("distinct", reason_rev)

        # Worker vs Reviewer alias bypass attempt (including mixed case)
        ok_wk, reason_wk, _ = rtc.validate_session_ids(
            "GEMINI-abcdef1234567890", REV1_COLON, REV2_COLON, review_provider="gemini",
        )
        self.assertFalse(ok_wk)
        self.assertIn("distinct", reason_wk)

        # verify_review_evidence marker evaluation also blocks alias collision even without session_verifier
        marker = rte.render_review_evidence_marker(_make_evidence(rev1=REV1_COLON, rev2=REV1_HYPHEN))
        ok_ev, reason_ev = rte.verify_review_evidence([marker], HEAD_SHA, pr_number=PR_NUM, repo=REPO)
        self.assertFalse(ok_ev)
        self.assertIn("distinct", reason_ev)

    def test_single_turn_gemini_create_in_somcp_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_somcp_db(db)
            _insert_single_turn_gemini_create(db, REV1_COLON, PROMPT_1, REPLY_1)
            _insert_single_turn_gemini_create(db, REV2_COLON, PROMPT_2, REPLY_2, use_snapshot=True)

            ok, reason = gr.verify_review_sessions_with_providers(
                _make_evidence(), HEAD_SHA, db_path=db, repo=REPO,
            )
            self.assertTrue(ok, msg=reason)

    def test_two_step_gemini_create_plus_send_and_hyphen_to_colon_lookup_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_somcp_db(db)
            # DB stores native colon format; evidence declares hyphen format for rev1 and colon for rev2
            _insert_two_step_gemini_session(db, REV1_COLON, PROMPT_1, REPLY_1, use_snapshot=True)
            _insert_two_step_gemini_session(db, REV2_COLON, PROMPT_2, REPLY_2)

            ok, reason = gr.verify_review_sessions_with_providers(
                _make_evidence(rev1=REV1_HYPHEN, rev2=REV2_COLON),
                HEAD_SHA,
                db_path=db,
                repo=REPO,
            )
            self.assertTrue(ok, msg=reason)

    def test_fallback_to_hmac_receipts_when_absent_from_somcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_somcp_db(db)
            gr.record_gemini_pr_review_receipt(
                session_db=db, review_id=REV1_HYPHEN, repo=REPO, pr_number=PR_NUM,
                head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
            )
            gr.record_gemini_pr_review_receipt(
                session_db=db, review_id=REV2_COLON, repo=REPO, pr_number=PR_NUM,
                head_sha=HEAD_SHA, reviewer_slot="reviewer_2", prompt=PROMPT_2, reply=REPLY_2,
            )

            ok, reason = gr.verify_review_sessions_with_providers(
                _make_evidence(rev1=REV1_HYPHEN, rev2=REV2_COLON),
                HEAD_SHA,
                db_path=db,
                repo=REPO,
            )
            self.assertTrue(ok, msg=reason)

    def test_fail_closed_in_somcp_does_not_bypass_via_hmac_fallback(self) -> None:
        cases = (
            ("head_sha_mismatch", dict(db_prompt=PROMPT_1.replace(HEAD_SHA, OTHER_SHA)), {}),
            ("reject_verdict", dict(db_reply=REPLY_REJECT), dict(r1=REPLY_REJECT)),
            ("prompt_sha256_mismatch", {}, dict(reviewer_1_prompt_sha256="0" * 64)),
            ("reply_sha256_mismatch", {}, dict(reviewer_1_reply_sha256="0" * 64)),
            ("missing_receipt_durable", dict(receipt_durable=False), {}),
        )
        for name, db_kw, ev_kw in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as td:
                db = Path(td) / "work-items.sqlite3"
                _init_somcp_db(db)
                # Even if a valid HMAC receipt exists in receipts.sqlite3, a failing so-mcp row MUST fail closed!
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_COLON, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )
                _insert_two_step_gemini_session(
                    db,
                    REV1_COLON,
                    db_kw.get("db_prompt", PROMPT_1),
                    db_kw.get("db_reply", REPLY_1),
                    receipt_durable=db_kw.get("receipt_durable", True),
                )
                _insert_single_turn_gemini_create(db, REV2_COLON, PROMPT_2, REPLY_2)

                ok, reason = gr.verify_review_sessions_with_providers(
                    _make_evidence(**ev_kw), HEAD_SHA, db_path=db, repo=REPO,
                )
                self.assertFalse(ok, msg=f"{name} unexpectedly passed: {reason}")

    def test_fail_closed_rejects_non_gemini_uuid_session_under_gemini_provider(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_somcp_db(db)
            # ChatGPT UUID session (no provider='gemini') masquerading as Gemini reviewer
            _insert_two_step_gemini_session(
                db, REV1_UUID, PROMPT_1, REPLY_1, create_provider="", send_provider="",
            )
            _insert_single_turn_gemini_create(db, REV2_COLON, PROMPT_2, REPLY_2)

            ok, reason = gr.verify_review_sessions_with_providers(
                _make_evidence(rev1=REV1_UUID, rev2=REV2_COLON),
                HEAD_SHA,
                db_path=db,
                repo=REPO,
            )
            self.assertFalse(ok)
            self.assertIn("not a Gemini session", reason)

    def test_worker_session_colon_format_and_publisher_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_somcp_db(db)
            # Worker is gemini:<id> (non-UUID, no chatgpt_jobs row required); reviewers are in chatgpt_jobs
            _insert_single_turn_gemini_create(db, REV1_COLON, PROMPT_1, REPLY_1)
            _insert_two_step_gemini_session(db, REV2_COLON, PROMPT_2, REPLY_2)

            payload, body = pub.build_and_verify_evidence_comment(
                db_path=db,
                repo=REPO,
                pr_number=PR_NUM,
                head_sha=HEAD_SHA,
                worker_session=WORKER_COLON,
                reviewer_1=REV1_COLON,
                reviewer_2=REV2_COLON,
                review_provider="gemini",
                reviewer_1_prompt=PROMPT_1,
                reviewer_1_reply=REPLY_1,
                reviewer_2_prompt=PROMPT_2,
                reviewer_2_reply=REPLY_2,
            )
            self.assertEqual(payload["worker_session"], WORKER_COLON)
            self.assertEqual(payload["reviewer_1"], REV1_COLON)
            self.assertEqual(payload["reviewer_2"], REV2_COLON)
            self.assertNotIn(f"`{REV1_COLON}`", body)
            self.assertIn(REV1_COLON, body)


if __name__ == "__main__":
    unittest.main()
