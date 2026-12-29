"""Tests for Owner approval HMAC anti-forgery & stage isolation."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from scripts.ci import _owner_approval_hmac as ohmac
from scripts.ci import _owner_approval_stage as stage
from scripts.ci import _pr_preflight_stamp as pstamp
from scripts.ci import _release_train_diff_fingerprint as diff_fp
from scripts.ci import chatgpt_eval_dispatch as ced
from scripts.ci import owner_gate_state as ogs
from scripts.ci import owner_verdict as ov
from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_train_receipt_ledger as ledger
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _make_11q_reply,
    _write_fake_eval_script,
    create_test_hmac_key_file,
    scoped_owner_hmac_env,
)

from scripts.ci._test_owner_approval_helpers import (
    _owner_prompt,
    _owner_reply,
    _seed_chatgpt_owner_job,
)


class TestOwnerApprovalAntiForgery(unittest.TestCase):
    def test_external_so_mcp_forgery_rejected_for_both_tags(self) -> None:
        sha = "a" * 40
        for tag, sid in (
            (stage.PR_CANDIDATE_APPROVAL_TAG, "11111111-1111-4111-8111-111111111111"),
            (stage.MAIN_PROMOTION_APPROVAL_TAG, "22222222-2222-4222-8222-222222222222"),
        ):
            with self.subTest(approval_tag=tag), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db = root / "work-items.sqlite3"
                prompt = _owner_prompt("B", sha, approval_tag=tag)
                reply = _owner_reply("B", sha, sid, approval_tag=tag)
                p_sha, r_sha = _seed_chatgpt_owner_job(db, sid=sid, prompt=prompt, reply=reply)
                parsed, err = ov.parse_owner_approval(
                    reply, expected_owner="B", expected_sha=sha, expected_session_id=sid,
                    require_expected_session_id=True, expected_approval_tag=tag,
                )
                self.assertIsNotNone(parsed, err)
                with scoped_owner_hmac_env(root) as key_path:
                    ok_att, err_att = ohmac.verify_owner_approval_attestation(
                        db, session_id=sid, approval_tag=tag, owner="B", release_sha=sha,
                        prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key_path,
                    )
                    self.assertFalse(ok_att)
                    self.assertIn("absent", err_att.lower())

                    ok_sq, _ = ledger.verify_owner_session_in_sqlite(
                        db, sid, sha, expected_owner="B", expected_approval=parsed,
                        comment_body=reply, expected_prompt_sha256=p_sha,
                    )
                    self.assertFalse(ok_sq)

                    found_sq = ledger.find_verified_owner_session_in_sqlite(
                        db, sha, expected_owner="B", expected_prompt_sha256=p_sha,
                    )
                    self.assertIsNone(found_sq)

                    reused = ogs.find_reusable_owner_approval_in_receipts(
                        db, release_sha=sha, expected_owner="B", expected_prompt=prompt,
                        owner_prompt_matcher=ledger.owner_prompt_matches,
                        expected_approval_tag=tag,
                    )
                    self.assertIsNone(reused)

    def test_tampered_hmac_wrong_key_cross_stage_replay_and_immutability(self) -> None:
        sha = "b" * 40
        sid_rel = "33333333-3333-4333-8333-333333333333"
        sid_main = "44444444-4444-4444-8444-444444444444"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            p_rel = _owner_prompt("C", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            r_rel = _owner_reply("C", sha, sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            p_rel_sha, r_rel_sha = _seed_chatgpt_owner_job(db, sid=sid_rel, prompt=p_rel, reply=r_rel)

            p_main = _owner_prompt("C", sha, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG)
            r_main = _owner_reply("C", sha, sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG)
            p_main_sha, r_main_sha = _seed_chatgpt_owner_job(db, sid=sid_main, prompt=p_main, reply=r_main)

            key_good = create_test_hmac_key_file(root, name="good.key", secret=b"good-release-train-secret-key-0001")
            key_wrong = create_test_hmac_key_file(root, name="wrong.key", secret=b"wrong-attacker-secret-key-00000002")

            att_rel = ohmac.record_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha,
                provider="chatgpt", hmac_key_file=key_good,
            )
            att_main = ohmac.record_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha,
                provider="chatgpt", hmac_key_file=key_good,
            )
            self.assertNotEqual(att_rel["receipt_hmac"], att_main["receipt_hmac"])

            # 1) Valid PR -> release attestation accepted for PR->release, rejected for release->main
            self.assertTrue(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha, hmac_key_file=key_good,
            )[0])

            # 2) Valid release -> main attestation accepted for release->main, rejected for PR->release
            self.assertTrue(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])

            # 3) Wrong HMAC key -> rejected
            ok_wk, err_wk = ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_wrong,
            )
            self.assertFalse(ok_wk)
            self.assertIn("HMAC verification failed", err_wk)

            # 4) Immutability triggers block UPDATE and DELETE on isolated owner_approval_attestations.sqlite3
            att_db = ohmac.resolve_owner_attestation_db_path(db)
            con = sqlite3.connect(str(att_db))
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("UPDATE owner_approval_attestations SET approval_tag = ? WHERE session_id = ?",
                                (stage.MAIN_PROMOTION_APPROVAL_TAG, sid_rel))
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("DELETE FROM owner_approval_attestations WHERE session_id = ?", (sid_rel,))

                # 5) Tampered receipt_hmac row (inserted directly with bad sig) -> rejected
                sid_bad = "55555555-5555-4555-8555-555555555555"
                bad_hmac = ("0" if att_main["receipt_hmac"][0] != "0" else "1") + att_main["receipt_hmac"][1:]
                con.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (sid_bad, stage.MAIN_PROMOTION_APPROVAL_TAG, "C", sha, p_main_sha, r_main_sha, "chatgpt", att_main["created_at"], bad_hmac, "", 1),
                )
                # 6) Cross-stage HMAC replay: release-domain HMAC inserted under MAIN_PROMOTION tag -> rejected
                sid_replay = "66666666-6666-4666-8666-666666666666"
                rel_hmac_for_replay = ohmac.compute_owner_approval_hmac(
                    key=b"good-release-train-secret-key-0001",
                    approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                    session_id=sid_replay, owner="C", release_sha=sha,
                    prompt_sha256=p_main_sha, reply_sha256=r_main_sha, created_at=att_main["created_at"],
                )
                con.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (sid_replay, stage.MAIN_PROMOTION_APPROVAL_TAG, "C", sha, p_main_sha, r_main_sha, "chatgpt", att_main["created_at"], rel_hmac_for_replay, "", 1),
                )
                con.commit()
            finally:
                con.close()

            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_bad, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_replay, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])

    def test_dispatch_auto_issues_stage_bound_attestation_and_fails_closed_when_required(self) -> None:
        sha = "c" * 40
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            db.write_bytes(b"")
            os.chmod(db, 0o600)
            prompt = _owner_prompt("B", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            reply = _owner_reply("B", sha, "NOT_AVAILABLE", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)

            with scoped_owner_hmac_env(root) as key_path:
                sid, _, _ = ledger.dispatch_gemini_bridge_with_receipt(
                    prompt, session_db=db,
                    env={
                        "AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391",
                        ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_path),
                    },
                    probe_fn=lambda u: {"url": u, "liveClients": 1, "idleClients": 1, "inFlight": 0},
                    send_fn=lambda u, **kw: {"ok": True, "reply": reply, "chatId": "c1", "model": "Neon", "mode": "task"},
                )
                p_sha = ledger.sha256_text(prompt)
                r_sha = ledger.sha256_text(reply)
                # Accepted for PR -> release with matching repo; rejected without repo or for release -> main
                self.assertTrue(ohmac.verify_owner_approval_attestation(
                    db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                    owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
                    hmac_key_file=key_path, repo="oahcom/AiMemoryBrainArchitecture",
                )[0])
                ok_missing_repo, err_missing_repo = ohmac.verify_owner_approval_attestation(
                    db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                    owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key_path,
                )
                self.assertFalse(ok_missing_repo)
                self.assertIn("explicit repo binding", err_missing_repo)
                self.assertFalse(ohmac.verify_owner_approval_attestation(
                    db, session_id=sid, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                    owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
                    hmac_key_file=key_path, repo="oahcom/AiMemoryBrainArchitecture",
                )[0])

            # Default require_hmac=True -> Fail-Closed RuntimeError even without AIMBA_REQUIRE_OWNER_HMAC
            with self.assertRaises(RuntimeError):
                ohmac.maybe_record_owner_approval_attestation_from_dispatch(
                    db, session_id="77777777-7777-4777-8777-777777777777",
                    prompt=prompt, reply=reply, provider="chatgpt",
                    env={
                        ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(root / "nonexistent.key"),
                    },
                )

    def test_dedicated_owner_hmac_key_env_mode_enforcement_and_no_gemini_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) Never falls back to AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE
            gemini_key = create_test_hmac_key_file(root, name="gemini.key")
            k_none, err_none = ohmac.load_owner_approval_hmac_key(
                env={
                    ledger.HMAC_KEY_FILE_ENV: str(gemini_key),
                    ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(root / "missing-owner.key"),
                },
            )
            self.assertIsNone(k_none)
            self.assertIn("owner approval HMAC key unavailable", err_none)

            # 2) Accepts 0400 and 0600 regular files
            key_600 = create_test_hmac_key_file(root, name="owner_600.key")
            loaded_600, msg_600 = ohmac.load_owner_approval_hmac_key(
                env={ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_600)},
            )
            self.assertIsNotNone(loaded_600, msg_600)

            key_400 = create_test_hmac_key_file(root, name="owner_400.key")
            os.chmod(key_400, 0o400)
            loaded_400, msg_400 = ohmac.load_owner_approval_hmac_key(key_400)
            self.assertIsNotNone(loaded_400, msg_400)

            # 3) Rejects 0440 and 0644 (group/other permission bits forbidden)
            for bad_mode, fname in ((0o440, "owner_440.key"), (0o644, "owner_644.key")):
                bad_key = create_test_hmac_key_file(root, name=fname)
                os.chmod(bad_key, bad_mode)
                k_bad, err_bad = ohmac.load_owner_approval_hmac_key(bad_key)
                self.assertIsNone(k_bad, f"mode {oct(bad_mode)} must be rejected")
                self.assertIn("group/other permissions", err_bad)

            # 4) Rejects symlink
            sym_key = root / "symlink.key"
            sym_key.symlink_to(key_600)
            k_sym, _ = ohmac.load_owner_approval_hmac_key(sym_key)
            self.assertIsNone(k_sym)

    def test_privilege_separated_dispatch_child_never_reads_key_and_parent_signs(self) -> None:
        sha = "e" * 40
        sid = "abababab-abab-4bab-8bab-abababababab"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            db.write_bytes(b"")
            os.chmod(db, 0o600)
            key_path = create_test_hmac_key_file(root, name="root-only-owner.key")
            prompt = _owner_prompt("B", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            reply = _owner_reply("B", sha, sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            marker = root / "child_dropped.txt"

            def fake_drop_privs() -> None:
                # Simulate unprivileged child unable to read key via env
                os.environ.pop(ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, None)
                marker.write_text("dropped", encoding="utf-8")

            def fake_dispatch(_p: str) -> tuple[str, str, str]:
                # Inside child, key env is absent so child cannot sign or read key
                self.assertNotIn(ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, os.environ)
                return sid, "gemini", reply

            with mock.patch.object(ced, "DB_PATH", db):
                rc, out_cid, out_acct, out_reply = ced._run_privilege_separated_dispatch(
                    prompt,
                    env={ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_path)},
                    dispatch_fn=fake_dispatch,
                    drop_privs_fn=fake_drop_privs,
                )
            self.assertEqual(rc, 0)
            self.assertEqual((out_cid, out_acct, out_reply), (sid, "gemini", reply))
            self.assertEqual(marker.read_text(encoding="utf-8"), "dropped")
            # Parent signed the v2 repo-bound attestation using the dedicated key
            ok, err = ohmac.verify_owner_approval_attestation(
                db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="B", release_sha=sha,
                prompt_sha256=ledger.sha256_text(prompt),
                reply_sha256=ledger.sha256_text(reply),
                hmac_key_file=key_path,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertTrue(ok, err)

    def test_stage_anchor_precedence_uses_highest_rfind_offset(self) -> None:
        # Earlier Chinese heading mentions PR tag, later English Mandatory Output Contract declares MAIN tag
        prompt = (
            "## 输出格式\n"
            "历史参考: AIMBA_RELEASE_APPROVAL:\n\n"
            "## Mandatory Output Contract\n"
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: A\n"
        )
        self.assertEqual(
            stage.infer_approval_tag_from_prompt(prompt),
            stage.MAIN_PROMOTION_APPROVAL_TAG,
        )


    def test_non_root_permission_error_on_hmac_key_hints_root_wrapper(self) -> None:
        key_path = Path(ohmac.DEFAULT_OWNER_APPROVAL_HMAC_KEY_FILE)
        with mock.patch.object(os, "geteuid", return_value=1000), mock.patch.object(
            os, "open", side_effect=PermissionError(13, "Permission denied", str(key_path))
        ):
            key, err = ohmac.load_owner_approval_hmac_key(key_path)
        self.assertIsNone(key)
        self.assertIn("root-only", err)
        self.assertIn("ubuntu", err)
        self.assertIn("/usr/local/sbin/aimba-pr-preflight-stamp", err)

    def test_non_root_uid_mismatch_on_hmac_key_hints_root_wrapper(self) -> None:
        key_path = Path(ohmac.DEFAULT_OWNER_APPROVAL_HMAC_KEY_FILE)
        fake_stat = types.SimpleNamespace(st_mode=0o100400, st_uid=0, st_size=64)
        ok, err = ohmac._validate_owner_hmac_key_stat(fake_stat, key_path, euid=1000)
        self.assertFalse(ok)
        self.assertIn("owner uid 0 untrusted (expected 1000)", err)
        self.assertIn("root-only", err)
        self.assertIn("ubuntu", err)
        self.assertIn("/usr/local/sbin/aimba-pr-preflight-stamp", err)


if __name__ == "__main__":
    unittest.main()
