"""Security regression tests for Gemini PR receipt HMAC signing, isolation, chmod fail-closed, and PR gate."""
from __future__ import annotations

import argparse
import os
import sqlite3
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train_evidence as rte
import release_train_receipt_ledger as gr
import publish_review_evidence as pub
import release_train_pr_gate as pr_gate
from test_release_train_gemini_evidence import (
    HEAD_SHA,
    PR_NUM,
    PROMPT_1,
    PROMPT_2,
    REPLY_1,
    REPLY_2,
    REPO,
    REV1_ID,
    REV1_UUID,
    REV2_ID,
    REV2_UUID,
    WORKER_ID,
    _init_so_mcp_db,
    _insert_so_mcp_reviewer,
    _make_marker,
    _seed_gemini_receipts,
)


class TestGeminiReceiptSecurityRegressions(unittest.TestCase):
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

    def test_hmac_receipt_signing_tampering_missing_key_wrong_key_and_unsigned_db_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            _init_so_mcp_db(db)
            key_ro = root / "hmac-0400.key"
            key_ro.write_bytes(b"readonly-0400-hmac-secret-key-9876543210")
            os.chmod(key_ro, 0o400)
            wrong_key = root / "wrong.key"
            wrong_key.write_bytes(b"completely-different-hmac-key-0000000000")
            os.chmod(wrong_key, 0o600)
            bad_perm_key = root / "world-readable.key"
            bad_perm_key.write_bytes(b"world-readable-hmac-key-1111111111111111")
            os.chmod(bad_perm_key, 0o644)

            # 1. Missing HMAC key fails closed on record (without creating orphan dir)
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(root / "missing.key")}):
                with self.assertRaises(ValueError) as rec_ctx:
                    gr.record_gemini_pr_review_receipt(
                        session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                        head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                    )
                self.assertIn("HMAC key", str(rec_ctx.exception))
                self.assertFalse((root / "aimba-gemini-receipts").exists())

            # 2. Insecure permissions (0644) rejected fail closed (both root and non-root branches)
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(bad_perm_key)}):
                real_fstat = os.fstat
                for fake_euid, expected_modes in ((0, "0400, 0600, or 0440"), (1000, "0400 or 0600")):
                    def _fake_fstat(fd: int, _uid: int = fake_euid) -> os.stat_result:
                        st = real_fstat(fd)
                        return os.stat_result((
                            st.st_mode, st.st_ino, st.st_dev, st.st_nlink,
                            _uid, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime,
                        ))

                    with (
                        self.subTest(euid=fake_euid),
                        mock.patch("os.geteuid", return_value=fake_euid),
                        mock.patch("os.fstat", side_effect=_fake_fstat),
                    ):
                        with self.assertRaises(ValueError) as perm_ctx:
                            gr.record_gemini_pr_review_receipt(
                                session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                                head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                            )
                        self.assertIn(f"permissions must be {expected_modes} (got 0o644)", str(perm_ctx.exception))

            # 3. Valid 0400 key signs & verifies cleanly
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(key_ro)}):
                _seed_gemini_receipts(db)
                marker = _make_marker()
                verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
                ok, reason = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertTrue(ok, reason)

            # 4. Missing HMAC key on verify fails closed even when signed DB exists
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(root / "missing.key")}):
                ok_mk, reason_mk = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertFalse(ok_mk)
                self.assertIn("HMAC key", reason_mk)

            # 5. Wrong HMAC key fails closed
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(wrong_key)}):
                ok_wk, reason_wk = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertFalse(ok_wk)
                self.assertIn("receipt_hmac verification failed", reason_wk)

            # 6. Tampered receipt content or missing/forged receipt_hmac in SQLite fails closed
            r_db = gr.receipts_db_path_for(db)
            con = sqlite3.connect(str(r_db))
            con.execute("DROP TRIGGER trg_gemini_pr_review_receipts_immutable")
            con.execute("UPDATE gemini_pr_review_receipts SET receipt_hmac='' WHERE review_id=?", (REV1_ID,))
            con.commit()
            con.close()
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(key_ro)}):
                ok_em, reason_em = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertFalse(ok_em)
                self.assertIn("missing or invalid receipt_hmac", reason_em)

            con = sqlite3.connect(str(r_db))
            con.execute("UPDATE gemini_pr_review_receipts SET receipt_hmac=? WHERE review_id=?", ("0" * 64, REV1_ID))
            con.commit()
            con.close()
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(key_ro)}):
                ok_tm, reason_tm = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertFalse(ok_tm)
                self.assertIn("receipt_hmac verification failed", reason_tm)

            # 7. Direct replacement with unsigned legacy SQLite DB (missing receipt_hmac column) fails closed
            r_db.unlink()
            ucon = sqlite3.connect(str(r_db))
            ucon.execute(
                "CREATE TABLE gemini_pr_review_receipts ("
                "review_id TEXT PRIMARY KEY, repo TEXT, pr_number INTEGER, head_sha TEXT, "
                "reviewer_slot TEXT, prompt TEXT, prompt_sha256 TEXT, reply TEXT, reply_sha256 TEXT, created_at TEXT)"
            )
            ucon.execute(
                "INSERT INTO gemini_pr_review_receipts VALUES (?,?,?,?,?,?,?,?,?,?)",
                (REV1_ID, REPO, PR_NUM, HEAD_SHA, "reviewer_1", PROMPT_1, rte.sha256_text(PROMPT_1), REPLY_1, rte.sha256_text(REPLY_1), "2026-12-12T00:00:00Z"),
            )
            ucon.commit()
            ucon.close()
            os.chmod(r_db, 0o600)
            with mock.patch.dict(os.environ, {gr.HMAC_KEY_FILE_ENV: str(key_ro)}):
                ok_un, reason_un = rte.verify_review_evidence(
                    [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
                )
                self.assertFalse(ok_un)
                self.assertIn("receipt_hmac", reason_un)

    def test_owner_receipt_cross_purpose_replay_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "work-items.sqlite3"
            _init_so_mcp_db(session_db)
            _seed_gemini_receipts(session_db, rev1="", rev2=REV2_ID)
            r_dir = root / "aimba-gemini-receipts"
            a_dir = r_dir / "archives"
            a_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(a_dir, 0o700)
            arch1 = a_dir / f"reply-{REV1_UUID}.md"
            arch1.write_text(REPLY_1, encoding="utf-8")
            os.chmod(arch1, 0o600)
            con = sqlite3.connect(str(r_dir / "receipts.sqlite3"))
            con.execute(
                "INSERT INTO gemini_owner_receipts VALUES (?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','','2026-12-12T00:00:00Z')",
                (REV1_UUID, PROMPT_1, rte.sha256_text(PROMPT_1), rte.sha256_text(REPLY_1), str(arch1), rte.sha256_text(REPLY_1), len(REPLY_1.encode("utf-8"))),
            )
            con.commit()
            con.close()
            verifier = rte.make_sqlite_session_verifier(session_db, repo=REPO)
            marker = _make_marker(review_provider="gemini", reviewer_1=REV1_UUID, reviewer_2=REV2_ID)
            ok, reason = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO
            )
            self.assertFalse(ok)
            self.assertIn("not found in trusted gemini receipts DB", reason)

    def test_init_receipts_db_chmod_failure_aborts_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_so_mcp_db(db)
            r_db = gr.receipts_db_path_for(db)
            r_db.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(r_db.parent, 0o700)
            r_db.write_bytes(b"")
            os.chmod(r_db, 0o644)
            real_chmod = os.chmod

            def _fail_db_chmod(path, mode):
                if Path(path) == r_db:
                    raise PermissionError("simulated chmod failure on receipts DB")
                return real_chmod(path, mode)

            with mock.patch("release_train_receipt_ledger.os.chmod", side_effect=_fail_db_chmod):
                with self.assertRaises(PermissionError):
                    gr._init_receipts_db(r_db)
            self.assertNotIn((str(r_db.resolve()), r_db.lstat().st_ino), gr._INITIALIZED_RECEIPTS_DBS)

    def test_new_receipts_db_created_0600_without_redundant_chmod_and_rejects_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            _init_so_mcp_db(db)
            r_db = gr.receipts_db_path_for(db)

            # 1. Symlink directory rejected Fail-Closed before DB creation
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            r_db.parent.symlink_to(outside)
            with self.assertRaises(ValueError) as sym_dir_ctx:
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )
            self.assertIn("symlink", str(sym_dir_ctx.exception))
            r_db.parent.unlink()

            # 2. Symlink DB rejected Fail-Closed before opening
            r_db.parent.mkdir(mode=0o700)
            os.chmod(r_db.parent, 0o700)
            target_file = outside / "fake.sqlite3"
            target_file.write_bytes(b"")
            os.chmod(target_file, 0o600)
            r_db.symlink_to(target_file)
            with self.assertRaises(ValueError) as sym_db_ctx:
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )
            self.assertIn("symlink", str(sym_db_ctx.exception))
            r_db.unlink()

            # 3. Fresh DB is created via sqlite3.connect inside 0700 dir and tightened to 0600
            #    without raw os.open/os.close (POSIX fcntl lock safety) or redundant chmod on re-entry
            chmod_calls = []
            real_chmod = os.chmod
            with mock.patch("release_train_receipt_ledger.os.chmod", side_effect=lambda p, m: (chmod_calls.append((Path(p), m)), real_chmod(p, m))[1]):
                gr.record_gemini_pr_review_receipt(
                    session_db=db, review_id=REV1_ID, repo=REPO, pr_number=PR_NUM,
                    head_sha=HEAD_SHA, reviewer_slot="reviewer_1", prompt=PROMPT_1, reply=REPLY_1,
                )
            self.assertEqual(stat.S_IMODE(r_db.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(r_db.parent.lstat().st_mode), 0o700)
            self.assertLessEqual(chmod_calls.count((r_db, 0o600)), 1)
            chmod_calls.clear()
            with mock.patch("release_train_receipt_ledger.os.chmod", side_effect=lambda p, m: (chmod_calls.append((Path(p), m)), real_chmod(p, m))[1]):
                con = gr._init_receipts_db(r_db)
                con.close()
            self.assertEqual(chmod_calls, [])

    def test_pr_gate_verify_rejects_gemini_and_mixed_before_oidc_and_post(self) -> None:
        args = argparse.Namespace(
            repo=REPO, pr_number=PR_NUM, head_sha=HEAD_SHA,
            verifier_url="https://ops.example.test", oidc_audience="aimba-pr-gate",
            github_api_url="https://api.github.com", timeout=15, allow_insecure_localhost=False,
        )
        pure_gemini = _make_marker(review_provider="gemini-subagent")
        mixed = _make_marker(
            review_provider="chatgpt", reviewer_1_provider="chatgpt", reviewer_2_provider="gemini-subagent",
            reviewer_1=REV1_UUID, reviewer_2=REV2_ID,
        )
        env = {
            "GITHUB_TOKEN": "ghs_test_token",
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example.test/token",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "oidc_req_token",
        }
        for label, comment in (("pure_gemini", pure_gemini), ("mixed", mixed)):
            with self.subTest(label=label), mock.patch.dict(os.environ, env):
                with mock.patch.object(pr_gate, "_comments", return_value=[comment]), \
                     mock.patch.object(pr_gate, "_oidc_token") as mock_oidc, \
                     mock.patch.object(pr_gate, "_request") as mock_req:
                    with self.assertRaises(pr_gate.GateError) as ctx:
                        pr_gate.verify(args)
                    self.assertIn("GEMINI_REMOTE_VERIFIER_UNSUPPORTED", str(ctx.exception))
                    self.assertEqual(mock_oidc.call_count, 0)
                    self.assertEqual(mock_req.call_count, 0)

    def test_chatgpt_v2_evidence_without_reply_sha256_passes_issue_176_contract(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_so_mcp_db(db)
            _insert_so_mcp_reviewer(db, REV1_UUID, PROMPT_1, REPLY_1)
            _insert_so_mcp_reviewer(db, REV2_UUID, PROMPT_2, REPLY_2)
            payload = {
                "head_sha": HEAD_SHA,
                "worker_session": WORKER_ID,
                "reviewer_1": REV1_UUID,
                "reviewer_2": REV2_UUID,
                "verdict": "APPROVE_2X",
                "reviewer_1_prompt_sha256": rte.sha256_text(PROMPT_1),
                "reviewer_2_prompt_sha256": rte.sha256_text(PROMPT_2),
                "reviewer_1_reply": REPLY_1,
                "reviewer_2_reply": REPLY_2,
            }
            marker = rte.render_review_evidence_marker(payload)
            verifier = rte.make_sqlite_session_verifier(db, repo=REPO)
            ok, reason = rte.verify_review_evidence(
                [marker], HEAD_SHA, session_verifier=verifier, pr_number=PR_NUM, repo=REPO,
                min_schema_version=rte.EVIDENCE_SCHEMA_V2,
            )
            self.assertTrue(ok, reason)
            extracted = pr_gate._extract_evidence([marker], HEAD_SHA, PR_NUM)
            self.assertNotIn("reviewer_1_reply_sha256", extracted)
            self.assertNotIn("reviewer_2_reply_sha256", extracted)
            self.assertEqual(extracted["head_ref_oid"], HEAD_SHA)

    def test_hmac_key_loader_real_permissions_and_posix_contract_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Binary key containing leading/trailing 0x20, 0x09, and internal 0x0a must NOT be corrupted by strip()
            secret = b" \tbinary-hmac-\x0a-secret-key-0123456789\t "
            key_600 = root / "key-0600.key"
            key_600.write_bytes(secret + b"\r\n")
            os.chmod(key_600, 0o600)

            key_400 = root / "key-0400.key"
            key_400.write_bytes(secret)
            os.chmod(key_400, 0o400)

            key_440 = root / "key-0440.key"
            key_440.write_bytes(secret)
            os.chmod(key_440, 0o440)

            symlink_key = root / "symlink.key"
            symlink_key.symlink_to(key_600)

            # 1. Symlink rejected via O_NOFOLLOW (Fail-Closed)
            key, reason = gr.load_gemini_receipt_hmac_key(symlink_key)
            self.assertIsNone(key)
            self.assertIn("HMAC key unavailable", reason)

            # 2. Real current-euid 0400/0600 keys succeed and preserve 0x20/0x09/0x0a verbatim
            for key_path in (key_400, key_600):
                with self.subTest(path=key_path.name):
                    loaded, status = gr.load_gemini_receipt_hmac_key(key_path)
                    self.assertEqual(loaded, secret)
                    self.assertEqual(status, "ok")

            # 3. Real current-euid 0440 key is rejected when running as non-root
            if os.geteuid() != 0:
                loaded_440, reason_440 = gr.load_gemini_receipt_hmac_key(key_440)
                self.assertIsNone(loaded_440)
                self.assertIn("0400 or 0600", reason_440)

            # 4. Explicit POSIX permission contract boundary matrix (no fake fstat masking EACCES)
            def _mk_stat(mode: int, uid: int, gid: int) -> os.stat_result:
                return os.stat_result((stat.S_IFREG | mode, 1, 1, 1, uid, gid, 32, 0, 0, 0))

            matrix = [
                # Non-root service account (euid=1000, egid=1000)
                ("nonroot_self_0400", _mk_stat(0o400, 1000, 1000), 1000, 1000, True),
                ("nonroot_self_0600", _mk_stat(0o600, 1000, 1000), 1000, 1000, True),
                ("nonroot_self_0440_reject", _mk_stat(0o440, 1000, 1000), 1000, 1000, False),
                ("nonroot_root_shared_0440_ok", _mk_stat(0o440, 0, 1000), 1000, 1000, True),
                ("nonroot_root_0400_dead_branch_reject", _mk_stat(0o400, 0, 1000), 1000, 1000, False),
                ("nonroot_root_0600_dead_branch_reject", _mk_stat(0o600, 0, 1000), 1000, 1000, False),
                ("nonroot_root_0640_reject", _mk_stat(0o640, 0, 1000), 1000, 1000, False),
                ("nonroot_root_wrong_gid_reject", _mk_stat(0o440, 0, 9999), 1000, 1000, False),
                ("nonroot_other_uid_reject", _mk_stat(0o600, 2000, 1000), 1000, 1000, False),
                # Root account (euid=0, egid=0)
                ("root_0400_ok", _mk_stat(0o400, 0, 0), 0, 0, True),
                ("root_0600_ok", _mk_stat(0o600, 0, 0), 0, 0, True),
                ("root_0440_ok", _mk_stat(0o440, 0, 1000), 0, 0, True),
                ("root_0640_reject", _mk_stat(0o640, 0, 0), 0, 0, False),
                ("root_nonroot_uid_reject", _mk_stat(0o600, 1000, 1000), 0, 0, False),
            ]
            for label, st, euid, egid, expected_ok in matrix:
                with self.subTest(case=label):
                    ok, _msg = gr._validate_hmac_key_stat(st, key_600, euid=euid, egid=egid)
                    self.assertIs(ok, expected_ok)

            # 5. Supplementary groups contract for root-owned shared 0440 key
            supp_matrix = [
                ("supp_gid_hit_0440_ok", _mk_stat(0o440, 0, 2000), (2000, 3000), True),
                ("supp_gid_miss_0440_reject", _mk_stat(0o440, 0, 9999), (2000, 3000), False),
                ("supp_gid_hit_0640_reject", _mk_stat(0o640, 0, 2000), (2000, 3000), False),
                ("supp_gid_hit_0444_reject", _mk_stat(0o444, 0, 2000), (2000, 3000), False),
            ]
            for label, st, supp_gids, expected_ok in supp_matrix:
                with self.subTest(case=label):
                    ok, _msg = gr._validate_hmac_key_stat(
                        st, key_600, euid=1000, egid=1000, supplementary_gids=supp_gids,
                    )
                    self.assertIs(ok, expected_ok)

            # 6. load_gemini_receipt_hmac_key forwards os.getgroups() into _validate_hmac_key_stat
            with mock.patch("release_train_receipt_ledger.os.getgroups", return_value=[2000, 3000]), \
                 mock.patch.object(
                     gr, "_validate_hmac_key_stat", wraps=gr._validate_hmac_key_stat,
                 ) as spy_validate:
                loaded_supp, status_supp = gr.load_gemini_receipt_hmac_key(key_600)
                self.assertEqual(loaded_supp, secret)
                self.assertEqual(status_supp, "ok")
                self.assertEqual(
                    spy_validate.call_args.kwargs.get("supplementary_gids"), [2000, 3000],
                )

    def test_repo_slug_rejects_leading_dot_dash_and_double_dot(self) -> None:
        for bad_repo in (".evil/-repo", "-evil/repo", "evil/.repo", "evil/repo.", "a..b/c..d", "owner/a..b"):
            with self.subTest(bad_repo=bad_repo):
                self.assertIsNone(gr._validate_repo_slug(bad_repo))
                with self.assertRaises(pub.PublishEvidenceError):
                    pub.validate_repo_name(bad_repo)
        self.assertEqual(gr._validate_repo_slug("oahcom/aimba-release-train"), "oahcom/aimba-release-train")

    def test_publish_review_evidence_rejects_supersedes_commits_on_gemini_slots(self) -> None:
        sup = ("b" * 40,)
        payload, err = pub.collect_gemini_review_evidence(
            head_sha=HEAD_SHA,
            worker_session=WORKER_ID,
            reviewer_1=REV1_ID,
            reviewer_2=REV2_ID,
            reviewer_1_prompt=PROMPT_1,
            reviewer_1_reply=REPLY_1,
            reviewer_2_prompt=PROMPT_2,
            reviewer_2_reply=REPLY_2,
            repo=REPO,
            pr_number=PR_NUM,
            review_provider="gemini-subagent",
            supersedes_commits=sup,
        )
        self.assertIsNone(payload)
        self.assertIn("supersedes_commits", err)

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "work-items.sqlite3"
            _init_so_mcp_db(db)
            _insert_so_mcp_reviewer(db, REV1_UUID, PROMPT_1, REPLY_1)
            with self.assertRaises(pub.PublishEvidenceError) as mixed_ctx:
                pub.build_and_verify_evidence_comment(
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
                    supersedes_commits=sup,
                )
            self.assertIn("supersedes_commits", str(mixed_ctx.exception))

    def test_hmac_key_loader_rejects_fifo_nonblocking_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo_path = Path(td) / "hmac.fifo"
            os.mkfifo(fifo_path, 0o600)
            os.chmod(fifo_path, 0o600)
            key, reason = gr.load_gemini_receipt_hmac_key(fifo_path)
            self.assertIsNone(key)
            self.assertIn("regular file", reason)

    def test_hmac_key_loader_rejects_directory_path_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dir_path = Path(td) / "hmac-dir"
            dir_path.mkdir(mode=0o700)
            key, reason = gr.load_gemini_receipt_hmac_key(dir_path)
            self.assertIsNone(key)
            self.assertIn("regular file", reason)

    def test_hmac_key_loader_rejects_oversized_key_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            oversized = root / "oversized.key"
            oversized.write_bytes(b"k" * (gr._MAX_HMAC_KEY_FILE_BYTES + 1))
            os.chmod(oversized, 0o600)

            # 1. Rejected before read via st_size check
            key, reason = gr.load_gemini_receipt_hmac_key(oversized)
            self.assertIsNone(key)
            self.assertIn("exceeds maximum size", reason)

            # 2. Rejected by bounded read loop even if fstat reports a smaller st_size
            real_fstat = os.fstat

            def _fstat_small_size(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid,
                        st.st_gid,
                        128,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )

            with mock.patch("release_train_receipt_ledger.os.fstat", side_effect=_fstat_small_size):
                key_stream, reason_stream = gr.load_gemini_receipt_hmac_key(oversized)
            self.assertIsNone(key_stream)
            self.assertIn("exceeds maximum size", reason_stream)

    def test_p0_2_pr_body_sha256_and_supersedes_prompt_binding_adversarial(self) -> None:
        """#427 P0-2: real SQLite + Gemini adversarial checks for pr_body_sha256 and supersedes_commits."""
        body_sha = "a" * 64
        sup_sha = "b" * 40
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. ChatGPT SQLite: unbound verified_pr_body_sha256 rejected
            db1 = root / "db1.sqlite3"
            _init_so_mcp_db(db1)
            _insert_so_mcp_reviewer(db1, REV1_UUID, PROMPT_1, REPLY_1)
            _insert_so_mcp_reviewer(db1, REV2_UUID, PROMPT_2, REPLY_2)
            c1 = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=PROMPT_1, _prompt_2=PROMPT_2,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha,
            )
            ok, reason = rte.verify_review_evidence(
                [c1], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db1, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok)
            self.assertIn("pr_body_sha256", reason)

            # 2. Single-side reviewer binding rejected (only reviewer_1 bound)
            p1_bound = f"{PROMPT_1}\nPR body sha256: {body_sha}"
            p2_bound = f"{PROMPT_2}\nPR body sha256: {body_sha}"
            db2 = root / "db2.sqlite3"
            _init_so_mcp_db(db2)
            _insert_so_mcp_reviewer(db2, REV1_UUID, p1_bound, REPLY_1)
            _insert_so_mcp_reviewer(db2, REV2_UUID, PROMPT_2, REPLY_2)
            c2 = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=p1_bound, _prompt_2=PROMPT_2,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha,
            )
            ok, reason = rte.verify_review_evidence(
                [c2], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db2, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok)
            self.assertIn("reviewer_2", reason)

            # 3. Adjacent hex concatenation rejected
            p1_adj = f"{PROMPT_1}\ndigest=0{body_sha}f"
            p2_adj = f"{PROMPT_2}\ndigest=0{body_sha}f"
            db3 = root / "db3.sqlite3"
            _init_so_mcp_db(db3)
            _insert_so_mcp_reviewer(db3, REV1_UUID, p1_adj, REPLY_1)
            _insert_so_mcp_reviewer(db3, REV2_UUID, p2_adj, REPLY_2)
            c3 = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=p1_adj, _prompt_2=p2_adj,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha,
            )
            ok, reason = rte.verify_review_evidence(
                [c3], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db3, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok)
            self.assertIn("pr_body_sha256", reason)

            # 4. Unbound supersedes_commits rejected on SQLite and Gemini HMAC
            db4 = root / "db4.sqlite3"
            _init_so_mcp_db(db4)
            _insert_so_mcp_reviewer(db4, REV1_UUID, p1_bound, REPLY_1)
            _insert_so_mcp_reviewer(db4, REV2_UUID, p2_bound, REPLY_2)
            c4 = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=p1_bound, _prompt_2=p2_bound,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha, supersedes_commits=[sup_sha],
            )
            ok, reason = rte.verify_review_evidence(
                [c4], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db4, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok)
            self.assertIn("supersedes_commit", reason)

            # 5. Dual-side binding passes on both ChatGPT SQLite and Gemini HMAC
            p1_full = f"{p1_bound}\nSupersedes: {sup_sha}"
            p2_full = f"{p2_bound}\nSupersedes: {sup_sha}"
            db5 = root / "db5.sqlite3"
            _init_so_mcp_db(db5)
            _insert_so_mcp_reviewer(db5, REV1_UUID, p1_full, REPLY_1)
            _insert_so_mcp_reviewer(db5, REV2_UUID, p2_full, REPLY_2)
            c5 = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=p1_full, _prompt_2=p2_full,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha, supersedes_commits=[sup_sha],
            )
            out_verified: dict = {}
            ok, reason = rte.verify_review_evidence(
                [c5], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db5, repo=REPO),
                pr_number=PR_NUM, repo=REPO, verified_marker_out=out_verified,
            )
            self.assertTrue(ok, reason)
            self.assertEqual(out_verified.get("verified_pr_body_sha256"), body_sha)

            # When session_verifier is None, unverified session-bound fields are stripped from verified_marker_out
            out_unverified: dict = {}
            ok_nv, _ = rte.verify_review_evidence(
                [c5], HEAD_SHA, session_verifier=None, pr_number=PR_NUM, repo=REPO,
                verified_marker_out=out_unverified,
            )
            self.assertTrue(ok_nv)
            for k in ("supersedes_commits", "combine_with_commits", "verified_pr_body_sha256", "pr_body_sha256"):
                self.assertNotIn(k, out_unverified)

            # Conflicting verified_pr_body_sha256 vs pr_body_sha256 fails closed
            c_conflict = _make_marker(
                reviewer_1=REV1_UUID, reviewer_2=REV2_UUID, _prompt_1=p1_full, _prompt_2=p2_full,
                review_provider="chatgpt", verified_pr_body_sha256=body_sha, pr_body_sha256="c" * 64,
            )
            ok_cf, reason_cf = rte.verify_review_evidence([c_conflict], HEAD_SHA, session_verifier=None)
            self.assertFalse(ok_cf)
            self.assertIn("conflicting", reason_cf)

            # Gemini HMAC channel: unbound fails, dual-bound passes
            (root / "g_bad").mkdir()
            db_g_bad = root / "g_bad" / "work-items.sqlite3"
            _init_so_mcp_db(db_g_bad)
            _seed_gemini_receipts(db_g_bad, p1=p1_bound, p2=PROMPT_2)
            cg_bad = _make_marker(
                reviewer_1=REV1_ID, reviewer_2=REV2_ID, _prompt_1=p1_bound, _prompt_2=PROMPT_2,
                review_provider="gemini", verified_pr_body_sha256=body_sha,
            )
            ok_gb, reason_gb = rte.verify_review_evidence(
                [cg_bad], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db_g_bad, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertFalse(ok_gb)
            self.assertIn("pr_body_sha256", reason_gb)

            (root / "g_ok").mkdir()
            db_g_ok = root / "g_ok" / "work-items.sqlite3"
            _init_so_mcp_db(db_g_ok)
            _seed_gemini_receipts(db_g_ok, p1=p1_full, p2=p2_full)
            cg_ok = _make_marker(
                reviewer_1=REV1_ID, reviewer_2=REV2_ID, _prompt_1=p1_full, _prompt_2=p2_full,
                review_provider="gemini", verified_pr_body_sha256=body_sha, supersedes_commits=[sup_sha],
            )
            ok_go, reason_go = rte.verify_review_evidence(
                [cg_ok], HEAD_SHA, session_verifier=rte.make_sqlite_session_verifier(db_g_ok, repo=REPO),
                pr_number=PR_NUM, repo=REPO,
            )
            self.assertTrue(ok_go, reason_go)


if __name__ == "__main__":
    unittest.main()
