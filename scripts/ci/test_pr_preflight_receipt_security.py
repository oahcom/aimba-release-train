"""Fail-closed security, forgery, and ledger integrity tests for pr_preflight_cli receipt reuse."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

import scripts.ci.pr_preflight_cli as preflight
import scripts.ci.owner_verdict as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_receipt_ledger as rtgr
import scripts.ci.pr_owner_gate as rtogc
import scripts.ci.owner_gate_state as rtos
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _git_run,
    _make_11q_reply,
    _write_fake_eval_script,
)


class PreflightReceiptSecurityE2ETest(PreflightReceiptReuseTestBase):
    """Fail-closed security tests for pr_preflight_cli receipt reuse."""

    def test_negative_poc_rejects_missing_sid_incomplete_11q_malformed_reject_and_nonzero(
        self,
    ) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 3 }\n"},
            "feat(mod_c): negative poc test",
        )
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=201,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        sid = "33333333-4444-4555-8666-777777777777"
        cases = [
            (
                "missing_session_id",
                _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id="NOT_AVAILABLE"),
                "no session id emitted\n",
                0,
                False,
                "skipped_missing_session_id",
            ),
            (
                "unattributed_reject",
                _make_11q_reply("C", pr_sha, verdict="REJECT", session_id=sid, rejected_prs="none"),
                f"verified_conversation_id={sid}\n",
                0,
                False,
                "skipped_validation_failed",
            ),
            (
                "boilerplate_summary",
                _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid, summary="LGTM"),
                f"verified_conversation_id={sid}\n",
                0,
                False,
                "skipped_validation_failed",
            ),
            (
                "wrong_sha",
                _make_11q_reply("C", "f" * 40, verdict="APPROVE", session_id=sid),
                f"verified_conversation_id={sid}\n",
                0,
                False,
                "skipped_validation_failed",
            ),
            (
                "malformed_no_block",
                "Looks fine to me without any structured block.",
                f"verified_conversation_id={sid}\n",
                0,
                False,
                "skipped_validation_failed",
            ),
            (
                "valid_reject_not_written_as_approve",
                _make_11q_reply(
                    "C",
                    pr_sha,
                    verdict="REJECT",
                    session_id=sid,
                    rejected_prs="201",
                    summary="Found real invariant regression in crates/mod_c/lib.rs.",
                ),
                f"verified_conversation_id={sid}\n",
                0,
                True,
                "skipped_non_approve",
            ),
            (
                "nonzero_exit",
                _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid),
                f"verified_conversation_id={sid}\n",
                1,
                False,
                "skipped_nonzero_exit",
            ),
        ]
        for name, stdout_txt, stderr_txt, rc, expect_valid, expect_status in cases:
            with self.subTest(case=name):
                eval_cmd = _write_fake_eval_script(
                    self.root,
                    name=f"neg_{name}",
                    replies_by_owner={"C": (stdout_txt, stderr_txt, rc)},
                )
                out = preflight.dispatch_preflight_prompts(
                    plan,
                    eval_cmd=eval_cmd,
                )["owner_C"]
                self.assertEqual(out["validation_ok"], expect_valid, out)
                self.assertFalse(out["receipt_persisted"], out)
                self.assertEqual(out["receipt_status"], expect_status, out)
        self.assertEqual(self._receipt_rows(), [])

    def test_p1_1_fake_eval_cmd_cannot_forge_or_pollute_production_gemini_owner_receipts(self) -> None:
        self.assertFalse(hasattr(preflight, "persist_preflight_owner_receipt"))
        self.assertFalse(hasattr(preflight, "_ensure_session_db_anchor"))
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 7 }\n"},
            "feat(mod_c): cli main test",
        )
        sid = "66666666-7777-4888-8999-aaaaaaaaaaaa"
        reply = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid)
        eval_cmd = _write_fake_eval_script(
            self.root,
            name="eval_cli",
            replies_by_owner={
                "C": (
                    reply,
                    f"verified_conversation_id={sid}\n",
                    0,
                )
            },
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"

        # 1) Even with a forged --eval-cmd emitting valid 11Q APPROVE + UUID, CLI MUST NOT create or write receipts DB
        buf1 = io.StringIO()
        with contextlib.redirect_stdout(buf1):
            rc1 = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "401",
                    "--base",
                    self.base_sha,
                    "--head",
                    pr_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_cmd,
                    "--session-db",
                    str(self.session_db),
                    "--include-prompts",
                ]
            )
        self.assertEqual(rc1, 0)
        data1 = json.loads(buf1.getvalue())
        self.assertTrue(data1["dispatch_results"]["owner_C"]["validation_ok"])
        self.assertEqual(data1["dispatch_results"]["owner_C"]["verdict"], "APPROVE")
        self.assertFalse(data1["dispatch_results"]["owner_C"]["receipt_persisted"])
        self.assertEqual(data1["dispatch_results"]["owner_C"]["receipt_status"], "read_only_not_persisted")
        self.assertFalse(self.session_db.exists())
        self.assertFalse(rtgr.receipts_db_path_for(self.session_db).exists())
        self.assertEqual(self._receipt_rows(), [])

        # Production release-train receipt reuse MUST NOT see any forged receipt
        prompt_c = data1["prompts"]["owner_C"]["prompt"]
        fp_c = data1["prompts"]["owner_C"]["domain_scope_fingerprint"]
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=prompt_c,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        )

        # 2) Once a trusted dispatcher writes the receipt, CLI read-only lookup reports reusable hit
        self._persist_trusted_receipt(session_id=sid, prompt=prompt_c, reply=reply)
        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "401",
                    "--base",
                    self.base_sha,
                    "--head",
                    pr_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc2, 0)
        data2 = json.loads(buf2.getvalue())
        self.assertTrue(data2["reusable_receipts"]["owner_C"]["reusable"])
        self.assertEqual(data2["reusable_receipts"]["owner_C"]["status"], "hit")
        self.assertEqual(data2["reusable_receipts"]["owner_C"]["session_id"], sid)
        self.assertEqual(len(self._receipt_rows()), 1)

    def test_p1_1_cross_repo_receipt_reuse_rejected_fail_closed(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 11 }\n"},
            "feat(mod_c): shared git object across repos",
        )
        repo_a = "oahcom/repo-alpha"
        repo_b = "oahcom/repo-beta"
        plan_a = preflight.build_preflight_plan(
            repo=repo_a,
            repo_root=self.repo,
            pr_number=501,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        plan_b = preflight.build_preflight_plan(
            repo=repo_b,
            repo_root=self.repo,
            pr_number=501,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        fp_a = plan_a["prompts"]["owner_C"]["domain_scope_fingerprint"]
        fp_b = plan_b["prompts"]["owner_C"]["domain_scope_fingerprint"]
        self.assertIsNotNone(fp_a)
        self.assertIsNotNone(fp_b)
        self.assertNotEqual(fp_a, fp_b)

        sid = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self._persist_trusted_receipt(
            session_id=sid,
            prompt=plan_a["prompts"]["owner_C"]["prompt"],
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid),
        )

        # Same repo HIT (case-insensitive normalization)
        hit_same = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=pr_sha,
            expected_owner="C",
            expected_prompt=plan_a["prompts"]["owner_C"]["prompt"],
            owner_prompt_matcher=rte._owner_prompt_matches,
            base_sha=self.base_sha,
            domain_scope_fingerprint=fp_a,
            repo="OAHCOM/Repo-Alpha.git",
        )
        self.assertIsNotNone(hit_same)

        # Different repo sharing identical git commits & diff -> MUST MISS (Fail-Closed)
        batch_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 11 }\n"},
            "feat(mod_b): unrelated change",
        )
        fp_b_batch = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=repo_b
        )
        prompt_b_batch = ra.build_owner_review_prompt(
            self.repo,
            "C",
            self.owners_cfg,
            release_branch="release-staging/split-2026-12-12-aaaaaaaa",
            release_sha=batch_sha,
            pr_numbers=(501, 502),
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="",
            trusted_ref=self.base_sha,
            domain_scoped=True,
            base_sha=self.base_sha,
            slim_prompt=True,
            domain_scope_fingerprint=fp_b_batch,
            repo=repo_b,
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner="C",
                expected_prompt=prompt_b_batch,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_b_batch,
                repo=repo_b,
            )
        )
        # Even exact-SHA lookup with mismatched repo parameter MUST fail closed
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=plan_a["prompts"]["owner_C"]["prompt"],
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_a,
                repo=repo_b,
            )
        )
        # Invalid repo identifiers fail closed everywhere
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=pr_sha, repo="../evil"
            )
        )

    def test_p1_2_tampered_prompt_text_or_prompt_sha256_mismatch_rejected_fail_closed(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 12 }\n"},
            "feat(mod_c): prompt sha256 tamper test",
        )
        repo_id = "oahcom/AiMemoryBrainArchitecture"
        plan = preflight.build_preflight_plan(
            repo=repo_id,
            repo_root=self.repo,
            pr_number=502,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        sid = "12121212-3434-4565-8787-909090909090"
        self._persist_trusted_receipt(
            session_id=sid,
            prompt=plan["prompts"]["owner_C"]["prompt"],
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid),
        )
        batch_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 12 }\n"},
            "feat(mod_b): unrelated commit for tamper check",
        )
        fp = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=repo_id
        )
        train_prompt = ra.build_owner_review_prompt(
            self.repo,
            "C",
            self.owners_cfg,
            release_branch="release-staging/split-2026-12-12-bbbbbbbb",
            release_sha=batch_sha,
            pr_numbers=(502, 503),
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="",
            trusted_ref=self.base_sha,
            domain_scoped=True,
            base_sha=self.base_sha,
            slim_prompt=True,
            domain_scope_fingerprint=fp,
            repo=repo_id,
            pr_candidate_mode=True,
        )
        # Baseline HIT before tampering
        self.assertIsNotNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner="C",
                expected_prompt=train_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo=repo_id,
            )
        )

        # Tamper prompt_text inside SQLite while leaving prompt_sha256 unchanged
        r_db = rtgr.receipts_db_path_for(self.session_db)
        con = sqlite3.connect(str(r_db))
        try:
            con.execute("DROP TRIGGER IF EXISTS trg_gemini_receipts_immutable")
            con.execute(
                "UPDATE gemini_owner_receipts SET prompt_text = prompt_text || '\n<!-- tampered -->' "
                "WHERE session_id = ?",
                (sid,),
            )
            con.commit()
        finally:
            con.close()

        # Both domain-scope reuse AND exact-SHA lookup MUST fail closed
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner="C",
                expected_prompt=train_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo=repo_id,
            )
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=plan["prompts"]["owner_C"]["prompt"],
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo=repo_id,
            )
        )

    def test_p1_3_base_and_head_option_injection_rejected_fail_closed(self) -> None:
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        pwned = self.root / "pwned_git_diff.txt"
        injected = f"--output={pwned}"

        with self.assertRaises(ValueError):
            preflight._git_changed_files(self.repo, injected, self.base_sha)
        with self.assertRaises(ValueError):
            preflight._git_changed_files(self.repo, self.base_sha, injected)
        with self.assertRaises(ValueError):
            preflight._git_diff_stat(self.repo, injected, self.base_sha)
        with self.assertRaises(ValueError):
            preflight._git_diff_stat(self.repo, self.base_sha, injected)
        self.assertFalse(pwned.exists())

        for base_arg, head_arg in ((injected, self.base_sha), (self.base_sha, injected)):
            buf_err = io.StringIO()
            with contextlib.redirect_stderr(buf_err):
                rc = preflight.main(
                    [
                        "--repo-root",
                        str(self.repo),
                        "--pr",
                        "999",
                        f"--base={base_arg}",
                        f"--head={head_arg}",
                        "--layer",
                        "2",
                        "--config",
                        str(cfg_file),
                    ]
                )
            self.assertEqual(rc, 2)
            self.assertFalse(pwned.exists())

    def test_p2_1_malformed_sqlite_corrupted_archive_and_missing_fields_fail_closed(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 13 }\n"},
            "feat(mod_c): corrupted storage fail-closed test",
        )
        repo_id = "oahcom/AiMemoryBrainArchitecture"
        plan = preflight.build_preflight_plan(
            repo=repo_id,
            repo_root=self.repo,
            pr_number=701,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        fp = plan["prompts"]["owner_C"]["domain_scope_fingerprint"]
        prompt_c = plan["prompts"]["owner_C"]["prompt"]
        sid = "efefefef-1212-4343-8565-787878787878"
        archive_file = self._persist_trusted_receipt(
            session_id=sid,
            prompt=prompt_c,
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid),
        )
        r_db = rtgr.receipts_db_path_for(self.session_db)

        def _lookup() -> object:
            return rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=prompt_c,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo=repo_id,
            )

        self.assertIsNotNone(_lookup())

        # 1) Corrupted archive bytes (archive_sha256 mismatch) -> Fail-Closed
        orig_bytes = archive_file.read_bytes()
        os.chmod(archive_file, 0o600)
        archive_file.write_bytes(orig_bytes + b"X")
        self.assertIsNone(_lookup())

        # 2) Missing archive file -> Fail-Closed
        archive_file.unlink()
        self.assertIsNone(_lookup())
        archive_file.write_bytes(orig_bytes)
        os.chmod(archive_file, 0o400)
        self.assertIsNotNone(_lookup())

        # 3) Missing required fields in SQLite row (empty prompt_sha256 / reply_sha256) -> Fail-Closed
        con = sqlite3.connect(str(r_db))
        try:
            con.execute("DROP TRIGGER IF EXISTS trg_gemini_receipts_immutable")
            con.execute("UPDATE gemini_owner_receipts SET prompt_sha256 = '' WHERE session_id = ?", (sid,))
            con.commit()
        finally:
            con.close()
        self.assertIsNone(_lookup())

        # 4) Malformed / non-SQLite receipts DB file -> Fail-Closed
        r_db.write_bytes(b"THIS IS NOT A VALID SQLITE DATABASE FILE")
        self.assertIsNone(_lookup())

    def test_p1_1_exact_sha_reuse_rejects_missing_malformed_duplicate_target_repo(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 21 }\n"},
            "feat(mod_c): exact-sha target repo fail-closed test",
        )
        repo_id = "oahcom/AiMemoryBrainArchitecture"
        norm_repo = rtdg.normalize_repo_id(repo_id)
        self.assertIsNotNone(norm_repo)

        # Build a prompt WITHOUT `- Target Repository:` header (repo=None)
        prompt_no_repo = ra.build_owner_review_prompt(
            self.repo,
            "C",
            self.owners_cfg,
            release_branch="release/preflight",
            release_sha=pr_sha,
            pr_numbers=(801,),
            changed_files=["crates/mod_c/lib.rs"],
            diff_summary="",
            trusted_ref=self.base_sha,
            domain_scoped=True,
            base_sha=self.base_sha,
            slim_prompt=True,
            repo=None,
        )
        self.assertNotIn("Target Repository:", prompt_no_repo)
        canon_no_repo = rtos.canonical_prompt_sha256(prompt_no_repo)

        # Direct _match_prompt_for_reuse exact-SHA checks when expected_repo is set:
        # 1) Missing Target Repository header -> Fail-Closed None
        self.assertIsNone(
            rtos._match_prompt_for_reuse(
                prompt_no_repo,
                oid="C",
                release_sha=pr_sha,
                canon_sha=canon_no_repo,
                owner_prompt_matcher=rte._owner_prompt_matches,
                scope_match=None,
                expected_repo=norm_repo,
            )
        )
        # 2) Malformed Target Repository header -> Fail-Closed None
        prompt_bad_repo = prompt_no_repo + "\n- Target Repository: `../evil`\n"
        self.assertIsNone(
            rtos._match_prompt_for_reuse(
                prompt_bad_repo,
                oid="C",
                release_sha=pr_sha,
                canon_sha=rtos.canonical_prompt_sha256(prompt_bad_repo),
                owner_prompt_matcher=rte._owner_prompt_matches,
                scope_match=None,
                expected_repo=norm_repo,
            )
        )
        # 3) Duplicate Target Repository headers -> Fail-Closed None
        prompt_dup_repo = (
            prompt_no_repo
            + f"\n- Target Repository: `{norm_repo}`\n- Target Repository: `{norm_repo}`\n"
        )
        self.assertIsNone(
            rtos._match_prompt_for_reuse(
                prompt_dup_repo,
                oid="C",
                release_sha=pr_sha,
                canon_sha=rtos.canonical_prompt_sha256(prompt_dup_repo),
                owner_prompt_matcher=rte._owner_prompt_matches,
                scope_match=None,
                expected_repo=norm_repo,
            )
        )
        # 4) End-to-end exact-SHA lookup in SQLite with repo set rejects receipt missing Target Repository
        sid = "33333333-4444-4555-8666-777777777777"
        self._persist_trusted_receipt(
            session_id=sid,
            prompt=prompt_no_repo,
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid, approval_tag="AIMBA_MAIN_PROMOTION_APPROVAL"),
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=prompt_no_repo,
                owner_prompt_matcher=rte._owner_prompt_matches,
                repo=repo_id,
            )
        )
        # Legacy lookup without repo still matches exact-SHA when neither side specifies Target Repository
        legacy_hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=pr_sha,
            expected_owner="C",
            expected_prompt=prompt_no_repo,
            owner_prompt_matcher=rte._owner_prompt_matches,
            repo=None,
        )
        self.assertIsNotNone(legacy_hit)

    def test_p1_2_forged_stdout_uuid_approve_never_persisted_to_canonical_ledger(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 22 }\n"},
            "feat(mod_c): forged stdout receipt resistance test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        forged_sid = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        forged_eval = _write_fake_eval_script(
            self.root,
            name="eval_forged_stdout",
            replies_by_owner={
                "C": (
                    _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=forged_sid),
                    f"verified_conversation_id={forged_sid}\n",
                    0,
                )
            },
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "802",
                    "--base",
                    self.base_sha,
                    "--head",
                    pr_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    forged_eval,
                    "--session-db",
                    str(self.session_db),
                    "--include-prompts",
                ]
            )
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        res_c = out["dispatch_results"]["owner_C"]
        self.assertTrue(res_c["validation_ok"])
        self.assertEqual(res_c["verdict"], "APPROVE")
        self.assertFalse(res_c["receipt_persisted"])
        self.assertEqual(res_c["receipt_status"], "read_only_not_persisted")
        # Canonical receipts DB must NOT have been created or populated
        self.assertFalse(rtgr.receipts_db_path_for(self.session_db).exists())
        self.assertEqual(self._receipt_rows(), [])
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=pr_sha,
                expected_owner="C",
                expected_prompt=out["prompts"]["owner_C"]["prompt"],
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=out["prompts"]["owner_C"]["domain_scope_fingerprint"],
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        )



if __name__ == "__main__":
    unittest.main()
