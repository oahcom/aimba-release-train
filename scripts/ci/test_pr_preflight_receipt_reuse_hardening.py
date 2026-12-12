"""Unit & real-git E2E tests for opt-in pr_preflight_cli receipt reuse alignment (#182)."""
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
import unittest
from pathlib import Path

import scripts.ci.pr_preflight_cli as preflight
import scripts.ci.release_approval as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_gemini_receipts as rtgr
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos


from scripts.ci.test_pr_preflight_receipt_reuse import _PreflightReceiptReuseMixin, _git_run, _make_11q_reply, _write_fake_eval_script


class PreflightReceiptReuseHardeningE2ETest(_PreflightReceiptReuseMixin, unittest.TestCase):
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

    def test_p1_01_allow_orphan_paths_requires_chief_owner_a_full_scope_non_reusable(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/mystery.txt": "orphan content\n"},
            "chore: add unmapped orphan path",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"

        # 1) Default behavior (no flags) -> safe fallback to Chief Owner A (exit 0, domain_scoped=False, no fp)
        buf_plan = io.StringIO()
        with contextlib.redirect_stdout(buf_plan):
            rc_plan = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--include-prompts",
                ]
            )
        self.assertEqual(rc_plan, 0)
        orphan_plan = json.loads(buf_plan.getvalue())
        self.assertTrue(orphan_plan["orphan_check_passed"])
        self.assertEqual(orphan_plan["orphan_paths"], ["unmapped-dir/mystery.txt"])
        self.assertEqual(orphan_plan["orphan_fallback_owner"], "A")
        self.assertIn("owner_A", orphan_plan["prompts"])
        entry_a = orphan_plan["prompts"]["owner_A"]
        self.assertTrue(entry_a["is_chief_owner"])
        self.assertTrue(entry_a["orphan_fallback"])
        self.assertFalse(entry_a["domain_scoped"])
        self.assertIsNone(entry_a["domain_scope_fingerprint"])
        self.assertIsNone(entry_a["prompt_core_spec_sha256"])
        self.assertNotIn("Domain Scope Fingerprint", entry_a["prompt"])
        self.assertIn("unmapped-dir/mystery.txt", entry_a["prompt"])

        # 2) Explicit --strict-orphans -> Fail-Closed exit 1
        buf_strict = io.StringIO()
        with contextlib.redirect_stdout(buf_strict):
            rc_strict = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--strict-orphans",
                ]
            )
        self.assertEqual(rc_strict, 1)
        strict_plan = json.loads(buf_strict.getvalue())
        self.assertFalse(strict_plan["orphan_check_passed"])
        self.assertEqual(strict_plan["orphan_paths"], ["unmapped-dir/mystery.txt"])
        self.assertIsNone(strict_plan["orphan_fallback_owner"])

        # 3) Default --dispatch with Chief Owner A REJECT -> MUST exit 1
        sid_rej = "abababab-cdcd-4efe-8123-456789abcdef"
        eval_rej = _write_fake_eval_script(
            self.root,
            name="eval_orphan_rej",
            replies_by_owner={
                "A": (
                    _make_11q_reply(
                        "A",
                        orphan_sha,
                        verdict="REJECT",
                        session_id=sid_rej,
                        rejected_prs="601",
                        summary="Unmapped orphan file introduces unreviewed risk.",
                    ),
                    f"verified_conversation_id={sid_rej}\n",
                    0,
                )
            },
        )
        buf_rej = io.StringIO()
        with contextlib.redirect_stdout(buf_rej):
            rc_rej = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_rej,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc_rej, 1)
        self.assertEqual(self._receipt_rows(), [])

        # 4) Default --dispatch with Chief Owner A APPROVE -> exit 0, NEVER persisted
        sid_ok = "cdcdcdcd-efef-4123-8456-789abcdef012"
        eval_ok = _write_fake_eval_script(
            self.root,
            name="eval_orphan_ok",
            replies_by_owner={
                "A": (
                    _make_11q_reply("A", orphan_sha, verdict="APPROVE", session_id=sid_ok),
                    f"verified_conversation_id={sid_ok}\n",
                    0,
                )
            },
        )
        buf_ok = io.StringIO()
        with contextlib.redirect_stdout(buf_ok):
            rc_ok = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_ok,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc_ok, 0)
        data_ok = json.loads(buf_ok.getvalue())
        res_a = data_ok["dispatch_results"]["owner_A"]
        self.assertTrue(res_a["validation_ok"])
        self.assertEqual(res_a["verdict"], "APPROVE")
        self.assertFalse(res_a["receipt_persisted"])
        self.assertEqual(res_a["receipt_status"], "skipped_chief_owner")
        self.assertEqual(self._receipt_rows(), [])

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
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid),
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

    def test_p2_1_dispatch_propagates_aimba_expected_main_sha_env(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 23 }\n"},
            "feat(mod_c): env propagation test",
        )
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=803,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        env_capture = self.root / "captured_env.txt"
        sid_c = "44444444-5555-4666-8777-888888888888"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c)
        script = self.root / "capture_env_eval.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text(os.environ.get('AIMBA_EXPECTED_MAIN_SHA', ''), encoding='utf-8')\n"
            f"sys.stdout.write({reply_c!r})\n"
            f"sys.stderr.write('verified_conversation_id={sid_c}\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        prev_env = os.environ.get("AIMBA_EXPECTED_MAIN_SHA")
        try:
            os.environ["AIMBA_EXPECTED_MAIN_SHA"] = "0" * 40
            dispatched = preflight.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
            self.assertEqual(os.environ.get("AIMBA_EXPECTED_MAIN_SHA"), "0" * 40)
        finally:
            if prev_env is None:
                os.environ.pop("AIMBA_EXPECTED_MAIN_SHA", None)
            else:
                os.environ["AIMBA_EXPECTED_MAIN_SHA"] = prev_env
        self.assertEqual(env_capture.read_text(encoding="utf-8"), self.base_sha)
        self.assertTrue(dispatched["owner_C"]["validation_ok"])

    def test_p2_01_layer1_allow_orphan_paths_does_not_trigger_layer2_chief_owner_a(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/layer1_only.txt": "orphan for layer 1\n"},
            "chore: orphan path for layer 1 test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        called_keys = self.root / "layer1_dispatch_keys.txt"
        script = self.root / "layer1_eval.py"
        script.write_text(
            "import re, sys\n"
            "from pathlib import Path\n"
            "prompt = sys.stdin.read()\n"
            "m = re.search(r'^\\s*-\\s*Role:\\s*Owner\\s+([A-Z])\\b', prompt, re.MULTILINE)\n"
            "key = f'owner_{m.group(1)}' if m else 'layer1'\n"
            f"with Path({str(called_keys)!r}).open('a', encoding='utf-8') as f:\n"
            "    f.write(key + '\\n')\n"
            "sys.stdout.write('L1_OK\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "804",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "1",
                    "--allow-orphan-paths",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_cmd,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertTrue(plan["orphan_check_passed"])
        self.assertEqual(plan["orphan_paths"], ["unmapped-dir/layer1_only.txt"])
        self.assertIsNone(plan["orphan_fallback_owner"])
        self.assertEqual(list(plan["prompts"].keys()), ["layer1"])
        self.assertNotIn("owner_A", plan["prompts"])
        self.assertEqual(list(plan["dispatch_results"].keys()), ["layer1"])
        self.assertEqual(called_keys.read_text(encoding="utf-8").splitlines(), ["layer1"])

        # Meanwhile default --layer both still falls back to Chief Owner A
        plan_both = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=804,
            base_sha=self.base_sha,
            head_sha=orphan_sha,
            changed_files=["unmapped-dir/layer1_only.txt"],
            layer="both",
            config=self.owners_cfg,
            strict_orphans=False,
        )
        self.assertEqual(plan_both["orphan_fallback_owner"], "A")
        self.assertIn("layer1", plan_both["prompts"])
        self.assertIn("owner_A", plan_both["prompts"])


    def test_p1_02_strict_orphans_ignores_deprecated_allow_orphan_paths_noop(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/strict_noop.txt": "orphan path\n"},
            "chore: add orphan path for strict_orphans noop regression test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "805",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--strict-orphans",
                    "--allow-orphan-paths",
                ]
            )
        self.assertEqual(rc, 1)
        plan = json.loads(buf.getvalue())
        self.assertFalse(plan["orphan_check_passed"])
        self.assertEqual(plan["orphan_paths"], ["unmapped-dir/strict_noop.txt"])
        self.assertIsNone(plan["orphan_fallback_owner"])

