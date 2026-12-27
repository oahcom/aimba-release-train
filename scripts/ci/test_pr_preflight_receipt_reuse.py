"""Core unit & real-git E2E tests for opt-in pr_preflight_cli receipt reuse (#182)."""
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


class PreflightReceiptReuseE2ETest(PreflightReceiptReuseTestBase):
    """Real-git & real-SQLite core tests aligning pr_preflight_cli with #182 domain-scope reuse."""

    def test_preflight_prompt_core_spec_sha256_byte_for_byte_matches_release_train(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat(mod_c): update c",
        )
        batch_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n"},
            "feat(mod_b): unrelated pr in train batch",
        )
        # Mutate working-tree baseline prompt WITHOUT committing; trusted_ref=base_sha must ignore it!
        (self.repo / "prompts/owner_c.md").write_text("# DIRTY WORKING TREE EDIT\n", encoding="utf-8")

        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=42,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        owner_c_entry = plan["prompts"]["owner_C"]
        self.assertTrue(owner_c_entry["domain_scoped"])
        self.assertEqual(owner_c_entry["trusted_ref"], self.base_sha)
        self.assertIn(f"精确 Diff 范围（`base..head`）：`{self.base_sha}..{pr_sha}`", owner_c_entry["prompt"])
        self.assertNotIn("DIRTY WORKING TREE EDIT", owner_c_entry["prompt"])

        train_fp = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=batch_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertIsNotNone(train_fp)
        self.assertEqual(owner_c_entry["domain_scope_fingerprint"], train_fp)

        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch="release-staging/split-2026-12-12-abcdef01",
            last_good_sha=batch_sha,
            round_num=1,
            owners_cfg=self.owners_cfg,
            accepted=[42, 43],
            integrated_pr_nums=[],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="",
            impacted_module_owners=["B", "C"],
            chief_owner="A",
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        train_prompt = rtogc.build_round_owner_prompt(
            ctx, "C", domain_scope_fingerprint=train_fp
        )
        train_core_sha = rtos.prompt_core_spec_sha256(train_prompt, release_sha=batch_sha)
        preflight_core_sha = rtos.prompt_core_spec_sha256(
            owner_c_entry["prompt"], release_sha=pr_sha
        )
        self.assertIsNotNone(train_core_sha)
        self.assertEqual(owner_c_entry["prompt_core_spec_sha256"], preflight_core_sha)
        # Main-promotion (AIMBA_MAIN_PROMOTION_APPROVAL) and PR-candidate (AIMBA_RELEASE_APPROVAL)
        # prompts MUST be stage-isolated with distinct core spec hashes (Fail-Closed).
        self.assertNotEqual(preflight_core_sha, train_core_sha)

    def test_preflight_read_only_validation_and_trusted_receipt_reuse_hit_and_cross_dir_miss(
        self,
    ) -> None:
        pr_sha = self._commit_files(
            {
                "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n",
                "scripts/tool.py": "print('hello')\n",
            },
            "feat(mod_c): update mod_c and python tool",
        )
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=101,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs", "scripts/tool.py"],
            layer="2",
            config=self.owners_cfg,
        )
        self.assertEqual(plan["impacted_owners"], ["C", "K"])
        self.assertEqual(plan["orphan_fallback_owner"], "A")
        self.assertIn("owner_A", plan["prompts"])
        sid_c = "11111111-2222-4333-8444-555555555555"
        sid_k = "22222222-3333-4444-8555-666666666666"
        sid_a = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c)
        reply_k = _make_11q_reply("K", pr_sha, verdict="APPROVE", session_id="NOT_AVAILABLE")
        reply_a = _make_11q_reply("A", pr_sha, verdict="APPROVE", session_id=sid_a)
        eval_cmd = _write_fake_eval_script(
            self.root,
            name="eval_ok",
            replies_by_owner={
                "C": (reply_c, f"verified_conversation_id={sid_c}\n", 0),
                "K": (reply_k, f"verified_conversation_id={sid_k}\n", 0),
                "A": (reply_a, f"verified_conversation_id={sid_a}\n", 0),
            },
        )

        # Preflight dispatch validates replies read-only and NEVER persists receipts
        dispatched = preflight.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
        for oid, expected_sid in (("C", sid_c), ("K", sid_k)):
            res = dispatched[f"owner_{oid}"]
            self.assertEqual(res["returncode"], 0)
            self.assertEqual(res["verified_conversation_id"], expected_sid)
            self.assertTrue(res["validation_ok"], res.get("validation_reason"))
            self.assertEqual(res["verdict"], "APPROVE")
            self.assertFalse(res["receipt_persisted"])
            self.assertEqual(res["receipt_status"], "read_only_not_persisted")
        res_a = dispatched["owner_A"]
        self.assertTrue(res_a["validation_ok"], res_a.get("validation_reason"))
        self.assertEqual(res_a["verdict"], "APPROVE")
        self.assertFalse(res_a["receipt_persisted"])
        self.assertEqual(res_a["receipt_status"], "skipped_chief_owner")
        self.assertFalse(self.session_db.exists())
        self.assertEqual(self._receipt_rows(), [])

        # Only trusted dispatchers persist authoritative receipts; once persisted, preflight & train reuse them
        self._persist_trusted_receipt(session_id=sid_c, prompt=plan["prompts"]["owner_C"]["prompt"], reply=reply_c)
        self._persist_trusted_receipt(session_id=sid_k, prompt=plan["prompts"]["owner_K"]["prompt"], reply=reply_k)
        self.assertEqual(len(self._receipt_rows()), 2)

        reusable = preflight.check_reusable_owner_receipts(plan, session_db=self.session_db)
        self.assertTrue(reusable["owner_C"]["reusable"])
        self.assertEqual(reusable["owner_C"]["session_id"], sid_c)
        self.assertTrue(reusable["owner_K"]["reusable"])
        self.assertEqual(reusable["owner_K"]["session_id"], sid_k)
        self.assertFalse(reusable["owner_A"]["reusable"])
        self.assertEqual(reusable["owner_A"]["status"], "skipped_chief_owner")

        # Next: release train builds a new batch SHA adding an unrelated PR touching only mod_b!
        batch_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 9 }\n"},
            "feat(mod_b): unrelated PR #102",
        )
        for oid, expected_sid in (("C", sid_c), ("K", sid_k)):
            fp = rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                oid,
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=batch_sha,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIsNotNone(fp)
            # Main-promotion prompt (pr_candidate_mode=False) MUST NOT reuse PR->release receipt!
            main_promo_prompt = ra.build_owner_review_prompt(
                self.repo,
                oid,
                self.owners_cfg,
                release_branch="release-staging/split-2026-12-12-12345678",
                release_sha=batch_sha,
                pr_numbers=(101, 102),
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", "scripts/tool.py"],
                diff_summary="",
                trusted_ref=self.base_sha,
                domain_scoped=True,
                base_sha=self.base_sha,
                slim_prompt=True,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db,
                    release_sha=batch_sha,
                    expected_owner=oid,
                    expected_prompt=main_promo_prompt,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                    base_sha=self.base_sha,
                    domain_scope_fingerprint=fp,
                    repo="oahcom/AiMemoryBrainArchitecture",
                )
            )
            # Same-stage PR-candidate lookup (pr_candidate_mode=True) still reuses the PR-stage receipt.
            pr_stage_prompt = ra.build_owner_review_prompt(
                self.repo,
                oid,
                self.owners_cfg,
                release_branch="release-staging/split-2026-12-12-12345678",
                release_sha=batch_sha,
                pr_numbers=(101, 102),
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", "scripts/tool.py"],
                diff_summary="",
                trusted_ref=self.base_sha,
                domain_scoped=True,
                base_sha=self.base_sha,
                slim_prompt=True,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
                pr_candidate_mode=True,
            )
            hit = rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner=oid,
                expected_prompt=pr_stage_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIsNotNone(hit, f"Expected same-stage PR reuse HIT for Owner {oid}")
            approval, via = hit
            self.assertEqual(approval.owner, oid)
            self.assertEqual(approval.release_sha, batch_sha)
            self.assertEqual(approval.session_id, expected_sid)
            self.assertEqual(approval.verdict, "APPROVE")
            self.assertIn(f"domain_scope_fingerprint:{fp[:12]}:from:{pr_sha[:12]}", via)

        # Cross-directory bilateral keyword file added -> Owner C fingerprint MUST change -> MISS!
        cross_sha = self._commit_files(
            {"crates/mod_b/agent_bridge_hook.rs": "pub fn hook() -> bool { true }\n"},
            "feat(mod_b): cross-dir agent_bridge hook",
        )
        fp_c_cross = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=cross_sha,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertIsNotNone(fp_c_cross)
        self.assertNotEqual(fp_c_cross, plan["prompts"]["owner_C"]["domain_scope_fingerprint"])
        train_prompt_cross = ra.build_owner_review_prompt(
            self.repo,
            "C",
            self.owners_cfg,
            release_branch="release-staging/split-2026-12-12-87654321",
            release_sha=cross_sha,
            pr_numbers=(101, 102, 103),
            changed_files=[
                "crates/mod_b/lib.rs",
                "crates/mod_b/agent_bridge_hook.rs",
                "crates/mod_c/lib.rs",
                "scripts/tool.py",
            ],
            diff_summary="",
            trusted_ref=self.base_sha,
            domain_scoped=True,
            base_sha=self.base_sha,
            slim_prompt=True,
            domain_scope_fingerprint=fp_c_cross,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=cross_sha,
                expected_owner="C",
                expected_prompt=train_prompt_cross,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c_cross,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        )

    def test_chief_owner_a_never_persists_or_reuses_receipts(self) -> None:
        pr_sha = self._commit_files(
            {"prompts/owner_b.md": "# Owner B v2\nUpdated instructions.\n"},
            "docs: touch chief owner path",
        )
        # Even if a crafted plan includes Chief Owner A, preflight MUST NOT persist a receipt for A.
        chief_prompt = ra.build_owner_review_prompt(
            self.repo,
            "A",
            self.owners_cfg,
            release_branch="release/preflight",
            release_sha=pr_sha,
            pr_numbers=(301,),
            changed_files=["prompts/owner_b.md"],
            diff_summary="",
            trusted_ref=self.base_sha,
            domain_scoped=False,
            base_sha=self.base_sha,
            slim_prompt=True,
        )
        self.assertNotIn("Domain Scope Fingerprint", chief_prompt)
        sid_a = "44444444-5555-4666-8777-888888888888"
        fake_plan = {
            "head_sha": pr_sha,
            "chief_owner": "A",
            "prompts": {
                "owner_A": {
                    "owner": "A",
                    "is_chief_owner": True,
                    "prompt": chief_prompt,
                    "domain_scope_fingerprint": None,
                }
            },
        }
        eval_cmd = _write_fake_eval_script(
            self.root,
            name="eval_chief",
            replies_by_owner={
                "A": (
                    _make_11q_reply("A", pr_sha, verdict="APPROVE", session_id=sid_a),
                    f"verified_conversation_id={sid_a}\n",
                    0,
                )
            },
        )
        res = preflight.dispatch_preflight_prompts(
            fake_plan,
            eval_cmd=eval_cmd,
        )["owner_A"]
        self.assertTrue(res["validation_ok"])
        self.assertEqual(res["verdict"], "APPROVE")
        self.assertFalse(res["receipt_persisted"])
        self.assertEqual(res["receipt_status"], "skipped_chief_owner")
        self.assertEqual(self._receipt_rows(), [])

        # Also verify release-train lookup never reuses for Chief Owner A across SHAs.
        batch_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 5 }\n"},
            "feat(mod_b): second commit",
        )
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "A", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha
            )
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner="A",
                expected_prompt=chief_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint="a" * 64,
                chief_owner="A",
            )
        )

    def test_p0_pure_chatgpt_receipt_reuse_without_gemini_db(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 301 }\n"},
            "feat(mod_c): pure chatgpt reuse without gemini db",
        )
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=901,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        sid_c = "11111111-2222-4333-8444-555555555555"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c)
        arch_dir = self.root / "chatgpt-archives"
        arch_dir.mkdir(parents=True, exist_ok=True)
        arch = arch_dir / f"{sid_c}.txt"
        arch.write_text(reply_c, encoding="utf-8")
        r_sha = hashlib.sha256(reply_c.encode("utf-8")).hexdigest()
        ts = "2026-12-12T12:00:00Z"
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute(
                "CREATE TABLE IF NOT EXISTS chatgpt_jobs ("
                "conversation_id TEXT, operation TEXT, status TEXT, "
                "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (sid_c, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({"conversation_id": sid_c}), ts, ts),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (
                    sid_c, "session.send", "succeeded",
                    json.dumps({"prompt": plan["prompts"]["owner_C"]["prompt"]}),
                    json.dumps({
                        "conversation_id": sid_c, "reply_state": "captured", "receipt_durable": True,
                        "reply_sha256": r_sha, "archive_path": str(arch), "archive_sha256": r_sha,
                    }),
                    ts, ts,
                ),
            )
            con.commit()
        finally:
            con.close()
        os.chmod(self.session_db, 0o600)
        # Ensure raw unsigned ChatGPT row without HMAC attestation is REJECTED (Fail-Closed)
        self.assertFalse(rtgr.receipts_db_path_for(self.session_db).exists())
        unattested = preflight.check_reusable_owner_receipts(plan, session_db=self.session_db)
        self.assertFalse(unattested["owner_C"]["reusable"], unattested)
        # Now attest via release-train HMAC (still zero gemini_owner_receipts rows)
        from scripts.ci._test_pr_preflight_receipt_reuse_helpers import attest_test_owner_session
        attest_test_owner_session(
            self.session_db, session_id=sid_c, prompt=plan["prompts"]["owner_C"]["prompt"],
            reply=reply_c, provider="chatgpt", hmac_key_file=self.hmac_key_file,
        )
        reusable = preflight.check_reusable_owner_receipts(plan, session_db=self.session_db)
        self.assertTrue(reusable["owner_C"]["reusable"], reusable)
        self.assertEqual(reusable["owner_C"]["status"], "hit")
        self.assertEqual(reusable["owner_C"]["session_id"], sid_c)
        self.assertEqual(reusable["owner_C"]["verdict"], "APPROVE")

    def test_structural_line_and_cc_guards_for_hardened_modules(self) -> None:
        import ast

        def _cc(node: ast.AST) -> int:
            c = 1
            for child in ast.walk(node):
                if isinstance(child, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)):
                    c += 1
                elif isinstance(child, ast.BoolOp):
                    c += len(child.values) - 1
                elif isinstance(child, ast.comprehension):
                    c += 1 + len(child.ifs)
            return c

        ci_dir = Path(__file__).resolve().parent
        drift_src = (ci_dir / "release_train_drift_gate.py").read_text(encoding="utf-8")
        self.assertLess(len(drift_src.splitlines()), 550)
        for node in ast.walk(ast.parse(drift_src)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.assertLessEqual(_cc(node), 20, f"release_train_drift_gate.py:{node.name} CC={_cc(node)}")

        state_src = (ci_dir / "owner_gate_state.py").read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(state_src)):
            if isinstance(node, ast.FunctionDef) and node.name == "_scan_chatgpt_jobs_canonical":
                self.assertLessEqual(_cc(node), 15, f"_scan_chatgpt_jobs_canonical CC={_cc(node)}")



if __name__ == "__main__":
    unittest.main()
