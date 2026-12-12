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


def _git_run(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_11q_reply(
    owner: str,
    sha: str,
    *,
    verdict: str = "APPROVE",
    session_id: str = "NOT_AVAILABLE",
    rejected_prs: str = "none",
    summary: str = "Verified domain diff, invariants, tests, and rollback path cleanly.",
    q_count: int = 11,
) -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/mod_{owner.lower()}/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, q_count + 1)
    )
    return (
        f"{q_lines}\n\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
    )


def _write_fake_eval_script(
    root: Path,
    *,
    name: str,
    replies_by_owner: dict[str, tuple[str, str, int]],
) -> str:
    """Create a real executable Python eval_cmd reading prompt on stdin and writing stdout/stderr."""
    script_path = root / f"{name}.py"
    payload_path = root / f"{name}.json"
    payload_path.write_text(json.dumps(replies_by_owner), encoding="utf-8")
    script_path.write_text(
        "import json, re, sys\n"
        "from pathlib import Path\n"
        f"table = json.loads(Path({str(payload_path)!r}).read_text(encoding='utf-8'))\n"
        "prompt = sys.stdin.read()\n"
        "m = re.search(r'^\\s*-\\s*Role:\\s*Owner\\s+([A-Z])\\b', prompt, re.MULTILINE)\n"
        "key = m.group(1) if m else 'layer1'\n"
        "stdout_txt, stderr_txt, rc = table.get(key, ('ok', '', 0))\n"
        "sys.stdout.write(stdout_txt)\n"
        "sys.stderr.write(stderr_txt)\n"
        "raise SystemExit(int(rc))\n",
        encoding="utf-8",
    )
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script_path))}"


class PreflightReceiptReuseE2ETest(unittest.TestCase):
    """Real-git & real-SQLite tests aligning pr_preflight_cli with #182 domain-scope reuse."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.session_db = self.root / "isolated" / "work-items.sqlite3"
        self.owners_cfg, self.base_sha = self._init_real_git_repo()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_real_git_repo(self) -> tuple[dict, str]:
        _git_run(self.repo, "init", "-b", "main")
        _git_run(self.repo, "config", "user.email", "test@example.com")
        _git_run(self.repo, "config", "user.name", "Test User")
        for rel, body in (
            ("prompts/global.md", "# Global Contract v2\nFollow strict independent review.\n"),
            ("prompts/owner_a.md", "# Owner A Chief Release Owner\nReview full repo release.\n"),
            ("prompts/owner_b.md", "# Owner B Domain Model\nReview mod_b domain invariants.\n"),
            ("prompts/owner_c.md", "# Owner C Agent Integration\nReview mod_c and agent_bridge invariants.\n"),
            ("prompts/owner_k.md", "# Owner K Simplicity Gate\nReview cross-cutting complexity.\n"),
            ("crates/mod_b/lib.rs", "pub fn b() -> u32 { 1 }\n"),
            ("crates/mod_c/lib.rs", "pub fn c() -> u32 { 1 }\n"),
        ):
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        cfg = {
            "schema_version": 1,
            "global_contract_path": "prompts/global.md",
            "chief_owner": "A",
            "owners": {
                "A": {
                    "role": "Chief Release Owner",
                    "prompt_path": "prompts/owner_a.md",
                    "is_chief_owner": True,
                    "path_prefixes": ["prompts/"],
                },
                "B": {
                    "role": "Domain Model Architect",
                    "prompt_path": "prompts/owner_b.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_b/"],
                },
                "C": {
                    "role": "Agent Integration Architect",
                    "prompt_path": "prompts/owner_c.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_c/"],
                    "bilateral_path_keywords": ["agent_bridge"],
                },
                "K": {
                    "role": "Simplicity & Anti-Over-Engineering Owner",
                    "prompt_path": "prompts/owner_k.md",
                    "is_chief_owner": False,
                    "cross_cutting": True,
                    "trigger_extensions": [".py"],
                },
            },
        }
        cfg_path = self.repo / "scripts/ci/config/release-owners.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", "chore: baseline")
        return cfg, _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _commit_files(self, updates: dict[str, str], msg: str) -> str:
        for rel, content in updates.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", msg)
        return _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _receipt_rows(self) -> list[tuple]:
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if not r_db.exists():
            return []
        con = sqlite3.connect(str(r_db))
        try:
            return con.execute(
                "SELECT session_id, prompt_sha256, reply_sha256, archive_path, archive_sha256 "
                "FROM gemini_owner_receipts"
            ).fetchall()
        finally:
            con.close()

    def _persist_trusted_receipt(
        self,
        *,
        session_id: str,
        prompt: str,
        reply: str,
    ) -> Path:
        """Simulate authoritative receipt persistence by a trusted dispatcher (chatgpt_eval_dispatch / Gemini bridge)."""
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        if not self.session_db.exists():
            self.session_db.write_bytes(b"")
        r_db = rtgr.receipts_db_path_for(self.session_db)
        archives_dir = r_db.parent / rtgr.ARCHIVES_DIR_NAME
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        archive_path, arch_sha, arch_size = rtgr._write_immutable_archive(archives_dir, session_id, reply)
        con = rtgr._init_receipts_db(r_db)
        try:
            con.execute(
                """INSERT INTO gemini_owner_receipts
                   (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                    provider,model,mode,bridge_url,bridge_chat_id,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    session_id,
                    prompt,
                    prompt_sha,
                    arch_sha,
                    archive_path,
                    arch_sha,
                    arch_size,
                    "gemini",
                    "trusted-bridge",
                    "trusted",
                    "http://127.0.0.1:3391",
                    "trusted-chat",
                    rtgr._now_iso(),
                ),
            )
            con.commit()
        finally:
            con.close()
        return Path(archive_path)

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
        self.assertIn(f"Diff 范围：`{self.base_sha}..{pr_sha}`", owner_c_entry["prompt"])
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
            ctx, "C", ra_mod=ra, domain_scope_fingerprint=train_fp
        )
        train_core_sha = rtos.prompt_core_spec_sha256(train_prompt, release_sha=batch_sha)
        preflight_core_sha = rtos.prompt_core_spec_sha256(
            owner_c_entry["prompt"], release_sha=pr_sha
        )
        self.assertIsNotNone(train_core_sha)
        self.assertEqual(owner_c_entry["prompt_core_spec_sha256"], preflight_core_sha)
        self.assertEqual(preflight_core_sha, train_core_sha)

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
            train_prompt = ra.build_owner_review_prompt(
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
            hit = rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner=oid,
                expected_prompt=train_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIsNotNone(hit, f"Expected release-train reuse HIT for Owner {oid}")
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
                "incomplete_11q",
                _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid, q_count=10),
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
        # Ensure Gemini receipts DB does NOT exist
        self.assertFalse(rtgr.receipts_db_path_for(self.session_db).exists())
        reusable = preflight.check_reusable_owner_receipts(plan, session_db=self.session_db)
        self.assertTrue(reusable["owner_C"]["reusable"], reusable)
        self.assertEqual(reusable["owner_C"]["status"], "hit")
        self.assertEqual(reusable["owner_C"]["session_id"], sid_c)
        self.assertEqual(reusable["owner_C"]["verdict"], "APPROVE")

    def test_p1_empty_or_symbolic_base_sha_clears_stale_aimba_expected_main_sha(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 302 }\n"},
            "feat(mod_c): clear stale env test",
        )
        env_capture = self.root / "captured_stale_env.txt"
        script = self.root / "capture_stale_env.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text('UNSET' if 'AIMBA_EXPECTED_MAIN_SHA' not in os.environ else os.environ['AIMBA_EXPECTED_MAIN_SHA'], encoding='utf-8')\n"
            "sys.stdout.write('L1_OK\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        for bad_base in ("", "main", "HEAD", "123456"):
            plan = {
                "base_sha": bad_base,
                "head_sha": pr_sha,
                "chief_owner": "A",
                "prompts": {"layer1": {"prompt": "test prompt"}},
            }
            prev_env = os.environ.get("AIMBA_EXPECTED_MAIN_SHA")
            try:
                os.environ["AIMBA_EXPECTED_MAIN_SHA"] = "f" * 40
                preflight.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
                self.assertEqual(os.environ.get("AIMBA_EXPECTED_MAIN_SHA"), "f" * 40)
            finally:
                if prev_env is None:
                    os.environ.pop("AIMBA_EXPECTED_MAIN_SHA", None)
                else:
                    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = prev_env
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "UNSET")

    def test_p1_changed_file_mode_resolves_git_ref_and_rejects_unresolvable_symbolic_ref(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 303 }\n"},
            "feat(mod_c): changed-file ref resolution",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        # Resolvable symbolic ref in git repo -> resolved to 40-hex commit SHA
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root", str(self.repo), "--pr", "902",
                    "--base", "HEAD~1", "--head", "HEAD",
                    "--changed-file", "crates/mod_c/lib.rs",
                    "--layer", "1", "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["base_sha"], self.base_sha)
        self.assertEqual(plan["head_sha"], pr_sha)

        # Unresolvable symbolic ref -> Fail-Closed exit 2 (never propagates "main" or bogus ref)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_bad = preflight.main(
                [
                    "--repo-root", str(self.root), "--pr", "902",
                    "--base", "main", "--head", pr_sha,
                    "--changed-file", "crates/mod_c/lib.rs",
                    "--layer", "1", "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc_bad, 2)
        self.assertIn("refusing to propagate symbolic ref", err_buf.getvalue())

    def test_p2_strict_orphans_and_allow_orphan_paths_mutually_exclusive_exit_2(self) -> None:
        pr_sha = self._commit_files(
            {"unmapped-dir/conflict_flags.txt": "orphan\n"},
            "chore: mutually exclusive flags test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = preflight.main(
                [
                    "--repo-root", str(self.repo), "--pr", "903",
                    "--base", self.base_sha, "--head", pr_sha,
                    "--strict-orphans", "--allow-orphan-paths",
                    "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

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

        ra_src = (ci_dir / "release_approval.py").read_text(encoding="utf-8")
        self.assertLess(len(ra_src.splitlines()), 850)

        state_src = (ci_dir / "release_train_owner_state.py").read_text(encoding="utf-8")
        self.assertLessEqual(len(state_src.splitlines()), 400)
        for node in ast.walk(ast.parse(state_src)):
            if isinstance(node, ast.FunctionDef) and node.name == "_scan_chatgpt_jobs_canonical":
                self.assertLessEqual(_cc(node), 15, f"_scan_chatgpt_jobs_canonical CC={_cc(node)}")


    def test_p1_02_strict_orphans_ignores_deprecated_allow_orphan_paths_noop(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/strict_noop.txt": "orphan path\n"},
            "chore: add orphan path for strict_orphans noop regression test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_conflict = preflight.main(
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
        self.assertEqual(rc_conflict, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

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
                ]
            )
        self.assertEqual(rc, 1)
        plan = json.loads(buf.getvalue())
        self.assertFalse(plan["orphan_check_passed"])
        self.assertEqual(plan["orphan_paths"], ["unmapped-dir/strict_noop.txt"])
        self.assertIsNone(plan["orphan_fallback_owner"])


if __name__ == "__main__":
    unittest.main()
