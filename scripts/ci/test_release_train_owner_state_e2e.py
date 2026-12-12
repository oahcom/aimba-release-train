"""Unit & Fail-Closed security tests for simplified exact-SHA Owner state reuse & Dual-DB Verdict Guard."""
from __future__ import annotations

import hashlib
import inspect
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_evidence_schema as rtes
import scripts.ci.release_train_gemini_receipts as rtgr
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate as rtog
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_selection import CandidatePR
from scripts.ci.test_release_train_owner_state import _make_reply


def _git_run(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_eq_reply(owner: str, sha: str, verdict: str = "APPROVE", session_id: str = "NOT_AVAILABLE") -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/mod_{owner.lower()}/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, 12)
    )
    return f"{q_lines}\n\n{_make_reply(owner, sha, verdict=verdict, session_id=session_id)}"



class _RealGitDomainScopeReuseMixin:
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.session_db = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "chatgpt-archives"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.session_db))
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
        )
        con.commit()
        con.close()
        os.chmod(self.session_db, 0o600)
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

    def _persist_gemini_receipt(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        r_db = rtgr.receipts_db_path_for(self.session_db)
        archives_dir = r_db.parent / rtgr.ARCHIVES_DIR_NAME
        arch_path, reply_sha, arch_size = rtgr._write_immutable_archive(archives_dir, sid, reply)
        con = rtgr._init_receipts_db(r_db)
        try:
            con.execute(
                """INSERT INTO gemini_owner_receipts
                   (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                    provider,model,mode,bridge_url,bridge_chat_id,created_at)
                   VALUES(?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','c1',?)""",
                (sid, prompt, hashlib.sha256(prompt.encode("utf-8")).hexdigest(), reply_sha, arch_path, reply_sha, arch_size, ts),
            )
            con.commit()
        finally:
            con.close()

    def _persist_chatgpt_job(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        arch = self.archive_dir / f"{sid}.txt"
        arch.write_text(reply, encoding="utf-8")
        r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (sid, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({"conversation_id": sid}), ts, ts),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (
                    sid,
                    "session.send",
                    "succeeded",
                    json.dumps({"prompt": prompt}),
                    json.dumps({
                        "conversation_id": sid,
                        "reply_state": "captured",
                        "receipt_durable": True,
                        "reply_sha256": r_sha,
                        "archive_path": str(arch),
                        "archive_sha256": r_sha,
                    }),
                    ts,
                    ts,
                ),
            )
            con.commit()
        finally:
            con.close()

    def _reset_dual_dbs(self) -> None:
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute("DELETE FROM chatgpt_jobs")
            con.commit()
        finally:
            con.close()
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if r_db.exists():
            r_db.unlink()
        rtgr._INITIALIZED_RECEIPTS_DBS.clear()

    def _run_round(self, release_sha: str, *, staging_branch: str, pr_nums: list[int], round_num: int) -> tuple[list[str], ra.ApprovalGateDecision, str, list[str]]:
        raw_changed = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "-z", f"{self.base_sha}..{release_sha}")
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--stat", f"{self.base_sha}..{release_sha}")
        impacted, chief = ra.resolve_impacted_owners(changed_files, self.owners_cfg)
        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch=staging_branch,
            last_good_sha=release_sha,
            round_num=round_num,
            owners_cfg=self.owners_cfg,
            accepted=pr_nums,
            integrated_pr_nums=[],
            changed_files=changed_files,
            diff_summary=diff_summary,
            impacted_module_owners=impacted,
            chief_owner=chief,
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
        )
        dispatched_owners: list[str] = []
        dispatched_prompts: list[str] = []
        counter = {"n": round_num * 100}

        def fake_dispatch(_argv, prompt: str, **_kw):
            counter["n"] += 1
            oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
            sid = f"{counter['n']:08d}-1111-4111-8111-111111111111"
            reply = _make_eq_reply(oid, release_sha, "APPROVE", session_id=sid)
            self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
            dispatched_owners.append(oid)
            dispatched_prompts.append(prompt)
            return reply, sid

        stderr_buf = io.StringIO()
        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(stderr_buf):
            collected = rtogc.collect_cmd_owner_approvals(
                ctx,
                chatgpt_eval_cmd="fake-eval",
                session_db=str(self.session_db),
                pr_worker_sessions=[],
                approval_diagnostics=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                owner_max_workers=1,
                owner_retry_attempts=1,
                owner_retry_delay_seconds=0.0,
                fallback_eval_cmd=None,
                sleep_fn=lambda _: None,
                ra_mod=ra,
                dispatch_stage1_fn=rtod.dispatch_stage1_module_owners,
                eval_owner_fn=rtod.eval_owner_via_cmd,
                append_diag_fn=lambda diags, d: diags.append(d) if d is not None else None,
                use_canonical_receipt_reuse=True,
            )
        decision = ra.verify_all_owner_approvals(impacted, chief, collected, expected_sha=release_sha)
        return dispatched_owners, decision, stderr_buf.getvalue(), dispatched_prompts


class RealGitDomainScopeReuseE2ETest(_RealGitDomainScopeReuseMixin, unittest.TestCase):
    def test_e2e_scenario1_and_scenario2_real_git_scope_reuse_and_cross_dir_invalidation(self) -> None:
        # Round 1: touch both mod_b and mod_c -> release_sha_1
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: update mod_b and mod_c",
        )
        # Chief Owner A MUST NEVER get a domain scope fingerprint
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(self.repo, "A", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        )
        fp_b_1 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        fp_c_1 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1)
        self.assertIsNotNone(fp_b_1)
        self.assertIsNotNone(fp_c_1)

        dispatched_1, dec_1, _log_1, _prompts_1 = self._run_round(sha1, staging_branch="release-staging/split-2026-12-12-11111111", pr_nums=[10, 11], round_num=1)
        self.assertTrue(dec_1.approved, dec_1.reason)
        self.assertEqual(dispatched_1, ["B", "C", "A"])
        sid_c_round1 = next(ap.session_id for ap in dec_1.approvals if ap.owner == "C")

        # Scenario 1: modify ONLY mod_b (untouched mod_c & no agent_bridge keyword) -> release_sha_2
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix(mod_b): bugfix")
        fp_b_2 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        fp_c_2 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        self.assertNotEqual(fp_b_1, fp_b_2)
        self.assertEqual(fp_c_1, fp_c_2)

        dispatched_2, dec_2, log_2, prompts_2 = self._run_round(sha2, staging_branch="release-staging/split-2026-12-12-22222222", pr_nums=[10, 11, 12], round_num=2)
        self.assertTrue(dec_2.approved, dec_2.reason)
        # Owner B re-reviewed, Owner C REUSED (not dispatched!), Chief Owner A re-reviewed
        self.assertEqual(dispatched_2, ["B", "A"])
        ap_c_2 = next(ap for ap in dec_2.approvals if ap.owner == "C")
        self.assertEqual(ap_c_2.session_id, sid_c_round1)
        self.assertEqual(ap_c_2.release_sha, sha2)
        self.assertIn(f"domain_scope_fingerprint={fp_c_2[:12]}", ap_c_2.summary)
        self.assertIn("reused verified Owner C APPROVE from SQLite (domain_scope_fingerprint:", log_2)
        # Chief Owner A prompt includes transparent provenance of reused Owner C approval
        self.assertIn(f"[reused domain_scope_fingerprint={fp_c_2[:12]} from {sha1[:12]}]", prompts_2[-1])

        # Scenario 2: modify cross-directory keyword-matched file (crates/mod_b/agent_bridge_hook.rs) -> release_sha_3
        sha3 = self._commit_files(
            {"crates/mod_b/agent_bridge_hook.rs": "pub fn bridge_hook() -> bool { true }\n"},
            "feat(mod_b): add cross-domain agent_bridge hook",
        )
        fp_c_3 = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha3)
        self.assertIsNotNone(fp_c_3)
        self.assertNotEqual(fp_c_2, fp_c_3)

        dispatched_3, dec_3, _log_3, _prompts_3 = self._run_round(sha3, staging_branch="release-staging/split-2026-12-12-33333333", pr_nums=[10, 11, 12, 13], round_num=3)
        self.assertTrue(dec_3.approved, dec_3.reason)
        # Owner C MUST be forced to re-review (Fail-Closed: cross-dir keyword file changed!)
        self.assertEqual(dispatched_3, ["B", "C", "A"])
        ap_c_3 = next(ap for ap in dec_3.approvals if ap.owner == "C")
        self.assertNotEqual(ap_c_3.session_id, sid_c_round1)

    def test_domain_scope_reuse_fail_closed_on_core_drift_expiry_reject_and_chief(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: round 1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: mod_b only")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-aaaa1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-bbbb2222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        sid_ok = "91111111-1111-4111-8111-111111111111"
        now_t = time.time()
        ts_ok = datetime.fromtimestamp(now_t - 60, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._persist_gemini_receipt(sid=sid_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_ok), created_at=ts_ok)

        # 1) Valid hit within TTL
        hit = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
            owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
            domain_scope_fingerprint=fp_c, now_ts=now_t,
        )
        self.assertIsNotNone(hit)

        # 2) Expired receipt (TTL exceeded) -> Fail-Closed None
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, domain_scope_max_age_seconds=10.0, now_ts=now_t,
            )
        )

        # 3) Core prompt spec drift (1-byte change in global contract) -> Fail-Closed None
        drifted_prompt = p_c_2.replace("Follow strict independent review.", "Follow strict independent review v3.")
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=drifted_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, now_ts=now_t,
            )
        )
        # 3b-3d) Core prompt spec tampering: Owner Baseline, Footer, and Prompt Budget Truncation Notice injection -> Fail-Closed None
        tampered_core_cases = (
            (
                "owner_baseline_tampered",
                p_c_2.replace("Review mod_c and agent_bridge invariants.", "Review mod_c and agent_bridge invariants (tampered)."),
            ),
            (
                "footer_tampered",
                p_c_2.replace("## Anti-Bias & Independent Verification", "## Anti-Bias & Independent Verification\n- Tampered footer directive."),
            ),
            (
                "truncation_notice_injected",
                p_c_2 + "\n## Prompt Budget Truncation Notice\nInjected truncation notice.\n",
            ),
        )
        for case_name, tampered_prompt in tampered_core_cases:
            with self.subTest(core_spec_tamper=case_name):
                self.assertNotEqual(tampered_prompt, p_c_2)
                self.assertIsNone(
                    rtos.find_reusable_owner_approval_in_receipts(
                        self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=tampered_prompt,
                        owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                        domain_scope_fingerprint=fp_c, now_ts=now_t,
                    )
                )

        # 4) Chief Owner A NEVER reuses across SHAs even if fingerprint is passed
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="A", expected_prompt=p_c_2,
                owner_prompt_matcher=lambda *_: True, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, chief_owner="A", now_ts=now_t,
            )
        )

        # 5) Newer REJECT on same (owner, base_sha, fp) revokes/blocks older APPROVE
        sid_rej = "92222222-2222-4222-8222-222222222222"
        ts_rej = datetime.fromtimestamp(now_t - 10, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._persist_gemini_receipt(sid=sid_rej, prompt=p_c_2, reply=_make_eq_reply("C", sha2, "REJECT", session_id=sid_rej), created_at=ts_rej)
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c, now_ts=now_t,
            )
        )

        # 6) Git error / invalid repo -> compute_owner_domain_scope_fingerprint returns None (Fail-Closed)
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(self.root / "nonexistent", "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2)
        )

    def test_cross_dir_git_mv_rename_invalidates_source_owner_fingerprint_even_with_folded_changed_files(self) -> None:
        # Seed a file in Owner C's directory, then rename it into Owner B's directory via `git mv`.
        sha1 = self._commit_files(
            {
                "crates/mod_c/old.py": "def legacy_handler():\n    return 'owner-c-v1'\n",
                "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n",
            },
            "feat(mod_c): add old.py and update lib.rs",
        )
        fp_c_before = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_before)

        _git_run(self.repo, "mv", "crates/mod_c/old.py", "crates/mod_b/moved.py")
        _git_run(self.repo, "commit", "-m", "refactor: move old.py from mod_c to mod_b")
        sha_mv = _git_run(self.repo, "rev-parse", "HEAD").lower()

        # Simulate a buggy/stale caller passing rename-folded changed_files (only destination path).
        folded_changed_files = ["crates/mod_b/moved.py", "crates/mod_c/lib.rs"]
        fp_c_with_folded = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha_mv,
            changed_files=folded_changed_files,
        )
        fp_c_unfolded = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_mv
        )
        self.assertIsNotNone(fp_c_with_folded)
        self.assertEqual(fp_c_with_folded, fp_c_unfolded)
        self.assertNotEqual(fp_c_before, fp_c_with_folded)

        # Also verify cross-dir move from base commit itself (where old.py existed in base_sha):
        # if caller passes ONLY destination path ["crates/mod_b/moved_from_base.rs"], it mismatches
        # the authoritative --no-renames diff and MUST Fail-Closed (None); with authoritative paths
        # (or changed_files=None), Owner C's deletion of crates/mod_c/lib.rs is captured.
        _git_run(self.repo, "mv", "crates/mod_c/lib.rs", "crates/mod_b/moved_from_base.rs")
        _git_run(self.repo, "commit", "-m", "refactor: move base mod_c/lib.rs to mod_b")
        sha_mv_base = _git_run(self.repo, "rev-parse", "HEAD").lower()
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha_mv_base,
                changed_files=["crates/mod_b/moved_from_base.rs"],
            )
        )
        fp_c_base_mv = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha_mv_base,
        )
        self.assertIsNotNone(fp_c_base_mv)
        self.assertNotEqual(fp_c_before, fp_c_base_mv)
        self.assertNotEqual(fp_c_unfolded, fp_c_base_mv)
        # Chief Owner A still never gets a reusable fingerprint.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "A", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_mv_base
            )
        )

    def test_owner_config_role_change_invalidates_fingerprint_fail_closed(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat(mod_c): update lib.rs",
        )
        fp_c_orig = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_orig)

        mutated_c_cfg = json.loads(json.dumps(self.owners_cfg))
        mutated_c_cfg["owners"]["C"]["role"] = "Owner C — Expanded Security Role"
        fp_c_mutated = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", mutated_c_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_c_mutated)
        self.assertNotEqual(fp_c_orig, fp_c_mutated)

        # Changing an unrelated owner's role does not disturb Owner C's fingerprint.
        mutated_b_cfg = json.loads(json.dumps(self.owners_cfg))
        mutated_b_cfg["owners"]["B"]["role"] = "Owner B — Updated Role"
        fp_c_other_role = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", mutated_b_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertEqual(fp_c_orig, fp_c_other_role)

        # Chief Owner A remains non-reusable even after config mutation.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "A", mutated_c_cfg, base_sha=self.base_sha, release_sha=sha1
            )
        )

    def test_compute_owner_domain_scope_fingerprint_fails_closed_on_changed_files_mismatch(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: update mod_b and mod_c",
        )
        fp_auth = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        self.assertIsNotNone(fp_auth)
        # Normalized matching paths succeed and match authoritative fingerprint.
        fp_norm = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=sha1,
            changed_files=["./crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
        )
        self.assertEqual(fp_norm, fp_auth)
        # Missing path -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_c/lib.rs"],
            )
        )
        # Extra path -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", "crates/mod_c/extra.rs"],
            )
        )
        # Empty path entry -> Fail-Closed None.
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo,
                "C",
                self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=sha1,
                changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs", ""],
            )
        )

