"""Real-git E2E tests for Stage 1 Owner domain-scope fingerprint reuse and invalidation."""
from __future__ import annotations

import hashlib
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
import scripts.ci.release_train_evidence as rtes
import scripts.ci.release_train_receipt_ledger as rtgr
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate as rtog
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_owner_state_helpers import (
    RealGitDomainScopeReuseTestBase,
    _git_run,
    _make_eq_reply,
    _make_prompt,
    _make_reply,
)
from scripts.ci.release_train_selection import CandidatePR


class RealGitDomainScopeReuseE2ETest(RealGitDomainScopeReuseTestBase):
    """Unit + real-git E2E tests for Stage 1 Owner domain-scope fingerprint reuse."""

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

    def test_owners_j_and_k_prompt_matching_and_domain_scope_reuse(self) -> None:
        # Load real production scripts/ci/config/release-owners.json (not a synthetic J/K config).
        repo_root = Path(__file__).resolve().parents[2]
        prod_cfg = ra.load_release_owners()
        self.assertEqual(prod_cfg["owners"]["J"]["role"], "CI, Testing & Release Quality Architect")
        self.assertEqual(prod_cfg["owners"]["K"]["role"], "Anti-Over-Engineering & Simplicity Architect")
        self.assertTrue(prod_cfg["owners"]["K"].get("cross_cutting"))
        prod_prompt_files: dict[str, str] = {}
        for rel_prompt in (
            prod_cfg["global_contract_path"],
            prod_cfg["owners"]["J"]["prompt_path"],
            prod_cfg["owners"]["K"]["prompt_path"],
        ):
            prod_prompt_files[rel_prompt] = (repo_root / rel_prompt).read_text(encoding="utf-8")
        base_jk = self._commit_files(
            {
                **prod_prompt_files,
                "scripts/ci/sample_gate.py": "VALUE = 1\n",
                "crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 1 }\n",
                "docs/en/01-system-architecture/overview.md": "# Overview v1\n",
            },
            "chore: add production owner J and K baseline",
        )
        sha1 = self._commit_files(
            {
                "scripts/ci/sample_gate.py": "VALUE = 2\n",
                "crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 2 }\n",
            },
            "feat: update scripts/ci and memory-domain",
        )
        # Round 2 modifies only a .md doc (outside J's path_prefixes and K's trigger_extensions).
        sha2 = self._commit_files(
            {"docs/en/01-system-architecture/overview.md": "# Overview v2\n"},
            "docs: update architecture overview only",
        )
        changed_r1 = ["crates/memory-domain/src/lib.rs", "scripts/ci/sample_gate.py"]
        changed_r2 = [
            "crates/memory-domain/src/lib.rs",
            "docs/en/01-system-architecture/overview.md",
            "scripts/ci/sample_gate.py",
        ]
        now_t = time.time()
        ts_ok = datetime.fromtimestamp(now_t - 30.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

        fps_r1: dict[str, str] = {}
        for idx, oid in enumerate(("J", "K"), start=1):
            other = "K" if oid == "J" else "J"
            fp1 = rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, oid, prod_cfg, base_sha=base_jk, release_sha=sha1, changed_files=changed_r1
            )
            fp2 = rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, oid, prod_cfg, base_sha=base_jk, release_sha=sha2, changed_files=changed_r2
            )
            self.assertIsNotNone(fp1)
            self.assertEqual(fp1, fp2)
            assert fp1 is not None and fp2 is not None
            fps_r1[oid] = fp1
            p1 = ra.build_owner_review_prompt(
                self.repo, oid, prod_cfg, release_branch=f"release-staging/split-2026-12-12-ee0{idx}1111",
                release_sha=sha1, base_sha=base_jk, pr_numbers=[1], changed_files=changed_r1,
                diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp1,
            )
            p2 = ra.build_owner_review_prompt(
                self.repo, oid, prod_cfg, release_branch=f"release-staging/split-2026-12-12-ee0{idx}2222",
                release_sha=sha2, base_sha=base_jk, pr_numbers=[1, 2], changed_files=changed_r2,
                diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp2,
            )
            # Explicit regex matching in evidence, evidence_schema, and gemini_receipts.
            self.assertTrue(rte._owner_prompt_matches(p1, oid))
            self.assertFalse(rte._owner_prompt_matches(p1, other))
            self.assertFalse(rte._owner_prompt_matches(p1, "B"))
            self.assertIsNotNone(rtgr._PROMPT_APPROVAL_OWNER_RE.search(p1))
            self.assertIsNotNone(rtes._PROMPT_EXPLICIT_OWNER_RE.search(p1))
            self.assertIsNotNone(rtgr._OWNER_FIELD_RE.match(f"Owner {oid}"))
            self.assertTrue(rtes._crbo(json.dumps({"owner": oid, "release_sha": sha1}), oid, sha1))
            self.assertFalse(rtes._crbo(json.dumps({"owner": oid, "release_sha": sha1}), other, sha1))

            sid = f"95555555-5555-4555-8555-55555555550{idx}"
            self._persist_gemini_receipt(
                sid=sid, prompt=p1, reply=_make_eq_reply(oid, sha1, "APPROVE", session_id=sid), created_at=ts_ok
            )
            hit = rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha2,
                expected_owner=oid,
                expected_prompt=p2,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=base_jk,
                domain_scope_fingerprint=fp2,
                now_ts=now_t,
            )
            self.assertIsNotNone(hit, f"Owner {oid} domain-scope approval should be reused")
            assert hit is not None
            self.assertEqual(hit[0].owner, oid)
            self.assertEqual(hit[0].session_id, sid)
            self.assertEqual(hit[0].release_sha, sha2)

        # Round 3 modifies a .rs file: cross-cutting Owner K MUST invalidate, while Owner J still reuses!
        sha3 = self._commit_files(
            {"crates/memory-domain/src/lib.rs": "pub fn mem() -> u32 { 3 }\n"},
            "fix(memory-domain): touch .rs file",
        )
        fp_j_3 = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "J", prod_cfg, base_sha=base_jk, release_sha=sha3, changed_files=changed_r2
        )
        fp_k_3 = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "K", prod_cfg, base_sha=base_jk, release_sha=sha3, changed_files=changed_r2
        )
        self.assertEqual(fp_j_3, fps_r1["J"])
        self.assertIsNotNone(fp_k_3)
        self.assertNotEqual(fp_k_3, fps_r1["K"])
        assert fp_k_3 is not None
        p_k_3 = ra.build_owner_review_prompt(
            self.repo, "K", prod_cfg, release_branch="release-staging/split-2026-12-12-ee023333",
            release_sha=sha3, base_sha=base_jk, pr_numbers=[1, 2, 3], changed_files=changed_r2,
            diff_summary="", trusted_ref=base_jk, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_k_3,
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha3,
                expected_owner="K",
                expected_prompt=p_k_3,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=base_jk,
                domain_scope_fingerprint=fp_k_3,
                now_ts=now_t,
            )
        )

    def test_orphan_paths_and_unmapped_git_mv_fallback_to_chief_owner_a_e2e(self) -> None:
        # Scenario A: unmapped orphan file in schema_version=2 must NOT raise ValueError; falls back to Chief Owner A.
        sha_orphan = self._commit_files(
            {"unmapped-dir/edge_note.txt": "orphan content v1\n"},
            "chore: add unmapped orphan file",
        )
        # Scenario B: git mv from unmapped-dir -> Owner B dir (--no-renames enumerates both orphan source & mod_b dest).
        _git_run(self.repo, "mv", "unmapped-dir/edge_note.txt", "crates/mod_b/edge_note.rs")
        _git_run(self.repo, "commit", "-m", "refactor: move unmapped file into mod_b")
        sha_mv = _git_run(self.repo, "rev-parse", "HEAD").lower()

        class _LocalGitGH:
            def _run(self, argv: list[str], cwd: str) -> str:
                return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=True).stdout

            def eject_pr(self, *_a, **_kw) -> None:
                raise AssertionError("eject_pr should not be called on valid chief fallback")

        counter = {"n": 0}

        def _run_gate_for(base_sha: str, target_sha: str, expected_owners: list[str]) -> tuple[list[str], str]:
            dispatched: list[str] = []

            def fake_dispatch(_argv, prompt: str, **_kw):
                counter["n"] += 1
                oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
                sid = f"{counter['n']:08d}-2222-4222-8222-222222222222"
                reply = _make_eq_reply(oid, target_sha, "APPROVE", session_id=sid)
                self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
                dispatched.append(oid)
                return reply, sid

            pr = CandidatePR(
                number=201, title="orphan fallback test", head_sha=target_sha,
                base_branch="main", created_at="2026-12-12T00:00:00Z",
                labels=[], checks={}, is_draft=False, comments=[],
            )
            stderr_buf = io.StringIO()
            with mock.patch.object(rtog.ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(stderr_buf):
                _sha, _acc, decision, diags, impacted, chief = rtog.run_owner_approval_gate(
                    _LocalGitGH(),
                    "oahcom/aimba-release-train",
                    str(self.repo),
                    base_sha,
                    base_sha,
                    target_sha,
                    "release/2026-12-12",
                    "release-staging/split-2026-12-12-ff001122",
                    [],
                    [pr],
                    ["pytest"],
                    timeout_per_pr=60,
                    chatgpt_eval_cmd="fake-eval",
                    approval_issue=None,
                    session_db=str(self.session_db),
                    push_staging_fn=lambda: None,
                    wait_for_checks_fn=lambda *_a, **_k: (True, []),
                    ejected=[],
                    verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                    find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                    owner_max_workers=1,
                    owner_retry_attempts=1,
                    owner_retry_delay_seconds=0.0,
                    sleep_fn=lambda _: None,
                )
            self.assertIsNotNone(decision)
            assert decision is not None
            self.assertTrue(decision.approved, decision.reason)
            self.assertEqual(diags, [])
            self.assertEqual(chief, "A")
            self.assertEqual(impacted, [o for o in expected_owners if o != "A"])
            return dispatched, stderr_buf.getvalue()

        dispatched_a, log_a = _run_gate_for(self.base_sha, sha_orphan, ["A"])
        self.assertEqual(dispatched_a, ["A"])
        self.assertIn("orphan_fallback", log_a)
        self.assertIn("unmapped-dir/edge_note.txt", log_a)

        dispatched_b, log_b = _run_gate_for(sha_orphan, sha_mv, ["B", "A"])
        self.assertEqual(dispatched_b, ["B", "A"])
        self.assertIn("orphan_fallback", log_b)
        self.assertIn("unmapped-dir/edge_note.txt", log_b)

    def test_collect_cmd_owner_approvals_reuses_single_git_diff_raw_across_owners(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 50 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 50 }\n"},
            "feat: touch B and C",
        )
        from scripts.ci import release_train_owner_gate_collectors as rtog_collectors
        from scripts.ci import release_train_owner_scope as rtos_scope
        diff_calls: list[tuple[str, str]] = []
        orig_collect = rtos_scope.collect_git_raw_diff_entries

        def spy_collect(repo_root, base_sha, release_sha):
            diff_calls.append((base_sha, release_sha))
            return orig_collect(repo_root, base_sha, release_sha)

        with mock.patch.object(rtog_collectors, "collect_git_raw_diff_entries", side_effect=spy_collect):
            dispatched, dec, _log, _prompts = self._run_round(
                sha1, staging_branch="release-staging/split-2026-12-12-99990001", pr_nums=[90, 91], round_num=1
            )
        self.assertTrue(dec.approved, dec.reason)
        self.assertEqual(dispatched, ["B", "C", "A"])
        self.assertEqual(len(diff_calls), 1)



if __name__ == "__main__":
    unittest.main()
