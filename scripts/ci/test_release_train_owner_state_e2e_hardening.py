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


from scripts.ci.test_release_train_owner_state_e2e import (
    _RealGitDomainScopeReuseMixin,
    _git_run,
    _make_eq_reply,
)


class RealGitDomainScopeReuseHardeningE2ETest(_RealGitDomainScopeReuseMixin, unittest.TestCase):
    def test_same_db_clock_rollback_reject_still_blocks_earlier_approve(self) -> None:
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: mod_c")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
        )
        assert fp_c is not None
        p_c = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cccc1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        # Direct helper checks for same-DB clock rollback and concurrent timestamps.
        ap_ok = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="a" * 36, verdict="APPROVE", rejected_prs=(), batch_block=False, summary="ok")
        ap_rej = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="b" * 36, verdict="REJECT", rejected_prs=(1,), batch_block=False, summary="no")
        # Later rowid REJECT with rolled-back (smaller) timestamp MUST block earlier APPROVE.
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 2), ("gemini", ap_ok, 200.0, 1)))
        # Earlier rowid REJECT with equal or greater timestamp (clock rollback before APPROVE) MUST block.
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 200.0, 1), ("gemini", ap_ok, 200.0, 2)))
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 250.0, 1), ("gemini", ap_ok, 200.0, 2)))
        # Strictly earlier rowid AND strictly earlier timestamp REJECT does NOT block newer APPROVE.
        self.assertFalse(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 1), ("gemini", ap_ok, 200.0, 2)))

        # End-to-end SQLite check: rowid 1 APPROVE at T=10:10Z, rowid 2 REJECT at T=10:05Z (clock rollback).
        sid_ok = "93333333-3333-4333-8333-333333333331"
        sid_rej = "93333333-3333-4333-8333-333333333332"
        self._persist_gemini_receipt(
            sid=sid_ok, prompt=p_c, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_ok),
            created_at="2026-12-12T10:10:00Z",
        )
        self._persist_gemini_receipt(
            sid=sid_rej, prompt=p_c, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_rej),
            created_at="2026-12-12T10:05:00Z",
        )
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha1,
                expected_owner="C",
                expected_prompt=p_c,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c,
                now_ts=datetime(2026, 12, 12, 10, 15, 0, tzinfo=timezone.utc).timestamp(),
            )
        )

    def test_cross_db_clock_rollback_reject_blocks_approve_bidirectionally(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: cross-db rollback r1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: cross-db rollback r2")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc011111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc022222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        ap_ok = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="a" * 36, verdict="APPROVE", rejected_prs=(), batch_block=False, summary="ok")
        ap_rej = ra.OwnerApproval(owner="C", release_sha=sha1, session_id="b" * 36, verdict="REJECT", rejected_prs=(1,), batch_block=False, summary="no")
        # Direct helper checks: cross-DB REJECT always blocks APPROVE Fail-Closed regardless of timestamp order.
        self.assertTrue(rtos._is_reject_blocking_approve(("chatgpt", ap_rej, 100.0, 1), ("gemini", ap_ok, 200.0, 2)))
        self.assertTrue(rtos._is_reject_blocking_approve(("gemini", ap_rej, 100.0, 1), ("chatgpt", ap_ok, 200.0, 2)))

        now_t = datetime(2026, 12, 12, 12, 15, 0, tzinfo=timezone.utc).timestamp()

        # Direction 1: Gemini APPROVE (12:10Z) + ChatGPT REJECT (12:05Z, clock rollback) -> MUST block reuse.
        with self.subTest(direction="gemini_approve_1210_chatgpt_reject_1205"):
            self._reset_dual_dbs()
            sid_gem_ok = "97777777-7777-4777-8777-777777777701"
            sid_gpt_rej = "97777777-7777-4777-8777-777777777702"
            self._persist_gemini_receipt(
                sid=sid_gem_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_gem_ok),
                created_at="2026-12-12T12:10:00Z",
            )
            self.assertIsNotNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self._persist_chatgpt_job(
                sid=sid_gpt_rej, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_gpt_rej),
                created_at="2026-12-12T12:05:00Z",
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha1, expected_owner="C", expected_prompt=p_c_1,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )

        # Direction 2: ChatGPT APPROVE (12:10Z) + Gemini REJECT (12:05Z, clock rollback) -> MUST block reuse.
        with self.subTest(direction="chatgpt_approve_1210_gemini_reject_1205"):
            self._reset_dual_dbs()
            sid_gpt_ok = "98888888-8888-4888-8888-888888888801"
            sid_gem_rej = "98888888-8888-4888-8888-888888888802"
            self._persist_chatgpt_job(
                sid=sid_gpt_ok, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_gpt_ok),
                created_at="2026-12-12T12:10:00Z",
            )
            self.assertIsNotNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self._persist_gemini_receipt(
                sid=sid_gem_rej, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "REJECT", session_id=sid_gem_rej),
                created_at="2026-12-12T12:05:00Z",
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha2, expected_owner="C", expected_prompt=p_c_2,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db, release_sha=sha1, expected_owner="C", expected_prompt=p_c_1,
                    owner_prompt_matcher=rte._owner_prompt_matches, base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c, now_ts=now_t,
                )
            )

    def test_domain_scope_ttl_rejects_future_timestamp(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: round 1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: mod_b only")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p_c_1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-dddd1111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p_c_2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-dddd2222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2], changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        now_t = 1797070000.0
        ts_future = datetime.fromtimestamp(now_t + 60.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        sid_fut = "94444444-4444-4444-8444-444444444441"
        self._persist_gemini_receipt(
            sid=sid_fut, prompt=p_c_1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid_fut), created_at=ts_future
        )
        # Future timestamp (eff_now - rec_ts < 0) MUST be rejected Fail-Closed.
        self.assertIsNone(
            rtos.find_reusable_owner_approval_in_receipts(
                self.session_db,
                release_sha=sha2,
                expected_owner="C",
                expected_prompt=p_c_2,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint=fp_c,
                now_ts=now_t,
            )
        )
        # Exact boundary (eff_now == rec_ts, age == 0.0) is accepted.
        hit_zero_age = rtos.find_reusable_owner_approval_in_receipts(
            self.session_db,
            release_sha=sha2,
            expected_owner="C",
            expected_prompt=p_c_2,
            owner_prompt_matcher=rte._owner_prompt_matches,
            base_sha=self.base_sha,
            domain_scope_fingerprint=fp_c,
            now_ts=now_t + 60.0,
        )
        self.assertIsNotNone(hit_zero_age)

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
            self.assertIsNotNone(rtes._PEO_RE.search(p1))
            self.assertIsNotNone(rtes._OF_RE.match(f"Owner {oid}"))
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

    def test_fingerprint_fail_closed_on_whitespace_paths_duplicate_keys_and_unicode_error(self) -> None:
        # Real Git commit with trailing-space filename alongside normal filename MUST Fail-Closed (None).
        sha_ws = self._commit_files(
            {
                "crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n",
                "crates/mod_b/lib.rs ": "pub fn b_shadow() -> u32 { 99 }\n",
            },
            "test: add trailing whitespace colliding path",
        )
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_ws
            )
        )
        # Direct parser checks for leading/trailing whitespace & post-normalization duplicate keys.
        hdr = ":100644 100644 " + ("a" * 40) + " " + ("b" * 40) + " M"
        self.assertIsNone(rtdg._parse_git_raw_diff_z(f"{hdr}\x00crates/mod_b/lib.rs \x00"))
        self.assertIsNone(rtdg._parse_git_raw_diff_z(f"{hdr}\x00 crates/mod_b/lib.rs\x00"))
        self.assertIsNone(
            rtdg._parse_git_raw_diff_z(f"{hdr}\x00./crates/mod_b/lib.rs\x00{hdr}\x00crates/mod_b/lib.rs\x00")
        )
        # UnicodeDecodeError during git diff decoding MUST Fail-Closed (None).
        sha_ok = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: clean c")
        with mock.patch.object(
            rtdg.subprocess,
            "run",
            side_effect=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ):
            self.assertIsNone(
                rtdg.compute_owner_domain_scope_fingerprint(
                    self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha_ok
                )
            )

    def test_domain_scope_ttl_rejects_non_finite_max_age_and_now_ts(self) -> None:
        sha1 = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 2 }\n", "crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"},
            "feat: ttl test r1",
        )
        sha2 = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 3 }\n"}, "fix: ttl test r2")
        fp_c = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha2
        )
        assert fp_c is not None
        p1 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-99991111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        p2 = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-99992222",
            release_sha=sha2, base_sha=self.base_sha, pr_numbers=[1, 2],
            changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True, domain_scope_fingerprint=fp_c,
        )
        now_t = 1797070000.0
        ts_ok = datetime.fromtimestamp(now_t - 10.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        sid = "96666666-6666-4666-8666-666666666661"
        self._persist_gemini_receipt(sid=sid, prompt=p1, reply=_make_eq_reply("C", sha1, "APPROVE", session_id=sid), created_at=ts_ok)
        for bad_ttl in (float("inf"), float("-inf"), float("nan"), -1.0):
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db,
                    release_sha=sha2,
                    expected_owner="C",
                    expected_prompt=p2,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                    base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c,
                    domain_scope_max_age_seconds=bad_ttl,
                    now_ts=now_t,
                )
            )
        for bad_now in (float("inf"), float("nan")):
            self.assertIsNone(
                rtos.find_reusable_owner_approval_in_receipts(
                    self.session_db,
                    release_sha=sha2,
                    expected_owner="C",
                    expected_prompt=p2,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                    base_sha=self.base_sha,
                    domain_scope_fingerprint=fp_c,
                    now_ts=bad_now,
                )
            )

