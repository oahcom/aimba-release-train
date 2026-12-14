"""Clock rollback, TTL bounds, header validation, and prompt anchor guard tests for domain-scope reuse."""
from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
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
from scripts.ci.release_train_owner_state_helpers import (
    RealGitDomainScopeReuseTestBase,
    _git_run,
    _make_eq_reply,
    _make_prompt,
    _make_reply,
)
from scripts.ci.release_train_selection import CandidatePR


class RealGitDomainScopeGuardsTest(RealGitDomainScopeReuseTestBase):
    """Fail-closed guard tests for Stage 1 Owner domain-scope reuse."""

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

    def test_repo_none_without_origin_remote_fails_closed(self) -> None:
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 99 }\n"}, "feat: mod_c")
        _git_run(self.repo, "remote", "remove", "origin")
        self.assertIsNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1
            )
        )
        # Explicit valid repo still succeeds
        self.assertIsNotNone(
            rtdg.compute_owner_domain_scope_fingerprint(
                self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=sha1,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        )

    def test_malformed_target_repo_headers_and_cross_state_fail_closed(self) -> None:
        malformed_samples = [
            "- Target Repository : evil/repo\n",
            "- Target Repository: evil/repo\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`   \n",
            "* Target Repository: `oahcom/AiMemoryBrainArchitecture`\n",
            "  - Target Repository: `oahcom/AiMemoryBrainArchitecture`\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n- Target Repository: `evil/repo`\n",
            "- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n- Target Repository : evil/repo\n",
        ]
        for sample in malformed_samples:
            with self.subTest(sample=sample):
                self.assertEqual(rtos._extract_target_repo(sample), (None, False))
        self.assertEqual(rtos._extract_target_repo("# no repo header here\n"), (None, True))
        self.assertEqual(
            rtos._extract_target_repo("- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n"),
            ("oahcom/aimemorybrainarchitecture", True),
        )
        # Cross-state rejection: expected_repo is None while candidate prompt has a repo
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 77 }\n"}, "feat: mod_c cross-state")
        p_with_repo = ra.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg, release_branch="release-staging/split-2026-12-12-cc011111",
            release_sha=sha1, base_sha=self.base_sha, pr_numbers=[1], changed_files=["crates/mod_c/lib.rs"],
            diff_summary="", trusted_ref=self.base_sha, domain_scoped=True, slim_prompt=True,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        canon_sha = rtos.canonical_prompt_sha256(p_with_repo)
        self.assertIsNone(
            rtos._match_prompt_for_reuse(
                p_with_repo, oid="C", release_sha=sha1, canon_sha=canon_sha,
                owner_prompt_matcher=rte._owner_prompt_matches, scope_match=None, expected_repo=None,
            )
        )

    def test_prompt_core_spec_sha256_uses_rfind_for_anchors(self) -> None:
        sha1 = "a" * 40
        base = (
            "global prefix mentioning # MODULE OWNER RELEASE GATE and ## Anti-Bias & Independent Verification\n"
            "# MODULE OWNER RELEASE GATE\n"
            f"- Candidate HEAD SHA (must match verbatim): `{sha1}`\n"
            "## Anti-Bias & Independent Verification\n"
            f"footer bound to {sha1}\n"
        )
        mutated_prefix = base.replace("global prefix", "DIFFERENT global prefix", 1)
        h1 = rtos.prompt_core_spec_sha256(base, release_sha=sha1)
        h2 = rtos.prompt_core_spec_sha256(mutated_prefix, release_sha=sha1)
        self.assertIsNotNone(h1)
        self.assertNotEqual(h1, h2)



    def test_rejected_fail_closed_technical_phrase_exemption_and_true_rejection_bounds(self) -> None:
        # Positive (safe technical phrases must NOT trigger _has_global_conflict)
        safe_phrases = [
            "NaN/Inf/negative Retry-After rejected fail-closed.",
            "Invalid inputs are rejected fail-closed at boundary",
            "Malformed timeout values rejected fail closed without panic.",
            "State machine rejected status transitions remain audited.",
            "input rejected fail-closed",
            "payload rejected fail-closed",
            "token rejected fail-closed",
            "header rejected fail-closed",
            "request_body rejected fail-closed",
            "argument rejected fail-closed",
            "config rejected fail-closed",
            "schema rejected fail-closed",
        ]
        for phrase in safe_phrases:
            with self.subTest(safe_phrase=phrase):
                self.assertFalse(
                    rtes._has_global_conflict(phrase),
                    f"Technical phrase falsely flagged as conflict: {phrase!r}",
                )

        # Negative (genuine rejection verdicts / punctuation-separated phrases MUST be intercepted)
        real_rejections = [
            "PR rejected",
            "rejected by reviewer",
            "rejected as unsafe",
            "rejected, fail-closed needed",
            "verdict: rejected fail-closed",
            "conclusion: rejected fail-closed",
            "changes requested",
            "rejected fail-closedly",
            "PR rejected fail-closed",
            "change rejected fail-closed",
            "patch rejected fail-closed",
            "merge rejected fail-closed",
            "review rejected fail-closed",
            "submission rejected fail-closed",
            "verdict rejected fail-closed",
            "request rejected fail-closed",
            "Final verdict: APPROVE\nPR rejected fail-closed",
        ]
        for phrase in real_rejections:
            with self.subTest(real_rejection=phrase):
                self.assertTrue(
                    rtes._has_global_conflict(phrase),
                    f"Real rejection failed to be intercepted: {phrase!r}",
                )


if __name__ == "__main__":
    unittest.main()
