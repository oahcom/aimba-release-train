"""Anti-cheat real-Git + real-SQLite tests for Stage 1 per-PR Owner domain-scope reuse."""
from __future__ import annotations

import io
import base64
import os
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

import scripts.ci.pr_preflight_cli as preflight
import scripts.ci.release_approval as ra
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_scope as rtos_scope
import scripts.ci.release_train_owner_state as rtos
from scripts.ci._test_owner_scope_reuse_helpers import (
    RealGitDomainScopeReuseTestBase,
    _git_run,
    _make_eq_reply,
)

REPO_SLUG = "oahcom/aimemorybrainarchitecture"


class PerPrOwnerScopeReuseTest(RealGitDomainScopeReuseTestBase):
    """Real temporary Git repo + real dual-DB (SQLite + Gemini receipts) verification."""

    def _create_pr_branch_commit(self, branch_name: str, updates: dict[str, str], msg: str) -> str:
        _git_run(self.repo, "checkout", "-B", branch_name, self.base_sha)
        return self._commit_files(updates, msg)

    def _merge_prs_into_staging(self, staging_branch: str, pr_branches: list[str]) -> str:
        _git_run(self.repo, "checkout", "-B", staging_branch, self.base_sha)
        for br in pr_branches:
            _git_run(self.repo, "merge", "--no-ff", "-m", f"merge {br}", br)
        return _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _build_stage1_prompt(
        self,
        owner_id: str,
        *,
        release_sha: str,
        staging_branch: str,
        pr_numbers: list[int],
        fp: str | None,
    ) -> str:
        raw_changed = _git_run(
            self.repo,
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            f"{self.base_sha}..{release_sha}",
        )
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = _git_run(
            self.repo,
            "-c",
            "core.quotePath=false",
            "diff",
            "--stat",
            f"{self.base_sha}..{release_sha}",
        )
        return ra.build_owner_review_prompt(
            self.repo,
            owner_id,
            self.owners_cfg,
            release_branch=staging_branch,
            release_sha=release_sha,
            base_sha=self.base_sha,
            pr_numbers=pr_numbers,
            changed_files=changed_files,
            diff_summary=diff_summary,
            trusted_ref=self.base_sha,
            domain_scoped=True,
            slim_prompt=True,
            domain_scope_fingerprint=fp,
            repo=REPO_SLUG,
        )

    def _record_pr_approval_receipt(
        self,
        *,
        owner_id: str,
        pr_num: int,
        pr_head_sha: str,
        sid: str,
        backend: str = "gemini",
        verdict: str = "APPROVE",
    ) -> str:
        sliced = rtos_scope.compute_pr_owner_scope_fingerprint(
            self.repo,
            owner_id,
            self.base_sha,
            pr_head_sha,
            config=self.owners_cfg,
            repo=REPO_SLUG,
        )
        self.assertIsNotNone(sliced)
        assert sliced is not None
        pr_fp, _touched = sliced
        self.assertIsNotNone(pr_fp)
        assert pr_fp is not None
        prompt = self._build_stage1_prompt(
            owner_id,
            release_sha=pr_head_sha,
            staging_branch=f"pr-{pr_num}",
            pr_numbers=[pr_num],
            fp=pr_fp,
        )
        reply = _make_eq_reply(owner_id, pr_head_sha, verdict=verdict, session_id=sid)
        if backend == "gemini":
            self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
        else:
            self._persist_chatgpt_job(sid=sid, prompt=prompt, reply=reply)
        return pr_fp

    def test_compute_pr_owner_scope_fingerprint_and_pure_slicing(self) -> None:
        pr_c_sha = self._create_pr_branch_commit(
            "pr-101",
            {
                "crates/mod_c/alpha.rs": "pub fn alpha() -> u32 { 1 }\n",
                "crates/mod_b/side.rs": "pub fn side() -> u32 { 1 }\n",
            },
            "feat: touch mod_c and mod_b",
        )
        pr_b_only_sha = self._create_pr_branch_commit(
            "pr-102",
            {"crates/mod_b/only_b.rs": "pub fn only_b() -> u32 { 2 }\n"},
            "feat: touch only mod_b",
        )

        # Omitting both config and load_config_fn fails closed (no reverse import of release_approval)
        self.assertIsNone(rtos_scope.compute_pr_owner_scope_fingerprint(self.repo, "C", self.base_sha, pr_c_sha))
        # Passing load_config_fn auto-loads config from base_sha and repo from git remote
        res_c = rtos_scope.compute_pr_owner_scope_fingerprint(
            self.repo, "C", self.base_sha, pr_c_sha, load_config_fn=ra.load_release_owners_from_git
        )
        self.assertIsNotNone(res_c)
        assert res_c is not None
        fp_c, paths_c = res_c
        self.assertEqual(paths_c, frozenset({"crates/mod_c/alpha.rs"}))
        expected_fp_c = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo,
            "C",
            self.owners_cfg,
            base_sha=self.base_sha,
            release_sha=pr_c_sha,
            repo=REPO_SLUG,
        )
        self.assertEqual(fp_c, expected_fp_c)

        # PR touching only Owner B yields (None, frozenset()) for Owner C
        res_empty = rtos_scope.compute_pr_owner_scope_fingerprint(
            self.repo, "C", self.base_sha, pr_b_only_sha, config=self.owners_cfg, repo=REPO_SLUG
        )
        self.assertEqual(res_empty, (None, frozenset()))

        # Chief Owner A and invalid/missing SHAs fail closed with None
        self.assertIsNone(
            rtos_scope.compute_pr_owner_scope_fingerprint(
                self.repo, "A", self.base_sha, pr_c_sha, config=self.owners_cfg, repo=REPO_SLUG
            )
        )
        self.assertIsNone(
            rtos_scope.compute_pr_owner_scope_fingerprint(
                self.repo, "C", self.base_sha, "deadbeef" * 5, config=self.owners_cfg, repo=REPO_SLUG
            )
        )

    def test_disjoint_good_prs_reuse_after_bad_pr_ejection_skips_stage1_rescan(self) -> None:
        pr101_sha = self._create_pr_branch_commit(
            "pr-101", {"crates/mod_c/alpha.rs": "pub fn alpha() -> u32 { 101 }\n"}, "feat(mod_c): alpha"
        )
        pr102_sha = self._create_pr_branch_commit(
            "pr-102", {"crates/mod_c/beta.rs": "pub fn beta() -> u32 { 102 }\n"}, "feat(mod_c): beta"
        )
        _pr103_bad_sha = self._create_pr_branch_commit(
            "pr-103", {"crates/mod_c/bad.rs": "pub fn bad() -> u32 { 103 }\n"}, "feat(mod_c): bad"
        )
        # Round 1 had PR 101 + 102 + 103; PR 103 was ejected, leaving PR 101 + 102
        batch_3_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-11111111", ["pr-101", "pr-102", "pr-103"])
        batch_2_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-22222222", ["pr-101", "pr-102"])

        fp_batch_3 = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_3_sha, repo=REPO_SLUG
        )
        fp_batch_2 = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_2_sha, repo=REPO_SLUG
        )
        self.assertIsNotNone(fp_batch_3)
        self.assertIsNotNone(fp_batch_2)
        self.assertNotEqual(fp_batch_3, fp_batch_2)

        # Persist verified single-PR APPROVE receipts across BOTH Gemini and ChatGPT SQLite backends
        sid_101 = "11111111-1111-4111-8111-111111111101"
        sid_102 = "22222222-2222-4222-8222-222222222102"
        fp_101 = self._record_pr_approval_receipt(
            owner_id="C", pr_num=101, pr_head_sha=pr101_sha, sid=sid_101, backend="gemini"
        )
        fp_102 = self._record_pr_approval_receipt(
            owner_id="C", pr_num=102, pr_head_sha=pr102_sha, sid=sid_102, backend="chatgpt"
        )

        batch_prompt_c = self._build_stage1_prompt(
            "C",
            release_sha=batch_2_sha,
            staging_branch="release-staging/split-2026-12-14-22222222",
            pr_numbers=[101, 102],
            fp=fp_batch_2,
        )

        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            results, pending = rtod._partition_stage1_owners(
                owner_prompts=[("C", batch_prompt_c)],
                last_good_sha=batch_2_sha,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                use_canonical_receipt_reuse=True,
                base_sha=self.base_sha,
                domain_scope_fingerprints={"C": fp_batch_2},
                chief_owner="A",
                repo=REPO_SLUG,
                repo_root=self.repo,
                owners_cfg=self.owners_cfg,
                pr_head_shas={101: pr101_sha, 102: pr102_sha},
                expected_pr_numbers=[101, 102],
            )
        self.assertEqual(pending, [])
        self.assertIn("C", results)
        reused_ap, diag = results["C"]
        self.assertIsNone(diag)
        self.assertIsNotNone(reused_ap)
        self.assertEqual(reused_ap.verdict, "APPROVE")
        self.assertEqual(reused_ap.release_sha, batch_2_sha)
        log_text = stderr_buf.getvalue()
        self.assertIn("per_pr_owner_scope_fingerprint:", log_text)
        self.assertIn(f"#101@{fp_101[:12]}({sid_101})", log_text)
        self.assertIn(f"#102@{fp_102[:12]}({sid_102})", log_text)

        # Also verify end-to-end through collect_cmd_owner_approvals: Owner C skipped, Chief Owner A still dispatched
        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch="release-staging/split-2026-12-14-22222222",
            last_good_sha=batch_2_sha,
            round_num=2,
            owners_cfg=self.owners_cfg,
            accepted=[101, 102],
            integrated_pr_nums=[],
            changed_files=["crates/mod_c/alpha.rs", "crates/mod_c/beta.rs"],
            diff_summary="",
            impacted_module_owners=["C"],
            chief_owner="A",
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
            repo=REPO_SLUG,
            pr_head_shas={101: pr101_sha, 102: pr102_sha},
        )
        dispatched: list[str] = []

        def fake_dispatch(_argv, prompt: str, **_kw):
            oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
            dispatched.append(oid)
            sid = "33333333-3333-4333-8333-333333333301"
            reply = _make_eq_reply(oid, batch_2_sha, verdict="APPROVE", session_id=sid)
            self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
            return reply, sid

        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(io.StringIO()):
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
        self.assertEqual(dispatched, ["A"])
        decision = ra.verify_all_owner_approvals(["C"], "A", collected, expected_sha=batch_2_sha)
        self.assertTrue(decision.approved, decision.reason)

    def test_overlapping_files_fail_closed_even_when_both_prs_approved(self) -> None:
        # Both PRs modify crates/mod_c/lib.rs (different non-conflicting lines so git merge succeeds!)
        _git_run(self.repo, "checkout", "main")
        self.base_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn top() -> u32 { 1 }\n\n\n\n\n\npub fn bottom() -> u32 { 1 }\n"},
            "chore: add multi-line mod_c/lib.rs",
        )
        pr201_sha = self._create_pr_branch_commit(
            "pr-201",
            {"crates/mod_c/lib.rs": "pub fn top() -> u32 { 201 }\n\n\n\n\n\npub fn bottom() -> u32 { 1 }\n"},
            "feat(mod_c): update top",
        )
        pr202_sha = self._create_pr_branch_commit(
            "pr-202",
            {"crates/mod_c/lib.rs": "pub fn top() -> u32 { 1 }\n\n\n\n\n\npub fn bottom() -> u32 { 202 }\n"},
            "feat(mod_c): update bottom",
        )
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-33333333", ["pr-201", "pr-202"])
        fp_batch = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=REPO_SLUG
        )
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=201, pr_head_sha=pr201_sha, sid="44444444-4444-4444-8444-444444444201"
        )
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=202, pr_head_sha=pr202_sha, sid="44444444-4444-4444-8444-444444444202"
        )
        batch_prompt_c = self._build_stage1_prompt(
            "C",
            release_sha=batch_sha,
            staging_branch="release-staging/split-2026-12-14-33333333",
            pr_numbers=[201, 202],
            fp=fp_batch,
        )

        results, pending = rtod._partition_stage1_owners(
            owner_prompts=[("C", batch_prompt_c)],
            last_good_sha=batch_sha,
            session_db=str(self.session_db),
            base_forbidden_sessions=[],
            verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
            find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
            use_canonical_receipt_reuse=True,
            base_sha=self.base_sha,
            domain_scope_fingerprints={"C": fp_batch},
            chief_owner="A",
            repo=REPO_SLUG,
            repo_root=self.repo,
            owners_cfg=self.owners_cfg,
            pr_head_shas={201: pr201_sha, 202: pr202_sha},
            expected_pr_numbers=[201, 202],
        )
        self.assertEqual(results, {})
        self.assertEqual([oid for oid, _p, _sha in pending], ["C"])

    def test_missing_receipt_or_fingerprint_mismatch_or_unattributed_pr_fails_closed(self) -> None:
        pr301_sha = self._create_pr_branch_commit(
            "pr-301", {"crates/mod_c/one.rs": "pub fn one() -> u32 { 1 }\n"}, "feat(mod_c): one"
        )
        pr302_v1_sha = self._create_pr_branch_commit(
            "pr-302-v1", {"crates/mod_c/two.rs": "pub fn two() -> u32 { 1 }\n"}, "feat(mod_c): two v1"
        )
        pr302_v2_sha = self._create_pr_branch_commit(
            "pr-302-v2", {"crates/mod_c/two.rs": "pub fn two() -> u32 { 2 }\n"}, "feat(mod_c): two v2"
        )
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-44444444", ["pr-301", "pr-302-v2"])
        fp_batch = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=REPO_SLUG
        )
        batch_prompt_c = self._build_stage1_prompt(
            "C",
            release_sha=batch_sha,
            staging_branch="release-staging/split-2026-12-14-44444444",
            pr_numbers=[301, 302],
            fp=fp_batch,
        )

        # Case A: only PR 301 has receipt, PR 302 has none -> Fail-Closed
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=301, pr_head_sha=pr301_sha, sid="55555555-5555-4555-8555-555555555301"
        )
        results_a, pending_a = rtod._partition_stage1_owners(
            owner_prompts=[("C", batch_prompt_c)],
            last_good_sha=batch_sha,
            session_db=str(self.session_db),
            base_forbidden_sessions=[],
            verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
            find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
            use_canonical_receipt_reuse=True,
            base_sha=self.base_sha,
            domain_scope_fingerprints={"C": fp_batch},
            chief_owner="A",
            repo=REPO_SLUG,
            repo_root=self.repo,
            owners_cfg=self.owners_cfg,
            pr_head_shas={301: pr301_sha, 302: pr302_v2_sha},
            expected_pr_numbers=[301, 302],
        )
        self.assertEqual(results_a, {})
        self.assertEqual([oid for oid, _p, _sha in pending_a], ["C"])

        # Case B: PR 302 only has stale v1 fingerprint receipt (mismatch with v2) -> Fail-Closed
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=302, pr_head_sha=pr302_v1_sha, sid="55555555-5555-4555-8555-555555555302"
        )
        results_b, pending_b = rtod._partition_stage1_owners(
            owner_prompts=[("C", batch_prompt_c)],
            last_good_sha=batch_sha,
            session_db=str(self.session_db),
            base_forbidden_sessions=[],
            verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
            find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
            use_canonical_receipt_reuse=True,
            base_sha=self.base_sha,
            domain_scope_fingerprints={"C": fp_batch},
            chief_owner="A",
            repo=REPO_SLUG,
            repo_root=self.repo,
            owners_cfg=self.owners_cfg,
            pr_head_shas={301: pr301_sha, 302: pr302_v2_sha},
            expected_pr_numbers=[301, 302],
        )
        self.assertEqual(results_b, {})
        self.assertEqual([oid for oid, _p, _sha in pending_b], ["C"])

        # Case C: Missing PR attribution (302 omitted from pr_head_shas) -> Fail-Closed
        results_c, pending_c = rtod._partition_stage1_owners(
            owner_prompts=[("C", batch_prompt_c)],
            last_good_sha=batch_sha,
            session_db=str(self.session_db),
            base_forbidden_sessions=[],
            verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
            find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
            use_canonical_receipt_reuse=True,
            base_sha=self.base_sha,
            domain_scope_fingerprints={"C": fp_batch},
            chief_owner="A",
            repo=REPO_SLUG,
            repo_root=self.repo,
            owners_cfg=self.owners_cfg,
            pr_head_shas={301: pr301_sha},
            expected_pr_numbers=[301, 302],
        )
        self.assertEqual(results_c, {})
        self.assertEqual([oid for oid, _p, _sha in pending_c], ["C"])

    def test_chief_owner_a_never_uses_per_pr_reuse(self) -> None:
        pr401_sha = self._create_pr_branch_commit(
            "pr-401", {"prompts/extra_a.md": "# Chief A doc\n"}, "docs: chief owner file"
        )
        pr402_sha = self._create_pr_branch_commit(
            "pr-402", {"crates/mod_c/a_test.rs": "pub fn a_test() -> u32 { 1 }\n"}, "feat(mod_c): a_test"
        )
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-55555555", ["pr-401", "pr-402"])
        chief_prompt = self._build_stage1_prompt(
            "A",
            release_sha=batch_sha,
            staging_branch="release-staging/split-2026-12-14-55555555",
            pr_numbers=[401, 402],
            fp="a" * 64,
        )
        self.assertIsNone(
            rtod.find_per_pr_owner_scope_approval_in_receipts(
                self.session_db,
                release_sha=batch_sha,
                expected_owner="A",
                expected_prompt=chief_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha,
                domain_scope_fingerprint="a" * 64,
                chief_owner="A",
                repo=REPO_SLUG,
                repo_root=self.repo,
                owners_cfg=self.owners_cfg,
                pr_head_shas={401: pr401_sha, 402: pr402_sha},
                expected_pr_numbers=[401, 402],
            )
        )
        results, pending = rtod._partition_stage1_owners(
            owner_prompts=[("A", chief_prompt)],
            last_good_sha=batch_sha,
            session_db=str(self.session_db),
            base_forbidden_sessions=[],
            verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
            find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
            use_canonical_receipt_reuse=True,
            base_sha=self.base_sha,
            domain_scope_fingerprints={"A": "a" * 64},
            chief_owner="A",
            repo=REPO_SLUG,
            repo_root=self.repo,
            owners_cfg=self.owners_cfg,
            pr_head_shas={401: pr401_sha, 402: pr402_sha},
            expected_pr_numbers=[401, 402],
        )
        self.assertEqual(results, {})
        self.assertEqual([oid for oid, _p, _sha in pending], ["A"])

    def test_lagging_pr_behind_main_hits_via_merge_base_and_aligns_with_preflight(self) -> None:
        # PR 501 and PR 502 branch off old_main (self.base_sha)
        old_main = self.base_sha
        pr501_sha = self._create_pr_branch_commit(
            "pr-501", {"crates/mod_c/lag_a.rs": "pub fn lag_a() -> u32 { 501 }\n"}, "feat(mod_c): lag_a"
        )
        pr502_sha = self._create_pr_branch_commit(
            "pr-502", {"crates/mod_c/lag_b.rs": "pub fn lag_b() -> u32 { 502 }\n"}, "feat(mod_c): lag_b"
        )
        # Advance main with unrelated commits (including another file in Owner C's domain!)
        _git_run(self.repo, "checkout", "main")
        new_main = self._commit_files(
            {
                "crates/mod_c/unrelated_main.rs": "pub fn main_only() -> u32 { 999 }\n",
                "crates/mod_b/main_b.rs": "pub fn main_b() -> u32 { 999 }\n",
            },
            "chore: advance main ahead of PR branches",
        )
        self.assertNotEqual(old_main, new_main)
        self.base_sha = new_main

        # Verify pr_preflight_cli aligns 100% with compute_pr_owner_scope_fingerprint on lagging PR
        changed_501 = preflight._git_changed_files(self.repo, new_main, pr501_sha, resolved=True)
        self.assertEqual(changed_501, ["crates/mod_c/lag_a.rs"])
        plan_501 = preflight.build_preflight_plan(
            repo=REPO_SLUG,
            repo_root=self.repo,
            pr_number=501,
            base_sha=new_main,
            head_sha=pr501_sha,
            changed_files=changed_501,
            config=self.owners_cfg,
            layer="2",
        )
        sliced_501 = rtos_scope.compute_pr_owner_scope_fingerprint(
            self.repo, "C", new_main, pr501_sha, config=self.owners_cfg, repo=REPO_SLUG
        )
        self.assertIsNotNone(sliced_501)
        assert sliced_501 is not None
        self.assertEqual(sliced_501[1], frozenset({"crates/mod_c/lag_a.rs"}))
        self.assertEqual(plan_501["prompts"]["owner_C"]["domain_scope_fingerprint"], sliced_501[0])

        # Merge lagging PRs onto new_main and verify per-PR reuse hits cleanly
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-66666666", ["pr-501", "pr-502"])
        fp_batch = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=new_main, release_sha=batch_sha, repo=REPO_SLUG
        )
        self.assertIsNotNone(fp_batch)
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=501, pr_head_sha=pr501_sha, sid="66666666-6666-4666-8666-666666666501", backend="gemini"
        )
        self._record_pr_approval_receipt(
            owner_id="C", pr_num=502, pr_head_sha=pr502_sha, sid="66666666-6666-4666-8666-666666666502", backend="chatgpt"
        )
        batch_prompt_c = self._build_stage1_prompt(
            "C",
            release_sha=batch_sha,
            staging_branch="release-staging/split-2026-12-14-66666666",
            pr_numbers=[501, 502],
            fp=fp_batch,
        )
        with redirect_stderr(io.StringIO()):
            results, pending = rtod._partition_stage1_owners(
                owner_prompts=[("C", batch_prompt_c)],
                last_good_sha=batch_sha,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                use_canonical_receipt_reuse=True,
                base_sha=new_main,
                domain_scope_fingerprints={"C": fp_batch},
                chief_owner="A",
                repo=REPO_SLUG,
                repo_root=self.repo,
                owners_cfg=self.owners_cfg,
                pr_head_shas={501: pr501_sha, 502: pr502_sha},
                expected_pr_numbers=[501, 502],
            )
        self.assertEqual(pending, [])
        self.assertIn("C", results)
        self.assertEqual(results["C"][0].verdict, "APPROVE")

    def test_crisscross_merge_base_and_main_same_file_modification_fail_closed(self) -> None:
        # Case A: Criss-cross merge produces 2 merge-bases -> Fail-Closed
        _git_run(self.repo, "checkout", "-B", "cc-left", self.base_sha)
        left_1 = self._commit_files({"crates/mod_c/cc_left.rs": "pub fn l1() -> u32 { 1 }\n"}, "cc left 1")
        _git_run(self.repo, "checkout", "-B", "cc-right", self.base_sha)
        right_1 = self._commit_files({"crates/mod_c/cc_right.rs": "pub fn r1() -> u32 { 1 }\n"}, "cc right 1")
        _git_run(self.repo, "checkout", "cc-left")
        _git_run(self.repo, "merge", "--no-ff", "-m", "merge right into left", right_1)
        cc_base = _git_run(self.repo, "rev-parse", "HEAD").lower()
        _git_run(self.repo, "checkout", "cc-right")
        _git_run(self.repo, "merge", "--no-ff", "-m", "merge left into right", left_1)
        cc_head = self._commit_files({"crates/mod_c/cc_head.rs": "pub fn h() -> u32 { 2 }\n"}, "cc head")
        self.assertIsNone(rtos_scope._resolve_unique_merge_base(self.repo, cc_base, cc_head))
        self.assertIsNone(
            rtos_scope.compute_pr_owner_scope_fingerprint(
                self.repo, "C", cc_base, cc_head, config=self.owners_cfg, repo=REPO_SLUG
            )
        )

        # Case B: main modifies the same file as lagging PR (non-conflicting lines so merge succeeds,
        # but src_blob/dst_blob diverge between mb..pr_head and new_main..batch_sha) -> Fail-Closed
        _git_run(self.repo, "checkout", "main")
        old_main = self._commit_files(
            {"crates/mod_c/shared.rs": "pub fn top() -> u32 { 1 }\n\n\n\n\n\npub fn bottom() -> u32 { 1 }\n"},
            "chore: add shared.rs",
        )
        self.base_sha = old_main
        pr601_sha = self._create_pr_branch_commit(
            "pr-601",
            {"crates/mod_c/shared.rs": "pub fn top() -> u32 { 601 }\n\n\n\n\n\npub fn bottom() -> u32 { 1 }\n"},
            "feat(mod_c): update top in pr-601",
        )
        _git_run(self.repo, "checkout", "main")
        new_main = self._commit_files(
            {"crates/mod_c/shared.rs": "pub fn top() -> u32 { 1 }\n\n\n\n\n\npub fn bottom() -> u32 { 999 }\n"},
            "chore: update bottom on main",
        )
        self.base_sha = new_main
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-77777777", ["pr-601"])
        self.assertIsNone(
            rtos_scope.collect_disjoint_pr_owner_scopes(
                self.repo,
                owner_id="C",
                owners_cfg=self.owners_cfg,
                base_sha=new_main,
                release_sha=batch_sha,
                pr_head_shas={601: pr601_sha},
                expected_pr_numbers=[601],
                repo=REPO_SLUG,
            )
        )

    def test_missing_local_integrated_pr_head_fetches_on_demand_from_origin(self) -> None:
        pr701_sha = self._create_pr_branch_commit(
            "pr-701", {"crates/mod_c/int_a.rs": "pub fn int_a() -> u32 { 701 }\n"}, "feat(mod_c): int_a"
        )
        pr702_sha = self._create_pr_branch_commit(
            "pr-702", {"crates/mod_c/int_b.rs": "pub fn int_b() -> u32 { 702 }\n"}, "feat(mod_c): int_b"
        )
        # Build staging by cherry-picking pr-701 (simulating integrated PR whose head_sha is not in staging ancestry)
        # and merging pr-702.
        _git_run(self.repo, "checkout", "-B", "release-staging/split-2026-12-14-88888888", self.base_sha)
        _git_run(self.repo, "cherry-pick", "--no-commit", pr701_sha)
        _git_run(self.repo, "commit", "-m", "integrated squash pr-701")
        _git_run(self.repo, "merge", "--no-ff", "-m", "merge pr-702", "pr-702")
        batch_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()

        with tempfile.TemporaryDirectory(prefix="art-bare-origin-") as tmp_root:
            bare_origin = Path(tmp_root) / "origin.git"
            fresh_clone = Path(tmp_root) / "fresh_wt"
            subprocess.run(["git", "init", "--bare", str(bare_origin)], check=True, capture_output=True)
            _git_run(self.repo, "remote", "add", "bare_test", str(bare_origin))
            _git_run(self.repo, "push", "bare_test", "main:refs/heads/main")
            _git_run(self.repo, "push", "bare_test", f"{batch_sha}:refs/heads/staging")
            _git_run(self.repo, "push", "bare_test", f"{pr701_sha}:refs/pull/701/head")
            _git_run(self.repo, "push", "bare_test", f"{pr702_sha}:refs/pull/702/head")

            subprocess.run(
                ["git", "clone", "--no-local", "--single-branch", "--branch", "staging", str(bare_origin), str(fresh_clone)],
                check=True,
                capture_output=True,
            )
            _git_run(fresh_clone, "fetch", "origin", "main")
            # Confirm pr701_sha is genuinely absent locally before on-demand fetch
            self.assertFalse(rtos_scope._git_commit_exists(fresh_clone, pr701_sha))

            impacted = rtos_scope.collect_disjoint_pr_owner_scopes(
                fresh_clone,
                owner_id="C",
                owners_cfg=self.owners_cfg,
                base_sha=self.base_sha,
                release_sha=batch_sha,
                pr_head_shas={701: pr701_sha, 702: pr702_sha},
                expected_pr_numbers=[701, 702],
                repo=REPO_SLUG,
            )
            self.assertIsNotNone(impacted)
            assert impacted is not None
            self.assertEqual([n for n, _h, _fp in impacted], [701, 702])
            self.assertTrue(rtos_scope._git_commit_exists(fresh_clone, pr701_sha))

            # Unfetchable PR SHA still fails closed
            self.assertIsNone(
                rtos_scope.collect_disjoint_pr_owner_scopes(
                    fresh_clone,
                    owner_id="C",
                    owners_cfg=self.owners_cfg,
                    base_sha=self.base_sha,
                    release_sha=batch_sha,
                    pr_head_shas={701: pr701_sha, 709: "deadbeef" * 5},
                    expected_pr_numbers=[701, 709],
                    repo=REPO_SLUG,
                )
            )

    def test_multi_pr_reused_sessions_propagate_to_forbidden_stage1_stage2_and_verify(self) -> None:
        pr801_sha = self._create_pr_branch_commit(
            "pr-801",
            {
                "crates/mod_c/iso_a.rs": "pub fn iso_a() -> u32 { 801 }\n",
                "crates/mod_b/iso_b.rs": "pub fn iso_b() -> u32 { 801 }\n",
            },
            "feat: touch mod_c and mod_b",
        )
        pr802_sha = self._create_pr_branch_commit(
            "pr-802",
            {"crates/mod_c/iso_c.rs": "pub fn iso_c() -> u32 { 802 }\n"},
            "feat: touch mod_c iso_c",
        )
        batch_sha = self._merge_prs_into_staging("release-staging/split-2026-12-14-99999999", ["pr-801", "pr-802"])
        fp_c = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=REPO_SLUG
        )
        fp_b = rtos_scope.compute_owner_domain_scope_fingerprint(
            self.repo, "B", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=REPO_SLUG
        )
        s1 = "81111111-1111-4111-8111-111111111801"
        s2 = "82222222-2222-4222-8222-222222222802"
        self._record_pr_approval_receipt(owner_id="C", pr_num=801, pr_head_sha=pr801_sha, sid=s1, backend="gemini")
        self._record_pr_approval_receipt(owner_id="C", pr_num=802, pr_head_sha=pr802_sha, sid=s2, backend="chatgpt")
        # Adversarial: Owner B receipt attempts to reuse S2 (the second PR's session from Owner C!)
        self._record_pr_approval_receipt(owner_id="B", pr_num=801, pr_head_sha=pr801_sha, sid=s2, backend="gemini")

        prompt_c = self._build_stage1_prompt(
            "C", release_sha=batch_sha, staging_branch="release-staging/split-2026-12-14-99999999", pr_numbers=[801, 802], fp=fp_c
        )
        prompt_b = self._build_stage1_prompt(
            "B", release_sha=batch_sha, staging_branch="release-staging/split-2026-12-14-99999999", pr_numbers=[801, 802], fp=fp_b
        )

        with redirect_stderr(io.StringIO()):
            results, pending = rtod._partition_stage1_owners(
                owner_prompts=[("C", prompt_c), ("B", prompt_b)],
                last_good_sha=batch_sha,
                session_db=str(self.session_db),
                base_forbidden_sessions=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                use_canonical_receipt_reuse=True,
                base_sha=self.base_sha,
                domain_scope_fingerprints={"C": fp_c, "B": fp_b},
                chief_owner="A",
                repo=REPO_SLUG,
                repo_root=self.repo,
                owners_cfg=self.owners_cfg,
                pr_head_shas={801: pr801_sha, 802: pr802_sha},
                expected_pr_numbers=[801, 802],
            )
        self.assertIn("C", results)
        reused_c = results["C"][0]
        self.assertEqual(reused_c.reused_session_ids, (s1, s2))
        self.assertEqual(reused_c.all_session_ids, (s1, s2))
        # Owner B MUST be blocked from reusing S2 and remain pending!
        self.assertNotIn("B", results)
        self.assertEqual([oid for oid, _p, _sha in pending], ["B"])

        # Verify collect_cmd_owner_approvals forwards BOTH S1 and S2 to Stage 2 Chief Owner A forbidden_sessions
        captured_chief_forbidden: list[str] = []
        s3_b = "83333333-3333-4333-8333-333333333803"
        s4_a = "84444444-4444-4444-8444-444444444804"

        def spy_eval_owner(**kw):
            captured_chief_forbidden.extend(kw["forbidden_sessions"])
            return (
                ra.OwnerApproval(
                    owner="A", release_sha=batch_sha, session_id=s4_a, verdict="APPROVE", summary="Chief Owner A ok"
                ),
                None,
            )

        def fake_stage1_dispatch(_argv, prompt: str, **_kw):
            reply = _make_eq_reply("B", batch_sha, verdict="APPROVE", session_id=s3_b)
            self._persist_gemini_receipt(sid=s3_b, prompt=prompt, reply=reply)
            return reply, s3_b

        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch="release-staging/split-2026-12-14-99999999",
            last_good_sha=batch_sha,
            round_num=1,
            owners_cfg=self.owners_cfg,
            accepted=[801, 802],
            integrated_pr_nums=[],
            changed_files=["crates/mod_b/iso_b.rs", "crates/mod_c/iso_a.rs", "crates/mod_c/iso_c.rs"],
            diff_summary="",
            impacted_module_owners=["C", "B"],
            chief_owner="A",
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
            repo=REPO_SLUG,
            pr_head_shas={801: pr801_sha, 802: pr802_sha},
        )
        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_stage1_dispatch), redirect_stderr(io.StringIO()):
            collected = rtogc.collect_cmd_owner_approvals(
                ctx,
                chatgpt_eval_cmd="fake-eval",
                session_db=str(self.session_db),
                pr_worker_sessions=["worker-sess-1"],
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
                eval_owner_fn=spy_eval_owner,
                append_diag_fn=lambda diags, d: diags.append(d) if d is not None else None,
                use_canonical_receipt_reuse=True,
            )
        self.assertIn(s1, captured_chief_forbidden)
        self.assertIn(s2, captured_chief_forbidden)
        self.assertIn(s3_b, captured_chief_forbidden)
        ok_dec = ra.verify_all_owner_approvals(["C", "B"], "A", collected, expected_sha=batch_sha, forbidden_sessions=["worker-sess-1"])
        self.assertTrue(ok_dec.approved, ok_dec.reason)

        # Verify verify_all_owner_approvals rejects Chief Owner A reusing S2
        bad_chief = ra.OwnerApproval(
            owner="A", release_sha=batch_sha, session_id=s2, verdict="APPROVE", summary="Chief Owner A reused S2"
        )
        bad_b = ra.OwnerApproval(
            owner="B", release_sha=batch_sha, session_id=s3_b, verdict="APPROVE", summary="Owner B distinct session"
        )
        dec_reused_s2 = ra.verify_all_owner_approvals(["C", "B"], "A", [reused_c, bad_b, bad_chief], expected_sha=batch_sha)
        self.assertFalse(dec_reused_s2.approved)
        self.assertEqual(dec_reused_s2.verdict, "UNKNOWN")
        self.assertIn(s2, dec_reused_s2.reason)

        # Verify verify_all_owner_approvals rejects S2 colliding with PR worker session
        dec_worker_s2 = ra.verify_all_owner_approvals(
            ["C", "B"], "A", [reused_c, bad_b, collected[-1]], expected_sha=batch_sha, forbidden_sessions=[s2]
        )
        self.assertFalse(dec_worker_s2.approved)
        self.assertEqual(dec_worker_s2.verdict, "UNKNOWN")
        self.assertIn(s2, dec_worker_s2.reason)

    def test_submodule_gitlink_tampering_defeats_ignore_all_and_changes_fingerprint(self) -> None:
        sub_v1, sub_v2, sub_v3 = "1" * 40, "2" * 40, "3" * 40
        _git_run(self.repo, "checkout", "-B", "sub-base", self.base_sha)
        (self.repo / ".gitmodules").write_text(
            '[submodule "crates/mod_c/submod"]\n\tpath = crates/mod_c/submod\n\turl = ./submod\n\tignore = all\n',
            encoding="utf-8",
        )
        _git_run(self.repo, "add", ".gitmodules")
        _git_run(self.repo, "update-index", "--add", "--cacheinfo", f"160000,{sub_v1},crates/mod_c/submod")
        _git_run(self.repo, "commit", "-m", "chore: add submodule with ignore=all")
        sub_base_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()
        _git_run(self.repo, "config", "diff.ignoreSubmodules", "all")

        def _commit_gitlink(branch: str, target_sha: str) -> str:
            _git_run(self.repo, "checkout", "-B", branch, sub_base_sha)
            _git_run(self.repo, "update-index", "--cacheinfo", f"160000,{target_sha},crates/mod_c/submod")
            _git_run(self.repo, "commit", "-m", f"chore: bump submod to {target_sha[:8]}")
            return _git_run(self.repo, "rev-parse", "HEAD").lower()

        pr_v2_sha = _commit_gitlink("pr-sub-v2", sub_v2)
        pr_v3_sha = _commit_gitlink("pr-sub-v3", sub_v3)
        raw_entries = rtos_scope.collect_git_raw_diff_entries(self.repo, sub_base_sha, pr_v2_sha)
        pr_entries = rtos_scope.collect_pr_git_raw_diff_entries(self.repo, sub_base_sha, pr_v2_sha)
        assert raw_entries is not None and pr_entries is not None
        self.assertIn("crates/mod_c/submod", raw_entries)
        self.assertEqual(raw_entries["crates/mod_c/submod"][:4], ("160000", "160000", sub_v1, sub_v2))
        self.assertEqual(pr_entries, raw_entries)
        self.assertIn("crates/mod_c/submod", preflight._git_changed_files(self.repo, sub_base_sha, pr_v2_sha))
        fp_v2 = rtos_scope.compute_pr_owner_scope_fingerprint(self.repo, "C", sub_base_sha, pr_v2_sha, config=self.owners_cfg, repo=REPO_SLUG)
        fp_v3 = rtos_scope.compute_pr_owner_scope_fingerprint(self.repo, "C", sub_base_sha, pr_v3_sha, config=self.owners_cfg, repo=REPO_SLUG)
        assert fp_v2 is not None and fp_v3 is not None
        self.assertNotEqual(fp_v2[0], fp_v3[0])

    def test_ensure_pr_commit_available_passes_github_git_env_and_non_interactive_prompt(self) -> None:
        captured: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["git", "fetch"]:
                captured["env"] = dict(kwargs.get("env") or {})
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.dict(os.environ, {"GH_TOKEN": "ghp_unit_test_secret"}, clear=False):
            with mock.patch.object(rtos_scope.subprocess, "run", side_effect=fake_run):
                self.assertFalse(rtos_scope._ensure_pr_commit_available(self.repo, 901, "deadbeef" * 5))
        env = captured.get("env")
        assert isinstance(env, dict)
        self.assertEqual(env.get("GIT_TERMINAL_PROMPT"), "0")
        cfg_count = int(env.get("GIT_CONFIG_COUNT", "0"))
        cfg_pairs = {env.get(f"GIT_CONFIG_KEY_{i}"): env.get(f"GIT_CONFIG_VALUE_{i}") for i in range(cfg_count)}
        expected_b64 = base64.b64encode(b"x-access-token:ghp_unit_test_secret").decode("ascii")
        self.assertEqual(cfg_pairs.get("http.https://github.com/.extraheader"), f"AUTHORIZATION: basic {expected_b64}")

    def test_historical_reject_on_single_pr_or_whole_batch_fails_closed(self) -> None:
        pr901_sha = self._create_pr_branch_commit("pr-901", {"crates/mod_c/r1.rs": "pub fn r1() {}\n"}, "feat: r1")
        pr902_sha = self._create_pr_branch_commit("pr-902", {"crates/mod_c/r2.rs": "pub fn r2() {}\n"}, "feat: r2")
        batch_a = self._merge_prs_into_staging("release-staging/split-2026-12-14-a1", ["pr-901", "pr-902"])
        fp_a = rtos_scope.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_a, repo=REPO_SLUG)
        self._record_pr_approval_receipt(owner_id="C", pr_num=901, pr_head_sha=pr901_sha, sid="91111111-1111-4111-8111-111111111901")
        self._record_pr_approval_receipt(owner_id="C", pr_num=902, pr_head_sha=pr902_sha, sid="92222222-2222-4222-8222-222222222902")
        self._record_pr_approval_receipt(owner_id="C", pr_num=901, pr_head_sha=pr901_sha, sid="91111111-1111-4111-8111-111111111999", verdict="REJECT")
        prompt_a = self._build_stage1_prompt("C", release_sha=batch_a, staging_branch="release-staging/split-2026-12-14-a1", pr_numbers=[901, 902], fp=fp_a)
        self.assertIsNone(
            rtod.find_per_pr_owner_scope_approval_in_receipts(
                self.session_db, release_sha=batch_a, expected_owner="C", expected_prompt=prompt_a,
                owner_prompt_matcher=rtod._owner_prompt_matches, verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                base_sha=self.base_sha, domain_scope_fingerprint=fp_a, repo=REPO_SLUG, repo_root=self.repo,
                owners_cfg=self.owners_cfg, pr_head_shas={901: pr901_sha, 902: pr902_sha}, expected_pr_numbers=[901, 902],
            )
        )

        pr903_sha = self._create_pr_branch_commit("pr-903", {"crates/mod_c/r3.rs": "pub fn r3() {}\n"}, "feat: r3")
        pr904_sha = self._create_pr_branch_commit("pr-904", {"crates/mod_c/r4.rs": "pub fn r4() {}\n"}, "feat: r4")
        batch_b = self._merge_prs_into_staging("release-staging/split-2026-12-14-b1", ["pr-903", "pr-904"])
        fp_b = rtos_scope.compute_owner_domain_scope_fingerprint(self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_b, repo=REPO_SLUG)
        self._record_pr_approval_receipt(owner_id="C", pr_num=903, pr_head_sha=pr903_sha, sid="93333333-3333-4333-8333-333333333903")
        self._record_pr_approval_receipt(owner_id="C", pr_num=904, pr_head_sha=pr904_sha, sid="94444444-4444-4444-8444-444444444904")
        prompt_b = self._build_stage1_prompt("C", release_sha=batch_b, staging_branch="release-staging/split-2026-12-14-b1", pr_numbers=[903, 904], fp=fp_b)
        rej_batch_sid = "95555555-5555-4555-8555-555555555905"
        self._persist_gemini_receipt(sid=rej_batch_sid, prompt=prompt_b, reply=_make_eq_reply("C", batch_b, verdict="REJECT", session_id=rej_batch_sid))
        self.assertIsNone(
            rtod.find_per_pr_owner_scope_approval_in_receipts(
                self.session_db, release_sha=batch_b, expected_owner="C", expected_prompt=prompt_b,
                owner_prompt_matcher=rtod._owner_prompt_matches, verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                base_sha=self.base_sha, domain_scope_fingerprint=fp_b, repo=REPO_SLUG, repo_root=self.repo,
                owners_cfg=self.owners_cfg, pr_head_shas={903: pr903_sha, 904: pr904_sha}, expected_pr_numbers=[903, 904],
            )
        )

    def test_collect_disjoint_pr_owner_scopes_early_exits_without_spawning_git(self) -> None:
        from unittest import mock

        fake_release_sha = "1" * 40
        fake_pr_sha = "2" * 40
        non_c_entries = {
            "crates/mod_b/only_b.rs": ("100644", "100644", "a" * 40, "b" * 40, "M"),
        }
        with mock.patch.object(
            rtos_scope.subprocess,
            "run",
            side_effect=AssertionError("subprocess.run must not be called on early exit"),
        ) as mock_run:
            # Case 1: invalid pr_head_shas -> pr_items is None -> early exit before git diff
            self.assertIsNone(
                rtos_scope.collect_disjoint_pr_owner_scopes(
                    self.repo,
                    owner_id="C",
                    owners_cfg=self.owners_cfg,
                    base_sha=self.base_sha,
                    release_sha=fake_release_sha,
                    pr_head_shas={-1: "not-a-sha"},
                )
            )
            # Case 2: batch_raw_diff_entries has no files in Owner C's domain -> early exit before git remote lookup
            self.assertIsNone(
                rtos_scope.collect_disjoint_pr_owner_scopes(
                    self.repo,
                    owner_id="C",
                    owners_cfg=self.owners_cfg,
                    base_sha=self.base_sha,
                    release_sha=fake_release_sha,
                    pr_head_shas={101: fake_pr_sha},
                    expected_pr_numbers=[101],
                    repo=None,
                    batch_raw_diff_entries=non_c_entries,
                )
            )
            mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
