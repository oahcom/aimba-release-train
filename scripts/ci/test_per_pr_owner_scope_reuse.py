"""Anti-cheat real-Git + real-SQLite tests for Stage 1 per-PR Owner domain-scope reuse."""
from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_scope as rtos_scope
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_owner_state_helpers import (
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

        # 4-positional-arg call auto-loads config from base_sha and repo from git remote
        res_c = rtos_scope.compute_pr_owner_scope_fingerprint(self.repo, "C", self.base_sha, pr_c_sha)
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


if __name__ == "__main__":
    unittest.main()
