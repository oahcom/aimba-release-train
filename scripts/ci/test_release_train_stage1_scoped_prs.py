"""Unit tests for Stage 1 domain-scoped `scoped_pr_numbers` prompt filtering (Track 16C)."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_owner_state_helpers import (
    RealGitDomainScopeReuseTestBase,
    _git_run,
    _make_eq_reply,
)


class Stage1ScopedPrNumbersTest(RealGitDomainScopeReuseTestBase):
    """Verify Stage 1 `scoped_pr_numbers` domain filtering, Fail-Closed retention, and SHA invariants."""

    def _add_cross_cutting_owner(self) -> Dict[str, Any]:
        """Extend baseline repo config with a cross-cutting Owner I committed on main."""
        (self.repo / "prompts/owner_i.md").write_text(
            "# Owner I Security & Governance\nReview cross-cutting invariants.\n",
            encoding="utf-8",
        )
        cfg = json.loads(json.dumps(self.owners_cfg))
        cfg["owners"]["I"] = {
            "role": "Security & Governance Architect",
            "prompt_path": "prompts/owner_i.md",
            "is_chief_owner": False,
            "cross_cutting": True,
            "trigger_extensions": [".rs"],
        }
        (self.repo / "scripts/ci/config/release-owners.json").write_text(
            json.dumps(cfg, indent=2),
            encoding="utf-8",
        )
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", "chore: add cross-cutting owner I")
        self.owners_cfg = cfg
        self.base_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()
        return cfg

    def _make_pr_branch(self, branch_name: str, updates: Dict[str, str], msg: str) -> str:
        """Create an independent PR branch off `self.base_sha` and return its HEAD SHA."""
        _git_run(self.repo, "checkout", "-B", branch_name, self.base_sha)
        for rel, body in updates.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", msg)
        return _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _build_staging_branch(self, branch_name: str, pr_shas: List[str]) -> Tuple[str, List[str]]:
        """Merge PR SHAs sequentially into a staging branch and return (head_sha, changed_files)."""
        _git_run(self.repo, "checkout", "-B", branch_name, self.base_sha)
        for idx, sha in enumerate(pr_shas, start=1):
            _git_run(self.repo, "merge", "--no-ff", "-m", f"merge pr {idx}", sha)
        head_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()
        changed_raw = _git_run(self.repo, "diff", "--name-only", f"{self.base_sha}..{head_sha}")
        changed_files = [ln.strip() for ln in changed_raw.splitlines() if ln.strip()]
        return head_sha, changed_files

    def _make_ctx(
        self,
        *,
        staging_branch: str,
        last_good_sha: str,
        accepted: List[int],
        integrated_pr_nums: List[int],
        changed_files: List[str],
        impacted_module_owners: List[str],
        pr_head_shas: Dict[int, str],
    ) -> rtogc.OwnerGateRoundContext:
        return rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch=staging_branch,
            last_good_sha=last_good_sha,
            round_num=1,
            owners_cfg=self.owners_cfg,
            accepted=accepted,
            integrated_pr_nums=integrated_pr_nums,
            changed_files=changed_files,
            diff_summary="",
            impacted_module_owners=impacted_module_owners,
            chief_owner="A",
            baseline_only=False,
            partial_batch=False,
            source_release_branch="release/2026-12-15",
            repo="oahcom/AiMemoryBrainArchitecture",
            pr_head_shas=pr_head_shas,
        )

    def test_multi_owner_domain_scoping_and_chief_cross_cutting_full_batch(self) -> None:
        self._add_cross_cutting_owner()
        sha_101 = self._make_pr_branch("pr-101", {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 101 }\n"}, "feat: pr 101")
        sha_102 = self._make_pr_branch("pr-102", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 102 }\n"}, "feat: pr 102")
        sha_103 = self._make_pr_branch(
            "pr-103",
            {
                "crates/mod_b/extra.rs": "pub fn b_extra() -> u32 { 103 }\n",
                "crates/mod_c/extra.rs": "pub fn c_extra() -> u32 { 103 }\n",
            },
            "feat: pr 103 bilateral",
        )
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-aaaa1111", [sha_101, sha_102, sha_103]
        )
        ctx = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-aaaa1111",
            last_good_sha=head_sha,
            accepted=[101, 102, 103],
            integrated_pr_nums=[101, 102],
            changed_files=changed_files,
            impacted_module_owners=["B", "C", "I"],
            pr_head_shas={101: sha_101, 102: sha_102, 103: sha_103},
        )

        # Owner B gets only [101, 103] and integrated [101].
        prs_b, int_b = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "B")
        self.assertEqual(prs_b, [101, 103])
        self.assertEqual(int_b, [101])
        prompt_b = rtogc.build_round_owner_prompt(ctx, "B", ra_mod=ra)
        self.assertIn("- Included PRs: #101, #103\n", prompt_b)
        self.assertIn("Showing 2/3 batch PRs impacting Owner B", prompt_b)
        self.assertNotIn("#102", prompt_b)

        # Owner C gets only [102, 103] and integrated [102].
        prs_c, int_c = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "C")
        self.assertEqual(prs_c, [102, 103])
        self.assertEqual(int_c, [102])
        prompt_c = rtogc.build_round_owner_prompt(ctx, "C", ra_mod=ra)
        self.assertIn("- Included PRs: #102, #103\n", prompt_c)
        self.assertIn("Showing 2/3 batch PRs impacting Owner C", prompt_c)
        self.assertNotIn("#101", prompt_c)

        # Cross-cutting Owner I keeps full batch [101, 102, 103] with no scoping note.
        prs_i, int_i = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "I")
        self.assertEqual(prs_i, [101, 102, 103])
        self.assertEqual(int_i, [101, 102])
        prompt_i = rtogc.build_round_owner_prompt(ctx, "I", ra_mod=ra)
        self.assertIn("- Included PRs: #101, #102, #103\n", prompt_i)
        self.assertNotIn("Showing ", prompt_i)

        # Chief Owner A keeps full batch [101, 102, 103] with no scoping note.
        prs_a, int_a = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "A")
        self.assertEqual(prs_a, [101, 102, 103])
        self.assertEqual(int_a, [101, 102])
        prompt_a = rtogc.build_round_owner_prompt(ctx, "A", ra_mod=ra)
        self.assertIn("- Included PRs: #101, #102, #103\n", prompt_a)
        self.assertNotIn("Showing ", prompt_a)

    def test_overlapping_files_in_same_domain_keeps_all_impacting_prs(self) -> None:
        # Both PR #201 and PR #202 touch the exact same file `crates/mod_b/lib.rs`.
        # PR #201 edits line 1, PR #202 appends a new function so git merge succeeds cleanly
        # while both PRs overlap on the same file path.
        (self.repo / "crates/mod_b/lib.rs").write_text(
            "pub fn b1() -> u32 { 1 }\n\n\n\n\npub fn b2() -> u32 { 2 }\n",
            encoding="utf-8",
        )
        _git_run(self.repo, "add", "crates/mod_b/lib.rs")
        _git_run(self.repo, "commit", "-m", "chore: multi-fn mod_b")
        self.base_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()

        sha_201 = self._make_pr_branch(
            "pr-201",
            {"crates/mod_b/lib.rs": "pub fn b1() -> u32 { 201 }\n\n\n\n\npub fn b2() -> u32 { 2 }\n"},
            "feat: pr 201 mod_b",
        )
        sha_202 = self._make_pr_branch(
            "pr-202",
            {"crates/mod_b/lib.rs": "pub fn b1() -> u32 { 1 }\n\n\n\n\npub fn b2() -> u32 { 202 }\n"},
            "feat: pr 202 mod_b overlapping file",
        )
        sha_203 = self._make_pr_branch(
            "pr-203",
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 203 }\n"},
            "feat: pr 203 mod_c",
        )
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-bbbb2222", [sha_201, sha_202, sha_203]
        )
        ctx = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-bbbb2222",
            last_good_sha=head_sha,
            accepted=[201, 202, 203],
            integrated_pr_nums=[],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={201: sha_201, 202: sha_202, 203: sha_203},
        )

        # Must NOT fail or drop either PR due to overlapping file `crates/mod_b/lib.rs`.
        prs_b, _ = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "B")
        self.assertEqual(prs_b, [201, 202])
        prs_c, _ = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "C")
        self.assertEqual(prs_c, [203])

    def test_fail_closed_retains_pr_when_head_sha_missing_or_diff_fails(self) -> None:
        sha_301 = self._make_pr_branch("pr-301", {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 301 }\n"}, "feat: pr 301")
        sha_302 = self._make_pr_branch("pr-302", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 302 }\n"}, "feat: pr 302")
        sha_303 = self._make_pr_branch("pr-303", {"crates/mod_c/extra.rs": "pub fn c2() -> u32 { 303 }\n"}, "feat: pr 303")
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-cccc3333", [sha_301, sha_302, sha_303]
        )

        # Case 1: PR #303 missing head_sha -> conservatively retained in Owner B's scoped list.
        ctx_missing = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-cccc3333",
            last_good_sha=head_sha,
            accepted=[301, 302, 303],
            integrated_pr_nums=[303],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={301: sha_301, 302: sha_302},
        )
        prs_b_missing, int_b_missing = rtogc.scope_stage1_pr_numbers_for_owner(ctx_missing, "B")
        self.assertEqual(prs_b_missing, [301, 303])
        self.assertEqual(int_b_missing, [303])

        # Case 2: diff resolution fails for PR #303 -> conservatively retained in Owner B's scoped list.
        ctx_full_shas = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-cccc3333",
            last_good_sha=head_sha,
            accepted=[301, 302, 303],
            integrated_pr_nums=[303],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={301: sha_301, 302: sha_302, 303: sha_303},
        )
        orig_collect = rtogc.collect_pr_git_raw_diff_entries

        def _flaky_collect(repo_root: Path, b_sha: str, h_sha: str, **kw: Any) -> Any:
            if h_sha == sha_303:
                return None
            return orig_collect(repo_root, b_sha, h_sha, **kw)

        with mock.patch.object(rtogc, "collect_pr_git_raw_diff_entries", side_effect=_flaky_collect):
            prs_b_fail, int_b_fail = rtogc.scope_stage1_pr_numbers_for_owner(ctx_full_shas, "B")
        self.assertEqual(prs_b_fail, [301, 303])
        self.assertEqual(int_b_fail, [303])

    def test_prompt_core_spec_sha256_unchanged_after_scoping(self) -> None:
        sha_401 = self._make_pr_branch("pr-401", {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 401 }\n"}, "feat: pr 401")
        sha_402 = self._make_pr_branch("pr-402", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 402 }\n"}, "feat: pr 402")
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-dddd4444", [sha_401, sha_402]
        )
        ctx_scoped = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-dddd4444",
            last_good_sha=head_sha,
            accepted=[401, 402],
            integrated_pr_nums=[],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={401: sha_401, 402: sha_402},
        )
        ctx_unscoped = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-dddd4444",
            last_good_sha=head_sha,
            accepted=[401, 402],
            integrated_pr_nums=[],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={},  # No head SHAs -> keeps full batch (pre-scoping baseline).
        )

        prompt_b_scoped = rtogc.build_round_owner_prompt(ctx_scoped, "B", ra_mod=ra)
        prompt_b_unscoped = rtogc.build_round_owner_prompt(ctx_unscoped, "B", ra_mod=ra)
        self.assertIn("Showing 1/2 batch PRs impacting Owner B", prompt_b_scoped)
        self.assertNotIn("Showing ", prompt_b_unscoped)

        core_sha_scoped = rtos.prompt_core_spec_sha256(prompt_b_scoped, release_sha=head_sha)
        core_sha_unscoped = rtos.prompt_core_spec_sha256(prompt_b_unscoped, release_sha=head_sha)
        self.assertIsNotNone(core_sha_scoped)
        self.assertEqual(core_sha_scoped, core_sha_unscoped)

    def test_cmd_and_issue_collectors_produce_identical_expected_prompt_sha_and_keep_full_expected_pr_numbers(
        self,
    ) -> None:
        sha_501 = self._make_pr_branch("pr-501", {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 501 }\n"}, "feat: pr 501")
        sha_502 = self._make_pr_branch("pr-502", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 502 }\n"}, "feat: pr 502")
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-eeee5555", [sha_501, sha_502]
        )
        ctx = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-eeee5555",
            last_good_sha=head_sha,
            accepted=[501, 502],
            integrated_pr_nums=[501],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={501: sha_501, 502: sha_502},
        )

        # 1. Capture Stage 1 prompts and expected_pr_numbers from collect_cmd_owner_approvals.
        cmd_prompt_shas: Dict[str, str] = {}
        captured_expected_pr_numbers: Optional[List[int]] = None

        def _fake_dispatch_stage1(**kwargs: Any) -> List[Tuple[str, Any, Optional[Dict[str, Any]]]]:
            nonlocal captured_expected_pr_numbers
            captured_expected_pr_numbers = list(kwargs.get("expected_pr_numbers") or ())
            out = []
            for oid, prompt_text in kwargs["owner_prompts"]:
                cmd_prompt_shas[oid] = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
                out.append(
                    (
                        oid,
                        ra.OwnerApproval(
                            owner=oid,
                            release_sha=head_sha,
                            session_id=f"11111111-1111-4111-8111-11111111111{oid.lower()}",
                            verdict="APPROVE",
                            rejected_prs=(),
                            summary=f"Verified Owner {oid} scope.",
                            batch_block=False,
                        ),
                        None,
                    )
                )
            return out

        def _fake_eval_owner(**kwargs: Any) -> Tuple[Any, Optional[Dict[str, Any]]]:
            return (
                ra.OwnerApproval(
                    owner="A",
                    release_sha=head_sha,
                    session_id="22222222-2222-4222-8222-222222222222",
                    verdict="APPROVE",
                    rejected_prs=(),
                    summary="Chief verified full batch.",
                    batch_block=False,
                ),
                None,
            )

        rtogc.collect_cmd_owner_approvals(
            ctx,
            chatgpt_eval_cmd="echo noop",
            session_db=str(self.session_db),
            pr_worker_sessions=(),
            approval_diagnostics=[],
            verify_owner_session_fn=lambda *a, **k: (True, "OK"),
            find_verified_owner_session_fn=lambda *a, **k: None,
            owner_max_workers=2,
            owner_retry_attempts=1,
            owner_retry_delay_seconds=0.0,
            fallback_eval_cmd=None,
            sleep_fn=lambda _: None,
            ra_mod=ra,
            dispatch_stage1_fn=_fake_dispatch_stage1,
            eval_owner_fn=_fake_eval_owner,
            append_diag_fn=lambda *a, **k: None,
        )
        self.assertEqual(captured_expected_pr_numbers, [501, 502])

        # 2. Capture Stage 1 expected_prompt_sha256 from collect_issue_owner_approvals.
        issue_prompt_shas: Dict[str, str] = {}
        sid_b = "33333333-3333-4333-8333-33333333333b"
        sid_c = "33333333-3333-4333-8333-33333333333c"
        fake_comments = [
            {"body": _make_eq_reply("B", head_sha, "APPROVE", session_id=sid_b)},
            {"body": _make_eq_reply("C", head_sha, "APPROVE", session_id=sid_c)},
        ]

        class _FakeGh:
            def _run_with_transient_retry(self, cmd: List[str]) -> str:
                return json.dumps([fake_comments])

        def _fake_verify_issue(
            db_path: Path,
            sid: str,
            sha: str,
            *,
            expected_owner: str,
            expected_approval: Any,
            comment_body: str,
            expected_prompt_sha256: str,
        ) -> Tuple[bool, str]:
            issue_prompt_shas[expected_owner] = expected_prompt_sha256
            return True, "OK"

        rtogc.collect_issue_owner_approvals(
            ctx,
            gh=_FakeGh(),
            repo="oahcom/AiMemoryBrainArchitecture",
            approval_issue=999,
            session_db=str(self.session_db),
            approval_diagnostics=[],
            verify_owner_session_fn=_fake_verify_issue,
            ra_mod=ra,
            record_diag_fn=lambda *a, **k: None,
        )

        self.assertEqual(set(cmd_prompt_shas.keys()), {"B", "C"})
        self.assertEqual(cmd_prompt_shas["B"], issue_prompt_shas["B"])
        self.assertEqual(cmd_prompt_shas["C"], issue_prompt_shas["C"])

    def test_pure_delete_and_cross_dir_rename_hit_old_and_new_domain_owners(self) -> None:
        (self.repo / "crates/mod_b/obsolete.rs").write_text("pub fn old() -> u32 { 1 }\n", encoding="utf-8")
        (self.repo / "crates/mod_b/portable.rs").write_text("pub fn move_me() -> u32 { 2 }\n", encoding="utf-8")
        _git_run(self.repo, "add", "crates/mod_b/obsolete.rs", "crates/mod_b/portable.rs")
        _git_run(self.repo, "commit", "-m", "chore: seed delete and rename targets")
        self.base_sha = _git_run(self.repo, "rev-parse", "HEAD").lower()

        _git_run(self.repo, "checkout", "-B", "pr-601", self.base_sha)
        _git_run(self.repo, "rm", "crates/mod_b/obsolete.rs")
        _git_run(self.repo, "commit", "-m", "refactor: delete obsolete mod_b file")
        sha_601 = _git_run(self.repo, "rev-parse", "HEAD").lower()

        _git_run(self.repo, "checkout", "-B", "pr-602", self.base_sha)
        _git_run(self.repo, "mv", "crates/mod_b/portable.rs", "crates/mod_c/portable.rs")
        _git_run(self.repo, "commit", "-m", "refactor: move portable across domains")
        sha_602 = _git_run(self.repo, "rev-parse", "HEAD").lower()

        sha_603 = self._make_pr_branch("pr-603", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 603 }\n"}, "feat: pr 603")
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-ffff6666", [sha_601, sha_602, sha_603]
        )
        ctx = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-ffff6666",
            last_good_sha=head_sha,
            accepted=[601, 602, 603],
            integrated_pr_nums=[601, 602],
            changed_files=changed_files,
            impacted_module_owners=["B", "C"],
            pr_head_shas={601: sha_601, 602: sha_602, 603: sha_603},
        )
        prs_b, int_b = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "B")
        prs_c, int_c = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "C")
        self.assertEqual(prs_b, [601, 602])
        self.assertEqual(int_b, [601, 602])
        self.assertEqual(prs_c, [602, 603])
        self.assertEqual(int_c, [602])

    def test_empty_scoped_result_stays_empty_when_all_diffs_resolved(self) -> None:
        sha_701 = self._make_pr_branch("pr-701", {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 701 }\n"}, "feat: pr 701")
        sha_702 = self._make_pr_branch("pr-702", {"crates/mod_c/extra.rs": "pub fn c2() -> u32 { 702 }\n"}, "feat: pr 702")
        head_sha, changed_files = self._build_staging_branch(
            "release-staging/split-2026-12-15-7777aaaa", [sha_701, sha_702]
        )
        ctx = self._make_ctx(
            staging_branch="release-staging/split-2026-12-15-7777aaaa",
            last_good_sha=head_sha,
            accepted=[701, 702],
            integrated_pr_nums=[701],
            changed_files=[*changed_files, "crates/mod_b/lib.rs"],
            impacted_module_owners=["B", "C"],
            pr_head_shas={701: sha_701, 702: sha_702},
        )
        prs_b, int_b = rtogc.scope_stage1_pr_numbers_for_owner(ctx, "B")
        self.assertEqual(prs_b, [])
        self.assertEqual(int_b, [])
        prompt_b = rtogc.build_round_owner_prompt(ctx, "B", ra_mod=ra)
        self.assertIn("- Included PRs: (none)\n", prompt_b)
        self.assertNotIn("#701", prompt_b)
        self.assertNotIn("#702", prompt_b)
        self.assertIn("crates/mod_b/lib.rs", prompt_b)


if __name__ == "__main__":
    unittest.main()
