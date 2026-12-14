"""Regression tests for P0-A (A-I owner contract & baseline prohibition guard)
and P0-B (PR-level pre-merge Target Base Branch / PR Head Branch / PR HEAD SHA header).
"""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_approval as ra
from scripts.ci import release_approval_roster as roster
from scripts.ci import release_train_evidence as rte
from scripts.ci import release_train_gemini_receipts as rtgr
from scripts.ci import release_train_owner_state as rtos
from scripts.ci import release_train_pr_owner_gate as pr_gate

REPO_ROOT = Path(__file__).resolve().parents[2]


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_temp_git_repo(tmp_repo: Path) -> None:
    _git(tmp_repo, "init", "-b", "main")
    _git(tmp_repo, "config", "user.email", "test@example.com")
    _git(tmp_repo, "config", "user.name", "Test User")
    _git(tmp_repo, "remote", "add", "origin", "https://github.com/oahcom/AiMemoryBrainArchitecture.git")


def _make_11q_approve_reply(owner: str, sha: str, sid: str) -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/memory-domain/src/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, 12)
    )
    return (
        f"{q_lines}\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        "verdict: APPROVE\n"
        "rejected_prs: none\n"
        "summary: Verified domain invariants on exact PR HEAD SHA.\n"
    )


class TestP0AOwnerContractAndProhibitionGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()

    def test_production_registry_is_a_to_k_v2_with_zero_orphans_on_ci_and_test_paths(self) -> None:
        self.assertEqual(set(self.config["owners"].keys()), set("ABCDEFGHIJK"))
        self.assertIn("J", self.config["owners"])
        self.assertIn("K", self.config["owners"])

        ci_and_test_paths = [
            ".github/workflows/ci.yml",
            "scripts/ci/release_train_pr_owner_gate.py",
            "tests/integration/smoke.rs",
            "12-testing-and-acceptance/plan.md",
            "docs/en/12-testing-and-acceptance/plan.md",
            "docs/zh-CN/12-testing-and-acceptance/plan.md",
            "crates/memory-domain/src/lib.rs",
            "crates/bmcp-server/src/handler.rs",
        ]
        self.assertEqual(roster.find_orphan_paths(ci_and_test_paths, self.config), [])
        impacted, chief = ra.resolve_impacted_owners(ci_and_test_paths, self.config)
        self.assertEqual(chief, "A")
        self.assertEqual(impacted, ["B", "H", "J", "K"])

    def test_all_registered_a_to_k_baseline_prompts_pass_assembly_guard(self) -> None:
        sha = "a" * 40
        base = "b" * 40
        for oid in "ABCDEFGHIJK":
            prompt = ra.build_owner_review_prompt(
                REPO_ROOT,
                oid,
                self.config,
                release_branch="release/2026-12-14",
                release_sha=sha,
                base_sha=base,
                pr_numbers=(4182,),
                changed_files=("crates/memory-domain/src/lib.rs",),
                diff_summary="",
                slim_prompt=True,
            )
            self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)

    def test_baseline_prompt_prohibition_guard_blocks_forbidden_directives_fail_closed(self) -> None:
        prohibited_samples = [
            (
                "zh_forbid_exact",
                "## 中文\n- 严禁输出 `AIMBA_RELEASE_APPROVAL` 审批区块。\n",
            ),
            (
                "zh_aimba_main_j_k_excerpt",
                "## 中文\n- **非审批型横切专家角色**：你**不是**注册的发布/模块 Owner，**不具备**正式 `AIMBA_RELEASE_APPROVAL` 发布审批权。严禁自赋或输出 `AIMBA_RELEASE_APPROVAL` 审批区块。\n",
            ),
            (
                "en_not_registered_approver",
                "## English\nYou are not a registered release approver and must only provide advisory notes.\n",
            ),
            (
                "en_aimba_main_j_k_excerpt",
                "## English\nYou are **NOT** a registered Release/Module Owner in `scripts/ci/config/release-owners.json` (which registers only Owners **A–I**). You hold **no** formal `AIMBA_RELEASE_APPROVAL` release-approval authority. Never emit `AIMBA_RELEASE_APPROVAL`.\n",
            ),
        ]
        for label, bad_prompt in prohibited_samples:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmpdir:
                tmp_repo = Path(tmpdir)
                _init_temp_git_repo(tmp_repo)
                global_rel = self.config["global_contract_path"]
                (tmp_repo / global_rel).parent.mkdir(parents=True, exist_ok=True)
                (tmp_repo / global_rel).write_text("# Global Contract v2\n", encoding="utf-8")
                bad_rel = "14-ai-development/prompts/owners/B/owner-session-v3.md"
                (tmp_repo / bad_rel).parent.mkdir(parents=True, exist_ok=True)
                (tmp_repo / bad_rel).write_text(bad_prompt, encoding="utf-8")
                _git(tmp_repo, "add", ".")
                _git(tmp_repo, "commit", "-m", "chore: baseline with forbidden owner prompt")
                base_sha = _git(tmp_repo, "rev-parse", "HEAD").lower()

                for trusted_ref in (None, base_sha):
                    with self.assertRaisesRegex(ValueError, "Baseline prompt contract conflict for registered Owner B"):
                        ra.build_owner_review_prompt(
                            tmp_repo,
                            "B",
                            self.config,
                            release_branch="release/2026-12-14",
                            release_sha="c" * 40,
                            base_sha=base_sha,
                            pr_numbers=(4182,),
                            changed_files=("crates/memory-domain/src/lib.rs",),
                            diff_summary="",
                            trusted_ref=trusted_ref,
                            slim_prompt=True,
                        )


class TestP0BPrPreMergeShaHeaderAndPhase2Parity(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()

    def test_pr_premerge_prompt_separates_target_base_branch_from_pr_head_branch_and_sha(self) -> None:
        base_sha = "1" * 40
        head_sha = "2" * 40
        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "B",
            self.config,
            release_branch="release/2026-12-14",
            pr_head_branch="feat/memory-domain-fix-4182",
            release_sha=head_sha,
            base_sha=base_sha,
            pr_numbers=(4182,),
            changed_files=("crates/memory-domain/src/lib.rs",),
            diff_summary="",
            slim_prompt=True,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertIn("- Target Base Branch: `release/2026-12-14`\n", prompt)
        self.assertIn("- PR Head Branch: `feat/memory-domain-fix-4182`\n", prompt)
        self.assertIn(f"- PR HEAD SHA (must match verbatim): `{head_sha}`\n", prompt)
        self.assertIn(f"- Exact Diff Range (`base..head`): `{base_sha}..{head_sha}`\n", prompt)
        self.assertIn("## Changed Files (`release/2026-12-14..feat/memory-domain-fix-4182`)\n", prompt)
        self.assertIn("- PR Pre-Merge Gate Context:", prompt)
        self.assertIn("OPEN pre-merge PR", prompt)
        self.assertIn("NOT yet merged into `release/2026-12-14`", prompt)
        self.assertIn("do NOT compare against the remote HEAD of `release/2026-12-14`", prompt)
        self.assertIn("RELEASE SHA MISMATCH", prompt)
        self.assertNotIn("- Candidate Branch:", prompt)
        self.assertNotIn("- Candidate HEAD SHA (must match verbatim):", prompt)
        self.assertNotIn("already merged with the included PRs", prompt)

    def test_phase2_branch_level_prompt_contract_is_unchanged(self) -> None:
        base_sha = "1" * 40
        release_sha = "3" * 40
        prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "B",
            self.config,
            release_branch="release-staging/2026-12-14",
            release_sha=release_sha,
            base_sha=base_sha,
            pr_numbers=(4182,),
            changed_files=("crates/memory-domain/src/lib.rs",),
            diff_summary="",
            slim_prompt=True,
            repo="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertIn("- Candidate Branch: `release-staging/2026-12-14`\n", prompt)
        self.assertIn(f"- Candidate HEAD SHA (must match verbatim): `{release_sha}`\n", prompt)
        self.assertIn("## Changed Files (`main..release-staging/2026-12-14`)\n", prompt)
        self.assertIn("- Release Train Context: `release-staging/2026-12-14` is the pre-promotion staging branch", prompt)
        self.assertNotIn("- Target Base Branch:", prompt)
        self.assertNotIn("- PR Head Branch:", prompt)
        self.assertNotIn("- PR HEAD SHA (must match verbatim):", prompt)
        self.assertNotIn("- PR Pre-Merge Gate Context:", prompt)

    def test_pr_owner_gate_passes_head_ref_name_and_fallback_to_build_preflight_plan(self) -> None:
        base_sha = "1" * 40
        head_sha = "2" * 40
        main_sha = "4" * 40
        captured_calls: list[dict[str, object]] = []

        def _fake_plan(**kwargs: object) -> dict[str, object]:
            captured_calls.append(dict(kwargs))
            return {"prompts": {}}

        def _fake_subproc(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{main_sha}\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as tmpdir:
            repo_root = Path(tmpdir)
            for pr_head, expected_head in (
                ("feat/owner-b-fix", "feat/owner-b-fix"),
                ("", "refs/pull/4182/head"),
            ):
                captured_calls.clear()
                pr_obj = {
                    "number": 4182,
                    "title": "fix(memory-domain): invariant",
                    "baseRefName": "release/2026-12-14",
                    "headRefName": pr_head,
                    "baseRefOid": base_sha,
                    "headRefOid": head_sha,
                }
                with mock.patch.object(pr_gate.subprocess, "run", side_effect=_fake_subproc), \
                     mock.patch.object(pr_gate, "_gh_api_paginate_list", return_value=[{"filename": "crates/memory-domain/src/lib.rs"}]), \
                     mock.patch.object(preflight, "build_preflight_plan", side_effect=_fake_plan):
                    outcome = pr_gate._default_run_owner_review(
                        "oahcom/AiMemoryBrainArchitecture",
                        pr_obj,
                        eval_cmd="echo ok",
                        repo_root=repo_root,
                    )
                self.assertEqual(outcome.status, "passed")
                self.assertEqual(len(captured_calls), 1)
                self.assertEqual(captured_calls[0]["release_branch"], "release/2026-12-14")
                self.assertEqual(captured_calls[0]["pr_head_branch"], expected_head)

    def test_pr_level_receipt_reuses_into_phase2_branch_review_via_domain_scope_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            repo = root / "repo"
            repo.mkdir()
            _init_temp_git_repo(repo)
            for rel in (
                self.config["global_contract_path"],
                self.config["owners"]["B"]["prompt_path"],
                self.config["owners"]["K"]["prompt_path"],
            ):
                dst = repo / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((REPO_ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")
            (repo / "crates/memory-domain/src/lib.rs").parent.mkdir(parents=True, exist_ok=True)
            (repo / "crates/memory-domain/src/lib.rs").write_text("pub fn v() -> u32 { 1 }\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: base")
            base_sha = _git(repo, "rev-parse", "HEAD").lower()

            (repo / "crates/memory-domain/src/lib.rs").write_text("pub fn v() -> u32 { 2 }\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat: pr 4182 change")
            pr_head_sha = _git(repo, "rev-parse", "HEAD").lower()

            plan = preflight.build_preflight_plan(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_root=repo,
                pr_number=4182,
                base_sha=base_sha,
                head_sha=pr_head_sha,
                changed_files=["crates/memory-domain/src/lib.rs"],
                pr_title="feat: pr 4182",
                release_branch="release/2026-12-14",
                pr_head_branch="feat/pr-4182",
                layer="2",
                config=self.config,
            )
            pr_entry = plan["prompts"]["owner_B"]
            pr_prompt = pr_entry["prompt"]
            fp = pr_entry["domain_scope_fingerprint"]
            self.assertIsNotNone(fp)
            self.assertIn("- Target Base Branch: `release/2026-12-14`\n", pr_prompt)
            self.assertIn("- PR Head Branch: `feat/pr-4182`\n", pr_prompt)
            self.assertIn(f"PR Candidate HEAD SHA (bind `release_sha` verbatim to this PR head commit; this is the unmerged PR branch HEAD, NOT the current tip of `release/2026-12-14` — do NOT reject because `release/2026-12-14` has moved ahead): `{pr_head_sha}`\n", pr_prompt)
            self.assertEqual(rtos._extract_domain_scope_binding(pr_prompt), (base_sha, pr_head_sha, fp))

            # Persist a verified receipt from the PR-level pre-merge prompt into a real SQLite receipts DB.
            session_db = root / "work-items.sqlite3"
            session_db.touch()
            receipts_db = rtgr.receipts_db_path_for(session_db)
            archives_dir = receipts_db.parent / rtgr.ARCHIVES_DIR_NAME
            sid = "91111111-1111-4111-8111-111111111111"
            now_t = time.time()
            created_at = datetime.fromtimestamp(now_t - 20.0, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
            reply_text = _make_11q_approve_reply("B", pr_head_sha, sid)
            arch_path, reply_sha, arch_size = rtgr._write_immutable_archive(archives_dir, sid, reply_text)
            conn = rtgr._init_receipts_db(receipts_db)
            try:
                conn.execute(
                    """INSERT INTO gemini_owner_receipts
                       (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                        provider,model,mode,bridge_url,bridge_chat_id,created_at)
                       VALUES(?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','c1',?)""",
                    (sid, pr_prompt, hashlib.sha256(pr_prompt.encode("utf-8")).hexdigest(), reply_sha, arch_path, reply_sha, arch_size, created_at),
                )
                conn.commit()
            finally:
                conn.close()

            # Build Phase 2 branch-level prompt (Candidate Branch / Candidate HEAD SHA) with identical domain scope.
            phase2_prompt = ra.build_owner_review_prompt(
                repo,
                "B",
                self.config,
                release_branch="release-staging/split-2026-12-14-abcd1234",
                release_sha=pr_head_sha,
                base_sha=base_sha,
                pr_numbers=(4182,),
                changed_files=("crates/memory-domain/src/lib.rs",),
                diff_summary="",
                trusted_ref=base_sha,
                domain_scoped=True,
                slim_prompt=True,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
            )
            self.assertIn("- Candidate Branch: `release-staging/split-2026-12-14-abcd1234`\n", phase2_prompt)
            self.assertIn(f"- Candidate HEAD SHA (must match verbatim): `{pr_head_sha}`\n", phase2_prompt)

            hit = rtos.find_reusable_owner_approval_in_receipts(
                session_db,
                release_sha=pr_head_sha,
                expected_owner="B",
                expected_prompt=phase2_prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=base_sha,
                domain_scope_fingerprint=fp,
                repo="oahcom/AiMemoryBrainArchitecture",
                now_ts=now_t,
            )
            self.assertIsNotNone(hit, "PR-level pre-merge approval receipt should reuse cleanly into Phase 2")
            assert hit is not None
            self.assertEqual(hit[0].owner, "B")
            self.assertEqual(hit[0].session_id, sid)
            self.assertEqual(hit[0].verdict, "APPROVE")


if __name__ == "__main__":
    unittest.main()
