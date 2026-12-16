#!/usr/bin/env python3
"""Unit tests for release approval global contract v2 and six-field verdict schema."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_approval as ra  # noqa: E402
import pr_preflight_cli  # noqa: E402
import release_train_owner_state as owner_state  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40
BASE_SHA = "b" * 40


class ReleaseApprovalContractV2TestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()

    def test_active_owner_prompts_reference_global_contract_v2_without_v1_bans(self) -> None:
        expected_versions = {
            "A": "owner-session-v2.md",
            "B": "owner-session-v3.md",
            "C": "owner-session-v2.md",
            "D": "owner-session-v3.md",
            "E": "owner-session-v2.md",
            "F": "owner-session-v2.md",
            "G": "owner-session-v2.md",
            "H": "owner-session-v2.md",
            "I": "owner-session-v3.md",
            "J": "owner-session-v2.md",
            "K": "owner-session-v2.md",
        }
        self.assertEqual(
            self.config.get("global_contract_path"),
            "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md",
        )
        for owner_id, expected_name in expected_versions.items():
            prompt_rel = self.config["owners"][owner_id]["prompt_path"]
            self.assertTrue(prompt_rel.endswith(f"/{expected_name}"), f"Owner {owner_id}: {prompt_rel}")
            content = (REPO_ROOT / prompt_rel).read_text(encoding="utf-8")
            self.assertIn("chatgpt-session-contract-v2.en.md", content)
            self.assertIn("chatgpt-session-contract-v2.zh-CN.md", content)
            self.assertIn("AIMBA_RELEASE_APPROVAL", content)
            self.assertNotIn("chatgpt-session-contract-v1.md", content)
            self.assertNotIn("Do not use API keys, Codex, other models", content)
            self.assertNotIn("禁止使用 API Key、Codex、其他模型", content)
            self.assertNotIn("Do not claim that a GitHub event or Ubuntu runner can invoke ChatGPT", content)
            self.assertNotIn("不得声称 GitHub 事件或 Ubuntu Runner 可以调用 ChatGPT", content)

    def test_build_prompt_prepends_global_contract_v2_from_trusted_ref(self) -> None:
        import json, tempfile

        # Real repo working tree prepends actual Global Contract v2
        prompt_real = ra.build_owner_review_prompt(
            REPO_ROOT,
            "D",
            self.config,
            release_branch="release/2026-12-05",
            release_sha=SHA,
            pr_numbers=[2801],
            changed_files=["crates/memory-store/src/lib.rs"],
            diff_summary="1 file changed",
        )
        self.assertIn("CHATGPT-GLOBAL-002", prompt_real)
        self.assertTrue(prompt_real.startswith("你是 Owner D"))
        self.assertLess(
            prompt_real.index("## 候选范围与变更"),
            prompt_real.index("CHATGPT-GLOBAL-002"),
        )
        self.assertLess(
            prompt_real.index("## 架构红线与领域职责"),
            prompt_real.index("CHATGPT-GLOBAL-002"),
        )

        # Trusted Git ref prevents working-tree tampering of global_contract_path
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
            (repo / "scripts" / "ci" / "config").mkdir(parents=True, exist_ok=True)
            (repo / "prompts").mkdir(parents=True, exist_ok=True)
            (repo / "prompts" / "global_v2.md").write_text("TRUSTED_GLOBAL_V2_CONTRACT", encoding="utf-8")
            (repo / "prompts" / "owner_b.md").write_text("TRUSTED_OWNER_B_V3", encoding="utf-8")
            (repo / "scripts" / "ci" / "config" / "release-owners.json").write_text(
                json.dumps({
                    "global_contract_path": "prompts/global_v2.md",
                    "chief_owner": "A",
                    "owners": {"B": {"role": "Core", "path_prefixes": ["crates/"], "prompt_path": "prompts/owner_b.md"}},
                }),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "main"], cwd=repo, check=True, capture_output=True)
            main_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Tamper global contract in working tree
            (repo / "prompts" / "global_v2.md").write_text("EVIL_GLOBAL_CONTRACT", encoding="utf-8")

            cfg = ra.load_release_owners_from_git(repo, main_sha)
            prompt = ra.build_owner_review_prompt(
                repo,
                "B",
                cfg,
                release_branch="release/2026-12-05",
                release_sha=SHA,
                pr_numbers=[101],
                changed_files=["crates/lib.rs"],
                diff_summary="1 file changed",
                trusted_ref=main_sha,
            )
            self.assertIn("TRUSTED_GLOBAL_V2_CONTRACT", prompt)
            self.assertNotIn("EVIL_GLOBAL_CONTRACT", prompt)
            self.assertLess(
                prompt.index("TRUSTED_GLOBAL_V2_CONTRACT"),
                prompt.index("TRUSTED_OWNER_B_V3"),
            )

            # Path traversal in global_contract_path must Fail-Closed
            bad_cfg = {
                "global_contract_path": "../escape.md",
                "chief_owner": "A",
                "owners": {"B": {"role": "Core", "prompt_path": "prompts/owner_b.md"}},
            }
            with self.assertRaises(ValueError):
                ra.build_owner_review_prompt(
                    repo,
                    "B",
                    bad_cfg,
                    release_branch="release/2026-12-05",
                    release_sha=SHA,
                    pr_numbers=[101],
                    changed_files=["crates/lib.rs"],
                    diff_summary="1 file changed",
                    trusted_ref=main_sha,
                )

    def test_build_prompt_global_contract_fallback_and_missing_explicit_fail_closed(self) -> None:
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "prompts").mkdir(parents=True, exist_ok=True)
            (repo / "prompts" / "owner_b.md").write_text("OWNER_B_BODY", encoding="utf-8")

            # Omitted global_contract_path + missing default file -> uses v2 fallback
            cfg_no_global = {
                "chief_owner": "A",
                "owners": {"B": {"role": "Core", "prompt_path": "prompts/owner_b.md"}},
            }
            prompt_fb = ra.build_owner_review_prompt(
                repo,
                "B",
                cfg_no_global,
                release_branch="release/2026-12-05",
                release_sha=SHA,
                pr_numbers=[101],
                changed_files=["crates/lib.rs"],
                diff_summary="1 file changed",
            )
            self.assertIn("全局 ChatGPT 会话契约 v2（权威基线）", prompt_fb)
            self.assertLess(
                prompt_fb.index("全局 ChatGPT 会话契约 v2（权威基线）"),
                prompt_fb.index("OWNER_B_BODY"),
            )

            # Explicit global_contract_path pointing to missing file -> Fail-Closed (FileNotFoundError)
            cfg_missing = {
                "global_contract_path": "prompts/does_not_exist.md",
                "chief_owner": "A",
                "owners": {"B": {"role": "Core", "prompt_path": "prompts/owner_b.md"}},
            }
            with self.assertRaises(FileNotFoundError):
                ra.build_owner_review_prompt(
                    repo,
                    "B",
                    cfg_missing,
                    release_branch="release/2026-12-05",
                    release_sha=SHA,
                    pr_numbers=[101],
                    changed_files=["crates/lib.rs"],
                    diff_summary="1 file changed",
                )

    def test_required_six_fields_and_approve_rejected_prs_fail_closed(self) -> None:
        sid = "66666666-6666-4666-8666-666666666666"
        # Missing rejected_prs -> Fail-Closed
        missing_rej = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nsummary: ok\n"
        )
        p1, r1 = ra.parse_owner_approval(
            missing_rej, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNone(p1)
        self.assertIn("missing required field", r1)
        self.assertIn("rejected_prs", r1)

        # Missing summary -> Fail-Closed
        missing_sum = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: none\n"
        )
        p2, r2 = ra.parse_owner_approval(
            missing_sum, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNone(p2)
        self.assertIn("missing required field", r2)
        self.assertIn("summary", r2)

        # Empty summary -> Fail-Closed
        empty_sum = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: none\nsummary:   \n"
        )
        p3, r3 = ra.parse_owner_approval(
            empty_sum, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNone(p3)
        self.assertIn("empty summary", r3)

        # Empty rejected_prs -> Fail-Closed
        empty_rej = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs:   \nsummary: verified schema and tests\n"
        )
        p4, r4 = ra.parse_owner_approval(
            empty_rej, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNone(p4)
        self.assertIn("empty rejected_prs", r4)

        # APPROVE with non-canonical rejected_prs -> Fail-Closed
        non_canon_rej = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: pending\nsummary: verified schema and tests\n"
        )
        p5, r5 = ra.parse_owner_approval(
            non_canon_rej, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNone(p5)
        self.assertIn("requires rejected_prs to be", r5)

        # APPROVE with empty-list canonical value [] -> PASS
        empty_list_ok = (
            f"AIMBA_RELEASE_APPROVAL:\nowner: D\nrelease_sha: {SHA}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: []\nsummary: verified schema and tests\n"
        )
        p6, r6 = ra.parse_owner_approval(
            empty_list_ok, expected_owner="D", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True
        )
        self.assertIsNotNone(p6, r6)
        assert p6 is not None
        self.assertEqual(p6.verdict, "APPROVE")
        self.assertEqual(p6.rejected_prs, ())

    def test_global_contract_v2_and_owner_jk_authority(self) -> None:
        zh_text = (REPO_ROOT / "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md").read_text(
            encoding="utf-8"
        )
        en_text = (REPO_ROOT / "14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md").read_text(
            encoding="utf-8"
        )
        for text, label in ((zh_text, "zh-CN"), (en_text, "en")):
            self.assertIn("Owner A–K", text, label)
            self.assertIn("release-owners.json", text, label)
            self.assertIn("Owner J", text, label)
            self.assertIn("Owner K", text, label)
            self.assertIn("AIMBA_RELEASE_APPROVAL:", text, label)
            self.assertIn("owners/README.md", text, label)
        self.assertNotIn("A–I 主理人审批", zh_text)
        self.assertNotIn("Owner A–I approvals", en_text)

        owner_a_text = (REPO_ROOT / "14-ai-development/prompts/owners/A/owner-session-v2.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("B–K", owner_a_text)

        for oid in ("J", "K"):
            prompt_path = REPO_ROOT / self.config["owners"][oid]["prompt_path"]
            self.assertTrue(prompt_path.name == "owner-session-v2.md", f"Owner {oid}: {prompt_path}")
            content = prompt_path.read_text(encoding="utf-8")
            self.assertIn("release-owners.json", content)
            self.assertIn(f"owners.{oid}.prompt_path", content)
            self.assertIn('output_contract: "AIMBA_RELEASE_APPROVAL"', content)
            self.assertIn("Stage 1 AIMBA_RELEASE_APPROVAL", content)
            self.assertIn("本 v2 提示词已在 AIMBA 仓库中就绪", content)
            self.assertFalse(ra._contains_release_approval_ban(content))

            rendered = ra.build_owner_review_prompt(
                REPO_ROOT,
                oid,
                self.config,
                release_branch="release/2026-12-14",
                release_sha=SHA,
                pr_numbers=[4008],
                changed_files=["scripts/ci/release_approval.py"],
                diff_summary="",
                base_sha=BASE_SHA,
                slim_prompt=True,
                pr_candidate_mode=True,
            )
            self.assertIn("Owner A–K", rendered)
            self.assertIn("严禁以“非 A–I 注册审批者”为由拒签", rendered)
            self.assertIn(f"owners.{oid}.prompt_path", rendered)
            self.assertIn("本 v2 提示词已在 AIMBA 仓库中就绪", rendered)
            self.assertIn(f"owner: {oid}", rendered)
            self.assertIn(f"release_sha: {SHA}", rendered)

    def test_pr_candidate_mode_vs_release_branch_mode_rendering(self) -> None:
        # 1) pr_candidate_mode=True with base_sha
        pr_prompt = ra.build_owner_review_prompt(
            REPO_ROOT,
            "J",
            self.config,
            release_branch="release/2026-12-14",
            release_sha=SHA,
            pr_numbers=[4008],
            changed_files=["scripts/ci/release_approval.py"],
            diff_summary="",
            base_sha=BASE_SHA,
            slim_prompt=True,
            domain_scope_fingerprint="c" * 64,
            repo="oahcom/AiMemoryBrainArchitecture",
            pr_candidate_mode=True,
        )
        self.assertIn("单 PR 合入前预审", pr_prompt)
        self.assertIn("- 目标基准分支：`release/2026-12-14`", pr_prompt)
        self.assertNotIn("- 候选分支：", pr_prompt)
        self.assertIn(
            "- PR 候选 HEAD SHA（将 `release_sha` 原样绑定至此未合入 PR 提交，"
            f"切勿因 `release/2026-12-14` 已向前推进而拒收）：`{SHA}`",
            pr_prompt,
        )
        self.assertIn(f"### 变更文件（`{BASE_SHA}..{SHA}`）\n", pr_prompt)
        self.assertNotIn("### 变更文件（`main..release/2026-12-14`）", pr_prompt)
        self.assertIn(f"AIMBA_RELEASE_APPROVAL:\nowner: J\nrelease_sha: {SHA}\n", pr_prompt)
        self.assertEqual(
            owner_state._extract_domain_scope_binding(pr_prompt),
            (BASE_SHA, SHA, "c" * 64),
        )
        self.assertIsNotNone(owner_state.prompt_core_spec_sha256(pr_prompt, release_sha=SHA))

        # 2) pr_candidate_mode=True without base_sha falls back cleanly on files_header
        pr_prompt_no_base = ra.build_owner_review_prompt(
            REPO_ROOT,
            "K",
            self.config,
            release_branch="release/2026-12-14",
            release_sha=SHA,
            pr_numbers=[4008],
            changed_files=["scripts/ci/release_approval.py"],
            diff_summary="1 file changed",
            pr_candidate_mode=True,
        )
        self.assertIn("- 目标基准分支：`release/2026-12-14`", pr_prompt_no_base)
        self.assertIn("### 变更文件（`main..release/2026-12-14`）\n", pr_prompt_no_base)

        # 3) Default pr_candidate_mode=False preserves Stage 1 & Stage 2 release-branch rendering verbatim
        for oid in ("J", "A"):
            rel_prompt = ra.build_owner_review_prompt(
                REPO_ROOT,
                oid,
                self.config,
                release_branch="release/2026-12-14",
                release_sha=SHA,
                pr_numbers=[4008],
                changed_files=["scripts/ci/release_approval.py"],
                diff_summary="",
                base_sha=BASE_SHA,
                domain_scope_fingerprint=("c" * 64 if oid != "A" else None),
            )
            self.assertNotIn("单 PR 合入前预审", rel_prompt)
            self.assertNotIn("- 目标基准分支：", rel_prompt)
            self.assertIn("- 候选分支：`release/2026-12-14`", rel_prompt)
            self.assertIn(f"- 候选 HEAD SHA（必须原样匹配）：`{SHA}`", rel_prompt)
            self.assertIn("### 变更文件（`main..release/2026-12-14`）\n", rel_prompt)
            if oid != "A":
                self.assertEqual(
                    owner_state._extract_domain_scope_binding(rel_prompt),
                    (BASE_SHA, SHA, "c" * 64),
                )

    def test_build_preflight_plan_end_to_end_uses_pr_candidate_mode(self) -> None:
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@local"], cwd=repo, check=True)
            shutil.copytree(REPO_ROOT / "14-ai-development" / "prompts", repo / "14-ai-development" / "prompts")
            (repo / "scripts" / "ci" / "config").mkdir(parents=True, exist_ok=True)
            shutil.copy2(
                REPO_ROOT / "scripts" / "ci" / "config" / "release-owners.json",
                repo / "scripts" / "ci" / "config" / "release-owners.json",
            )
            (repo / "scripts" / "ci" / "dummy.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=repo, check=True, capture_output=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            (repo / "scripts" / "ci" / "dummy.py").write_text("x = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-m", "pr head"], cwd=repo, check=True, capture_output=True)
            head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            plan = pr_preflight_cli.build_preflight_plan(
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_root=repo,
                pr_number=4008,
                base_sha=base_sha,
                head_sha=head_sha,
                changed_files=["scripts/ci/dummy.py"],
                release_branch="release/2026-12-14",
                layer="2",
                trusted_ref=base_sha,
            )
            self.assertIn("owner_J", plan["prompts"])
            self.assertIn("owner_K", plan["prompts"])
            for key in ("owner_J", "owner_K"):
                entry = plan["prompts"][key]
                prompt = entry["prompt"]
                self.assertIn("单 PR 合入前预审", prompt)
                self.assertIn("- 目标基准分支：`release/2026-12-14`", prompt)
                self.assertNotIn("- 候选分支：", prompt)
                self.assertIn(f"### 变更文件（`{base_sha}..{head_sha}`）\n", prompt)
                self.assertNotIn("### 变更文件（`main..release/2026-12-14`）", prompt)
                self.assertIn("Owner A–K", prompt)
                self.assertIn("严禁以“非 A–I 注册审批者”为由拒签", prompt)
                self.assertIn("本 v2 提示词已在 AIMBA 仓库中就绪", prompt)
                self.assertIn("### 核心不变量与高危检查点", prompt)
                self.assertIsNotNone(entry["prompt_core_spec_sha256"])
                self.assertEqual(
                    owner_state._extract_domain_scope_binding(prompt),
                    (base_sha, head_sha, entry["domain_scope_fingerprint"]),
                )

    def test_stale_target_repo_jk_ban_and_ai_contract_fallback_to_control_plane(self) -> None:
        import tempfile
        from unittest import mock

        # Unit checks for detector helpers (backticks, whitespace/newlines, English/Chinese variants)
        self.assertTrue(ra._contains_release_approval_ban("定位：非审批型横切专家角色"))
        self.assertTrue(ra._contains_release_approval_ban("Role: Non-Approving Cross-Cutting Specialist Role"))
        self.assertTrue(ra._contains_release_approval_ban("严禁自赋或输出\n`AIMBA_RELEASE_APPROVAL` 块"))
        self.assertTrue(ra._contains_release_approval_ban("严禁输出 `AIMBA_RELEASE_APPROVAL`"))
        self.assertTrue(ra._contains_release_approval_ban("MUST NOT self-issue\n`AIMBA_RELEASE_APPROVAL`"))
        self.assertTrue(ra._contains_release_approval_ban("Never emit an `AIMBA_RELEASE_APPROVAL` block"))
        self.assertFalse(ra._contains_release_approval_ban("必须按协议输出 `AIMBA_RELEASE_APPROVAL:` 块"))

        self.assertTrue(ra._is_stale_ai_only_global_contract("每日发布需要 A–I 主理人审批。"))
        self.assertTrue(ra._is_stale_ai_only_global_contract("每日发布需要 A-I 主理人审批。"))
        self.assertTrue(ra._is_stale_ai_only_global_contract("Module Owner B–I and Owners A–I only."))
        self.assertFalse(ra._is_stale_ai_only_global_contract("Module Owner B–I and full roster Owner A–K."))

        with tempfile.TemporaryDirectory() as td:
            target_repo = Path(td)
            subprocess.run(["git", "init", "-b", "main", str(target_repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "t"], cwd=target_repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@local"], cwd=target_repo, check=True)

            global_rel = self.config["global_contract_path"]
            j_rel = self.config["owners"]["J"]["prompt_path"]
            k_rel = self.config["owners"]["K"]["prompt_path"]

            for rel in (global_rel, j_rel, k_rel):
                (target_repo / rel).parent.mkdir(parents=True, exist_ok=True)

            (target_repo / global_rel).write_text(
                "# 全局 ChatGPT 会话契约 v2 (旧版)\n"
                "- 每日发布必须通过 A–I 主理人审批，仅限 Owners A–I。\n",
                encoding="utf-8",
            )
            (target_repo / j_rel).write_text(
                "# Owner J (Legacy v1)\n"
                "- 你是非审批型横切专家角色。\n"
                "- 严禁自赋或输出 `AIMBA_RELEASE_APPROVAL` 区块，严禁输出 `AIMBA_RELEASE_APPROVAL`。\n",
                encoding="utf-8",
            )
            (target_repo / k_rel).write_text(
                "# Owner K (Legacy v1)\n"
                "- Non-Approving Cross-Cutting Specialist Role.\n"
                "- You MUST NOT self-issue `AIMBA_RELEASE_APPROVAL`.\n"
                "- Never emit `AIMBA_RELEASE_APPROVAL`.\n"
                "- 严禁输出\n`AIMBA_RELEASE_APPROVAL` 审批块。\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=target_repo, check=True)
            subprocess.run(["git", "commit", "-m", "legacy target repo prompts"], cwd=target_repo, check=True, capture_output=True)

            for oid in ("J", "K"):
                prompt = ra.build_owner_review_prompt(
                    target_repo,
                    oid,
                    self.config,
                    release_branch="release/2026-12-14",
                    release_sha=SHA,
                    pr_numbers=[4008],
                    changed_files=["scripts/ci/release_approval.py"],
                    diff_summary="",
                    base_sha=BASE_SHA,
                    trusted_ref="HEAD",
                    pr_candidate_mode=True,
                )
                self.assertNotIn("非审批型横切专家角色", prompt)
                self.assertNotIn("Non-Approving Cross-Cutting Specialist Role", prompt)
                self.assertNotIn("严禁自赋或输出", prompt)
                self.assertNotIn("A–I 主理人审批", prompt)
                self.assertFalse(ra._contains_release_approval_ban(prompt), f"Owner {oid} still has ban clause")
                self.assertIn("Owner A–K", prompt)
                self.assertIn("严禁以“非 A–I 注册审批者”为由拒签", prompt)
                self.assertIn("本 v2 提示词已在 AIMBA 仓库中就绪", prompt)
                self.assertIn(f"owners.{oid}.prompt_path", prompt)
                self.assertIn("### 核心不变量与高危检查点", prompt)

            # Fail-Closed: if control-plane root also contains a banned prompt, must raise ValueError
            with tempfile.TemporaryDirectory() as bad_cp_td:
                bad_cp = Path(bad_cp_td)
                (bad_cp / j_rel).parent.mkdir(parents=True, exist_ok=True)
                (bad_cp / j_rel).write_text(
                    "# Broken Control Plane Owner J\n"
                    "- 非审批型横切专家角色，严禁输出 `AIMBA_RELEASE_APPROVAL`。\n",
                    encoding="utf-8",
                )
                with mock.patch.object(ra, "_CONTROL_PLANE_ROOT", bad_cp):
                    with self.assertRaises(ValueError):
                        ra.build_owner_review_prompt(
                            target_repo,
                            "J",
                            self.config,
                            release_branch="release/2026-12-14",
                            release_sha=SHA,
                            pr_numbers=[4008],
                            changed_files=["scripts/ci/release_approval.py"],
                            diff_summary="",
                            trusted_ref="HEAD",
                        )

        # Custom non-banned prompt in tmp_path still reads from repo_root unchanged
        with tempfile.TemporaryDirectory() as custom_td:
            custom_repo = Path(custom_td)
            (custom_repo / "prompts").mkdir(parents=True, exist_ok=True)
            (custom_repo / "prompts" / "global_custom.md").write_text("CUSTOM_GLOBAL_OK", encoding="utf-8")
            (custom_repo / "prompts" / "owner_j_custom.md").write_text("CUSTOM_OWNER_J_OK", encoding="utf-8")
            custom_cfg = {
                "schema_version": 2,
                "global_contract_path": "prompts/global_custom.md",
                "chief_owner": "A",
                "owners": {
                    "A": {"role": "Chief", "is_chief_owner": True, "prompt_path": "prompts/owner_j_custom.md"},
                    "J": {"role": "QA", "prompt_path": "prompts/owner_j_custom.md"},
                    "K": {"role": "Simplicity", "cross_cutting": True, "prompt_path": "prompts/owner_j_custom.md"},
                },
            }
            custom_prompt = ra.build_owner_review_prompt(
                custom_repo,
                "J",
                custom_cfg,
                release_branch="release/2026-12-14",
                release_sha=SHA,
                pr_numbers=[101],
                changed_files=["scripts/ci/foo.py"],
                diff_summary="1 file changed",
            )
            self.assertIn("CUSTOM_GLOBAL_OK", custom_prompt)
            self.assertIn("CUSTOM_OWNER_J_OK", custom_prompt)


if __name__ == "__main__":
    unittest.main()
