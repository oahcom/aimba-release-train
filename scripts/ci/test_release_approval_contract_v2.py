#!/usr/bin/env python3
"""Unit tests for release approval global contract v2 and six-field verdict schema."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_approval as ra  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA = "a" * 40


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
        import json, subprocess, tempfile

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
        self.assertLess(
            prompt_real.index("CHATGPT-GLOBAL-002"),
            prompt_real.index("Owner D"),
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
            self.assertIn("Global ChatGPT Session Contract v2 (Authoritative Reference)", prompt_fb)
            self.assertLess(
                prompt_fb.index("Global ChatGPT Session Contract v2"),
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


if __name__ == "__main__":
    unittest.main()
