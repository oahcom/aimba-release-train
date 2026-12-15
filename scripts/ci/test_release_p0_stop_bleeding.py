#!/usr/bin/env python3
"""Standalone unittest/pytest regression suite for the ART P0 Stop-Bleeding PR.

Covers all 5 P0 fixes + 12-question root-cause hardening with positive, boundary, and Fail-Closed checks:
  1. Leading YAML `document_metadata:` frontmatter stripping (including empty frontmatter `---\\n---\\n`
     and stripping BEFORE `_is_stale_ai_only_global_contract` classification)
  2. Removal of stale `6 required CI checks` wording
  3. Single deduplicated `Release-Branch HEAD Drift & Historical Ejection Comments` exemption in
     `Baseline Noise` across default, `pr_candidate_mode=True`, and `partial_batch=True`
  4. Parser-level stripping of decorative `<escape>`, `<box>`, `<badge>` wrapper tags (whole-block,
     line-by-line, case-insensitive, attributed) while preserving Fail-Closed anti-spoofing/conflict
     guards and removing pink-elephant negation from the prompt
  5. `session_id` omission when dispatcher `expected_session_id` is trusted, preserving 100% backward
     compatibility (`NOT_AVAILABLE`/`N/A`/`AUTO`) and Fail-Closed guarantees
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPT_DIR.parents[1] if len(_SCRIPT_DIR.parents) >= 2 else _SCRIPT_DIR
for _candidate in (str(_REPO_ROOT), str(_SCRIPT_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

try:
    from scripts.ci.release_approval import (
        BUG_CODE_BINDING_PROTOCOL_ERROR,
        BUG_CODE_CONFLICTING_VERDICT,
        BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        BUG_CODE_MISSING_APPROVAL_BLOCK,
        VERDICT_APPROVE,
        VERDICT_REJECT,
        VERDICT_UNKNOWN,
        build_owner_review_prompt,
        parse_owner_approval,
        parse_owner_approval_tristate,
    )
    from scripts.ci.release_train_eleven_questions import (
        extract_zh_owner_prompt,
        strip_leading_yaml_frontmatter,
    )
except ImportError:
    from release_approval import (  # type: ignore[no-redef]
        BUG_CODE_BINDING_PROTOCOL_ERROR,
        BUG_CODE_CONFLICTING_VERDICT,
        BUG_CODE_MALFORMED_APPROVAL_BLOCK,
        BUG_CODE_MISSING_APPROVAL_BLOCK,
        VERDICT_APPROVE,
        VERDICT_REJECT,
        VERDICT_UNKNOWN,
        build_owner_review_prompt,
        parse_owner_approval,
        parse_owner_approval_tristate,
    )
    from release_train_eleven_questions import (  # type: ignore[no-redef]
        extract_zh_owner_prompt,
        strip_leading_yaml_frontmatter,
    )


_SAMPLE_SHA = "a" * 40
_SAMPLE_BASE_SHA = "b" * 40
_TRUSTED_SESSION_ID = "11111111-2222-3333-4444-555555555555"


def _make_temp_repo_and_config(
    tmp_dir: Path,
    *,
    global_contract_text: str,
    owner_prompt_text: str,
) -> dict:
    global_rel = "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md"
    owner_rel = "14-ai-development/prompts/owners/B/owner-session-v1.md"
    global_path = tmp_dir / global_rel
    owner_path = tmp_dir / owner_rel
    global_path.parent.mkdir(parents=True, exist_ok=True)
    owner_path.parent.mkdir(parents=True, exist_ok=True)
    global_path.write_text(global_contract_text, encoding="utf-8")
    owner_path.write_text(owner_prompt_text, encoding="utf-8")
    return {
        "schema_version": 2,
        "chief_owner": "A",
        "global_contract_path": global_rel,
        "owners": {
            "A": {
                "role": "Chief Release Owner",
                "is_chief_owner": True,
                "prompt_path": owner_rel,
            },
            "B": {
                "role": "Core Runtime Owner",
                "prompt_path": owner_rel,
                "path_prefixes": ["scripts/"],
            },
            "J": {
                "role": "Quality Owner",
                "prompt_path": owner_rel,
            },
            "K": {
                "role": "Architecture Owner",
                "cross_cutting": True,
                "prompt_path": owner_rel,
            },
        },
    }


class TestFix1YamlFrontmatterStripping(unittest.TestCase):
    def test_strips_leading_yaml_document_metadata_frontmatter(self) -> None:
        raw = (
            "---\n"
            "document_metadata:\n"
            '  steward: "Architecture Governance"\n'
            '  doc_id: "AID-2027-018"\n'
            "---\n\n"
            "# Owner B Prompt\n"
            "Body content.\n"
        )
        cleaned = strip_leading_yaml_frontmatter(raw)
        self.assertNotIn("document_metadata:", cleaned)
        self.assertNotIn("Architecture Governance", cleaned)
        self.assertTrue(cleaned.startswith("# Owner B Prompt"))

    def test_strips_bom_and_crlf_frontmatter(self) -> None:
        raw = "\ufeff---\r\ndocument_metadata:\r\n  steward: test\r\n---\r\n\r\n# Body\r\n"
        cleaned = strip_leading_yaml_frontmatter(raw)
        self.assertEqual(cleaned, "# Body\r\n")

    def test_strips_empty_frontmatter_lf_and_crlf_and_preserves_middle_hr(self) -> None:
        self.assertEqual(strip_leading_yaml_frontmatter("---\n---\n# Body\n"), "# Body\n")
        self.assertEqual(strip_leading_yaml_frontmatter("---\r\n---\r\n# Body\r\n"), "# Body\r\n")
        self.assertEqual(strip_leading_yaml_frontmatter("---\n---"), "")
        with_middle_hr = "---\n---\n# Section 1\n\n---\n\n# Section 2\n"
        self.assertEqual(
            strip_leading_yaml_frontmatter(with_middle_hr),
            "# Section 1\n\n---\n\n# Section 2\n",
        )

    def test_preserves_middle_horizontal_rules_with_or_without_frontmatter(self) -> None:
        no_fm = "# Section 1\n\n---\n\n# Section 2\n"
        self.assertEqual(strip_leading_yaml_frontmatter(no_fm), no_fm)

        with_fm = (
            "---\n"
            "document_metadata:\n"
            "  steward: test\n"
            "---\n\n"
            "# Section 1\n\n"
            "---\n\n"
            "# Section 2\n"
        )
        cleaned = strip_leading_yaml_frontmatter(with_fm)
        self.assertEqual(cleaned, "# Section 1\n\n---\n\n# Section 2\n")

    def test_leaves_unclosed_leading_fence_intact(self) -> None:
        unclosed = "---\ndocument_metadata:\n  steward: test\n# Body without closing delimiter\n"
        self.assertEqual(strip_leading_yaml_frontmatter(unclosed), unclosed)

    def test_extract_zh_owner_prompt_strips_frontmatter_and_english_section(self) -> None:
        raw = (
            "---\n"
            "document_metadata:\n"
            '  steward: "Architecture Governance"\n'
            "---\n\n"
            "## English\n"
            "English instructions that should be removed.\n\n"
            "## 中文\n"
            "中文主理人职责说明。\n\n"
            "---\n"
            "保留中间分隔线。\n"
        )
        extracted = extract_zh_owner_prompt(raw)
        self.assertNotIn("document_metadata:", extracted)
        self.assertNotIn("English instructions", extracted)
        self.assertIn("## 中文", extracted)
        self.assertIn("中文主理人职责说明。", extracted)
        self.assertIn("---\n保留中间分隔线。", extracted)

    def test_build_owner_review_prompt_strips_frontmatter_from_global_and_owner_prompts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_root = Path(td)
            config = _make_temp_repo_and_config(
                repo_root,
                global_contract_text=(
                    "---\n"
                    "document_metadata:\n"
                    '  steward: "Global Contract Steward"\n'
                    "---\n\n"
                    "# Global Contract v2\n"
                    "Owners A-K review authority active.\n"
                ),
                owner_prompt_text=(
                    "---\n"
                    "document_metadata:\n"
                    '  steward: "Owner B Steward"\n'
                    "---\n\n"
                    "## English\n"
                    "Legacy English text.\n\n"
                    "## 中文\n"
                    "Owner B 中文审核基线。\n"
                ),
            )
            prompt = build_owner_review_prompt(
                repo_root,
                "B",
                config,
                release_branch="release/2026-12-15",
                release_sha=_SAMPLE_SHA,
                base_sha=_SAMPLE_BASE_SHA,
                pr_numbers=[101],
                changed_files=["scripts/ci/release_approval.py"],
                diff_summary="",
            )
            self.assertNotIn("document_metadata:", prompt)
            self.assertNotIn("Global Contract Steward", prompt)
            self.assertNotIn("Owner B Steward", prompt)
            self.assertIn("Global Contract v2", prompt)
            self.assertIn("Owner B 中文审核基线。", prompt)

    def test_frontmatter_stripped_before_stale_ai_only_global_contract_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_root = Path(td)
            config = _make_temp_repo_and_config(
                repo_root,
                global_contract_text=(
                    "---\n"
                    "document_metadata:\n"
                    '  note: "Migrated from legacy Owners A-I roster"\n'
                    "---\n\n"
                    "# Global Contract v2 Clean Body\n"
                    "All active owners are authorized.\n"
                ),
                owner_prompt_text="## 中文\nOwner B 基线。\n",
            )
            prompt = build_owner_review_prompt(
                repo_root,
                "B",
                config,
                release_branch="release/2026-12-15",
                release_sha=_SAMPLE_SHA,
                base_sha=_SAMPLE_BASE_SHA,
                pr_numbers=[101],
                changed_files=["scripts/ci/release_approval.py"],
                diff_summary="",
            )
            self.assertIn("# Global Contract v2 Clean Body", prompt)
            self.assertNotIn("Migrated from legacy Owners A-I roster", prompt)


class TestFix2Fix3Fix4PromptContracts(unittest.TestCase):
    def _build_prompt(
        self,
        *,
        pr_candidate_mode: bool = False,
        partial_batch: bool = False,
        source_release_branch: str | None = None,
    ) -> str:
        with tempfile.TemporaryDirectory() as td:
            repo_root = Path(td)
            config = _make_temp_repo_and_config(
                repo_root,
                global_contract_text="# Global Contract v2\nOwners A-K review authority active.\n",
                owner_prompt_text="## 中文\nOwner B 基线。\n",
            )
            return build_owner_review_prompt(
                repo_root,
                "B",
                config,
                release_branch="release/2026-12-15-batch1" if partial_batch else "release/2026-12-15",
                release_sha=_SAMPLE_SHA,
                base_sha=_SAMPLE_BASE_SHA,
                pr_numbers=[201],
                changed_files=["scripts/ci/release_approval.py"],
                diff_summary="",
                pr_candidate_mode=pr_candidate_mode,
                partial_batch=partial_batch,
                source_release_branch=source_release_branch,
            )

    def test_fix2_replaces_stale_six_required_ci_checks_wording(self) -> None:
        prompt = self._build_prompt()
        self.assertNotIn("6 required CI checks", prompt)
        self.assertIn(
            "when all required repository CI checks pass (as enforced by branch protection / GitHub Actions).",
            prompt,
        )

    def test_fix3_single_deduplicated_head_drift_and_ejection_clause_across_all_modes(self) -> None:
        modes = [
            ("default", {}),
            ("pr_candidate_mode", {"pr_candidate_mode": True}),
            (
                "partial_batch",
                {"partial_batch": True, "source_release_branch": "release/2026-12-15"},
            ),
        ]
        for label, kwargs in modes:
            with self.subTest(mode=label):
                prompt = self._build_prompt(**kwargs)
                self.assertEqual(prompt.count("Release-Branch HEAD Drift"), 1)
                self.assertEqual(prompt.lower().count("release-train ejection"), 1)
                self.assertEqual(prompt.lower().count("remote `release/*`"), 1)
                self.assertIn("`base..release_sha`", prompt)

    def test_fix4_prompt_eliminates_pink_elephant_tag_names(self) -> None:
        prompt = self._build_prompt()
        self.assertNotIn("<escape>", prompt.lower())
        self.assertNotIn("<box>", prompt.lower())
        self.assertNotIn("<badge>", prompt.lower())
        self.assertIn("raw plain text", prompt)
        self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)

    def test_fix5_prompt_omits_session_id_line_and_keeps_dispatcher_binding_notice(self) -> None:
        prompt = self._build_prompt()
        self.assertNotIn("session_id: NOT_AVAILABLE", prompt)
        self.assertIn("Never fabricate a session UUID", prompt)
        self.assertIn("trusted dispatcher binds your verified `session_id` automatically", prompt)
        tail = prompt.split("AIMBA_RELEASE_APPROVAL:\n", 1)[1]
        self.assertNotIn("session_id:", tail)


class TestFix4DecorativeWrapperTagParser(unittest.TestCase):
    def _plain_lines(
        self,
        *,
        verdict: str = "APPROVE",
        rejected_prs: str = "none",
        summary: str = "Verified scripts/ci/release_approval.py invariants and fail-closed parser bounds.",
    ) -> list[str]:
        return [
            "AIMBA_RELEASE_APPROVAL:",
            "owner: B",
            f"release_sha: {_SAMPLE_SHA}",
            f"verdict: {verdict}",
            f"rejected_prs: {rejected_prs}",
            f"summary: {summary}",
        ]

    def test_whole_block_wrapped_in_escape_box_badge_and_case_variants(self) -> None:
        wrappers = [
            ("<escape>\n", "\n</escape>"),
            ("<ESCAPE>\n", "\n</ESCAPE>"),
            ("<box>\n", "\n</box>"),
            ("<BOX class=\"verdict\">\n", "\n</BOX>"),
            ('<badge type="release-approval">\n', "\n</badge>"),
            ("<escape>", "</escape>"),
            ('<badge type="ok">', "</badge>"),
        ]
        for open_tag, close_tag in wrappers:
            with self.subTest(open_tag=open_tag, verdict="APPROVE"):
                text = f"Analysis complete.\n\n{open_tag}" + "\n".join(self._plain_lines()) + f"{close_tag}\n"
                approval, reason = parse_owner_approval(
                    text,
                    expected_owner="B",
                    expected_sha=_SAMPLE_SHA,
                    expected_session_id=_TRUSTED_SESSION_ID,
                    require_expected_session_id=True,
                )
                self.assertIsNotNone(approval, reason)
                assert approval is not None
                self.assertEqual(approval.verdict, VERDICT_APPROVE)
                self.assertEqual(approval.session_id, _TRUSTED_SESSION_ID)

            with self.subTest(open_tag=open_tag, verdict="REJECT"):
                text = (
                    f"{open_tag}"
                    + "\n".join(self._plain_lines(verdict="REJECT", rejected_prs="#312"))
                    + f"{close_tag}\n"
                )
                approval, reason = parse_owner_approval(
                    text,
                    expected_owner="B",
                    expected_sha=_SAMPLE_SHA,
                    expected_session_id=_TRUSTED_SESSION_ID,
                    require_expected_session_id=True,
                )
                self.assertIsNotNone(approval, reason)
                assert approval is not None
                self.assertEqual(approval.verdict, VERDICT_REJECT)
                self.assertEqual(approval.rejected_prs, (312,))
                self.assertEqual(approval.session_id, _TRUSTED_SESSION_ID)

    def test_line_by_line_wrapped_in_escape_and_mixed_tags(self) -> None:
        lines = [
            "<escape>AIMBA_RELEASE_APPROVAL:</escape>",
            "<escape>owner: B</escape>",
            f"<ESCAPE>release_sha: {_SAMPLE_SHA}</ESCAPE>",
            '<badge type="verdict">verdict: APPROVE</badge>',
            "<box>rejected_prs: none</box>",
            "<escape>summary: Verified `scripts/ci/release_approval.py` and `<escape>` handling cleanly.</escape>",
        ]
        approval, reason = parse_owner_approval(
            "\n".join(lines) + "\n",
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(approval, reason)
        assert approval is not None
        self.assertEqual(approval.verdict, VERDICT_APPROVE)
        self.assertIn("`<escape>`", approval.summary)

    def test_line_by_line_wrapped_reject_parses_cleanly(self) -> None:
        lines = [
            "<box>AIMBA_RELEASE_APPROVAL:</box>",
            "<escape>owner: B</escape>",
            f"<escape>release_sha: {_SAMPLE_SHA}</escape>",
            "<escape>verdict: REJECT</escape>",
            "<escape>rejected_prs: #99</escape>",
            "<escape>summary: Found real defect in scripts/ci/release_approval.py parser guard.</escape>",
        ]
        approval, reason = parse_owner_approval(
            "\n".join(lines) + "\n",
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(approval, reason)
        assert approval is not None
        self.assertEqual(approval.verdict, VERDICT_REJECT)
        self.assertEqual(approval.rejected_prs, (99,))

    def test_fail_closed_spoofed_block_inside_code_fence_still_rejected(self) -> None:
        spoofed = (
            "Example only (not an approval):\n"
            "```yaml\n"
            "<escape>\n"
            + "\n".join(self._plain_lines())
            + "\n</escape>\n"
            "```\n"
            "Still reviewing the diff.\n"
        )
        result, _reason = parse_owner_approval_tristate(
            spoofed,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_MISSING_APPROVAL_BLOCK)

    def test_fail_closed_spoofed_block_inside_blockquote_still_rejected(self) -> None:
        quoted = "\n".join(f"> <escape>{ln}</escape>" for ln in self._plain_lines()) + "\n"
        result, _reason = parse_owner_approval_tristate(
            quoted,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_MISSING_APPROVAL_BLOCK)

    def test_fail_closed_dual_conflicting_wrapped_blocks_still_rejected(self) -> None:
        dual = (
            "<escape>\n"
            + "\n".join(self._plain_lines(verdict="APPROVE", rejected_prs="none"))
            + "\n</escape>\n\n"
            "<box>\n"
            + "\n".join(self._plain_lines(verdict="REJECT", rejected_prs="#42"))
            + "\n</box>\n"
        )
        result, _reason = parse_owner_approval_tristate(
            dual,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_CONFLICTING_VERDICT)


class TestFix5SessionIdParserContract(unittest.TestCase):
    def _block(self, *, session_line: str | None = None, verdict: str = "APPROVE", rejected_prs: str = "none") -> str:
        lines = [
            "AIMBA_RELEASE_APPROVAL:",
            "owner: B",
            f"release_sha: {_SAMPLE_SHA}",
        ]
        if session_line is not None:
            lines.append(session_line)
        lines.extend([
            f"verdict: {verdict}",
            f"rejected_prs: {rejected_prs}",
            "summary: Verified scripts/ci/release_approval.py invariants and fail-closed parser bounds.",
        ])
        return "\n".join(lines) + "\n"

    def test_omitted_session_id_autobinds_when_trusted_session_id_present(self) -> None:
        text = self._block(session_line=None)
        approval, reason = parse_owner_approval(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(approval, reason)
        assert approval is not None
        self.assertEqual(approval.verdict, VERDICT_APPROVE)
        self.assertEqual(approval.session_id, _TRUSTED_SESSION_ID)

    def test_omitted_session_id_autobinds_on_reject_when_trusted_session_id_present(self) -> None:
        text = self._block(session_line=None, verdict="REJECT", rejected_prs="#42")
        approval, reason = parse_owner_approval(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(approval, reason)
        assert approval is not None
        self.assertEqual(approval.verdict, VERDICT_REJECT)
        self.assertEqual(approval.rejected_prs, (42,))
        self.assertEqual(approval.session_id, _TRUSTED_SESSION_ID)

    def test_omitted_session_id_fails_closed_without_trusted_session_id(self) -> None:
        text = self._block(session_line=None)
        result, reason = parse_owner_approval_tristate(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=None,
            require_expected_session_id=False,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_MALFORMED_APPROVAL_BLOCK)
        self.assertIn("missing required field(s) session_id", reason)

    def test_omitted_session_id_fails_closed_when_require_expected_session_id_missing(self) -> None:
        text = self._block(session_line=None)
        result, reason = parse_owner_approval_tristate(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id="",
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_BINDING_PROTOCOL_ERROR)
        self.assertIn("missing required dispatcher expected_session_id", reason)

    def test_backward_compatible_placeholders_still_autobind(self) -> None:
        for placeholder in ("NOT_AVAILABLE", "N/A", "AUTO"):
            with self.subTest(placeholder=placeholder):
                text = self._block(session_line=f"session_id: {placeholder}")
                approval, reason = parse_owner_approval(
                    text,
                    expected_owner="B",
                    expected_sha=_SAMPLE_SHA,
                    expected_session_id=_TRUSTED_SESSION_ID,
                    require_expected_session_id=True,
                )
                self.assertIsNotNone(approval, reason)
                assert approval is not None
                self.assertEqual(approval.session_id, _TRUSTED_SESSION_ID)

    def test_mismatched_non_placeholder_session_id_still_fails_closed(self) -> None:
        text = self._block(session_line="session_id: 99999999-8888-7777-6666-555555555555")
        result, reason = parse_owner_approval_tristate(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_BINDING_PROTOCOL_ERROR)
        self.assertIn("session_id mismatch", reason)

    def test_explicit_empty_session_id_value_fails_closed(self) -> None:
        text = self._block(session_line="session_id:")
        result, reason = parse_owner_approval_tristate(
            text,
            expected_owner="B",
            expected_sha=_SAMPLE_SHA,
            expected_session_id=_TRUSTED_SESSION_ID,
            require_expected_session_id=True,
        )
        self.assertEqual(result.verdict, VERDICT_UNKNOWN)
        self.assertEqual(result.bug_code, BUG_CODE_BINDING_PROTOCOL_ERROR)
        self.assertIn("session_id mismatch", reason)


if __name__ == "__main__":
    unittest.main()
