#!/usr/bin/env python3
"""Unit tests for the Mandatory 11-Question Adversarial Release Audit gate."""
from __future__ import annotations

import unittest
from pathlib import Path

from scripts.ci import release_approval as ra
from scripts.ci import release_train_eleven_questions as eq
from scripts.ci import release_train_gemini_receipts as gr
from scripts.ci import release_train_owner_dispatch as od


def _sample_q1_to_q11(*, omit: str | None = None, weak: str | None = None) -> str:
    lines = []
    for qid, _ in eq.ELEVEN_QUESTIONS:
        if qid == omit:
            continue
        if qid == weak:
            lines.append(f"{qid}: 无")
        else:
            lines.append(f"- **{qid}**: 已核对原始 diff 与测试，确认该项风险闭环无回归。")
    return "\n".join(lines)


class TestElevenQuestionsReleaseGate(unittest.TestCase):
    def test_prompt_includes_all_11_questions_and_marker(self) -> None:
        import tempfile
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "prompts").mkdir(parents=True, exist_ok=True)
            (root / "prompts/owner-a.md").write_text("# Owner A\n", encoding="utf-8")
            (root / "prompts/owner-b.md").write_text("# Owner B\n", encoding="utf-8")
            cfg = {
                "chief_owner": "A",
                "owners": {
                    "A": {
                        "role": "Chief Release Owner",
                        "prompt_path": "prompts/owner-a.md",
                        "paths": ["**"],
                    },
                    "B": {
                        "role": "Domain Model Owner",
                        "prompt_path": "prompts/owner-b.md",
                        "paths": ["02-domain-model/**"],
                    }
                }
            }
            prompt = ra.build_owner_review_prompt(
                root,
                "B",
                cfg,
                release_branch="release/2026-12-12",
                release_sha=sha,
                pr_numbers=[101],
                changed_files=["02-domain-model/example.md"],
                diff_summary="1 file changed, 2 insertions(+)",
            )
        self.assertTrue(eq.prompt_requires_eleven_questions(prompt))
        self.assertIn("通过 Rmc 直接核查仓库", prompt)
        self.assertIn(f"git diff main..{sha}", prompt)
        self.assertIn("包含的 PR", prompt)
        self.assertIn("关联 Issue", prompt)
        for qid, qtext in eq.ELEVEN_QUESTIONS:
            self.assertIn(f"- {qid}: {qtext}", prompt)

    def test_extract_zh_owner_prompt_strips_duplicate_english_section(self) -> None:
        bilingual = (
            "# Owner I\n\n"
            "## English\n\nEnglish body line 1.\nEnglish body line 2.\n\n"
            "## 中文\n\n你是 Owner I。\n"
        )
        extracted = eq.extract_zh_owner_prompt(bilingual)
        self.assertIn("# Owner I", extracted)
        self.assertIn("## 中文", extracted)
        self.assertIn("你是 Owner I。", extracted)
        self.assertNotIn("## English", extracted)
        self.assertNotIn("English body line 1.", extracted)
        # Non-bilingual prompt stays intact
        self.assertEqual(eq.extract_zh_owner_prompt("# Owner B\nOnly one section."), "# Owner B\nOnly one section.")

    def test_parse_owner_approval_enforces_all_11_questions_fail_closed(self) -> None:
        sha = "b" * 40
        sid = "11111111-1111-1111-1111-111111111111"
        approval_tail = (
            "\n\nAIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all 11 audit questions against raw diff and tests.\n"
        )
        # Complete Q1..Q11 -> passes
        full_reply = _sample_q1_to_q11() + approval_tail
        parsed, reason = ra.parse_owner_approval(
            full_reply,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed, reason)

        # Missing Q7 -> Fail-Closed
        missing_reply = _sample_q1_to_q11(omit="Q7") + approval_tail
        parsed_m, reason_m = ra.parse_owner_approval(
            missing_reply,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(parsed_m)
        self.assertIn("Q7", reason_m)

        # Boilerplate answer on Q8 -> Fail-Closed
        weak_reply = _sample_q1_to_q11(weak="Q8") + approval_tail
        parsed_w, reason_w = ra.parse_owner_approval(
            weak_reply,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(parsed_w)
        self.assertIn("Q8", reason_w)

        # Legacy callers (require_eleven_questions=False) remain backward compatible
        parsed_legacy, reason_legacy = ra.parse_owner_approval(
            approval_tail.strip(),
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed_legacy, reason_legacy)

    def test_gemini_bridge_guard_and_owner_dispatch_enforce_eleven_questions(self) -> None:
        sha = "c" * 40
        sid = "22222222-2222-2222-2222-222222222222"
        prompt = (
            f"{eq.ELEVEN_QUESTIONS_PROMPT_BLOCK}\n"
            f"AIMBA_RELEASE_APPROVAL:\nowner: A\nrelease_sha: {sha}\n"
        )
        incomplete_reply = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: A\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all invariants cleanly.\n"
        )
        bad = gr.detect_transient_gemini_bridge_reply(
            incomplete_reply, prompt=prompt, expected_session_id=sid,
        )
        self.assertIsNotNone(bad)
        self.assertIn("11-question", bad)

        good_reply = _sample_q1_to_q11() + "\n\n" + incomplete_reply
        self.assertIsNone(
            gr.detect_transient_gemini_bridge_reply(good_reply, prompt=prompt, expected_session_id=sid)
        )

        class _FakeRa:
            def dispatch_owner_eval_with_retry(self, argv, p, **kw):
                return incomplete_reply, sid

            def parse_owner_approval(self, reply, **kw):
                return ra.parse_owner_approval(reply, **kw)

        parsed, diag = od._dispatch_and_verify_owner(
            eval_argv=["python3", "fake.py"],
            prompt=prompt,
            prompt_sha="p" * 64,
            owner_id="A",
            stage="stage2_chief",
            round_num=1,
            last_good_sha=sha,
            session_db="/tmp/fake.sqlite3",
            verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
            owner_retry_attempts=1,
            owner_retry_delay_seconds=0.0,
            fallback_eval_cmd=None,
            sleep_fn=lambda _s: None,
            ra_mod=_FakeRa(),
        )
        self.assertIsNone(parsed)
        self.assertIsNotNone(diag)
        self.assertEqual(diag["phase"], "parse")
        self.assertIn("11-question", diag["reason"])


if __name__ == "__main__":
    unittest.main()
