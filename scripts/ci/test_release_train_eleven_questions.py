#!/usr/bin/env python3
"""Unit tests for the Mandatory 11-Question Adversarial Release Audit gate."""
from __future__ import annotations

import unittest
from pathlib import Path
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
from unittest import mock

from scripts.ci import release_approval as ra
from scripts.ci import release_train_eleven_questions as eq
from scripts.ci import release_train_evidence as rte
from scripts.ci import release_train_gemini_receipts as gr
from scripts.ci import release_train_owner_dispatch as od
from scripts.ci import release_train_owner_gate_collectors as ogc
from scripts.ci import release_train_owner_state as ros
from scripts.ci import release_train_prompt_budget as rpb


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

    def test_inline_backticks_preserved_and_non_authoritative_blocks_stripped(self) -> None:
        sha = "d" * 40
        sid = "33333333-3333-4333-8333-333333333333"
        q_lines = [
            "- `Q1`: 已核查 `crates/foo/src/lib.rs` 与原始 diff，确认无遗漏。",
            "- `Q2`: 已核查 `<!--` 字面量处理与真实解决率，覆盖 100% 目标用例。",
        ] + [
            f"- `{qid}`: 已核查 `scripts/ci/release_approval.py` 与原始 diff，确认无回归。"
            for qid, _ in eq.ELEVEN_QUESTIONS[2:]
        ]
        reply = (
            "\n".join(q_lines)
            + f"\n\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\n"
            f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified crates/foo/src/lib.rs and raw diff with zero regressions.\n"
        )
        parsed, reason = ra.parse_owner_approval(
            reply,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed, reason)
        self.assertEqual(parsed.verdict, "APPROVE")

        # Block-level stripping still strips fences, blockquotes, HTML comments, and <pre>/<code>
        spoofed = (
            "<!--\n" + _sample_q1_to_q11() + "\n-->\n"
            "```text\n" + _sample_q1_to_q11() + "\n```\n"
            "> Q1: 引用块里的假答案不应通过\n"
            "<pre>Q2: pre 标签里的假答案不应通过</pre>\n"
            "<code>Q3: code 标签里的假答案不应通过</code>\n"
        )
        cleaned = eq.strip_non_authoritative_block_markdown(spoofed)
        self.assertEqual(eq.parse_eleven_questions_answers(cleaned), {})

    def test_trailing_fence_strips_html_comments_and_lowercase_approval_header(self) -> None:
        sha = "e" * 40
        sid = "44444444-4444-4444-8444-444444444444"
        fenced_approval = (
            "\n```yaml\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all invariants cleanly against raw diff.\n"
            "```\n"
        )
        # Q1..Q11 hidden inside HTML comment before trailing fence -> MUST fail closed
        comment_spoof = f"<!--\n{_sample_q1_to_q11()}\n-->\n" + fenced_approval
        p_spoof, r_spoof = ra.parse_owner_approval(
            comment_spoof,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(p_spoof)
        self.assertIn("missing mandatory 11-question", r_spoof)

        # Real authoritative Q1..Q11 with inline backticks before trailing fence -> passes
        valid_fenced = (
            "- `Q1`: 已核查 `crates/foo/src/lib.rs` 与原始 diff，确认无遗漏。\n"
            + "\n".join(
                f"- **{qid}**: 已核对原始 diff 与测试，确认该项风险闭环无回归。"
                for qid, _ in eq.ELEVEN_QUESTIONS[1:]
            )
            + fenced_approval
        )
        p_ok, r_ok = ra.parse_owner_approval(
            valid_fenced,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(p_ok, r_ok)

        # Lowercase aimba_release_approval: with Q1..Q11 placed AFTER block -> MUST fail closed
        lower_after = (
            "aimba_release_approval:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all invariants cleanly against raw diff.\n\n"
            + _sample_q1_to_q11()
        )
        p_after, r_after = ra.parse_owner_approval(
            lower_after,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(p_after)
        self.assertIn("missing mandatory 11-question", r_after)

        # Lowercase aimba_release_approval: with Q1..Q11 BEFORE block -> passes
        lower_before = (
            _sample_q1_to_q11()
            + "\n\naimba_release_approval:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all invariants cleanly against raw diff.\n"
        )
        p_before, r_before = ra.parse_owner_approval(
            lower_before,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(p_before, r_before)

    def test_parser_formats_multiline_and_question_echo_rejection(self) -> None:
        # Diverse heading/list formats + standalone header with next-line body
        diverse = "\n".join([
            "### Q1: 已核查 `crates/a/src/lib.rs` 改动，直击根因且无冗余。",
            "Q2. 解决了收据复用绕过问题，真实解决率 100%。",
            "Q3) 已确认旧逻辑为单次扫描设计，保留兼容接口。",
            "- **Q4**: 复用既有块级扫描器，未重复造轮子。",
            "- `Q5`: 仅新增约 40 行解析逻辑，复杂度可控。",
            "### Q6:",
            "拆分为独立函数并通过圈复杂度检查，无隐藏 Bug。",
            "**Q7**",
            "已在本地运行全量 pytest 用例并验证通过。",
            "### Q8: " + eq.ELEVEN_QUESTIONS[7][1],
            "未改弱任何断言，且新增边界与防绕过单测。",
            "9. Q9: 上下游契约与向后兼容接口全部保持不变。",
            "Q10：最坏情况显式返回 None/False 触发 Fail-Closed。",
            "Q11: 直接阅读了原始源码、diff 与 pytest 真实输出。",
        ])
        ok, reason = eq.validate_eleven_questions_reply(diverse, expected_owner="B")
        self.assertTrue(ok, reason)

        # Echoing question stem verbatim (or stem + boilerplate) MUST be rejected
        echo_lines = [f"- {qid}: {qtext}" for qid, qtext in eq.ELEVEN_QUESTIONS]
        ok_echo, r_echo = eq.validate_eleven_questions_reply("\n".join(echo_lines), expected_owner="B")
        self.assertFalse(ok_echo)
        self.assertIn("Q1", r_echo)

        # Echoing question stem + short boilerplate on Q3 -> rejected for Q3
        mixed = []
        for qid, qtext in eq.ELEVEN_QUESTIONS:
            if qid == "Q3":
                mixed.append(f"- Q3: {qtext} 是")
            else:
                mixed.append(f"- {qid}: 已核对原始 diff 与测试，确认该项风险闭环无回归。")
        ok_mix, r_mix = eq.validate_eleven_questions_reply("\n".join(mixed), expected_owner="B")
        self.assertFalse(ok_mix)
        self.assertIn("Q3", r_mix)

    def test_rmc_prompt_block_is_env_independent_and_deterministic(self) -> None:
        sha = "f" * 40
        with mock.patch.dict(os.environ, {}, clear=True):
            block_clean = eq.build_eleven_questions_prompt_block(release_sha=sha, trusted_ref="main")
        with mock.patch.dict(
            os.environ,
            {
                "AIMBA_GIT_REFERENCE_REPO": "/var/lib/aimba-release-train/mirror.git",
                "AIMBA_RMC_DEVICE": "ephemeral-other-node",
            },
            clear=False,
        ):
            block_dirty = eq.build_eleven_questions_prompt_block(release_sha=sha, trusted_ref="main")
        self.assertEqual(block_clean, block_dirty)
        self.assertEqual(
            hashlib.sha256(block_clean.encode("utf-8")).hexdigest(),
            hashlib.sha256(block_dirty.encode("utf-8")).hexdigest(),
        )
        self.assertIn("vm-43-ubuntu", block_clean)
        self.assertIn("oahcom/AiMemoryBrainArchitecture", block_clean)
        self.assertIn("gh api", block_clean)
        self.assertNotIn("/var/lib/aimba-release-train/mirror.git", block_clean)
        self.assertNotIn("ephemeral-other-node", block_clean)
        self.assertEqual(
            ra.DEFAULT_GLOBAL_CONTRACT_PATH,
            "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md",
        )

    def test_last_resort_prompt_budget_preserves_eleven_questions_block(self) -> None:
        sha = "1" * 40
        header = "# MODULE OWNER RELEASE GATE — Owner B (Stage 1)\n" + ("context line\n" * 120)
        core_footer = (
            "## Anti-Bias & Independent Verification\n"
            + ("anti-bias detail line\n" * 60)
            + eq.build_eleven_questions_prompt_block(release_sha=sha, trusted_ref="main")
            + "## Mandatory Output Contract\nAIMBA_RELEASE_APPROVAL:\nowner: B\n"
            f"release_sha: {sha}\n"
        )
        res = rpb.enforce_owner_prompt_byte_budget(
            global_contract="GLOBAL " * 200,
            baseline_prompt="BASE " * 200,
            header_block=header,
            roster_block="ROSTER\n\n",
            prior_block="",
            files_header="## Changed Files\n",
            files_body="- a.py\n" * 100,
            diff_header="## Diff Summary\n",
            diff_body="+line\n" * 200,
            core_footer_block=core_footer,
            max_bytes=2600,
        )
        self.assertTrue(res.truncated)
        self.assertIn("last_resort_context", res.truncated_sections)
        self.assertLessEqual(res.final_bytes, 2600)
        self.assertIn(eq.ELEVEN_QUESTIONS_MARKER, res.prompt_text)
        self.assertTrue(eq.prompt_requires_eleven_questions(res.prompt_text))
        self.assertIn("## Mandatory Output Contract", res.prompt_text)
        for qid, _ in eq.ELEVEN_QUESTIONS:
            self.assertIn(f"- {qid}:", res.prompt_text)

    def test_receipt_verify_reuse_and_issue_gate_enforce_eleven_questions_fail_closed(self) -> None:
        sha = "2" * 40
        sid_bad = "55555555-5555-4555-8555-555555555555"
        sid_good = "66666666-6666-4666-8666-666666666666"
        prompt = (
            "# MODULE OWNER RELEASE GATE — Owner B (Stage 1)\n"
            f"- Candidate HEAD SHA (must match verbatim): `{sha}`\n"
            + eq.build_eleven_questions_prompt_block(release_sha=sha, trusted_ref="main")
            + f"## Mandatory Output Contract\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {sha}\n"
        )
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        bad_reply = (
            "AIMBA_RELEASE_APPROVAL:\nowner: B\n"
            f"release_sha: {sha}\nsession_id: {sid_bad}\n"
            "verdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified all invariants cleanly without answering Q1-Q11.\n"
        )
        good_reply = (
            _sample_q1_to_q11()
            + "\n\nAIMBA_RELEASE_APPROVAL:\nowner: B\n"
            f"release_sha: {sha}\nsession_id: {sid_good}\n"
            "verdict: APPROVE\nrejected_prs: none\n"
            "summary: Verified all 11 audit questions against raw diff and tests.\n"
        )
        bad_ap = ra.OwnerApproval(
            owner="B", release_sha=sha, session_id=sid_bad, verdict="APPROVE", summary="bad",
        )
        good_ap = ra.OwnerApproval(
            owner="B", release_sha=sha, session_id=sid_good, verdict="APPROVE", summary="good",
        )

        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sessions.sqlite3"
            con = sqlite3.connect(db)
            con.execute(
                "CREATE TABLE chatgpt_jobs ("
                "conversation_id TEXT, operation TEXT, status TEXT, "
                "arguments_json TEXT, result_json TEXT, created_at TEXT, updated_at TEXT)"
            )
            for sid, reply, ts in (
                (sid_good, good_reply, "2026-12-12T00:59:00Z"),
                (sid_bad, bad_reply, "2026-12-12T01:00:00Z"),
            ):
                r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
                arch_f = Path(td) / f"{sid}.md"
                arch_f.write_text(reply, encoding="utf-8")
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                    (sid, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({}), ts, ts),
                )
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                    (
                        sid,
                        "session.send",
                        "succeeded",
                        json.dumps({"prompt": prompt}),
                        json.dumps({
                            "reply_state": "captured",
                            "receipt_durable": True,
                            "reply_sha256": r_sha,
                            "archive_path": str(arch_f),
                        }),
                        ts,
                        ts,
                    ),
                )
            con.commit()
            con.close()

            # 1) SQLite verify_owner_session_in_sqlite: bad fails closed, good succeeds
            ok_bad, r_bad = rte.verify_owner_session_in_sqlite(
                db, sid_bad, sha, expected_owner="B", expected_approval=bad_ap,
                comment_body=bad_reply, expected_prompt_sha256=prompt_sha,
            )
            self.assertFalse(ok_bad)
            self.assertIn("11-question", r_bad)
            ok_good, r_good = rte.verify_owner_session_in_sqlite(
                db, sid_good, sha, expected_owner="B", expected_approval=good_ap,
                comment_body=good_reply, expected_prompt_sha256=prompt_sha,
            )
            self.assertTrue(ok_good, r_good)

            # 2) SQLite find_verified_owner_session_in_sqlite: latest row missing Q1..Q11 -> Fail-Closed None
            found_sq = rte.find_verified_owner_session_in_sqlite(
                db, sha, expected_owner="B", expected_prompt_sha256=prompt_sha,
            )
            self.assertIsNone(found_sq)

            # 3) Canonical owner_state _scan_chatgpt_jobs_canonical ignores bad_reply and reuses good_reply
            reusable = ros.find_reusable_owner_approval_in_receipts(
                db, release_sha=sha, expected_owner="B", expected_prompt=prompt,
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
            self.assertIsNotNone(reusable)
            self.assertEqual(reusable[0].session_id, sid_good)

            # 4) Gemini receipts: write bad receipt under private directory
            r_db = gr.receipts_db_path_for(db)
            r_db.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(r_db.parent, 0o700)
            arch_dir = r_db.parent / gr.ARCHIVES_DIR_NAME
            arch_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(arch_dir, 0o700)
            os.chmod(db, 0o600)
            gcon = sqlite3.connect(r_db)
            gcon.execute(
                "CREATE TABLE gemini_owner_receipts ("
                "session_id TEXT PRIMARY KEY, prompt_text TEXT, prompt_sha256 TEXT, "
                "reply_sha256 TEXT, archive_path TEXT, archive_sha256 TEXT, created_at TEXT)"
            )
            gsid_bad = "77777777-7777-4777-8777-777777777777"
            g_bad_reply = bad_reply.replace(sid_bad, gsid_bad)
            g_bad_sha = hashlib.sha256(g_bad_reply.encode("utf-8")).hexdigest()
            g_bad_arch = arch_dir / f"{gsid_bad}.txt"
            g_bad_arch.write_text(g_bad_reply, encoding="utf-8")
            os.chmod(g_bad_arch, 0o600)
            gcon.execute(
                "INSERT INTO gemini_owner_receipts VALUES (?,?,?,?,?,?,?)",
                (gsid_bad, prompt, prompt_sha, g_bad_sha, str(g_bad_arch), g_bad_sha, "2026-12-12T02:00:00Z"),
            )
            gcon.commit()
            gcon.close()
            os.chmod(r_db, 0o600)

            g_bad_ap = ra.OwnerApproval(
                owner="B", release_sha=sha, session_id=gsid_bad, verdict="APPROVE", summary="bad",
            )
            ok_gb, r_gb = gr.verify_gemini_owner_session_in_receipts(
                db, gsid_bad, sha, expected_owner="B", expected_approval=g_bad_ap,
                owner_prompt_matcher=rte._owner_prompt_matches, expected_prompt_sha256=prompt_sha,
            )
            self.assertFalse(ok_gb)
            self.assertIn("11-question", r_gb)
            self.assertIsNone(
                gr.find_verified_gemini_owner_session_in_receipts(
                    db, sha, expected_owner="B", expected_prompt_sha256=prompt_sha,
                    owner_prompt_matcher=rte._owner_prompt_matches,
                )
            )
            gem_recs, gem_blocked = ros._scan_gemini_receipts_canonical(
                db, release_sha=sha, oid="B", canon_sha=ros.canonical_prompt_sha256(prompt),
                owner_prompt_matcher=rte._owner_prompt_matches,
            )
            self.assertFalse(gem_blocked)
            self.assertEqual(gem_recs, [])

            # 5) --approval-issue path (verify_issue_owner_comments): bad comment rejected before verify_owner_session_fn
            diags = []
            verified_bad = ogc.verify_issue_owner_comments(
                [{"body": bad_reply}],
                owner_id="B",
                stage="module",
                round_num=1,
                last_good_sha=sha,
                session_db=str(db),
                expected_prompt_sha=prompt_sha,
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                approval_diagnostics=diags,
                ra_mod=ra,
                record_diag_fn=lambda *a, **kw: None,
                expected_prompt=prompt,
            )
            self.assertEqual(verified_bad, [])

            verified_good = ogc.verify_issue_owner_comments(
                [{"body": good_reply}],
                owner_id="B",
                stage="module",
                round_num=1,
                last_good_sha=sha,
                session_db=str(db),
                expected_prompt_sha=prompt_sha,
                verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                approval_diagnostics=diags,
                ra_mod=ra,
                record_diag_fn=lambda *a, **kw: None,
                expected_prompt=prompt,
            )
            self.assertEqual(len(verified_good), 1)
            self.assertEqual(verified_good[0].session_id, sid_good)

    def test_stateless_session_guidance_and_inline_git_evidence_domain_scoping(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "tester"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=str(repo), check=True, capture_output=True)
            (repo / "prompts").mkdir(parents=True, exist_ok=True)
            (repo / "02-domain-model").mkdir(parents=True, exist_ok=True)
            (repo / "09-security-governance").mkdir(parents=True, exist_ok=True)
            (repo / "prompts/owner-a.md").write_text("# Owner A\n", encoding="utf-8")
            (repo / "prompts/owner-b.md").write_text("# Owner B\n", encoding="utf-8")
            (repo / "02-domain-model/spec.md").write_text("domain v1\n", encoding="utf-8")
            (repo / "09-security-governance/sec.md").write_text("security v1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "chore: base"], cwd=str(repo), check=True, capture_output=True)
            main_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, text=True, capture_output=True
            ).stdout.strip()

            (repo / "02-domain-model/spec.md").write_text("domain v1\ndomain_marker_token_b\n", encoding="utf-8")
            (repo / "09-security-governance/sec.md").write_text("security v1\nsecurity_marker_token_i\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "fix: domain and security updates (#3989)"], cwd=str(repo), check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, text=True, capture_output=True
            ).stdout.strip()

            diff_stat = subprocess.run(
                ["git", "-c", "core.quotePath=false", "diff", "--stat", f"{main_sha}..{head_sha}"],
                cwd=str(repo), check=True, text=True, capture_output=True,
            ).stdout
            cfg = {
                "chief_owner": "A",
                "owners": {
                    "A": {
                        "role": "Chief Release Owner",
                        "prompt_path": "prompts/owner-a.md",
                        "is_chief_owner": True,
                        "path_prefixes": ["scripts/"],
                    },
                    "B": {
                        "role": "Domain Model Owner",
                        "prompt_path": "prompts/owner-b.md",
                        "is_chief_owner": False,
                        "path_prefixes": ["02-domain-model/"],
                    },
                },
            }
            changed = ["02-domain-model/spec.md", "09-security-governance/sec.md"]

            prompt_a = ra.build_owner_review_prompt(
                repo,
                "A",
                cfg,
                release_branch="release-staging/2026-12-12",
                release_sha=head_sha,
                pr_numbers=[3989],
                changed_files=changed,
                diff_summary=diff_stat,
                trusted_ref=main_sha,
                domain_scoped=True,
            )
            prompt_b = ra.build_owner_review_prompt(
                repo,
                "B",
                cfg,
                release_branch="release-staging/2026-12-12",
                release_sha=head_sha,
                pr_numbers=[3989],
                changed_files=changed,
                diff_summary=diff_stat,
                trusted_ref=main_sha,
                domain_scoped=True,
            )

            # Chief Owner A gets full inline commits + full unified diff + stateless guidance
            self.assertIn("### Included Commits", prompt_a)
            self.assertIn("fix: domain and security updates (#3989)", prompt_a)
            self.assertIn("### Inline Unified Diff", prompt_a)
            self.assertIn("+domain_marker_token_b", prompt_a)
            self.assertIn("+security_marker_token_i", prompt_a)
            self.assertIn("严禁仅因当前会话未挂载 Rmc 或 GitHub 工具而直接 Fail-Closed `REJECT`", prompt_a)
            self.assertIn("仍必须 Fail-Closed `REJECT`", prompt_a)
            self.assertLess(len(prompt_a.encode("utf-8")), rpb.PROMPT_HARD_BYTE_LIMIT)

            # Module Owner B gets domain-scoped unified diff only (no cross-domain leak)
            self.assertIn("+domain_marker_token_b", prompt_b)
            self.assertNotIn("+security_marker_token_i", prompt_b)
            self.assertLess(len(prompt_b.encode("utf-8")), rpb.PROMPT_HARD_BYTE_LIMIT)

            # Prompt hash is strictly deterministic across repeated builds
            prompt_a_repeat = ra.build_owner_review_prompt(
                repo,
                "A",
                cfg,
                release_branch="release-staging/2026-12-12",
                release_sha=head_sha,
                pr_numbers=[3989],
                changed_files=changed,
                diff_summary=diff_stat,
                trusted_ref=main_sha,
                domain_scoped=True,
            )
            self.assertEqual(prompt_a, prompt_a_repeat)

    def test_large_inline_diff_still_obeys_hard_28kb_prompt_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "tester"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "tester@example.com"], cwd=str(repo), check=True, capture_output=True)
            (repo / "prompts").mkdir(parents=True, exist_ok=True)
            (repo / "prompts/owner-a.md").write_text("# Owner A\n", encoding="utf-8")
            (repo / "big.txt").write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=str(repo), check=True, capture_output=True)
            main_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, text=True, capture_output=True
            ).stdout.strip()

            (repo / "big.txt").write_text("\n".join(f"line_{i:04d}_" + "x" * 60 for i in range(600)) + "\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "feat: large diff"], cwd=str(repo), check=True, capture_output=True)
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=str(repo), check=True, text=True, capture_output=True
            ).stdout.strip()

            cfg = {
                "chief_owner": "A",
                "owners": {
                    "A": {
                        "role": "Chief Release Owner",
                        "prompt_path": "prompts/owner-a.md",
                        "is_chief_owner": True,
                        "path_prefixes": ["**"],
                    },
                },
            }
            prompt = ra.build_owner_review_prompt(
                repo,
                "A",
                cfg,
                release_branch="release-staging/2026-12-12",
                release_sha=head_sha,
                pr_numbers=[4000],
                changed_files=["big.txt"],
                diff_summary=" big.txt | 600 +++\n 1 file changed, 600 insertions(+)",
                trusted_ref=main_sha,
                domain_scoped=True,
            )
            self.assertLess(len(prompt.encode("utf-8")), rpb.PROMPT_HARD_BYTE_LIMIT)
            self.assertIn(eq.ELEVEN_QUESTIONS_MARKER, prompt)
            self.assertIn("## Mandatory Output Contract", prompt)
            for qid, _ in eq.ELEVEN_QUESTIONS:
                self.assertIn(f"- {qid}:", prompt)


if __name__ == "__main__":
    unittest.main()
