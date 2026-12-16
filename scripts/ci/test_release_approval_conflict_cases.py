#!/usr/bin/env python3
"""Unit tests for canonical A-I Owner release approval gate (scripts/ci/release_approval.py)."""

from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_approval as ra  # noqa: E402

SHA = "a" * 40


class ReleaseApprovalConflictCasesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ra.load_release_owners()

    def test_q1_q11_prose_discussing_rejection_conditions_does_not_false_trigger_conflict(self) -> None:
        sid = "77777777-7777-4777-8777-777777777777"
        sha = "b" * 40
        q_lines = "\n".join([
            "Q1: Verified the gate returns changes_requested when head is stale and cannot approve stale head SHA.",
            "Q2: Confirmed that if a dependency PR is not approved, merge remains blocked.",
            "Q3: Checked fail-closed guardrails: 不能批准旧 SHA，且未通过校验时门禁会返回不予通过。",
            "Q4: Boundary check: no unapproved commits or stale artifacts remain in this release.",
            "Q5: Concurrency and lock paths verified with zero regressions.",
            "Q6: Error handling returns explicit diagnostics without silent fallback.",
            "Q7: Retry and timeout budgets remain bounded.",
            "Q8: Backward compatibility with v2 owner roster preserved.",
            "Q9: Unit tests cover both positive and fail-closed rejection paths.",
            "Q10: No unexpected file modifications outside target module.",
            "Q11: Ready for release train merge on the verified release_sha.",
        ])
        approve_body = (
            f"{q_lines}\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified Q1-Q11 invariants and confirmed stale-head rejection guardrails.\n"
        )
        parsed, reason = ra.parse_owner_approval(
            approve_body,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed, reason)
        assert parsed is not None
        self.assertEqual(parsed.verdict, "APPROVE")

        q1_owner_b_body = (
            "Q1: Owner B 不能批准旧 SHA，已验证。\n"
            + "\n".join(q_lines.splitlines()[1:])
            + "\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified Q1-Q11 invariants including Owner B stale SHA check.\n"
        )
        parsed2, reason2 = ra.parse_owner_approval(
            q1_owner_b_body,
            expected_owner="B",
            expected_sha=sha,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed2, reason2)
        assert parsed2 is not None
        self.assertEqual(parsed2.verdict, "APPROVE")

        for subbullet_case in (
            "Q3: Verified rejection isolation:\n- Rejected PRs are isolated properly from replay.",
            "Q9: Test coverage:\n- Reject paths in parser were audited and verified.",
            "Q2: Gate behavior:\n- Not approved PRs cannot enter the release branch.",
            "Q7: Retry policy:\n- status: failed checks trigger backoff",
            "Q3: 边界回归:\n- 不能批准旧 SHA 的回归用例已验证通过。",
            "Q6: 状态机覆盖:\n- Changes_requested 状态在三态解析中被正确区分。",
            "Q9: Unit coverage:\n- Cannot approve stale SHA case is covered by unit test.",
            "Q3: 已核查门禁。Owner B 驳回旧 SHA 的路径已覆盖测试。",
            "Q4: Checked fallback: we cannot approve stale SHAs in the old gate, verified fixed.",
            "Q1: 本检查在 head 过期时不能批准，已验证回归。",
            "Q2: 本变更在测试失败时不能批准，门禁保持 Fail-Closed。",
            "Q3: 此PR拒绝无效签名输入并在单元测试中覆盖。",
            "Q4: PR #269: Verified v1.2.3 and scripts/ci/release_approval.py without regressions.",
            "Q7: Retry policy:\n- status: failed 仅用于记录历史失败态，不影响当前审批。",
            "Q7: 重试策略:\n- 状态: failed 检查触发退避",
            "Q7: 门禁策略:\n- 状态：blocked 时保持门禁关闭",
            "Q1: Verified gate behavior: the release is rejected when sha mismatches.",
            "Q2: Checked rule: PR is not approved when tests fail.",
            "Q3: Verified invariant: change cannot be approved without owner sign-off.",
            "Q4: The patch is rejected automatically on stale SHA, verified in unit tests.",
            "Q5: 已验证门禁：该变更不予批准的条件为测试失败。",
            "Q9: Confirmed: this commit cannot be approved if signature is missing.",
            "Q10: Verified: release is not approved when CI fails.",
            "Q2: Status: failed is checked in tests.",
            "Q2: Checked that when tests fail, this PR is not approved.",
            "Q3: 在 X 情况下无法通过门禁，已覆盖测试。",
        ):
            with self.subTest(subbullet_case=subbullet_case):
                subbullet_body = (
                    f"{q_lines}\n{subbullet_case}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: B\n"
                    f"release_sha: {sha}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified Q1-Q11 technical sub-bullets without false conflict.\n"
                )
                parsed_sb, reason_sb = ra.parse_owner_approval(
                    subbullet_body,
                    expected_owner="B",
                    expected_sha=sha,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                )
                self.assertIsNotNone(parsed_sb, reason_sb)
                assert parsed_sb is not None
                self.assertEqual(parsed_sb.verdict, "APPROVE")

    def test_explicit_outside_verdict_or_self_rejection_still_fails_closed(self) -> None:
        sid = "88888888-8888-4888-8888-888888888888"
        sha = "c" * 40
        base_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Storage transaction and rollback invariants verified.\n"
        )
        for prefix in (
            "Verdict: REJECT",
            "Decision: do not approve",
            "结论: 不予批准",
            "裁决：驳回",
            "I cannot approve this PR.",
            "本人不予批准此PR。",
            "Cannot approve this PR.",
            "Do not approve this release.",
            "Not approved due to missing tests.",
            "不予批准：缺少测试",
            "不能批准：存在回归风险",
            "不予通过 - 缺少边界测试",
            "拒绝合入此 PR",
            "驳回发布：存在 P0 缺陷",
            "However, I cannot approve this PR.",
            "Therefore, I cannot approve this PR.",
            "经过审查，本人不予批准。",
            "本人明确不予批准此PR。",
            "I reject PR #269.",
            "1. Verdict: REJECT",
            "Overall Verdict: REJECT",
            "Verdict: REQUEST_CHANGES",
            "1. **Verdict**: REJECT",
            "1. **Verdict:** REJECT",
            "1. **结论**：不予批准",
            "1. **REJECT**",
            "1. **Cannot approve** this PR.",
            "- I cannot approve this PR.",
            "**I cannot approve this PR.**",
            "* We cannot approve this release.",
            "- 本人不予批准此PR。",
            "**本人不予批准此PR。**",
            "1. 本人不予批准此PR。",
            "Owner B: REJECT",
            "Owner B: REQUEST_CHANGES",
            "Owner B: 驳回",
            "本人驳回此PR。",
            "Final Status: REJECT",
            "Review Status: FAILED",
            "Approval Status: BLOCKED",
            "Gate Status: FAIL",
            "Overall Status: REJECTED",
            "Status: REJECT",
            "Status: REQUEST_CHANGES",
            "Status: CHANGES_REQUESTED",
            "Q11: Verdict: REJECT",
            "Q11: 最终裁决：不予批准",
            "Q11: REQUEST_CHANGES",
            "Q11: REJECT",
            "Q11: Cannot approve this PR.",
            "Q11: Owner B: REJECT",
            "Q11: **Verdict**: REJECT",
            "Q11: Status: REJECT",
            "Q11: I cannot approve this PR.",
            "Q11: 本人不予批准此 PR。",
            "Q11: 不予批准：缺少测试",
            "我无法批准此 PR。",
            "本人无法批准此发布。",
            "本人不批准此 PR。",
            "我不通过此次发布。",
            "本人拒绝此 PR。",
            "Owner B 不通过",
            "I'm unable to approve this PR.",
            "We're unable to approve this release.",
            "I request changes on this PR.",
            "I am rejecting this PR.",
            "This PR is not approved.",
            "This PR cannot be approved.",
            "This release is rejected.",
            "After reviewing the diff. I cannot approve this PR.",
            "经过全面审查。本人不予批准此PR。",
            "Review complete: I cannot approve this PR.",
            "Owner B: I cannot approve this PR.",
            "审查结果：本人不予批准此PR。",
            "Review complete! I cannot approve this PR.",
            "Is this ready? I cannot approve this PR.",
            "After reviewing the diff. Verdict: REJECT",
            "审查完成。不予批准此PR。",
            "此PR不予批准。",
            "该PR不能批准。",
            "本次发布不予通过。",
            "本PR拒绝合入。",
            "PR #269 不予批准。",
            "Release is not approved.",
            "PR #269 is rejected.",
            "PR #269 cannot be approved.",
            "Change is not approved.",
            "The patch is rejected.",
            "This commit cannot be approved.",
            "__Verdict: REJECT__",
            "_Verdict: REJECT_",
            "**Verdict: REJECT**",
            "__Status: REJECTED__",
            "__I cannot approve this PR.__",
            "__I cannot approve this PR__",
            "1. __Cannot approve__ this PR.",
            "Verdict: __REJECT__ (see Q3)",
            "__Verdict: REJECT__.",
            "__此PR不予批准。__",
            "Q11: - Verdict: REJECT",
            "Q11) Verdict: REJECT",
            "**1)** Verdict: REJECT",
            "+ Verdict: REJECT",
            "- [x] Verdict: REJECT",
            "- [ ] I cannot approve this PR.",
            "【最终裁决：不予批准】",
            "【结论】：不予批准",
            "（本人不予批准此PR）",
            "状态: REJECT",
            "状态: 不予批准",
            "状态: REQUEST_CHANGES",
            "经过全面审查，不予批准此PR。",
            "经过审查，不予通过。",
            "综上所述，驳回发布。",
            "综上所述，拒绝合入。",
            "审查结果：不予批准此PR。",
            "经过全面审查，结论：不予批准",
            "审查完成，不予批准此PR。",
            "存在 P0 缺陷，拒绝合入。",
            "经复核，驳回发布。",
            "However, cannot approve this PR.",
            "Overall, cannot approve this PR.",
            "Therefore, changes_requested.",
            "As a result, not approved.",
            "Note - I cannot approve this PR.",
            "审查意见 — 本人不予批准此PR。",
            "After reviewing the diff, Verdict: REJECT",
            "I cannot approve it.",
            "I cannot approve #269.",
            "I do not approve of this PR.",
            "I will reject this PR.",
            "I reject it.",
            "I am not approving this PR.",
            "I cannot approve without more tests.",
            "I cannot approve these changes.",
            "I cannot approve as-is.",
            "I do not approve these changes.",
            "暂不予批准。",
            "明确不予批准。",
            "因此不予批准。",
            "由于存在风险，所以不予批准。",
            "经过审查我认为不予批准。",
            "本轮审查不予批准。",
            "This PR cannot be approved until fixed.",
            "This PR is rejected unless you add tests.",
            "(1) I cannot approve this PR.",
            "（1）I cannot approve this PR.",
            "As noted above I cannot approve this PR.",
            "I verified the tests failed and I cannot approve this PR.",
            "I checked the diff and I cannot approve this PR.",
            "I tested the build and I reject this PR.",
            "Confirmed I cannot approve this PR.",
            "I verified that we cannot approve this PR.",
            "Note: Verdict: BLOCKED",
            "Review summary: Status: FAILED",
            "My note: Decision: 不批准",
            "审查说明：结论：不批准",
            "Note: Owner B: 不批准",
            "Note: Final Status: BLOCK",
            "不能批准 PR #269",
            "不予批准 PR #269",
            "经过仔细核查，无法批准此 PR。",
            'Verdict: "REJECT"',
            "结论：“不予批准”",
            # P0-1: idx == 0 bracketed/quoted leading clause
            "(本人不予批准此PR), 详见下文。",
            "(Cannot approve this PR), see Q3.",
            "(REJECT), see details below.",
            "【不予批准】, 缺少测试。",
            # P0-2: real first-person rejections preceded by domain nouns / until
            "Per release policy I cannot approve this PR.",
            "Due to the failing gate I cannot approve this PR.",
            "Because of the race condition I cannot approve this PR.",
            "Until this is fixed I cannot approve this PR.",
            "Under this rule I reject this PR.",
            "After reviewing the mock tests I cannot approve this PR.",
            # P1-2: intra-word Markdown emphasis before prefilter
            "Verdict: **RE**JECT",
            "结论：**驳**回",
            # P1-3: inverted conditional rejection with Unless
            "Q11: Unless you add tests, this PR is rejected.",
            "Q11: Unless fixed, this PR cannot be approved.",
            # P1-4: high-frequency core EN/ZH rejection phrasings
            "I am requesting changes on this PR.",
            "I'm requesting changes on this PR.",
            "I still cannot approve this PR.",
            "This PR should not be approved.",
            "This PR is blocked.",
            "鉴于上述风险我无法批准此PR。",
            "虽然测试通过但我拒绝合入此PR。",
            "目前无法批准此PR。",
        ):
            with self.subTest(prefix=prefix):
                parsed, reason = ra.parse_owner_approval(
                    f"{prefix}\n\n{base_block}",
                    expected_owner="B",
                    expected_sha=sha,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed conflict for {prefix!r}")
                self.assertIn("conflicting", reason.lower())

        # Trailing fenced APPROVE with outside-body conflict (used_trailing_fence=True)
        for prefix in ("Cannot approve this PR.", "Verdict: REQUEST_CHANGES", "1. Verdict: REJECT"):
            with self.subTest(trailing_fence_prefix=prefix):
                fenced_reply = f"{prefix}\n\n```yaml\n{base_block}```\n"
                parsed_tf, reason_tf = ra.parse_owner_approval(
                    fenced_reply,
                    expected_owner="B",
                    expected_sha=sha,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_tf, f"Expected fail-closed conflict for trailing fence {prefix!r}")
                self.assertIn("conflicting", reason_tf.lower())

    def test_conflict_regex_no_redos_on_20k_spaces(self) -> None:
        sid = "99999999-9999-4999-8999-999999999999"
        sha = "d" * 40
        for label, payload in (
            ("20k_spaces", " " * 20000),
            ("20k_newlines", "\n" * 20000),
            ("10k_space_newlines", " \n" * 10000),
            ("ordered_list_20k_spaces", "1. " + " " * 20000 + "X"),
            ("ordered_list_20k_tabs", "1.\t" + "\t" * 20000 + "X"),
            ("owner_colon_20k_spaces", "Owner B:" + " " * 20000 + "X"),
            ("owner_colon_star_20k_spaces", "Owner B: *" + " " * 20000 + "X"),
            ("20k_underscores", "_" * 20000),
            ("20k_verdict_underscores", "__Verdict: " + "_" * 20000 + "X"),
            ("20k_dots", "." * 20000),
            ("20k_colons", ":" * 20000),
            ("10k_dot_clauses", "a." * 10000),
            ("20k_brackets", "(" * 10000 + ")" * 10000),
            ("20k_dashes", "a - " * 5000),
            ("20k_spaces_trailing_dash", " " * 20000 + "-"),
            ("20k_list_markers", "- + # > " * 2500),
            ("100k_colons", ":" * 100000),
            ("100k_aa_commas", "aa," * 33333),
            ("100k_verdict_spaces", "Note: Verdict:" + " " * 100000 + "X"),
        ):
            with self.subTest(payload=label):
                t0 = time.monotonic()
                self.assertIsNone(ra._OWNER_BODY_CONFLICT_RE.search(payload))
                self.assertFalse(ra.has_outside_body_rejection_conflict(payload))
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 0.1, f"ReDoS regression ({label}): took {elapsed:.3f}s")
                parsed, reason = ra.parse_owner_approval(
                    f"{payload}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: B\n"
                    f"release_sha: {sha}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified storage and transaction invariants under whitespace stress.\n",
                    expected_owner="B",
                    expected_sha=sha,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNotNone(parsed, reason)
                assert parsed is not None
                self.assertEqual(parsed.verdict, "APPROVE")

        # Prefilter-penetrating 20k-50k payloads that reach _strip_outside_line_prefix_with_meta
        for label, payload, expected_conflict in (
            ("50k_task_box_fail", "[x] " * 50000 + "fail", False),
            ("20k_ordered_list_reject", "1. " * 20000 + "reject", True),
            ("20k_question_prefix_fail", "Q1: " * 20000 + "fail", False),
        ):
            with self.subTest(prefilter_penetrating_payload=label):
                t0 = time.monotonic()
                actual = ra.has_outside_body_rejection_conflict(payload)
                elapsed = time.monotonic() - t0
                self.assertEqual(actual, expected_conflict, f"Unexpected conflict result for {label}")
                self.assertLess(elapsed, 0.1, f"O(N^2) prefix-strip regression ({label}): took {elapsed:.3f}s")



    def test_p1_anaphoric_and_submission_targets_not_exempted_by_meta_prefix(self) -> None:
        for clause in (
            "Q3: Verified that we cannot approve the above.",
            "Q3: Verified that we cannot approve the proposed submission.",
            "Q3: Confirmed that I do not approve the foregoing.",
            "Q3: Verified that we cannot approve this submission.",
            "Q3: Verified that we cannot approve this pr.",
            "Q3: Verified that we cannot approve this change.",
            "Q3: Verified that we cannot approve the current submission.",
            "Q3: Confirmed that we cannot approve the same.",
        ):
            with self.subTest(clause=clause):
                self.assertTrue(ra.has_outside_body_rejection_conflict(clause))
                body = f"EV@HEAD: {SHA}\n" + "\n".join(
                    [f"- Q{i}: verified ok" for i in range(1, 12) if i != 3] + [f"- {clause}"]
                )
                decision, reason = ra.parse_owner_approval(
                    body,
                    expected_owner="owner-i",
                    expected_sha=SHA,
                    require_eleven_questions=True,
                )
                self.assertIsNone(decision)
                self.assertIn("conflicting rejection", reason)

        # Unlisted targets with `we cannot approve` must fail closed under narrow whitelist
        self.assertTrue(
            ra.has_outside_body_rejection_conflict(
                "Q3: Verified that we cannot approve fake-sub-check."
            )
        )
        # Narrow-whitelist technical bad-input system description remains exempted
        self.assertFalse(
            ra.has_outside_body_rejection_conflict(
                "Q3: Verified that we reject stale head SHAs."
            )
        )

    def test_p2_460kb_repeated_meta_prefix_linear_time(self) -> None:
        payload = "Verified that we reject stale head SHAs. " * 10000
        t0 = time.perf_counter()
        res = ra.has_outside_body_rejection_conflict(payload)
        elapsed = time.perf_counter() - t0
        self.assertFalse(res)
        self.assertLess(elapsed, 2.0, f"Expected linear time on 460KB payload, got {elapsed:.3f}s")

    def test_r2_01_html_tags_and_br_cannot_split_or_mask_rejection_phrases(self) -> None:
        sha = "a" * 40
        sid = "99999999-9999-4999-8999-999999999999"
        approve_tail = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: owner-i\n"
            f"release_sha: {sha}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all storage and CI invariants cleanly."
        )
        for clause in (
            "we cannot <br> approve",
            "we cannot <br/> approve",
            "we <span>cannot</span> approve",
            "we <div>cannot</div> approve",
            "we <em>cannot</em> approve",
            "we <b>cannot</b> approve",
            "we <customtag>cannot</customtag> approve",
            "we<x-tag>cannot</x-tag>approve",
        ):
            with self.subTest(clause=clause):
                self.assertTrue(ra.has_outside_body_rejection_conflict(clause))
                body = f"EV@HEAD: {sha}\n" + "\n".join(
                    [f"- Q{i}: verified ok" for i in range(1, 12) if i != 3] + [f"- Q3: {clause}", approve_tail]
                )
                decision, reason = ra.parse_owner_approval(
                    body,
                    expected_owner="owner-i",
                    expected_sha=sha,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                )
                self.assertIsNone(decision)
                self.assertIn("conflicting rejection", reason)

        # Backtick-wrapped HTML rejection stays masked by parse_owner_approval code stripping
        masked_body = f"EV@HEAD: {sha}\n" + "\n".join(
            [f"- Q{i}: verified ok" for i in range(1, 12)]
            + ["`we <span>cannot</span> approve`", "AIMBA_RELEASE_APPROVAL:\nowner: owner-i\nrelease_sha: " + sha + "\nsession_id: 99999999-9999-4999-8999-999999999999\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all storage and CI invariants cleanly."]
        )
        decision, reason = ra.parse_owner_approval(
            masked_body,
            expected_owner="owner-i",
            expected_sha=sha,
            expected_session_id="99999999-9999-4999-8999-999999999999",
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(decision, reason)

    def test_r2_02_branch_targets_not_exempted_by_meta_prefix(self) -> None:
        sha = "a" * 40
        for clause in (
            "Q3: Verified that we cannot approve current branch.",
            "Q3: Verified that we cannot approve the current branch.",
            "Q3: Verified that we cannot approve this branch.",
            "Q3: Verified that we cannot approve target branch.",
            "Q3: Verified that we cannot approve release branch.",
        ):
            with self.subTest(clause=clause):
                self.assertTrue(ra.has_outside_body_rejection_conflict(clause))
                body = f"EV@HEAD: {sha}\n" + "\n".join(
                    [f"- Q{i}: verified ok" for i in range(1, 12) if i != 3] + [f"- {clause}"]
                )
                decision, reason = ra.parse_owner_approval(
                    body,
                    expected_owner="owner-i",
                    expected_sha=sha,
                    require_eleven_questions=True,
                )
                self.assertIsNone(decision)
                self.assertIn("conflicting rejection", reason)


    def test_p1_followup_summary_extra_backtick_and_sticky_exclude_e2e(self) -> None:
        SHA = "a" * 40
        import time

        sid = "sid-p1-followup-296"

        def _block(summary: str = "Verified PR #296; all checks passed.", extra: str = "", outside: str = "") -> str:
            prefix = f"{outside}\n\n" if outside else ""
            extra_part = f"{extra}\n" if extra else ""
            return (
                f"{prefix}AIMBA_RELEASE_APPROVAL:\nowner: K\nrelease_sha: {SHA}\n"
                f"session_id: {sid}\nverdict: APPROVE\nrejected_prs: none\nsummary: {summary}\n{extra_part}"
            )

        # P1-1: summary and extra_lines unified into has_outside_body_rejection_conflict
        for label, bad_summary in (
            ("p1_1_summary_verdict_reject", "Verified PR #296; Verdict: REJECT"),
            ("p1_1_summary_i_reject_pr", "Verified PR #296; I reject this PR"),
            ("p1_1_summary_zh_cannot_approve", "本次复核发现问题，本人无法批准此PR"),
            ("p1_1_summary_all_backtick_reject", "`I reject this PR`"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra._summary_has_body_conflict(bad_summary))
                parsed, reason = ra.parse_owner_approval(
                    _block(summary=bad_summary), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        for label, bad_extra in (
            ("p1_1_extra_i_reject", "I reject this PR."),
            ("p1_1_extra_zh_cannot_approve", "本人无法批准此 PR"),
        ):
            with self.subTest(case=label):
                parsed, reason = ra.parse_owner_approval(
                    _block(extra=bad_extra), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        benign_summary = "Verified PR #296; `Verdict: REJECT` is blocked"
        parsed_ok, reason_ok = ra.parse_owner_approval(
            _block(summary=benign_summary), expected_owner="K", expected_sha=SHA,
            expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed_ok, f"Benign summary wrongly blocked: {reason_ok}")
        assert parsed_ok is not None
        self.assertEqual(parsed_ok.verdict, "APPROVE")

        # P1-2: full-backtick nested colon line and mid-word split backtick spans
        for label, bad_bt in (
            ("p1_2a_nested_colon_backtick", "`Note: Verdict: REJECT`"),
            ("p1_2b_split_verdict_reject", "`Verdict: RE`JECT"),
            ("p1_2b_split_status_blocked", "`Status: B`LOCKED"),
            ("p1_2b_split_left_verdict", "V`erdict: REJECT`"),
            ("p1_2b_split_zh_verdict", "最终`裁决：不`批准"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_bt))
                parsed, reason = ra.parse_owner_approval(
                    _block(outside=bad_bt), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        # P1-3: sticky exclusion reset across parens, slash, ideographic comma, transition adverbs
        for label, bad_sticky in (
            ("p1_3_en_paren", "For example we reject bad inputs (I cannot approve this PR)"),
            ("p1_3_en_close_paren", "(For example we reject bad inputs) I cannot approve this PR"),
            ("p1_3_en_slash", "For example we reject bad inputs / I cannot approve this PR"),
            ("p1_3_en_however", "For example we reject bad inputs however I cannot approve this PR"),
            ("p1_3_en_therefore", "For example we reject bad inputs therefore I cannot approve this PR"),
            ("p1_3_zh_paren", "例如我们不批准旧版（我无法批准此PR）"),
            ("p1_3_zh_dunhao", "例如我们不批准旧版、我无法批准此PR"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_sticky))
                parsed, reason = ra.parse_owner_approval(
                    _block(outside=bad_sticky), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        # 104KB linear-time complexity guard
        payload_104k = "Verified that we reject invalid inputs. " * 2600
        t0 = time.perf_counter()
        res_104k = ra.has_outside_body_rejection_conflict(payload_104k)
        elapsed_104k = time.perf_counter() - t0
        self.assertFalse(res_104k)
        self.assertLess(elapsed_104k, 0.5, f"104KB scan too slow: {elapsed_104k:.4f}s")

    def test_p1_followup_html_block_backtick_and_unknown_tag_midword_bypasses(self) -> None:
        sid = "55555555-6666-4777-8888-999999999999"

        def _block(outside: str = "", summary: str = "Verified PR #296; all tests pass.", extra: str = "") -> str:
            extra_part = f"{extra}\n" if extra else ""
            return (
                f"{outside}\n"
                "AIMBA_RELEASE_APPROVAL:\n"
                "owner: K\n"
                f"release_sha: {SHA}\n"
                f"session_id: {sid}\n"
                "verdict: APPROVE\n"
                "rejected_prs: none\n"
                f"summary: {summary}\n"
                f"{extra_part}"
            )

        # P1-2: HTML block tags combined with backtick-wrapped verdict/status lines
        for label, payload in (
            ("p1_2_br_reject", "`Verdict`: <br>`REJECT`"),
            ("p1_2_br_hold", "`Verdict`: <br>`HOLD`"),
            ("p1_2_p_reject", "<p>`Verdict`:</p><p>`REJECT`</p>"),
            ("p1_2_div_blocked", "<div>`Status`:</div><div>`BLOCKED`</div>"),
        ):
            with self.subTest(case=label):
                parsed, reason = ra.parse_owner_approval(
                    _block(outside=payload), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        for label, payload in (
            ("p1_2_extra_br_reject", "`Verdict`: <br>`REJECT`"),
            ("p1_2_extra_div_blocked", "<div>`Status`:</div><div>`BLOCKED`</div>"),
        ):
            with self.subTest(case=label):
                parsed, reason = ra.parse_owner_approval(
                    _block(extra=payload), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        parsed_sum_bt, reason_sum_bt = ra.parse_owner_approval(
            _block(summary="`Verdict`: <br>`HOLD` after review."), expected_owner="K", expected_sha=SHA,
            expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(parsed_sum_bt, "Expected fail-closed for P1-2 summary bypass")
        self.assertIn("conflicting rejection phrase", reason_sum_bt)

        # P1-3: Unknown HTML tags splitting words mid-token
        for label, payload in (
            ("p1_3_midword_reject", "Verdict: <x>RE</x><y>JECT</y>"),
            ("p1_3_midword_verdict_and_reject", "<x>V</x><y>erdict</y>: <x>RE</x><y>JECT</y>"),
            ("p1_3_midword_cannot", "I <x>can</x><y>not</y> approve this PR."),
            ("p1_3_custom_verdict", "<custom>Verdict</custom>: REJECT"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(payload))
                parsed, reason = ra.parse_owner_approval(
                    _block(outside=payload), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        for label, payload in (
            ("p1_3_extra_midword_reject", "<x>V</x><y>erdict</y>: <x>RE</x><y>JECT</y>"),
            ("p1_3_extra_midword_cannot", "I <x>can</x><y>not</y> approve this PR."),
        ):
            with self.subTest(case=label):
                parsed, reason = ra.parse_owner_approval(
                    _block(extra=payload), expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}")
                self.assertIn("conflicting rejection phrase", reason)

        parsed_sum_unk, reason_sum_unk = ra.parse_owner_approval(
            _block(summary="Verdict: <foo>RE</foo><bar>JECT</bar>"), expected_owner="K", expected_sha=SHA,
            expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(parsed_sum_unk, "Expected fail-closed for P1-3 summary bypass")
        self.assertIn("conflicting rejection phrase", reason_sum_unk)

        # Benign controls stay APPROVE
        for label, body in (
            ("benign_p_backtick_literal", _block(outside="<p>Verified `Verdict: REJECT` rule passes cleanly.</p>")),
            ("benign_custom_tag_note", _block(outside="<custom>Note</custom>: All checks passed cleanly.")),
            ("benign_unknown_summary", _block(summary="<foo>Verified</foo> PR #296; all checks pass.")),
        ):
            with self.subTest(case=label):
                parsed_ok, reason_ok = ra.parse_owner_approval(
                    body, expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNotNone(parsed_ok, f"Benign case wrongly blocked ({label}): {reason_ok}")
                assert parsed_ok is not None
                self.assertEqual(parsed_ok.verdict, "APPROVE")


    def test_p1_fail_closed_meta_whitelist_backtick_colon_value_and_unknown_tag_bt_e2e(self) -> None:
        sid = "66666666-7777-4888-8999-aaaaaaaaaaaa"

        def _block(outside: str = "", summary: str = "Verified PR #296; all checks pass.", extra: str = "") -> str:
            extra_part = f"{extra}\n" if extra else ""
            return (
                f"{outside}\n"
                "AIMBA_RELEASE_APPROVAL:\n"
                "owner: K\n"
                f"release_sha: {SHA}\n"
                f"session_id: {sid}\n"
                "verdict: APPROVE\n"
                "rejected_prs: none\n"
                f"summary: {summary}\n"
                f"{extra_part}"
            )

        def _trailing_fence(inner_extra: str) -> str:
            return (
                "```yaml\n"
                "AIMBA_RELEASE_APPROVAL:\n"
                "owner: K\n"
                f"release_sha: {SHA}\n"
                f"session_id: {sid}\n"
                "verdict: APPROVE\n"
                "rejected_prs: none\n"
                "summary: Verified PR #296; all checks pass.\n"
                f"\n{inner_extra}\n"
                "```\n"
            )

        # P1-1: 8/8 first-person explicit rejections under meta-reporting prefixes MUST fail closed
        p1_1_cases = (
            ("noted_i_cannot_p0", "Noted: I cannot approve with open P0 issues."),
            ("confirmed_i_cannot_sec", "Confirmed: I cannot approve for security reasons."),
            ("reported_i_req_changes", "Reported: I request changes on the auth middleware."),
            ("stated_i_reject_p0", "Stated: I reject with unresolved P0 blockers."),
            ("verified_that_i_reject_changes", "Verified that I reject the changes"),
            ("confirmed_that_i_cannot_all_prs", "Confirmed that I cannot approve all PRs in this train"),
            ("confirmed_that_i_cannot_our_release", "Confirmed that I cannot approve our release"),
            ("verified_that_i_reject_stale", "Verified that I reject stale SHAs in unit tests."),
            ("verified_that_we_req_changes", "Verified that we request changes on the auth middleware."),
            ("verified_that_we_veto", "Verified that we veto invalid deployments."),
            ("verified_that_we_reject_changes", "Verified that we reject the changes."),
        )
        for label, bad_line in p1_1_cases:
            with self.subTest(p1_1=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line))
                for slot, body in (
                    ("body", _block(outside=bad_line)),
                    ("summary", _block(summary=bad_line)),
                    ("extra", _block(extra=f"- {bad_line}")),
                ):
                    parsed, reason = ra.parse_owner_approval(
                        body, expected_owner="K", expected_sha=SHA,
                        expected_session_id=sid, require_expected_session_id=True,
                    )
                    self.assertIsNone(parsed, f"Expected fail-closed for {label} in {slot}")
                    self.assertIn("conflicting rejection phrase", reason)

        # P1-2: colon-bearing backtick value slots MUST fail closed in body, summary, extra_lines, trailing fence
        p1_2_cases = (
            ("verdict_colon_bt", "Verdict: `REJECT: critical bug found`"),
            ("final_verdict_colon_bt", "Final Verdict: `REQUEST_CHANGES: fix P0`"),
            ("decision_colon_bt", "Decision: `DO_NOT_MERGE: broken`"),
            ("zh_verdict_colon_bt", "最终裁决：`拒绝：存在P0漏洞`"),
            ("both_bt_colon_val", "`Verdict`: `REJECT: critical bug found`"),
            ("colon_in_label_bt_val", "`Verdict:` `REJECT: critical bug found`"),
            ("status_colon_bt", "Status: `BLOCKED: waiting on fix`"),
        )
        for label, bad_line in p1_2_cases:
            with self.subTest(p1_2=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line))
                for slot, body in (
                    ("body", _block(outside=bad_line)),
                    ("summary", _block(summary=bad_line)),
                    ("extra", _block(extra=f"- {bad_line}")),
                    ("trailing_fence", _trailing_fence(f"- {bad_line}")),
                ):
                    parsed, reason = ra.parse_owner_approval(
                        body, expected_owner="K", expected_sha=SHA,
                        expected_session_id=sid, require_expected_session_id=True,
                    )
                    self.assertIsNone(parsed, f"Expected fail-closed for {label} in {slot}")
                    self.assertIn("conflicting rejection phrase", reason)

        # P1-3: unknown HTML tag + backtick split symmetry MUST fail closed in body, summary, extra_lines, trailing fence
        p1_3_cases = (
            ("unknown_tag_bt_final_verdict", "`Final`<x>`Verdict`: `REJECT`"),
            ("unknown_tag_bt_colon_val", "`Final`<x>`Verdict`: `REJECT: critical bug`"),
            ("unknown_tag_bt_hold", "`Final`<custom>`Verdict`: `HOLD`"),
        )
        for label, bad_line in p1_3_cases:
            with self.subTest(p1_3=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line))
                for slot, body in (
                    ("body", _block(outside=bad_line)),
                    ("summary", _block(summary=bad_line)),
                    ("extra", _block(extra=f"- {bad_line}")),
                    ("trailing_fence", _trailing_fence(bad_line)),
                ):
                    parsed, reason = ra.parse_owner_approval(
                        body, expected_owner="K", expected_sha=SHA,
                        expected_session_id=sid, require_expected_session_id=True,
                    )
                    self.assertIsNone(parsed, f"Expected fail-closed for {label} in {slot}")
                    self.assertIn("conflicting rejection phrase", reason)

        # Benign controls MUST remain APPROVE
        # Namespaced HTML tags MUST NOT bypass outside-body or attribute conflict detection
        ns_cases = (
            ("ns_tag_attr_reject", '<x:widget title="VERDICT: REJECT">ok</x:widget>'),
            ("ns_tag_body_reject", "<x:widget>VERDICT: REJECT</x:widget>"),
            ("ns_tag_bt_split", "`Final`<x:widget>`Verdict`: `REJECT`"),
        )
        for label, bad_line in ns_cases:
            with self.subTest(ns_html=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line))
                for slot, body in (
                    ("body", _block(outside=bad_line)),
                    ("summary", _block(summary=bad_line)),
                    ("extra", _block(extra=f"- {bad_line}")),
                    ("trailing_fence", _trailing_fence(bad_line)),
                ):
                    parsed, reason = ra.parse_owner_approval(
                        body, expected_owner="K", expected_sha=SHA,
                        expected_session_id=sid, require_expected_session_id=True,
                    )
                    self.assertIsNone(parsed, f"Expected fail-closed for {label} in {slot}")
                    self.assertIn("conflicting rejection phrase", reason)

        for label, body in (
            ("benign_prose_bt_literal", _block(outside="Checked that `Verdict: REJECT` is handled")),
            ("benign_we_reject_stale", _block(outside="Q3: Verified that we reject stale SHAs in unit tests.")),
            ("benign_we_block_bad", _block(outside="Q4: Confirmed that we block bad inputs in middleware.")),
            ("benign_autolink_url", _block(outside="See <https://example.com/status> for details.")),
        ):
            with self.subTest(benign=label):
                parsed_ok, reason_ok = ra.parse_owner_approval(
                    body, expected_owner="K", expected_sha=SHA,
                    expected_session_id=sid, require_expected_session_id=True,
                )
                self.assertIsNotNone(parsed_ok, f"Benign case wrongly blocked ({label}): {reason_ok}")
                assert parsed_ok is not None
                self.assertEqual(parsed_ok.verdict, "APPROVE")

    def test_case_5b_unfenced_and_fenced_conflicting_blocks_fail_closed(self) -> None:
        sid = "5b5b5b5b-5b5b-4b5b-8b5b-5b5b5b5b5b5b"
        approve_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified release approval parser invariants across scripts/ci/release_approval.py.\n"
        )
        reject_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: REJECT\n"
            "rejected_prs: #4230\n"
            "summary: PR #4230 introduces a P1 approval bypass in scripts/ci/release_approval.py.\n"
        )
        unknown_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: UNKNOWN\n"
            "rejected_prs: none\n"
            "summary: Missing CI logs for PR #4230; cannot verify rollback safety.\n"
        )

        conflict_cases = (
            (
                "case_5b_unfenced_approve_plus_trailing_fenced_reject",
                f"Review notes:\n\n{approve_block}\n\n```text\n{reject_block}```\n",
            ),
            (
                "symmetric_unfenced_reject_plus_trailing_fenced_approve",
                f"Review notes:\n\n{reject_block}\n\n```text\n{approve_block}```\n",
            ),
            (
                "dual_separate_fences_approve_then_reject",
                f"```text\n{approve_block}```\n\n```text\n{reject_block}```\n",
            ),
            (
                "dual_separate_fences_reject_then_approve",
                f"```text\n{reject_block}```\n\n```text\n{approve_block}```\n",
            ),
            (
                "dual_blocks_inside_single_trailing_fence",
                f"```text\n{approve_block}\n{reject_block}```\n",
            ),
        )
        for label, payload in conflict_cases:
            with self.subTest(conflict_case=label):
                parsed, reason = ra.parse_owner_approval(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}, got {parsed!r}")
                self.assertIn("conflicting", reason.lower())
                tri, tri_reason = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri.verdict, ra.VERDICT_UNKNOWN, tri_reason)
                self.assertTrue(tri.is_bug)
                self.assertEqual(tri.bug_code, ra.BUG_CODE_CONFLICTING_VERDICT)

        # Unfenced APPROVE + trailing fenced explicit UNKNOWN must also fail closed (never silently APPROVE)
        unknown_payload = f"Review notes:\n\n{approve_block}\n\n```text\n{unknown_block}```\n"
        tri_unk, unk_reason = ra.parse_owner_approval_tristate(
            unknown_payload,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertEqual(tri_unk.verdict, ra.VERDICT_UNKNOWN, unk_reason)
        self.assertTrue(tri_unk.is_bug)
        self.assertEqual(tri_unk.bug_code, ra.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT)

        # Consistent unfenced APPROVE + trailing fenced APPROVE remains valid APPROVE
        consistent_payload = f"Review notes:\n\n{approve_block}\n\n```text\n{approve_block}```\n"
        parsed_ok, ok_reason = ra.parse_owner_approval(
            consistent_payload,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed_ok, ok_reason)
        assert parsed_ok is not None
        self.assertEqual(parsed_ok.verdict, "APPROVE")

    def test_non_trailing_fenced_conflict_bypass_vectors_fail_closed_and_preserve_single_block_contract(self) -> None:
        sid = "5c5c5c5c-5c5c-4c5c-8c5c-5c5c5c5c5c5c"
        approve_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified release approval parser invariants across scripts/ci/release_approval.py.\n"
        )
        reject_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: REJECT\n"
            "rejected_prs: #4230\n"
            "summary: PR #4230 introduces a P1 approval bypass in scripts/ci/release_approval.py.\n"
        )
        unknown_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: UNKNOWN\n"
            "rejected_prs: none\n"
            "summary: Missing CI logs for PR #4230; cannot verify rollback safety.\n"
        )
        other_owner_block = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: REJECT\n"
            "rejected_prs: #4230\n"
            "summary: Owner B cited a separate module concern in quoted context.\n"
        )

        # Repro A/B/C/D: closed top-level fenced REJECT must never be dropped when document tail is not an approval fence
        bypass_conflicts = (
            ("repro_a_fenced_reject_then_unfenced_approve", f"```text\n{reject_block}```\n\n{approve_block}"),
            ("repro_b_case5b_plus_trailing_prose", f"{approve_block}\n\n```text\n{reject_block}```\n\nDone.\n"),
            (
                "repro_c_case5b_plus_trailing_non_approval_fence",
                f"{approve_block}\n\n```text\n{reject_block}```\n\n```bash\necho ok\n```\n",
            ),
            (
                "repro_d_case5b_plus_trailing_unclosed_fence",
                f"{approve_block}\n\n```text\n{reject_block}```\n\n```text\nunclosed\n",
            ),
        )
        for label, payload in bypass_conflicts:
            with self.subTest(bypass_conflict=label):
                parsed, reason = ra.parse_owner_approval(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}, got {parsed!r}")
                self.assertIn("conflicting", reason.lower())
                tri, tri_reason = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri.verdict, ra.VERDICT_UNKNOWN, tri_reason)
                self.assertTrue(tri.is_bug)
                self.assertEqual(tri.bug_code, ra.BUG_CODE_CONFLICTING_VERDICT)

        # Non-trailing fenced explicit UNKNOWN + unfenced APPROVE must also fail closed
        for label, payload in (
            ("repro_a_fenced_unknown_then_unfenced_approve", f"```text\n{unknown_block}```\n\n{approve_block}"),
            ("repro_b_unfenced_approve_fenced_unknown_plus_done", f"{approve_block}\n\n```text\n{unknown_block}```\n\nDone.\n"),
        ):
            with self.subTest(bypass_unknown=label):
                tri_unk, unk_reason = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri_unk.verdict, ra.VERDICT_UNKNOWN, unk_reason)
                self.assertTrue(tri_unk.is_bug)
                self.assertEqual(tri_unk.bug_code, ra.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT)

        # Positive controls: legitimate single blocks must not be false-rejected
        for label, payload, ignore_other in (
            ("single_unfenced_approve_plus_trailing_prose", f"{approve_block}\n\nDone.\n", False),
            ("single_unfenced_approve_plus_trailing_non_approval_fence", f"{approve_block}\n\n```bash\necho ok\n```\n", False),
            ("single_trailing_fenced_approve", f"Review notes.\n\n```text\n{approve_block}```\n", False),
            (
                "single_unfenced_approve_plus_other_owner_fenced_block_ignored",
                f"```text\n{other_owner_block}```\n\n{approve_block}",
                True,
            ),
        ):
            with self.subTest(positive_control=label):
                tri_ok, ok_reason = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    ignore_other_target_blocks=ignore_other,
                )
                self.assertEqual(tri_ok.verdict, ra.VERDICT_APPROVE, ok_reason)
                self.assertFalse(tri_ok.is_bug)

        # Existing standalone fenced contract: non-trailing single fenced APPROVE + trailing prose remains Fail-Closed
        tri_non_trailing, nt_reason = ra.parse_owner_approval_tristate(
            f"Review notes.\n\n```text\n{approve_block}```\n\nDone.\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertEqual(tri_non_trailing.verdict, ra.VERDICT_UNKNOWN, nt_reason)
        self.assertTrue(tri_non_trailing.is_bug)
        self.assertEqual(tri_non_trailing.bug_code, ra.BUG_CODE_MISSING_APPROVAL_BLOCK)

    def test_p1_closed_html_attr_unicode_escape_without_colon_and_changes_requested(self) -> None:
        import scripts.ci._release_approval_body_conflict as rabc

        sid = "sid-p1-html-unicode-1"
        fenced = (
            "```yaml\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "  owner: K\n"
            f"  release_sha: {SHA}\n"
            f"  session_id: {sid}\n"
            "  verdict: APPROVE\n"
            "  rejected_prs: none\n"
            "  summary: \"All checks passed\"\n"
            "```\n"
        )
        for label, payload in (
            ("attr_en_cannot_approve_u0020", '<a title="cannot\\u0020approve">ok</a>'),
            ("attr_zh_buyu_pizhun_u", '<a title="\\u4e0d\\u4e88\\u6279\\u51c6">ok</a>'),
            ("attr_en_not_approved_u0020", '<span data-note="not\\u0020approved">ok</span>'),
            ("attr_zh_wufa_pizhun_u", '<a title="\\u65e0\\u6cd5\\u6279\\u51c6">ok</a>'),
        ):
            with self.subTest(case=label):
                self.assertTrue(rabc._html_attr_span_has_conflict(payload))
                self.assertTrue(rabc._has_owner_body_conflict(payload))
                self.assertTrue(rabc.has_outside_body_rejection_conflict(payload))
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n\n{fenced}",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected fail-closed for {label}: {reason}")
                self.assertTrue(parsed.is_bug)

        for label, phrase in (
            ("space_changes_requested", "changes requested"),
            ("hyphen_changes_requested", "changes-requested"),
            ("space_request_changes", "request changes"),
            ("space_requesting_changes", "requesting changes"),
        ):
            with self.subTest(phrase_drift=label):
                self.assertIsNotNone(rabc._OWNER_BODY_CONFLICT_RE.search(phrase))
                self.assertTrue(rabc._has_owner_body_conflict(phrase))
                summary_conflict_block = (
                    "```yaml\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "  owner: K\n"
                    f"  release_sha: {SHA}\n"
                    f"  session_id: {sid}\n"
                    "  verdict: APPROVE\n"
                    "  rejected_prs: none\n"
                    f"  summary: \"{phrase}\"\n"
                    "```\n"
                )
                parsed, reason = ra.parse_owner_approval_tristate(
                    summary_conflict_block,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected fail-closed for {label}: {reason}")
                self.assertTrue(parsed.is_bug)

    def test_prefilter_keyword_tables_cover_all_key_phrase_anchors(self) -> None:
        import scripts.ci._release_approval_body_conflict as rabc

        anchors = (
            *rabc._ZH_HARD_PHRASES,
            *rabc._ZH_SOFT_PHRASES,
            "驳回",
            "REJECT", "REJECTED", "ACCEPT_WITH_CHANGES", "CHANGES_REQUESTED", "REQUEST_CHANGES",
            "DO_NOT_MERGE", "NACK", "HOLD", "BLOCK", "BLOCKED", "FAIL", "FAILED",
            "DENY", "DENIED", "VETO", "VETOED", "DECLINE", "DECLINED", "ABORT", "ABORTED",
            "cannot approve", "do not approve", "don't approve", "not approved", "unable to approve",
            "changes requested", "request changes", "do not merge", "don't merge",
            "blocked on ci", "conditionally approved pending review",
        )
        for anchor in anchors:
            low = rabc._fast_lower_fold(anchor)
            with self.subTest(anchor=anchor):
                self.assertTrue(
                    any(k in low for k in rabc._CONFLICT_ANY_KW),
                    f"Anchor {anchor!r} missed by _CONFLICT_ANY_KW",
                )
                self.assertTrue(
                    any(k in low for k in rabc._NEG_GATE_KW),
                    f"Anchor {anchor!r} missed by _NEG_GATE_KW",
                )


if __name__ == "__main__":
    unittest.main()
