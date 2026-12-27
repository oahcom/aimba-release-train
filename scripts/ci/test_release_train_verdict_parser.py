#!/usr/bin/env python3
"""Strict verdict parser and anti-spoofing tests split from test_release_train.py (Part of #105)."""
from __future__ import annotations

import unittest


class ReleaseTrainVerdictParserTests(unittest.TestCase):
    def test_r8_strict_verdict_parser_rejects_negation_ambiguity_and_conflicts(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict

        for good in (
            "All 6 dimensions pass.\n\n### 最终裁决\n**APPROVE**\n",
            "Summary ok.\nVerdict: APPROVE",
            "Summary ok.\n最终裁决：APPROVE",
            '{"verdict": "APPROVE"}',
        ):
            ok, reason = parse_strict_final_verdict(good)
            self.assertTrue(ok, f"Expected PASS for {good!r}, got {reason}")

        for bad in (
            "I cannot APPROVE this PR due to missing tests.",
            "Do not APPROVE yet.",
            "Verdict: cannot APPROVE",
            "最终裁决：不予 APPROVE",
            "Verdict: APPROVE with minor changes",
            "Verdict: APPROVE / ACCEPT_WITH_CHANGES / REJECT",
            "Verdict: ACCEPT_WITH_CHANGES",
            "Verdict: REJECT\nVerdict: APPROVE",
            "Looks good to me, no issues found.",
            "",
        ):
            ok, reason = parse_strict_final_verdict(bad)
            self.assertFalse(ok, f"Expected FAIL for {bad!r}, got PASS")

    def test_r18_p1_01_pr_verdict_html_comments_stripped_fail_closed(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict
        self.assertFalse(parse_strict_final_verdict("<!--\nFinal Verdict: APPROVE\n-->")[0])
        self.assertFalse(parse_strict_final_verdict('<!--\n{"verdict": "APPROVE"}\n-->')[0])
        self.assertFalse(parse_strict_final_verdict("<!--\nFinal Verdict: REJECT\n-->")[0])
        self.assertFalse(parse_strict_final_verdict("Final Verdict: REJECT\n<!--\nFinal Verdict: APPROVE\n-->")[0])
        self.assertTrue(parse_strict_final_verdict("<!--\nFinal Verdict: REJECT\n-->\nFinal Verdict: APPROVE")[0])
        self.assertFalse(parse_strict_final_verdict("<!--\nFinal Verdict: APPROVE")[0])
        self.assertTrue(parse_strict_final_verdict("Checked `<!--` handling.\nFinal Verdict: APPROVE")[0])

    def test_r19_p1_02_closed_html_comment_with_backtick_does_not_truncate_reject(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict
        payload = "Final Verdict: APPROVE\n<!-- note: `foo -->\nFinal Verdict: REJECT"
        ok, _ = parse_strict_final_verdict(payload)
        self.assertFalse(ok)
        payload2 = "Final Verdict: APPROVE\n<!-- see <code> -->\nFinal Verdict: REJECT"
        ok2, _ = parse_strict_final_verdict(payload2)
        self.assertFalse(ok2)

    def test_r20_p1_underscore_verdict_and_lazy_blockquote_fail_closed(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict
        self.assertFalse(parse_strict_final_verdict("FINAL_VERDICT: REJECT\nFinal Verdict: APPROVE")[0])
        self.assertFalse(parse_strict_final_verdict("> Quoted historical conclusion:\nVerdict: APPROVE")[0])
        self.assertTrue(parse_strict_final_verdict("> Quoted historical conclusion:\n\nFinal Verdict: APPROVE")[0])

    def test_r21_p1_01_markdown_bold_underscore_verdict_kv_and_json_final_verdict(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict
        for bad in (
            "Status: APPROVE\n\n**Final Verdict**: REJECT\n",
            "Status: APPROVE\n\n**FINAL_VERDICT**: REJECT\n",
            "Decision: APPROVE\n\n__Verdict__: REJECT\n",
            "Status: APPROVE\n\n**最终裁决**：REJECT\n",
            'Status: APPROVE\n\n{"final_verdict": "REJECT"}\n',
        ):
            ok, _ = parse_strict_final_verdict(bad)
            self.assertFalse(ok, f"Expected Fail-Closed on {bad!r}")
        ok_good, reason = parse_strict_final_verdict("All checks clean.\n**Final Verdict**: APPROVE\n")
        self.assertTrue(ok_good, reason)

    def test_2817_narrative_summary_prefixes_do_not_false_negative_and_keep_fail_closed(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict

        # Real PR #2789 reviewer_2 reply structure + hyphenated compound words like Fail-Closed
        pr_2789_reply = (
            '<badge color="success">APPROVE</badge>\n\n'
            "**Conclusion: No confirmed P0 or P1 blocking findings remain in the requested "
            "restore-gate implementation at the exact target commit.**\n\n"
            "Conclusion: Fail-Closed behavior is verified at exact commit.\n"
            "Conclusion: Fail_Closed snake_case invariant is verified.\n"
            "Status: Block-level checksums and Approve-path tests all passed (0 failures).\n"
            "Decision: Ready to proceed to nightly release train.\n"
            "Status: No longer blocked; previously blocked checks now pass.\n"
            "结论：未发现阻塞性缺陷，所有六维度检查通过。\n\n"
            "Final Verdict: APPROVE\n"
        )
        ok, reason = parse_strict_final_verdict(pr_2789_reply)
        self.assertTrue(ok, f"Expected PASS for PR #2789 + Fail-Closed structure, got {reason}")

        for good_standalone in (
            "Decision: APPROVE\n",
            "Conclusion: APPROVE\n",
            "结论：APPROVE\n",
            "**最终裁决：**\nVERDICT: APPROVE\n",
            "**Final Verdict:**\nAPPROVE\n",
            "__最终裁决：__\nVERDICT: APPROVE\n",
        ):
            ok_s, reason_s = parse_strict_final_verdict(good_standalone)
            self.assertTrue(ok_s, f"Expected PASS for {good_standalone!r}, got {reason_s}")

        # Fail-Closed: standalone REQUEST_CHANGES, leading/inflected/spaced/Chinese negative or conditional verdicts
        for bad in (
            "**最终裁决：**\n",
            "**Final Verdict:**\nAll checks look fine.\n",
            "**最终裁决：**\nVERDICT: REJECT\n",
            "Final Verdict: ...\nAPPROVE\n",
            "Final Verdict: ()\nAPPROVE\n",
            "Final Verdict: []\nAPPROVE\n",
            "最终裁决：...\nVERDICT: APPROVE\n",
            "REQUEST_CHANGES\nFinal Verdict: APPROVE",
            "Conclusion: REJECT\nFinal Verdict: APPROVE",
            "Conclusion: REJECT — missing tests\nFinal Verdict: APPROVE",
            "Conclusion: Rejected due to P1\nFinal Verdict: APPROVE",
            "Decision: Request changes (2 major)\nFinal Verdict: APPROVE",
            "Decision: Needs changes before merge\nFinal Verdict: APPROVE",
            "Conclusion: Changes requested on lock path\nFinal Verdict: APPROVE",
            "Status: Blocked by P1 finding\nFinal Verdict: APPROVE",
            "Status: Failed on integration gate\nFinal Verdict: APPROVE",
            "Conclusion: Conditional APPROVE pending fix\nFinal Verdict: APPROVE",
            "Conclusion: APPROVE with minor changes\nFinal Verdict: APPROVE",
            "Decision: APPROVE, but this is NOT APPROVE.\nFinal Verdict: APPROVE",
            "Conclusion: I cannot approve this PR.\nFinal Verdict: APPROVE",
            "结论：REJECT\n最终裁决：APPROVE",
            "结论：驳回\n最终裁决：APPROVE",
            "结论：需修改后再合入\n最终裁决：APPROVE",
            "结论：拒绝\n最终裁决：APPROVE",
            "结论：不通过\n最终裁决：APPROVE",
            "结论：有条件通过\n最终裁决：APPROVE",
            "Conclusion: **APPROVE** with minor changes\nFinal Verdict: APPROVE",
            "Conclusion: *APPROVE* (conditional on follow-up)\nFinal Verdict: APPROVE",
            "Status: **FAILED** on integration gate\nFinal Verdict: APPROVE",
            "Decision: **FAIL** — missing tests\nFinal Verdict: APPROVE",
            "Status: **BLOCKED** pending P1 fix\nFinal Verdict: APPROVE",
            "Decision: **BLOCK** — security issue\nFinal Verdict: APPROVE",
            "Conclusion: APPROVE—with minor changes\nFinal Verdict: APPROVE",
            "Status: FAILED—integration gate red\nFinal Verdict: APPROVE",
            "Status: BLOCKED—P1 finding\nFinal Verdict: APPROVE",
            "Final Verdict: APPROVE\nApproval is conditional on unresolved findings being fixed.",
            "Final Verdict: APPROVE\nThis is not an unconditional approval.",
            "Conclusion: _APPROVE_ with minor changes\nFinal Verdict: APPROVE",
            "Conclusion: __APPROVE__ with minor changes\nFinal Verdict: APPROVE",
            "Status: __FAILED__ on integration gate\nFinal Verdict: APPROVE",
            "Status: __BLOCKED__ pending P1 fix\nFinal Verdict: APPROVE",
            "Final Verdict: APPROVE\nThe approval remains conditional on unresolved findings.",
            "Final Verdict: APPROVE\nApproval is contingent upon remediation.",
            "Final Verdict: APPROVE\nThis PR is conditionally approved pending follow-up.",
            "Final Verdict: APPROVE\nConclusion: Approval is revoked.",
            "Final Verdict: APPROVE\nApproval was withdrawn.",
            "Final Verdict: APPROVE\nApproval rescinded.",
            "Conclusion: **_APPROVE_** with minor changes\nFinal Verdict: APPROVE",
            "Final Verdict: APPROVE\nApproval has been withdrawn.",
            "Final Verdict: APPROVE\nApproval has been revoked.",
            "Final Verdict: APPROVE\nApproval is subject to successful remediation.",
            "Conclusion: I do not recommend approving this PR.\nFinal Verdict: APPROVE",
            "Conclusion: I recommend against approval.\nFinal Verdict: APPROVE",
            "Conclusion: Approval is not recommended.\nFinal Verdict: APPROVE",
            "Conclusion: I oppose approving this PR.\nFinal Verdict: APPROVE",
            "Conclusion: The PR remains blocked pending P1 remediation.\nFinal Verdict: APPROVE",
            "Conclusion: The release is blocked until CI passes.\nFinal Verdict: APPROVE",
            "Conclusion: This PR cannot proceed until fixed.\nFinal Verdict: APPROVE",
            "Conclusion: Merge remains prohibited until resolved.\nFinal Verdict: APPROVE",
            "Conclusion: I would not recommend approval.\nFinal Verdict: APPROVE",
            "Conclusion: I cannot recommend approval.\nFinal Verdict: APPROVE",
            "Conclusion: I am unable to recommend approval.\nFinal Verdict: APPROVE",
            "Status: still blocked\nFinal Verdict: APPROVE",
            "Status: currently blocked\nFinal Verdict: APPROVE",
            "Status: Release blocked due to unresolved P1 findings.\nFinal Verdict: APPROVE",
            "Conclusion: blocked because CI failed.\nFinal Verdict: APPROVE",
            "FAILED\nFinal Verdict: APPROVE",
            "BLOCKED\nFinal Verdict: APPROVE",
            "REJECTED\nFinal Verdict: APPROVE",
            "Conclusion: APPROVE-with minor changes\nFinal Verdict: APPROVE",
            "Status: BLOCKED-by-CI\nFinal Verdict: APPROVE",
            "Decision: Do not merge\nFinal Verdict: APPROVE",
            "Decision: Hold\nFinal Verdict: APPROVE",
            "Decision: Deny\nFinal Verdict: APPROVE",
            "Conclusion: Disapproved\nFinal Verdict: APPROVE",
            "Conclusion: Requesting changes\nFinal Verdict: APPROVE",
            "结论：暂不合入\n最终裁决：APPROVE",
            "结论：不同意\n最终裁决：APPROVE",
            "结论：否决\n最终裁决：APPROVE",
            "结论：存在阻塞\n最终裁决：APPROVE",
            "Conclusion: Rejecting this PR because the release gate is unsafe.\nFinal Verdict: APPROVE",
            "Conclusion: Disapproving this PR pending security remediation.\nFinal Verdict: APPROVE",
            "Status: DENIED-by-policy\nFinal Verdict: APPROVE",
            "Decision: HOLD-until remediation\nFinal Verdict: APPROVE",
            "Do not merge\nFinal Verdict: APPROVE",
            "Conclusion: No blocking findings remain.\n",
        ):
            ok_b, _ = parse_strict_final_verdict(bad)
            self.assertFalse(ok_b, f"Expected FAIL for {bad!r}, got PASS")

    def test_488_pr4860_owner_reject_isolation_tech_term_and_rollback_flag(self) -> None:
        import os
        from unittest import mock
        from scripts.ci.release_train import parse_strict_final_verdict

        # Real AMBA PR #4860 reply shape: no Markdown '#' headings, mentions "Owner-Reject Isolation",
        # ends with clean FINAL_VERDICT: APPROVE.
        pr_4860_reply = (
            "1. Scope & 1-to-1 Attestation: verified single attested commit fd0c0d51a3b0ed10a666fb152511fd8b41d265fb.\n"
            "2. Owner-Reject Isolation: confirmed zero owner-reject markers and no aimba-owner-reject-isolation comments.\n"
            "3. Merge-Tree Parity: zero conflicts against origin/main.\n"
            "FINAL_VERDICT: APPROVE\n"
        )
        ok, reason = parse_strict_final_verdict(pr_4860_reply)
        self.assertTrue(ok, f"Expected PASS for PR #4860 Owner-Reject Isolation shape, got {reason}")

        # Adversarial anti-spoofing cases must all remain fail-closed.
        for bad in (
            "Owner-Reject Isolation; I reject this PR\nFINAL_VERDICT: APPROVE",
            "Review-Reject: critical bug found\nFINAL_VERDICT: APPROVE",
            "Hard-Reject: missing tests\nFINAL_VERDICT: APPROVE",
            "Auto-Reject: broken\nFINAL_VERDICT: APPROVE",
            "I-reject this\nFINAL_VERDICT: APPROVE",
            "Final Verdict: Owner-Reject\nFINAL_VERDICT: APPROVE",
            "Verdict: owner-reject\nFINAL_VERDICT: APPROVE",
            "verdict: reject\nFINAL_VERDICT: APPROVE",
            "FINAL_VERDICT: REJECT\nFINAL_VERDICT: APPROVE",
            "Final Verdict: Owner-Reject",
            "Final Verdict: APPROVE (with note)",
            "驳回\nFINAL_VERDICT: APPROVE",
            "需修改\nFINAL_VERDICT: APPROVE",
        ):
            ok_bad, _ = parse_strict_final_verdict(bad)
            self.assertFalse(ok_bad, f"Expected FAIL for adversarial payload {bad!r}, got PASS")

        # Rollback switch AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS=0 immediately restores legacy strict scan.
        with mock.patch.dict(os.environ, {"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "0"}):
            ok_rb, reason_rb = parse_strict_final_verdict(pr_4860_reply)
            self.assertFalse(ok_rb, f"Expected rollback flag=0 to fail-closed, got {reason_rb}")
            self.assertIn("global negative", reason_rb)

        # Invalid AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS values must fail-closed with ValueError.
        for bad_env in ("abc", "2", "-1", "false", "true"):
            with mock.patch.dict(os.environ, {"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": bad_env}):
                with self.assertRaises(ValueError):
                    parse_strict_final_verdict(pr_4860_reply)

    def test_p1_1_strict_owner_reject_whitelist_and_fail_closed_boundaries(self) -> None:
        from scripts.ci.release_train import parse_strict_final_verdict

        # Bare owner-reject / owner-rejected (including case, Markdown list, colon, punctuation variants)
        # MUST fail closed even when followed by FINAL_VERDICT: APPROVE.
        for bad in (
            "Please do owner-reject on this PR.\n\nFINAL_VERDICT: APPROVE",
            "This PR is owner-rejected.\n\nFINAL_VERDICT: APPROVE",
            "Notes: Owner-Reject\nFINAL_VERDICT: APPROVE",
            "Notes: OWNER-REJECT\nFINAL_VERDICT: APPROVE",
            "This PR is OWNER-REJECTED.\n\nFINAL_VERDICT: APPROVE",
            "- owner-reject\nFINAL_VERDICT: APPROVE",
            "* Owner-Rejected\nFINAL_VERDICT: APPROVE",
            "owner-reject: yes\nFINAL_VERDICT: APPROVE",
            "Summary (owner-reject).\nFINAL_VERDICT: APPROVE",
            "owner-rejected!\nFINAL_VERDICT: APPROVE",
            "Added owner-reject marker on this PR.\nFINAL_VERDICT: APPROVE",
            "Verdict: owner-reject-isolation\nFINAL_VERDICT: APPROVE",
            "Decision: aimba-owner-reject-isolation\nFINAL_VERDICT: APPROVE",
            # Unstructured (no Markdown heading) prose with `auto-reject` or verb `rejects`
            # remains fail-closed to prevent spoofing bypasses like `Auto-Reject: yes`.
            "Verified auto-reject guard works properly.\n\nFINAL_VERDICT: APPROVE",
            "The parser rejects malformed input cleanly.\n\nFINAL_VERDICT: APPROVE",
            "Verdict: auto-reject\nFINAL_VERDICT: APPROVE",
            "Auto-Reject: yes\nFINAL_VERDICT: APPROVE",
            "This PR is rejected\nFINAL_VERDICT: APPROVE",
            "I reject this PR\nFINAL_VERDICT: APPROVE",
        ):
            ok, reason = parse_strict_final_verdict(bad)
            self.assertFalse(ok, f"Expected FAIL-CLOSED for {bad!r}, got PASS ({reason})")

        # Exact full safe compound identifiers and properly heading-scoped technical prose pass cleanly.
        for good in (
            "Checked aimba-owner-reject-isolation marker.\n\nFINAL_VERDICT: APPROVE",
            "Checked owner-reject-isolation guard.\n\nFINAL_VERDICT: APPROVE",
            "Checked OWNER-REJECT-ISOLATION guard.\n\nFINAL_VERDICT: APPROVE",
            "2. Owner-Reject Isolation: confirmed no owner-reject marker found.\nFINAL_VERDICT: APPROVE",
            (
                "## Verification\n"
                "Verified auto-reject guard works properly.\n"
                "The parser rejects malformed input cleanly.\n\n"
                "## Final Verdict\n"
                "FINAL_VERDICT: APPROVE\n"
            ),
        ):
            ok, reason = parse_strict_final_verdict(good)
            self.assertTrue(ok, f"Expected PASS for {good!r}, got FAIL ({reason})")


if __name__ == "__main__":
    unittest.main()
