"""Behavior-contract tests for owner_verdict (tri-state parsing, masking, conflict detection, gate verification)."""
from __future__ import annotations

import unittest

from scripts.ci import owner_verdict as ov

SHA = "a" * 40
SID = "11111111-1111-4111-8111-111111111111"
SID2 = "22222222-2222-4222-8222-222222222222"


def _approval_block(
    *,
    owner: str = "B",
    sha: str = SHA,
    session_id: str = SID,
    verdict: str = "APPROVE",
    rejected_prs: str = "none",
    summary: str = "all checks clean",
) -> str:
    return (
        "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
    )


class TestOwnerVerdictContract(unittest.TestCase):
    def test_tristate_approve_reject_and_unknown_semantics(self) -> None:
        ok_reply = "Review looks good.\n\n" + _approval_block(verdict="APPROVE")
        parsed, reason = ov.parse_owner_approval_tristate(
            ok_reply, expected_owner="B", expected_sha=SHA, expected_session_id=SID
        )
        self.assertEqual(parsed.verdict, ov.VERDICT_APPROVE, reason)
        self.assertFalse(parsed.is_bug)
        self.assertEqual(reason, "OK")

        rej_reply = "Blocking defect found.\n\n" + _approval_block(
            verdict="REJECT", rejected_prs="#42", summary="regression in #42"
        )
        parsed_rej, _ = ov.parse_owner_approval_tristate(
            rej_reply, expected_owner="B", expected_sha=SHA, expected_session_id=SID
        )
        self.assertEqual(parsed_rej.verdict, ov.VERDICT_REJECT)
        self.assertEqual(parsed_rej.rejected_prs, (42,))
        self.assertFalse(parsed_rej.is_bug)

        # Missing block -> UNKNOWN + is_bug
        unk, unk_reason = ov.parse_owner_approval_tristate(
            "Looks fine to me without formal block.", expected_owner="B", expected_sha=SHA
        )
        self.assertEqual(unk.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(unk.is_bug)
        self.assertTrue(bool(unk.bug_code))
        self.assertNotEqual(unk_reason, "OK")

        # SHA mismatch -> UNKNOWN + is_bug
        bad_sha, _ = ov.parse_owner_approval_tristate(
            _approval_block(sha="b" * 40), expected_owner="B", expected_sha=SHA
        )
        self.assertEqual(bad_sha.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(bad_sha.is_bug)

        # Session mismatch when required -> UNKNOWN + is_bug
        bad_sid, _ = ov.parse_owner_approval_tristate(
            _approval_block(session_id=SID2),
            expected_owner="B",
            expected_sha=SHA,
            expected_session_id=SID,
            require_expected_session_id=True,
        )
        self.assertEqual(bad_sid.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(bad_sid.is_bug)

    def test_outside_body_rejection_conflict_and_masking_boundaries(self) -> None:
        # Direct prose conflict with APPROVE must fail closed to UNKNOWN
        conflict_en = "Final verdict: REJECT this release.\n\n" + _approval_block(verdict="APPROVE")
        p1, _ = ov.parse_owner_approval_tristate(conflict_en, expected_owner="B", expected_sha=SHA)
        self.assertEqual(p1.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(p1.is_bug)

        conflict_zh = "结论：拒绝合入本次发布，存在阻断缺陷。\n\n" + _approval_block(verdict="APPROVE")
        p2, _ = ov.parse_owner_approval_tristate(conflict_zh, expected_owner="B", expected_sha=SHA)
        self.assertEqual(p2.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(p2.is_bug)

        # Backticked / fenced / quoted mentions of REJECT must NOT cause false-positive conflict
        safe_masked = (
            "> Quoted template: `verdict: REJECT`\n\n"
            "Checked code path handling `REJECT` fallback in `owner_verdict.py`.\n\n"
            "```text\nverdict: REJECT\n```\n\n"
            "No blocking defects found.\n\n"
            + _approval_block(verdict="APPROVE")
        )
        p3, reason3 = ov.parse_owner_approval_tristate(safe_masked, expected_owner="B", expected_sha=SHA)
        self.assertEqual(p3.verdict, ov.VERDICT_APPROVE, f"unexpected conflict: {reason3}")
        self.assertFalse(p3.is_bug)

        # Trailing non-whitespace prose after approval block must fail closed
        trailing = _approval_block(verdict="APPROVE") + "\nActually wait, REJECT."
        p4, _ = ov.parse_owner_approval_tristate(trailing, expected_owner="B", expected_sha=SHA)
        self.assertEqual(p4.verdict, ov.VERDICT_UNKNOWN)
        self.assertTrue(p4.is_bug)

    def test_verify_all_owner_approvals_multi_owner_and_session_uniqueness(self) -> None:
        app_b = ov.OwnerApproval(
            owner="B", release_sha=SHA, session_id=SID, verdict=ov.VERDICT_APPROVE,
            rejected_prs=(), summary="ok", batch_block=False,
        )
        app_a = ov.OwnerApproval(
            owner="A", release_sha=SHA, session_id=SID2, verdict=ov.VERDICT_APPROVE,
            rejected_prs=(), summary="chief ok", batch_block=False,
        )
        decision = ov.verify_all_owner_approvals(
            ["B"], "A", [app_b, app_a], expected_sha=SHA
        )
        self.assertTrue(decision.approved)
        self.assertEqual(decision.missing_owners, ())

        # Reusing same session_id across two owners must fail closed
        dup_sid_a = ov.OwnerApproval(
            owner="A", release_sha=SHA, session_id=SID, verdict=ov.VERDICT_APPROVE,
            rejected_prs=(), summary="dup sid", batch_block=False,
        )
        bad_dec = ov.verify_all_owner_approvals(["B"], "A", [app_b, dup_sid_a], expected_sha=SHA)
        self.assertFalse(bad_dec.approved)

        # Missing chief approval must fail closed
        miss_dec = ov.verify_all_owner_approvals(["B"], "A", [app_b], expected_sha=SHA)
        self.assertFalse(miss_dec.approved)
        self.assertIn("A", miss_dec.missing_owners)

    def test_classify_unknown_bug_code_mapping(self) -> None:
        self.assertEqual(
            ov.classify_unknown_bug_code("missing mandatory 11-question audit"),
            "eleven_questions_protocol_error",
        )
        self.assertTrue(bool(ov.classify_unknown_bug_code("outside body conflict")))
        self.assertTrue(bool(ov.classify_unknown_bug_code("unrecognized random failure")))

    def test_tristate_adversarial_bypass_and_conflict_table(self) -> None:
        cases = [
            # HTML attributes / unclosed tags
            (
                "html_unclosed_tag_conflict",
                '<div title="ok">Final verdict: REJECT this release.\n\n' + _approval_block(verdict="APPROVE"),
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_CONFLICTING_VERDICT,
            ),
            (
                "html_attr_safe_non_conflict",
                '<a title="REJECT" href="https://example.com">reviewed</a>\n\n' + _approval_block(verdict="APPROVE"),
                ov.VERDICT_APPROVE,
                "",
            ),
            # JSON / Unicode \u escape conflict
            (
                "json_unicode_escape_conflict",
                '{"verdict": "\\u0052EJECT"}\n\n' + _approval_block(verdict="APPROVE"),
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_CONFLICTING_VERDICT,
            ),
            # Multi-line rejection phrase
            (
                "multiline_rejection_phrase",
                "Final verdict:\nREJECT\n\n" + _approval_block(verdict="APPROVE"),
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_CONFLICTING_VERDICT,
            ),
            # Trailing fenced authoritative block extraction
            (
                "trailing_fenced_rejected_without_session_binding",
                "All module invariants verified.\n\n```yaml\n" + _approval_block(verdict="APPROVE") + "```\n",
                False,
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_MISSING_APPROVAL_BLOCK,
            ),
            (
                "trailing_fenced_accepted_with_session_binding",
                "All module invariants verified.\n\n```yaml\n" + _approval_block(verdict="APPROVE") + "```\n",
                True,
                ov.VERDICT_APPROVE,
                "",
            ),
            # Duplicate field in approval block
            (
                "duplicate_field_malformed",
                _approval_block(verdict="APPROVE") + "verdict: APPROVE\n",
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            ),
            # Unknown field in approval block
            (
                "unknown_field_malformed",
                _approval_block(verdict="APPROVE") + "extra_field: surprise\n",
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            ),
            # Boilerplate / too-short summary on APPROVE
            (
                "boilerplate_short_summary",
                _approval_block(verdict="APPROVE", summary="lgtm"),
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_MALFORMED_APPROVAL_BLOCK,
            ),
            # Explicit verdict: UNKNOWN
            (
                "explicit_unknown_verdict",
                _approval_block(verdict="UNKNOWN", rejected_prs="none", summary="diff evidence truncated"),
                ov.VERDICT_UNKNOWN,
                ov.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
            ),
        ]
        for item in cases:
            if len(item) == 5:
                name, body, req_sid, want_verdict, want_bug = item
            else:
                name, body, want_verdict, want_bug = item
                req_sid = False
            with self.subTest(case=name):
                parsed, reason = ov.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=req_sid,
                )
                self.assertEqual(parsed.verdict, want_verdict, f"{name}: {reason}")
                if want_verdict == ov.VERDICT_UNKNOWN:
                    self.assertTrue(parsed.is_bug, f"{name}: expected is_bug=True")
                    self.assertEqual(parsed.bug_code, want_bug, f"{name}: reason={reason}")
                else:
                    self.assertFalse(parsed.is_bug, f"{name}: unexpected bug {parsed.bug_code}")

    def test_case_5b_5c_5d_unified_fenced_and_unfenced_conflict_fail_closed(self) -> None:
        approve_block = _approval_block(
            owner="K",
            verdict="APPROVE",
            rejected_prs="none",
            summary="Verified release approval parser invariants across scripts/ci/owner_verdict.py.",
        )
        reject_block = _approval_block(
            owner="K",
            verdict="REJECT",
            rejected_prs="#4230",
            summary="PR #4230 introduces a P1 approval bypass in scripts/ci/owner_verdict.py.",
        )
        unknown_block = _approval_block(
            owner="K",
            verdict="UNKNOWN",
            rejected_prs="none",
            summary="Missing CI logs for PR #4230; cannot verify rollback safety.",
        )

        conflict_cases = (
            (
                "case_5b_unfenced_approve_plus_trailing_fenced_reject",
                f"Review notes:\n\n{approve_block}\n\n```text\n{reject_block}```\n",
            ),
            (
                "case_5c_prior_fenced_reject_plus_trailing_fenced_approve",
                f"```text\n{reject_block}```\n\n```text\n{approve_block}```\n",
            ),
            (
                "case_5d_unfenced_reject_plus_trailing_fenced_approve",
                f"Review notes:\n\n{reject_block}\n\n```text\n{approve_block}```\n",
            ),
            (
                "case_5d_prior_fenced_approve_plus_trailing_fenced_reject",
                f"```text\n{approve_block}```\n\n```text\n{reject_block}```\n",
            ),
            (
                "dual_blocks_inside_single_trailing_fence",
                f"```text\n{approve_block}\n{reject_block}```\n",
            ),
        )
        for label, payload in conflict_cases:
            with self.subTest(conflict_case=label):
                tri, reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri.verdict, ov.VERDICT_UNKNOWN, f"{label}: {reason}")
                self.assertTrue(tri.is_bug, f"{label}: expected is_bug=True")
                self.assertEqual(tri.bug_code, ov.BUG_CODE_CONFLICTING_VERDICT, f"{label}: {reason}")

        # Unfenced APPROVE + trailing fenced explicit UNKNOWN must fail closed
        tri_unk, unk_reason = ov.parse_owner_approval_tristate(
            f"Review notes:\n\n{approve_block}\n\n```text\n{unknown_block}```\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=SID,
            require_expected_session_id=True,
        )
        self.assertEqual(tri_unk.verdict, ov.VERDICT_UNKNOWN, unk_reason)
        self.assertTrue(tri_unk.is_bug)
        self.assertEqual(tri_unk.bug_code, ov.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT)

        # Consistent dual APPROVE and non-approval example fences remain valid APPROVE
        valid_cases = (
            (
                "consistent_unfenced_and_trailing_fenced_approve",
                f"Review notes:\n\n{approve_block}\n\n```text\n{approve_block}```\n",
            ),
            (
                "consistent_prior_and_trailing_fenced_approve",
                f"```text\n{approve_block}```\n\n```text\n{approve_block}```\n",
            ),
            (
                "non_approval_example_fence_before_trailing_fenced_approve",
                f"Example snippet:\n\n```text\nverdict: REJECT\n```\n\n```yaml\n{approve_block}```\n",
            ),
        )
        for label, payload in valid_cases:
            with self.subTest(valid_case=label):
                tri_ok, ok_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri_ok.verdict, ov.VERDICT_APPROVE, f"{label}: {ok_reason}")
                self.assertFalse(tri_ok.is_bug, f"{label}: unexpected bug {tri_ok.bug_code}")
                self.assertEqual(ok_reason, "OK")

    def test_non_trailing_fenced_conflict_bypass_vectors_fail_closed_and_preserve_single_block_contract(self) -> None:
        approve_block = _approval_block(
            owner="K",
            verdict="APPROVE",
            rejected_prs="none",
            summary="Verified release approval parser invariants across scripts/ci/owner_verdict.py.",
        )
        reject_block = _approval_block(
            owner="K",
            verdict="REJECT",
            rejected_prs="#4230",
            summary="PR #4230 introduces a P1 approval bypass in scripts/ci/owner_verdict.py.",
        )
        unknown_block = _approval_block(
            owner="K",
            verdict="UNKNOWN",
            rejected_prs="none",
            summary="Missing CI logs for PR #4230; cannot verify rollback safety.",
        )
        other_owner_block = _approval_block(
            owner="B",
            verdict="REJECT",
            rejected_prs="#4230",
            summary="Owner B cited a separate module concern in quoted context.",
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
                parsed, reason = ov.parse_owner_approval(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed, f"Expected fail-closed for {label}, got {parsed!r}")
                self.assertIn("conflicting", reason.lower())
                tri, tri_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri.verdict, ov.VERDICT_UNKNOWN, tri_reason)
                self.assertTrue(tri.is_bug)
                self.assertEqual(tri.bug_code, ov.BUG_CODE_CONFLICTING_VERDICT)

        # Non-trailing fenced explicit UNKNOWN + unfenced APPROVE must also fail closed
        for label, payload in (
            ("repro_a_fenced_unknown_then_unfenced_approve", f"```text\n{unknown_block}```\n\n{approve_block}"),
            ("repro_b_unfenced_approve_fenced_unknown_plus_done", f"{approve_block}\n\n```text\n{unknown_block}```\n\nDone.\n"),
        ):
            with self.subTest(bypass_unknown=label):
                tri_unk, unk_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri_unk.verdict, ov.VERDICT_UNKNOWN, unk_reason)
                self.assertTrue(tri_unk.is_bug)
                self.assertEqual(tri_unk.bug_code, ov.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT)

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
                tri_ok, ok_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                    ignore_other_target_blocks=ignore_other,
                )
                self.assertEqual(tri_ok.verdict, ov.VERDICT_APPROVE, ok_reason)
                self.assertFalse(tri_ok.is_bug)

        # Existing standalone fenced contract: non-trailing single fenced APPROVE + trailing prose remains Fail-Closed
        tri_non_trailing, nt_reason = ov.parse_owner_approval_tristate(
            f"Review notes.\n\n```text\n{approve_block}```\n\nDone.\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=SID,
            require_expected_session_id=True,
        )
        self.assertEqual(tri_non_trailing.verdict, ov.VERDICT_UNKNOWN, nt_reason)
        self.assertTrue(tri_non_trailing.is_bug)
        self.assertEqual(tri_non_trailing.bug_code, ov.BUG_CODE_MISSING_APPROVAL_BLOCK)

        # Variant 2: unfenced/fenced valid APPROVE followed by unclosed fence/HTML truncation must Fail-Closed
        for label, payload in (
            ("variant2_unfenced_approve_plus_unclosed_backtick_reject", f"{approve_block}\n\n```text\n{reject_block}"),
            ("variant2_unfenced_approve_plus_unclosed_tilde_reject", f"{approve_block}\n\n~~~yaml\n{reject_block}"),
            ("variant2_unfenced_approve_plus_unclosed_fence_note", f"{approve_block}\n\n```bash\necho truncated\n"),
            ("variant2_unfenced_approve_plus_unclosed_html_comment", f"{approve_block}\n\n<!-- {reject_block}"),
            ("variant2_fenced_approve_plus_unclosed_fence_reject", f"```text\n{approve_block}```\n\n```text\n{reject_block}"),
        ):
            with self.subTest(variant2=label):
                parsed_v2, reason_v2 = ov.parse_owner_approval(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_v2, f"Expected fail-closed for {label}, got {parsed_v2!r} ({reason_v2})")
                tri_v2, tri_v2_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri_v2.verdict, ov.VERDICT_UNKNOWN, tri_v2_reason)
                self.assertTrue(tri_v2.is_bug)

        # Variant 2 positive control: unfenced APPROVE + properly closed non-approval code block still APPROVEs
        for label, payload in (
            ("unfenced_approve_plus_closed_bash_block", f"{approve_block}\n\n```bash\npytest -q\n```\n"),
            ("unfenced_approve_plus_closed_html_comment", f"{approve_block}\n\n<!-- verified -->\n"),
        ):
            with self.subTest(variant2_positive=label):
                tri_ok, ok_reason = ov.parse_owner_approval_tristate(
                    payload,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=SID,
                    require_expected_session_id=True,
                )
                self.assertEqual(tri_ok.verdict, ov.VERDICT_APPROVE, ok_reason)
                self.assertFalse(tri_ok.is_bug)

    def test_decoupled_fenced_conflict_scan_and_trailing_admission_without_session_binding(self) -> None:
        approve_block = _approval_block(
            owner="K",
            verdict="APPROVE",
            rejected_prs="none",
            summary="Verified release approval parser invariants across scripts/ci/owner_verdict.py.",
        )
        reject_block = _approval_block(
            owner="K",
            verdict="REJECT",
            rejected_prs="#4230",
            summary="PR #4230 introduces a P1 approval bypass in scripts/ci/owner_verdict.py.",
        )
        unknown_block = _approval_block(
            owner="K",
            verdict="UNKNOWN",
            rejected_prs="none",
            summary="Missing CI logs for PR #4230; cannot verify rollback safety.",
        )

        conflict_vectors = (
            ("case_5b_unfenced_approve_plus_trailing_fenced_reject", f"Review notes:\n\n{approve_block}\n\n```text\n{reject_block}```\n"),
            ("repro_a_fenced_reject_then_unfenced_approve", f"```text\n{reject_block}```\n\n{approve_block}"),
            ("repro_b_case5b_plus_trailing_prose", f"{approve_block}\n\n```text\n{reject_block}```\n\nDone.\n"),
            ("repro_c_case5b_plus_trailing_non_approval_fence", f"{approve_block}\n\n```text\n{reject_block}```\n\n```bash\necho ok\n```\n"),
            ("repro_d_case5b_plus_trailing_unclosed_fence", f"{approve_block}\n\n```text\n{reject_block}```\n\n```text\nunclosed\n"),
        )
        for label, payload in conflict_vectors:
            with self.subTest(conflict_no_sid=label):
                parsed, reason = ov.parse_owner_approval(
                    payload, expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
                )
                self.assertIsNone(parsed, f"{label}: {reason}")
                tri, tri_reason = ov.parse_owner_approval_tristate(
                    payload, expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
                )
                self.assertEqual(tri.verdict, ov.VERDICT_UNKNOWN, tri_reason)
                self.assertTrue(tri.is_bug)
                self.assertEqual(tri.bug_code, ov.BUG_CODE_CONFLICTING_VERDICT)

        for label, payload in (
            ("unfenced_approve_plus_trailing_fenced_unknown", f"{approve_block}\n\n```text\n{unknown_block}```\n"),
            ("non_trailing_fenced_unknown_plus_unfenced_approve", f"```text\n{unknown_block}```\n\n{approve_block}"),
        ):
            with self.subTest(unknown_no_sid=label):
                tri_unk, unk_reason = ov.parse_owner_approval_tristate(
                    payload, expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
                )
                self.assertEqual(tri_unk.verdict, ov.VERDICT_UNKNOWN, unk_reason)
                self.assertTrue(tri_unk.is_bug)
                self.assertEqual(tri_unk.bug_code, ov.BUG_CODE_EXPLICIT_UNKNOWN_VERDICT)

        tri_example, ex_reason = ov.parse_owner_approval_tristate(
            f"Example:\n\n```text\nverdict: REJECT\n```\n\n{approve_block}",
            expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
        )
        self.assertEqual(tri_example.verdict, ov.VERDICT_APPROVE, ex_reason)
        self.assertFalse(tri_example.is_bug)

        pure_trailing = f"Review notes.\n\n```yaml\n{approve_block}```\n"
        tri_default, def_reason = ov.parse_owner_approval_tristate(
            pure_trailing, expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
        )
        self.assertEqual(tri_default.verdict, ov.VERDICT_UNKNOWN, def_reason)
        self.assertEqual(tri_default.bug_code, ov.BUG_CODE_MISSING_APPROVAL_BLOCK)

        tri_allowed, allow_reason = ov.parse_owner_approval_tristate(
            pure_trailing, expected_owner="K", expected_sha=SHA, require_expected_session_id=False,
            allow_trailing_fenced_approval=True,
        )
        self.assertEqual(tri_allowed.verdict, ov.VERDICT_APPROVE, allow_reason)
        self.assertFalse(tri_allowed.is_bug)
        self.assertEqual(tri_allowed.session_id, SID)


if __name__ == "__main__":
    unittest.main()
