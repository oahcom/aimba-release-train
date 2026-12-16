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
        "AIMBA_RELEASE_APPROVAL:\n"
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


if __name__ == "__main__":
    unittest.main()
