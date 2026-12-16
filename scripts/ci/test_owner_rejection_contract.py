"""Behavior-contract tests for owner_rejection (rejection scope parsing, validation, metadata, formatting)."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from scripts.ci import owner_rejection as orej


class TestOwnerRejectionContract(unittest.TestCase):
    def test_parse_rejection_scope_pr_list_batch_and_invalid(self) -> None:
        prs, batch_block, err = orej.parse_rejection_scope("#101, #102", verdict="REJECT", expected_owner="B")
        self.assertEqual(prs, (101, 102))
        self.assertFalse(batch_block)
        self.assertEqual(err, "OK")

        prs_b, batch_b, err_b = orej.parse_rejection_scope("BATCH_BLOCK", verdict="REJECT", expected_owner="B")
        self.assertEqual(prs_b, ())
        self.assertTrue(batch_b)
        self.assertEqual(err_b, "OK")

        prs_ok, batch_ok, err_ok = orej.parse_rejection_scope("none", verdict="APPROVE", expected_owner="B")
        self.assertEqual(prs_ok, ())
        self.assertFalse(batch_ok)
        self.assertEqual(err_ok, "OK")

        # REJECT with none must fail closed
        prs_bad, _b, err_bad = orej.parse_rejection_scope("none", verdict="REJECT", expected_owner="B")
        self.assertIsNone(prs_bad)
        self.assertNotEqual(err_bad, "OK")

    def test_validate_rejection_decision_and_extract_metadata(self) -> None:
        approvals = (
            SimpleNamespace(
                owner="B", verdict="REJECT", rejected_prs=(102,), batch_block=False,
                summary="regression in #102", session_id="sid-b", release_sha="a" * 40,
            ),
            SimpleNamespace(
                owner="C", verdict="APPROVE", rejected_prs=(), batch_block=False,
                summary="ok", session_id="sid-c", release_sha="a" * 40,
            ),
        )
        decision = SimpleNamespace(
            approved=False, approvals=approvals, rejected_owners=("B",),
            rejected_prs=(102,), batch_blocked=False, reason="Owner B rejected #102",
        )
        meta = orej.extract_owner_rejection_metadata(decision)
        self.assertIn(102, meta)
        self.assertEqual(meta[102]["owner_id"], "B")

        valid_prs, is_blocked = orej.validate_rejection_decision(
            decision, active_pr_numbers=[101, 102, 103]
        )
        self.assertFalse(is_blocked)
        self.assertEqual(valid_prs, (102,))

        blocked_approvals = (
            SimpleNamespace(
                owner="B", verdict="REJECT", rejected_prs=(), batch_block=True,
                summary="batch blocked", session_id="sid-b", release_sha="a" * 40,
            ),
        )
        blocked_dec = SimpleNamespace(
            approved=False, approvals=blocked_approvals, rejected_owners=("B",),
            rejected_prs=(), batch_block=True, reason="batch blocked",
        )
        valid_prs2, is_blocked2 = orej.validate_rejection_decision(
            blocked_dec, active_pr_numbers=[101, 102]
        )
        self.assertTrue(is_blocked2)
        self.assertEqual(valid_prs2, ())

    def test_format_integrated_pr_rejection_comment_contains_owner_and_sha(self) -> None:
        comment = orej.format_integrated_pr_rejection_comment(
            102, owner_id="B", verdict_summary="null deref",
            session_id="sid-123", today_branch="release/2026-12-16", release_sha="a" * 40,
        )
        self.assertIn("102", comment)
        self.assertIn("B", comment)
        self.assertIn("null deref", comment)


if __name__ == "__main__":
    unittest.main()
