"""Regression tests for PR-backed retroactive-attestation unit isolation in build_unified_atomic_units."""
from __future__ import annotations

import unittest

from scripts.ci._release_train_issue_bundle import build_unified_atomic_units


class TestPrBackedAttestorUnitIsolation(unittest.TestCase):
    @staticmethod
    def _mk(pr_num: int, sha: str, body: str, *, attested_by: int | None = None, omit_pr_meta: bool = False) -> dict:
        item: dict = {
            "pr_number": pr_num,
            "commit": {"sha": sha, "message": body},
        }
        if not omit_pr_meta:
            item["pr_meta"] = {
                "number": pr_num,
                "title": f"PR #{pr_num}",
                "body": body,
                "labels": [],
                "closingIssuesReferences": [],
            }
        if attested_by is not None:
            item["attested_by_pr"] = attested_by
        return item

    def test_meta_governance_issue_4432_on_attestors_does_not_poison_unrelated_business_prs(self) -> None:
        b_blocked = self._mk(1001, "1" * 40, "Refs #100", attested_by=4501)
        att_blocked = self._mk(4501, "2" * 40, 'Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "1" * 40 + '"]} -->')
        b_healthy = self._mk(2001, "3" * 40, "Refs #200", attested_by=4502)
        att_healthy = self._mk(4502, "4" * 40, 'Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "3" * 40 + '"]} -->')

        surviving, deferred = build_unified_atomic_units(
            [att_blocked, b_healthy, att_healthy], [b_blocked], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual({x["pr_number"] for x in surviving}, {2001, 4502})
        self.assertEqual({x["pr_number"] for x in deferred}, {4501})

    def test_same_business_issue_siblings_still_defer_together_with_attestor(self) -> None:
        b1 = self._mk(1001, "1" * 40, "Refs #100", attested_by=4501)
        b2_blocked = self._mk(1002, "5" * 40, "Refs #100")
        att1 = self._mk(4501, "2" * 40, 'Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "1" * 40 + '"]} -->')

        surviving, deferred = build_unified_atomic_units(
            [b1, att1], [b2_blocked], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual(surviving, [])
        self.assertEqual({x["pr_number"] for x in deferred}, {1001, 4501})

    def test_malicious_multipurpose_attestor_cannot_shed_arbitrary_business_issue_999(self) -> None:
        # P0 security test: PR #4510 attests healthy PR #2001 (Issue #200) AND also edits Issue #999 whose sibling #9990 is blocked.
        # Only meta-governance issue #4432 may be scoped; Issue #999 MUST remain bound and defer the unit!
        b_healthy = self._mk(2001, "3" * 40, "Refs #200", attested_by=4510)
        att_multi = self._mk(4510, "a" * 40, 'Refs #999, Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "3" * 40 + '"]} -->')
        sib_999_blocked = self._mk(9990, "b" * 40, "Refs #999")

        surviving, deferred = build_unified_atomic_units(
            [b_healthy, att_multi], [sib_999_blocked], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual(surviving, [])
        self.assertEqual({x["pr_number"] for x in deferred}, {2001, 4510})

    def test_mixed_pr_and_bare_attestor_retains_full_issue_binding(self) -> None:
        # P0: An attestor referenced by BOTH a PR-backed node AND a bare commit must NOT drop #4432.
        b_healthy = self._mk(2001, "3" * 40, "Refs #200", attested_by=4520)
        bare = {"pr_number": None, "confirmed_bare_commit": True, "attested_by_pr": 4520, "commit": {"sha": "6" * 40, "message": "bare"}}
        att_mixed = self._mk(4520, "7" * 40, 'Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "3" * 40 + '","' + "6" * 40 + '"]} -->')
        blocked_4432 = self._mk(4434, "8" * 40, "Refs #4432")

        surviving, deferred = build_unified_atomic_units(
            [b_healthy, bare, att_mixed], [blocked_4432], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual(surviving, [])
        self.assertEqual({x.get("pr_number") for x in deferred}, {2001, None, 4520})

    def test_get_pr_meta_only_attestor_and_target_without_issues(self) -> None:
        # P1: Attestor resolved via get_pr_meta (no inline pr_meta) attesting a no-issue-required target still strips #4432.
        target_no_iss = self._mk(2002, "c" * 40, "No issue", attested_by=4530)
        target_no_iss["pr_meta"]["labels"] = [{"name": "no-issue-required"}]
        att_body = 'Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "c" * 40 + '"]} -->'
        att_meta_only = self._mk(4530, "d" * 40, att_body, omit_pr_meta=True)
        blocked_4432 = self._mk(4434, "e" * 40, "Refs #4432")

        def fetch_meta(pr_num: int) -> dict:
            return {"number": pr_num, "title": f"PR #{pr_num}", "body": att_body, "labels": [], "closingIssuesReferences": []}

        surviving, deferred = build_unified_atomic_units(
            [target_no_iss, att_meta_only], [blocked_4432], "oahcom/AiMemoryBrainArchitecture", get_pr_meta=fetch_meta,
        )
        self.assertEqual({x["pr_number"] for x in surviving}, {2002, 4530})
        self.assertEqual(deferred, [])

    def test_fenced_code_block_marker_forgery_does_not_trigger_scoping(self) -> None:
        # P1: Marker only inside markdown code fence in commit message is ignored (Fail-Closed).
        b_healthy = self._mk(2003, "f" * 40, "Refs #200", attested_by=4540)
        fake_msg = 'Refs #4432\n```\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "f" * 40 + '"]} -->\n```'
        att_fake = self._mk(4540, "0" * 40, fake_msg)
        blocked_4432 = self._mk(4434, "e" * 40, "Refs #4432")

        surviving, deferred = build_unified_atomic_units(
            [b_healthy, att_fake], [blocked_4432], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual(surviving, [])
        self.assertEqual({x["pr_number"] for x in deferred}, {2003, 4540})


if __name__ == "__main__":
    unittest.main()
