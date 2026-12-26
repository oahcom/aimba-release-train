"""Regression tests for PR-backed retroactive-attestation unit isolation in build_unified_atomic_units."""
from __future__ import annotations

import unittest

from scripts.ci._release_train_issue_bundle import build_unified_atomic_units


class TestPrBackedAttestorUnitIsolation(unittest.TestCase):
    @staticmethod
    def _mk(pr_num: int, sha: str, body: str, *, attested_by: int | None = None) -> dict:
        item = {
            "pr_number": pr_num,
            "commit": {"sha": sha, "message": body},
            "pr_meta": {
                "number": pr_num,
                "title": f"PR #{pr_num}",
                "body": body,
                "labels": [],
                "closingIssuesReferences": [],
            },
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

    def test_bare_commit_attestor_retains_its_own_issue_binding(self) -> None:
        bare = {"pr_number": None, "confirmed_bare_commit": True, "attested_by_pr": 4505, "commit": {"sha": "6" * 40, "message": "bare"}}
        att_bare = self._mk(4505, "7" * 40, 'Refs #300\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "6" * 40 + '"]} -->')
        sib_blocked = self._mk(3002, "8" * 40, "Refs #300")

        surviving, deferred = build_unified_atomic_units(
            [bare, att_bare], [sib_blocked], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual(surviving, [])
        self.assertEqual({x.get("pr_number") for x in deferred}, {None, 4505})

    def test_attestor_with_both_business_and_meta_issue_keeps_only_target_intersection(self) -> None:
        b_blocked = self._mk(1001, "1" * 40, "Refs #4432")
        b_healthy = self._mk(2001, "3" * 40, "Refs #200", attested_by=4509)
        att_both = self._mk(4509, "9" * 40, 'Refs #200, Refs #4432\n<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "3" * 40 + '"]} -->')

        surviving, deferred = build_unified_atomic_units(
            [b_healthy, att_both], [b_blocked], "oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual({x["pr_number"] for x in surviving}, {2001, 4509})
        self.assertEqual(deferred, [])
        for rec in surviving:
            self.assertEqual(rec.get("atomic_unit_id"), "unit:issue:200")


if __name__ == "__main__":
    unittest.main()
