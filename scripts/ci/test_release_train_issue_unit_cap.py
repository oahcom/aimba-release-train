"""Unit tests for issue-unit quota counting in truncate_prepared_batch."""
from __future__ import annotations

import unittest

from scripts.ci._release_train_attested_replay import truncate_prepared_batch


def _item(idx: int, pr: int, unit_id: str = "") -> dict:
    rec = {"commit": {"sha": f"{idx:040x}"}, "pr_number": pr}
    if unit_id:
        rec["atomic_unit_id"] = unit_id
    return rec


class IssueUnitCapTests(unittest.TestCase):
    def test_issue_bundle_spanning_59_commits_does_not_deadlock(self) -> None:
        # Mirrors AMBA Issue #3420: 2 commits sharing unit:issue:3420 with 57 interleaved commits.
        items = [_item(1, 100, "unit:solo:pr:100")]
        items.append(_item(2, 34201, "unit:issue:3420"))
        for i in range(3, 60):
            items.append(_item(i, 2000 + i, f"unit:solo:pr:{2000 + i}"))
        items.append(_item(60, 34202, "unit:issue:3420"))
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 60)
        self.assertEqual(deferred, [])

    def test_issue_bundle_deferred_when_quota_already_full(self) -> None:
        items = [_item(i, 100 + i, f"unit:solo:pr:{100 + i}") for i in range(1, 31)]
        items.append(_item(31, 34201, "unit:issue:3420"))
        items.append(_item(32, 34202, "unit:issue:3420"))
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 30)
        self.assertEqual(deferred, [f"{31:040x}", f"{32:040x}"])

    def test_31_distinct_issue_units_caps_at_30(self) -> None:
        items = [_item(i, 1000 + i, f"unit:issue:{i}") for i in range(1, 32)]
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 30)
        self.assertEqual(deferred, [f"{31:040x}"])

    def test_non_issue_attested_unit_retains_cap_starved_behavior(self) -> None:
        items = [
            {"commit": {"sha": f"{i:040x}"}, "pr_number": None, "attested_by_pr": 4187}
            for i in range(1, 32)
        ]
        items.append({"commit": {"sha": "f" * 40}, "pr_number": 4187})
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(kept, [])
        self.assertEqual(len(deferred), 32)


if __name__ == "__main__":
    unittest.main()
