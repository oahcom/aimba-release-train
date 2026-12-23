"""Unit tests for issue-unit quota counting without interval closure in truncate_prepared_batch."""
from __future__ import annotations

import unittest

import io
from contextlib import redirect_stderr

from scripts.ci._release_train_attested_replay import log_staging_batch_summary, resolve_replay_max, truncate_prepared_batch


def _item(idx: int, pr: int, unit_id: str = "") -> dict:
    rec = {"commit": {"sha": f"{idx:040x}"}, "pr_number": pr}
    if unit_id:
        rec["atomic_unit_id"] = unit_id
    return rec


class IssueUnitCapTests(unittest.TestCase):
    def test_issue_bundle_spanning_59_commits_does_not_deadlock(self) -> None:
        # Mirrors AMBA Issue #3420: 2 commits sharing unit:issue:3420 with 57 interleaved commits.
        # Without transitive interval closure, #3420 costs 1 distinct issue unit (2 commits),
        # leaving 29 quota slots for solo commits (total 31 kept, 29 trailing solo deferred).
        items = [_item(1, 100, "unit:solo:pr:100")]
        items.append(_item(2, 34201, "unit:issue:3420"))
        for i in range(3, 60):
            items.append(_item(i, 2000 + i, f"unit:solo:pr:{2000 + i}"))
        items.append(_item(60, 34202, "unit:issue:3420"))
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 31)
        self.assertEqual([x["commit"]["sha"] for x in kept], [f"{i:040x}" for i in list(range(1, 31)) + [60]])
        self.assertEqual(deferred, [f"{i:040x}" for i in range(31, 60)])

    def test_single_issue_unit_with_31_commits_passes_under_cap_30(self) -> None:
        items = [_item(i, 9000 + i, "unit:issue:999") for i in range(1, 32)]
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 31)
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


    def test_resolve_replay_max_and_summary_log_distinguish_quota_fields(self) -> None:
        verified = [_item(1, 34201, "unit:issue:3420"), _item(2, 34202, "unit:issue:3420"), _item(3, 100, "unit:solo:pr:100")]
        self.assertEqual(resolve_replay_max(verified, 1), 3)
        self.assertEqual(resolve_replay_max([_item(1, 100, "unit:solo:pr:100")], 1), 1)
        bs: dict = {}
        buf = io.StringIO()
        with redirect_stderr(buf):
            log_staging_batch_summary(bs, verified, verified, [], 3, verified, [], set(), configured_max=1, replay_max=3)
        line = buf.getvalue()
        for token in ("configured_max=1", "replay_max=3", "selected_issue_units=1", "selected_commits=3"):
            self.assertIn(token, line)
        self.assertEqual(bs, {})

    def test_attested_pair_with_issue_bills_one_quota_and_expands_replay_max(self) -> None:
        items = [_item(i, 1000 + i, f"unit:issue:{i}") for i in range(1, 30)]
        items.append({"commit": {"sha": f"{30:040x}"}, "pr_number": None, "attested_by_pr": 2030})
        items.append({"commit": {"sha": f"{31:040x}"}, "pr_number": 2030, "closing_issues": [30]})
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 31)
        self.assertEqual(deferred, [])
        self.assertEqual(resolve_replay_max(kept, 30), 31)

        attested_only = [
            {"commit": {"sha": f"{1:040x}"}, "pr_number": None, "attested_by_pr": 3001},
            {"commit": {"sha": f"{2:040x}"}, "pr_number": 3001},
        ]
        self.assertEqual(resolve_replay_max(attested_only, 1), 2)

    def test_30_issues_55_commits_packed_and_replayed_without_truncation(self) -> None:
        items = []
        idx = 1
        for issue_id in range(1, 31):
            commits_for_issue = 2 if issue_id <= 25 else 1
            for _ in range(commits_for_issue):
                items.append(_item(idx, 5000 + idx, f"unit:issue:{issue_id}"))
                idx += 1
        self.assertEqual(len(items), 55)
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 55)
        self.assertEqual(deferred, [])
        self.assertGreaterEqual(resolve_replay_max(kept, 30), 55)

        items.append(_item(56, 5056, "unit:issue:31"))
        kept2, deferred2 = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept2), 55)
        self.assertEqual(deferred2, [f"{56:040x}"])

if __name__ == "__main__":
    unittest.main()
