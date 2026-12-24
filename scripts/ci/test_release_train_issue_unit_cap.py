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
        import os
        from unittest import mock
        from scripts.ci._release_train_attested_replay import HARD_MAX_COMMITS_ENV_VAR

        items = [
            {"commit": {"sha": f"{i:040x}"}, "pr_number": None, "attested_by_pr": 4187}
            for i in range(1, 32)
        ]
        items.append({"commit": {"sha": "f" * 40}, "pr_number": 4187})
        # Issue #474: single no-issue attested unit bills as 1 slot (within hard_cap=120).
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 32)
        self.assertEqual(deferred, [])
        # Exceeding hard_max_commits still triggers fail-closed cap_starved.
        with mock.patch.dict(os.environ, {HARD_MAX_COMMITS_ENV_VAR: "30"}, clear=False):
            kept_starved, deferred_starved = truncate_prepared_batch(items, 30)
        self.assertEqual(kept_starved, [])
        self.assertEqual(len(deferred_starved), 32)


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

    def test_ssot_upper_cap_matches_lower_floor_across_all_edge_cases(self) -> None:
        from scripts.ci._release_train_attested_replay import _atomic_batch_units
        from scripts.ci._release_train_batch_floor import bill_unit_issue_quota, count_net_effective_issues

        def _upper_cost(items: list[dict]) -> int:
            seen: set[str] = set()
            return sum(bill_unit_issue_quota([items[i] for i in unit], seen) for unit in _atomic_batch_units(items))

        mega_ids_1 = ",".join(str(991 + i) for i in range(15))
        mega_ids_2 = ",".join(str(4210 + i) for i in range(15))
        mega_1 = [_item(1, 9001, f"unit:issue:{mega_ids_1}")]
        mega_2 = [mega_1[0], _item(2, 9002, f"unit:issue:{mega_ids_2}")]
        no_issue_pair = [
            {"commit": {"sha": f"{10:040x}"}, "pr_number": None, "attested_by_pr": 804},
            {"commit": {"sha": f"{11:040x}"}, "pr_number": 804},
        ]
        same_issue_pair = [
            {"commit": {"sha": f"{12:040x}"}, "pr_number": None, "attested_by_pr": 805, "closing_issues": [101]},
            {"commit": {"sha": f"{13:040x}"}, "pr_number": 805},
        ]
        fifteen_x2 = [_item(i * 2 + j + 1, 3000 + i * 2 + j, f"unit:issue:{500 + i}") for i in range(15) for j in range(2)]
        thirty_55 = [_item(k, 4000 + k, f"unit:issue:{1 + (k - 1) // 2 if k <= 50 else 26 + (k - 51)}") for k in range(1, 56)]

        for name, items, expected in (
            ("mega_15_single", mega_1, 15),
            ("mega_15_double", mega_2, 30),
            ("no_issue_attested_pair", no_issue_pair, 1),
            ("same_issue_attested_pair", same_issue_pair, 1),
            ("15_issues_x_2_commits", fifteen_x2, 15),
            ("30_issues_55_commits", thirty_55, 30),
        ):
            with self.subTest(case=name):
                self.assertEqual(_upper_cost(items), expected)
                self.assertEqual(count_net_effective_issues(items), expected)
                kept_exact, deferred_exact = truncate_prepared_batch(items, expected)
                self.assertEqual((len(kept_exact), deferred_exact), (len(items), []))
                if expected > 1 and name != "mega_15_single":
                    kept_tight, deferred_tight = truncate_prepared_batch(items, expected - 1)
                    self.assertTrue(bool(deferred_tight) and len(kept_tight) < len(items))

    def test_hard_max_commits_caps_150_commit_explosion_while_allowing_55(self) -> None:
        items_150 = [
            _item(i * 5 + j + 1, 7000 + i * 5 + j, f"unit:issue:{i + 1}")
            for i in range(30)
            for j in range(5)
        ]
        kept, deferred = truncate_prepared_batch(items_150, 30)
        self.assertEqual(len(kept), 120)
        self.assertEqual(len(deferred), 30)
        self.assertEqual(resolve_replay_max(items_150, 30), 120)

        items_55 = [
            _item(k, 8000 + k, f"unit:issue:{1 + (k - 1) // 2 if k <= 50 else 26 + (k - 51)}")
            for k in range(1, 56)
        ]
        kept_55, deferred_55 = truncate_prepared_batch(items_55, 30)
        self.assertEqual(len(kept_55), 55)
        self.assertEqual(deferred_55, [])
        self.assertEqual(resolve_replay_max(kept_55, 30), 55)

    def test_oversized_head_issue_unit_admitted_up_to_hard_cap_prevents_hol_deadlock(self) -> None:
        mega_35 = ",".join(str(100 + i) for i in range(35))
        items = [
            _item(1, 9101, f"unit:issue:{mega_35}"),
            _item(2, 9102, "unit:solo:pr:9102"),
        ]
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual([x["commit"]["sha"] for x in kept], [f"{1:040x}"])
        self.assertEqual(deferred, [f"{2:040x}"])

        # If a single head issue unit itself exceeds hard_cap (120 commits), remain Fail-Closed.
        huge_head = [_item(k, 9200 + k, f"unit:issue:{mega_35}") for k in range(1, 122)]
        kept_huge, deferred_huge = truncate_prepared_batch(huge_head, 30)
        self.assertEqual(kept_huge, [])
        self.assertEqual(len(deferred_huge), 121)

    def test_extract_item_issue_keys_ignores_non_issue_tokens_in_unit_id(self) -> None:
        from scripts.ci._release_train_batch_floor import extract_item_issue_keys

        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:101,202"}), frozenset({"issue:101", "issue:202"}))
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:v2.1"}), frozenset())
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "unit:issue:sha123"}), frozenset())

    def test_oversized_head_admits_followup_zero_cost_same_issue_unit(self) -> None:
        from unittest import mock

        mega_35 = ",".join(str(100 + i) for i in range(35))
        items = [
            _item(1, 9301, f"unit:issue:{mega_35}"),
            {"commit": {"sha": f"{2:040x}"}, "pr_number": 9302, "closing_issues": [100]},
            _item(3, 9303, "unit:solo:pr:9303"),
        ]
        # Even if a follow-up unit arrives separately with unit_cost == 0 after used_quota == 35 > 30,
        # it must not be broken out of the batch while within hard_cap.
        with mock.patch("scripts.ci._release_train_attested_replay._atomic_batch_units", return_value=[[0], [1], [2]]):
            kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual([x["commit"]["sha"] for x in kept], [f"{1:040x}", f"{2:040x}"])
        self.assertEqual(deferred, [f"{3:040x}"])

    def test_resolve_hard_max_commits_rejects_invalid_env_fail_closed(self) -> None:
        import os
        from unittest import mock
        from scripts.ci._release_train_attested_replay import HARD_MAX_COMMITS_ENV_VAR, _resolve_hard_max_commits

        for bad_val in ("abc", "-5", "10", "1001"):
            with self.subTest(val=bad_val):
                with mock.patch.dict(os.environ, {HARD_MAX_COMMITS_ENV_VAR: bad_val}, clear=False):
                    with self.assertRaises(ValueError):
                        _resolve_hard_max_commits(30)

    def test_single_unit_exceeding_hard_cap_emits_stderr_warning(self) -> None:
        mega_35 = ",".join(str(100 + i) for i in range(35))
        huge_head = [_item(k, 9400 + k, f"unit:issue:{mega_35}") for k in range(1, 122)]
        buf = io.StringIO()
        with redirect_stderr(buf):
            kept, deferred = truncate_prepared_batch(huge_head, 30)
        self.assertEqual(kept, [])
        self.assertEqual(len(deferred), 121)
        self.assertIn(
            "[release-train] WARNING: head atomic unit size=121 exceeds hard_max_commits=120; refusing batch fail-closed",
            buf.getvalue(),
        )

    def test_extract_item_issue_keys_supports_legacy_issue_prefix(self) -> None:
        from scripts.ci._release_train_batch_floor import bill_unit_issue_quota, extract_item_issue_keys

        item = _item(1, 9501, "issue:4200")
        self.assertEqual(extract_item_issue_keys(item), frozenset({"issue:4200"}))
        self.assertEqual(extract_item_issue_keys({"atomic_unit_id": "issue:v2.1"}), frozenset())
        seen: set[str] = set()
        self.assertEqual(bill_unit_issue_quota([item], seen), 1)
        self.assertEqual(seen, {"issue:4200"})

    def test_truncate_prepared_batch_validates_hard_max_env_when_effective_max_zero(self) -> None:
        import os
        from unittest import mock
        from scripts.ci._release_train_attested_replay import HARD_MAX_COMMITS_ENV_VAR

        items = [_item(1, 9601, "unit:issue:4201")]
        for bad_val in ("abc", "-5", "0"):
            with self.subTest(val=bad_val):
                with mock.patch.dict(os.environ, {HARD_MAX_COMMITS_ENV_VAR: bad_val}, clear=False):
                    with self.assertRaises(ValueError):
                        truncate_prepared_batch(items, 0)

    def test_title_body_issue_refs_grouped_and_billed_as_one_slot_with_empty_closing_refs(self) -> None:
        # Issue #474(a): PRs merged into release/* often have empty closingIssuesReferences
        # while referencing the same Issue in title/body.
        items = [
            {
                "commit": {"sha": f"{1:040x}"},
                "pr_number": 7101,
                "pr_meta": {"number": 7101, "title": "feat: part 1 (Refs #1234)", "body": "", "closingIssuesReferences": []},
            },
            {
                "commit": {"sha": f"{2:040x}"},
                "pr_number": 7102,
                "pr_meta": {"number": 7102, "title": "feat: part 2", "body": "Fixes #1234", "closingIssuesReferences": []},
            },
            {
                "commit": {"sha": f"{3:040x}"},
                "pr_number": 7103,
                "pr_meta": {"number": 7103, "title": "feat: unrelated", "body": "Refs #5678", "closingIssuesReferences": []},
            },
        ]
        kept, deferred = truncate_prepared_batch(items, 1)
        self.assertEqual([x["pr_number"] for x in kept], [7101, 7102])
        self.assertEqual(deferred, [f"{3:040x}"])

    def test_30_attested_pairs_60_commits_fit_in_effective_max_30_without_cap_deferred(self) -> None:
        # Issue #474(b): 30 no-issue attested pairs (60 commits) bill as 30 slots, not 60.
        items = []
        for i in range(1, 31):
            items.append({"commit": {"sha": f"{i * 2 - 1:040x}"}, "pr_number": None, "attested_by_pr": 8000 + i})
            items.append({"commit": {"sha": f"{i * 2:040x}"}, "pr_number": 8000 + i})
        kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept), 60)
        self.assertEqual(deferred, [])
        self.assertEqual(resolve_replay_max(kept, 30), 60)

        # Adding a 31st attested pair defers only that 31st pair.
        items.append({"commit": {"sha": f"{61:040x}"}, "pr_number": None, "attested_by_pr": 8031})
        items.append({"commit": {"sha": f"{62:040x}"}, "pr_number": 8031})
        kept2, deferred2 = truncate_prepared_batch(items, 30)
        self.assertEqual(len(kept2), 60)
        self.assertEqual(deferred2, [f"{61:040x}", f"{62:040x}"])

if __name__ == "__main__":
    unittest.main()
