"""Tests for fail-closed check-runs pagination."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci.release_train import GitHubCLI


class TestCheckRunsPagination(unittest.TestCase):
    def test_get_check_runs_fails_closed_on_malformed_payloads(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        cases = {
            "not-json": "not json",
            "empty-pagination": "[]",
            "page-not-dict": json.dumps(["nope"]),
            "missing-total-count": json.dumps([{"check_runs": []}]),
            "bool-total-count": json.dumps([{"total_count": True, "check_runs": [{"id": 1}]}]),
            "negative-total-count": json.dumps([{"total_count": -1, "check_runs": []}]),
            "missing-check-runs": json.dumps([{"total_count": 0}]),
            "check-runs-not-list": json.dumps([{"total_count": 1, "check_runs": {"id": 1}}]),
            "run-not-dict": json.dumps([{"total_count": 1, "check_runs": ["bad"]}]),
            "run-missing-id": json.dumps([{"total_count": 1, "check_runs": [{"name": "x"}]}]),
            "run-non-int-id": json.dumps([{"total_count": 1, "check_runs": [{"id": "1"}]}]),
            "run-bool-id": json.dumps([{"total_count": 1, "check_runs": [{"id": True}]}]),
            "run-zero-id": json.dumps([{"total_count": 1, "check_runs": [{"id": 0}]}]),
            "run-negative-id": json.dumps([{"total_count": 1, "check_runs": [{"id": -1}]}]),
            "duplicate-run-id": json.dumps([{"total_count": 2, "check_runs": [{"id": 1}, {"id": 1}]}]),
            "inconsistent-total-count": json.dumps([
                {"total_count": 2, "check_runs": [{"id": 1}]},
                {"total_count": 3, "check_runs": [{"id": 2}]},
            ]),
            "incomplete-pagination": json.dumps([{"total_count": 3, "check_runs": [{"id": 1}, {"id": 2}]}]),
        }
        for name, payload in cases.items():
            with self.subTest(case=name), mock.patch.object(gh, "_run", return_value=payload):
                with self.assertRaises(ValueError):
                    gh.get_check_runs("abc")

    def test_get_check_runs_names_empty_pagination(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", return_value="[]"):
            with self.assertRaisesRegex(ValueError, "empty pagination result"):
                gh.get_check_runs("abc")

    def test_get_check_runs_reports_total_mismatch_before_duplicate_ids(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        payload = json.dumps([
            {"total_count": 2, "check_runs": [{"id": 1}]},
            {"total_count": 3, "check_runs": [{"id": 2}, {"id": 2}]},
        ])
        with mock.patch.object(gh, "_run", return_value=payload):
            with self.assertRaisesRegex(ValueError, "inconsistent total_count"):
                gh.get_check_runs("abc")

    def test_get_check_runs_allows_complete_empty_result(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        payload = json.dumps([{"total_count": 0, "check_runs": []}])
        with mock.patch.object(gh, "_run", return_value=payload):
            self.assertEqual(gh.get_check_runs("abc"), [])

    def test_get_check_runs_refetches_once_when_pages_disagree(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        racy = json.dumps([{"total_count": 2, "check_runs": [{"id": 1}]}])
        complete = json.dumps([{"total_count": 2, "check_runs": [{"id": 1}, {"id": 2}]}])
        with mock.patch.object(gh, "_run", side_effect=[racy, complete]) as run_mock:
            runs = gh.get_check_runs("abc")
        self.assertEqual([item["id"] for item in runs], [1, 2])
        self.assertEqual(run_mock.call_count, 2)

    def test_get_check_runs_flattens_all_paginated_pages(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        first_page = [{"id": i, "name": f"check-{i}"} for i in range(1, 101)]
        second_page = [{"id": i, "name": f"check-{i}"} for i in range(101, 108)]
        payload = json.dumps([
            {"total_count": 107, "check_runs": first_page},
            {"total_count": 107, "check_runs": second_page},
        ])
        with mock.patch.object(gh, "_run", return_value=payload) as run_mock:
            runs = gh.get_check_runs("abc")
        self.assertEqual(len(runs), 107)
        self.assertEqual([item["id"] for item in runs], list(range(1, 108)))
        command = " ".join(str(part) for part in run_mock.call_args[0][0])
        self.assertIn("--paginate", command)
        self.assertIn("--slurp", command)


if __name__ == "__main__":
    unittest.main()
