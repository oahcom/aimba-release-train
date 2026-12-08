"""Tests for fail-closed check-runs pagination and 4th protection PUT retry."""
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


class TestCheckRunsPaginationAndProtectionPutRetry(unittest.TestCase):
    def test_protect_and_lock_release_branch_put_retries_and_preserves_payload(self) -> None:
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("unexpected EOF"), "{}"]) as run_mock, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            gh.protect_and_lock_release_branch("release/2026-12-07")
        self.assertEqual(run_mock.call_count, 2)
        self.assertEqual(sleep_mock.call_count, 1)
        command, kwargs = run_mock.call_args
        joined = " ".join(str(part) for part in command)
        self.assertIn("PUT", joined)
        self.assertIn("branches/release%2F2026-12-07/protection", joined)
        payload = json.loads(kwargs["input_text"])
        self.assertTrue(payload["lock_branch"])
        self.assertFalse(payload["allow_force_pushes"])
        self.assertTrue(payload["enforce_admins"])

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
        first_page = [{"id": i, "name": f"check-{i}"} for i in range(100)]
        second_page = [{"id": i, "name": f"check-{i}"} for i in range(100, 107)]
        payload = json.dumps([
            {"total_count": 107, "check_runs": first_page},
            {"total_count": 107, "check_runs": second_page},
        ])
        with mock.patch.object(gh, "_run", return_value=payload) as run_mock:
            runs = gh.get_check_runs("abc")
        self.assertEqual(len(runs), 107)
        self.assertEqual([item["id"] for item in runs], list(range(107)))
        command = " ".join(str(part) for part in run_mock.call_args[0][0])
        self.assertIn("--paginate", command)
        self.assertIn("--slurp", command)


if __name__ == "__main__":
    unittest.main()
