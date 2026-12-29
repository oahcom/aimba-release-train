import json
import unittest
from unittest import mock

from scripts.ci.release_train_github import GitHubCLI


class TestCompareBranchesGraphQL(unittest.TestCase):
    def setUp(self) -> None:
        self.gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=True)

    def test_graphql_success_normalizes_status_and_counts(self) -> None:
        gql_resp = json.dumps({
            "data": {"repository": {"ref": {"compare": {
                "status": "AHEAD", "aheadBy": 748, "behindBy": 0
            }}}}
        })
        with mock.patch.object(self.gh, "_run_with_transient_retry", return_value=gql_resp) as m:
            res = self.gh.compare_branches("main", "release/2026-12-29")
        self.assertEqual(res, {"status": "ahead", "ahead_by": 748, "behind_by": 0})
        self.assertEqual(m.call_count, 1)
        self.assertEqual(m.call_args[0][0][:3], ["gh", "api", "graphql"])

    def test_graphql_supports_40_hex_head_sha(self) -> None:
        head_sha = "a" * 40
        gql_resp = json.dumps({
            "data": {"repository": {"ref": {"compare": {
                "status": "BEHIND", "aheadBy": 0, "behindBy": 12
            }}}}
        })
        with mock.patch.object(self.gh, "_run_with_transient_retry", return_value=gql_resp) as m:
            res = self.gh.compare_branches("release/2026-12-29", head_sha)
        self.assertEqual(res, {"status": "behind", "ahead_by": 0, "behind_by": 12})
        self.assertEqual(m.call_count, 1)

    def test_40_hex_base_skips_graphql_and_uses_rest(self) -> None:
        base_sha = "b" * 40
        rest_resp = json.dumps({"status": "identical", "ahead_by": 0, "behind_by": 0})
        with mock.patch.object(self.gh, "_run_with_transient_retry", return_value=rest_resp) as m:
            res = self.gh.compare_branches(base_sha, "release/2026-12-29")
        self.assertEqual(res, {"status": "identical", "ahead_by": 0, "behind_by": 0})
        self.assertEqual(m.call_count, 1)
        self.assertIn("compare/", m.call_args[0][0][2])

    def test_graphql_null_ref_or_exception_falls_back_to_rest(self) -> None:
        rest_resp = json.dumps({"status": "diverged", "ahead_by": 2, "behind_by": 3})
        for gql_side_effect in (
            [json.dumps({"data": {"repository": {"ref": None}}}), rest_resp],
            [json.dumps({"data": {"repository": {"ref": {"compare": None}}}}), rest_resp],
            [RuntimeError("graphql transient"), rest_resp],
            [json.dumps({"data": {"repository": {"ref": {"compare": {"status": "AHEAD", "aheadBy": True, "behindBy": 0}}}}}), rest_resp],
        ):
            with mock.patch.object(self.gh, "_run_with_transient_retry", side_effect=gql_side_effect) as m:
                res = self.gh.compare_branches("main", "release/2026-12-29")
            self.assertEqual(res, {"status": "diverged", "ahead_by": 2, "behind_by": 3})
            self.assertEqual(m.call_count, 2)

    def test_both_graphql_and_rest_invalid_fail_closed(self) -> None:
        with mock.patch.object(
            self.gh, "_run_with_transient_retry",
            side_effect=[json.dumps({"data": {"repository": {"ref": None}}}), json.dumps(["not-a-dict"])],
        ):
            with self.assertRaises(RuntimeError):
                self.gh.compare_branches("main", "release/2026-12-29")


if __name__ == "__main__":
    unittest.main()
