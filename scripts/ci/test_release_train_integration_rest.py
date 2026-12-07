"""Regression tests for REST-based release integration PR resolution."""
from __future__ import annotations

import json
import sys
import types
import unittest
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_github_rest import (
    PullRequestNotFoundError,
    fetch_pr_metadata_rest,
    resolve_merged_pr_for_commit_rest,
)
from scripts.ci.release_train_integration import audit_integrated_commits


SHA = "986d6d968bfeb906821df1a9f1eb4bed66b15c9b"
MERGED_PR = 2949
ISSUE_NUMBER = 2915


def valid_pr(number=MERGED_PR, merge_sha=SHA):
    return {
        "number": number,
        "title": "Close Bug-09 trust-chain contract",
        "state": "closed",
        "draft": False,
        "created_at": "2026-12-07T10:00:00Z",
        "merged_at": "2026-12-07T12:00:00Z",
        "merge_commit_sha": merge_sha,
        "body": "Closes #2915 and fixes #42",
        "head": {"sha": "a" * 40},
        "base": {"ref": "release/2026-12-07"},
        "labels": [{"name": "ready-for-release"}],
    }


def api_responses(pr=None):
    """Build deterministic REST responses, including multiple API pages."""
    return {
        "pulls/2949": pr or valid_pr(),
        "comments?per_page=100": [
            [{"body": "Review evidence", "created_at": "2026-12-07T11:00:00Z"}],
            [{"body": "Second comment", "created_at": "2026-12-07T11:30:00Z"}],
        ],
        "pulls/2949/files?per_page=100": [
            [{"filename": "docs/security/contract.md"}],
            [{"filename": "docs/security/contract-zh.md"}],
        ],
        "check-runs?per_page=100": [
            {
                "total_count": 1,
                "check_runs": [
                    {
                        "name": "rust-workspace-test",
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
            },
            {
                "total_count": 1,
                "check_runs": [
                    {
                        "name": "BMCP conformance suite (hard gate)",
                        "status": "completed",
                        "conclusion": "success",
                    }
                ],
            },
        ],
    }


class RestMetadataTests(unittest.TestCase):

    def test_mult_page_dict_check_runs_and_normalized_schema(self):
        responses = api_responses()
        calls = []

        def runner(args):
            endpoint = args[-1]
            calls.append(list(args))

            for key, value in responses.items():
                if endpoint.endswith(key):
                    return json.dumps(value)

            raise AssertionError(f"Unexpected endpoint: {endpoint}")

        result = fetch_pr_metadata_rest(
            runner, "oahcom/AiMemoryBrainArchitecture", MERGED_PR
        )

        self.assertEqual(result["number"], MERGED_PR)
        self.assertEqual(result["state"], "MERGED")
        self.assertEqual(result["mergeCommit"]["oid"], SHA)
        self.assertEqual(result["headRefOid"], "a" * 40)
        self.assertEqual(result["baseRefName"], "release/2026-12-07")
        self.assertEqual(result["labels"], [{"name": "ready-for-release"}])

        self.assertEqual(len(result["comments"]), 2)
        self.assertEqual(len(result["files"]), 2)
        self.assertEqual(len(result["statusCheckRollup"]), 2)

        self.assertEqual(
            result["closingIssuesReferences"],
            [{"number": ISSUE_NUMBER}, {"number": 42}],
        )

        check_call = next(
            call for call in calls if "check-runs" in call[-1]
        )
        self.assertIn("--paginate", check_call)
        self.assertIn("--slurp", check_call)

        # Every operation must use GitHub REST.
        self.assertTrue(all(call[:2] == ["gh", "api"] for call in calls))

    def test_issue_2915_resolves_to_merged_pr_2949(self):
        commits = [{
            "sha": SHA,
            "subject": "docs(security): close Bug-09 trust-chain contract (#2915)",
        }]

        resolved = []
        fetched = []

        def resolver(commit_sha):
            resolved.append(commit_sha)
            return MERGED_PR

        def fetch(number):
            fetched.append(number)
            return {
                "number": number,
                "mergedAt": "2026-12-07T12:00:00Z",
                "state": "MERGED",
                "headRefOid": "a" * 40,
                "mergeCommit": {"oid": SHA},
                "comments": [],
            }

        verified, unverified = audit_integrated_commits(
            commits,
            fetch,
            lambda _meta: (True, "evidence verified"),
            resolve_commit_pr=resolver,
        )

        self.assertEqual(resolved, [SHA])
        self.assertEqual(fetched, [MERGED_PR])
        self.assertEqual(len(verified), 1)
        self.assertEqual(unverified, [])
        self.assertEqual(verified[0]["pr_number"], MERGED_PR)
        self.assertEqual(
            verified[0]["resolved_via"], "commit_pulls_rest"
        )

    def test_ambiguity_fails_closed_and_sha_is_validated(self):
        def ambiguous(_args):
            return json.dumps([
                [
                    {
                        "number": 2949,
                        "merged_at": "2026-12-07T12:00:00Z",
                        "merge_commit_sha": SHA,
                    },
                    {
                        "number": 2950,
                        "merged_at": "2026-12-07T13:00:00Z",
                        "merge_commit_sha": SHA,
                    },
                ]
            ])

        with self.assertRaisesRegex(RuntimeError, "Ambiguous"):
            resolve_merged_pr_for_commit_rest(
                ambiguous, "oahcom/aimba-release-train", SHA
            )

        with self.assertRaises(ValueError):
            resolve_merged_pr_for_commit_rest(
                ambiguous, "oahcom/aimba-release-train", "not-a-sha"
            )

    def test_rest_api_failure_is_not_silently_ignored(self):
        def failure(_args):
            raise RuntimeError("GitHub API HTTP 500: Internal Server Error")

        with self.assertRaisesRegex(RuntimeError, "500"):
            resolve_merged_pr_for_commit_rest(
                failure, "oahcom/aimba-release-train", SHA
            )

    def test_replay_patch_id_fallback_preserves_evidence_verification(self):
        replay_module = types.ModuleType(
            "release_train_integration_evidence"
        )
        replay_calls = []

        def verify_replay(
            commit_sha,
            merge_sha,
            state,
            *,
            repo_dir,
            fetch_commit,
        ):
            replay_calls.append((
                commit_sha, merge_sha, state, repo_dir
            ))
            return True, "verified replay patch identity"

        replay_module.verify_replay_patch_id = verify_replay

        commit_sha = "b" * 40
        commits = [{
            "sha": commit_sha,
            "subject": "backward-compatible replay (#55)",
        }]

        meta = {
            "number": 55,
            "state": "MERGED",
            "mergeCommit": {"oid": "c" * 40},
        }

        with mock.patch.dict(
            sys.modules,
            {"release_train_integration_evidence": replay_module},
        ):
            verified, unverified = audit_integrated_commits(
                commits,
                lambda _number: meta,
                lambda value: (
                    value["_integration_commit_sha"] == commit_sha,
                    "evidence verified",
                ),
                repo_dir="/tmp/replay-test",
                fetch_commit=lambda _sha: None,
            )

        self.assertEqual(unverified, [])
        self.assertEqual(len(verified), 1)
        self.assertEqual(
            verified[0]["verified_via"], "replay_patch_id"
        )
        self.assertEqual(len(replay_calls), 1)

    def test_issue_number_404_is_classified_as_not_found(self):
        def missing(args):
            if "pulls/2915" in args[-1]:
                raise RuntimeError(
                    "Command failed (1): gh api ... HTTP 404: Not Found"
                )
            raise AssertionError("Unexpected additional API request")

        commits = [{
            "sha": SHA,
            "subject": "close Bug-09 (#2915)",
        }]

        verified, unverified = audit_integrated_commits(
            commits,
            lambda number: fetch_pr_metadata_rest(
                missing, "oahcom/aimba-release-train", number
            ),
            lambda _meta: True,
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn(
            "PR #2915 not found",
            unverified[0]["reason"],
        )
        self.assertIn(
            "Issue number, not a Pull Request",
            unverified[0]["reason"],
        )

    def test_malformed_check_run_pages_fail_closed(self):
        responses = api_responses()
        responses["check-runs?per_page=100"] = [
            [{"name": "wrong-page-shape"}]
        ]

        def runner(args):
            endpoint = args[-1]
            for key, value in responses.items():
                if endpoint.endswith(key):
                    return json.dumps(value)
            raise AssertionError(endpoint)

        with self.assertRaisesRegex(RuntimeError, "expected JSON object"):
            fetch_pr_metadata_rest(
                runner, "oahcom/aimba-release-train", MERGED_PR
            )

    def test_github_client_uses_rest_without_gh_pr_view(self):
        client = rt.GitHubCLI.__new__(rt.GitHubCLI)
        client.repo = "oahcom/aimba-release-train"

        responses = api_responses()
        calls = []

        def runner(args):
            calls.append(list(args))
            endpoint = args[-1]

            for key, value in responses.items():
                if endpoint.endswith(key):
                    return json.dumps(value)

            raise AssertionError(f"Unexpected endpoint: {endpoint}")

        client._run_with_transient_retry = runner

        result = client.get_pr_metadata(MERGED_PR)

        self.assertEqual(result["number"], MERGED_PR)
        self.assertEqual(result["mergeCommit"]["oid"], SHA)

        self.assertTrue(calls)
        self.assertTrue(
            all(call[:2] == ["gh", "api"] for call in calls)
        )
        self.assertFalse(
            any(
                len(call) > 1
                and call[0:2] == ["gh", "pr"]
                for call in calls
            )
        )


if __name__ == "__main__":
    unittest.main()
