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
REPO = "oahcom/aimba-release-train"
INTEGRATION_BRANCH = "release/2026-12-07"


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
        "base": {"ref": INTEGRATION_BRANCH},
        "labels": [{"name": "ready-for-release"}],
    }


def api_responses(pr=None):
    """Build deterministic REST responses, including multiple API pages."""
    return {
        "pulls/2949": pr or valid_pr(),
        "comments?per_page=100": [
            [{
                "body": "Review evidence",
                "created_at": "2026-12-07T11:00:00Z",
            }],
            [{
                "body": "Second comment",
                "created_at": "2026-12-07T11:30:00Z",
            }],
        ],
        "pulls/2949/files?per_page=100": [
            [{"filename": "docs/security/contract.md"}],
            [{"filename": "docs/security/contract-zh.md"}],
        ],
        "check-runs?per_page=100": [
            {
                "total_count": 1,
                "check_runs": [{
                    "name": "rust-workspace-test",
                    "status": "completed",
                    "conclusion": "success",
                }],
            },
            {
                "total_count": 1,
                "check_runs": [{
                    "name": "BMCP conformance suite (hard gate)",
                    "status": "completed",
                    "conclusion": "success",
                }],
            },
        ],
        "/status": {
            "total_count": 0,
            "statuses": [],
        },
    }


def response_runner(responses, calls=None):
    """Return a gh-api-compatible runner for endpoint-keyed fixtures."""
    calls = calls if calls is not None else []

    def runner(args):
        calls.append(list(args))
        endpoint = args[-1]
        for key, value in responses.items():
            if endpoint.endswith(key):
                return json.dumps(value)
        raise AssertionError(f"Unexpected endpoint: {endpoint}")

    return runner


def associated_pr(
    *,
    number=MERGED_PR,
    state="closed",
    merged_at="2026-12-07T12:00:00Z",
    merge_sha=SHA,
    base_ref=INTEGRATION_BRANCH,
):
    return {
        "number": number,
        "state": state,
        "merged_at": merged_at,
        "merge_commit_sha": merge_sha,
        "base": {"ref": base_ref},
    }


class RestMetadataTests(unittest.TestCase):

    def test_mult_page_dict_check_runs_and_normalized_schema(self):
        responses = api_responses()
        calls = []
        result = fetch_pr_metadata_rest(
            response_runner(responses, calls),
            "oahcom/AiMemoryBrainArchitecture",
            MERGED_PR,
        )

        self.assertEqual(result["number"], MERGED_PR)
        self.assertEqual(result["state"], "MERGED")
        self.assertEqual(result["mergeCommit"]["oid"], SHA)
        self.assertEqual(result["headRefOid"], "a" * 40)
        self.assertEqual(result["baseRefName"], INTEGRATION_BRANCH)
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
        self.assertTrue(
            all(call[:2] == ["gh", "api"] for call in calls)
        )

    def test_issue_2915_resolves_to_merged_pr_2949(self):
        commits = [{
            "sha": SHA,
            "subject": (
                "docs(security): close Bug-09 trust-chain contract (#2915)"
            ),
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
            return json.dumps([[
                associated_pr(number=2949),
                associated_pr(number=2950),
            ]])

        with self.assertRaisesRegex(RuntimeError, "Ambiguous"):
            resolve_merged_pr_for_commit_rest(
                ambiguous, REPO, SHA
            )

        with self.assertRaises(ValueError):
            resolve_merged_pr_for_commit_rest(
                ambiguous, REPO, "not-a-sha"
            )

    def test_rest_api_failure_is_not_silently_ignored(self):
        def failure(_args):
            raise RuntimeError(
                "GitHub API HTTP 500: Internal Server Error"
            )

        with self.assertRaisesRegex(RuntimeError, "500"):
            resolve_merged_pr_for_commit_rest(
                failure, REPO, SHA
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
            if args[-1].endswith("pulls/2915"):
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
                missing, REPO, number
            ),
            lambda _meta: True,
        )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("PR #2915 not found", unverified[0]["reason"])
        self.assertIn(
            "Issue number, not a Pull Request",
            unverified[0]["reason"],
        )

    def test_malformed_check_run_pages_fail_closed(self):
        responses = api_responses()
        responses["check-runs?per_page=100"] = [
            [{"name": "wrong-page-shape"}]
        ]
        runner = response_runner(responses)

        with self.assertRaisesRegex(RuntimeError, "expected JSON object"):
            fetch_pr_metadata_rest(runner, REPO, MERGED_PR)

    def test_github_client_uses_rest_without_gh_pr_view(self):
        client = rt.GitHubCLI.__new__(rt.GitHubCLI)
        client.repo = REPO
        calls = []
        client._run_with_transient_retry = response_runner(
            api_responses(), calls
        )

        result = client.get_pr_metadata(MERGED_PR)

        self.assertEqual(result["number"], MERGED_PR)
        self.assertEqual(result["mergeCommit"]["oid"], SHA)
        self.assertTrue(calls)
        self.assertTrue(
            all(call[:2] == ["gh", "api"] for call in calls)
        )
        self.assertFalse(any(
            len(call) > 1 and call[0:2] == ["gh", "pr"]
            for call in calls
        ))

    def test_legacy_commit_statuses_merged_into_status_check_rollup(self):
        responses = api_responses()
        responses["/status"] = {
            "total_count": 2,
            "statuses": [
                {"context": "legacy-ci/unit", "state": "success"},
                {"context": "legacy-ci/security", "state": "pending"},
            ],
        }

        result = fetch_pr_metadata_rest(
            response_runner(responses), REPO, MERGED_PR
        )

        self.assertEqual(len(result["statusCheckRollup"]), 4)
        self.assertEqual(
            result["statusCheckRollup"][-2:],
            [
                {"context": "legacy-ci/unit", "state": "success"},
                {"context": "legacy-ci/security", "state": "pending"},
            ],
        )


class CommitToPullRequestResolutionTests(unittest.TestCase):

    def test_pr_base_branch_mismatch_is_rejected(self):
        def runner(_args):
            return json.dumps([[
                associated_pr(base_ref="main")
            ]])

        result = resolve_merged_pr_for_commit_rest(
            runner,
            REPO,
            SHA,
            integration_branch=INTEGRATION_BRANCH,
        )
        self.assertIsNone(result)

    def test_pr_state_must_be_closed_even_when_merged_at_is_present(self):
        def runner(_args):
            return json.dumps([[
                associated_pr(state="open")
            ]])

        result = resolve_merged_pr_for_commit_rest(
            runner,
            REPO,
            SHA,
            integration_branch=INTEGRATION_BRANCH,
        )
        self.assertIsNone(result)

    def test_malformed_associated_pr_fields_raise_runtime_error(self):
        malformed_records = [
            associated_pr(merged_at=123),
            associated_pr(number=True),
            associated_pr(merge_sha="bad"),
        ]

        for malformed in malformed_records:
            with self.subTest(record=malformed):
                def runner(_args, item=malformed):
                    return json.dumps([[item]])

                with self.assertRaises(RuntimeError):
                    resolve_merged_pr_for_commit_rest(
                        runner, REPO, SHA
                    )

    def test_invalid_non_none_resolver_values_fail_closed(self):
        invalid_values = (True, False, -1, "2949")
        commits = [{
            "sha": SHA,
            "subject": "legacy subject reference (#2915)",
        }]

        for invalid in invalid_values:
            with self.subTest(resolver_return=invalid):
                fetched = []

                verified, unverified = audit_integrated_commits(
                    commits,
                    lambda number: fetched.append(number),
                    lambda _meta: True,
                    resolve_commit_pr=lambda _sha: invalid,
                )

                self.assertEqual(verified, [])
                self.assertEqual(len(unverified), 1)
                self.assertEqual(fetched, [])
                self.assertEqual(
                    unverified[0]["reason"],
                    "commit PR resolver returned invalid PR number: "
                    f"{invalid!r}",
                )

    def test_resolver_none_without_repo_dir_and_malformed_sha_fail_closed(self):
        commits = [{
            "sha": SHA,
            "subject": "legacy subject reference (#2915)",
        }]
        fetched = []

        verified, unverified = audit_integrated_commits(
            commits,
            lambda number: fetched.append(number),
            lambda _meta: True,
            resolve_commit_pr=lambda _sha: None,
        )

        self.assertEqual(verified, [])
        self.assertEqual(fetched, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("no resolvable merged PR", unverified[0]["reason"])

        malformed_commits = [{
            "sha": "not-a-sha",
            "subject": "legacy subject reference (#2915)",
        }]
        fetched.clear()

        verified, unverified = audit_integrated_commits(
            malformed_commits,
            lambda number: fetched.append(number),
            lambda _meta: True,
            resolve_commit_pr=lambda _sha: MERGED_PR,
        )

        self.assertEqual(verified, [])
        self.assertEqual(fetched, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("invalid", unverified[0]["reason"])

    def test_uppercase_lowercase_sha_equivalence_skips_replay(self):
        upper_sha = SHA.upper()
        commits = [{
            "sha": upper_sha,
            "subject": "case-insensitive SHA identity (#55)",
        }]
        meta = {
            "number": 55,
            "state": "MERGED",
            "mergeCommit": {"oid": SHA.lower()},
        }

        verified, unverified = audit_integrated_commits(
            commits,
            lambda _number: meta,
            lambda _meta: (True, "evidence verified"),
        )

        self.assertEqual(unverified, [])
        self.assertEqual(len(verified), 1)
        self.assertNotIn("verified_via", verified[0])

    def test_invalid_head_sha_fails_before_check_runs_request(self):
        for bad_sha in ("not-a-sha", "a/b"):
            with self.subTest(head_sha=bad_sha):
                pr = valid_pr()
                pr["head"]["sha"] = bad_sha
                calls = []
                runner = response_runner(api_responses(pr), calls)

                with self.assertRaisesRegex(
                    RuntimeError,
                    "PR head.sha must be 40 hexadecimal characters",
                ):
                    fetch_pr_metadata_rest(runner, REPO, MERGED_PR)

                self.assertFalse(any(
                    "/check-runs" in call[-1] or call[-1].endswith("/status")
                    for call in calls
                ))

    def test_invalid_repository_names_raise_value_error(self):
        invalid_repos = (
            "owner//repo",
            "owner/repo/extra",
            "owner/../repo",
        )

        for repo in invalid_repos:
            with self.subTest(repo=repo):
                def unexpected(_args):
                    raise AssertionError("API must not be called")

                with self.assertRaises(ValueError):
                    fetch_pr_metadata_rest(
                        unexpected, repo, MERGED_PR
                    )

                with self.assertRaises(ValueError):
                    resolve_merged_pr_for_commit_rest(
                        unexpected, repo, SHA
                    )

    def test_http_500_not_found_message_is_not_pr_not_found(self):
        def failure(_args):
            raise RuntimeError(
                'GitHub API HTTP 500: not found; {"status": 500}'
            )

        with self.assertRaises(RuntimeError) as caught:
            fetch_pr_metadata_rest(failure, REPO, MERGED_PR)

        self.assertNotIsInstance(
            caught.exception, PullRequestNotFoundError
        )

    def test_empty_check_runs_normalize_to_empty_rollup(self):
        responses = api_responses()
        responses["check-runs?per_page=100"] = [{
            "total_count": 0,
            "check_runs": [],
        }]

        result = fetch_pr_metadata_rest(
            response_runner(responses),
            REPO,
            MERGED_PR,
        )
        self.assertEqual(result["statusCheckRollup"], [])

    def test_invalid_state_and_merged_at_timestamp_raise_runtime_error(self):
        for updates in (
            {"state": "merged"},
            {"merged_at": ""},
            {"merged_at": "not-a-timestamp"},
            {"merged_at": "2026-12-07T12:00:00+05:00"},
        ):
            item = associated_pr(**updates)
            with self.subTest(updates=updates):
                def runner(_args, rec=item):
                    return json.dumps([[rec]])

                with self.assertRaises(RuntimeError):
                    resolve_merged_pr_for_commit_rest(
                        runner,
                        REPO,
                        SHA,
                        integration_branch=INTEGRATION_BRANCH,
                    )

        for valid_ts in ("2026-12-07T12:00:00Z", "2026-12-07T12:00:00+00:00"):
            item = associated_pr(merged_at=valid_ts)
            with self.subTest(valid_timestamp=valid_ts):
                def ok_runner(_args, rec=item):
                    return json.dumps([[rec]])

                self.assertEqual(
                    resolve_merged_pr_for_commit_rest(
                        ok_runner,
                        REPO,
                        SHA,
                        integration_branch=INTEGRATION_BRANCH,
                    ),
                    MERGED_PR,
                )

    def test_empty_integration_branch_and_non_string_base_ref_fail_closed(self):
        commits = [{"sha": SHA, "subject": "change (#2949)"}]
        for bad_branch in ("", "   "):
            with self.subTest(integration_branch=bad_branch):
                with self.assertRaises(ValueError):
                    audit_integrated_commits(
                        commits,
                        lambda _number: valid_pr(),
                        lambda _meta: True,
                        integration_branch=bad_branch,
                    )

        for bad_base in (None, "", 123):
            with self.subTest(base_ref=bad_base):
                meta = {
                    "number": MERGED_PR,
                    "state": "MERGED",
                    "baseRefName": bad_base,
                    "mergeCommit": {"oid": SHA},
                }
                verified, unverified = audit_integrated_commits(
                    commits,
                    lambda _number: meta,
                    lambda _meta: True,
                    integration_branch=INTEGRATION_BRANCH,
                )
                self.assertEqual(verified, [])
                self.assertEqual(len(unverified), 1)
                self.assertIn("baseRefName", unverified[0]["reason"])

    def test_non_string_commit_sha_fails_closed(self):
        commits = [{"sha": int("1" * 40), "subject": "bad sha (#2949)"}]
        resolver_calls = []

        def resolver(sha):
            resolver_calls.append(sha)
            return MERGED_PR

        verified, unverified = audit_integrated_commits(
            commits,
            lambda _number: valid_pr(),
            lambda _meta: True,
            resolve_commit_pr=resolver,
        )

        self.assertEqual(verified, [])
        self.assertEqual(resolver_calls, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("integrated commit SHA is missing or invalid", unverified[0]["reason"])

    def test_replay_fallback_rejects_wrong_base_branch(self):
        replay_module = types.ModuleType("release_train_integration_evidence")
        replay_module.verify_replay_patch_id = lambda *args, **kwargs: (
            True,
            "verified replay patch identity",
        )
        commit_sha = "b" * 40
        commits = [{"sha": commit_sha, "subject": "replayed wrong base (#123)"}]
        meta = {
            "number": 123,
            "state": "MERGED",
            "baseRefName": "main",
            "mergeCommit": {"oid": "c" * 40},
        }

        with mock.patch.dict(
            sys.modules,
            {"release_train_integration_evidence": replay_module},
        ):
            verified, unverified = audit_integrated_commits(
                commits,
                lambda _number: meta,
                lambda _meta: (True, "evidence verified"),
                repo_dir="/tmp/replay-test",
                fetch_commit=lambda _sha: None,
                resolve_commit_pr=lambda _sha: None,
                integration_branch=INTEGRATION_BRANCH,
            )

        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("baseRefName", unverified[0]["reason"])


if __name__ == "__main__":
    unittest.main()
