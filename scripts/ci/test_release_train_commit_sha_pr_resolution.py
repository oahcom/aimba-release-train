#!/usr/bin/env python3
"""Unit tests for authoritative commit-SHA -> PR resolution (Blocker A1)."""
from __future__ import annotations

import json
import ast
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
from scripts.ci.gh_transient_retry import (
    clear_commit_pr_cache,
    get_commit_pr_cache_stats,
    resolve_pr_number_by_commit_sha,
)
from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import audit_integrated_commits

SHA_2949 = "986d6d968bfeb906821df1a9f1eb4bed66b15c9b"
SHA_OTHER = "52dd4e8b09740348825ac8e340dbf07493340f06"
REPO = "oahcom/AiMemoryBrainArchitecture"


class TestResolvePrNumberByCommitSha(unittest.TestCase):
    def setUp(self) -> None:
        clear_commit_pr_cache()

    def tearDown(self) -> None:
        clear_commit_pr_cache()

    def test_resolves_unique_merged_pr_among_open_prs_with_slurp_pages(self) -> None:
        calls: list[list[str]] = []
        open_prs = [
            {
                "number": 2850 + idx,
                "state": "open",
                "merged_at": None,
                "merge_commit_sha": f"{idx:040x}",
            }
            for idx in range(1, 18)
        ]
        merged_target = {
            "number": 2949,
            "state": "closed",
            "merged_at": "2026-12-07T07:53:21Z",
            "merge_commit_sha": SHA_2949.upper(),
        }

        def fake_run(cmd: list[str]) -> str:
            calls.append(list(cmd))
            return json.dumps([open_prs, [merged_target]])

        resolved = resolve_pr_number_by_commit_sha(REPO, SHA_2949, fake_run)
        self.assertEqual(resolved, 2949)
        self.assertEqual(
            calls,
            [[
                "gh", "api", "--paginate", "--slurp",
                f"repos/{REPO}/commits/{SHA_2949}/pulls?per_page=100",
            ]],
        )

    def test_deduplicates_identical_pr_number_across_pages(self) -> None:
        pr = {
            "number": 2949,
            "merged_at": "2026-12-07T07:53:21Z",
            "merge_commit_sha": SHA_2949,
        }
        resolved = resolve_pr_number_by_commit_sha(
            REPO, SHA_2949, lambda _cmd: json.dumps([[pr], [pr]]),
        )
        self.assertEqual(resolved, 2949)

    def test_accepts_flat_single_page_list(self) -> None:
        pr = {
            "number": 2950,
            "merged_at": "2026-12-07T08:00:00Z",
            "merge_commit_sha": SHA_OTHER,
        }
        resolved = resolve_pr_number_by_commit_sha(
            REPO, SHA_OTHER, lambda _cmd: json.dumps([pr]),
        )
        self.assertEqual(resolved, 2950)

    def test_returns_none_when_no_merged_pr_matches_commit_sha(self) -> None:
        payload = [[
            {"number": 2851, "merged_at": None, "merge_commit_sha": SHA_2949},
        ]]
        self.assertIsNone(
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd: json.dumps(payload))
        )
        clear_commit_pr_cache()
        mismatch = [[{"number": 2948, "merged_at": "2026-12-07T07:00:00Z", "merge_commit_sha": SHA_OTHER}]]
        with self.assertRaisesRegex(ValueError, "mismatched merge_commit_sha"):
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd: json.dumps(mismatch))
        clear_commit_pr_cache()
        self.assertIsNone(
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd: "[]")
        )
        clear_commit_pr_cache()
        self.assertIsNone(
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd: "[[]]")
        )

    def test_multiple_distinct_merged_prs_fail_closed(self) -> None:
        payload = [[
            {"number": 2949, "merged_at": "2026-12-07T07:53:21Z", "merge_commit_sha": SHA_2949},
            {"number": 2951, "merged_at": "2026-12-07T07:54:00Z", "merge_commit_sha": SHA_2949},
        ]]
        with self.assertRaisesRegex(ValueError, "Ambiguous merged PRs.*\\[2949, 2951\\]"):
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd: json.dumps(payload))

    def test_invalid_inputs_and_malformed_payloads_fail_closed(self) -> None:
        run_mock = mock.Mock()
        with self.assertRaisesRegex(ValueError, "Invalid commit SHA"):
            resolve_pr_number_by_commit_sha(REPO, "986d6d968bfe", run_mock)
        for bad_repo in (
            "",
            "invalid-repo",
            "owner/",
            "/repo",
            "a/b/c",
            "owner/repo?foo=bar",
            "owner/repo#frag",
            "owner/repo with space",
            "../evil",
        ):
            with self.subTest(bad_repo=bad_repo):
                with self.assertRaisesRegex(ValueError, "Invalid repository"):
                    resolve_pr_number_by_commit_sha(bad_repo, SHA_2949, run_mock)
        run_mock.assert_not_called()
        self.assertIsNone(
            resolve_pr_number_by_commit_sha(
                "oahcom/aimba-release_train.v2", SHA_2949, lambda _cmd: "[[]]",
            )
        )

        bad_payloads = [
            "not-json",
            json.dumps({"message": "unexpected object"}),
            json.dumps([["not-a-dict"]]),
            json.dumps([{"number": 1}, ["mixed"]]),
            json.dumps([{"number": True, "merged_at": "2026-12-07T07:53:21Z", "merge_commit_sha": SHA_2949}]),
            json.dumps([{"number": 0, "merged_at": "2026-12-07T07:53:21Z", "merge_commit_sha": SHA_2949}]),
        ]
        for raw in bad_payloads:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    resolve_pr_number_by_commit_sha(REPO, SHA_2949, lambda _cmd, r=raw: r)

    def test_transient_api_errors_retry_and_recover(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        def flaky_run(_cmd: list[str]) -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("HTTP 502: Bad Gateway")
            if attempts == 2:
                raise RuntimeError("HTTP 429: Too Many Requests")
            return json.dumps([[{
                "number": 2949,
                "merged_at": "2026-12-07T07:53:21Z",
                "merge_commit_sha": SHA_2949,
            }]])

        resolved = resolve_pr_number_by_commit_sha(
            REPO,
            SHA_2949,
            flaky_run,
            attempts=3,
            backoff_seconds=0.5,
            jitter_ratio=0.0,
            sleep_fn=sleeps.append,
        )
        self.assertEqual(resolved, 2949)
        self.assertEqual(attempts, 3)
        self.assertEqual(sleeps, [0.5, 30.0])

    def test_non_transient_api_error_fails_immediately_without_retry(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def forbidden_run(_cmd: list[str]) -> str:
            nonlocal calls
            calls += 1
            raise RuntimeError("HTTP 403: Forbidden")

        with self.assertRaisesRegex(RuntimeError, "HTTP 403"):
            resolve_pr_number_by_commit_sha(
                REPO, SHA_2949, forbidden_run, attempts=3, sleep_fn=sleeps.append,
            )
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])

    def test_cache_hits_on_int_and_case_insensitive_sha_and_clear_isolates(self) -> None:
        calls = 0

        def fake_run(_cmd: list[str]) -> str:
            nonlocal calls
            calls += 1
            return json.dumps([[{
                "number": 2949,
                "merged_at": "2026-12-07T07:53:21Z",
                "merge_commit_sha": SHA_2949,
            }]])

        self.assertEqual(resolve_pr_number_by_commit_sha(REPO, SHA_2949, fake_run), 2949)
        self.assertEqual(resolve_pr_number_by_commit_sha(REPO, SHA_2949.upper(), fake_run), 2949)
        self.assertEqual(calls, 1)
        self.assertEqual(get_commit_pr_cache_stats(), {"hits": 1, "misses": 1, "size": 1})

        clear_commit_pr_cache()
        self.assertEqual(get_commit_pr_cache_stats(), {"hits": 0, "misses": 0, "size": 0})
        self.assertEqual(resolve_pr_number_by_commit_sha(REPO, SHA_2949, fake_run), 2949)
        self.assertEqual(calls, 2)

    def test_cache_hits_on_valid_none_and_never_caches_errors(self) -> None:
        none_calls = 0

        def empty_run(_cmd: list[str]) -> str:
            nonlocal none_calls
            none_calls += 1
            return "[[]]"

        self.assertIsNone(resolve_pr_number_by_commit_sha(REPO, SHA_OTHER, empty_run))
        self.assertIsNone(resolve_pr_number_by_commit_sha(REPO, SHA_OTHER, empty_run))
        self.assertEqual(none_calls, 1)

        err_calls = 0

        def flaky_then_ok(_cmd: list[str]) -> str:
            nonlocal err_calls
            err_calls += 1
            if err_calls == 1:
                raise RuntimeError("HTTP 403: API rate limit exceeded")
            return json.dumps([[{
                "number": 2949,
                "merged_at": "2026-12-07T07:53:21Z",
                "merge_commit_sha": SHA_2949,
            }]])

        with self.assertRaises(RuntimeError):
            resolve_pr_number_by_commit_sha(REPO, SHA_2949, flaky_then_ok, sleep_fn=lambda _s: None)
        self.assertEqual(resolve_pr_number_by_commit_sha(REPO, SHA_2949, flaky_then_ok), 2949)
        self.assertEqual(err_calls, 2)


class TestAuditIntegratedCommitsWithShaResolver(unittest.TestCase):
    def test_squash_title_with_issue_suffix_resolves_authoritative_pr_2949(self) -> None:
        commit = {
            "sha": SHA_2949,
            "subject": "docs(security): close Bug-09 trust-chain contract (#2915)",
        }
        fetched: list[int] = []

        def fetch_pr_meta(pr_number: int) -> dict[str, object]:
            fetched.append(pr_number)
            if pr_number == 2915:
                return None
            return {
                "number": pr_number,
                "state": "MERGED",
                "mergedAt": "2026-12-07T08:00:00Z",
                "baseRefName": "release/2026-12-07",
                "mergeCommit": {"oid": SHA_2949},
                "labels": [],
            }

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_pr_meta,
            lambda _meta: (True, "ok"),
            resolve_pr_number=lambda sha: 2949 if sha == SHA_2949 else None,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(fetched, [2915, 2949])
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["pr_number"], 2949)
        self.assertEqual(unverified, [])

    def test_normal_squash_title_with_matching_pr_passes(self) -> None:
        commit = {
            "sha": SHA_OTHER,
            "subject": "fix(ci): harden transient retry (#2950)",
        }
        verified, unverified = audit_integrated_commits(
            [commit],
            lambda pr: {"number": pr, "state": "MERGED", "mergedAt": "2026-12-07T08:00:00Z",
                        "baseRefName": "release/2026-12-07", "mergeCommit": {"oid": SHA_OTHER}, "labels": []},
            lambda _meta: (True, "ok"),
            resolve_pr_number=lambda sha: 2950 if sha == SHA_OTHER else None,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["pr_number"], 2950)
        self.assertEqual(unverified, [])

    def test_evidence_failure_still_fail_closed_even_when_sha_resolved(self) -> None:
        commit = {
            "sha": SHA_2949,
            "subject": "docs(security): close Bug-09 trust-chain contract (#2915)",
        }
        verified, unverified = audit_integrated_commits(
            [commit],
            lambda pr: None if pr == 2915 else {
                "number": pr, "state": "MERGED", "mergedAt": "2026-12-07T08:00:00Z",
                "baseRefName": "release/2026-12-07", "mergeCommit": {"oid": SHA_2949}, "labels": [],
            },
            lambda _meta: (False, "missing 2/2 review evidence"),
            resolve_pr_number=lambda _sha: 2949,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertEqual(unverified[0]["pr_number"], 2949)
        self.assertIn("missing 2/2 review evidence", unverified[0]["reason"])

    def test_ambiguous_multi_pr_error_fail_closed_without_subject_fallback(self) -> None:
        commit = {
            "sha": SHA_2949,
            "subject": "fix: normal title (#2949)",
        }
        fetch_mock = mock.Mock()
        verify_mock = mock.Mock()

        def raise_ambiguous(_sha: str) -> int:
            raise ValueError("Ambiguous merged PRs for commit")

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_mock,
            verify_mock,
            repo_dir="/tmp/repo",
            resolve_pr_number=raise_ambiguous,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIsNone(unverified[0]["pr_number"])
        self.assertIn("Ambiguous merged PRs", unverified[0]["reason"])
        fetch_mock.assert_called_once_with(2949)
        verify_mock.assert_not_called()

    def test_zero_associated_pr_without_repo_dir_fail_closed(self) -> None:
        commit = {
            "sha": SHA_2949,
            "subject": "fix: rogue direct commit (#2949)",
        }
        fetch_mock = mock.Mock()
        verify_mock = mock.Mock()

        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_mock,
            verify_mock,
            resolve_pr_number=lambda _sha: None,
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIsNone(unverified[0]["pr_number"])
        self.assertIn("no merged PR associated with commit SHA", unverified[0]["reason"])
        fetch_mock.assert_called_once_with(2949)
        verify_mock.assert_not_called()

    def test_zero_associated_pr_never_uses_replay_to_relax_exact_sha(self) -> None:
        commit = {
            "sha": SHA_OTHER,
            "subject": "fix: replayed commit (#2949)",
        }
        fetch_mock = mock.Mock(return_value={
            "number": 2949, "state": "MERGED", "mergedAt": "2026-12-07T08:00:00Z",
            "baseRefName": "release/2026-12-07", "mergeCommit": {"oid": SHA_2949}, "labels": [],
        })
        verify_mock = mock.Mock(return_value=(True, "ok"))
        with mock.patch(
            "release_train_evidence.verify_replay_patch_id",
            return_value=(True, "verified_via=replay_patch_id"),
        ) as replay_ok_mock:
            verified, unverified = audit_integrated_commits(
                [commit], fetch_mock, verify_mock,
                repo_dir="/tmp/repo", resolve_pr_number=lambda _sha: 2949,
                integration_branch="release/2026-12-07",
            )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("does not match", unverified[0]["reason"])
        verify_mock.assert_not_called()
        replay_ok_mock.assert_not_called()

    def test_invalid_resolved_pr_number_fail_closed(self) -> None:
        commit = {"sha": SHA_2949, "subject": "fix: something (#2949)"}
        fetch_mock = mock.Mock()
        verified, unverified = audit_integrated_commits(
            [commit],
            fetch_mock,
            lambda _meta: (True, "ok"),
            resolve_pr_number=lambda _sha: True,  # type: ignore[return-value]
            integration_branch="release/2026-12-07",
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertIn("invalid resolved PR number", unverified[0]["reason"])
        fetch_mock.assert_called_once_with(2949)


class TestReleaseTrainAuditSignatureAdapter(unittest.TestCase):
    def _candidates(self) -> dict[str, object]:
        return {
            "repo_dir": "/tmp/repo",
            "fetch_commit": lambda _sha: None,
            "resolve_pr_number": lambda _sha: 2949,
            "integration_branch": "release/2026-12-07",
        }

    def test_legacy_three_arg_callable_drops_optional_kwargs(self) -> None:
        seen: list[tuple[object, object, object]] = []

        def legacy_audit(commits: object, fetch_meta: object, verify_fn: object) -> tuple[list[object], list[object]]:
            seen.append((commits, fetch_meta, verify_fn))
            return ([{"pr_number": 2949}], [])

        commits = [{"sha": SHA_2949, "subject": "fix (#2949)"}]
        fetch_meta = lambda _pr: {}
        verify_fn = lambda _meta: (True, "ok")
        result = rt._invoke_audit_integrated_commits(
            legacy_audit, commits, fetch_meta, verify_fn, self._candidates(),
        )
        self.assertEqual(result, ([{"pr_number": 2949}], []))
        self.assertEqual(seen, [(commits, fetch_meta, verify_fn)])

    def test_mock_with_callable_side_effect_adapts_to_side_effect_signature(self) -> None:
        legacy_calls: list[int] = []

        def legacy_side_effect(commits: list[dict[str, str]], _meta: object, _ver: object) -> tuple[list[object], list[object]]:
            legacy_calls.append(len(commits))
            return ([], [])

        legacy_mock = mock.Mock(side_effect=legacy_side_effect)
        commits = [{"sha": SHA_2949, "subject": "fix (#2949)"}]
        rt._invoke_audit_integrated_commits(
            legacy_mock, commits, lambda _pr: {}, lambda _meta: (True, "ok"), self._candidates(),
        )
        self.assertEqual(legacy_calls, [1])
        legacy_mock.assert_called_once()
        self.assertEqual(legacy_mock.call_args.kwargs, {})

        received_kwargs: dict[str, object] = {}

        def partial_side_effect(
            _commits: object, _meta: object, _ver: object, *, repo_dir: str, resolve_pr_number: object,
        ) -> tuple[list[object], list[object]]:
            received_kwargs["repo_dir"] = repo_dir
            received_kwargs["resolve_pr_number"] = resolve_pr_number
            return ([], [])

        partial_mock = mock.Mock(side_effect=partial_side_effect)
        candidates = self._candidates()
        rt._invoke_audit_integrated_commits(
            partial_mock, commits, lambda _pr: {}, lambda _meta: (True, "ok"), candidates,
        )
        self.assertEqual(set(received_kwargs.keys()), {"repo_dir", "resolve_pr_number"})
        self.assertEqual(received_kwargs["repo_dir"], "/tmp/repo")

    def test_unintrospectable_callable_falls_back_to_full_candidates(self) -> None:
        candidates = self._candidates()
        for sig_exc in (ValueError("no signature found"), TypeError("cannot introspect")):
            with self.subTest(exc_type=type(sig_exc).__name__):
                received: dict[str, object] = {}

                def audit_fn(_commits: object, _meta: object, _ver: object, **kwargs: object) -> tuple[list[object], list[object]]:
                    received.update(kwargs)
                    return ([], [])

                with mock.patch.object(rt.inspect, "signature", side_effect=sig_exc):
                    rt._invoke_audit_integrated_commits(
                        audit_fn, [], lambda _pr: {}, lambda _meta: (True, "ok"), candidates,
                    )
                self.assertEqual(received, candidates)

    def test_runtime_type_error_is_never_swallowed(self) -> None:
        candidates = self._candidates()

        def broken_audit(_commits: object, _meta: object, _ver: object, **_kwargs: object) -> tuple[list[object], list[object]]:
            raise TypeError("internal business TypeError must propagate")

        with self.assertRaisesRegex(TypeError, "internal business TypeError must propagate"):
            rt._invoke_audit_integrated_commits(
                broken_audit, [], lambda _pr: {}, lambda _meta: (True, "ok"), candidates,
            )

        with mock.patch.object(rt.inspect, "signature", side_effect=ValueError("unintrospectable")):
            with self.assertRaisesRegex(TypeError, "internal business TypeError must propagate"):
                rt._invoke_audit_integrated_commits(
                    broken_audit, [], lambda _pr: {}, lambda _meta: (True, "ok"), candidates,
                )

    def test_cache_normalizes_repo_case_and_sha_case(self) -> None:
        clear_commit_pr_cache()
        calls = 0
        pr = {"number": 2949, "merged_at": "2026-12-07T07:53:21Z", "merge_commit_sha": SHA_2949}

        def fake_run(_cmd: list[str]) -> str:
            nonlocal calls
            calls += 1
            return json.dumps([[pr]])

        first = resolve_pr_number_by_commit_sha("OahCom/AiMemoryBrainArchitecture", SHA_2949, fake_run)
        second = resolve_pr_number_by_commit_sha("oahcom/aimemorybrainarchitecture", SHA_2949.upper(), fake_run)
        self.assertEqual(first, 2949)
        self.assertEqual(second, 2949)
        self.assertEqual(calls, 1)
        self.assertEqual(get_commit_pr_cache_stats(), {"hits": 1, "misses": 1, "size": 1})

    def test_resolve_pr_number_uses_rate_limit_query_fn_and_release_train_wires_it(self) -> None:
        clear_commit_pr_cache()
        sleeps: list[float] = []
        calls = 0
        pr = {"number": 2949, "merged_at": "2026-12-07T07:53:21Z", "merge_commit_sha": SHA_2949}

        def fake_run(_cmd: list[str]) -> str:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("HTTP 403: API rate limit already exceeded")
            return json.dumps([[pr]])

        resolved = resolve_pr_number_by_commit_sha(
            REPO,
            SHA_2949,
            fake_run,
            attempts=2,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 1000.0,
            max_rate_limit_wait_seconds=60.0,
            rate_limit_query_fn=lambda: {
                "resources": {
                    "core": {"limit": 5000, "remaining": 0, "reset": 1020},
                    "graphql": {"limit": 5000, "remaining": 4000, "reset": 2000},
                }
            },
        )
        self.assertEqual(resolved, 2949)
        self.assertEqual(calls, 2)
        self.assertEqual(sleeps, [22.0])

        tree = ast.parse(Path(rt.__file__).read_text(encoding="utf-8"))
        resolve_calls = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "resolve_pr_number_by_commit_sha"
        ]
        self.assertGreaterEqual(len(resolve_calls), 1)
        self.assertTrue(
            all(any(kw.arg == "rate_limit_query_fn" for kw in call.keywords) for call in resolve_calls),
            "release_train.py must pass rate_limit_query_fn to resolve_pr_number_by_commit_sha",
        )


if __name__ == "__main__":
    unittest.main()
