"""Regression tests for GraphQL-confirmed non-PR Issue prefetch exclusion (G73 / #4464)."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import _release_train_pr_meta_cache as cache_mod
from _release_train_github_helpers import batch_fetch_tail_pr_light_meta
from _release_train_issue_bundle import build_tail_pr_resolver, find_tail_same_issue_shas
from release_train_common import IntegrationLookupCache


def _make_merged_pr_node(pr_num: int, *, sha: str = "a" * 40) -> Dict[str, Any]:
    return {
        "__typename": "PullRequest",
        "number": pr_num,
        "updatedAt": "2026-12-28T04:42:55Z",
        "state": "MERGED",
        "mergedAt": "2026-12-28T04:42:55Z",
        "headRefOid": sha,
        "baseRefName": "release/2026-12-29",
        "isDraft": False,
        "mergeCommit": {"oid": sha},
        "labels": {"pageInfo": {"hasNextPage": False}, "nodes": [{"name": "ready-for-release"}]},
        "comments": {"totalCount": 0, "pageInfo": {"hasNextPage": False}, "nodes": []},
        "closingIssuesReferences": {"pageInfo": {"hasNextPage": False}, "nodes": []},
        "commits": {
            "nodes": [{
                "commit": {
                    "statusCheckRollup": {
                        "state": "SUCCESS",
                        "contexts": {"totalCount": 0, "pageInfo": {"hasNextPage": False}, "nodes": []},
                    }
                }
            }]
        },
    }


def _make_pr_view_payload(pr_num: int, *, sha: str = "a" * 40) -> Dict[str, Any]:
    return {
        "number": pr_num,
        "title": f"feat: PR #{pr_num}",
        "body": "",
        "state": "MERGED",
        "updatedAt": "2026-12-28T04:42:55Z",
        "mergedAt": "2026-12-28T04:42:55Z",
        "headRefOid": sha,
        "baseRefName": "release/2026-12-29",
        "isDraft": False,
        "mergeCommit": {"oid": sha},
        "labels": [{"name": "ready-for-release"}],
        "comments": [],
        "closingIssuesReferences": [],
        "statusCheckRollup": [],
    }


def _init_git_repo(repo_dir: Path, subjects: Sequence[str]) -> List[str]:
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(repo_dir), check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=str(repo_dir), check=True)
    shas: List[str] = []
    for idx, subj in enumerate(subjects):
        (repo_dir / f"f{idx}.txt").write_text(f"{subj}\n", encoding="utf-8")
        subprocess.run(["git", "add", f"f{idx}.txt"], cwd=str(repo_dir), check=True)
        subprocess.run(["git", "commit", "-q", "-m", subj], cwd=str(repo_dir), check=True)
        shas.append(
            subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()
        )
    return shas


class _FakePhase0GH:
    def __init__(self, payloads: Dict[int, Dict[str, Any]]) -> None:
        self._payloads = payloads
        self.pr_view_calls: List[int] = []

    def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
        self.pr_view_calls.append(pr_num)
        if pr_num not in self._payloads:
            raise RuntimeError(f"Could not resolve to a PullRequest with the number of {pr_num}")
        return dict(self._payloads[pr_num])


class NonPrIssuePrefetchTest(unittest.TestCase):
    def test_phase0_prefetch_excludes_confirmed_issue_from_misses_and_skips_pr_view(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo(git_dir, ["feat: real pr (#4501)", "fix: commit referencing issue (#4464)"])
            lock_file = root / "release-train.lock"

            def fake_gql(args: Sequence[str], _timeout: int) -> Tuple[int, str]:
                q = args[-1]
                repo_data: Dict[str, Any] = {}
                if "number: 4501" in q:
                    repo_data["p0"] = _make_merged_pr_node(4501, sha=shas[0])
                if "number: 4464" in q:
                    repo_data["p1"] = {"__typename": "Issue"}
                return 0, json.dumps({"data": {"repository": repo_data}})

            gh = _FakePhase0GH({4501: _make_pr_view_payload(4501, sha=shas[0])})
            lc = IntegrationLookupCache()
            st = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), lc, lock_file=lock_file, env={}, run_graphql_cmd=fake_gql,
            )
            self.assertEqual(st["total"], 2)
            self.assertEqual(st["stamped"], 1)
            self.assertEqual(st["non_prs"], 1)
            self.assertEqual(st["cache_misses"], 1)
            self.assertEqual(st["prefetched"], 1)
            self.assertEqual(gh.pr_view_calls, [4501])
            self.assertNotIn(4464, gh.pr_view_calls)
            self.assertIn(4464, lc._tail_light_meta)
            self.assertIsNone(lc._tail_light_meta[4464])

            # Second Phase 0 call with same lookup_cache skips already-confirmed Issue without GraphQL/pr-view.
            gql_called_again: List[int] = []
            st2 = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), lc, lock_file=lock_file, env={},
                run_graphql_cmd=lambda _a, _t: (gql_called_again.append(1) or 0, "{}"),
            )
            self.assertEqual(st2["total"], 0)
            self.assertEqual(gql_called_again, [])
            self.assertEqual(gh.pr_view_calls, [4501])

    def test_phase0_transient_graphql_errors_and_null_nodes_stay_fail_closed(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo(git_dir, ["fix: transient (#4464)"])
            lock_file = root / "release-train.lock"

            cases: List[Tuple[str, Tuple[int, str]]] = [
                ("nonzero_rc", (1, json.dumps({"errors": [{"type": "INTERNAL", "message": "boom"}]}))),
                ("graphql_error", (0, json.dumps({"errors": [{"type": "SERVICE_UNAVAILABLE"}], "data": {"repository": {}}}))),
                ("invalid_json", (0, "not-json")),
                ("null_node", (0, json.dumps({"data": {"repository": {"p0": None}}}))),
                ("malformed_node_no_typename", (0, json.dumps({"data": {"repository": {"p0": {}}}}))),
                ("whitespace_typename", (0, json.dumps({"data": {"repository": {"p0": {"__typename": "   "}}}}))),
                ("unexpected_typename", (0, json.dumps({"data": {"repository": {"p0": {"__typename": "Discussion"}}}}))),
                ("open_pr_is_still_pr", (0, json.dumps({"data": {"repository": {"p0": {"__typename": "PullRequest", "number": 4464, "state": "OPEN"}}}}))),
            ]
            for label, (rc, stdout) in cases:
                with self.subTest(case=label):
                    gh = _FakePhase0GH({4464: _make_pr_view_payload(4464, sha=shas[0])})
                    lc = IntegrationLookupCache()
                    st = cache_mod.prefetch_pr_metadata_for_audit(
                        gh, repo, str(git_dir), shas, set(), lc, lock_file=lock_file, env={},
                        run_graphql_cmd=lambda _a, _t, _r=rc, _o=stdout: (_r, _o),
                    )
                    self.assertEqual(st["non_prs"], 0, label)
                    self.assertEqual(st["cache_misses"], 1, label)
                    self.assertEqual(gh.pr_view_calls, [4464], label)
                    self.assertNotIn(4464, lc._tail_light_meta, label)

    def test_tail_find_same_issue_shas_issue_suffix_4464_skips_pr_view_and_does_not_poison(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        sha_issue_bare = "1" * 40
        sha_issue_reals = "2" * 40
        sha_sibling = "3" * 40
        subjects = {
            sha_issue_bare: "chore: direct commit citing issue (#4464)",
            sha_issue_reals: "fix: real pr with issue suffix (#4464)",
            sha_sibling: "fix: sibling pr (#4502)",
        }

        def _fake_run_proc(args: Sequence[str], _timeout: int) -> Any:
            q = args[-1]
            repo_data: Dict[str, Any] = {}
            if "number: 4464" in q:
                repo_data["p0"] = {"__typename": "Issue"}
            if "number: 4502" in q:
                alias = "p1" if "number: 4464" in q else "p0"
                repo_data[alias] = {
                    "__typename": "PullRequest",
                    "number": 4502,
                    "title": "fix #99",
                    "body": "",
                    "state": "MERGED",
                    "mergedAt": "2026-12-28T00:00:00Z",
                    "createdAt": "2026-12-28T00:00:00Z",
                    "headRefOid": sha_sibling,
                    "mergeCommit": {"oid": sha_sibling},
                    "labels": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                    "closingIssuesReferences": {
                        "pageInfo": {"hasNextPage": False},
                        "nodes": [{"number": 99, "url": f"https://github.com/{repo}/issues/99", "repository": {"nameWithOwner": repo}}],
                    },
                }
            return SimpleNamespace(returncode=0, stdout=json.dumps({"data": {"repository": repo_data}}), stderr="")

        class _FakeTailGH:
            def batch_fetch_tail_pr_light_meta(self, nums: Sequence[int]) -> Dict[int, Optional[Dict[str, Any]]]:
                return batch_fetch_tail_pr_light_meta(repo, nums, run_proc=_fake_run_proc)

        for use_cache in (True, False):
            with self.subTest(use_cache=use_cache):
                meta_calls: List[int] = []
                sha_resolve_calls: List[str] = []

                def _get_pr_meta(pr_num: int) -> Dict[str, Any]:
                    meta_calls.append(pr_num)
                    if pr_num == 4464:
                        raise AssertionError("gh pr view must NOT be called for confirmed Issue #4464")
                    if pr_num == 4600:
                        return {
                            "number": 4600,
                            "title": "unrelated",
                            "body": "",
                            "labels": [],
                            "closingIssuesReferences": [],
                        }
                    raise RuntimeError(f"unexpected pr {pr_num}")

                def _resolve_by_sha(sha: str) -> Optional[int]:
                    sha_resolve_calls.append(sha)
                    return {sha_issue_bare: None, sha_issue_reals: 4600}.get(sha)

                resolver = build_tail_pr_resolver(
                    gh=_FakeTailGH(),
                    repo_dir=None,
                    get_subject=lambda s: subjects[s],
                    get_pr_meta=_get_pr_meta,
                    resolve_pr_num=_resolve_by_sha,
                    lookup_cache=IntegrationLookupCache() if use_cache else None,
                )
                seed = [{
                    "pr_number": 4500,
                    "pr_meta": {
                        "number": 4500,
                        "title": "seed",
                        "body": "",
                        "labels": [],
                        "closingIssuesReferences": [{"number": 99, "url": f"https://github.com/{repo}/issues/99", "repository": {"nameWithOwner": repo}}],
                    },
                }]
                hits, blocked = find_tail_same_issue_shas(
                    seed, [sha_issue_bare, sha_issue_reals, sha_sibling], resolver, _get_pr_meta, repo,
                )
                self.assertEqual(hits, [sha_sibling])
                self.assertEqual(blocked, set())
                self.assertNotIn(4464, meta_calls)
                self.assertEqual(meta_calls, [4600])
                self.assertEqual(sha_resolve_calls, [sha_issue_bare, sha_issue_reals])

    def test_tail_transient_graphql_error_does_not_cache_non_pr(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        sha_err = "4" * 40
        subjects = {sha_err: "fix: transient error (#4464)"}
        cache = IntegrationLookupCache()

        class _ErrTailGH:
            def batch_fetch_tail_pr_light_meta(self, nums: Sequence[int]) -> Dict[int, Optional[Dict[str, Any]]]:
                return batch_fetch_tail_pr_light_meta(
                    repo, nums,
                    run_proc=lambda _a, _t: SimpleNamespace(
                        returncode=1,
                        stdout=json.dumps({"errors": [{"type": "INTERNAL"}], "data": {"repository": {}}}),
                        stderr="",
                    ),
                )

        meta_calls: List[int] = []

        def _get_pr_meta(pr_num: int) -> Dict[str, Any]:
            meta_calls.append(pr_num)
            return {
                "number": pr_num,
                "title": "actually a PR",
                "body": "",
                "headRefOid": sha_err,
                "mergeCommit": {"oid": sha_err},
                "labels": [],
                "closingIssuesReferences": [{"number": 99, "url": f"https://github.com/{repo}/issues/99", "repository": {"nameWithOwner": repo}}],
            }

        resolver = build_tail_pr_resolver(
            gh=_ErrTailGH(),
            repo_dir=None,
            get_subject=lambda s: subjects[s],
            get_pr_meta=_get_pr_meta,
            resolve_pr_num=lambda _s: None,
            lookup_cache=cache,
        )
        seed = [{
            "pr_number": 4500,
            "pr_meta": {
                "number": 4500,
                "title": "seed",
                "body": "",
                "labels": [],
                "closingIssuesReferences": [{"number": 99, "url": f"https://github.com/{repo}/issues/99", "repository": {"nameWithOwner": repo}}],
            },
        }]
        hits, blocked = find_tail_same_issue_shas(seed, [sha_err], resolver, _get_pr_meta, repo)
        self.assertEqual(hits, [sha_err])
        self.assertEqual(blocked, set())
        self.assertIn(4464, meta_calls)
        self.assertNotIn(4464, cache._tail_light_meta)

    def test_tail_confirmed_non_pr_resolve_pr_num_raises_blocks_seed_issues_fail_closed(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        sha_fail = "5" * 40
        subjects = {sha_fail: "fix: commit referencing issue (#4464)"}

        class _IssueTailGH:
            def batch_fetch_tail_pr_light_meta(self, nums: Sequence[int]) -> Dict[int, Optional[Dict[str, Any]]]:
                return batch_fetch_tail_pr_light_meta(
                    repo, nums,
                    run_proc=lambda _a, _t: SimpleNamespace(
                        returncode=0,
                        stdout=json.dumps({"data": {"repository": {"p0": {"__typename": "Issue"}}}}),
                        stderr="",
                    ),
                )

        meta_calls: List[int] = []

        def _get_pr_meta(pr_num: int) -> Dict[str, Any]:
            meta_calls.append(pr_num)
            raise AssertionError(f"gh pr view must NOT be called for confirmed Issue #{pr_num}")

        def _raising_resolve_by_sha(_sha: str) -> Optional[int]:
            raise RuntimeError("transient commit-PR lookup failure")

        resolver = build_tail_pr_resolver(
            gh=_IssueTailGH(),
            repo_dir=None,
            get_subject=lambda s: subjects[s],
            get_pr_meta=_get_pr_meta,
            resolve_pr_num=_raising_resolve_by_sha,
            lookup_cache=IntegrationLookupCache(),
        )
        seed = [{
            "pr_number": 4500,
            "pr_meta": {
                "number": 4500,
                "title": "seed",
                "body": "",
                "labels": [],
                "closingIssuesReferences": [{"number": 99, "url": f"https://github.com/{repo}/issues/99", "repository": {"nameWithOwner": repo}}],
            },
        }]
        hits, blocked = find_tail_same_issue_shas(seed, [sha_fail], resolver, _get_pr_meta, repo)
        self.assertEqual(hits, [])
        self.assertEqual(blocked, {99})
        self.assertEqual(meta_calls, [])


if __name__ == "__main__":
    unittest.main()
