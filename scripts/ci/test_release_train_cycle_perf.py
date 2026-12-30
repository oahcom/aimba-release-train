"""Regression tests for Issue #457 cycle performance fixes.

Verifies:
1. IntegrationLookupCache reuse in collect_blocking_ancestors_for_summary (0 redundant gh calls).
2. Local git diff-tree overlap pre-filtering (0 gh/resolver calls for non-overlapping commits).
3. Tree-equivalent prefix cutoff in collect_blocking_ancestors_for_summary.
4. Targeted missing-attestor auditing in prepare_staging_attested_batch (non-attestor tail commits
   are never audited, and fail-closed orphan deferral / subjectless fallback are preserved).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _release_train_attested_replay import prepare_staging_attested_batch
from release_train_common import IntegrationLookupCache
from release_train_convergence_evidence import (
    collect_blocking_ancestors_for_summary,
    safe_collect_blocking_ancestors_for_summary,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


class _MiniGitRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        _git(root, "init", "-b", "main")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "config", "user.name", "Test User")
        self.commit("README.md", "base\n", "chore: init")

    def commit(self, rel_path: str, content: str, message: str) -> str:
        path = self.root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(self.root, "add", rel_path)
        _git(self.root, "commit", "-m", message)
        return _git(self.root, "rev-parse", "HEAD")


class TestCyclePerfFixes457(unittest.TestCase):
    """Verify Issue #457 performance fixes preserve all fail-closed invariants."""

    def test_01_blocking_ancestors_local_diff_tree_prefilter_zero_gh_calls_for_non_overlapping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-prefilter-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            main_sha = _git(root, "rev-parse", "HEAD")

            unrelated_shas: List[str] = []
            for idx in range(20):
                unrelated_shas.append(
                    repo.commit(f"unrelated_{idx}.txt", f"v{idx}\n", f"feat: unrelated {idx} (#{9000 + idx})")
                )
            sha_blocked = repo.commit("shared.txt", "A\n", "feat: blocked ancestor (#9100)")
            sha_downstream = repo.commit("shared.txt", "A\nB\n", "feat: downstream (#9200)")
            trailing_shas: List[str] = []
            for idx in range(5):
                trailing_shas.append(
                    repo.commit("shared.txt", f"A\nB\nT{idx}\n", f"feat: trailing {idx} (#{9300 + idx})")
                )
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-23", trailing_shas[-1])

            resolved_calls: List[str] = []
            meta_calls: List[int] = []

            class _CountingGH:
                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
                    meta_calls.append(pr_num)
                    if pr_num == 9100:
                        return {"labels": [{"name": "release-ejected"}], "comments": []}
                    return {"labels": [], "comments": []}

            def _resolve(sha: str) -> int:
                resolved_calls.append(sha)
                if sha == sha_blocked:
                    return 9100
                if sha == sha_downstream:
                    return 9200
                raise AssertionError(f"Unexpected resolve_pr_number_fn call for non-candidate commit {sha}")

            payload, reasons = collect_blocking_ancestors_for_summary(
                _CountingGH(),
                "oahcom/AiMemoryBrainArchitecture",
                td,
                main_sha,
                "release/2026-12-23",
                [{"number": 9200, "commit": sha_downstream, "reason": "replay conflict", "transient": True}],
                resolve_pr_number_fn=_resolve,
            )
            self.assertEqual(len(payload), 1)
            self.assertEqual(payload[0]["pr_number"], 9100)
            self.assertEqual(payload[0]["downstream_prs"], [9200])
            self.assertEqual(payload[0]["overlapping_files"], ["shared.txt"])
            self.assertEqual(payload[0]["labels"], ["release-ejected"])
            self.assertEqual(resolved_calls, [sha_blocked])
            self.assertEqual(meta_calls, [9100])
            self.assertNotIn("__scan_error__", reasons)

    def test_02_blocking_ancestors_reuses_integration_lookup_cache_zero_api_calls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-cache-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            main_sha = _git(root, "rev-parse", "HEAD")
            sha_a = repo.commit("shared.txt", "A\n", "feat: blocked A (#9101)")
            sha_b = repo.commit("shared.txt", "A\nB\n", "feat: downstream B (#9102)")
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-23", sha_b)

            cache = IntegrationLookupCache()
            cache.get_pr_metadata(
                9101,
                lambda _n: {
                    "number": 9101,
                    "mergeCommit": {"oid": sha_a},
                    "labels": [{"name": "release-ejected"}],
                    "comments": [],
                },
            )

            class _ForbiddenGH:
                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
                    raise AssertionError(f"Cache miss: unexpected gh pr view for #{pr_num}")

            def _forbidden_resolve(sha: str) -> int:
                raise AssertionError(f"Cache miss: unexpected resolve_pr_number_fn for {sha}")

            payload, reasons = safe_collect_blocking_ancestors_for_summary(
                _ForbiddenGH(),
                "oahcom/AiMemoryBrainArchitecture",
                td,
                main_sha,
                "release/2026-12-23",
                [{"number": 9102, "commit": sha_b, "reason": "replay conflict", "transient": True}],
                _forbidden_resolve,
                lookup_cache=cache,
            )
            self.assertEqual(len(payload), 1)
            self.assertEqual(payload[0]["sha"], sha_a)
            self.assertEqual(payload[0]["pr_number"], 9101)
            self.assertEqual(payload[0]["labels"], ["release-ejected"])
            self.assertEqual(payload[0]["downstream_prs"], [9102])
            self.assertNotIn("__scan_error__", reasons)

    def test_03_blocking_ancestors_respects_tree_equivalent_prefix_cutoff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-prefix-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            base_sha = _git(root, "rev-parse", "HEAD")

            # Release branch has prefix (p1, p2) whose tree matches main's squash commit,
            # followed by blocked ancestor sha_a and downstream sha_b.
            _git(root, "checkout", "-b", "release/2026-12-23", base_sha)
            sha_p1 = repo.commit("shared.txt", "P1\n", "feat: already landed prefix 1 (#9401)")
            sha_p2 = repo.commit("other.txt", "P2\n", "feat: already landed prefix 2 (#9402)")
            sha_a = repo.commit("shared.txt", "P1\nA\n", "feat: blocked ancestor (#9403)")
            sha_b = repo.commit("shared.txt", "P1\nA\nB\n", "feat: downstream (#9404)")
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-23", sha_b)

            # Squash-land p1 + p2 onto main so sha_p2^{tree} == main_sha^{tree}.
            _git(root, "checkout", "main")
            (root / "shared.txt").write_text("P1\n", encoding="utf-8")
            (root / "other.txt").write_text("P2\n", encoding="utf-8")
            _git(root, "add", "shared.txt", "other.txt")
            _git(root, "commit", "-m", "chore: squash promote p1+p2")
            main_sha = _git(root, "rev-parse", "HEAD")

            resolved_calls: List[str] = []
            meta_calls: List[int] = []

            class _GH:
                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
                    meta_calls.append(pr_num)
                    if pr_num == 9403:
                        return {"labels": [{"name": "release-ejected"}], "comments": []}
                    raise AssertionError(f"Unexpected metadata fetch for prefix PR #{pr_num}")

            def _resolve(sha: str) -> int:
                resolved_calls.append(sha)
                if sha in (sha_p1, sha_p2):
                    raise AssertionError(f"Tree-equivalent prefix commit {sha} must be skipped")
                if sha == sha_a:
                    return 9403
                if sha == sha_b:
                    return 9404
                raise AssertionError(f"Unexpected sha {sha}")

            payload, _reasons = collect_blocking_ancestors_for_summary(
                _GH(),
                "oahcom/AiMemoryBrainArchitecture",
                td,
                main_sha,
                "release/2026-12-23",
                [{"number": 9404, "commit": sha_b, "reason": "replay conflict", "transient": True}],
                resolve_pr_number_fn=_resolve,
            )
            self.assertEqual([p["pr_number"] for p in payload], [9403])
            self.assertEqual(resolved_calls, [sha_a])
            self.assertEqual(meta_calls, [9403])

    def test_04_prepare_staging_targeted_missing_attestor_audits_only_matching_sha_real_git(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-tail-att-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: attested A (#5001)")
            unrelated_before = [
                repo.commit(f"u_pre_{i}.txt", f"{i}\n", f"feat: unrelated pre {i} (#{5010 + i})")
                for i in range(30)
            ]
            sha_att = repo.commit("att.txt", "att\n", "chore: attest A (#5050)")
            unrelated_after = [
                repo.commit(f"u_post_{i}.txt", f"{i}\n", f"feat: unrelated post {i} (#{5051 + i})")
                for i in range(20)
            ]
            raw_shas = [sha_a, *unrelated_before, sha_att, *unrelated_after]

            item_a = {"pr_number": 5001, "commit": {"sha": sha_a}, "attested_by_pr": 5050}
            item_att = {"pr_number": 5050, "commit": {"sha": sha_att}}

            audit_calls: List[Tuple[List[str], List[str]]] = []

            def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls.append((list(shas), list(tail_shas)))
                return ([dict(item_att)] if sha_att in shas else []), []

            def _forbidden_resolver(sha: str) -> int:
                raise AssertionError(f"Expected local git subject resolution without calling resolve_pr_num({sha})")

            ejected: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {}
            unrelated_meta = {
                **{5010 + i: {"number": 5010 + i, "mergeCommit": {"oid": s}} for i, s in enumerate(unrelated_before)},
                **{5051 + i: {"number": 5051 + i, "mergeCommit": {"oid": s}} for i, s in enumerate(unrelated_after)},
            }
            prepared = prepare_staging_attested_batch(
                [item_a],
                raw_shas,
                set(),
                _audit,
                ejected,
                batch_state,
                repo_dir=td,
                get_pr_meta=lambda n: unrelated_meta.get(n),
                resolve_pr_num=_forbidden_resolver,
            )
            self.assertEqual([it["pr_number"] for it in prepared], [5001, 5050])
            self.assertEqual(ejected, [])
            self.assertEqual(len(audit_calls), 1)
            self.assertEqual(audit_calls[0][0], [sha_att])
            self.assertEqual(len(audit_calls[0][1]), 50)

    def test_05_prepare_staging_targeted_missing_attestor_fail_closed_orphan_deferral(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-orphan-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: orphan A (#5001)")
            tail_shas = [
                repo.commit(f"t_{i}.txt", f"{i}\n", f"feat: other {i} (#{5100 + i})")
                for i in range(15)
            ]
            item_a = {"pr_number": 5001, "commit": {"sha": sha_a}, "attested_by_pr": 5999}
            audit_calls: List[List[str]] = []

            def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls.append(list(shas))
                return [], []

            ejected: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {}
            prepared = prepare_staging_attested_batch(
                [item_a],
                [sha_a, *tail_shas],
                set(),
                _audit,
                ejected,
                batch_state,
                repo_dir=td,
                resolve_pr_num=lambda _s: None,
            )
            self.assertEqual(prepared, [])
            self.assertEqual(audit_calls, [])
            self.assertEqual(batch_state.get("deferred_attested_commits"), [sha_a])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "deferred_orphan_attested_commit")

    def test_06_prepare_staging_targeted_missing_attestor_subjectless_falls_back_to_resolver(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-nosuffix-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: attested A (#5001)")
            unrelated = [
                repo.commit(f"u_{i}.txt", f"{i}\n", f"feat: unrelated {i} (#{5200 + i})")
                for i in range(10)
            ]
            sha_nosuffix = repo.commit("att.txt", "att\n", "chore: merge attestor without pr suffix")

            item_a = {"pr_number": 5001, "commit": {"sha": sha_a}, "attested_by_pr": 5888}
            item_att = {"pr_number": 5888, "commit": {"sha": sha_nosuffix}}

            resolver_calls: List[str] = []
            audit_calls: List[List[str]] = []

            def _resolve(sha: str) -> int:
                resolver_calls.append(sha)
                if sha == sha_nosuffix:
                    return 5888
                raise AssertionError(f"Unexpected resolver call for suffixed commit {sha}")

            def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls.append(list(shas))
                return ([dict(item_att)] if sha_nosuffix in shas else []), []

            prepared = prepare_staging_attested_batch(
                [item_a],
                [sha_a, *unrelated, sha_nosuffix],
                set(),
                _audit,
                [],
                {},
                repo_dir=td,
                get_pr_meta=lambda n: (
                    {"number": n, "mergeCommit": {"oid": unrelated[n - 5200]}}
                    if 5200 <= n < 5210 else None
                ),
                resolve_pr_num=_resolve,
            )
            self.assertEqual([it["pr_number"] for it in prepared], [5001, 5888])
            self.assertEqual(resolver_calls, [sha_nosuffix])
            self.assertEqual(audit_calls, [[sha_nosuffix]])


    def test_07_prepare_staging_targeted_missing_attestor_meta_sha_beats_misleading_issue_suffix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-457-meta-sha-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            sha_a = repo.commit("a.txt", "a\n", "feat: attested A (#5001)")
            unrelated = [
                repo.commit(f"u_{i}.txt", f"{i}\n", f"feat: unrelated {i} (#{5300 + i})")
                for i in range(8)
            ]
            sha_subjectless_other = repo.commit("other.txt", "x\n", "docs(attestation): replace marker (974319615839)")
            sha_att = repo.commit("att.txt", "att\n", "docs(attestation): attest work item (#1175)")

            item_a = {"pr_number": 5001, "commit": {"sha": sha_a}, "attested_by_pr": 5890}
            item_att = {"pr_number": 5890, "commit": {"sha": sha_att}}

            meta_calls: List[int] = []
            audit_calls: List[List[str]] = []

            def _get_pr_meta(pr_num: int) -> Dict[str, Any]:
                meta_calls.append(pr_num)
                if pr_num == 5890:
                    return {"number": 5890, "mergeCommit": {"oid": sha_att}}
                return {}

            def _forbidden_resolver(sha: str) -> int:
                raise AssertionError(f"Expected meta-SHA resolution without calling resolve_pr_num({sha})")

            def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls.append(list(shas))
                return ([dict(item_att)] if sha_att in shas else []), []

            prepared = prepare_staging_attested_batch(
                [item_a],
                [sha_a, *unrelated, sha_subjectless_other, sha_att],
                set(),
                _audit,
                [],
                {},
                repo_dir=td,
                get_pr_meta=_get_pr_meta,
                resolve_pr_num=_forbidden_resolver,
            )
            self.assertEqual([it["pr_number"] for it in prepared], [5001, 5890])
            self.assertEqual(meta_calls, [5890])
            self.assertEqual(audit_calls, [[sha_att]])


class TestFailClosedTailAndSummaryPerf(unittest.TestCase):
    """Fail-Closed regression tests for PR #461 Sub-Track 1D optimizations."""

    def test_select_overlapping_commit_indices_rejects_misleading_subject_and_missing_commit(self) -> None:
        from scripts.ci.release_train_convergence_evidence import _select_overlapping_commit_indices

        sha_a, sha_b, sha_c = "a" * 40, "b" * 40, "c" * 40
        # (a) Misleading (#9200) subject on an ancestor must NEVER match downstream PR #9200.
        local_commits = [
            {"sha": sha_a, "subject": "chore: mention (#9200)", "files": ["shared.py"]},
            {"sha": sha_b, "subject": "feat: real downstream (#9200)", "files": ["shared.py"]},
        ]
        ejected = [{"number": 9200, "commit": sha_b, "transient": True}]
        selected, downstream_indices = _select_overlapping_commit_indices(local_commits, ejected, [9200])
        self.assertEqual(selected, {0, 1})
        self.assertEqual(downstream_indices, {1: 9200})
        self.assertNotIn(0, downstream_indices)

        # (b) Downstream PR whose commit SHA is missing from local_commits must fail closed -> (None, {}).
        ejected_missing = [
            {"number": 9200, "commit": sha_b, "transient": True},
            {"number": 9201, "commit": sha_c, "transient": True},
        ]
        selected2, downstream2 = _select_overlapping_commit_indices(local_commits, ejected_missing, [9200, 9201])
        self.assertIsNone(selected2)
        self.assertEqual(downstream2, {})

        # Even if the same PR has two transient commits and one SHA is missing from local_commits -> (None, {}).
        ejected_dup_missing = [
            {"number": 9200, "commit": sha_b, "transient": True},
            {"number": 9200, "commit": sha_c, "transient": True},
        ]
        selected3, downstream3 = _select_overlapping_commit_indices(local_commits, ejected_dup_missing, [9200])
        self.assertIsNone(selected3)
        self.assertEqual(downstream3, {})

    def test_scan_tail_verified_prefilters_attestors_and_falls_back_on_git_error(self) -> None:
        from unittest import mock
        from scripts.ci._release_train_attested_replay import _scan_tail_verified

        with tempfile.TemporaryDirectory() as td:
            repo = _MiniGitRepo(Path(td))
            sha_iso = repo.commit("iso.txt", "iso\n", "chore: bare unverified commit")
            unrelated = [repo.commit(f"u{i}.txt", f"{i}\n", f"feat: unrelated (#{6100 + i})") for i in range(5)]
            attest_marker = f'<!-- aimba-retroactive-attestation: {{"version": 1, "attested_commits": ["{sha_iso}"], "reason": "ok"}} -->'
            sha_att = repo.commit("att.txt", "att\n", f"docs: attest (#6200)\n\n{attest_marker}")

            audit_calls: List[List[str]] = []
            def _audit(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls.append(list(shas))
                return ([{"pr_number": 6200, "commit": {"sha": sha_att}}] if sha_att in shas else []), []

            tail_state: Dict[str, Any] = {}
            extra_v, _extra_u = _scan_tail_verified(
                [],
                [{"commit": {"sha": sha_iso}, "pr_number": None}],
                [sha_iso, *unrelated, sha_att],
                set(),
                _audit,
                tail_scan_state=tail_state,
                repo_dir=td,
                tail_pr_meta_by_sha={s: {"body": ""} for s in [*unrelated, sha_att]},
            )
            self.assertEqual(audit_calls, [[sha_att]])
            self.assertEqual([it["pr_number"] for it in extra_v], [6200])
            self.assertNotIn("scanned", tail_state)
            self.assertEqual([it["pr_number"] for it in tail_state.get("partial_extra_verified") or ()], [6200])

            # Git error -> Fail-Closed full tail audit and sets scanned=True.
            audit_calls_err: List[List[str]] = []
            def _audit_err(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audit_calls_err.append(list(shas))
                return [], []

            tail_state_err: Dict[str, Any] = {}
            with mock.patch("scripts.ci._release_train_attested_replay.read_local_commit_messages", return_value={}):
                _scan_tail_verified(
                    [],
                    [{"commit": {"sha": sha_iso}, "pr_number": None}],
                    [sha_iso, *unrelated, sha_att],
                    set(),
                    _audit_err,
                    tail_scan_state=tail_state_err,
                    repo_dir=td,
                    tail_pr_meta_by_sha={s: {"body": ""} for s in [*unrelated, sha_att]},
                )
            self.assertEqual(audit_calls_err, [[*unrelated, sha_att]])
            self.assertTrue(tail_state_err.get("scanned"))

    def test_batch_fetch_tail_pr_light_meta_and_find_tail_same_issue_shas(self) -> None:
        from types import SimpleNamespace
        from scripts.ci._release_train_github_helpers import batch_fetch_tail_pr_light_meta
        from scripts.ci._release_train_issue_bundle import build_tail_pr_resolver, find_tail_same_issue_shas

        sha1, sha2, sha3, sha4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        gql_calls: List[List[str]] = []

        def _fake_run_proc(args: Sequence[str], _timeout: int) -> Any:
            gql_calls.append(list(args))
            payload = {
                "data": {
                    "repository": {
                        # Valid PR matching sha1 & issue #77
                        "p0": {
                            "__typename": "PullRequest",
                            "number": 701, "title": "fix #77", "body": "", "state": "MERGED",
                            "mergedAt": "2026-12-20T00:00:00Z", "createdAt": "2026-12-20T00:00:00Z",
                            "headRefOid": sha1, "mergeCommit": {"oid": sha1},
                            "labels": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            "closingIssuesReferences": {
                                "pageInfo": {"hasNextPage": False},
                                "nodes": [{"number": 77, "url": "https://github.com/o/r/issues/77", "repository": {"nameWithOwner": "o/r"}}],
                            },
                        },
                        # Issue (not PR) -> returns None
                        "p1": {"__typename": "Issue"},
                        # PR with SHA mismatch -> omitted by prefetcher -> falls back
                        "p2": {
                            "__typename": "PullRequest",
                            "number": 703, "title": "other", "body": "", "state": "MERGED",
                            "mergedAt": "2026-12-20T00:00:00Z", "createdAt": "2026-12-20T00:00:00Z",
                            "headRefOid": "f" * 40, "mergeCommit": {"oid": "f" * 40},
                            "labels": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            "closingIssuesReferences": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                        },
                        # PR with hasNextPage=True -> omitted by batch helper -> falls back
                        "p3": {
                            "__typename": "PullRequest",
                            "number": 704, "title": "many labels", "body": "", "state": "MERGED",
                            "mergedAt": "2026-12-20T00:00:00Z", "createdAt": "2026-12-20T00:00:00Z",
                            "headRefOid": sha4, "mergeCommit": {"oid": sha4},
                            "labels": {"pageInfo": {"hasNextPage": True}, "nodes": []},
                            "closingIssuesReferences": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                        },
                    }
                }
            }
            return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

        res = batch_fetch_tail_pr_light_meta("o/r", [701, 702, 703, 704], run_proc=_fake_run_proc)
        self.assertIn(701, res)
        self.assertIsNone(res[702])
        self.assertIn(703, res)
        self.assertNotIn(704, res)

        # GraphQL non-NOT_FOUND error -> Fail-Closed empty dict
        def _err_proc(_args: Sequence[str], _timeout: int) -> Any:
            return SimpleNamespace(returncode=1, stdout=json.dumps({"errors": [{"type": "INTERNAL"}], "data": {"repository": {}}}), stderr="")
        self.assertEqual(batch_fetch_tail_pr_light_meta("o/r", [701], run_proc=_err_proc), {})

        # Integration with find_tail_same_issue_shas + IntegrationLookupCache (0 duplicate GraphQL calls on reuse)
        cache = IntegrationLookupCache()
        batch_calls: List[List[int]] = []

        class _FakeGH:
            def batch_fetch_tail_pr_light_meta(self, nums: Sequence[int]) -> Dict[int, Optional[Dict[str, Any]]]:
                batch_calls.append(list(nums))
                return batch_fetch_tail_pr_light_meta("o/r", nums, run_proc=_fake_run_proc)

        subjects = {sha1: "fix: a (#701)", sha2: "fix: issue (#702)", sha3: "fix: mismatch (#703)", sha4: "fix: truncated (#704)"}
        fallback_resolve_calls: List[str] = []
        fallback_meta_calls: List[int] = []

        def _fallback_resolve(sha: str) -> Optional[int]:
            fallback_resolve_calls.append(sha)
            return {sha2: None, sha3: 7030, sha4: 704}.get(sha)

        def _fallback_meta(pr_num: int) -> Dict[str, Any]:
            fallback_meta_calls.append(pr_num)
            if pr_num == 704:
                return {"number": 704, "title": "fix #77", "body": "", "labels": [], "closingIssuesReferences": [{"number": 77, "url": "https://github.com/o/r/issues/77", "repository": {"nameWithOwner": "o/r"}}]}
            return {"number": pr_num, "title": "unrelated", "body": "", "labels": [], "closingIssuesReferences": []}

        resolver = build_tail_pr_resolver(
            gh=_FakeGH(), repo_dir=None, get_subject=lambda s: subjects[s],
            get_pr_meta=_fallback_meta, resolve_pr_num=_fallback_resolve, lookup_cache=cache,
        )
        seed = [{"pr_number": 700, "pr_meta": {"number": 700, "title": "seed", "body": "", "labels": [], "closingIssuesReferences": [{"number": 77, "url": "https://github.com/o/r/issues/77", "repository": {"nameWithOwner": "o/r"}}]}}]
        hits, blocked = find_tail_same_issue_shas(seed, [sha1, sha2, sha3, sha4], resolver, _fallback_meta, "o/r")
        self.assertEqual(hits, [sha1, sha4])
        self.assertEqual(blocked, set())
        self.assertNotIn(sha1, fallback_resolve_calls)
        self.assertNotIn(701, fallback_meta_calls)
        self.assertNotIn(702, fallback_meta_calls)
        self.assertEqual(len(batch_calls), 1)

        # Second call reuses cached light_meta (only uncached 704 is re-requested, 701/702/703 are cached -> 0 dupes).
        hits2, blocked2 = find_tail_same_issue_shas(seed, [sha1, sha2], resolver, _fallback_meta, "o/r")
        self.assertEqual(hits2, [sha1])
        self.assertEqual(blocked2, set())
        self.assertEqual(len(batch_calls), 1)

    def test_build_tail_supersedes_provider_with_prefilter_supersedes(self) -> None:
        from scripts.ci._release_train_attested_replay import build_tail_supersedes_provider
        from scripts.ci._release_train_issue_bundle import build_tail_pr_resolver

        target = "a" * 40
        sha_comment_sup = "b" * 40
        sha_post_cutoff = "c" * 40
        sha_truncated = "d" * 40
        sha_unrelated = "e" * 40
        raw_shas = [target, sha_comment_sup, sha_post_cutoff, sha_truncated, sha_unrelated]
        subjects = {
            sha_comment_sup: "fix: comment sup (#801)",
            sha_post_cutoff: "fix: post cutoff (#802)",
            sha_truncated: "fix: truncated (#803)",
            sha_unrelated: "fix: unrelated (#804)",
        }

        def _light(pn: int, sha: str, merged_at: str) -> Dict[str, Any]:
            return {
                "number": pn, "title": "", "body": "no supersedes in body", "state": "MERGED",
                "mergedAt": merged_at, "createdAt": merged_at,
                "headRefOid": sha, "mergeCommit": {"oid": sha},
                "labels": [], "closingIssuesReferences": [],
            }

        class _SupGH:
            def batch_fetch_tail_pr_light_meta(self, _nums: Sequence[int]) -> Dict[int, Optional[Dict[str, Any]]]:
                return {
                    801: _light(801, sha_comment_sup, "2026-12-20T00:00:00Z"),
                    802: _light(802, sha_post_cutoff, "2026-12-22T00:00:00Z"),
                    803: _light(803, sha_truncated, "2026-12-20T00:00:00Z"),
                    804: _light(804, sha_unrelated, "2026-12-20T00:00:00Z"),
                }

            def batch_fetch_tail_pr_comments(self, _nums: Sequence[int]) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
                return {
                    801: ((f'{{"supersedes_commits": ["{target[:12]}"]}}',), False),
                    803: (("ordinary comment",), True),  # has_more=True -> conservatively kept
                    804: (("ordinary comment",), False),
                }

        resolver = build_tail_pr_resolver(
            gh=_SupGH(), repo_dir=None, get_subject=lambda s: subjects[s],
            get_pr_meta=lambda _n: {}, resolve_pr_num=lambda _s: None, lookup_cache=IntegrationLookupCache(),
        )
        audited: List[List[str]] = []

        def _audit(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audited.append(list(shas))
            return [{"commit": {"sha": s}, "pr_number": 900} for s in shas], []

        provider = build_tail_supersedes_provider(
            raw_shas, set(), [{"commit": {"sha": target}}], _audit,
            supersedes_prefilter_fn=getattr(resolver, "prefilter_supersedes"),
        )
        items = provider(target)
        self.assertEqual(audited, [[sha_comment_sup, sha_truncated]])
        self.assertEqual([it["commit"]["sha"] for it in items], [sha_comment_sup, sha_truncated])
        # Second call reuses cached audited items with 0 extra audits.
        items2 = provider(target)
        self.assertEqual(len(audited), 1)
        self.assertEqual([it["commit"]["sha"] for it in items2], [sha_comment_sup, sha_truncated])

    def test_blocking_ancestors_invalidates_stale_cached_labels_for_cycle_ejected_prs(self) -> None:
        from scripts.ci.release_train_convergence_evidence import collect_blocking_ancestors_for_summary

        with tempfile.TemporaryDirectory(prefix="art-461-stale-lbl-") as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            main_sha = repo.commit("base.txt", "base\n", "chore: base")
            sha_anc = repo.commit("shared.py", "v1\n", "feat: ancestor (#9100)")
            sha_down = repo.commit("shared.py", "v2\n", "feat: downstream (#9101)")
            subprocess.run(
                ["git", "update-ref", "refs/remotes/origin/release/2026-12-23", sha_down],
                cwd=td, check=True, capture_output=True, text=True,
            )

            cache = IntegrationLookupCache()
            # Pre-populate stale pre-ejection metadata snapshot with empty labels.
            cache.get_pr_metadata(9100, lambda _n: {"number": 9100, "labels": [], "comments": []})
            fetched_prs: List[int] = []

            class _LiveGH:
                def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Dict[str, Any]:
                    fetched_prs.append(pr_num)
                    if pr_num == 9100:
                        return {"number": 9100, "labels": [{"name": "release-ejected"}], "comments": []}
                    return {"number": pr_num, "labels": [], "comments": []}

            ejected = [
                {"number": 9100, "commit": sha_anc, "transient": False, "reason": "owner-reject"},
                {"number": 9101, "commit": sha_down, "transient": True, "reason": "cherry-pick conflict"},
            ]
            ancestors, _reasons = collect_blocking_ancestors_for_summary(
                _LiveGH(),
                "o/r",
                td,
                main_sha,
                "release/2026-12-23",
                ejected,
                resolve_pr_number_fn=lambda s: {sha_anc: 9100, sha_down: 9101}.get(s),
                lookup_cache=cache,
            )
            self.assertEqual(fetched_prs, [9100])
            self.assertEqual(len(ancestors), 1)
            self.assertEqual(ancestors[0]["pr_number"], 9100)
            self.assertEqual(ancestors[0]["downstream_prs"], [9101])
            self.assertIn("release-ejected", ancestors[0]["labels"])

    def test_run_chunks_parallel_logs_warning_and_falls_back_fail_closed(self) -> None:
        import io
        from contextlib import redirect_stderr
        from scripts.ci._release_train_github_helpers import _run_chunks_parallel

        def _worker(chunk: List[int]) -> Dict[int, Any]:
            if 2 in chunk:
                raise RuntimeError("simulated graphql chunk boom")
            return {n: f"ok-{n}" for n in chunk}

        buf = io.StringIO()
        with redirect_stderr(buf):
            out = _run_chunks_parallel([[1], [2], [3]], _worker, max_workers=3)
        self.assertEqual(out, {1: "ok-1", 3: "ok-3"})
        err_out = buf.getvalue()
        self.assertIn("[release-train] WARNING: batch GraphQL chunk failed (RuntimeError: simulated graphql chunk boom); falling back Fail-Closed", err_out)

    def test_run_chunks_parallel_single_chunk_exception_warns_and_fails_closed(self) -> None:
        import io
        from contextlib import redirect_stderr
        from scripts.ci._release_train_github_helpers import _run_chunks_parallel

        def _worker(_chunk: List[int]) -> Dict[int, Any]:
            raise RuntimeError("simulated single chunk boom")

        buf = io.StringIO()
        with redirect_stderr(buf):
            out = _run_chunks_parallel([[1]], _worker, max_workers=1)
        self.assertEqual(out, {})
        self.assertIn(
            "[release-train] WARNING: batch GraphQL chunk failed (RuntimeError: simulated single chunk boom); falling back Fail-Closed",
            buf.getvalue(),
        )

    def test_filter_tail_attestor_candidates_checks_remote_pr_body_and_fails_closed(self) -> None:
        from scripts.ci._release_train_attested_replay import _filter_tail_attestor_candidates

        with tempfile.TemporaryDirectory(prefix="art-461-pr-body-att-") as td:
            repo = _MiniGitRepo(Path(td))
            sha_iso = repo.commit("iso.txt", "iso\n", "chore: bare unverified commit")
            sha_other = repo.commit("other.txt", "o\n", "feat: unrelated (#7001)")
            sha_remote_att = repo.commit("att.txt", "a\n", "docs: plain local msg (#7002)")
            sha_missing_meta = repo.commit("miss.txt", "m\n", "chore: no remote meta (#7003)")
            attest_marker = f'<!-- aimba-retroactive-attestation: {{"version": 1, "attested_commits": ["{sha_iso}"], "reason": "ok"}} -->'
            tail = [sha_other, sha_remote_att, sha_missing_meta]
            meta_by_sha = {
                sha_other: (7001, {"number": 7001, "body": "ordinary PR body"}),
                sha_remote_att: (7002, {"number": 7002, "body": f"Attesting:\n{attest_marker}"}),
            }
            kept, was_filtered = _filter_tail_attestor_candidates(
                tail,
                [{"commit": {"sha": sha_iso}, "pr_number": None}],
                td,
                tail_pr_meta_by_sha=meta_by_sha,
            )
            self.assertEqual(kept, [sha_remote_att, sha_missing_meta])
            self.assertTrue(was_filtered)

            # When remote PR metadata is unavailable/empty, Fail-Closed retains all tail commits.
            kept_fc, was_filtered_fc = _filter_tail_attestor_candidates(
                tail,
                [{"commit": {"sha": sha_iso}, "pr_number": None}],
                td,
                tail_pr_meta_by_sha={},
            )
            self.assertEqual(kept_fc, tail)
            self.assertFalse(was_filtered_fc)

    def test_find_tail_attestor_shas_does_not_blindly_skip_stale_subject_pr_suffix(self) -> None:
        from scripts.ci._release_train_issue_bundle import find_tail_attestor_shas

        with tempfile.TemporaryDirectory(prefix="art-461-stale-subj-") as td:
            repo = _MiniGitRepo(Path(td))
            sha_stale = repo.commit("stale.txt", "s\n", "feat: cherry-picked fix (#999)")
            sha_confirmed = repo.commit("ok.txt", "o\n", "feat: real other PR (#888)")
            resolved_calls: List[str] = []

            def _get_pr_meta(pr_num: int) -> Dict[str, Any]:
                if pr_num == 999:
                    return {"number": 999, "mergeCommit": {"oid": "f" * 40}}
                if pr_num == 888:
                    return {"number": 888, "mergeCommit": {"oid": sha_confirmed}}
                return {}

            def _resolve_pr_num(sha: str) -> Optional[int]:
                resolved_calls.append(sha)
                return 555 if sha == sha_stale else None

            matched = find_tail_attestor_shas(
                {555},
                [sha_stale, sha_confirmed],
                repo_dir=td,
                resolve_pr_num=_resolve_pr_num,
                get_pr_meta=_get_pr_meta,
            )
            self.assertEqual(matched, [sha_stale])
            self.assertEqual(resolved_calls, [sha_stale])

            # Without resolve_pr_num, stale (#999) is Fail-Closed retained while confirmed (#888) is skipped.
            matched_fc = find_tail_attestor_shas(
                {555},
                [sha_stale, sha_confirmed],
                repo_dir=td,
                resolve_pr_num=None,
                get_pr_meta=_get_pr_meta,
            )
            self.assertEqual(matched_fc, [sha_stale])

    def test_run_graphql_chunk_uses_cancellable_subprocess_when_signal_guard_active(self) -> None:
        from unittest import mock
        import scripts.ci._release_train_github_helpers as gh_helpers

        fake_guard = object()
        cancellable_calls: List[Tuple[List[str], int, Any]] = []

        def _fake_cancellable(argv: List[str], *, timeout: int, guard: Any) -> Any:
            cancellable_calls.append((list(argv), timeout, guard))
            return subprocess.CompletedProcess(argv, 0, stdout='{"data":{}}', stderr="")

        with mock.patch.object(gh_helpers, "get_active_signal_guard", return_value=fake_guard), \
                mock.patch.object(gh_helpers, "run_cancellable_subprocess", side_effect=_fake_cancellable):
            rc, out = gh_helpers._run_graphql_chunk(["gh", "api", "graphql"], timeout=17)
        self.assertEqual((rc, out), (0, '{"data":{}}'))
        self.assertEqual(cancellable_calls, [(["gh", "api", "graphql"], 17, fake_guard)])


if __name__ == "__main__":
    unittest.main()
