"""Real SQLite + real-subprocess SIGTERM reaping & restart-resume tests for PR metadata cache."""
from __future__ import annotations

import json
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import _release_train_pr_meta_cache as cache_mod
from release_train_common import IntegrationLookupCache
from release_train_issue_binding import make_github_issue_verifier


def _make_pr_node(
    pr_num: int,
    *,
    state: str = "MERGED",
    updated_at: str = "2026-12-28T04:42:55Z",
    merged_at: str = "2026-12-28T04:42:55Z",
    head_oid: str = "a" * 40,
    merge_oid: str = "b" * 40,
    base_ref: str = "release/2026-12-29",
    is_draft: bool = False,
    labels: Sequence[str] = ("ready-for-release",),
    labels_has_next: bool = False,
    comments: Sequence[Tuple[str, str, bool]] = (("IC_1", "2026-12-28T04:40:00Z", False),),
    comments_has_next: bool = False,
    closing_issues: Sequence[Tuple[int, str]] = ((4252, "oahcom/AiMemoryBrainArchitecture"),),
    closing_has_next: bool = False,
    rollup_state: Optional[str] = "SUCCESS",
    rollup_contexts: Optional[Sequence[Dict[str, Any]]] = None,
    contexts_has_next: bool = False,
) -> Dict[str, Any]:
    ctxs = (
        list(rollup_contexts)
        if rollup_contexts is not None
        else [{
            "__typename": "CheckRun",
            "name": "Test reachability",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "completedAt": "2026-12-28T04:41:00Z",
        }]
    )
    rollup_obj: Optional[Dict[str, Any]] = None
    if rollup_state is not None:
        rollup_obj = {
            "state": rollup_state,
            "contexts": {
                "totalCount": len(ctxs),
                "pageInfo": {"hasNextPage": contexts_has_next},
                "nodes": ctxs,
            },
        }
    return {
        "__typename": "PullRequest",
        "number": pr_num,
        "updatedAt": updated_at,
        "state": state,
        "mergedAt": merged_at,
        "headRefOid": head_oid,
        "baseRefName": base_ref,
        "isDraft": is_draft,
        "mergeCommit": {"oid": merge_oid},
        "labels": {"pageInfo": {"hasNextPage": labels_has_next}, "nodes": [{"name": n} for n in labels]},
        "comments": {
            "totalCount": len(comments),
            "pageInfo": {"hasNextPage": comments_has_next},
            "nodes": [{"id": cid, "updatedAt": upd, "isMinimized": mn} for cid, upd, mn in comments],
        },
        "closingIssuesReferences": {
            "pageInfo": {"hasNextPage": closing_has_next},
            "nodes": [
                {"number": num, "url": f"https://github.com/{repo}/issues/{num}", "repository": {"nameWithOwner": repo}}
                for num, repo in closing_issues
            ],
        },
        "commits": {"nodes": [{"commit": {"statusCheckRollup": rollup_obj}}]},
    }


def _make_gh_pr_view_payload(
    pr_num: int,
    *,
    state: str = "MERGED",
    updated_at: str = "2026-12-28T04:42:55Z",
    merged_at: str = "2026-12-28T04:42:55Z",
    head_oid: str = "a" * 40,
    merge_oid: str = "b" * 40,
    base_ref: str = "release/2026-12-29",
    is_draft: bool = False,
    labels: Sequence[str] = ("ready-for-release",),
    comments: Sequence[Tuple[str, str, bool]] = (("IC_1", "body-1", False),),
    closing_issues: Sequence[Tuple[int, str]] = ((4252, "oahcom/AiMemoryBrainArchitecture"),),
    rollup_contexts: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    ctxs = (
        list(rollup_contexts)
        if rollup_contexts is not None
        else [{
            "__typename": "CheckRun",
            "name": "Test reachability",
            "status": "COMPLETED",
            "conclusion": "SUCCESS",
            "completedAt": "2026-12-28T04:41:00Z",
        }]
    )
    closing_nodes = []
    for num, full_repo in closing_issues:
        owner, rname = full_repo.split("/", 1)
        closing_nodes.append({
            "number": num,
            "url": f"https://github.com/{full_repo}/issues/{num}",
            "repository": {"name": rname, "owner": {"login": owner}},
        })
    return {
        "number": pr_num,
        "title": f"fix(ci): sample PR #{pr_num} (Closes #{closing_issues[0][0]})" if closing_issues else f"fix(ci): #{pr_num}",
        "body": f"Closes #{closing_issues[0][0]}" if closing_issues else "",
        "headRefOid": head_oid,
        "createdAt": "2026-12-28T04:00:00Z",
        "updatedAt": updated_at,
        "isDraft": is_draft,
        "labels": [{"name": n} for n in labels],
        "statusCheckRollup": ctxs,
        "comments": [{"id": cid, "body": body, "isMinimized": mn} for cid, body, mn in comments],
        "baseRefName": base_ref,
        "state": state,
        "mergedAt": merged_at,
        "mergeCommit": {"oid": merge_oid},
        "closingIssuesReferences": closing_nodes,
        "files": [{"path": "scripts/ci/foo.py"}],
    }


def _init_git_repo_with_pr_commits(repo_dir: Path, pr_numbers: Sequence[int]) -> List[str]:
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True, capture_output=True)
    shas: List[str] = []
    for pn in pr_numbers:
        (repo_dir / f"f_{pn}.txt").write_text(f"pr {pn}\n", encoding="utf-8")
        subprocess.run(["git", "add", f"f_{pn}.txt"], cwd=str(repo_dir), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", f"fix(ci): change for PR (#{pn})"], cwd=str(repo_dir), check=True, capture_output=True)
        sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=str(repo_dir), text=True).strip()
        shas.append(sha)
    return shas


class _FakeGH:
    def __init__(self, repo: str, payloads: Dict[int, Dict[str, Any]]) -> None:
        self.repo = repo
        self._payloads = payloads
        self.calls: List[int] = []

    def get_pr_metadata_for_integration_audit(self, pr_num: int) -> Optional[Dict[str, Any]]:
        self.calls.append(pr_num)
        return self._payloads.get(pr_num)


class TestPrMetaCacheRealSqliteAndSigterm(unittest.TestCase):
    def test_cold_to_warm_sqlite_persistence_permissions_and_deepcopy(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo_with_pr_commits(git_dir, [101, 102])
            lock_file = root / "release-train.lock"
            db_path = root / "release-train.pr-meta-cache.sqlite3"
            nodes = {101: _make_pr_node(101), 102: _make_pr_node(102)}
            payloads = {101: _make_gh_pr_view_payload(101), 102: _make_gh_pr_view_payload(102)}

            def fake_gql(args: Sequence[str], _timeout: int) -> Tuple[int, str]:
                q = args[-1]
                repo_data: Dict[str, Any] = {}
                for idx, pn in enumerate((101, 102)):
                    if f"number: {pn}" in q:
                        repo_data[f"p{idx}"] = nodes[pn]
                return 0, json.dumps({"data": {"repository": repo_data}})

            gh1 = _FakeGH(repo, payloads)
            lc1 = IntegrationLookupCache()
            st1 = cache_mod.prefetch_pr_metadata_for_audit(
                gh1, repo, str(git_dir), shas, set(), lc1, lock_file=lock_file, env={}, run_graphql_cmd=fake_gql,
            )
            self.assertEqual(st1["cache_hits"], 0)
            self.assertEqual(st1["prefetched"], 2)
            self.assertEqual(st1["persisted"], 2)
            self.assertTrue(db_path.exists())
            if os.name == "posix":
                for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
                    if p.exists():
                        self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
            with sqlite3.connect(str(db_path)) as conn:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)

            gh2 = _FakeGH(repo, {})
            lc2 = IntegrationLookupCache()
            st2 = cache_mod.prefetch_pr_metadata_for_audit(
                gh2, repo, str(git_dir), shas, set(), lc2, lock_file=lock_file, env={}, run_graphql_cmd=fake_gql,
            )
            self.assertEqual(st2["cache_hits"], 2)
            self.assertEqual(st2["cache_misses"], 0)
            self.assertEqual(gh2.calls, [])
            ok, meta_a = lc2.peek_pr_metadata(101)
            self.assertTrue(ok)
            meta_a["labels"].append({"name": "mutated"})
            _, meta_b = lc2.peek_pr_metadata(101)
            self.assertEqual(len(meta_b["labels"]), 1)

    def test_composite_stamp_invalidation_matrix(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "cache.sqlite3"
            store = cache_mod._PrMetaSqliteStore(db_path)
            base_node = _make_pr_node(201)
            base_stamp = cache_mod._parse_stamp_node(201, base_node)
            assert base_stamp is not None
            base_payload = _make_gh_pr_view_payload(201)
            self.assertEqual(store.store_batch(repo, [(201, base_stamp.stamp_hash, base_payload)], ttl_seconds=3600, max_rows=100), 1)
            self.assertIn(201, store.load_hits(repo, {201: base_stamp}, ttl_seconds=3600))

            mutations = [
                ("updatedAt", _make_pr_node(201, updated_at="2026-12-28T05:00:00Z")),
                ("labels", _make_pr_node(201, labels=("ready-for-release", "release-ejected"))),
                ("comment_added", _make_pr_node(201, comments=(("IC_1", "2026-12-28T04:40:00Z", False), ("IC_2", "2026-12-28T04:41:00Z", False)))),
                ("comment_edited_in_place", _make_pr_node(201, comments=(("IC_1", "2026-12-28T04:55:00Z", False),))),
                ("comment_minimized", _make_pr_node(201, comments=(("IC_1", "2026-12-28T04:40:00Z", True),))),
                ("closing_issues", _make_pr_node(201, closing_issues=((4252, repo), (4253, repo)))),
                ("rollup_check_changed_same_state", _make_pr_node(
                    201,
                    rollup_state="SUCCESS",
                    rollup_contexts=[{
                        "__typename": "CheckRun",
                        "name": "Test reachability",
                        "status": "COMPLETED",
                        "conclusion": "SUCCESS",
                        "completedAt": "2026-12-28T05:10:00Z",
                    }],
                )),
            ]
            for label, mutated_node in mutations:
                mut_stamp = cache_mod._parse_stamp_node(201, mutated_node)
                assert mut_stamp is not None, label
                self.assertNotEqual(mut_stamp.stamp_hash, base_stamp.stamp_hash, label)
                self.assertEqual(store.load_hits(repo, {201: mut_stamp}, ttl_seconds=3600), {}, label)

    def test_fail_closed_gates_state_pagination_lockless_env_ttl_skew_lru(self) -> None:
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, state="OPEN")))
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, state="CLOSED")))
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, labels_has_next=True)))
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, comments_has_next=True)))
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, closing_has_next=True)))
        self.assertIsNone(cache_mod._parse_stamp_node(301, _make_pr_node(301, contexts_has_next=True)))

        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo_with_pr_commits(git_dir, [301])
            gh = _FakeGH(repo, {301: _make_gh_pr_view_payload(301)})
            st_off = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), IntegrationLookupCache(),
                lock_file=root / "l.lock", env={"AIMBA_PR_META_CACHE_ENABLED": "0"},
            )
            self.assertEqual(st_off["total"], 0)
            self.assertFalse((root / "l.pr-meta-cache.sqlite3").exists())

            st_lockless = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), IntegrationLookupCache(),
                lock_file=None, env={},
                run_graphql_cmd=lambda _a, _t: (0, json.dumps({"data": {"repository": {"p0": _make_pr_node(301)}}})),
            )
            self.assertEqual(st_lockless["db_enabled"], 0)
            self.assertEqual(st_lockless["persisted"], 0)

            db_path = root / "lru.sqlite3"
            store = cache_mod._PrMetaSqliteStore(db_path)
            stamps = {pn: cache_mod._parse_stamp_node(pn, _make_pr_node(pn)) for pn in (1, 2, 3)}
            now = 1_700_000_000.0
            for pn in (1, 2):
                assert stamps[pn] is not None
                store.store_batch(repo, [(pn, stamps[pn].stamp_hash, _make_gh_pr_view_payload(pn))], ttl_seconds=3600, max_rows=2, now=now + pn)
            self.assertEqual(store.load_hits(repo, {1: stamps[1]}, ttl_seconds=0, now=now + 10), {})
            self.assertEqual(store.load_hits(repo, {1: stamps[1]}, ttl_seconds=3600, now=now + 4000), {})
            self.assertEqual(store.load_hits(repo, {1: stamps[1]}, ttl_seconds=3600, now=now - 120), {})
            # Hit PR #1 at now + 10 so PR #2 becomes oldest LRU and is evicted when PR #3 is stored.
            self.assertIn(1, store.load_hits(repo, {1: stamps[1]}, ttl_seconds=3600, now=now + 10))
            assert stamps[3] is not None
            store.store_batch(repo, [(3, stamps[3].stamp_hash, _make_gh_pr_view_payload(3))], ttl_seconds=3600, max_rows=2, now=now + 20)
            hits_after = store.load_hits(repo, {k: v for k, v in stamps.items() if v is not None}, ttl_seconds=3600, now=now + 25)
            self.assertEqual(sorted(hits_after.keys()), [1, 3])

    def test_anti_toctou_step_a_to_c_seeds_memory_but_refuses_disk_persist(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo_with_pr_commits(git_dir, [401])
            lock_file = root / "train.lock"
            fresher_payload = _make_gh_pr_view_payload(401, updated_at="2026-12-28T06:00:00Z")
            gh = _FakeGH(repo, {401: fresher_payload})
            lc = IntegrationLookupCache()
            st = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), lc, lock_file=lock_file, env={},
                run_graphql_cmd=lambda _a, _t: (0, json.dumps({"data": {"repository": {"p0": _make_pr_node(401)}}})),
            )
            self.assertEqual(st["prefetched"], 1)
            self.assertEqual(st["persisted"], 0)
            ok, mem_payload = lc.peek_pr_metadata(401)
            self.assertTrue(ok)
            self.assertEqual(mem_payload["updatedAt"], "2026-12-28T06:00:00Z")
            self.assertFalse((root / "train.pr-meta-cache.sqlite3").exists())

    def test_corrupt_db_quarantine_symlink_refusal_schema_reset_and_locked_db(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_path = root / "corrupt.sqlite3"
            stamp = cache_mod._parse_stamp_node(501, _make_pr_node(501))
            assert stamp is not None
            payload = _make_gh_pr_view_payload(501)
            store = cache_mod._PrMetaSqliteStore(db_path)

            db_path.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER" * 10)
            self.assertEqual(store.load_hits(repo, {501: stamp}, ttl_seconds=3600), {})
            self.assertEqual(len(list(root.glob("corrupt.sqlite3.corrupt.*"))), 1)
            self.assertEqual(store.store_batch(repo, [(501, stamp.stamp_hash, payload)], ttl_seconds=3600, max_rows=100), 1)
            self.assertIn(501, store.load_hits(repo, {501: stamp}, ttl_seconds=3600))

            # Schema version mismatch resets table cleanly.
            with sqlite3.connect(str(db_path)) as conn:
                conn.execute("PRAGMA user_version = 99")
            self.assertEqual(store.load_hits(repo, {501: stamp}, ttl_seconds=3600), {})
            with sqlite3.connect(str(db_path)) as conn:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 1)

            # Locked DB fails closed promptly via explicit busy_timeout_ms without blocking 5s.
            store.store_batch(repo, [(501, stamp.stamp_hash, payload)], ttl_seconds=3600, max_rows=100)
            fast_store = cache_mod._PrMetaSqliteStore(db_path, busy_timeout_ms=50)
            locker = sqlite3.connect(str(db_path), isolation_level=None)
            try:
                locker.execute("BEGIN EXCLUSIVE")
                t0 = time.monotonic()
                res_write = fast_store.store_batch(repo, [(501, stamp.stamp_hash, payload)], ttl_seconds=3600, max_rows=100)
                self.assertLess(time.monotonic() - t0, 2.0)
                self.assertEqual(res_write, 0)
            finally:
                locker.execute("ROLLBACK")
                locker.close()

            if os.name == "posix":
                target = root / "real_target.sqlite3"
                target.write_text("keep", encoding="utf-8")
                link = root / "sym.sqlite3"
                link.symlink_to(target)
                sym_store = cache_mod._PrMetaSqliteStore(link)
                self.assertEqual(sym_store.store_batch(repo, [(501, stamp.stamp_hash, payload)], ttl_seconds=3600, max_rows=100), 0)
                self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_graphql_issue_verifier_prewarming_and_custom_verifier_preserved(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"

        class _RetryGH:
            def __init__(self) -> None:
                self.repo = repo
                self.rest_calls: List[Sequence[str]] = []

            def _run_with_transient_retry(self, args: Sequence[str], **_kw: Any) -> str:
                self.rest_calls.append(args)
                return json.dumps({"number": 604})

        gh = _RetryGH()
        verifier = make_github_issue_verifier(gh)
        assert verifier is not None
        pr_payloads = {
            600: {
                "title": "fix(ci): refs #601, #602, #603, #604",
                "body": "",
                "closingIssuesReferences": [],
            },
        }

        def fake_gql(_args: Sequence[str], _t: int) -> Tuple[int, str]:
            return 0, json.dumps({
                "data": {
                    "repository": {
                        "i0": {"__typename": "Issue", "number": 601},
                        "i1": {"__typename": "PullRequest", "number": 602},
                        "i2": None,
                        # i3 (604) omitted -> must fall back to REST API
                    }
                }
            })

        seeded = cache_mod.prefetch_linked_issues_for_verifier(gh, repo, pr_payloads, verifier, run_cmd=fake_gql)
        self.assertEqual(seeded, 3)
        self.assertEqual(verifier(601), (True, "ok"))
        self.assertEqual(verifier(602), (False, "is_pull_request"))
        self.assertEqual(verifier(603), (False, "not_found"))
        self.assertEqual(gh.rest_calls, [])
        self.assertEqual(verifier(604), (True, "ok"))
        self.assertEqual(len(gh.rest_calls), 1)

        class _CustomGH:
            def __init__(self) -> None:
                self.repo = repo

            def verify_issue_exists(self, _n: int) -> Tuple[bool, str]:
                return True, "ok"

        custom_v = make_github_issue_verifier(_CustomGH())
        self.assertEqual(
            cache_mod.prefetch_linked_issues_for_verifier(_CustomGH(), repo, pr_payloads, custom_v, run_cmd=fake_gql),
            0,
        )

    def test_real_subprocess_sigterm_reaps_parallel_workers_and_grandchildren_then_resumes(self) -> None:
        if os.name != "posix":
            self.fail("Real-subprocess SIGTERM reaping gate must run on POSIX")
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            pr_nums = [701, 702, 703, 704, 705, 706]
            shas = _init_git_repo_with_pr_commits(git_dir, pr_nums)
            lock_file = root / "train.lock"
            db_path = root / "train.pr-meta-cache.sqlite3"
            pids_file = root / "grandchild_pids.txt"
            mode_file = root / "gh_mode.txt"
            bin_dir = root / "bin"
            bin_dir.mkdir()

            fake_gh = bin_dir / "gh"
            fake_gh.write_text(
                f"""#!{sys.executable}
import json, os, re, subprocess, sys, time
from pathlib import Path
args = sys.argv[1:]
mode = Path({str(mode_file)!r}).read_text(encoding="utf-8").strip()
if args[:2] == ["api", "graphql"]:
    query = args[-1]
    repo_data = {{}}
    for m in re.finditer(r"(p\\d+):\\s*issueOrPullRequest\\(number:\\s*(\\d+)\\)", query):
        alias, pn = m.group(1), int(m.group(2))
        repo_data[alias] = {{
            "__typename": "PullRequest", "number": pn, "updatedAt": "2026-12-28T04:42:55Z",
            "state": "MERGED", "mergedAt": "2026-12-28T04:42:55Z",
            "headRefOid": "a" * 40, "baseRefName": "release/2026-12-29", "isDraft": False,
            "mergeCommit": {{"oid": "b" * 40}},
            "labels": {{"pageInfo": {{"hasNextPage": False}}, "nodes": [{{"name": "ready-for-release"}}]}},
            "comments": {{"totalCount": 0, "pageInfo": {{"hasNextPage": False}}, "nodes": []}},
            "closingIssuesReferences": {{"pageInfo": {{"hasNextPage": False}}, "nodes": []}},
            "commits": {{"nodes": [{{"commit": {{"statusCheckRollup": None}}}}]}},
        }}
    print(json.dumps({{"data": {{"repository": repo_data}}}}))
    sys.exit(0)
if args[:2] == ["pr", "view"]:
    pn = int(args[2])
    if mode == "hang_with_grandchild":
        gc = subprocess.Popen(["sleep", "60"])
        with open({str(pids_file)!r}, "a", encoding="utf-8") as fh:
            fh.write(f"{{os.getpid()}}\\n{{gc.pid}}\\n")
            fh.flush()
        gc.wait()
        sys.exit(0)
    if mode == "fail_if_called":
        print("unexpected gh pr view on warm cache", file=sys.stderr)
        sys.exit(9)
    print(json.dumps({{
        "number": pn, "title": f"fix: #{{pn}}", "body": "", "headRefOid": "a" * 40,
        "createdAt": "2026-12-28T04:00:00Z", "updatedAt": "2026-12-28T04:42:55Z",
        "isDraft": False, "labels": [{{"name": "ready-for-release"}}],
        "statusCheckRollup": [], "comments": [], "baseRefName": "release/2026-12-29",
        "state": "MERGED", "mergedAt": "2026-12-28T04:42:55Z",
        "mergeCommit": {{"oid": "b" * 40}}, "closingIssuesReferences": [], "files": [],
    }}))
    sys.exit(0)
sys.exit(1)
""",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)

            driver = root / "driver.py"
            driver.write_text(
                f"""import json, sys
sys.path.insert(0, {str(_CI_DIR)!r})
from release_train_common import IntegrationLookupCache
from release_train_github import GitHubCLI
from release_train_signal_guard import RunCancelledError, ShutdownSignalGuard
from _release_train_pr_meta_cache import prefetch_pr_metadata_for_audit

gh = GitHubCLI({repo!r})
lc = IntegrationLookupCache()
try:
    with ShutdownSignalGuard():
        st = prefetch_pr_metadata_for_audit(gh, {repo!r}, {str(git_dir)!r}, {shas!r}, set(), lc, lock_file={str(lock_file)!r})
except RunCancelledError:
    sys.exit(143)
print(json.dumps(st))
""",
                encoding="utf-8",
            )

            env = dict(os.environ)
            env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
            env["AIMBA_PR_META_PREFETCH_WORKERS"] = "4"

            # Phase 1: Real SIGTERM mid-prefetch must reap all workers & grandchildren promptly.
            mode_file.write_text("hang_with_grandchild", encoding="utf-8")
            proc = subprocess.Popen([sys.executable, str(driver)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + 10.0
            recorded: List[int] = []
            while time.monotonic() < deadline:
                if pids_file.exists():
                    recorded = [int(ln) for ln in pids_file.read_text(encoding="utf-8").splitlines() if ln.strip().isdigit()]
                    if len(recorded) >= 4:
                        break
                time.sleep(0.05)
            self.assertGreaterEqual(len(recorded), 4, f"Expected >=2 workers + grandchildren spawned, got {recorded}")

            t_sig = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            _, stderr_out = proc.communicate(timeout=8.0)
            self.assertLess(time.monotonic() - t_sig, 5.0, f"SIGTERM shutdown took too long: {stderr_out}")
            self.assertEqual(proc.returncode, 143, f"Expected RunCancelledError exit 143, got {proc.returncode}: {stderr_out}")

            # Verify every single worker and grandchild PID is dead.
            all_pids = sorted(set(int(ln) for ln in pids_file.read_text(encoding="utf-8").splitlines() if ln.strip().isdigit()))
            reap_deadline = time.monotonic() + 3.0
            while time.monotonic() < reap_deadline:
                alive = []
                for pid in all_pids:
                    try:
                        os.kill(pid, 0)
                        alive.append(pid)
                    except ProcessLookupError:
                        pass
                if not alive:
                    break
                time.sleep(0.05)
            self.assertEqual(alive, [], f"Leaked child/grandchild PIDs after SIGTERM: {alive}")

            # Phase 2: Restart-resume populates and persists cleanly.
            mode_file.write_text("normal", encoding="utf-8")
            r2 = subprocess.run([sys.executable, str(driver)], env=env, capture_output=True, text=True, timeout=15, check=True)
            st2 = json.loads(r2.stdout.strip().splitlines()[-1])
            self.assertEqual(st2["prefetched"], 6)
            self.assertEqual(st2["persisted"], 6)
            with sqlite3.connect(str(db_path)) as conn:
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")

            # Phase 3: Warm restart hits 100% SQLite cache with zero gh pr view calls.
            mode_file.write_text("fail_if_called", encoding="utf-8")
            r3 = subprocess.run([sys.executable, str(driver)], env=env, capture_output=True, text=True, timeout=15, check=True)
            st3 = json.loads(r3.stdout.strip().splitlines()[-1])
            self.assertEqual(st3["cache_hits"], 6)
            self.assertEqual(st3["cache_misses"], 0)
            self.assertEqual(st3["prefetched"], 0)

    def test_non_github_cli_and_patched_retry_skip_real_graphql_subprocess(self) -> None:
        from release_train_common import PR_METADATA_JSON_FIELDS as common_fields
        from release_train_github import GitHubCLI, PR_METADATA_JSON_FIELDS as gh_fields

        self.assertEqual(cache_mod.PR_METADATA_JSON_FIELDS, common_fields)
        self.assertEqual(gh_fields, common_fields)
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            git_dir = Path(td) / "repo"
            git_dir.mkdir()
            shas = _init_git_repo_with_pr_commits(git_dir, [801])

            fake_gh = _FakeGH(repo, {801: _make_gh_pr_view_payload(801)})
            with mock.patch.object(cache_mod, "_run_cancellable_cmd", side_effect=AssertionError("must not spawn gh")):
                st_fake = cache_mod.prefetch_pr_metadata_for_audit(
                    fake_gh, repo, str(git_dir), shas, set(), IntegrationLookupCache(), env={},
                )
            self.assertEqual(st_fake["total"], 0)
            self.assertEqual(fake_gh.calls, [])

            real_gh = GitHubCLI(repo)
            real_gh._run_with_transient_retry = lambda *a, **kw: "{}"  # type: ignore[method-assign]
            self.assertFalse(cache_mod._can_use_direct_single_attempt_pr_view(real_gh))
            with mock.patch.object(cache_mod, "_run_cancellable_cmd", side_effect=AssertionError("must not spawn gh")):
                st_patched = cache_mod.prefetch_pr_metadata_for_audit(
                    real_gh, repo, str(git_dir), shas, set(), IntegrationLookupCache(), env={},
                )
            self.assertEqual(st_patched["total"], 0)

    def test_concurrent_open_init_does_not_drop_committed_rows(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "concurrent.sqlite3"
            barrier = threading.Barrier(6)
            errors: List[BaseException] = []
            stamps: Dict[int, Any] = {}
            for pn in range(901, 907):
                st = cache_mod._parse_stamp_node(pn, _make_pr_node(pn))
                assert st is not None
                stamps[pn] = st

            def _worker(pn: int) -> None:
                try:
                    barrier.wait(timeout=5.0)
                    store = cache_mod._PrMetaSqliteStore(db_path)
                    written = store.store_batch(
                        repo, [(pn, stamps[pn].stamp_hash, _make_gh_pr_view_payload(pn))],
                        ttl_seconds=3600, max_rows=100,
                    )
                    if written != 1:
                        errors.append(AssertionError(f"PR #{pn} write failed: {written}"))
                except BaseException as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(pn,)) for pn in range(901, 907)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)
            self.assertEqual(errors, [])
            hits = cache_mod._PrMetaSqliteStore(db_path).load_hits(repo, stamps, ttl_seconds=3600)
            self.assertEqual(sorted(hits.keys()), list(range(901, 907)))
            with sqlite3.connect(str(db_path)) as conn:
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_recent_comment_edit_missing_is_minimized_and_ttl_zero_fail_closed(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        # Missing/None isMinimized must fail closed (not coerce via bool(None) -> False).
        stamp = cache_mod._parse_stamp_node(950, _make_pr_node(950))
        assert stamp is not None
        bad_payload = _make_gh_pr_view_payload(950)
        bad_payload["comments"][0].pop("isMinimized")
        self.assertFalse(cache_mod._payload_matches_stamp(bad_payload, stamp))

        # Comment edited within 60s settle window: seeds memory, refuses disk persist.
        fresh_ts = (datetime.now(timezone.utc) - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh_node = _make_pr_node(951, comments=(("IC_1", fresh_ts, False),))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            git_dir = root / "repo"
            git_dir.mkdir()
            shas = _init_git_repo_with_pr_commits(git_dir, [951])
            gh = _FakeGH(repo, {951: _make_gh_pr_view_payload(951)})
            lc = IntegrationLookupCache()
            st = cache_mod.prefetch_pr_metadata_for_audit(
                gh, repo, str(git_dir), shas, set(), lc, lock_file=root / "t.lock", env={},
                run_graphql_cmd=lambda _a, _t: (0, json.dumps({"data": {"repository": {"p0": fresh_node}}})),
            )
            self.assertEqual(st["prefetched"], 1)
            self.assertEqual(st["persisted"], 0)
            self.assertTrue(lc.peek_pr_metadata(951)[0])

            # ttl_seconds == 0 must not write to disk; future-skewed rows must be pruned on store_batch.
            db_path = root / "ttl_skew.sqlite3"
            store = cache_mod._PrMetaSqliteStore(db_path)
            self.assertEqual(store.store_batch(repo, [(950, stamp.stamp_hash, _make_gh_pr_view_payload(950))], ttl_seconds=0, max_rows=100), 0)
            self.assertFalse(db_path.exists())
            now = 1_700_000_000.0
            self.assertEqual(store.store_batch(repo, [(950, stamp.stamp_hash, _make_gh_pr_view_payload(950))], ttl_seconds=3600, max_rows=100, now=now + 600), 1)
            stamp2 = cache_mod._parse_stamp_node(952, _make_pr_node(952))
            assert stamp2 is not None
            self.assertEqual(store.store_batch(repo, [(952, stamp2.stamp_hash, _make_gh_pr_view_payload(952))], ttl_seconds=3600, max_rows=100, now=now), 1)
            with sqlite3.connect(str(db_path)) as conn:
                nums = [r[0] for r in conn.execute("SELECT pr_number FROM pr_meta_cache").fetchall()]
            self.assertEqual(nums, [952])


if __name__ == "__main__":
    unittest.main()
