"""Deterministic unit tests for Track C: P1-1 N+1 tail-scan deduplication and helper unification."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import chatgpt_eval_dispatch as disp
import release_approval as ra
import release_train_common as rtc
import release_train_forward_fix as ff
import release_train_integration as rti
import release_train_integration_evidence as rtie
import release_train_selection as rts
import release_train_status as status_mod


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True, timeout=60,
    )
    return proc.stdout.strip()


def _init_linear_repo(tmp: Path, n_commits: int, *, subjects: Optional[List[str]] = None) -> tuple[str, List[str]]:
    _git(tmp, "init", "-b", "main")
    _git(tmp, "config", "user.email", "test@example.com")
    _git(tmp, "config", "user.name", "Test User")
    (tmp / "base.txt").write_text("base\n", encoding="utf-8")
    _git(tmp, "add", "base.txt")
    _git(tmp, "commit", "-m", "chore: base")
    main_sha = _git(tmp, "rev-parse", "HEAD")

    _git(tmp, "checkout", "-b", "release/2026-12-10")
    shas: List[str] = []
    for i in range(n_commits):
        (tmp / f"f{i}.txt").write_text(f"v{i}\n", encoding="utf-8")
        _git(tmp, "add", f"f{i}.txt")
        msg = subjects[i] if subjects else f"feat: commit {i} (#{100 + i})"
        _git(tmp, "commit", "-m", msg)
        shas.append(_git(tmp, "rev-parse", "HEAD"))
    return main_sha, shas


def _supersedes_marker(shas: List[str]) -> Dict[str, str]:
    payload = {"supersedes_commits": shas}
    return {"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->"}


class TestP1TailScanPerformanceAndEquivalence(unittest.TestCase):
    def test_shrink_scans_only_new_window_and_caches_ancestry_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            _main, shas = _init_linear_repo(work, 10)
            comments_by_sha = {shas[7]: [_supersedes_marker([shas[3]])]}

            fetch_calls: List[int] = []
            real_is_anc = ff.is_strict_ancestor
            anc_calls: List[tuple[str, str]] = []

            def counting_fetch(sha: str) -> List[Dict[str, str]]:
                fetch_calls.append(shas.index(sha))
                return comments_by_sha.get(sha, [])

            def counting_anc(repo_dir: Optional[str], old_s: str, fix_s: str):
                anc_calls.append((old_s, fix_s))
                return real_is_anc(repo_dir, old_s, fix_s)

            with mock.patch.object(ff, "is_strict_ancestor", side_effect=counting_anc):
                selected = ff.enforce_atomic_max_commits_prefix(
                    shas, 5, repo_dir=str(work), fetch_commit_comments=counting_fetch,
                )

            self.assertEqual(selected, shas[:3])
            # Indices 5..9 scanned in iter 1, then ONLY 3..4 in iter 2; 0..2 never fetched.
            self.assertEqual(sorted(fetch_calls), [3, 4, 5, 6, 7, 8, 9])
            self.assertEqual(len(fetch_calls), len(set(fetch_calls)))
            self.assertEqual(len(anc_calls), 1)

    def test_auto_expand_right_to_left_skips_interior_commits_and_preserves_transitive_closure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            _main, shas = _init_linear_repo(work, 10)
            # Commit 6 supersedes 0; commit 8 supersedes 5 -> minimal closed prefix is shas[:9].
            comments_by_sha = {
                shas[6]: [_supersedes_marker([shas[0]])],
                shas[8]: [_supersedes_marker([shas[5]])],
            }
            fetched_indices: List[int] = []

            def counting_fetch(sha: str) -> List[Dict[str, str]]:
                fetched_indices.append(shas.index(sha))
                return comments_by_sha.get(sha, [])

            selected = ff.enforce_atomic_max_commits_prefix(
                shas, 4, repo_dir=str(work), fetch_commit_comments=counting_fetch,
            )
            self.assertEqual(selected, shas[:9])
            # Interior commits 1, 2, 3 are absorbed by [0..6] and must NEVER be fetched.
            for interior in (1, 2, 3):
                self.assertNotIn(interior, fetched_indices)
            # No commit is fetched more than once.
            self.assertEqual(len(fetched_indices), len(set(fetched_indices)))

    def test_auto_expand_hard_cap_still_raises_atomic_bundle_blocked_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            _main, shas = _init_linear_repo(work, 8)
            comments_by_sha = {shas[6]: [_supersedes_marker([shas[0]])]}
            with self.assertRaises(ff.AtomicBundleBlockedError) as ctx:
                ff.enforce_atomic_max_commits_prefix(
                    shas, 3, repo_dir=str(work),
                    fetch_commit_comments=lambda s: comments_by_sha.get(s, []),
                    atomic_bundle_max_commits=5,
                )
            self.assertEqual(ctx.exception.bundle_size, 7)
            self.assertEqual(ctx.exception.old_sha, shas[0])
            self.assertEqual(ctx.exception.fix_sha, shas[6])

    def test_fetch_tail_commit_comments_dedups_same_pr_and_shared_caches_fail_closed(self) -> None:
        sha_a = "a" * 40
        sha_b = "b" * 40
        pr_meta_calls: List[int] = []
        reverse_calls: List[str] = []

        def fake_get_pr_meta(pr_num: int) -> Any:
            pr_meta_calls.append(pr_num)
            if pr_num == 82:
                return None  # Issue #82, not a PR
            if pr_num == 200:
                return {"number": 200, "mergeCommit": {"oid": "f" * 40}, "comments": []}
            if pr_num == 201:
                return {"number": 201, "mergeCommit": {"oid": sha_a}, "comments": [{"body": "ok-a"}]}
            if pr_num == 202:
                return {"number": 202, "mergeCommit": {"oid": sha_b}, "comments": [{"body": "ok-b"}]}
            raise RuntimeError("transient network error")

        def fake_resolve(sha: str) -> Optional[int]:
            reverse_calls.append(sha)
            return {sha_a: 201, sha_b: 202}.get(sha, 200)

        pr_cache: Dict[int, Any] = {}
        rev_cache: Dict[str, Optional[int]] = {}
        c_a = ff.fetch_tail_commit_comments(
            sha_a,
            get_subject=lambda _s: "fix: part 1 (#82)",
            extract_pr_numbers=rti.extract_pr_numbers_from_commits,
            get_pr_metadata=fake_get_pr_meta,
            resolve_pr_number=fake_resolve,
            pr_metadata_cache=pr_cache,
            resolved_pr_cache=rev_cache,
        )
        c_b = ff.fetch_tail_commit_comments(
            sha_b,
            get_subject=lambda _s: "fix: part 2 (#82)",
            extract_pr_numbers=rti.extract_pr_numbers_from_commits,
            get_pr_metadata=fake_get_pr_meta,
            resolve_pr_number=fake_resolve,
            pr_metadata_cache=pr_cache,
            resolved_pr_cache=rev_cache,
        )
        self.assertEqual(c_a, [{"body": "ok-a"}])
        self.assertEqual(c_b, [{"body": "ok-b"}])
        # Issue #82 was queried only ONCE across both commits!
        self.assertEqual(pr_meta_calls.count(82), 1)

        # Same PR returned by both subject and reverse lookup with mismatched mergeCommit:
        # get_pr_metadata(200) called only ONCE, still fails closed.
        sha_c = "c" * 40
        pr_meta_calls.clear()
        with self.assertRaisesRegex(RuntimeError, "metadata mismatch"):
            ff.fetch_tail_commit_comments(
                sha_c,
                get_subject=lambda _s: "fix: bad (#200)",
                extract_pr_numbers=rti.extract_pr_numbers_from_commits,
                get_pr_metadata=fake_get_pr_meta,
                resolve_pr_number=lambda _s: 200,
            )
        self.assertEqual(pr_meta_calls, [200])

    def test_audit_and_replay_reuses_single_run_cache_across_tail_scan_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            subjects = [
                "feat: c0 (#100)",
                "feat: c1 (#101)",
                "feat: c2 without suffix",  # forces reverse PR lookup -> PR #102
                "feat: c3 (#103)",
                "fix: c4 supersedes c0 (#104)",
                "feat: c5 (#105)",
            ]
            main_sha, shas = _init_linear_repo(work, 6, subjects=subjects)
            # Create origin/release/2026-12-10 ref pointing to release tip
            _git(work, "update-ref", "refs/remotes/origin/release/2026-12-10", shas[-1])

            pr_meta_calls: List[int] = []
            reverse_calls: List[str] = []
            subject_calls: List[str] = []

            pr_by_num: Dict[int, Dict[str, Any]] = {}
            for idx, sha in enumerate(shas):
                num = 100 + idx
                comments = [_supersedes_marker([shas[0]])] if idx == 4 else []
                pr_by_num[num] = {
                    "number": num,
                    "title": subjects[idx],
                    "headRefOid": sha,
                    "createdAt": "2026-12-10T01:00:00Z",
                    "mergedAt": "2026-12-10T02:00:00Z",
                    "baseRefName": "release/2026-12-10",
                    "state": "MERGED",
                    "mergeCommit": {"oid": sha},
                    "labels": [],
                    "statusCheckRollup": [],
                    "comments": comments,
                }

            class _FakeGH:
                def _run(self, cmd: List[str], cwd: Optional[str] = None) -> str:
                    if cmd[:4] == ["git", "show", "-s", "--format=%s"]:
                        subject_calls.append(cmd[4])
                    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True, timeout=60)
                    return proc.stdout

                def _git_remote(self, subargs: List[str], cwd: Optional[str] = None) -> str:
                    return ""

                def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
                    pr_meta_calls.append(pr_number)
                    return pr_by_num.get(pr_number)

                def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
                    return []

            def fake_resolve(_repo: str, sha: str, _run_fn: Any, **_kw: Any) -> Optional[int]:
                reverse_calls.append(sha)
                return 102 if sha == shas[2] else None

            def fake_audit(commits, fetch_pr_meta, _verify_ev, **kwargs):
                verified = []
                for c in commits:
                    nums = rti.extract_pr_numbers_from_commits([c["subject"]])
                    num = nums[0] if nums else kwargs["resolve_pr_number"](c["sha"])
                    meta = fetch_pr_meta(num)
                    # Mutate returned meta to prove deepcopy isolation
                    meta["_mutated_by_audit"] = True
                    verified.append({"commit": c, "pr_number": num, "pr_meta": meta})
                return verified, []

            batch_state: Dict[str, Any] = {}
            base_sha, integrated_prs = rts.audit_and_replay_integration_branch(
                _FakeGH(),
                "oahcom/AiMemoryBrainArchitecture",
                str(work),
                main_sha,
                "release/2026-12-10",
                "staging/test",
                (),
                timeout_per_pr=10,
                integration_sess_verifier=None,
                ejected=[],
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=lambda *_a: shas[-1],
                audit_integrated_commits_fn=fake_audit,
                invoke_audit_fn=lambda fn, commits, fetch_meta, verify_ev, kw: fn(commits, fetch_meta, verify_ev, **kw),
                emit_diagnostics_fn=lambda *_a: None,
                initialize_staging_branch_fn=lambda _sb, _ms, verified, _git_fn, **_kw: (shas[4], verified, []),
                eject_replay_failures_fn=lambda *_a: None,
                resolve_pr_number_by_commit_sha_fn=fake_resolve,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                max_commits=2,
                batch_state=batch_state,
            )

            self.assertEqual(base_sha, shas[4])
            self.assertEqual([p.number for p in integrated_prs], [100, 101, 102, 103, 104])
            self.assertTrue(batch_state["partial_batch"])
            # Every PR number is queried AT MOST ONCE across tail scan + audit!
            self.assertEqual(len(pr_meta_calls), len(set(pr_meta_calls)))
            # Reverse lookup for shas[2] (without #PR suffix) called AT MOST ONCE!
            self.assertEqual(reverse_calls, [shas[2]])
            # Subject git show called AT MOST ONCE per commit SHA!
            self.assertEqual(len(subject_calls), len(set(subject_calls)))
            # Original fixture was never mutated through cache aliasing
            for meta in pr_by_num.values():
                self.assertNotIn("_mutated_by_audit", meta)


class TestIntegrationLookupCacheFailClosed(unittest.TestCase):
    def test_exceptions_are_never_cached_and_payloads_are_deepcopied(self) -> None:
        cache = rtc.IntegrationLookupCache()
        calls = 0

        def flaky_fetcher(pr_num: int) -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("transient github 502")
            return {"number": pr_num, "comments": [{"body": "hello"}]}

        with self.assertRaisesRegex(RuntimeError, "502"):
            cache.get_pr_metadata(42, flaky_fetcher)
        first = cache.get_pr_metadata(42, flaky_fetcher)
        first["comments"].append({"body": "mutated"})
        second = cache.get_pr_metadata(42, flaky_fetcher)
        self.assertEqual(calls, 2)
        self.assertEqual(second["comments"], [{"body": "hello"}])


class TestHelperDeduplication(unittest.TestCase):
    def test_shared_comment_extractors_match_all_callers(self) -> None:
        self.assertIs(ff._comment_body, rtc.extract_comment_body)
        self.assertIs(rtie._comment_body, rtc.extract_comment_body)
        self.assertEqual(rtc.extract_comment_body("plain"), "plain")
        self.assertEqual(rtc.extract_comment_body({"body": "from-dict"}), "from-dict")
        self.assertEqual(rtc.extract_comment_body({"body": None}), "")
        self.assertEqual(rtc.extract_comment_body(123), "")

        pr = {"comments": [{"body": "a"}, "b", {"body": None}]}
        self.assertEqual(rtc.extract_pr_comment_bodies(pr), ["a", "b", ""])
        self.assertEqual(rtc.extract_pr_comment_bodies({}), [])

    def test_shared_outcome_unknown_retries_preserves_caller_contracts(self) -> None:
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": ""}), 2)
        self.assertEqual(disp._resolve_outcome_unknown_retries({"AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES": "4"}), 4)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": ""}, clear=True):
            with self.assertRaisesRegex(ValueError, "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES"):
                ra._resolve_outcome_unknown_retries(None)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES": "3"}, clear=True):
            self.assertEqual(ra._resolve_outcome_unknown_retries(None), 3)

    def test_no_duplicate_helper_defs_remain_in_scripts_ci(self) -> None:
        ci_dir = Path(__file__).resolve().parent
        comment_body_defs: List[str] = []
        for py in sorted(ci_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef) and node.name == "_comment_body":
                    comment_body_defs.append(py.name)
        self.assertEqual(comment_body_defs, [])
        status_tree = ast.parse((ci_dir / "release_train_status.py").read_text(encoding="utf-8"))
        status_fns = {n.name for n in ast.walk(status_tree) if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("_comments", status_fns)


if __name__ == "__main__":
    unittest.main()
