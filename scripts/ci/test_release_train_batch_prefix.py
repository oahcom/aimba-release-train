"""Regression tests for prefix small-batch incremental promotion (--max-commits)."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    eject_replay_failures,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_phase2 import run_phase2_promotion
from scripts.ci.release_train_selection import (
    CST,
    MAX_COMMITS_ENV_VAR,
    audit_and_replay_integration_branch,
    resolve_max_commits,
)


class LocalGit:
    def __init__(self, cwd: Path):
        self.cwd = cwd

    def run(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.cwd, text=True, capture_output=True)
        if proc.returncode:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        (self.cwd / filename).write_text(content, encoding="utf-8")
        self.run("add", filename)
        self.run("commit", "-m", message)
        return self.run("rev-parse", "HEAD")


class FakeBatchGitHub:
    def __init__(self, cwd: Path, pr_meta_by_number: Dict[int, Dict[str, Any]]):
        self.cwd = cwd
        self.pr_meta_by_number = pr_meta_by_number
        self.unlocks: List[tuple[str, bool]] = []
        self.protections: List[tuple[str, bool]] = []
        self.created_releases: List[tuple[str, str]] = []
        self.pushes: List[List[str]] = []

    def _git_remote(self, args, *, cwd=None, timeout=180):
        if args and args[0] == "push":
            self.pushes.append(list(args))
        proc = subprocess.run(
            ["git", *args], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout
        )
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args, *, cwd=None, **kwargs):
        proc = subprocess.run(args, cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Dict[str, Any]:
        meta = dict(self.pr_meta_by_number[pr_number])
        meta.setdefault(
            "closingIssuesReferences",
            [{"number": 9000 + pr_number, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}],
        )
        return meta

    def get_check_runs(self, sha: str) -> List[Dict[str, Any]]:
        return []

    def verify_issue_exists(self, issue_number: int) -> tuple[bool, str]:
        return (True, "ok")

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, allow_force_push))
        yield

    def ensure_branch(self, branch: str, sha: str):
        check = subprocess.run(
            ["git", "ls-remote", "--heads", "origin", branch],
            cwd=self.cwd, text=True, capture_output=True,
        )
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])

    def reconcile_integration_release_protection(self, branch: str, checks, *, locked=False):
        self.protections.append((branch, locked))

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        self.created_releases.append((tag, sha))
        return tag


class ResolveMaxCommitsTest(unittest.TestCase):
    def test_defaults_and_env_override(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(resolve_max_commits(), 0)
            self.assertEqual(resolve_max_commits(None), 0)
        with mock.patch.dict(os.environ, {MAX_COMMITS_ENV_VAR: "10"}, clear=True):
            self.assertEqual(resolve_max_commits(), 10)
            self.assertEqual(resolve_max_commits(None), 10)
            self.assertEqual(resolve_max_commits(4), 4)
            self.assertEqual(resolve_max_commits(0), 0)

    def test_invalid_values_fail_closed(self) -> None:
        for bad in (-1, -100, True, False, "5"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                resolve_max_commits(bad)  # type: ignore[arg-type]
        for bad_env in ("-1", "abc", "10.5", "1e2"):
            with self.subTest(bad_env=bad_env):
                with mock.patch.dict(os.environ, {MAX_COMMITS_ENV_VAR: bad_env}, clear=True):
                    with self.assertRaises(ValueError):
                        resolve_max_commits(None)

    def test_cli_flag_and_env_wired_to_run_release_train(self) -> None:
        with (
            mock.patch.dict(os.environ, {MAX_COMMITS_ENV_VAR: "10"}, clear=True),
            mock.patch.object(rt, "check_github_rate_limit_budget"),
            mock.patch.object(rt, "run_release_train", return_value={"mode": "dry_run"}) as run_mock,
        ):
            rc = rt.main(["--dry-run"])
            self.assertEqual(rc, 0)
            self.assertEqual(run_mock.call_args.kwargs["max_commits"], 10)

            rc2 = rt.main(["--dry-run", "--max-commits", "3"])
            self.assertEqual(rc2, 0)
            self.assertEqual(run_mock.call_args.kwargs["max_commits"], 3)


class PrefixBatchPromotionIntegrationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-batch-prefix-")
        self.root = Path(self.temp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git = LocalGit(self.work)
        self.git.run("config", "user.name", "AMBA Test")
        self.git.run("config", "user.email", "amba-test@example.invalid")
        self.base = self.git.commit("base.txt", "base\n", "base commit")
        self.git.run("remote", "add", "origin", str(self.bare))
        self.git.run("push", "origin", "main")

        self.today = "release/2026-12-08"
        self.next = "release/2026-12-09"
        self.git.run("checkout", "-b", self.today)
        self.commits: List[str] = []
        self.pr_meta: Dict[int, Dict[str, Any]] = {}
        for idx in range(1, 6):
            pr_num = 100 + idx
            sha = self.git.commit(f"f{idx}.txt", f"payload-{idx}\n", f"feat: change {idx} (#{pr_num})")
            self.commits.append(sha)
            self.pr_meta[pr_num] = {
                "number": pr_num,
                "title": f"feat: change {idx}",
                "state": "MERGED",
                "mergedAt": f"2026-12-08T0{idx}:00:00Z",
                "baseRefName": self.today,
                "headRefOid": sha,
                "mergeCommit": {"oid": sha},
                "createdAt": f"2026-12-08T0{idx}:00:00Z",
                "labels": [],
                "comments": [],
                "statusCheckRollup": [],
            }
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        self.lock_path = self.root / "release.lock"
        self.gh = FakeBatchGitHub(self.work, self.pr_meta)
        self.same_day_now = datetime(2026, 12, 8, 14, 0, tzinfo=CST)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _remote_sha(self, branch: str) -> str:
        out = subprocess.run(
            ["git", "--git-dir", str(self.bare), "rev-parse", f"refs/heads/{branch}"],
            check=True, text=True, capture_output=True,
        ).stdout.strip()
        return out

    def _write_cp(self, path: Path, tx: Dict[str, Any]) -> None:
        path.with_suffix(path.suffix + ".tx.json").write_text(json.dumps(tx), encoding="utf-8")

    def _clear_cp(self, path: Path) -> None:
        path.with_suffix(path.suffix + ".tx.json").unlink(missing_ok=True)

    def _run_audit_batch(self, main_sha: str, max_commits: int) -> tuple[str, List[Any], Dict[str, Any]]:
        batch_state: Dict[str, Any] = {}
        ejected: List[Dict[str, Any]] = []
        staging = self.today.replace("release/", "release-staging/", 1)
        with mock.patch(
            "release_train_evidence.verify_rebased_review_evidence",
            return_value=(True, "ok", "exact"),
        ):
            base_sha, prs = audit_and_replay_integration_branch(
                self.gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.work),
                main_sha,
                self.today,
                staging,
                ("rust-workspace-test",),
                timeout_per_pr=60,
                integration_sess_verifier=None,
                ejected=ejected,
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=eject_replay_failures,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                max_commits=max_commits,
                batch_state=batch_state,
            )
        self.assertEqual(ejected, [])
        return base_sha, prs, batch_state

    def test_max_commits_zero_promotes_all_five_commits_backward_compat(self) -> None:
        target_sha, prs, state = self._run_audit_batch(self.base, max_commits=0)
        self.assertEqual([p.number for p in prs], [101, 102, 103, 104, 105])
        self.assertEqual(target_sha, self.commits[4])
        self.assertEqual(
            state,
            {"partial_batch": False, "total_pending_commits": 5, "selected_commits": 5,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        tx = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "today_branch": self.today,
            "next_branch": self.next,
            "tag_base": "v2026.12.08",
            "main_before": self.base,
            "target_sha": target_sha,
            "partial_batch": state["partial_batch"],
            "release_notes": "full batch",
            "completed_stages": [],
        }
        run_phase2_promotion(
            self.gh, str(self.work), tx, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        self.assertEqual(self._remote_sha("main"), self.commits[4])
        self.assertEqual(self._remote_sha(self.today), self.commits[4])

    def test_max_commits_two_slices_prefix_preserves_remaining_three_and_relays(self) -> None:
        # Batch 1: promote earliest 2 commits (101, 102); preserve 103, 104, 105 on today_branch.
        target1, prs1, state1 = self._run_audit_batch(self.base, max_commits=2)
        self.assertEqual([p.number for p in prs1], [101, 102])
        self.assertEqual(target1, self.commits[1])
        self.assertEqual(
            state1,
            {"partial_batch": True, "total_pending_commits": 5, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        tx1 = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "today_branch": self.today,
            "next_branch": self.next,
            "tag_base": "v2026.12.08",
            "main_before": self.base,
            "target_sha": target1,
            "partial_batch": state1["partial_batch"],
            "release_notes": "batch 1",
            "completed_stages": [],
        }
        run_phase2_promotion(
            self.gh, str(self.work), tx1, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        self.assertEqual(self._remote_sha("main"), self.commits[1])
        self.assertEqual(self._remote_sha(self.today), self.commits[4])
        # Must NOT have pushed to today_branch (preserving remaining 3 commits).
        today_pushes = [p for p in self.gh.pushes if any(self.today in arg for arg in p)]
        self.assertEqual(today_pushes, [])
        self.assertEqual(self.gh.protections[-1], (self.today, False))

        # Batch 2: next run automatically relays commits 103, 104 while preserving 105.
        target2, prs2, state2 = self._run_audit_batch(self.commits[1], max_commits=2)
        self.assertEqual([p.number for p in prs2], [103, 104])
        self.assertEqual(target2, self.commits[3])
        self.assertEqual(
            state2,
            {"partial_batch": True, "total_pending_commits": 3, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        tx2 = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "today_branch": self.today,
            "next_branch": self.next,
            "tag_base": "v2026.12.08",
            "main_before": self.commits[1],
            "target_sha": target2,
            "partial_batch": state2["partial_batch"],
            "release_notes": "batch 2",
            "completed_stages": [],
        }
        run_phase2_promotion(
            self.gh, str(self.work), tx2, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        self.assertEqual(self._remote_sha("main"), self.commits[3])
        self.assertEqual(self._remote_sha(self.today), self.commits[4])

        # Batch 3: final commit 105 completes the queue (partial_batch=False).
        target3, prs3, state3 = self._run_audit_batch(self.commits[3], max_commits=2)
        self.assertEqual([p.number for p in prs3], [105])
        self.assertEqual(target3, self.commits[4])
        self.assertEqual(
            state3,
            {"partial_batch": False, "total_pending_commits": 1, "selected_commits": 1,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )

    def test_non_linear_merge_history_batches_only_first_parent_prefix(self) -> None:
        # A side-branch commit is reachable from today's release branch only through
        # a real merge commit; it must not become an independent batch item.
        self.git.run("checkout", "-b", "side-branch", self.commits[1])
        side_sha = self.git.commit("side.txt", "side payload\n", "side work without a release PR")
        self.git.run("checkout", self.today)
        self.git.run("merge", "--no-ff", "side-branch", "-m", "feat: merge side work (#106)")
        merge_sha = self.git.run("rev-parse", "HEAD")
        self.pr_meta[106] = {
            "number": 106,
            "title": "feat: merge side work",
            "state": "MERGED",
            "mergedAt": "2026-12-08T06:00:00Z",
            "baseRefName": self.today,
            "headRefOid": side_sha,
            "mergeCommit": {"oid": merge_sha},
            "createdAt": "2026-12-08T06:00:00Z",
            "labels": [],
            "comments": [],
            "statusCheckRollup": [],
        }
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")

        target1, prs1, state1 = self._run_audit_batch(self.base, max_commits=2)
        self.assertEqual([pr.number for pr in prs1], [101, 102])
        self.assertEqual(target1, self.commits[1])
        self.assertEqual(
            state1,
            {"partial_batch": True, "total_pending_commits": 6, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )

        target2, prs2, state2 = self._run_audit_batch(self.commits[1], max_commits=2)
        self.assertEqual([pr.number for pr in prs2], [103, 104])
        self.assertEqual(target2, self.commits[3])
        self.assertEqual(
            state2,
            {"partial_batch": True, "total_pending_commits": 4, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )

        target3, prs3, state3 = self._run_audit_batch(self.commits[3], max_commits=2)
        self.assertEqual([pr.number for pr in prs3], [105, 106])
        self.assertEqual(target3, merge_sha)
        self.assertEqual(
            state3,
            {"partial_batch": False, "total_pending_commits": 2, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        self.assertNotIn(side_sha, [self.base, *self.commits, merge_sha])

    def test_partial_batch_replay_after_main_hotfix_never_force_rewinds_today_branch(self) -> None:
        # Advance main with an independent hotfix so staging must cherry-pick replay C1, C2.
        hotfix_sha = self.git.commit("hotfix.txt", "urgent hotfix\n", "fix: hotfix on main")
        self.git.run("push", "origin", "main")

        target_sha, prs, state = self._run_audit_batch(hotfix_sha, max_commits=2)
        self.assertEqual([p.number for p in prs], [101, 102])
        self.assertNotEqual(target_sha, self.commits[1])  # Replayed on top of hotfix_sha.
        self.assertTrue(state["partial_batch"])
        self.assertEqual(state["total_pending_commits"], 5)
        self.assertEqual(state["selected_commits"], 2)

        tx = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "today_branch": self.today,
            "next_branch": self.next,
            "tag_base": "v2026.12.08",
            "main_before": hotfix_sha,
            "target_sha": target_sha,
            "partial_batch": True,
            "release_notes": "replayed partial batch",
            "completed_stages": [],
        }
        run_phase2_promotion(
            self.gh, str(self.work), tx, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        # main advances to replayed prefix; today_branch converges via merge main without force-push!
        self.assertEqual(self._remote_sha("main"), target_sha)
        converged_today = self._remote_sha(self.today)
        self.git.run("fetch", "origin", self.today)
        parents = self.git.run("rev-list", "--parents", "-n", "1", converged_today).split()[1:]
        self.assertEqual(parents, [self.commits[4], target_sha])
        force_pushes = [p for p in self.gh.pushes if any("--force" in arg for arg in p)]
        self.assertEqual(force_pushes, [])
        self.assertNotIn((self.today, True), self.gh.unlocks)
        self.assertEqual(self.gh.protections[-1], (self.today, False))

        # Next run: main is now an ancestor of release HEAD, but the whole descendant branch needs
        # 3 audited commits (remaining [103, 104, 105]) while --max-commits=2. The cap-exceeding
        # DAG-safe expansion must fail closed: replay the audited prefix, no bridge, and leave 105
        # queued instead of silently promoting more commits than the operator allowed.
        target2, prs2, state2 = self._run_audit_batch(target_sha, max_commits=2)
        self.assertEqual([p.number for p in prs2], [103, 104])
        self.assertTrue(state2["partial_batch"])
        self.assertEqual(state2["selected_commits"], 2)
        self.assertEqual(state2["total_pending_commits"], 3)
        self.assertNotEqual(target2, self._remote_sha(self.today))
        self.assertNotIn("cut_expansion", state2)
        self.assertFalse(state2["full_branch_fast_forward"])

        # Cross-midnight check: past release date keeps today_branch locked after partial batch.
        after_midnight = datetime(2026, 12, 9, 0, 5, tzinfo=CST)
        tx_late = dict(tx, completed_stages=[])
        run_phase2_promotion(
            self.gh, str(self.work), tx_late, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=after_midnight,
        )
        self.assertEqual(self.gh.protections[-1], (self.today, True))

        # Dropping the cut must not starve the queue: batch 2 promotes 103+104, and the next run
        # promotes 105 without ever exceeding --max-commits.
        tx2 = dict(tx, main_before=target_sha, target_sha=target2)
        run_phase2_promotion(
            self.gh, str(self.work), tx2, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        self.assertEqual(self._remote_sha("main"), target2)
        target3, prs3, state3 = self._run_audit_batch(target2, max_commits=2)
        self.assertEqual([p.number for p in prs3], [105])
        self.assertFalse(state3["partial_batch"])
        self.assertEqual(state3["selected_commits"], 1)
        # No bridge either: today's tip carries the convergence merge, which is not part of the
        # audited batch, so 105 is replayed commit-by-commit instead of fast-forwarding to it.
        self.assertNotEqual(target3, self._remote_sha(self.today))

    def test_fake_trailer_with_python_indentation_change_does_not_skip_commit(self) -> None:
        self.git.run("checkout", self.today)
        original_sha = self.git.commit(
            "indent_sensitive.py", "def f():\n        return 1\n", "feat: add python function (#106)"
        )
        self.commits.append(original_sha)
        self.pr_meta[106] = {
            "number": 106, "title": "feat: add python function", "state": "MERGED",
            "mergedAt": "2026-12-08T06:00:00Z", "baseRefName": self.today,
            "headRefOid": original_sha, "mergeCommit": {"oid": original_sha},
            "createdAt": "2026-12-08T06:00:00Z", "labels": [], "comments": [],
            "statusCheckRollup": [],
        }
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        hotfix_sha = self.git.commit(
            "indent_sensitive.py", "def f():\n            return 1\n",
            f"fix: forged whitespace-equivalent trailer\n\n(cherry picked from commit {original_sha})",
        )
        self.git.run("push", "origin", "main")

        def patch_id(sha: str, mode: str) -> str:
            patch = subprocess.run(
                ["git", "show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary", sha],
                cwd=self.work, text=True, capture_output=True, check=True,
            ).stdout
            return subprocess.run(
                ["git", "patch-id", f"--{mode}"], cwd=self.work, input=patch,
                text=True, capture_output=True, check=True,
            ).stdout.split()[0]

        self.assertEqual(patch_id(original_sha, "stable"), patch_id(hotfix_sha, "stable"))
        self.assertNotEqual(patch_id(original_sha, "verbatim"), patch_id(hotfix_sha, "verbatim"))

        target, prs, state = self._run_audit_batch(hotfix_sha, max_commits=2)
        self.assertEqual([pr.number for pr in prs], [101, 102])
        self.assertTrue(state["partial_batch"])
        self.assertEqual(state["total_pending_commits"], 6)
        self.assertEqual(state["selected_commits"], 2)
        self.assertNotEqual(target, original_sha)

    def test_hotfix_divergence_two_rounds_skip_only_provenance_marked_replays(self) -> None:
        # Keep this fixture to the four commits under test (C1..C4).
        self.git.run("push", "--force", "origin", f"{self.commits[3]}:refs/heads/{self.today}")
        hotfix_sha = self.git.commit("hotfix.txt", "urgent hotfix\n", "fix: hotfix on main")
        self.git.run("push", "origin", "main")

        first_target, first_prs, first_state = self._run_audit_batch(hotfix_sha, max_commits=2)
        self.assertEqual([pr.number for pr in first_prs], [101, 102])
        self.assertTrue(first_state["partial_batch"])
        self.assertEqual(first_state["total_pending_commits"], 4)
        self.assertEqual(self._remote_sha(self.today), self.commits[3])

        # Model Phase 2 publishing the replayed first prefix to main while preserving release.
        self.git.run("push", "origin", f"{first_target}:refs/heads/main")
        second_target, second_prs, second_state = self._run_audit_batch(first_target, max_commits=2)

        self.assertEqual([pr.number for pr in second_prs], [103, 104])
        self.assertFalse(second_state["partial_batch"])
        self.assertEqual(second_state["total_pending_commits"], 2)
        self.assertEqual(second_state["selected_commits"], 2)
        self.assertEqual(self._remote_sha(self.today), self.commits[3])
        first_batch_messages = self.git.run("log", "--first-parent", "--format=%B", f"{hotfix_sha}..{first_target}")
        self.assertIn("cherry picked from commit " + self.commits[0], first_batch_messages)
        self.assertIn("cherry picked from commit " + self.commits[1], first_batch_messages)
        self.assertEqual(self.git.run("merge-base", "--is-ancestor", first_target, second_target), "")
        for filename in ("f1.txt", "f2.txt", "f3.txt", "f4.txt"):
            self.assertEqual((self.work / filename).read_text(encoding="utf-8"), f"payload-{filename[1]}\n")

    def test_non_linear_merge_dag_after_main_hotfix_relays_without_ejection(self) -> None:
        # Build a non-linear merge commit on today_branch, then diverge main with a hotfix.
        # Batch 1 replays C1 + merge(M2) via `cherry-pick -x -m 1`; Batch 2 skips both via
        # provenance and replays C3 without ejecting any PR.
        self.git.run("checkout", "-B", self.today, self.commits[0])
        self.git.run("checkout", "-b", "side-hotfix-dag", self.commits[0])
        side_sha = self.git.commit("side_merge.txt", "side-dag-payload\n", "side branch work")
        self.git.run("checkout", self.today)
        self.git.run("merge", "--no-ff", "side-hotfix-dag", "-m", "feat: merge side dag (#202)")
        merge_sha = self.git.run("rev-parse", "HEAD")
        c3_sha = self.git.commit("after_merge.txt", "after-merge-payload\n", "feat: after merge (#203)")
        self.pr_meta[202] = {
            "number": 202, "title": "feat: merge side dag", "state": "MERGED",
            "mergedAt": "2026-12-08T02:30:00Z", "baseRefName": self.today,
            "headRefOid": side_sha, "mergeCommit": {"oid": merge_sha},
            "createdAt": "2026-12-08T02:30:00Z", "labels": [], "comments": [], "statusCheckRollup": [],
        }
        self.pr_meta[203] = {
            "number": 203, "title": "feat: after merge", "state": "MERGED",
            "mergedAt": "2026-12-08T03:30:00Z", "baseRefName": self.today,
            "headRefOid": c3_sha, "mergeCommit": {"oid": c3_sha},
            "createdAt": "2026-12-08T03:30:00Z", "labels": [], "comments": [], "statusCheckRollup": [],
        }
        self.git.run("push", "--force", "origin", self.today)
        self.git.run("checkout", "main")
        hotfix_sha = self.git.commit("hotfix_dag.txt", "hotfix\n", "fix: main hotfix before merge replay")
        self.git.run("push", "origin", "main")

        target1, prs1, state1 = self._run_audit_batch(hotfix_sha, max_commits=2)
        self.assertEqual([pr.number for pr in prs1], [101, 202])
        self.assertEqual(
            state1,
            {"partial_batch": True, "total_pending_commits": 3, "selected_commits": 2,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        self.git.run("push", "origin", f"{target1}:refs/heads/main")

        target2, prs2, state2 = self._run_audit_batch(target1, max_commits=2)
        self.assertEqual([pr.number for pr in prs2], [203])
        self.assertEqual(
            state2,
            {"partial_batch": False, "total_pending_commits": 1, "selected_commits": 1,
             "structural_skip_commits": 0, "structural_skip_shas": []},
        )
        self.assertEqual((self.work / "side_merge.txt").read_text(encoding="utf-8"), "side-dag-payload\n")
        self.assertEqual((self.work / "after_merge.txt").read_text(encoding="utf-8"), "after-merge-payload\n")
        log_body = self.git.run("log", "--first-parent", "--format=%B", f"{hotfix_sha}..{target2}")
        self.assertIn(f"(cherry picked from commit {merge_sha})", log_body)

    def test_partial_batch_checkpoint_recovery_preserves_today_branch(self) -> None:
        # Simulate crash after main_pushed with partial_batch=True persisted in checkpoint.
        hotfix_sha = self.git.commit("hotfix_rec.txt", "hotfix\n", "fix: hotfix for recovery")
        self.git.run("push", "origin", "main")
        target1, _prs1, _state1 = self._run_audit_batch(hotfix_sha, max_commits=2)
        self.git.run("push", "origin", f"{target1}:refs/heads/main")
        recovered_tx = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "today_branch": self.today,
            "next_branch": self.next,
            "tag_base": "v2026.12.08",
            "main_before": hotfix_sha,
            "target_sha": target1,
            "partial_batch": True,
            "release_notes": "recovered partial batch",
            "completed_stages": ["main_pushed"],
        }
        run_phase2_promotion(
            self.gh, str(self.work), recovered_tx, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.same_day_now,
        )
        self.assertEqual(self._remote_sha("main"), target1)
        converged_today = self._remote_sha(self.today)
        self.git.run("fetch", "origin", self.today)
        parents = self.git.run("rev-list", "--parents", "-n", "1", converged_today).split()[1:]
        self.assertEqual(parents, [self.commits[4], target1])
        self.assertFalse(any(any("--force" in arg for arg in p) for p in self.gh.pushes))
        self.assertNotIn((self.today, True), self.gh.unlocks)

    def test_partial_batch_cut_convergence_aligns_and_fails_closed(self) -> None:
        self.git.run("checkout", "-B", self.today, self.base)
        c1 = self.git.commit("iso.txt", "v1\n", "feat: iso v1 (#101)")
        c2 = self.git.commit("iso.txt", "v2\n", "feat: iso v2 (#102)")
        c3 = self.git.commit("shared.txt", "v1\n", "feat: shared v1 (#103)")
        c4 = self.git.commit("shared.txt", "v2\n", "feat: shared v2 (#104)")
        for pr, sha in ((101, c1), (102, c2), (103, c3), (104, c4)):
            self.pr_meta[pr]["headRefOid"] = sha
            self.pr_meta[pr]["mergeCommit"] = {"oid": sha}
        self.git.run("push", "--force", "origin", self.today)
        self.git.run("checkout", "main")
        hf = self.git.commit("hotfix_conv.txt", "hf\n", "fix: hotfix")
        self.git.run("push", "origin", "main")
        staging = self.today.replace("release/", "release-staging/", 1)

        def _run(max_c: int, unverified: set[int] | None = None, isolate: bool = False):
            st: Dict[str, Any] = {}
            ej: List[Dict[str, Any]] = []
            conv: List[str] = []
            rej: List[Dict[str, Any]] = []
            uv = unverified or set()
            with mock.patch(
                "release_train_evidence.verify_rebased_review_evidence",
                side_effect=lambda *_a, **kw: (False, "missing", "none") if kw.get("pr_number") in uv else (True, "ok", "exact"),
            ):
                sha, prs = audit_and_replay_integration_branch(
                    self.gh, "oahcom/AiMemoryBrainArchitecture", str(self.work), hf, self.today, staging,
                    ("rust-workspace-test",), timeout_per_pr=60, integration_sess_verifier=None, ejected=ej,
                    push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=rt._invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_kw: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda _g, items, *_a, **_k: rej.extend(items),
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                    wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                    max_commits=max_c, batch_state=st, isolate_unverified=isolate, convergence_ref_out=conv,
                )
            return sha, prs, st, ej, rej, conv

        # Contiguous partial batch: aligns convergence_ref to cut_sha (c1), 0 conflicts.
        _sha, prs, st, ej, rej, conv = _run(max_c=3)
        self.assertEqual(([p.number for p in prs], ej, rej, st["partial_batch"], conv), ([101, 102, 103], [], [], True, [c3]))
        # Final batch (partial_batch=False): falls back to full integration_ref, conv_out empty.
        _sha2, prs2, st2, ej2, rej2, conv2 = _run(max_c=0)
        self.assertEqual(([p.number for p in prs2], ej2, rej2, st2["partial_batch"], conv2), ([101, 102, 103, 104], [], [], False, []))
        # HOL isolation: real conflict between c1 and skipped c2 (<= cut_sha) is STILL caught.
        _sha3, prs3, _st3, _ej3, rej3, conv3 = _run(max_c=2, unverified={102}, isolate=True)
        self.assertTrue(any(e.get("number") == 101 and "merge_back_conflict_with_release_branch" in str(e.get("reason", "")) for e in rej3))
        # Non-conflicting HOL isolation (c1+c2 isolated, c3 verified): aligns to cut_sha=c3, avoids false conflict with c4.
        _sha4, prs4, _st4, _ej4, rej4, conv4 = _run(max_c=1, unverified={101, 102}, isolate=True)
        self.assertEqual(([p.number for p in prs4], rej4, conv4), ([103], [], [c3]))


if __name__ == "__main__":
    unittest.main()
