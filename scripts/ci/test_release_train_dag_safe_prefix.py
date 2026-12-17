"""Real-git regression tests for DAG-safe partial batching before a merge-from-main commit."""
from __future__ import annotations

import json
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
    audit_and_replay_integration_branch,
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


class FakeGitHub:
    def __init__(self, cwd: Path, pr_meta_by_number: Dict[int, Dict[str, Any]]):
        self.cwd = cwd
        self.pr_meta_by_number = pr_meta_by_number
        self.pushes: List[List[str]] = []
        self.protections: List[tuple[str, bool]] = []
        self.created_releases: List[tuple[str, str]] = []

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


class DagSafePartialBatchTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-dag-safe-")
        self.root = Path(self.temp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git = LocalGit(self.work)
        self.git.run("config", "user.name", "AMBA Test")
        self.git.run("config", "user.email", "amba-test@example.invalid")
        self.base = self.git.commit("shared.txt", "0\n", "chore: base")
        self.git.run("remote", "add", "origin", str(self.bare))
        self.git.run("push", "origin", "main")
        self.today = "release/2026-12-08"
        self.next = "release/2026-12-09"
        self.lock_path = self.root / "release.lock"
        self.pr_meta: Dict[int, Dict[str, Any]] = {}
        self.now = datetime(2026, 12, 8, 14, 0, tzinfo=CST)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _meta(self, number: int, sha: str, title: str) -> None:
        self.pr_meta[number] = {
            "number": number, "title": title, "state": "MERGED",
            "mergedAt": "2026-12-08T02:00:00Z", "baseRefName": self.today,
            "headRefOid": sha, "mergeCommit": {"oid": sha},
            "createdAt": "2026-12-08T02:00:00Z", "labels": [], "comments": [],
            "statusCheckRollup": [],
        }

    def _release_with_merge_from_main(self, *, commit_after_merge: bool = False) -> Dict[str, str]:
        self.git.run("checkout", "-b", self.today, self.base)
        c1 = self.git.commit("shared.txt", "1\n", "feat: release one (#101)")
        self._meta(101, c1, "feat: release one")
        c2 = self.git.commit("shared.txt", "0\n", "feat: release two (#102)")
        (self.work / "a.txt").write_text("a\n", encoding="utf-8")
        self.git.run("add", "a.txt")
        self.git.run("commit", "--amend", "--no-edit")
        c2 = self.git.run("rev-parse", "HEAD")
        self._meta(102, c2, "feat: release two")
        c3 = self.git.commit("b.txt", "b\n", "feat: release three (#103)")
        self._meta(103, c3, "feat: release three")
        self.git.run("checkout", "main")
        main_sha = self.git.commit("shared.txt", "2\n", "fix: main hotfix")
        self._meta(201, main_sha, "fix: main hotfix")
        self.git.run("push", "origin", "main")
        self.git.run("checkout", self.today)
        self.git.run(
            "merge", "--no-ff", "-X", "theirs", "main",
            "-m", f"chore(release-train): merge main ({main_sha[:12]}) into {self.today}",
        )
        merge_sha = self.git.run("rev-parse", "HEAD")
        head = merge_sha
        if commit_after_merge:
            head = self.git.commit("after.txt", "after\n", "feat: after merge (#104)")
            self._meta(104, head, "feat: after merge")
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        self.gh = FakeGitHub(self.work, self.pr_meta)
        return {"main": main_sha, "merge": merge_sha, "head": head, "c1": c1, "c2": c2, "c3": c3}

    def _run_audit(self, main_sha: str, max_commits: int, staging: str = "staging-dag"):
        batch_state: Dict[str, Any] = {}
        ejected: List[Dict[str, Any]] = []
        with mock.patch(
            "release_train_evidence.verify_rebased_review_evidence",
            return_value=(True, "ok", "exact"),
        ):
            target_sha, prs = audit_and_replay_integration_branch(
                self.gh, "oahcom/AiMemoryBrainArchitecture", str(self.work),
                main_sha, self.today, staging, ("rust-workspace-test",),
                timeout_per_pr=60, integration_sess_verifier=None, ejected=ejected,
                push_staging_fn=lambda: None, fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=eject_replay_failures,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                max_commits=max_commits, batch_state=batch_state,
            )
        return target_sha, prs, batch_state, ejected

    def _write_cp(self, path: Path, tx: Dict[str, Any]) -> None:
        path.with_suffix(path.suffix + ".tx.json").write_text(json.dumps(tx), encoding="utf-8")

    def _clear_cp(self, path: Path) -> None:
        path.with_suffix(path.suffix + ".tx.json").unlink(missing_ok=True)

    def _remote_sha(self, branch: str) -> str:
        return subprocess.run(
            ["git", "--git-dir", str(self.bare), "rev-parse", f"refs/heads/{branch}"],
            check=True, text=True, capture_output=True,
        ).stdout.strip()

    def test_cut_expansion_beyond_cap_fails_closed_with_reason(self) -> None:
        shas = self._release_with_merge_from_main()
        target, prs, state, ejected = self._run_audit(shas["main"], max_commits=2)
        # Fail-Closed: no expansion, no bridge; the cap-limited prefix is replayed commit-by-commit.
        self.assertEqual([item.get("number") for item in ejected], [102])
        self.assertEqual(ejected[0].get("reason"), "cherry_pick_blocked_by_missing_ancestor")
        self.assertLessEqual(state["selected_commits"], 2)
        self.assertTrue(state["partial_batch"])
        self.assertFalse(state["full_branch_fast_forward"])
        expansion = state["cut_expansion"]
        self.assertFalse(expansion["applied"])
        self.assertEqual(expansion["reason"], "exceeds_max_commits")
        self.assertEqual(expansion["selected_before"], 2)
        self.assertEqual(expansion["selected_after"], 2)
        self.assertEqual(expansion["required_commits"], 3)
        self.assertEqual(expansion["effective_max"], 2)
        self.assertEqual([p.number for p in prs], [103])
        self.assertNotEqual(target, shas["merge"])
        self.assertEqual(state["total_pending_commits"], 3)

    def test_partial_cut_with_merge_in_middle_and_commit_after_merge(self) -> None:
        shas = self._release_with_merge_from_main(commit_after_merge=True)
        target, prs, state, ejected = self._run_audit(shas["main"], max_commits=2, staging="staging-mid")
        self.assertEqual([item.get("number") for item in ejected], [102])
        self.assertEqual(ejected[0].get("reason"), "cherry_pick_blocked_by_missing_ancestor")
        self.assertLessEqual(state["selected_commits"], 2)
        self.assertTrue(state["partial_batch"])
        self.assertFalse(state["full_branch_fast_forward"])
        expansion = state["cut_expansion"]
        self.assertFalse(expansion["applied"])
        self.assertEqual(expansion["reason"], "exceeds_max_commits")
        self.assertEqual(expansion["required_commits"], 4)
        self.assertEqual(expansion["effective_max"], 2)
        self.assertEqual([p.number for p in prs], [103, 104])
        self.assertNotEqual(target, shas["head"])

    def test_cut_expansion_skips_zero_diff_bridge_commits(self) -> None:
        earlier = "release/2026-12-07"
        self.git.run("checkout", "-b", earlier, self.base)
        r1 = self.git.commit("old.txt", "old\n", "feat: earlier release (#100)")
        self._meta(100, r1, "feat: earlier release")
        self.git.run("push", "origin", earlier)
        self.git.run("checkout", "main")
        main_sha = self.git.commit("hotfix.txt", "hotfix\n", "fix: main hotfix")
        self.git.run("push", "origin", "main")
        self.git.run("checkout", "-b", self.today, self.base)
        self.git.run("merge", "--no-ff", "--no-edit", "-m", "chore(release): bridge earlier release", earlier)
        for idx in range(1, 4):
            sha = self.git.commit(f"f{idx}.txt", f"payload-{idx}\n", f"feat: change {idx} (#{100 + idx})")
            self._meta(100 + idx, sha, f"feat: change {idx}")
        self.git.run(
            "merge", "--no-ff", "-m",
            f"chore(release-train): merge main ({main_sha[:12]}) into {self.today}", "main",
        )
        head = self.git.run("rev-parse", "HEAD")
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        self.gh = FakeGitHub(self.work, self.pr_meta)

        target, prs, state, ejected = self._run_audit(main_sha, max_commits=4, staging="staging-bridge")
        self.assertEqual(ejected, [])
        self.assertEqual([p.number for p in prs], [100, 101, 102, 103])
        self.assertEqual(target, head)
        self.assertFalse(state["partial_batch"])
        self.assertTrue(state["full_branch_fast_forward"])
        self.assertLessEqual(state["selected_commits"], 4)
        self.assertEqual(state["selected_commits"], 4)
        self.assertEqual(state["total_pending_commits"], 5)
        expansion = state["cut_expansion"]
        self.assertTrue(expansion["applied"])
        self.assertIsNone(expansion["reason"])
        self.assertEqual(expansion["selected_before"], 4)
        self.assertEqual(expansion["selected_after"], 4)
        self.assertEqual(expansion["required_commits"], 4)
        self.assertEqual(expansion["effective_max"], 4)
        self.assertEqual(self.git.run("rev-parse", "staging-bridge"), head)

        # Full-branch promotion still goes through the normal Phase 2 promotion path.
        tx = {
            "repo": "oahcom/AiMemoryBrainArchitecture", "today_branch": self.today,
            "next_branch": self.next, "tag_base": "v2026.12.08", "main_before": main_sha,
            "target_sha": target, "partial_batch": state["partial_batch"],
            "release_notes": "dag safe", "completed_stages": [],
        }
        run_phase2_promotion(
            self.gh, str(self.work), tx, self.lock_path, ("rust-workspace-test",),
            self._write_cp, self._clear_cp, lambda *_a: [], now=self.now,
        )
        self.assertEqual(self._remote_sha("main"), head)
        self.assertFalse(any(any("--force" in arg for arg in p) for p in self.gh.pushes))

    def test_diverged_branch_still_replays_partial_prefix(self) -> None:
        self.git.run("checkout", "-b", self.today, self.base)
        shas = []
        for idx in range(1, 4):
            sha = self.git.commit(f"f{idx}.txt", f"payload-{idx}\n", f"feat: change {idx} (#{100 + idx})")
            self._meta(100 + idx, sha, f"feat: change {idx}")
            shas.append(sha)
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        hotfix = self.git.commit("hotfix.txt", "hotfix\n", "fix: main hotfix")
        self.git.run("push", "origin", "main")
        self.gh = FakeGitHub(self.work, self.pr_meta)

        target, prs, state, ejected = self._run_audit(hotfix, max_commits=2, staging="staging-diverged")
        self.assertEqual(ejected, [])
        self.assertEqual([p.number for p in prs], [101, 102])
        self.assertTrue(state["partial_batch"])
        self.assertNotIn("full_branch_fast_forward", state)
        self.assertEqual(state["selected_commits"], 2)
        self.assertNotEqual(target, shas[1])
        self.assertIn(f"(cherry picked from commit {shas[1]})", self.git.run("log", "-1", "--format=%B", target))
        self.assertEqual((self.work / "hotfix.txt").read_text(encoding="utf-8"), "hotfix\n")


if __name__ == "__main__":
    unittest.main()
