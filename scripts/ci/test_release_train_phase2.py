"""Phase 2 promotion DAG and recovery tests using real temporary bare Git repositories."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest.mock import patch

from scripts.ci.release_train_integration import eject_replay_failures, initialize_staging_branch
from scripts.ci.release_train_phase2 import run_phase2_promotion
from scripts.ci.release_train_selection import CST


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
    def __init__(self, cwd: Path):
        self.cwd = cwd
        self.unlocks: list[tuple[str, bool]] = []
        self.protections: list[tuple[str, bool]] = []
        self.created_releases: list[str] = []
        self.branches: list[tuple[str, str]] = []
        self.pushes: list[list[str]] = []
        self.fetches: list[list[str]] = []

    def _git_remote(self, args, *, cwd=None, timeout=180):
        if args and args[0] == "fetch":
            self.fetches.append(list(args))
        if args and args[0] == "push":
            self.pushes.append(list(args))
        proc = subprocess.run(["git", *args], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args, *, cwd=None, **kwargs):
        proc = subprocess.run(args, cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, allow_force_push))
        yield

    def ensure_branch(self, branch: str, sha: str):
        check = subprocess.run(["git", "ls-remote", "--heads", "origin", branch], cwd=self.cwd, text=True, capture_output=True)
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])
        self.branches.append((branch, sha))

    def reconcile_integration_release_protection(self, branch: str, checks, *, locked=False):
        self.protections.append((branch, locked))

    def create_github_release(self, tag: str, sha: str, notes: str):
        self.created_releases.append(tag)
        return tag


class Phase2DAGTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="amba-phase2-")
        self.root = Path(self.temp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git = LocalGit(self.work)
        self.git.run("config", "user.name", "AMBA Test")
        self.git.run("config", "user.email", "amba-test@example.invalid")
        self.base = self.git.commit("base.txt", "base\n", "base")
        self.git.run("remote", "add", "origin", str(self.bare))
        self.git.run("push", "origin", "main")
        self.today = "release/2026-12-06"
        self.next = "release/2026-12-07"
        self.git.run("branch", self.today)
        self.git.run("push", "origin", self.today)
        self.lock_path = self.root / "release.lock"
        self.checkpoints: list[dict[str, Any]] = []
        self.cleared = False
        self.gh = FakeGitHub(self.work)

    def tearDown(self):
        self.temp.cleanup()

    def tx(self, target: str, main_before: str | None = None):
        return {
            "repo": "local/test", "today_branch": self.today, "next_branch": self.next,
            "tag_base": "v2026.12.06", "main_before": main_before or self.base,
            "target_sha": target, "release_notes": "test release", "completed_stages": [],
        }

    def write_checkpoint(self, path: Path, tx: dict[str, Any]):
        self.checkpoints.append(dict(tx))
        path.with_suffix(path.suffix + ".tx.json").write_text(json.dumps(tx), encoding="utf-8")

    def clear_checkpoint(self, path: Path):
        self.cleared = True
        path.with_suffix(path.suffix + ".tx.json").unlink(missing_ok=True)

    def promote(self, tx, retarget=None):
        return run_phase2_promotion(
            self.gh, str(self.work), tx, self.lock_path, ["required-check"],
            self.write_checkpoint, self.clear_checkpoint,
            retarget or (lambda _gh, _old, _new: []),
            now=datetime(2026, 12, 6, 22, 0, tzinfo=CST),
        )

    def test_a_zero_pr_promotion(self):
        target = self.git.commit("zero.txt", "zero\n", "zero PR promotion")
        self.git.run("push", "origin", "main")
        seen = []
        self.assertEqual(self.promote(self.tx(target), lambda *_: seen.extend([]) or []), "v2026.12.06")
        self.assertEqual(seen, [])
        self.assertIn((self.today, False), self.gh.unlocks)
        self.assertNotIn((self.today, True), self.gh.unlocks)
        self.assertIn((self.today, True), self.gh.protections)
        self.assertTrue(self.cleared)
        self.assertEqual(self.git.run("ls-remote", "origin", "refs/heads/main").split()[0], target)

    def test_b_one_pr_normal_promotion(self):
        target = self.git.commit("one.txt", "one\n", "one PR promotion")
        self.git.run("push", "origin", "main")
        retargeted = []
        self.promote(self.tx(target), lambda _gh, old, new: retargeted.append((old, new, 17)) or [17])
        self.assertEqual(retargeted, [])
        self.assertIn((self.today, True), self.gh.protections)
        self.assertEqual(self.gh.protections[-1], (self.today, False))
        self.assertNotIn(self.next, [br for br, _ in self.gh.protections])
        self.assertTrue(self.cleared)

    def test_c_clean_fast_forward_preserves_integrated_sha_without_cherry_pick(self):
        self.git.run("checkout", self.today)
        integrated = self.git.commit("integrated.txt", "integrated\n", "integrated PR (#17)")
        self.git.run("push", "origin", self.today)
        self.git.run("fetch", "origin", f"refs/heads/{self.today}:refs/remotes/origin/{self.today}")
        verified = [{"commit": {"sha": integrated}, "pr_number": 17}]
        calls = []

        def run_git(args):
            calls.append(list(args))
            return subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)

        head, replayed, ejected = initialize_staging_branch(
            "release-staging/2026-12-06", self.base, verified, run_git,
            integration_ref=f"refs/remotes/origin/{self.today}", has_unverified=False,
        )
        self.assertEqual(head, integrated)
        self.assertEqual(replayed, verified)
        self.assertEqual(ejected, [])
        self.assertFalse(any("cherry-pick" in args for args in calls))
        self.git.run("checkout", "main")
        self.promote(self.tx(integrated))
        self.assertIn(("main", False), self.gh.unlocks)
        self.assertNotIn((self.today, True), self.gh.unlocks)

    def test_d_main_hotfix_divergence_replays_and_force_with_lease_archives_today(self):
        self.git.run("checkout", self.today)
        original_release = self.git.commit("release.txt", "release\n", "release PR (#21)")
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        hotfix = self.git.commit("hotfix.txt", "hotfix\n", "main hotfix")
        self.git.run("push", "origin", "main")
        self.git.run("fetch", "origin", f"refs/heads/{self.today}:refs/remotes/origin/{self.today}")
        verified = [{"commit": {"sha": original_release}, "pr_number": 21}]

        def run_git(args):
            return subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)

        target, replayed, ejected = initialize_staging_branch(
            "release-staging/2026-12-06", hotfix, verified, run_git,
            integration_ref=f"refs/remotes/origin/{self.today}", has_unverified=False,
        )
        self.assertNotEqual(target, original_release)
        self.assertEqual(len(replayed), 1)
        self.assertEqual(ejected, [])
        self.promote(self.tx(target, hotfix))
        self.assertIn(("main", False), self.gh.unlocks)
        self.assertIn((self.today, False), self.gh.unlocks)
        self.assertNotIn((self.today, True), self.gh.unlocks)
        today_head = self.git.run("ls-remote", "origin", f"refs/heads/{self.today}").split()[0]
        parents = self.git.run("rev-list", "--parents", "-n", "1", today_head).split()[1:]
        self.assertEqual(parents, [original_release, target])

    def test_partial_batch_preserves_release_commit_when_hotfix_has_identical_tree(self):
        self.git.run("checkout", self.today)
        release_commit = self.git.commit("same-tree.txt", "identical payload\n", "release PR (#22)")
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")
        hotfix = self.git.commit("same-tree.txt", "identical payload\n", "main hotfix with same tree")
        self.git.run("push", "origin", "main")
        self.assertEqual(
            self.git.run("rev-parse", f"{release_commit}^{{tree}}"),
            self.git.run("rev-parse", f"{hotfix}^{{tree}}"),
        )

        tx = self.tx(hotfix, hotfix)
        tx["partial_batch"] = True
        self.promote(tx)

        today_head = self.git.run("ls-remote", "origin", f"refs/heads/{self.today}").split()[0]
        parents = self.git.run("rev-list", "--parents", "-n", "1", today_head).split()[1:]
        self.assertEqual(parents, [release_commit, hotfix])
        self.assertFalse(any(any("--force-with-lease" in arg for arg in push) for push in self.gh.pushes))
        self.assertNotIn((self.today, True), self.gh.unlocks)

    def test_e_crash_recovery_after_main_was_already_pushed(self):
        target = self.git.commit("recovered.txt", "recovered\n", "recovery target")
        self.git.run("push", "origin", f"{target}:refs/heads/main")
        self.promote(self.tx(target))
        self.assertEqual(self.git.run("ls-remote", "origin", "refs/heads/main").split()[0], target)
        self.assertTrue(self.cleared)
        self.assertIn("main_pushed", self.checkpoints[0]["completed_stages"])

    def test_f_checkpoint_survives_retarget_failure_and_clears_only_after_retry(self):
        target = self.git.commit("retry.txt", "retry\n", "retarget retry")
        self.git.run("push", "origin", "main")
        tx = self.tx(target)
        orig_reconcile = self.gh.reconcile_integration_release_protection
        unlock_attempts = []

        def fail_first_unlock(branch, checks, *, locked=False):
            if branch == self.today and not locked:
                unlock_attempts.append("attempt")
                if len(unlock_attempts) == 1:
                    raise RuntimeError("simulated partial unlock failure")
            return orig_reconcile(branch, checks, locked=locked)

        self.gh.reconcile_integration_release_protection = fail_first_unlock
        with self.assertRaisesRegex(RuntimeError, "partial unlock"):
            self.promote(tx)
        checkpoint = self.lock_path.with_suffix(self.lock_path.suffix + ".tx.json")
        self.assertTrue(checkpoint.exists())
        self.assertFalse(self.cleared)
        self.assertIn("release_created", json.loads(checkpoint.read_text())["completed_stages"])
        self.promote(tx)
        self.assertTrue(self.cleared)
        self.assertFalse(checkpoint.exists())
        self.assertEqual(len(self.gh.created_releases), 1)
        self.assertEqual(self.gh.protections[-1], (self.today, False))

    def test_g_phase0_replay_ejections_call_eject_pr(self):
        class Ejector:
            def __init__(self):
                self.calls = []
            def eject_pr(self, number, reason):
                self.calls.append((number, reason))

        gh = Ejector()
        failures = [
            {"number": "42", "reason": "cherry_pick_conflict_after_main_hotfix"},
            {"number": None, "reason": "missing PR number"},
        ]
        eject_replay_failures(gh, failures, self.today)
        self.assertEqual(gh.calls, [(42, f"Failed Phase 0 replay on {self.today}: cherry_pick_conflict_after_main_hotfix")])

    def test_h_today_ancestry_git_error_fails_closed_without_force_push(self):
        target = self.git.commit("ancestry-error.txt", "target\n", "ancestry error target")
        self.git.run("push", "origin", "main")
        original_run = subprocess.run

        def git_error(args, *positional, **kwargs):
            if args[:3] == ["git", "merge-base", "--is-ancestor"]:
                return subprocess.CompletedProcess(args, 128, "", "fatal: bad object injected")
            return original_run(args, *positional, **kwargs)

        with patch("scripts.ci.release_train_phase2.subprocess.run", side_effect=git_error):
            with self.assertRaisesRegex(RuntimeError, r"returncode=128.*bad object injected"):
                self.promote(self.tx(target))
        self.assertNotIn((self.today, True), self.gh.unlocks)
        self.assertFalse(any("--force-with-lease" in args for args in self.gh.pushes))
        self.assertFalse(any(f"refs/heads/{self.today}" in args for args in self.gh.pushes))

    def test_i_recovery_skips_main_push_when_target_is_ancestor_of_hotfix(self):
        target = self.git.commit("recovery-target.txt", "target\n", "recovery target")
        self.git.run("push", "origin", f"{target}:refs/heads/main")
        hotfix = self.git.commit("recovery-hotfix.txt", "hotfix\n", "post-target hotfix")
        self.git.run("push", "origin", f"{hotfix}:refs/heads/main")

        self.promote(self.tx(target))

        self.assertEqual(self.git.run("ls-remote", "origin", "refs/heads/main").split()[0], hotfix)
        self.assertNotIn(("main", False), self.gh.unlocks)
        self.assertFalse(any("refs/heads/main" in args for args in self.gh.pushes))
        self.assertIn((self.today, False), self.gh.unlocks)
        self.assertTrue(self.cleared)
        self.assertEqual(
            set(self.checkpoints[-1]["completed_stages"]),
            {"main_pushed", "today_synced", "release_created", "today_unlocked"},
        )

    def test_j_main_concurrent_commit_without_target_fails_closed_without_push(self):
        target = self.git.commit("unpublished-target.txt", "target\n", "unpublished target")
        self.git.run("checkout", "-b", "concurrent-main", self.base)
        self.git.commit("concurrent.txt", "concurrent\n", "concurrent main commit")
        self.git.run("push", "origin", "HEAD:refs/heads/main")

        with self.assertRaisesRegex(RuntimeError, "main diverged"):
            self.promote(self.tx(target))

        self.assertEqual(self.gh.pushes, [])
        self.assertNotIn(("main", False), self.gh.unlocks)
        self.assertFalse(self.cleared)

    def test_k_recovery_with_today_synced_skips_today_fetch_and_push(self):
        target = self.git.commit("recovery-today.txt", "target\n", "recovery today target")
        self.git.run("push", "origin", "main")
        self.git.run("branch", "-f", self.today, target)
        self.git.run("checkout", self.today)
        later = self.git.commit("later-today.txt", "later\n", "later today commit")
        self.git.run("push", "origin", self.today)
        tx = self.tx(target)
        tx["completed_stages"] = ["main_pushed", "today_synced", "release_created"]
        tx["release_tag"] = "v2026.12.06"

        self.promote(tx)

        self.assertEqual(
            self.git.run("ls-remote", "origin", f"refs/heads/{self.today}").split()[0], later,
        )
        self.assertFalse(any(args[:3] == ["fetch", "origin", self.today] for args in self.gh.fetches))
        self.assertFalse(any(f"refs/heads/{self.today}" in args for args in self.gh.pushes))

    def test_l_target_ancestor_of_live_today_never_force_pushes_backwards(self):
        target = self.git.commit("target-today.txt", "target\n", "target today commit")
        self.git.run("push", "origin", "main")
        self.git.run("branch", "-f", self.today, target)
        self.git.run("checkout", self.today)
        later = self.git.commit("later-today-2.txt", "later\n", "later today descendant")
        self.git.run("push", "origin", self.today)
        self.git.run("checkout", "main")

        self.promote(self.tx(target))

        self.assertEqual(
            self.git.run("ls-remote", "origin", f"refs/heads/{self.today}").split()[0], later,
        )
        self.assertNotIn((self.today, True), self.gh.unlocks)
        self.assertFalse(any(f"refs/heads/{self.today}" in args for args in self.gh.pushes))


if __name__ == "__main__":
    unittest.main()
