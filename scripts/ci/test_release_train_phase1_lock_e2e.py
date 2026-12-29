"""Real bare-Git end-to-end integration tests for Issue #50 (PR-50B).

Verifies Phase 1 / Phase 2 lock lifecycle decoupling against real `git init --bare`
remotes with real `git push`, `git fetch`, `git rev-parse`, and `git merge-base`
(zero mocked git calls):
1. Phase 1 stays unlocked while an external push advances bare `origin/<today_branch>`;
   Phase 2 strictly acquires `locked=True` BEFORE `git fetch origin <today_branch>`,
   detects `TodayBranchSnapshotDriftError`, clears checkpoint, unlocks today's branch,
   and leaves `origin/main` untouched.
2. Historical/cross-midnight branch drift clears checkpoint and raises
   `TodayBranchSnapshotDriftError`, while strictly keeping the historical branch locked
   and `origin/main` untouched.
3. Clean Phase 1 -> Phase 2 critical section locks, fetches/verifies, pushes
   `origin/main` to `target_sha`, publishes release, clears checkpoint, and unlocks
   today's branch.
4. `partial_batch=True` and `owner_isolated_any` paths preserve unpromoted commits on
   `origin/<today_branch>` without false-positive snapshot drift errors.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci.release_train_locking import _load_tx_checkpoint  # noqa: E402
from scripts.ci.release_train_phase2 import TodayBranchSnapshotDriftError  # noqa: E402
from scripts.ci.release_train_promotion_split import (  # noqa: E402
    PromotionCandidate,
    promote_decoupled_batch,
)
from scripts.ci.release_train_selection import CST  # noqa: E402


class _RealGit:
    """Thin wrapper running real git subprocesses in a local working tree."""

    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd

    def run(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.cwd, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed in {self.cwd}: {proc.stderr}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        path = self.cwd / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.run("add", filename)
        self.run("commit", "-m", message)
        return self.run("rev-parse", "HEAD")


class _BareGitGH:
    """GitHubCLI test double executing real git against bare origin and recording event order."""

    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd
        self.events: List[Tuple[Any, ...]] = []
        self.protections: List[Tuple[str, bool]] = []
        self.unlocks: List[Tuple[str, bool]] = []
        self.pushes: List[List[str]] = []
        self.releases: List[Tuple[str, str]] = []

    def _git_remote(self, args: Sequence[str], *, cwd: Any = None, timeout: int = 180) -> str:
        argv = list(args)
        if argv:
            if argv[0] == "fetch":
                self.events.append(("fetch", *argv[1:]))
            elif argv[0] == "push":
                self.pushes.append(argv)
                self.events.append(("push", *argv[1:]))
        proc = subprocess.run(["git", *argv], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args: Sequence[str], *, cwd: Any = None, **kwargs: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, bool(allow_force_push)))
        self.events.append(("brief_unlock", branch, bool(allow_force_push)))
        yield

    def ensure_branch(self, branch: str, sha: str) -> bool:
        self.events.append(("ensure_branch", branch, sha))
        check = subprocess.run(
            ["git", "ls-remote", "--heads", "origin", branch],
            cwd=self.cwd,
            text=True,
            capture_output=True,
        )
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])
            return True
        return False

    def reconcile_integration_release_protection(
        self, branch: str, checks: Sequence[str], *, locked: bool = False
    ) -> None:
        _ = checks
        self.protections.append((branch, bool(locked)))
        self.events.append(("protect", branch, bool(locked)))

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        _ = notes
        self.releases.append((tag, sha))
        self.events.append(("release", tag, sha))
        return tag


def _review_verifier(approved_shas: set[str]):
    def _verify(bodies: Sequence[str], head_sha: str, **_kw: Any) -> Tuple[bool, str]:
        if head_sha.lower() in approved_shas and any("APPROVE" in b for b in bodies):
            return True, "verified"
        return False, f"unverified {head_sha[:12]}"

    return _verify


class Phase1LockDecoupleBareGitE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="aimba-pr50b-e2e-")
        self.root = Path(self.tmp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        self.external = self.root / "external"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)

        self.git = _RealGit(self.work)
        self.git.run("config", "user.name", "AIMBA Release Train")
        self.git.run("config", "user.email", "release-train@example.invalid")
        self.base = self.git.commit("README.md", "base\n", "init main")
        self.git.run("remote", "add", "origin", str(self.bare))
        self.git.run("push", "-u", "origin", "main")

        subprocess.run(["git", "clone", str(self.bare), str(self.external)], check=True, capture_output=True)
        self.ext = _RealGit(self.external)
        self.ext.run("config", "user.name", "External PR Merger")
        self.ext.run("config", "user.email", "external@example.invalid")

        self.today = "release/2026-12-09"
        self.historical = "release/2026-12-08"
        self.now = datetime(2026, 12, 9, 14, 0, tzinfo=CST)
        self.lock_path = self.root / "release-train.lock"
        self.gh = _BareGitGH(self.work)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _remote_ref(self, ref: str) -> str:
        proc = subprocess.run(["git", "rev-parse", "--verify", ref], cwd=self.bare, text=True, capture_output=True)
        return proc.stdout.strip().lower() if proc.returncode == 0 else ""

    def _tree_files(self, sha: str) -> set[str]:
        out = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", sha],
            cwd=self.bare,
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        return set(out.splitlines())

    def _is_ancestor(self, anc: str, desc: str) -> bool:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", anc, desc],
            cwd=self.bare,
            text=True,
            capture_output=True,
        )
        return proc.returncode == 0

    def _push_integrated_commits(
        self, branch: str, specs: Sequence[Tuple[int, str, str]]
    ) -> List[PromotionCandidate]:
        """Create linear integrated commits on `branch` in external clone and push to bare origin."""
        self.ext.run("checkout", "-B", branch, self.base)
        candidates: List[PromotionCandidate] = []
        for pr_num, filename, content in specs:
            sha = self.ext.commit(filename, content, f"feat: integrated PR #{pr_num}")
            marker = f'<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps({"head_sha": sha, "verdict": "APPROVE"})} -->'
            candidates.append(
                PromotionCandidate(
                    sha=sha,
                    pr_number=pr_num,
                    head_sha=sha,
                    comments=[marker],
                    subject=f"feat: integrated PR #{pr_num}",
                    is_open_pr=False,
                )
            )
        self.ext.run("push", "origin", f"{branch}:refs/heads/{branch}")
        return candidates

    def _external_push_commit(self, branch: str, filename: str, content: str, message: str) -> str:
        """Simulate an external merge landing on bare `origin/<branch>` during Phase 1."""
        self.ext.run("fetch", "origin", branch)
        self.ext.run("checkout", "-B", branch, "FETCH_HEAD")
        new_sha = self.ext.commit(filename, content, message)
        self.ext.run("push", "origin", f"{branch}:refs/heads/{branch}")
        return new_sha

    def test_1_phase1_external_push_triggers_lock_then_fetch_drift_and_unlocks_today(self) -> None:
        cands = self._push_integrated_commits(self.today, [(101, "f1.txt", "v1\n")])
        approved = {c.head_sha for c in cands}
        external_sha_holder: List[str] = []

        def owner_approve_with_concurrent_merge(sha: str, prs: Sequence[int]):
            # Phase 1 must NOT lock today_branch during the Owner Review window.
            self.assertEqual(self.gh.protections, [])
            ext_sha = self._external_push_commit(
                self.today, "ext_merge.txt", "concurrent PR\n", "feat: external PR during Phase 1"
            )
            external_sha_holder.append(ext_sha)
            self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), ext_sha)
            return sha, SimpleNamespace(approved=True), list(prs)

        with self.assertRaisesRegex(TodayBranchSnapshotDriftError, "re-snapshot required"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=cands,
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_review_verifier(approved),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                owner_approval_callback=owner_approve_with_concurrent_merge,
                now=self.now,
            )

        # Strict Phase 2 ordering: locked=True MUST happen BEFORE `git fetch origin <today_branch>`,
        # followed by unlock after drift detection.
        lock_idx = self.gh.events.index(("protect", self.today, True))
        phase2_fetch_idx = self.gh.events.index(("fetch", "origin", f"+refs/heads/{self.today}:refs/remotes/origin/{self.today}"))
        unlock_idx = self.gh.events.index(("protect", self.today, False))
        self.assertLess(lock_idx, phase2_fetch_idx)
        self.assertLess(phase2_fetch_idx, unlock_idx)

        self.assertEqual(self.gh.protections, [(self.today, True), (self.today, False)])
        self.assertEqual(self.gh.pushes, [])
        self.assertEqual(self.gh.unlocks, [])
        self.assertEqual(self.gh.releases, [])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self._remote_ref("refs/heads/main"), self.base)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), external_sha_holder[0])

    def test_2_historical_branch_drift_keeps_locked_and_leaves_main_unchanged(self) -> None:
        cands = self._push_integrated_commits(self.historical, [(201, "hist1.txt", "h1\n")])
        approved = {c.head_sha for c in cands}
        external_sha_holder: List[str] = []

        def owner_approve_with_historical_push(sha: str, prs: Sequence[int]):
            self.assertEqual(self.gh.protections, [])
            ext_sha = self._external_push_commit(
                self.historical, "hist_ext.txt", "late push\n", "feat: late commit on historical branch"
            )
            external_sha_holder.append(ext_sha)
            return sha, SimpleNamespace(approved=True), list(prs)

        with self.assertRaisesRegex(TodayBranchSnapshotDriftError, "re-snapshot required"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.historical,
                tag_base="v2026.12.08",
                candidates=cands,
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_review_verifier(approved),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                owner_approval_callback=owner_approve_with_historical_push,
                now=self.now,  # CST 2026-12-09 > historical 2026-12-08
            )

        lock_idx = self.gh.events.index(("protect", self.historical, True))
        phase2_fetch_idx = self.gh.events.index(("fetch", "origin", f"+refs/heads/{self.historical}:refs/remotes/origin/{self.historical}"))
        self.assertLess(lock_idx, phase2_fetch_idx)

        # Historical branch MUST stay locked (never unlocked on drift).
        self.assertEqual(self.gh.protections, [(self.historical, True)])
        self.assertEqual(self.gh.pushes, [])
        self.assertEqual(self.gh.unlocks, [])
        self.assertEqual(self.gh.releases, [])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self._remote_ref("refs/heads/main"), self.base)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.historical}"), external_sha_holder[0])

    def test_3_clean_phase1_to_phase2_locks_verifies_pushes_main_and_unlocks_today(self) -> None:
        cands = self._push_integrated_commits(
            self.today,
            [(301, "a.txt", "alpha\n"), (302, "b.txt", "beta\n")],
        )
        approved = {c.head_sha for c in cands}

        def owner_approve_clean(sha: str, prs: Sequence[int]):
            self.assertEqual(self.gh.protections, [])
            return sha, SimpleNamespace(approved=True), list(prs)

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=cands,
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            owner_approval_callback=owner_approve_clean,
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (301, 302))
        self.assertEqual(res.release_tag, "v2026.12.09")
        self.assertEqual(res.promoted_main, cands[-1].sha)
        self.assertEqual(self._remote_ref("refs/heads/main"), res.promoted_main)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), res.promoted_main)
        self.assertTrue({"a.txt", "b.txt"}.issubset(self._tree_files(res.promoted_main)))

        # Verify strict Phase 2 sequence: lock -> fetch today -> brief_unlock main -> push main -> unlock today.
        lock_idx = self.gh.events.index(("protect", self.today, True))
        phase2_fetch_idx = self.gh.events.index(("fetch", "origin", f"+refs/heads/{self.today}:refs/remotes/origin/{self.today}"))
        main_unlock_idx = self.gh.events.index(("brief_unlock", "main", False))
        main_push_idx = self.gh.events.index(("push", "origin", f"{res.promoted_main}:refs/heads/main"))
        unlock_idx = self.gh.events.index(("protect", self.today, False))
        self.assertLess(lock_idx, phase2_fetch_idx)
        self.assertLess(phase2_fetch_idx, main_unlock_idx)
        self.assertLess(main_unlock_idx, main_push_idx)
        self.assertLess(main_push_idx, unlock_idx)

        self.assertEqual(self.gh.protections, [(self.today, True), (self.today, False)])
        self.assertEqual(self.gh.releases, [("v2026.12.09", res.promoted_main)])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))

    def test_4_partial_batch_preserves_unpromoted_today_commits_without_false_drift(self) -> None:
        cands = self._push_integrated_commits(
            self.today,
            [(401, "prefix.txt", "part1\n"), (402, "unpromoted.txt", "part2\n")],
        )
        prefix_only = [cands[0]]
        approved = {cands[0].head_sha}
        today_head_after_ext: List[str] = []

        def owner_approve_partial(sha: str, prs: Sequence[int]):
            self.assertEqual(self.gh.protections, [])
            # Even if another commit lands on today_branch during Phase 1, partial_batch must not false-drift.
            ext_sha = self._external_push_commit(
                self.today, "queued_later.txt", "part3\n", "feat: PR #403 queued after prefix"
            )
            today_head_after_ext.append(ext_sha)
            return sha, SimpleNamespace(approved=True), list(prs)

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=prefix_only,
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            owner_approval_callback=owner_approve_partial,
            partial_batch=True,
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (401,))
        self.assertEqual(self._remote_ref("refs/heads/main"), cands[0].sha)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), today_head_after_ext[0])
        self.assertTrue(self._is_ancestor(res.promoted_main, today_head_after_ext[0]))
        self.assertIn("prefix.txt", self._tree_files(res.promoted_main))
        self.assertNotIn("unpromoted.txt", self._tree_files(res.promoted_main))
        self.assertTrue(
            {"prefix.txt", "unpromoted.txt", "queued_later.txt"}.issubset(
                self._tree_files(today_head_after_ext[0])
            )
        )
        self.assertEqual(self.gh.protections, [(self.today, True), (self.today, False)])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))

    def test_5_owner_isolated_any_preserves_unpromoted_today_commits_without_false_drift(self) -> None:
        cands = self._push_integrated_commits(
            self.today,
            [(501, "good.txt", "keep\n"), (502, "rejected.txt", "isolate\n")],
        )
        original_today_head = cands[-1].sha
        approved = {c.head_sha for c in cands}
        review_rounds: List[Tuple[str, List[int], bool]] = []

        def owner_reject_then_approve(
            sha: str, prs: Sequence[int], _staging: str, *, partial_batch: bool = False
        ):
            review_rounds.append((sha, list(prs), bool(partial_batch)))
            self.assertEqual(self.gh.protections, [])
            if len(review_rounds) == 1:
                decision = SimpleNamespace(
                    approved=False,
                    rejected_owners=("B",),
                    rejected_prs=(502,),
                    batch_block=False,
                    reason="Owner B rejected PR #502",
                )
                return sha, decision, []
            return sha, SimpleNamespace(approved=True), list(prs)

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=cands,
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            owner_approval_callback=owner_reject_then_approve,
            partial_batch=False,
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(len(review_rounds), 2)
        self.assertFalse(review_rounds[0][2])
        self.assertTrue(review_rounds[1][2])
        self.assertEqual(res.accepted_prs, (501,))
        self.assertEqual([(e.pr_number, e.stage) for e in res.ejected], [(502, "owner_reject")])
        self.assertEqual(self._remote_ref("refs/heads/main"), res.promoted_main)
        self.assertIn("good.txt", self._tree_files(res.promoted_main))
        self.assertNotIn("rejected.txt", self._tree_files(res.promoted_main))
        # Unpromoted PR #502 commit MUST be preserved on bare origin/<today_branch> while converging with main via merge.
        today_head = self._remote_ref(f"refs/heads/{self.today}")
        self.assertIn("rejected.txt", self._tree_files(today_head))
        self.assertIn("good.txt", self._tree_files(today_head))
        parents = subprocess.run(
            ["git", "--git-dir", str(self.bare), "rev-list", "--parents", "-n", "1", today_head],
            capture_output=True, text=True, check=True,
        ).stdout.split()[1:]
        self.assertEqual(parents, [original_today_head, res.promoted_main])
        self.assertEqual(self.gh.protections, [(self.today, True), (self.today, False)])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))


if __name__ == "__main__":
    unittest.main()
