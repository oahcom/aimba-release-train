"""Real bare-git E2E tests for decoupled OPEN PR net-delta replay in release_train_owner_gate."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scripts.ci import release_train_owner_gate as gate
from scripts.ci.release_train_owner_rejection import _find_manifest_base_pointer_violations
from scripts.ci.release_train_selection import CandidatePR


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True)
    return proc.stdout.strip()


def _git_rc(cwd: Path, *args: str) -> int:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True, check=False)
    return proc.returncode


class _RealBareGH:
    """Minimal GitHubCLI double backed by a real local bare origin repository."""

    def __init__(self, bare: Path) -> None:
        self.bare = bare
        self.ejected_calls: List[Tuple[int, str]] = []

    def _run(
        self,
        args: Sequence[str],
        *,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = 120,
    ) -> str:
        proc = subprocess.run(
            list(args), cwd=cwd, env=env, text=True, capture_output=True, timeout=timeout, check=True
        )
        return proc.stdout

    def _git_remote(self, subargs: Sequence[str], *, cwd: Optional[str] = None, timeout: Optional[int] = 120) -> str:
        return self._run(["git", *subargs], cwd=cwd, timeout=timeout)

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_calls.append((pr_number, reason))

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []


def _make_pr(number: int, head_sha: str, today_branch: str) -> CandidatePR:
    return CandidatePR(
        number=number,
        title=f"PR #{number}",
        head_sha=head_sha,
        base_branch=today_branch,
        created_at="2026-12-11T00:00:00Z",
        is_draft=False,
        labels=[],
    )


def _init_repo(root: Path, today_branch: str = "release/2026-12-11") -> Dict[str, Any]:
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "release-bot")
    _git(work, "config", "user.email", "release-bot@example.com")
    _git(work, "checkout", "-b", "main")

    (work / "shared_conflict.txt").write_text("line1\nmain-initial\n", encoding="utf-8")
    (work / "delete_me.txt").write_text("to be deleted\n", encoding="utf-8")
    (work / "rename_me.txt").write_text("original content for rename\n", encoding="utf-8")
    (work / "bin.dat").write_bytes(b"\x00\x01\x02\x03original-binary\xff\xfe")
    manifest_dir = work / "14-ai-development" / "work-items" / "WI-BASE"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    (manifest_dir / "manifest.yaml").write_text(
        "repository: oahcom/AiMemoryBrainArchitecture\nstatus: merged\n",
        encoding="utf-8",
    )
    _git(work, "add", ".")
    _git(work, "commit", "-m", "chore: initial main")
    base_main_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", "main")

    return {
        "bare": bare,
        "work": work,
        "base_main_sha": base_main_sha,
        "today_branch": today_branch,
        "staging_branch": f"release-staging/{today_branch.removeprefix('release/')}",
    }


def _publish_pr_ref(work: Path, pr_number: int, branch_name: str) -> str:
    sha = _git(work, "rev-parse", branch_name)
    _git(work, "push", "origin", f"{branch_name}:refs/pull/{pr_number}/head")
    _git(work, "checkout", "--detach", "main")
    _git(work, "branch", "-D", branch_name)
    return sha


class DecoupledOpenPrReplayTests(unittest.TestCase):
    def test_non_decoupled_path_preserves_original_git_merge_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            work: Path = fx["work"]
            today_branch: str = fx["today_branch"]
            staging_branch: str = fx["staging_branch"]

            # today_branch is pushed and IS an ancestor of last_good_sha
            _git(work, "checkout", "-b", today_branch, fx["base_main_sha"])
            (work / "today_base.txt").write_text("from today branch\n", encoding="utf-8")
            _git(work, "add", "today_base.txt")
            _git(work, "commit", "-m", "feat: verified integrated commit (#3100)")
            today_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", f"{today_branch}:refs/heads/{today_branch}")
            _git(work, "fetch", "origin", f"refs/heads/{today_branch}:refs/remotes/origin/{today_branch}")

            # Open PR #3101 on top of today_branch
            _git(work, "checkout", "-b", "tmp-pr-3101", today_sha)
            (work / "pr3101.txt").write_text("clean feature 3101\n", encoding="utf-8")
            _git(work, "add", "pr3101.txt")
            _git(work, "commit", "-m", "feat: open PR 3101")
            pr3101_sha = _publish_pr_ref(work, 3101, "tmp-pr-3101")

            _git(work, "checkout", "-B", staging_branch, today_sha)
            gh = _RealBareGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []

            last_good, surviving = gate.run_staging_integration_batches(
                gh,
                str(work),
                [_make_pr(3101, pr3101_sha, today_branch)],
                today_branch,
                today_sha,
                ("ci",),
                batch_size=4,
                timeout_per_pr=30,
                push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), staging_branch, None),
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=ejected,
            )

            self.assertEqual([p.number for p in surviving], [3101])
            self.assertEqual(ejected, [])
            # Must be a real 2-parent merge commit (original git merge --no-ff behavior)
            parents = _git(work, "rev-list", "--parents", "-n", "1", last_good).split()[1:]
            self.assertEqual(len(parents), 2)
            self.assertEqual(parents[0], today_sha)
            self.assertEqual(parents[1], pr3101_sha)
            subject = _git(work, "show", "-s", "--format=%s", last_good)
            self.assertEqual(subject, f"Release train ({today_branch}): merge PR #3101")
            self.assertEqual(_git(work, "status", "--porcelain"), "")

    def test_decoupled_path_replays_net_delta_without_isolated_ancestors_or_bad_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            work: Path = fx["work"]
            today_branch: str = fx["today_branch"]
            staging_branch: str = fx["staging_branch"]

            # 1) Create today_branch with isolated commit (#3209) touching shared_conflict.txt + bad manifest pointer
            _git(work, "checkout", "-b", today_branch, fx["base_main_sha"])
            (work / "shared_conflict.txt").write_text("line1\nisolated-3209-conflict\n", encoding="utf-8")
            (work / "isolated_only.txt").write_text("secret isolated change 3209\n", encoding="utf-8")
            _git(work, "add", "shared_conflict.txt", "isolated_only.txt")
            _git(work, "commit", "-m", "feat: isolated unverified commit (#3209)")
            isolated_sha = _git(work, "rev-parse", "HEAD")

            bad_manifest_dir = work / "14-ai-development" / "work-items" / "WI-3209"
            bad_manifest_dir.mkdir(parents=True, exist_ok=True)
            (bad_manifest_dir / "manifest.yaml").write_text(
                f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {isolated_sha}\n",
                encoding="utf-8",
            )
            _git(work, "add", ".")
            _git(work, "commit", "-m", "chore: bad manifest pointer referencing isolated commit")
            today_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", f"{today_branch}:refs/heads/{today_branch}")
            _git(work, "fetch", "origin", f"refs/heads/{today_branch}:refs/remotes/origin/{today_branch}")

            # 2) Advance origin/main on shared_conflict.txt so merging today_branch into main WOULD conflict
            _git(work, "checkout", "main")
            (work / "shared_conflict.txt").write_text("line1\nmain-advanced-clean\n", encoding="utf-8")
            _git(work, "add", "shared_conflict.txt")
            _git(work, "commit", "-m", "feat: clean promoted change on main")
            clean_main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            # 3) Clean OPEN PR #3347 based on today_branch: multi-commit + delete + rename + binary + new file
            _git(work, "checkout", "-b", "tmp-pr-3347", today_sha)
            (work / "feature_3347.txt").write_text("feature 3347 part 1\n", encoding="utf-8")
            (work / "delete_me.txt").unlink()
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "feat(3347): add feature and delete obsolete file")

            _git(work, "mv", "rename_me.txt", "renamed.txt")
            (work / "renamed.txt").write_text("original content for rename\nappended by 3347\n", encoding="utf-8")
            new_bin_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRpr3347-binary\xff\x00"
            (work / "bin.dat").write_bytes(new_bin_bytes)
            _git(work, "add", "-A")
            _git(work, "commit", "-m", "feat(3347): rename file and update binary asset")
            pr3347_sha = _publish_pr_ref(work, 3347, "tmp-pr-3347")

            # 4) Clean OPEN PR #3348 based on today_branch WITH an internal merge commit
            _git(work, "checkout", "-b", "tmp-pr-3348-side", today_sha)
            (work / "from_side_branch.txt").write_text("side branch work\n", encoding="utf-8")
            _git(work, "add", "from_side_branch.txt")
            _git(work, "commit", "-m", "feat(3348): side branch work")
            side_sha = _git(work, "rev-parse", "HEAD")

            _git(work, "checkout", "-b", "tmp-pr-3348", today_sha)
            (work / "from_main_3348.txt").write_text("main 3348 work\n", encoding="utf-8")
            _git(work, "add", "from_main_3348.txt")
            _git(work, "commit", "-m", "feat(3348): primary work")
            _git(work, "merge", "--no-ff", "-m", "Merge side into pr-3348", side_sha)
            _git(work, "branch", "-D", "tmp-pr-3348-side")
            pr3348_sha = _publish_pr_ref(work, 3348, "tmp-pr-3348")

            # 5) Start staging from decoupled clean_main_sha (origin/today_branch is NOT an ancestor)
            _git(work, "checkout", "-B", staging_branch, clean_main_sha)
            gh = _RealBareGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []
            pr3347 = _make_pr(3347, pr3347_sha, today_branch)
            pr3348 = _make_pr(3348, pr3348_sha, today_branch)

            last_good, surviving = gate.run_staging_integration_batches(
                gh,
                str(work),
                [pr3347, pr3348],
                today_branch,
                clean_main_sha,
                ("ci",),
                batch_size=4,
                timeout_per_pr=30,
                push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), staging_branch, None),
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=ejected,
            )

            self.assertEqual([p.number for p in surviving], [3347, 3348])
            self.assertEqual(ejected, [])
            self.assertEqual(gh.ejected_calls, [])

            # Critical isolation invariants: today_branch & isolated #3209 MUST NOT be ancestors
            self.assertEqual(_git_rc(work, "merge-base", "--is-ancestor", today_sha, last_good), 1)
            self.assertEqual(_git_rc(work, "merge-base", "--is-ancestor", isolated_sha, last_good), 1)
            self.assertEqual(_git_rc(work, "merge-base", "--is-ancestor", clean_main_sha, last_good), 0)

            # Verify tree contents: isolated files absent, main clean, PR deltas accurately applied
            tree_files = set(_git(work, "ls-tree", "-r", "--name-only", last_good).splitlines())
            self.assertNotIn("isolated_only.txt", tree_files)
            self.assertNotIn("14-ai-development/work-items/WI-3209/manifest.yaml", tree_files)
            self.assertNotIn("delete_me.txt", tree_files)
            self.assertNotIn("rename_me.txt", tree_files)
            self.assertIn("renamed.txt", tree_files)
            self.assertIn("feature_3347.txt", tree_files)
            self.assertIn("from_side_branch.txt", tree_files)
            self.assertIn("from_main_3348.txt", tree_files)

            self.assertEqual((work / "shared_conflict.txt").read_text(encoding="utf-8"), "line1\nmain-advanced-clean\n")
            self.assertEqual((work / "renamed.txt").read_text(encoding="utf-8"), "original content for rename\nappended by 3347\n")
            self.assertEqual((work / "bin.dat").read_bytes(), new_bin_bytes)

            # Verify commit messages preserve (#PR) and provenance trailers, single-parent linear commits
            replayed_commits = _git(work, "rev-list", "--reverse", f"{clean_main_sha}..{last_good}").splitlines()
            self.assertEqual(len(replayed_commits), 2)
            for csha, pr in zip(replayed_commits, (pr3347, pr3348)):
                parents = _git(work, "rev-list", "--parents", "-n", "1", csha).split()[1:]
                self.assertEqual(len(parents), 1)
                msg = _git(work, "show", "-s", "--format=%B", csha)
                self.assertIn(f"(#{pr.number})", msg)
                self.assertIn(f"Original-PR: #{pr.number}", msg)
                self.assertIn(f"Original-Head-SHA: {pr.head_sha}", msg)
                self.assertIn(f"Decoupled-Merge-Base: {today_sha}", msg)
                self.assertIn(f"Source-Base-Branch: {today_branch}", msg)

            # Downstream manifest base-pointer check must report 0 violations on last_good
            violations = _find_manifest_base_pointer_violations(str(work), last_good)
            self.assertEqual(violations, set())

            # _sync_staging_branch rebuild (e.g. after Owner rejects #3348) must also stay decoupled
            rebuilt_sha, rebuild_ok = gate._sync_staging_branch(
                gh,
                str(work),
                clean_main_sha,
                today_branch,
                staging_branch,
                [pr3347],
                lambda: gate.push_staging_with_lease(gh, str(work), staging_branch, None),
            )
            self.assertTrue(rebuild_ok)
            self.assertEqual(_git_rc(work, "merge-base", "--is-ancestor", isolated_sha, rebuilt_sha), 1)
            rebuilt_files = set(_git(work, "ls-tree", "-r", "--name-only", rebuilt_sha).splitlines())
            self.assertIn("feature_3347.txt", rebuilt_files)
            self.assertNotIn("from_main_3348.txt", rebuilt_files)
            self.assertNotIn("isolated_only.txt", rebuilt_files)
            self.assertEqual(_git(work, "status", "--porcelain"), "")

    def test_decoupled_fail_closed_on_real_conflict_empty_delta_invalid_base_and_clean_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            work: Path = fx["work"]
            today_branch: str = fx["today_branch"]
            staging_branch: str = fx["staging_branch"]

            # Create decoupled today_branch vs main
            _git(work, "checkout", "-b", today_branch, fx["base_main_sha"])
            (work / "isolated.txt").write_text("isolated\n", encoding="utf-8")
            _git(work, "add", "isolated.txt")
            _git(work, "commit", "-m", "feat: isolated (#3209)")
            today_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", f"{today_branch}:refs/heads/{today_branch}")
            _git(work, "fetch", "origin", f"refs/heads/{today_branch}:refs/remotes/origin/{today_branch}")

            _git(work, "checkout", "main")
            (work / "shared_conflict.txt").write_text("line1\nmain-change\n", encoding="utf-8")
            _git(work, "add", "shared_conflict.txt")
            _git(work, "commit", "-m", "feat: main change")
            clean_main_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", "main")

            # (1) Real conflict PR #3350: modifies shared_conflict.txt differently from main
            _git(work, "checkout", "-b", "tmp-pr-3350", today_sha)
            (work / "shared_conflict.txt").write_text("line1\npr-3350-conflict\n", encoding="utf-8")
            _git(work, "add", "shared_conflict.txt")
            _git(work, "commit", "-m", "feat(3350): conflicting edit")
            pr3350_sha = _publish_pr_ref(work, 3350, "tmp-pr-3350")

            # (2) Empty delta PR #3351: empty commit on top of today_branch
            _git(work, "checkout", "-b", "tmp-pr-3351", today_sha)
            _git(work, "commit", "--allow-empty", "-m", "chore(3351): empty commit")
            pr3351_sha = _publish_pr_ref(work, 3351, "tmp-pr-3351")

            # (3) Invalid base PR #3352: orphan history with no merge-base against today_branch
            _git(work, "checkout", "--orphan", "tmp-pr-3352")
            _git(work, "rm", "-rf", ".")
            (work / "orphan.txt").write_text("unrelated history\n", encoding="utf-8")
            _git(work, "add", "orphan.txt")
            _git(work, "commit", "-m", "feat(3352): orphan commit")
            pr3352_sha = _publish_pr_ref(work, 3352, "tmp-pr-3352")

            # Seed an untracked dirty file in worktree to verify clean -fd rollback
            _git(work, "checkout", "-B", staging_branch, clean_main_sha)
            (work / "stale_untracked.tmp").write_text("dirty\n", encoding="utf-8")

            gh = _RealBareGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []
            last_good, surviving = gate.run_staging_integration_batches(
                gh,
                str(work),
                [
                    _make_pr(3350, pr3350_sha, today_branch),
                    _make_pr(3351, pr3351_sha, today_branch),
                    _make_pr(3352, pr3352_sha, today_branch),
                ],
                today_branch,
                clean_main_sha,
                ("ci",),
                batch_size=4,
                timeout_per_pr=30,
                push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), staging_branch, None),
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=ejected,
            )

            self.assertEqual(surviving, [])
            self.assertEqual(last_good, clean_main_sha)
            reasons_by_pr = {item["number"]: item["reason"] for item in ejected}
            self.assertEqual(reasons_by_pr[3350], "pre_merge_rehearsal_conflict")
            self.assertEqual(reasons_by_pr[3351], "pre_merge_rehearsal_empty_delta")
            self.assertEqual(reasons_by_pr[3352], "pre_merge_rehearsal_invalid_base")
            self.assertEqual(_git(work, "rev-parse", "HEAD"), clean_main_sha)
            self.assertEqual(_git(work, "status", "--porcelain"), "")
            self.assertFalse((work / "stale_untracked.tmp").exists())

    def test_decoupled_phase1b_inter_pr_conflict_bisects_and_keeps_clean_survivor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fx = _init_repo(Path(td))
            work: Path = fx["work"]
            today_branch: str = fx["today_branch"]
            staging_branch: str = fx["staging_branch"]

            _git(work, "checkout", "-b", today_branch, fx["base_main_sha"])
            (work / "isolated.txt").write_text("isolated\n", encoding="utf-8")
            _git(work, "add", "isolated.txt")
            _git(work, "commit", "-m", "feat: isolated (#3209)")
            today_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", f"{today_branch}:refs/heads/{today_branch}")
            _git(work, "fetch", "origin", f"refs/heads/{today_branch}:refs/remotes/origin/{today_branch}")

            # Two PRs that each pass Phase 1A alone against main, but collide with each other on same new file
            _git(work, "checkout", "-b", "tmp-pr-3360", today_sha)
            (work / "collide.txt").write_text("from pr 3360\n", encoding="utf-8")
            _git(work, "add", "collide.txt")
            _git(work, "commit", "-m", "feat(3360): add collide.txt")
            pr3360_sha = _publish_pr_ref(work, 3360, "tmp-pr-3360")

            _git(work, "checkout", "-b", "tmp-pr-3361", today_sha)
            (work / "collide.txt").write_text("from pr 3361\n", encoding="utf-8")
            _git(work, "add", "collide.txt")
            _git(work, "commit", "-m", "feat(3361): add collide.txt differently")
            pr3361_sha = _publish_pr_ref(work, 3361, "tmp-pr-3361")

            _git(work, "checkout", "-B", staging_branch, fx["base_main_sha"])
            gh = _RealBareGH(fx["bare"])
            ejected: List[Dict[str, Any]] = []

            last_good, surviving = gate.run_staging_integration_batches(
                gh,
                str(work),
                [
                    _make_pr(3360, pr3360_sha, today_branch),
                    _make_pr(3361, pr3361_sha, today_branch),
                ],
                today_branch,
                fx["base_main_sha"],
                ("ci",),
                batch_size=2,
                timeout_per_pr=30,
                push_staging_fn=lambda: gate.push_staging_with_lease(gh, str(work), staging_branch, None),
                wait_for_checks_fn=lambda *a, **k: (True, []),
                ejected=ejected,
            )

            # Both passed Phase 1A, collided in Phase 1B -> bisect keeps clean survivor #3360, ejects #3361
            self.assertEqual([p.number for p in surviving], [3360])
            self.assertEqual([e["number"] for e in ejected], [3361])
            self.assertNotEqual(last_good, fx["base_main_sha"])
            self.assertEqual(_git_rc(work, "merge-base", "--is-ancestor", today_sha, last_good), 1)
            self.assertEqual((work / "collide.txt").read_text(encoding="utf-8"), "from pr 3360\n")
            self.assertFalse((work / "isolated.txt").exists())
            self.assertEqual(_git(work, "rev-parse", "HEAD"), last_good)
            self.assertEqual(_git(work, "status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main()
