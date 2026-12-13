"""Real-git regression tests for Phase 0 replay missing-ancestor vs main-hotfix conflicts."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List, Sequence, Tuple

from scripts.ci.release_train_git_utils import (
    _is_missing_ancestor_cherry_pick_conflict,
    replay_verified_commits,
)
from scripts.ci.release_train_integration import eject_replay_failures


class _StubGH:
    def __init__(self) -> None:
        self.eject_calls: List[Tuple[int, str, bool]] = []

    def eject_pr(self, pr_number: int, reason: str, *, is_integrated: bool = False) -> None:
        self.eject_calls.append((pr_number, reason, is_integrated))


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "Tester")
    _ok(repo, "config", "user.email", "tester@example.invalid")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "init base")
    return repo, _ok(repo, "rev-parse", "HEAD")


class Phase0ReplayMissingAncestorTests(unittest.TestCase):
    def test_missing_ancestor_conflict_marked_transient_and_not_ejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-missing-anc-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-13")

            # Omitted rollup commit A introduces contracts that #4029 and #4044 later modify.
            (repo / "03-memory-brain").mkdir()
            (repo / "08-bmcp-protocol").mkdir()
            (repo / "03-memory-brain" / "contract.md").write_text("line1\nv1\nline3\n", encoding="utf-8")
            (repo / "08-bmcp-protocol" / "h-rj-hw-01.md").write_text("header\ncursor-v1\nfooter\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "chore(release): rollup (#3944)")

            (repo / "03-memory-brain" / "contract.md").write_text("line1\nv2\nline3\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "fix(03-memory-brain): calibrate status (#4029)")
            c_4029 = _ok(repo, "rev-parse", "HEAD")

            (repo / "08-bmcp-protocol" / "h-rj-hw-01.md").write_text("header\ncursor-v2\nfooter\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "docs(08-bmcp-protocol): align 4-tuple (#4044)")
            c_4044 = _ok(repo, "rev-parse", "HEAD")

            (repo / "prompts.md").write_text("owner j/k\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "docs(prompts): add owner prompts (#4061)")
            c_4061 = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            # Verify release/2026-12-13 itself has 0 conflict against main
            self.assertEqual(_run_git(repo, ["merge-tree", "--write-tree", main_sha, release_sha]).returncode, 0)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-13", main_sha)
            verified = [
                {"commit": {"sha": c_4029}, "pr_number": 4029},
                {"commit": {"sha": c_4044}, "pr_number": 4044},
                {"commit": {"sha": c_4061}, "pr_number": 4061},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )

            self.assertEqual([item["pr_number"] for item in replayed], [4061])
            self.assertTrue((repo / "prompts.md").exists())
            self.assertEqual(len(ejected), 2)
            for item, pr_num in zip(ejected, [4029, 4044]):
                self.assertEqual(item["number"], pr_num)
                self.assertEqual(item["reason"], "cherry_pick_blocked_by_missing_ancestor")
                self.assertTrue(item.get("transient"))

            gh = _StubGH()
            eject_replay_failures(gh, ejected, "release/2026-12-13")
            self.assertEqual(gh.eject_calls, [])
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_real_main_hotfix_conflict_with_earlier_omitted_commit_still_ejects_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-real-hotfix-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            (repo / "conflict.txt").write_text("v0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "add conflict.txt")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            # Main advances with a hotfix on conflict.txt
            (repo / "conflict.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "hotfix on main")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            # Release has omitted unrelated commit A, then commit B conflicting with main hotfix
            _ok(repo, "checkout", "-b", "release/2026-12-13", common_sha)
            (repo / "omitted.txt").write_text("omitted\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "omitted commit (#5001)")

            (repo / "conflict.txt").write_text("release conflicting change\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "real conflict (#5002)")
            c_5002 = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-13", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c_5002}, "pr_number": 5002}],
                lambda args: _run_git(repo, args),
                convergence_ref=release_sha,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 5002)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertNotIn("transient", ejected[0])

            gh = _StubGH()
            eject_replay_failures(gh, ejected, "release/2026-12-13")
            self.assertEqual(len(gh.eject_calls), 1)
            self.assertEqual(gh.eject_calls[0][0], 5002)
            self.assertTrue(gh.eject_calls[0][2])

    def test_missing_ancestor_even_when_omitted_ancestor_conflicts_with_main_on_other_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-other-conflict-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "other.txt").write_text("v0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "add other.txt")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "other.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "hotfix other.txt")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-13", common_sha)
            (repo / "other.txt").write_text("release other\n", encoding="utf-8")
            (repo / "dep.txt").write_text("dep v1\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "omitted conflicting ancestor (#6001)")

            (repo / "dep.txt").write_text("dep v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "dependent on dep.txt (#6002)")
            c_6002 = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-13", main_sha)
            replayed, ejected = replay_verified_commits(
                [{"commit": {"sha": c_6002}, "pr_number": 6002}],
                lambda args: _run_git(repo, args),
                convergence_ref=release_sha,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 6002)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(ejected[0].get("transient"))

    def test_merge_tree_unsupported_returns_false_fail_closed(self) -> None:
        def fake_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
            cmd = list(args)
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^2"):
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^1"):
                return subprocess.CompletedProcess(cmd, 0, "a" * 40 + "\n", "")
            if cmd[:2] == ["merge-base", "--is-ancestor"]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if cmd[:1] == ["merge-tree"]:
                return subprocess.CompletedProcess(cmd, 129, "", "unknown option --write-tree")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        self.assertFalse(
            _is_missing_ancestor_cherry_pick_conflict("b" * 40, fake_git, unmerged_files={"dep.txt"})
        )

    def test_merge_commit_rejected_fail_closed_in_missing_ancestor_check(self) -> None:
        def fake_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
            cmd = list(args)
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^2"):
                return subprocess.CompletedProcess(cmd, 0, "c" * 40 + "\n", "")
            raise AssertionError(f"unexpected git call after merge-commit short-circuit: {cmd}")

        self.assertFalse(
            _is_missing_ancestor_cherry_pick_conflict("b" * 40, fake_git, unmerged_files={"dep.txt"})
        )

    def test_cherry_pick_abort_failure_raises_and_halts_subsequent_replay(self) -> None:
        called_shas: List[str] = []
        diff_u_calls = 0

        def fake_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
            nonlocal diff_u_calls
            cmd = list(args)
            if cmd[:2] == ["rev-parse", "HEAD"]:
                return subprocess.CompletedProcess(cmd, 0, "1" * 40 + "\n", "")
            if cmd[:3] == ["rev-list", "--parents", "-n"]:
                return subprocess.CompletedProcess(cmd, 0, f"{cmd[4]} {'1' * 40}\n", "")
            if "cherry-pick" in cmd and "--abort" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "fatal: cannot abort dirty worktree")
            if "cherry-pick" in cmd:
                called_shas.append(cmd[-1])
                return subprocess.CompletedProcess(cmd, 1, "", "CONFLICT")
            if cmd == ["diff", "--name-only", "--diff-filter=U"]:
                diff_u_calls += 1
                return subprocess.CompletedProcess(cmd, 0, "conflict.txt\n", "")
            if cmd == ["diff", "--cached", "--quiet"]:
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^2"):
                return subprocess.CompletedProcess(cmd, 1, "", "")
            if cmd[:3] == ["rev-parse", "--verify", "--quiet"] and cmd[3].endswith("^1"):
                return subprocess.CompletedProcess(cmd, 0, "2" * 40 + "\n", "")
            if cmd[:2] == ["merge-base", "--is-ancestor"]:
                return subprocess.CompletedProcess(cmd, 0, "", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        verified = [
            {"commit": {"sha": "a" * 40}, "pr_number": 7001},
            {"commit": {"sha": "b" * 40}, "pr_number": 7002},
        ]
        with self.assertRaises(RuntimeError) as ctx:
            replay_verified_commits(verified, fake_git)
        self.assertIn("cherry-pick --abort failed", str(ctx.exception))
        self.assertEqual(called_shas, ["a" * 40])
        self.assertEqual(diff_u_calls, 1)
