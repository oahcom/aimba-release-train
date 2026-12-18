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


class Phase0ReplayHotfixReconciliationTests(unittest.TestCase):
    def test_reconciled_hotfix_conflict_with_modify_delete_and_content_unblocks_downstream(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-reconcile-27cfd-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / ".github" / "workflows").mkdir(parents=True)
            (repo / "scripts" / "ci").mkdir(parents=True)
            (repo / ".github" / "workflows" / "fast-track-train-verify.yml").write_text("name: ft\n", encoding="utf-8")
            (repo / ".github" / "workflows" / "pr-issue-lifecycle.yml").write_text("v0\nline2\n", encoding="utf-8")
            (repo / "scripts" / "ci" / "test_pr_issue_lifecycle.py").write_text("assert 1 == 1\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "add workflow and test")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            # Main deletes fast-track-train-verify.yml and hotfixes pr-issue-lifecycle.yml
            _ok(repo, "rm", ".github/workflows/fast-track-train-verify.yml")
            (repo / ".github" / "workflows" / "pr-issue-lifecycle.yml").write_text("main hotfix\nline2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "hotfix workflows on main")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            # Release has C_old (like 27cfd2cf2da0) touching all 3 files
            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / ".github" / "workflows" / "fast-track-train-verify.yml").write_text("name: ft\nconcurrency: true\n", encoding="utf-8")
            (repo / ".github" / "workflows" / "pr-issue-lifecycle.yml").write_text("release concurrency\nline2\n", encoding="utf-8")
            (repo / "scripts" / "ci" / "test_pr_issue_lifecycle.py").write_text("assert 1 == 1\nassert 2 == 2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "chore(ci): enable concurrency (#4001)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            # Later PR #4157 reconciles the two conflicted workflow files with main
            _ok(repo, "rm", ".github/workflows/fast-track-train-verify.yml")
            (repo / ".github" / "workflows" / "pr-issue-lifecycle.yml").write_text("main hotfix\nline2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "ci: reconcile workflow files with main (#4157)")
            c_reconcile = _ok(repo, "rev-parse", "HEAD")

            # Downstream PR #4187 updates test_pr_issue_lifecycle.py building on C_old
            (repo / "scripts" / "ci" / "test_pr_issue_lifecycle.py").write_text(
                "assert 1 == 1\nassert 2 == 2\nassert 3 == 3\n", encoding="utf-8"
            )
            _ok(repo, "commit", "-am", "test(ci): extend lifecycle test (#4187)")
            c_downstream = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            # Verify release/2026-12-15 has 0 conflict against main
            self.assertEqual(_run_git(repo, ["merge-tree", "--write-tree", main_sha, release_sha]).returncode, 0)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            # #4157 carries verified review_evidence superseding #4001; file overlap alone is not
            # evidence and no longer reconciles anything.
            verified = [
                {"commit": {"sha": c_old}, "pr_number": 4001},
                {
                    "commit": {"sha": c_reconcile},
                    "pr_number": 4157,
                    "pr_meta": {"number": 4157, "headRefOid": c_reconcile},
                    "review_evidence": {
                        "verified_head_sha": c_reconcile,
                        "verified_via": "ci_gate",
                        "supersedes_commits": [c_old],
                    },
                },
                {"commit": {"sha": c_downstream}, "pr_number": 4187},
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([item["pr_number"] for item in replayed], [4001, 4187])
            self.assertFalse((repo / ".github" / "workflows" / "fast-track-train-verify.yml").exists())
            self.assertEqual(
                (repo / ".github" / "workflows" / "pr-issue-lifecycle.yml").read_text(encoding="utf-8"),
                "main hotfix\nline2\n",
            )
            self.assertEqual(
                (repo / "scripts" / "ci" / "test_pr_issue_lifecycle.py").read_text(encoding="utf-8"),
                "assert 1 == 1\nassert 2 == 2\nassert 3 == 3\n",
            )
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_verified_supersedes_evidence_reconciles_when_convergence_clean(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-supersede-marker-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init files")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("old release\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h1\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "old feature (#5010)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(
                repo,
                "commit",
                "-am",
                f"supersede old conflict (#5011)\n\nAimba-Supersedes-Commit: {c_old[:12]}",
            )
            c_new = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            # The commit-message trailer carried by #5011 is forgeable and ignored; only the
            # verified review_evidence channel below makes the supersedes claim authoritative.
            verified = [
                {"commit": {"sha": c_old}, "pr_number": 5010},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5011,
                    "pr_meta": {"number": 5011, "headRefOid": c_new},
                    "review_evidence": {
                        "verified_head_sha": c_new,
                        "verified_via": "ci_gate",
                        "supersedes_commits": [c_old],
                    },
                },
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([item["pr_number"] for item in replayed], [5010])
            self.assertEqual((repo / "helper.txt").read_text(encoding="utf-8"), "h1\n")
            self.assertEqual((repo / "hotfix.txt").read_text(encoding="utf-8"), "main hotfix\n")

    def test_explicit_supersedes_marker_still_fails_closed_when_convergence_conflicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-supersede-fail-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init hotfix.txt")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("unresolved release\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "old conflict (#5020)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "unrelated.txt").write_text("u1\n", encoding="utf-8")
            _ok(repo, "add", "unrelated.txt")
            _ok(repo, "commit", "-m", "bogus supersede without fixing hotfix.txt (#5021)")
            c_new = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            verified = [
                {"commit": {"sha": c_old}, "pr_number": 5020},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5021,
                    "pr_meta": {"body": f"<!-- aimba-supersedes-commit: {c_old} -->"},
                },
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [5021])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 5020)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")

    def test_self_supersedes_marker_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-self-supersede-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init hotfix.txt")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("self conflicting\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "self (#5030)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            verified = [
                {
                    "commit": {"sha": c_old},
                    "pr_number": 5030,
                    "pr_meta": {"body": f"<!-- aimba-supersedes-commit: {c_old} -->"},
                },
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=None,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 5030)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")

    def test_reconciled_commit_with_only_conflicting_files_becomes_skipped_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-skip-empty-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init hotfix.txt")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("old release\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "old conflict only (#5040)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "align with main (#5041)")
            c_new = _ok(repo, "rev-parse", "HEAD")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            verified = [
                {"commit": {"sha": c_old}, "pr_number": 5040},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5041,
                    "pr_meta": {"number": 5041, "headRefOid": c_new},
                    "review_evidence": {
                        "verified_head_sha": c_new,
                        "verified_via": "ci_gate",
                        "supersedes_commits": [c_old],
                    },
                },
            ]
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(replayed, [])
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)

    def test_tampered_pr_body_supersedes_marker_rejected_without_verified_binding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tamper-supersede-") as tmp:
            import hashlib

            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init files")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("old release\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h1\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "old feature (#5050)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "unrelated.txt").write_text("u1\n", encoding="utf-8")
            _ok(repo, "add", "unrelated.txt")
            _ok(repo, "commit", "-m", "later without immutable trailer (#5051)")
            c_new = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "converge hotfix separately (#5052)")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            # Case A: unbound pr_meta.body injection (no verified_pr_body_sha256)
            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            verified_unbound = [
                {"commit": {"sha": c_old}, "pr_number": 5050},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5051,
                    "pr_meta": {"body": f"<!-- aimba-supersedes-commit: {c_old[:12]} -->"},
                },
            ]
            replayed, ejected = replay_verified_commits(
                verified_unbound, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed], [5051])
            self.assertEqual([item["number"] for item in ejected], [5050])

            # Case B: co-mutated digest inside mutable pr_meta (no independent review_evidence)
            _ok(repo, "checkout", "-B", "release-staging/2026-12-15", main_sha)
            tampered_body = f"<!-- aimba-supersedes-commit: {c_old[:12]} -->"
            tampered_digest = hashlib.sha256(tampered_body.encode("utf-8")).hexdigest()
            verified_tampered = [
                {"commit": {"sha": c_old}, "pr_number": 5050},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5051,
                    "pr_meta": {
                        "body": tampered_body,
                        "headRefOid": c_new,
                        "verified_pr_body_sha256": tampered_digest,
                        "verified_head_sha": c_new,
                    },
                },
            ]
            replayed2, ejected2 = replay_verified_commits(
                verified_tampered, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed2], [5051])
            self.assertEqual([item["number"] for item in ejected2], [5050])

            # Case C: authentic original reviewed digest, followed by post-review body mutation
            _ok(repo, "checkout", "-B", "release-staging/2026-12-15", main_sha)
            original_body = "Original reviewed PR description without supersession marker"
            original_digest = hashlib.sha256(original_body.encode("utf-8")).hexdigest()
            verified_post_mutation = [
                {"commit": {"sha": c_old}, "pr_number": 5050},
                {
                    "commit": {"sha": c_new},
                    "pr_number": 5051,
                    "pr_meta": {"body": tampered_body, "headRefOid": c_new},
                    "review_evidence": {
                        "verified_pr_body_sha256": original_digest,
                        "verified_head_sha": c_new,
                    },
                },
            ]
            replayed3, ejected3 = replay_verified_commits(
                verified_post_mutation, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed3], [5051])
            self.assertEqual([item["number"] for item in ejected3], [5050])

            # Case D: missing verified_head_sha or mismatched headRefOid in review_evidence
            for bad_ev in (
                {"verified_pr_body_sha256": tampered_digest},
                {"verified_pr_body_sha256": tampered_digest, "verified_head_sha": "f" * 40},
            ):
                _ok(repo, "checkout", "-B", "release-staging/2026-12-15", main_sha)
                replayed4, ejected4 = replay_verified_commits(
                    [
                        {"commit": {"sha": c_old}, "pr_number": 5050},
                        {
                            "commit": {"sha": c_new},
                            "pr_number": 5051,
                            "pr_meta": {"body": tampered_body, "headRefOid": c_new},
                            "review_evidence": bad_ev,
                        },
                    ],
                    lambda args: _run_git(repo, args),
                    convergence_ref=release_sha,
                )
                self.assertEqual([item["pr_number"] for item in replayed4], [5051])
                self.assertEqual([item["number"] for item in ejected4], [5050])

            # Case E: raw unverified item.supersedes_commits rejected; valid review_evidence accepted
            _ok(repo, "checkout", "-B", "release-staging/2026-12-15", main_sha)
            replayed5, ejected5 = replay_verified_commits(
                [
                    {"commit": {"sha": c_old}, "pr_number": 5050},
                    {
                        "commit": {"sha": c_new},
                        "pr_number": 5051,
                        "supersedes_commits": [c_old[:12]],
                    },
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=release_sha,
            )
            self.assertEqual([item["pr_number"] for item in replayed5], [5051])
            self.assertEqual([item["number"] for item in ejected5], [5050])

            _ok(repo, "checkout", "-B", "release-staging/2026-12-15", main_sha)
            replayed6, ejected6 = replay_verified_commits(
                [
                    {"commit": {"sha": c_old}, "pr_number": 5050},
                    {
                        "commit": {"sha": c_new},
                        "pr_number": 5051,
                        "pr_meta": {"body": tampered_body, "headRefOid": c_new},
                        "review_evidence": {
                            "verified_pr_body_sha256": tampered_digest,
                            "verified_head_sha": c_new,
                        },
                    },
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=release_sha,
            )
            self.assertEqual(ejected6, [])
            self.assertEqual([item["pr_number"] for item in replayed6], [5050, 5051])

    def test_missing_head_ref_oid_or_item_sha_rejected_by_extract_verified_pr_body(self) -> None:
        import hashlib
        from scripts.ci.release_train_git_utils import _extract_verified_pr_body

        body = "<!-- aimba-supersedes-commit: abcdef123456 -->"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        sha = "a" * 40
        self.assertEqual(
            _extract_verified_pr_body(
                {
                    "pr_meta": {"body": body},
                    "review_evidence": {"verified_pr_body_sha256": digest, "verified_head_sha": sha},
                },
                sha,
            ),
            "",
        )
        self.assertEqual(
            _extract_verified_pr_body(
                {
                    "pr_meta": {"body": body, "headRefOid": sha},
                    "review_evidence": {"verified_pr_body_sha256": digest, "verified_head_sha": sha},
                },
                "",
            ),
            "",
        )
        self.assertEqual(
            _extract_verified_pr_body(
                {
                    "pr_meta": {"body": body, "headRefOid": sha},
                    "review_evidence": {"verified_pr_body_sha256": digest, "verified_head_sha": sha},
                },
                sha,
            ),
            body,
        )

    def test_audit_integrated_commits_wires_review_evidence_to_replay_e2e(self) -> None:
        import hashlib
        import json
        from scripts.ci.release_train_integration import audit_integrated_commits

        with tempfile.TemporaryDirectory(prefix="art-e2e-ev-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            (repo / "hotfix.txt").write_text("v0\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h0\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "init files")
            common_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "main hotfix")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "release/2026-12-15", common_sha)
            (repo / "hotfix.txt").write_text("old release\n", encoding="utf-8")
            (repo / "helper.txt").write_text("h1\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "old feature (#5060)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "unrelated.txt").write_text("u1\n", encoding="utf-8")
            _ok(repo, "add", "unrelated.txt")
            _ok(repo, "commit", "-m", "supersede via verified review_evidence (#5061)")
            c_new = _ok(repo, "rev-parse", "HEAD")

            (repo / "hotfix.txt").write_text("main hotfix\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "converge hotfix (#5062)")
            release_sha = _ok(repo, "rev-parse", "HEAD")

            pr_body = f"<!-- aimba-supersedes-commit: {c_old[:12]} -->"
            pr_body_sha = hashlib.sha256(pr_body.encode("utf-8")).hexdigest()
            ev_old = json.dumps({"head_sha": c_old, "verdict": "APPROVE_2X"})
            ev_new = json.dumps({
                "head_sha": c_new,
                "verdict": "APPROVE_2X",
                "pr_body_sha256": pr_body_sha,
            })
            metas = {
                5060: {
                    "number": 5060, "state": "MERGED", "mergedAt": "2026-12-14T10:00:00Z",
                    "baseRefName": "release/2026-12-15", "headRefOid": c_old,
                    "mergeCommit": {"oid": c_old}, "body": "", "labels": [],
                    "comments": [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {ev_old} -->"}],
                },
                5061: {
                    "number": 5061, "state": "MERGED", "mergedAt": "2026-12-14T10:05:00Z",
                    "baseRefName": "release/2026-12-15", "headRefOid": c_new,
                    "mergeCommit": {"oid": c_new}, "body": pr_body, "labels": [],
                    "comments": [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {ev_new} -->"}],
                },
            }
            verified_markers = {
                5060: {"head_sha": c_old, "verdict": "APPROVE_2X"},
                5061: {"head_sha": c_new, "verdict": "APPROVE_2X", "pr_body_sha256": pr_body_sha},
            }

            def _verify_with_marker(m):
                m["_verified_review_marker"] = verified_markers[m["number"]]
                return True, "ok"

            verified, unverified = audit_integrated_commits(
                [{"sha": c_old, "subject": "old feature (#5060)"}, {"sha": c_new, "subject": "supersede via verified review_evidence (#5061)"}],
                lambda n: metas.get(n),
                _verify_with_marker,
                integration_branch="release/2026-12-15",
                repo_dir=str(repo),
                main_sha=main_sha,
            )
            self.assertEqual(unverified, [])
            self.assertIn("review_evidence", verified[1])
            self.assertEqual(verified[1]["review_evidence"]["verified_pr_body_sha256"], pr_body_sha)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-15", main_sha)
            replayed, ejected = replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=release_sha,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([item["pr_number"] for item in replayed], [5060, 5061])

    def test_ambiguous_short_supersedes_prefix_rejected_fail_closed(self) -> None:
        from scripts.ci.release_train_git_utils import _matches_commit_sha

        sha_a = "abcdef1" + "0" * 33
        sha_b = "abcdef1" + "1" * 33
        self.assertFalse(_matches_commit_sha(sha_a, ["abcdef1"], known_shas=[sha_a, sha_b]))
        self.assertTrue(_matches_commit_sha(sha_a, ["abcdef10"], known_shas=[sha_a, sha_b]))

    def test_audit_to_replay_rejects_malformed_newer_marker_when_earlier_marker_verified(self) -> None:
        import json
        from scripts.ci.release_train_integration import audit_integrated_commits
        from scripts.ci.release_train_evidence import verify_review_evidence
        from scripts.ci.release_train_evidence import verify_rebased_review_evidence

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            _ok(repo, "init")
            _ok(repo, "config", "user.email", "test@example.com")
            _ok(repo, "config", "user.name", "Test")
            (repo / "base.txt").write_text("base\n", encoding="utf-8")
            _ok(repo, "add", "base.txt")
            _ok(repo, "commit", "-m", "base")
            main_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "old.txt").write_text("old\n", encoding="utf-8")
            _ok(repo, "add", "old.txt")
            _ok(repo, "commit", "-m", "old feature (#5070)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "new.txt").write_text("new\n", encoding="utf-8")
            _ok(repo, "add", "new.txt")
            _ok(repo, "commit", "-m", "new feature (#5071)")
            c_new = _ok(repo, "rev-parse", "HEAD")

            valid_old_ev = json.dumps({
                "schema_version": 2,
                "head_sha": c_old,
                "verdict": "APPROVE_2X",
                "worker_session": "w-5070",
                "reviewer_1": "r1-5070",
                "reviewer_2": "r2-5070",
                "review_provider": "chatgpt",
                "reviewer_1_provider": "chatgpt",
                "reviewer_2_provider": "chatgpt",
                "final_verdict_1": "APPROVE",
                "final_verdict_2": "APPROVE",
                "reviewer_1_prompt_sha256": "a" * 64,
                "reviewer_2_prompt_sha256": "b" * 64,
                "reviewer_1_reply_sha256": "c" * 64,
                "reviewer_2_reply_sha256": "d" * 64,
                "reviewer_1_reply": "R1-5070\nFINAL_VERDICT: APPROVE",
                "reviewer_2_reply": "R2-5070\nFINAL_VERDICT: APPROVE",
                "reviewed_at": "2026-12-14T10:00:00Z",
            })
            valid_new_ev = json.dumps({
                "schema_version": 2,
                "head_sha": c_new,
                "verdict": "APPROVE_2X",
                "worker_session": "w-5071",
                "reviewer_1": "r1-5071",
                "reviewer_2": "r2-5071",
                "review_provider": "chatgpt",
                "reviewer_1_provider": "chatgpt",
                "reviewer_2_provider": "chatgpt",
                "final_verdict_1": "APPROVE",
                "final_verdict_2": "APPROVE",
                "reviewer_1_prompt_sha256": "a" * 64,
                "reviewer_2_prompt_sha256": "b" * 64,
                "reviewer_1_reply_sha256": "c" * 64,
                "reviewer_2_reply_sha256": "d" * 64,
                "reviewer_1_reply": "R1-5071\nFINAL_VERDICT: APPROVE",
                "reviewer_2_reply": "R2-5071\nFINAL_VERDICT: APPROVE",
                "reviewed_at": "2026-12-14T10:04:00Z",
            })
            forged_newer_ev = json.dumps({
                "schema_version": 2,
                "head_sha": c_new,
                "verdict": "APPROVE_2X",
                "supersedes_commits": [c_old],
                "pr_body_sha256": "f" * 64,
            })
            metas = {
                5070: {
                    "number": 5070, "state": "MERGED", "mergedAt": "2026-12-14T10:00:00Z",
                    "baseRefName": "release/2026-12-15", "headRefOid": c_old,
                    "mergeCommit": {"oid": c_old}, "body": "", "labels": [],
                    "comments": [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {valid_old_ev} -->"}],
                },
                5071: {
                    "number": 5071, "state": "MERGED", "mergedAt": "2026-12-14T10:05:00Z",
                    "baseRefName": "release/2026-12-15", "headRefOid": c_new,
                    "mergeCommit": {"oid": c_new}, "body": "", "labels": [],
                    "comments": [
                        {"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {valid_new_ev} -->"},
                        {"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {forged_newer_ev} -->"},
                    ],
                },
            }

            def real_verify(meta: dict) -> tuple[bool, str]:
                marker_out: dict = {}
                ok, reason, _ = verify_rebased_review_evidence(
                    meta.get("comments") or [],
                    meta["headRefOid"],
                    meta["_integration_commit_sha"],
                    review_verifier=verify_review_evidence,
                    session_verifier=None,
                    pr_number=meta["number"],
                    repo="oahcom/aimba-release-train",
                    repo_dir=str(repo),
                    commit_timestamp=meta["mergedAt"],
                    verified_marker_out=marker_out,
                )
                if ok:
                    meta["_verified_review_marker"] = marker_out
                return ok, reason

            verified, unverified = audit_integrated_commits(
                [{"sha": c_old, "subject": "old feature (#5070)"}, {"sha": c_new, "subject": "new feature (#5071)"}],
                lambda n: metas.get(n),
                real_verify,
                integration_branch="release/2026-12-15",
                repo_dir=str(repo),
                main_sha=main_sha,
            )
            self.assertEqual(unverified, [])
            self.assertEqual(len(verified), 2)
            rev_ev = verified[1]["review_evidence"]
            self.assertEqual(rev_ev["verified_head_sha"], c_new)
            self.assertNotIn("supersedes_commits", rev_ev)
            self.assertNotIn("verified_pr_body_sha256", rev_ev)
