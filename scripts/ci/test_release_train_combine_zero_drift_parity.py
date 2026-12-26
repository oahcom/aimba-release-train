"""Real-Git regression tests for zero-drift blob parity alignment in explicit Aimba-Combine-With-Commit."""
from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci.release_train_git_utils import replay_verified_commits
from scripts.ci.test_release_train_combine_with_commit import _make_item


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo), capture_output=True, text=True, check=False,
    )


def _git_ok(repo: Path, *args: str) -> str:
    p = _git(repo, *args)
    assert p.returncode == 0, f"git {args} failed: {p.stderr}"
    return p.stdout.strip()




class TestCombineZeroDriftParity(unittest.TestCase):
    def _init_repo(self) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git_ok(repo, "init", "-b", "main")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git_ok(repo, "add", "base.txt")
        _git_ok(repo, "commit", "-m", "init")
        return repo

    def test_explicit_combine_resolves_add_add_zero_drift_conflict_and_keeps_new_files(self) -> None:
        repo = self._init_repo()
        _git_ok(repo, "checkout", "-b", "release")
        (repo / "shared.md").write_text("v1\n", encoding="utf-8")
        (repo / "new_contract.md").write_text("brand new\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md", "new_contract.md")
        _git_ok(repo, "commit", "-m", "PR A")
        sha_a = _git_ok(repo, "rev-parse", "HEAD")

        # Interleaved update on release converges shared.md to v2_final
        (repo / "shared.md").write_text("v2_final\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "interleaved update")

        # Explicit combiner PR B adds audit note without touching shared.md
        (repo / "audit_b.md").write_text("verified\n", encoding="utf-8")
        _git_ok(repo, "add", "audit_b.md")
        _git_ok(repo, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_b = _git_ok(repo, "rev-parse", "HEAD")

        # Main independently landed shared.md == v2_final (zero drift vs sha_b)
        _git_ok(repo, "checkout", "main")
        (repo / "shared.md").write_text("v2_final\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "main hotfix shared.md")

        replayed, ejected = replay_verified_commits(
            [_make_item(sha_a, 101), _make_item(sha_b, 102, combine_with=[sha_a])],
            lambda args: _git(repo, *args),
            convergence_ref="release",
        )
        self.assertEqual(ejected, [])
        self.assertEqual({r["pr_number"] for r in replayed}, {101, 102})
        self.assertEqual((repo / "shared.md").read_text(encoding="utf-8"), "v2_final\n")
        self.assertEqual((repo / "new_contract.md").read_text(encoding="utf-8"), "brand new\n")
        self.assertEqual((repo / "audit_b.md").read_text(encoding="utf-8"), "verified\n")

    def test_explicit_combine_resolves_nested_modify_delete_both_absent(self) -> None:
        repo = self._init_repo()
        wf = repo / ".github" / "workflows" / "legacy.yml"
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text("old\n", encoding="utf-8")
        _git_ok(repo, "add", ".github/workflows/legacy.yml")
        _git_ok(repo, "commit", "-m", "add legacy wf")

        _git_ok(repo, "checkout", "-b", "release")
        wf.write_text("modified\n", encoding="utf-8")
        (repo / "keep.md").write_text("keep\n", encoding="utf-8")
        _git_ok(repo, "add", ".github/workflows/legacy.yml", "keep.md")
        _git_ok(repo, "commit", "-m", "PR A")
        sha_a = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "rm", ".github/workflows/legacy.yml")
        _git_ok(repo, "commit", "-m", "derust delete on release")

        (repo / "audit_b.md").write_text("verified\n", encoding="utf-8")
        _git_ok(repo, "add", "audit_b.md")
        _git_ok(repo, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_b = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        _git_ok(repo, "rm", ".github/workflows/legacy.yml")
        _git_ok(repo, "commit", "-m", "derust delete on main")

        replayed, ejected = replay_verified_commits(
            [_make_item(sha_a, 201), _make_item(sha_b, 202, combine_with=[sha_a])],
            lambda args: _git(repo, *args),
            convergence_ref="release",
        )
        self.assertEqual(ejected, [])
        self.assertFalse((repo / ".github" / "workflows" / "legacy.yml").exists())
        self.assertEqual((repo / "keep.md").read_text(encoding="utf-8"), "keep\n")

    def test_explicit_combine_fails_closed_on_single_byte_drift(self) -> None:
        repo = self._init_repo()
        _git_ok(repo, "checkout", "-b", "release")
        (repo / "shared.md").write_text("rel_v1\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "PR A")
        sha_a = _git_ok(repo, "rev-parse", "HEAD")

        (repo / "audit_b.md").write_text("verified\n", encoding="utf-8")
        _git_ok(repo, "add", "audit_b.md")
        _git_ok(repo, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_b = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        (repo / "shared.md").write_text("main_different\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "main divergent")

        replayed, ejected = replay_verified_commits(
            [_make_item(sha_a, 301), _make_item(sha_b, 302, combine_with=[sha_a])],
            lambda args: _git(repo, *args),
            convergence_ref="release",
        )
        self.assertEqual(replayed, [])
        self.assertTrue(any(e.get("reason") == "combine_with_commit_head_conflict" for e in ejected))


    def test_explicit_combine_non_ascii_zero_drift_succeeds_and_drift_fails_closed(self) -> None:
        # Case 1: non-ASCII path with 100% drift MUST fail-closed (regression for core.quotepath bypass)
        repo1 = self._init_repo()
        _git_ok(repo1, "checkout", "-b", "release")
        (repo1 / "中文.md").write_text("RELEASE_CONTENT_V1\n", encoding="utf-8")
        _git_ok(repo1, "add", "中文.md")
        _git_ok(repo1, "commit", "-m", "PR A non-ascii")
        sha_a1 = _git_ok(repo1, "rev-parse", "HEAD")

        (repo1 / "audit_b.md").write_text("verified\n", encoding="utf-8")
        _git_ok(repo1, "add", "audit_b.md")
        _git_ok(repo1, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a1}")
        sha_b1 = _git_ok(repo1, "rev-parse", "HEAD")

        _git_ok(repo1, "checkout", "main")
        (repo1 / "中文.md").write_text("MAIN_COMPLETELY_DIFFERENT\n", encoding="utf-8")
        _git_ok(repo1, "add", "中文.md")
        _git_ok(repo1, "commit", "-m", "main divergent non-ascii")

        replayed1, ejected1 = replay_verified_commits(
            [_make_item(sha_a1, 401), _make_item(sha_b1, 402, combine_with=[sha_a1])],
            lambda args: _git(repo1, *args),
            convergence_ref="release",
        )
        self.assertEqual(replayed1, [])
        self.assertTrue(any(e.get("reason") == "combine_with_commit_head_conflict" for e in ejected1))

        # Case 2: non-ASCII nested path with exact zero-drift parity succeeds
        repo2 = self._init_repo()
        _git_ok(repo2, "checkout", "-b", "release")
        zh_dir = repo2 / "文档目录"
        zh_dir.mkdir(parents=True, exist_ok=True)
        (zh_dir / "说明.md").write_text("v1\n", encoding="utf-8")
        (repo2 / "keep_new.md").write_text("keep\n", encoding="utf-8")
        _git_ok(repo2, "add", "文档目录/说明.md", "keep_new.md")
        _git_ok(repo2, "commit", "-m", "PR A non-ascii")
        sha_a2 = _git_ok(repo2, "rev-parse", "HEAD")

        (zh_dir / "说明.md").write_text("v2_synced\n", encoding="utf-8")
        _git_ok(repo2, "add", "文档目录/说明.md")
        _git_ok(repo2, "commit", "-m", "interleaved sync")

        (repo2 / "audit_b.md").write_text("ok\n", encoding="utf-8")
        _git_ok(repo2, "add", "audit_b.md")
        _git_ok(repo2, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a2}")
        sha_b2 = _git_ok(repo2, "rev-parse", "HEAD")

        _git_ok(repo2, "checkout", "main")
        zh_dir.mkdir(parents=True, exist_ok=True)
        (zh_dir / "说明.md").write_text("v2_synced\n", encoding="utf-8")
        _git_ok(repo2, "add", "文档目录/说明.md")
        _git_ok(repo2, "commit", "-m", "main synced non-ascii")

        replayed2, ejected2 = replay_verified_commits(
            [_make_item(sha_a2, 411), _make_item(sha_b2, 412, combine_with=[sha_a2])],
            lambda args: _git(repo2, *args),
            convergence_ref="release",
        )
        self.assertEqual(ejected2, [])
        self.assertEqual({r["pr_number"] for r in replayed2}, {411, 412})
        self.assertEqual((repo2 / "文档目录" / "说明.md").read_text(encoding="utf-8"), "v2_synced\n")
        self.assertEqual((repo2 / "keep_new.md").read_text(encoding="utf-8"), "keep\n")

    def test_explicit_combine_fails_closed_when_dashdash_file_exists_and_target_drifts(self) -> None:
        repo = self._init_repo()
        (repo / "--").write_text("decoy\n", encoding="utf-8")
        _git_ok(repo, "add", "--", "--")
        _git_ok(repo, "commit", "-m", "add literal -- file")

        _git_ok(repo, "checkout", "-b", "release")
        (repo / "shared.md").write_text("rel_only\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "PR A")
        sha_a = _git_ok(repo, "rev-parse", "HEAD")

        (repo / "audit_b.md").write_text("verified\n", encoding="utf-8")
        _git_ok(repo, "add", "audit_b.md")
        _git_ok(repo, "commit", "-m", f"combiner B\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_b = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        (repo / "shared.md").write_text("main_different\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "main divergent")

        replayed, ejected = replay_verified_commits(
            [_make_item(sha_a, 501), _make_item(sha_b, 502, combine_with=[sha_a])],
            lambda args: _git(repo, *args),
            convergence_ref="release",
        )
        self.assertEqual(replayed, [])
        self.assertTrue(any(e.get("reason") == "combine_with_commit_head_conflict" for e in ejected))

    def test_explicit_combine_fails_closed_when_trailing_member_is_not_verified_combiner(self) -> None:
        repo = self._init_repo()
        _git_ok(repo, "checkout", "-b", "release")
        (repo / "shared.md").write_text("v1\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "PR A")
        sha_a = _git_ok(repo, "rev-parse", "HEAD")

        (repo / "audit_b.md").write_text("b\n", encoding="utf-8")
        _git_ok(repo, "add", "audit_b.md")
        _git_ok(repo, "commit", "-m", "combiner B")
        sha_b = _git_ok(repo, "rev-parse", "HEAD")

        # Interleaved commit converges shared.md to v2_final (so combined_tree still has v1 and conflicts with main)
        (repo / "shared.md").write_text("v2_final\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "interleaved sync")

        # Trailing commit C sits after interleaved sync (tree has v2_final) but C is NOT a verified combiner
        (repo / "c_only.md").write_text("c\n", encoding="utf-8")
        _git_ok(repo, "add", "c_only.md")
        _git_ok(repo, "commit", "-m", "trailing target C")
        sha_c = _git_ok(repo, "rev-parse", "HEAD")

        _git_ok(repo, "checkout", "main")
        (repo / "shared.md").write_text("v2_final\n", encoding="utf-8")
        _git_ok(repo, "add", "shared.md")
        _git_ok(repo, "commit", "-m", "main v2_final")

        replayed, ejected = replay_verified_commits(
            [
                _make_item(sha_a, 601),
                _make_item(sha_b, 602, combine_with=[sha_a, sha_c]),
                _make_item(sha_c, 603),
            ],
            lambda args: _git(repo, *args),
            convergence_ref="release",
        )
        self.assertEqual(replayed, [])
        self.assertTrue(any(e.get("reason") == "combine_with_commit_head_conflict" for e in ejected))

if __name__ == "__main__":
    unittest.main()
