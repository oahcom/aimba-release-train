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


if __name__ == "__main__":
    unittest.main()
