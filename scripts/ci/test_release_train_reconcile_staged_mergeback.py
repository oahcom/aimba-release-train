"""Real-git tests for reconciling staged merge-back conflicts under strategy='ours'."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci.release_train_git_utils import replay_verified_commits


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _git_ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(cwd: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        p = cwd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git_ok(cwd, "add", "-A")
    _git_ok(
        cwd,
        "-c", "user.name=test",
        "-c", "user.email=test@local",
        "commit", "-m", message,
    )
    return _git_ok(cwd, "rev-parse", "HEAD")


class ReconcileStagedMergeBackConflictTests(unittest.TestCase):
    def _init_repo(self, root: Path) -> None:
        _git_ok(root, "init", "-b", "main")
        _git_ok(root, "config", "user.name", "test")
        _git_ok(root, "config", "user.email", "test@local")

    def test_ours_reconciliation_strips_later_reverted_staged_file_without_merge_back_rollback(self) -> None:
        """Reproduces 27cfd2cf: DU + UU + cleanly-applied-but-later-reverted file."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: false\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is False\n",
                },
                "base",
            )
            # Release branch adds ft.yml (like #3944), then bare commit modifies ft.yml + wf.yml + test_wf.py,
            # then later PR reverts wf.yml + test_wf.py back to False and updates ft.yml.
            _git_ok(repo, "checkout", "-b", "release/2026-12-17", base_sha)
            _commit(repo, {"ft.yml": "name: ft\non:\n  pull_request:\n"}, "add ft.yml (#3944)")
            bare_sha = _commit(
                repo,
                {
                    "ft.yml": "name: ft\non:\n  pull_request:\nconcurrency:\n  cancel-in-progress: true\n",
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: true\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is True\n",
                },
                "chore(ci): enable cancel-in-progress (bare)",
            )
            later_sha = _commit(
                repo,
                {
                    "ft.yml": "name: ft\non:\n  pull_request:\nconcurrency:\n  cancel-in-progress: true\n# pinned\n",
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is False\n    # locked\n",
                },
                "fix(ci): revert wf.yml cancel-in-progress and lock tests (#4187)",
            )

            # Main hotfixes wf.yml to the post-revert state (and does NOT have ft.yml),
            # then release merges main so main is an ancestor of release tip.
            _git_ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                },
                "hotfix(ci): update wf.yml on main",
            )
            _git_ok(repo, "checkout", "release/2026-12-17")
            _git_ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-B", "staging", main_sha)
            run_git = lambda args: _git(repo, *args)
            items = [
                {"pr_number": None, "commit": {"sha": bare_sha}, "attested_by_pr": 4187},
                {"pr_number": 4187, "commit": {"sha": later_sha}},
            ]
            replayed, ejected = replay_verified_commits(items, run_git, convergence_ref=release_tip)
            bare_ejections = [e for e in ejected if str(e.get("commit") or "") == bare_sha]
            self.assertEqual(bare_ejections, [], f"bare commit should reconcile cleanly, got: {bare_ejections}")
            # Working tree must still assert False (not stale True from bare commit)
            self.assertIn("False", (repo / "test_wf.py").read_text(encoding="utf-8"))

    def test_ours_reconciliation_preserves_non_conflicting_files_in_same_commit(self) -> None:
        """Non-reverted files in the same commit MUST be preserved, never silently dropped."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: false\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is False\n\n\ndef other():\n    return 1\n",
                    "keep.md": "v1\n",
                },
                "base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-17", base_sha)
            bare_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: true\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is True\n\n\ndef other():\n    return 1\n",
                    "keep.md": "v2-must-preserve\n",
                },
                "bare commit with legitimate keep.md change",
            )
            later_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                    "test_wf.py": "def check():\n    assert cancel_in_progress is False\n\n\ndef other():\n    return 1\n\n\ndef test_fast_track():\n    assert True\n",
                },
                "later revert (#4187)",
            )
            _git_ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                },
                "main hotfix",
            )
            _git_ok(repo, "checkout", "release/2026-12-17")
            _git_ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-B", "staging", main_sha)
            run_git = lambda args: _git(repo, *args)
            items = [
                {"pr_number": None, "commit": {"sha": bare_sha}},
                {"pr_number": 4187, "commit": {"sha": later_sha}},
            ]
            replayed, ejected = replay_verified_commits(items, run_git, convergence_ref=release_tip)
            bare_replayed = [r for r in replayed if r["commit"]["sha"] == bare_sha]
            self.assertEqual(len(bare_replayed), 1, f"bare_sha must be replayed for keep.md; ejected={ejected}")
            bare_ejections = [e for e in ejected if str(e.get("commit") or "") == bare_sha]
            self.assertEqual(bare_ejections, [])
            self.assertEqual((repo / "keep.md").read_text(encoding="utf-8"), "v2-must-preserve\n")
            self.assertIn("False", (repo / "test_wf.py").read_text(encoding="utf-8"))

    def test_fail_closed_when_staged_conflict_file_not_covered_by_later_items(self) -> None:
        """If a staged file conflicts with convergence_ref and NO later item touches it, keep fail-closed."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: false\n",
                    "uncovered.py": "VALUE = 1\n",
                },
                "base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-17", base_sha)
            bare_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-old\n  cancel-in-progress: true\n",
                    "uncovered.py": "VALUE = 2\n",
                },
                "bare commit touching uncovered.py",
            )
            # An unverified/ejected intermediate commit changes uncovered.py to VALUE = 3,
            # while later_sha only touches wf.yml (NOT uncovered.py).
            _commit(repo, {"uncovered.py": "VALUE = 3\n"}, "unverified intermediate")
            later_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                },
                "later wf.yml only (#4187)",
            )
            _git_ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                },
                "main hotfix",
            )
            _git_ok(repo, "checkout", "release/2026-12-17")
            _git_ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-B", "staging", main_sha)
            run_git = lambda args: _git(repo, *args)
            items = [
                {"pr_number": None, "commit": {"sha": bare_sha}},
                {"pr_number": 4187, "commit": {"sha": later_sha}},
            ]
            replayed, ejected = replay_verified_commits(items, run_git, convergence_ref=release_tip)
            bare_ejections = [e for e in ejected if str(e.get("commit") or "") == bare_sha]
            self.assertEqual(len(bare_ejections), 1)
            self.assertIn("merge_back_conflict_with_release_branch", bare_ejections[0]["reason"])
            self.assertIn("uncovered.py", bare_ejections[0]["reason"])


if __name__ == "__main__":
    unittest.main()
