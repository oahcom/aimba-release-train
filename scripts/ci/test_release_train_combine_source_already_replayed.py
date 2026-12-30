"""Regression tests: combined source SHAs are already replayed on main."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci.release_train_selection_replay import _find_already_replayed_shas


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args], cwd=cwd, text=True, capture_output=True,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(cwd: Path, filename: str, content: str, message: str) -> str:
    (cwd / filename).write_text(content, encoding="utf-8")
    _git(cwd, "add", filename)
    _git(cwd, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", message)
    return _git(cwd, "rev-parse", "HEAD")


class _GitOnlyGH:
    def __init__(self, cwd: Path) -> None:
        self.cwd = cwd

    def _run(self, args, *, cwd=None, **kwargs):
        proc = subprocess.run(args, cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout


class CombinedSourceAlreadyReplayedTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-combine-already-")
        self.repo = Path(self.temp.name)
        _git(self.repo, "init", "-b", "main")
        self.base = _commit(self.repo, "base.txt", "base\n", "chore: base")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _make_two_release_commits(self):
        _git(self.repo, "checkout", "-q", "-b", "release")
        a = _commit(self.repo, "a.txt", "from-a\n", "feat: A (#1)")
        b = _commit(self.repo, "b.txt", "from-b\n", "feat: B (#2)")
        _git(self.repo, "checkout", "-q", "main")
        return a, b

    def test_combine_commit_marks_members_already_replayed_despite_patch_id_mismatch(self) -> None:
        a, b = self._make_two_release_commits()
        main_combine = _commit(
            self.repo,
            "combined.txt",
            "from-a\nfrom-b\n",
            "feat(combine): combine net diff (#1, #2)\n\n"
            f"Aimba-Combine-With-Commit: {a}\n"
            f"(cherry picked from commit {a})\n"
            f"(cherry picked from commit {b})\n",
        )
        # Make the combine tree contain both member payloads without either source SHA being
        # an ancestor of main; patch-id of the combined commit differs from both members.
        (self.repo / "a.txt").write_text("from-a\n", encoding="utf-8")
        (self.repo / "b.txt").write_text("from-b\n", encoding="utf-8")
        _git(self.repo, "add", "a.txt", "b.txt")
        _git(self.repo, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--amend", "--no-edit")
        main_tip = _git(self.repo, "rev-parse", "HEAD")
        self.assertNotEqual(main_tip, main_combine)

        already = _find_already_replayed_shas(
            _GitOnlyGH(self.repo), str(self.repo), main_tip, a,
            candidate_shas={a, b}, raw_commit_shas=[a, b],
        )
        self.assertIn(a, already)
        self.assertIn(b, already)

    def test_non_combine_commit_footer_still_requires_verbatim_patch_id(self) -> None:
        a, _b = self._make_two_release_commits()
        _commit(
            self.repo,
            "unrelated.txt",
            "different payload\n",
            f"docs: unrelated main change\n\n(cherry picked from commit {a})\n",
        )
        main_tip = _git(self.repo, "rev-parse", "HEAD")
        already = _find_already_replayed_shas(
            _GitOnlyGH(self.repo), str(self.repo), main_tip, a,
            candidate_shas={a}, raw_commit_shas=[a],
        )
        self.assertNotIn(a, already)


if __name__ == "__main__":
    unittest.main()
