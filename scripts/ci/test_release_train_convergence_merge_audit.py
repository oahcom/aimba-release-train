#!/usr/bin/env python3
"""Real-git tests for _is_clean_main_convergence_merge (merge-tree + pure-side audit)."""
from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import _release_train_integration_helpers as helpers
from scripts.ci.release_train_integration import (
    _is_clean_main_convergence_merge,
    audit_integrated_commits,
)


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": "test@local",
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": "test@local",
    }
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=check,
        env=env,
    )


def _init_repo(tmp: str) -> Path:
    repo = Path(tmp) / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Bot")
    _git(repo, "config", "user.email", "test@local")
    return repo


def _commit_files(repo: Path, files: dict[str, str | None], message: str) -> str:
    for rel, content in files.items():
        target = repo / rel
        if content is None:
            if target.exists():
                target.unlink()
            _git(repo, "rm", "-f", "--", rel)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            _git(repo, "add", "--", rel)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


class TestCleanMainConvergenceMerge(unittest.TestCase):
    def test_conflict_free_same_file_auto_merge_passes_even_when_show_cc_nonempty(self) -> None:
        """Reproduces 3c53b6767dda: both parents edit nearby lines, clean auto-merge passes."""
        with tempfile.TemporaryDirectory(prefix="art-conv-auto-") as tmp:
            repo = _init_repo(tmp)
            base_text = (
                "name: wf\n"
                "concurrency:\n"
                "  group: g\n"
                "  cancel-in-progress: false\n"
                "\n"
                "on:\n"
                "  push:\n"
                "    branches: [main]\n"
                "  workflow_dispatch:\n"
                "permissions:\n"
                "  contents: read\n"
            )
            _commit_files(repo, {"wf.yml": base_text, "keep.txt": "base\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-14")
            rel_text = base_text.replace("cancel-in-progress: false", "cancel-in-progress: true")
            _commit_files(repo, {"wf.yml": rel_text}, "rel change (#101)")

            _git(repo, "checkout", "main")
            main_text = base_text.replace(
                "  push:\n    branches: [main]\n",
                "  # consolidated\n",
            )
            main_sha = _commit_files(repo, {"wf.yml": main_text}, "main dedup (#4136)")

            _git(repo, "checkout", "release/2026-12-14")
            _git(repo, "merge", "--no-ff", "main", "-m", "Merge origin/main into release/2026-12-14")
            merge_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Confirm git show --cc is non-empty (the exact trap that broke the old implementation).
            cc = _git(repo, "show", "--cc", "--format=", merge_sha).stdout.strip()
            self.assertTrue(bool(cc))

            self.assertTrue(
                _is_clean_main_convergence_merge(merge_sha, repo_dir=str(repo), main_sha=main_sha)
            )
            verified, unverified = audit_integrated_commits(
                [{"sha": merge_sha, "subject": "Merge origin/main into release/2026-12-14"}],
                lambda _n: None,
                lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-14",
                main_sha=main_sha,
            )
            self.assertEqual(verified, [])
            self.assertEqual(unverified, [])

    def test_modify_delete_pure_side_resolution_passes_with_special_paths(self) -> None:
        """Reproduces 2cf0ae521e10: modify/delete conflict resolved purely by taking main deletion."""
        with tempfile.TemporaryDirectory(prefix="art-conv-moddel-") as tmp:
            repo = _init_repo(tmp)
            special_path = "dir with spaces/file [1].yml"
            _commit_files(
                repo,
                {
                    ".github/workflows/bench.yml": "v1\n",
                    special_path: "orig\n",
                    "untouched.txt": "same\n",
                },
                "base",
            )
            _git(repo, "checkout", "-b", "release/2026-12-14")
            _commit_files(
                repo,
                {
                    ".github/workflows/bench.yml": "v2-rel\n",
                    special_path: "rel-edit\n",
                },
                "rel edits (#102)",
            )

            _git(repo, "checkout", "main")
            main_sha = _commit_files(
                repo,
                {
                    ".github/workflows/bench.yml": None,
                    special_path: None,
                },
                "main deletes retired workflows (#4100)",
            )

            _git(repo, "checkout", "release/2026-12-14")
            res = _git(repo, "merge", "--no-ff", "main", check=False)
            self.assertNotEqual(res.returncode, 0)
            # Pure theirs (deletion) on bench.yml, pure ours (release version) on special_path
            _git(repo, "rm", "-f", "--", ".github/workflows/bench.yml")
            _git(repo, "add", "--", special_path)
            _git(repo, "commit", "-m", "chore(release): merge main into release/2026-12-14")
            merge_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            self.assertTrue(
                _is_clean_main_convergence_merge(merge_sha, repo_dir=str(repo), main_sha=main_sha)
            )

    def test_conflict_path_evil_merge_third_party_content_fails_closed(self) -> None:
        """Conflict path resolved with third-party content (neither p1 nor p2) must fail closed."""
        with tempfile.TemporaryDirectory(prefix="art-conv-evil-conflict-") as tmp:
            repo = _init_repo(tmp)
            _commit_files(repo, {"conflict.txt": "base\n", "clean.txt": "ok\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-14")
            _commit_files(repo, {"conflict.txt": "release-version\n"}, "rel edit (#201)")

            _git(repo, "checkout", "main")
            main_sha = _commit_files(repo, {"conflict.txt": "main-version\n"}, "main edit (#202)")

            _git(repo, "checkout", "release/2026-12-14")
            res = _git(repo, "merge", "--no-ff", "main", check=False)
            self.assertNotEqual(res.returncode, 0)
            (repo / "conflict.txt").write_text("smuggled-third-version\n", encoding="utf-8")
            _git(repo, "add", "conflict.txt")
            _git(repo, "commit", "-m", "evil merge with custom resolution")
            evil_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            self.assertFalse(
                _is_clean_main_convergence_merge(evil_sha, repo_dir=str(repo), main_sha=main_sha)
            )

    def test_conflict_path_mode_tampering_fails_closed(self) -> None:
        """Conflict path with identical content to p1 but tampered executable bit must fail closed."""
        with tempfile.TemporaryDirectory(prefix="art-conv-evil-mode-") as tmp:
            repo = _init_repo(tmp)
            _commit_files(repo, {"script.sh": "echo base\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-14")
            _commit_files(repo, {"script.sh": "echo rel\n"}, "rel edit")

            _git(repo, "checkout", "main")
            main_sha = _commit_files(repo, {"script.sh": None}, "main delete")

            _git(repo, "checkout", "release/2026-12-14")
            _git(repo, "merge", "--no-ff", "main", check=False)
            target = repo / "script.sh"
            target.chmod(target.stat().st_mode | stat.S_IXUSR)
            _git(repo, "add", "script.sh")
            _git(repo, "commit", "-m", "mode tamper evil merge")
            tamper_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            self.assertFalse(
                _is_clean_main_convergence_merge(tamper_sha, repo_dir=str(repo), main_sha=main_sha)
            )

    def test_non_conflict_path_evil_merge_fails_closed(self) -> None:
        """Sneaking an edit or extra file outside conflict paths must fail closed."""
        with tempfile.TemporaryDirectory(prefix="art-conv-evil-nonconflict-") as tmp:
            repo = _init_repo(tmp)
            _commit_files(repo, {"conflict.txt": "base\n", "innocent.txt": "safe\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-14")
            _commit_files(repo, {"conflict.txt": "rel\n"}, "rel edit")

            _git(repo, "checkout", "main")
            main_sha = _commit_files(repo, {"conflict.txt": None}, "main delete")

            _git(repo, "checkout", "release/2026-12-14")
            _git(repo, "merge", "--no-ff", "main", check=False)
            _git(repo, "rm", "-f", "conflict.txt")
            (repo / "innocent.txt").write_text("backdoor\n", encoding="utf-8")
            _git(repo, "add", "innocent.txt")
            _git(repo, "commit", "-m", "evil merge touching non-conflict file")
            evil_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            self.assertFalse(
                _is_clean_main_convergence_merge(evil_sha, repo_dir=str(repo), main_sha=main_sha)
            )

    def test_single_parent_direct_push_and_non_main_second_parent_fail_closed(self) -> None:
        """Single-parent commits and merges whose p2 is not an ancestor of main must fail closed."""
        with tempfile.TemporaryDirectory(prefix="art-conv-parents-") as tmp:
            repo = _init_repo(tmp)
            main_sha = _commit_files(repo, {"a.txt": "1\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-14")
            direct_sha = _commit_files(repo, {"a.txt": "2\n"}, "direct push without PR")
            self.assertFalse(
                _is_clean_main_convergence_merge(direct_sha, repo_dir=str(repo), main_sha=main_sha)
            )

            _git(repo, "checkout", "-b", "side-feature", main_sha)
            _commit_files(repo, {"side.txt": "side\n"}, "side commit")
            _git(repo, "checkout", "release/2026-12-14")
            _git(repo, "merge", "--no-ff", "side-feature", "-m", "merge non-main branch")
            side_merge = _git(repo, "rev-parse", "HEAD").stdout.strip()
            self.assertFalse(
                _is_clean_main_convergence_merge(side_merge, repo_dir=str(repo), main_sha=main_sha)
            )

    def test_timeout_env_bounds_and_subprocess_timeout_fail_closed(self) -> None:
        """Timeout env var enforces (0, 300] finite bounds; invalid env or timeout fails closed."""
        self.assertEqual(helpers.resolve_merge_audit_timeout({}), 60.0)
        self.assertEqual(helpers.resolve_merge_audit_timeout({helpers.MERGE_AUDIT_TIMEOUT_ENV: "45"}), 45.0)
        for bad in ("0", "-5", "301", "nan", "inf", "abc"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    helpers.resolve_merge_audit_timeout({helpers.MERGE_AUDIT_TIMEOUT_ENV: bad})

        with tempfile.TemporaryDirectory(prefix="art-conv-timeout-") as tmp:
            repo = _init_repo(tmp)
            main_sha = _commit_files(repo, {"a.txt": "1\n"}, "base")
            with mock.patch.dict(os.environ, {helpers.MERGE_AUDIT_TIMEOUT_ENV: "999"}):
                self.assertFalse(
                    _is_clean_main_convergence_merge(main_sha, repo_dir=str(repo), main_sha=main_sha)
                )
            with mock.patch.object(
                helpers,
                "_run_git_bytes",
                side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=1.0),
            ):
                self.assertFalse(
                    _is_clean_main_convergence_merge(main_sha, repo_dir=str(repo), main_sha=main_sha)
                )


if __name__ == "__main__":
    unittest.main()
