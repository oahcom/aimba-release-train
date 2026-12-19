"""Real temporary Git repository E2E tests for Phase 0 sync-merge conflict reconciliation."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence
from unittest import mock

from scripts.ci import release_train_git_utils as git_utils


def _make_git_runner(repo: Path) -> Callable[[Sequence[str]], subprocess.CompletedProcess[str]]:
    def _run_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(repo),
            text=True,
            capture_output=True,
            check=False,
        )

    return _run_git


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp: str) -> Path:
    repo = Path(tmp) / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@aimba.local")
    (repo / "shared.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    _git(repo, "add", "shared.py")
    _git(repo, "commit", "-m", "chore: initial base")
    return repo


def _commit_files(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git(repo, "add", rel)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _verified_item(sha: str, pr_number: Optional[int], *, attested_by_pr: Optional[int] = None, unverified: bool = False) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "pr_number": pr_number,
        "commit": {"sha": sha},
    }
    if attested_by_pr is not None:
        item["attested_by_pr"] = attested_by_pr
    if unverified:
        item["unverified"] = True
    return item


class SyncMergeConflictReconciliationTests(unittest.TestCase):
    def test_sync_merge_reconciles_main_hotfix_conflict_and_preserves_both_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2\nline3\n", "feature_a.py": "a = 1\n"},
                "feat: pr 4046 (#4046)",
            )
            sha_4338 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2-pr4338\nline3\n", "feature_b.py": "b = 2\n"},
                "feat: pr 4338 (#4338)",
            )

            _git(repo, "checkout", "main")
            _commit_files(
                repo,
                {"shared.py": "line1-hotfix4322\nline2\nline3\n"},
                "fix: hotfix 4322 (#4322)",
            )

            _git(repo, "checkout", "release/2026-12-19")
            merge_proc = _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            self.assertNotEqual(merge_proc.returncode, 0)
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2-pr4338\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main into release/2026-12-19")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")
            run_git = _make_git_runner(repo)
            landed: set[str] = set()
            audit_events: List[tuple[str, Dict[str, Any]]] = []

            def _capture_audit(event: str, **fields: Any) -> None:
                audit_events.append((event, fields))

            with mock.patch(
                "scripts.ci._release_train_conflict_reconciliation.emit_conflict_reconciliation_audit",
                side_effect=_capture_audit,
            ):
                replayed, ejected = git_utils.replay_verified_commits(
                    [_verified_item(sha_4046, 4046), _verified_item(sha_4338, 4338)],
                    run_git,
                    convergence_ref=release_head,
                    landed_shas_out=landed,
                )

            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            self.assertIn(sha_4046.lower(), landed)
            self.assertIn(sha_4338.lower(), landed)
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322+pr4046\nline2-pr4338\nline3\n")
            self.assertEqual((repo / "feature_a.py").read_text(encoding="utf-8"), "a = 1\n")
            self.assertEqual((repo / "feature_b.py").read_text(encoding="utf-8"), "b = 2\n")
            self.assertTrue(
                any(ev == "conflict_reconciliation_sync_merge" and f.get("commit_sha") == sha_4046 for ev, f in audit_events)
            )

    def test_sync_merge_reconciles_when_sync_kept_main_version_skipped_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2\nline3\n"},
                "feat: pr 4046 (#4046)",
            )

            _git(repo, "checkout", "main")
            _commit_files(
                repo,
                {"shared.py": "line1-hotfix4322\nline2\nline3\n"},
                "fix: hotfix 4322 (#4322)",
            )

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            # Sync merge deliberately kept main's version (TREESAME to second parent).
            (repo / "shared.py").write_text("line1-hotfix4322\nline2\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main keeping hotfix")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")
            landed: set[str] = set()
            audit_events: List[tuple[str, Dict[str, Any]]] = []
            with mock.patch(
                "scripts.ci._release_train_conflict_reconciliation.emit_conflict_reconciliation_audit",
                side_effect=lambda ev, **f: audit_events.append((ev, f)),
            ):
                replayed, ejected = git_utils.replay_verified_commits(
                    [_verified_item(sha_4046, 4046)],
                    _make_git_runner(repo),
                    convergence_ref=release_head,
                    landed_shas_out=landed,
                )

            self.assertEqual(ejected, [])
            self.assertEqual(replayed, [])
            self.assertIn(sha_4046.lower(), landed)
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322\nline2\nline3\n")
            self.assertTrue(
                any(ev == "replay_skipped_empty" and f.get("trigger") == "sync_merge_reconciliation" for ev, f in audit_events)
            )

    def test_sync_merge_partial_batch_after_sync_merge_reconciles_without_later_leakage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2\nline3\n", "feature_a.py": "a = 1\n"},
                "feat: pr 4046 (#4046)",
            )

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main into release/2026-12-19")
            cut_after_sync = _git(repo, "rev-parse", "HEAD")
            # Later out-of-batch commit after the sync merge cut.
            _commit_files(repo, {"unrelated.py": "u = 1\n"}, "feat: pr 4400 (#4400)")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")

            def _ext_later(_sha: str) -> Sequence[Dict[str, Any]]:
                return ()

            setattr(_ext_later, "full_convergence_ref", release_head)
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=cut_after_sync,
                external_later_items_fn=_ext_later,
            )

            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 1)
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322+pr4046\nline2\nline3\n")
            self.assertEqual((repo / "feature_a.py").read_text(encoding="utf-8"), "a = 1\n")
            self.assertFalse((repo / "unrelated.py").exists())

    def test_fail_closed_when_partial_batch_cut_is_before_sync_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2\nline3\n"},
                "feat: pr 4046 (#4046)",
            )
            cut_before_sync = sha_4046

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main into release/2026-12-19")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")

            def _ext_later(_sha: str) -> Sequence[Dict[str, Any]]:
                return ()

            setattr(_ext_later, "full_convergence_ref", release_head)
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=cut_before_sync,
                external_later_items_fn=_ext_later,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322\nline2\nline3\n")

    def test_fail_closed_when_main_not_merged_into_convergence_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(repo, {"shared.py": "line1-pr4046\nline2\nline3\n"}, "feat: pr 4046 (#4046)")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "-b", "staging", "main")
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=release_head,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322\nline2\nline3\n")

    def test_fail_closed_when_conflicting_commit_is_unverified_bare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_bare = _commit_files(repo, {"shared.py": "line1-bare\nline2\nline3\n"}, "chore: bare unverified")

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+bare\nline2\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_bare, None)],
                _make_git_runner(repo),
                convergence_ref=release_head,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix4322\nline2\nline3\n")

    def test_fail_closed_when_unverified_commit_also_touched_conflicting_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(repo, {"shared.py": "line1-pr4046\nline2\nline3\n"}, "feat: pr 4046 (#4046)")
            _commit_files(repo, {"shared.py": "line1-pr4046\nline2-dirty-unverified\nline3\n"}, "chore: bare dirty commit")

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2-dirty-unverified\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=release_head,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertNotIn("dirty-unverified", (repo / "shared.py").read_text(encoding="utf-8"))

    def test_fail_closed_when_out_of_batch_commit_touched_conflicting_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(repo, {"shared.py": "line1-pr4046\nline2\nline3\n"}, "feat: pr 4046 (#4046)")
            cut_sha = sha_4046
            _commit_files(repo, {"shared.py": "line1-pr4046\nline2-later-batch\nline3\n"}, "feat: pr 4338 (#4338)")

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2-later-batch\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")

            def _ext_later(_sha: str) -> Sequence[Dict[str, Any]]:
                return ()

            setattr(_ext_later, "full_convergence_ref", release_head)
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=cut_sha,
                external_later_items_fn=_ext_later,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertNotIn("later-batch", (repo / "shared.py").read_text(encoding="utf-8"))

    def test_fail_closed_when_in_batch_later_dep_fails_rolls_back_staging(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2\nline3\n", "only_a.py": "a = 1\n"},
                "feat: pr 4046 (#4046)",
            )
            # An omitted ancestor modifies broken.py so #4338 hits missing-ancestor conflict on broken.py.
            _commit_files(repo, {"broken.py": "v1\nv2\nv3\n"}, "chore: omitted ancestor on broken.py")
            sha_4338 = _commit_files(
                repo,
                {"shared.py": "line1-pr4046\nline2-pr4338\nline3\n", "broken.py": "v1\nv2-pr4338\nv3\n"},
                "feat: pr 4338 (#4338)",
            )

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix4322\nline2\nline3\n"}, "fix: hotfix 4322 (#4322)")
            main_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix4322+pr4046\nline2-pr4338\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main")
            release_head = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "staging", "main")
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046), _verified_item(sha_4338, 4338)],
                _make_git_runner(repo),
                convergence_ref=release_head,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), main_head)
            self.assertFalse((repo / "only_a.py").exists())
            self.assertNotIn("line2-pr4338", (repo / "shared.py").read_text(encoding="utf-8"))
            reasons = {entry["commit"]: entry["reason"] for entry in ejected}
            self.assertEqual(reasons.get(sha_4046), "sync_reconcile_dep_not_replayed")
            # On the retry round after #4046 is rolled back, #4338 conflicts on both shared.py
            # (against main's hotfix) and broken.py (omitted ancestor) and cannot be reconciled.
            self.assertEqual(reasons.get(sha_4338), "cherry_pick_conflict_after_main_hotfix")
            self.assertTrue(any(e["commit"] == sha_4046 and e.get("transient") is True for e in ejected))

    def test_fail_closed_when_merge_tree_still_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _init_repo(tmp)
            _git(repo, "checkout", "-b", "release/2026-12-19")
            sha_4046 = _commit_files(repo, {"shared.py": "line1-pr4046\nline2\nline3\n"}, "feat: pr 4046 (#4046)")

            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix1\nline2\nline3\n"}, "fix: hotfix 1 (#4322)")

            _git(repo, "checkout", "release/2026-12-19")
            _make_git_runner(repo)(["merge", "--no-commit", "--no-ff", "main"])
            (repo / "shared.py").write_text("line1-hotfix1+pr4046\nline2\nline3\n", encoding="utf-8")
            _git(repo, "add", "shared.py")
            _git(repo, "commit", "-m", "chore(sync): merge main")
            release_head = _git(repo, "rev-parse", "HEAD")

            # Another hotfix lands on main AFTER the sync merge, so merge-tree(release, HEAD) conflicts.
            _git(repo, "checkout", "main")
            _commit_files(repo, {"shared.py": "line1-hotfix2\nline2\nline3\n"}, "fix: hotfix 2 (#4399)")

            _git(repo, "checkout", "-b", "staging", "main")
            replayed, ejected = git_utils.replay_verified_commits(
                [_verified_item(sha_4046, 4046)],
                _make_git_runner(repo),
                convergence_ref=release_head,
            )

            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "line1-hotfix2\nline2\nline3\n")


if __name__ == "__main__":
    unittest.main()
