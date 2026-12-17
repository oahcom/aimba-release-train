"""Real-git tests for reconciling staged merge-back conflicts under strategy='ours'."""
from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci._release_train_conflict_reconciliation import (
    apply_conflict_reconciliation,
    select_conflict_reconciliation_strategy,
)
from scripts.ci.release_train_git_utils import (
    _extract_superseded_commit_refs,
    _matches_commit_sha,
    merge_tree_conflicts,
    replay_verified_commits,
)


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


def _tree_of(repo: Path, files: dict[str, str]) -> str:
    """Build a real git tree object for ``files`` through an isolated index (no worktree side effects)."""
    index = repo / ".git" / "expected-tree-index"
    env = {**os.environ, "GIT_INDEX_FILE": str(index)}

    def run(*args: str, **kwargs: object) -> str:
        proc = subprocess.run(
            ["git", *args], cwd=str(repo), env=env, capture_output=True, text=True, check=False, **kwargs,
        )
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    run("read-tree", "--empty")
    for rel, content in files.items():
        blob = run("hash-object", "-w", "--stdin", input=content)
        run("update-index", "--add", "--cacheinfo", f"100644,{blob},{rel}")
    return run("write-tree")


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
            # The later verified commit must survive reconciliation and be replayed: the bare commit
            # is fully superseded by it and is dropped as empty, never ejected.
            self.assertEqual(
                [r["commit"]["sha"] for r in replayed], [later_sha], f"ejected={ejected}",
            )
            # No residual conflict state of any kind is allowed to leak out of the replay.
            self.assertEqual(_git(repo, "diff", "--name-only", "--diff-filter=U").stdout.strip(), "")
            self.assertEqual(_git(repo, "status", "--porcelain").stdout.strip(), "")
            self.assertFalse((repo / ".git" / "CHERRY_PICK_HEAD").exists())
            # Final tree == the release branch's post-revert content for exactly these paths.
            expected = {
                "ft.yml": "name: ft\non:\n  pull_request:\nconcurrency:\n  cancel-in-progress: true\n# pinned\n",
                "wf.yml": "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n",
                "test_wf.py": "def check():\n    assert cancel_in_progress is False\n    # locked\n",
            }
            self.assertEqual(_tree_of(repo, expected), _git_ok(repo, "rev-parse", "HEAD^{tree}"))
            for rel, content in expected.items():
                self.assertEqual((repo / rel).read_text(encoding="utf-8"), content)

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

    def _uncovered_file_repo(self, repo: Path) -> dict:
        """Bare commit whose conflicting file is NOT covered by any later item (fail-closed scenario)."""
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
        return {
            "bare_sha": bare_sha,
            "later_sha": later_sha,
            "release_tip": release_tip,
            "items": [
                {"pr_number": None, "commit": {"sha": bare_sha}},
                {"pr_number": 4187, "commit": {"sha": later_sha}},
            ],
        }

    def test_fail_closed_when_staged_conflict_file_not_covered_by_later_items(self) -> None:
        """If a staged file conflicts with convergence_ref and NO later item touches it, keep fail-closed."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            scenario = self._uncovered_file_repo(repo)
            bare_sha = scenario["bare_sha"]
            run_git = lambda args: _git(repo, *args)
            replayed, ejected = replay_verified_commits(
                scenario["items"], run_git, convergence_ref=scenario["release_tip"],
            )
            bare_ejections = [e for e in ejected if str(e.get("commit") or "") == bare_sha]
            self.assertEqual(len(bare_ejections), 1)
            self.assertIn("merge_back_conflict_with_release_branch", bare_ejections[0]["reason"])
            self.assertIn("uncovered.py", bare_ejections[0]["reason"])

    def test_isolation_reset_failure_fails_closed(self) -> None:
        """A failed `git reset --hard <base>` must abort isolation instead of replaying onto a dirty HEAD."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            scenario = self._uncovered_file_repo(repo)
            real_run_git = lambda args: _git(repo, *args)

            def failing_reset(args: list[str]) -> subprocess.CompletedProcess[str]:
                if list(args)[:2] == ["reset", "--hard"]:
                    return subprocess.CompletedProcess(list(args), 1, "", "simulated reset failure")
                return real_run_git(args)

            with self.assertRaises(RuntimeError) as ctx:
                replay_verified_commits(
                    scenario["items"], failing_reset, convergence_ref=scenario["release_tip"],
                )
            self.assertIn("Fail-Closed", str(ctx.exception))
            self.assertIn("reset", str(ctx.exception))

    def test_strip_records_only_paths_actually_stripped(self) -> None:
        """A no-op strip path must not be recorded as reconciled, or the later 'theirs' rule misfires."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(repo, {"f.py": "F1\n", "g.py": "G1\n", "h.py": "H1\n"}, "base")
            _git_ok(repo, "checkout", "-b", "side", base_sha)
            side_sha = _commit(repo, {"f.py": "F2\n", "h.py": "H2\n"}, "side: f.py + h.py")
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side_sha).returncode, 0)
            self.assertEqual(
                {ln.strip() for ln in _git_ok(repo, "diff", "--name-only", "--diff-filter=U").splitlines()},
                {"h.py"},
            )
            # f.py is staged by the cherry-pick; g.py was never touched by side_sha, so stripping it
            # from HEAD is a no-op and must not count as a reconciliation.
            run_git = lambda args: _git(repo, *args)
            reconciled: set[str] = set()
            status = apply_conflict_reconciliation(
                side_sha, {"h.py"}, "ours", run_git,
                later_items=(), convergence_ref="main", reconciled_files=reconciled,
                strip_staged_paths={"f.py", "g.py"},
            )
            self.assertEqual(status, "skipped_empty")
            self.assertEqual(reconciled, {"f.py"})
            select_kwargs = dict(
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
            )
            # Control: the polluted set (g.py marked reconciled) silently takes "theirs" for g.py.
            self.assertEqual(
                select_conflict_reconciliation_strategy(
                    "f" * 40, {"g.py"}, [], "main", run_git, {"f.py", "g.py"}, **select_kwargs,
                ),
                "theirs",
            )
            # With the real set g.py is not reconciled: fail-closed instead of a blind "theirs".
            self.assertIsNone(select_conflict_reconciliation_strategy(
                "f" * 40, {"g.py"}, [], "main", run_git, reconciled, **select_kwargs,
            ))

    def test_staged_diff_failure_fails_closed_without_strip(self) -> None:
        """An unreadable staged set must abort reconciliation instead of stripping blind."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(repo, {"f.py": "F1\n", "h.py": "H1\n"}, "base")
            _git_ok(repo, "checkout", "-b", "side", base_sha)
            side_sha = _commit(repo, {"f.py": "F2\n", "h.py": "H2\n"}, "side: f.py + h.py")
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side_sha).returncode, 0)
            real_run_git = lambda args: _git(repo, *args)

            def failing_staged(args: list[str]) -> subprocess.CompletedProcess[str]:
                argv = list(args)
                if argv[:4] == ["-c", "core.quotepath=false", "diff", "--cached"]:
                    return subprocess.CompletedProcess(argv, 128, "", "simulated index read failure")
                return real_run_git(argv)

            reconciled: set[str] = set()
            status = apply_conflict_reconciliation(
                side_sha, {"h.py"}, "ours", failing_staged,
                later_items=(), convergence_ref="main", reconciled_files=reconciled,
                strip_staged_paths={"f.py"},
            )
            self.assertIsNone(status)
            self.assertEqual(reconciled, set())
            self.assertEqual((repo / "f.py").read_text(encoding="utf-8"), "F2\n")
            self.assertIn("f.py", _git_ok(repo, "diff", "--cached", "--name-only"))

    def test_strip_parses_nul_separated_paths(self) -> None:
        """Multi-path, non-ASCII staged names must survive the -z parse and only real paths strip."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(
                repo, {"a b.py": "A1\n", "caf\u00e9.py": "C1\n", "h.py": "H1\n"}, "base",
            )
            _git_ok(repo, "checkout", "-b", "side", base_sha)
            side_sha = _commit(
                repo, {"a b.py": "A2\n", "caf\u00e9.py": "C2\n", "h.py": "H2\n"}, "side",
            )
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side_sha).returncode, 0)
            run_git = lambda args: _git(repo, *args)
            reconciled: set[str] = set()
            status = apply_conflict_reconciliation(
                side_sha, {"h.py"}, "ours", run_git,
                later_items=(), convergence_ref="main", reconciled_files=reconciled,
                strip_staged_paths={"a b.py", "caf\u00e9.py", "never.py"},
            )
            self.assertEqual(status, "skipped_empty")
            self.assertEqual(reconciled, {"a b.py", "caf\u00e9.py"})
            self.assertEqual((repo / "a b.py").read_text(encoding="utf-8"), "A1\n")
            self.assertEqual((repo / "caf\u00e9.py").read_text(encoding="utf-8"), "C1\n")

    def test_strip_emits_audit_event_with_decision_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base_sha = _commit(repo, {"f.py": "F1\n", "h.py": "H1\n"}, "base")
            _git_ok(repo, "checkout", "-b", "side", base_sha)
            side_sha = _commit(repo, {"f.py": "F2\n", "h.py": "H2\n"}, "side: f.py + h.py")
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side_sha).returncode, 0)
            run_git = lambda args: _git(repo, *args)
            reconciled: set[str] = set()
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status = apply_conflict_reconciliation(
                    side_sha, {"h.py"}, "ours", run_git,
                    later_items=(), convergence_ref="main", reconciled_files=reconciled,
                    strip_staged_paths={"f.py"},
                )
            self.assertEqual(status, "skipped_empty")
            events = [
                json.loads(line) for line in buf.getvalue().splitlines() if line.strip().startswith("{")
            ]
            strip_events = [e for e in events if e.get("event") == "conflict_reconciliation_strip"]
            self.assertEqual(len(strip_events), 1, f"events={events}")
            self.assertEqual(strip_events[0]["commit_sha"], side_sha)
            self.assertEqual(strip_events[0]["strategy"], "ours")
            self.assertEqual(strip_events[0]["stripped_paths"], ["f.py"])


if __name__ == "__main__":
    unittest.main()
