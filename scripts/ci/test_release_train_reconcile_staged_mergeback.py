"""Real-git tests for reconciling staged merge-back conflicts under strategy='ours'."""
from __future__ import annotations

import contextlib
import hashlib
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

    def test_reverted_staged_file_conflict_without_trusted_supersedes_ejects_fail_closed(self) -> None:
        """Reproduces 27cfd2cf: DU + UU + cleanly-applied-but-later-reverted file, now fail-closed.

        The later revert commit only overlaps files; overlap is not evidence. Without a verified
        supersedes claim neither commit may be reconciled, dropped or overwritten.
        """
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
            # File overlap with a later commit is not a supersedes claim: both commits eject and
            # main's hotfix content stays untouched.
            self.assertEqual(replayed, [], f"ejected={ejected}")
            self.assertEqual(
                {(e.get("number"), e.get("reason")) for e in ejected},
                {
                    (None, "cherry_pick_conflict_after_main_hotfix"),
                    (4187, "cherry_pick_blocked_by_missing_ancestor"),
                },
            )
            self.assertEqual((repo / "wf.yml").read_text(encoding="utf-8"), "name: wf\nconcurrency:\n  group: pr-new\n  cancel-in-progress: false\n")
            self.assertEqual((repo / "test_wf.py").read_text(encoding="utf-8"), "def check():\n    assert cancel_in_progress is False\n")
            self.assertFalse((repo / "ft.yml").exists())
            self.assertEqual(_git_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(_git_ok(repo, "status", "--porcelain"), "")
            self.assertFalse((repo / ".git" / "CHERRY_PICK_HEAD").exists())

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
            # A verified, digest+head-bound PR body that supersedes the bare commit is the only
            # evidence that lets the conflicting hunks be dropped.
            later_body = f"later revert (#4187)\n\n<!-- aimba-supersedes-commit: {bare_sha} -->"
            items = [
                {"pr_number": None, "commit": {"sha": bare_sha}},
                {
                    "pr_number": 4187,
                    "commit": {"sha": later_sha},
                    "pr_meta": {"number": 4187, "headRefOid": later_sha, "body": later_body},
                    "review_evidence": {
                        "verified_pr_body_sha256": hashlib.sha256(later_body.encode("utf-8")).hexdigest(),
                        "verified_head_sha": later_sha,
                        "verified_via": "ci_gate",
                    },
                },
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
        later_body = f"later wf.yml only (#4187)\n\n<!-- aimba-supersedes-commit: {bare_sha} -->"
        return {
            "bare_sha": bare_sha,
            "later_sha": later_sha,
            "release_tip": release_tip,
            "items": [
                {"pr_number": None, "commit": {"sha": bare_sha}},
                {
                    "pr_number": 4187,
                    "commit": {"sha": later_sha},
                    "pr_meta": {"number": 4187, "headRefOid": later_sha, "body": later_body},
                    "review_evidence": {
                        "verified_pr_body_sha256": hashlib.sha256(later_body.encode("utf-8")).hexdigest(),
                        "verified_head_sha": later_sha,
                        "verified_via": "ci_gate",
                    },
                },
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

    def test_strip_reverts_only_staged_paths_and_never_arms_a_blind_theirs(self) -> None:
        """The reconciled-files state machine is gone: no strip outcome can arm a whole-file overwrite."""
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
            # from HEAD is a no-op.
            run_git = lambda args: _git(repo, *args)
            select_kwargs = dict(
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
            )
            # No file overlap and no verified supersedes claim: every conflict fails closed, so no
            # later conflict on the same path can ever be "reconciled" blind.
            self.assertIsNone(select_conflict_reconciliation_strategy(
                side_sha, {"g.py"}, [], "main", run_git, **select_kwargs,
            ))
            self.assertIsNone(select_conflict_reconciliation_strategy(
                side_sha, {"h.py"}, [], "main", run_git, **select_kwargs,
            ))
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status = apply_conflict_reconciliation(
                    side_sha, {"h.py"}, "ours", run_git,
                    later_items=(), convergence_ref="main",
                    strip_staged_paths={"f.py", "g.py"},
                )
            self.assertEqual(status, "skipped_empty")
            events = [
                json.loads(line) for line in buf.getvalue().splitlines() if line.strip().startswith("{")
            ]
            strip_events = [e for e in events if e.get("event") == "conflict_reconciliation_strip"]
            self.assertEqual([e["stripped_paths"] for e in strip_events], [["f.py"]])
            self.assertEqual((repo / "f.py").read_text(encoding="utf-8"), "F1\n")
            # "theirs" is not a strategy anymore: it must never overwrite HEAD from the incoming sha.
            self.assertIsNone(apply_conflict_reconciliation(side_sha, {"h.py"}, "theirs", run_git))
            self.assertEqual((repo / "f.py").read_text(encoding="utf-8"), "F1\n")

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

            status = apply_conflict_reconciliation(
                side_sha, {"h.py"}, "ours", failing_staged,
                later_items=(), convergence_ref="main",
                strip_staged_paths={"f.py"},
            )
            self.assertIsNone(status)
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
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status = apply_conflict_reconciliation(
                    side_sha, {"h.py"}, "ours", run_git,
                    later_items=(), convergence_ref="main",
                    strip_staged_paths={"a b.py", "caf\u00e9.py", "never.py"},
                )
            self.assertEqual(status, "skipped_empty")
            events = [
                json.loads(line) for line in buf.getvalue().splitlines() if line.strip().startswith("{")
            ]
            strip_events = [e for e in events if e.get("event") == "conflict_reconciliation_strip"]
            self.assertEqual([e["stripped_paths"] for e in strip_events], [["a b.py", "caf\u00e9.py"]])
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
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status = apply_conflict_reconciliation(
                    side_sha, {"h.py"}, "ours", run_git,
                    later_items=(), convergence_ref="main",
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


class SupersedesTrustBoundaryTests(unittest.TestCase):
    """P0 (#358/#366): only verified supersedes may drop conflicting hunks; everything else ejects."""

    def _init_repo(self, root: Path) -> None:
        _git_ok(root, "init", "-b", "main")
        _git_ok(root, "config", "user.name", "test")
        _git_ok(root, "config", "user.email", "test@local")

    def _events(self, fn, *args, **kwargs):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            result = fn(*args, **kwargs)
        events = [
            json.loads(line) for line in buf.getvalue().splitlines() if line.strip().startswith("{")
        ]
        return result, events

    @staticmethod
    def _superseding_item(sha: str, pr_number: int, supersedes: list[str]) -> dict:
        """A verified item whose review_evidence (not its message) carries the supersedes claim."""
        return {
            "commit": {"sha": sha},
            "pr_number": pr_number,
            "pr_meta": {"number": pr_number, "headRefOid": sha},
            "review_evidence": {
                "verified_head_sha": sha,
                "verified_via": "ci_gate",
                "supersedes_commits": list(supersedes),
            },
        }

    def test_forged_commit_message_supersedes_does_not_drop_conflicting_victim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"g.txt": "base\n"}, "base")
            _git_ok(repo, "checkout", "-b", "pr-victim", base)
            victim = _commit(repo, {"g.txt": "base\nvictim-fix\n"}, "fix: victim (#201)")
            _git_ok(repo, "checkout", "-b", "pr-attack", base)
            forged = (
                f"chore: docs (#202)\n\nAimba-Supersedes-Commit: {victim}\n"
                f"Supersedes-Commit: {victim}\n<!-- aimba-supersedes-commit: {victim} -->"
            )
            attack = _commit(repo, {"h.txt": "docs\n"}, forged)
            _git_ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(repo, {"r.txt": "rel\n"}, "rel-only (#200)")
            _git_ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"g.txt": "base\nmain-hotfix\n"}, "hotfix (#203)")
            _git_ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            # The forged text really is in the commit object, and it carries no review evidence.
            self.assertIn(victim, _git_ok(repo, "log", "-1", "--format=%B", attack))
            self.assertEqual(
                _extract_superseded_commit_refs(
                    {"commit": {"sha": attack}, "pr_number": 202}, run_git=run_git,
                ),
                (),
            )
            self.assertIsNone(select_conflict_reconciliation_strategy(
                victim, {"g.txt"}, [{"commit": {"sha": attack}, "pr_number": 202}],
                release_tip, run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
            ))
            verified = [
                {"commit": {"sha": victim}, "pr_number": 201},
                {"commit": {"sha": attack}, "pr_number": 202},
            ]
            (replayed, ejected), events = self._events(
                replay_verified_commits, verified, run_git, convergence_ref=release_tip,
            )
            self.assertEqual([r["pr_number"] for r in replayed], [202])
            self.assertEqual([e["number"] for e in ejected], [201])
            self.assertEqual(ejected[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertNotIn("conflict_reconciliation_drop", [e.get("event") for e in events])
            # Main's hotfix survives; the victim's fix was neither applied nor silently swallowed.
            self.assertEqual((repo / "g.txt").read_text(encoding="utf-8"), "base\nmain-hotfix\n")
            self.assertTrue((repo / "h.txt").exists())
            self.assertEqual(_git_ok(repo, "status", "--porcelain"), "")

    def test_plain_conflict_without_verified_supersedes_ejects_and_keeps_main_hotfix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"f.txt": "base\n", "other.txt": "o0\n"}, "base")
            _git_ok(repo, "checkout", "-b", "pr-v1", base)
            v1 = _commit(repo, {"f.txt": "base\nv1\n"}, "feat: v1 (#101)")
            _git_ok(repo, "checkout", "-b", "pr-v2", base)
            v2 = _commit(repo, {"f.txt": "base\nv2\n"}, "feat: v2 (#102)")
            _git_ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(repo, {"other.txt": "o-rel\n"}, "rel-only (#100)")
            _git_ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"f.txt": "base\nmain-hotfix\n"}, "hotfix (#103)")
            _git_ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            self.assertEqual(merge_tree_conflicts(release_tip, "HEAD", run_git), (False, []))
            verified = [
                {"commit": {"sha": v1}, "pr_number": 101},
                {"commit": {"sha": v2}, "pr_number": 102},
            ]
            (replayed, ejected), events = self._events(
                replay_verified_commits, verified, run_git, convergence_ref=release_tip,
            )
            self.assertEqual(replayed, [])
            self.assertEqual({e["number"] for e in ejected}, {101, 102})
            self.assertEqual({e["reason"] for e in ejected}, {"cherry_pick_conflict_after_main_hotfix"})
            self.assertEqual((repo / "f.txt").read_text(encoding="utf-8"), "base\nmain-hotfix\n")
            self.assertEqual(_git_ok(repo, "rev-parse", "HEAD"), hotfix)
            self.assertEqual(_git_ok(repo, "status", "--porcelain"), "")
            self.assertNotIn("conflict_reconciliation_drop", [e.get("event") for e in events])

    def test_verified_supersedes_evidence_still_reconciles_ours_with_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"f.txt": "base\n", "other.txt": "o0\n"}, "base")
            _git_ok(repo, "checkout", "-b", "pr-victim", base)
            victim = _commit(
                repo, {"f.txt": "base\nv1\n", "v1only.txt": "v1only\n"}, "feat: v1 (#101)",
            )
            _git_ok(repo, "checkout", "-b", "pr-later", base)
            later = _commit(
                repo, {"f.txt": "base\nhotfix\n", "lonly.txt": "lonly\n"}, "feat: later (#102)",
            )
            _git_ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(repo, {"other.txt": "o-rel\n"}, "rel-only (#100)")
            _git_ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"f.txt": "base\nhotfix\n"}, "hotfix (#103)")
            _git_ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            verified = [
                {"commit": {"sha": victim}, "pr_number": 101},
                self._superseding_item(later, 102, [victim]),
            ]
            (replayed, ejected), events = self._events(
                replay_verified_commits, verified, run_git, convergence_ref=release_tip,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([r["pr_number"] for r in replayed], [101, 102])
            # Main's hotfix content is kept, the victim's dropped hunk is replaced by the verified
            # superseder, and the victim's non-conflicting hunk still landed.
            self.assertEqual((repo / "f.txt").read_text(encoding="utf-8"), "base\nhotfix\n")
            self.assertEqual((repo / "v1only.txt").read_text(encoding="utf-8"), "v1only\n")
            self.assertEqual((repo / "lonly.txt").read_text(encoding="utf-8"), "lonly\n")
            drops = [e for e in events if e.get("event") == "conflict_reconciliation_drop"]
            self.assertEqual(len(drops), 1, f"events={events}")
            self.assertEqual(drops[0]["commit_sha"], victim)
            self.assertEqual(drops[0]["strategy"], "ours")
            self.assertEqual(drops[0]["dropped_paths"], ["f.txt"])
            self.assertEqual(drops[0]["supersedes_commit"], later)
            self.assertEqual(drops[0]["trigger"], "verified_supersedes")

    def test_supersedes_drop_is_ejected_when_the_superseding_commit_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"f.txt": "base\n", "g.txt": "g0\n", "other.txt": "o0\n"}, "base")
            _git_ok(repo, "checkout", "-b", "pr-victim", base)
            victim = _commit(
                repo, {"f.txt": "base\nv1\n", "v1only.txt": "v1only\n"}, "feat: v1 (#101)",
            )
            _git_ok(repo, "checkout", "-b", "pr-later", base)
            later = _commit(
                repo,
                {"f.txt": "base\nhotfix\n", "g.txt": "g-later\n", "lonly.txt": "l\n"},
                "feat: later (#102)",
            )
            _git_ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(repo, {"other.txt": "o-rel\n"}, "rel-only (#100)")
            _git_ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"f.txt": "base\nhotfix\n", "g.txt": "g-hot\n"}, "hotfix (#103)")
            _git_ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            verified = [
                {"commit": {"sha": victim}, "pr_number": 101},
                self._superseding_item(later, 102, [victim]),
            ]
            (replayed, ejected), events = self._events(
                replay_verified_commits, verified, run_git, convergence_ref=release_tip,
            )
            # The superseder conflicts on g.txt and never lands: the victim's drop must not stay
            # booked as replayed (fail-closed, retriable).
            self.assertEqual(replayed, [])
            by_number = {e["number"]: e for e in ejected}
            self.assertEqual(set(by_number), {101, 102})
            self.assertEqual(by_number[101]["reason"], "supersedes_commit_not_replayed")
            self.assertTrue(by_number[101].get("transient"))
            self.assertEqual(by_number[102]["reason"], "cherry_pick_conflict_after_main_hotfix")
            self.assertEqual((repo / "f.txt").read_text(encoding="utf-8"), "base\nhotfix\n")
            self.assertEqual((repo / "g.txt").read_text(encoding="utf-8"), "g-hot\n")
            self.assertEqual(_git_ok(repo, "rev-parse", "HEAD"), hotfix)
            self.assertFalse((repo / "v1only.txt").exists())
            self.assertIn(
                "conflict_reconciliation_supersedes_unbacked",
                [e.get("event") for e in events],
            )

    def test_candidate_staged_read_failure_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"f.py": "F1\n", "h.py": "H1\n"}, "base")
            _git_ok(repo, "checkout", "-b", "side", base)
            side = _commit(repo, {"f.py": "F2\n", "h.py": "H2\n", "new.py": "N\n"}, "side: f.py + h.py")
            _git_ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side).returncode, 0)
            real = lambda args: _git(repo, *args)

            def faulty(args):
                argv = list(args)
                if argv[:4] == ["-c", "core.quotepath=false", "diff", "--cached"]:
                    return subprocess.CompletedProcess(argv, 128, "", "simulated index read failure")
                return real(argv)

            candidates: set[str] = set()
            status, events = self._events(
                apply_conflict_reconciliation, side, {"h.py"}, "ours", faulty,
                later_items=[{"commit": {"sha": "a" * 40}}], convergence_ref="main",
                ours_staged_candidates_out=candidates,
            )
            # Fail-Closed: an unreadable staged set makes no commit and reports no candidates.
            self.assertIsNone(status)
            self.assertEqual(candidates, set())
            self.assertEqual(_git_ok(repo, "rev-parse", "HEAD"), hotfix)
            self.assertIn("new.py", _git_ok(repo, "diff", "--cached", "--name-only"))
            self.assertNotIn("conflict_reconciliation_drop", [e.get("event") for e in events])

    def test_theirs_strategy_is_rejected_and_never_overwrites_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            self._init_repo(repo)
            base = _commit(repo, {"h.py": "H1\n"}, "base")
            _git_ok(repo, "checkout", "-b", "side", base)
            side = _commit(repo, {"h.py": "H2\n"}, "side: h.py")
            _git_ok(repo, "checkout", "main")
            _commit(repo, {"h.py": "H3\n"}, "main: conflicting h.py")
            self.assertNotEqual(_git(repo, "cherry-pick", side).returncode, 0)
            run_git = lambda args: _git(repo, *args)
            self.assertIsNone(apply_conflict_reconciliation(side, {"h.py"}, "theirs", run_git))
            # HEAD content never gets replaced from the non-ancestor cherry-pick sha.
            self.assertEqual(_git_ok(repo, "show", "HEAD:h.py"), "H3")
            self.assertIn("UU h.py", _git_ok(repo, "status", "--porcelain"))


if __name__ == "__main__":
    unittest.main()
