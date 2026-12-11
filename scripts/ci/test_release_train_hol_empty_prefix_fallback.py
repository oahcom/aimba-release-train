"""Real-git end-to-end regression tests for Issue #129 (P0 HOL deadlock when truncated prefix yields 0 survivors)."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Sequence
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train as rt
import release_train_phase2 as rtp2
from release_train_selection import CST, REQUIRED_CHECKS, CandidatePR


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


class _LocalBareGitHubCLI:
    """Minimal GitHubCLI adapter backed by a real local bare git repository."""

    def __init__(
        self,
        bare_repo: Path,
        pr_meta_by_number: Dict[int, Dict[str, Any]],
        open_prs: Sequence[CandidatePR],
    ) -> None:
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self.dry_run = False
        self.bare_repo = bare_repo
        self.pr_meta_by_number = dict(pr_meta_by_number)
        self.open_prs = list(open_prs)
        self.pushes: List[List[str]] = []
        self.protections: List[tuple[str, bool]] = []
        self.releases: List[tuple[str, str]] = []
        self.ejected_calls: List[tuple[int, str]] = []
        self.unlocks: List[tuple[str, bool]] = []

    def _rewrite_remote_args(self, args: Sequence[str]) -> List[str]:
        rewritten: List[str] = []
        for arg in args:
            if arg.startswith("https://github.com/"):
                rewritten.append(str(self.bare_repo))
            else:
                rewritten.append(arg)
        return rewritten

    def _git_remote(self, args: Sequence[str], *, cwd: Any = None, timeout: int = 180) -> str:
        cmd_args = self._rewrite_remote_args(args)
        if cmd_args and cmd_args[0] == "push":
            self.pushes.append(list(cmd_args))
        proc = subprocess.run(
            ["git", *cmd_args],
            cwd=str(cwd) if cwd is not None else str(self.bare_repo),
            text=True,
            capture_output=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(cmd_args)} failed: {proc.stderr.strip()}")
        return proc.stdout

    def _run(self, args: Sequence[str], *, cwd: Any = None, **kwargs: Any) -> str:
        proc = subprocess.run(
            list(args),
            cwd=str(cwd) if cwd is not None else str(self.bare_repo),
            text=True,
            capture_output=True,
            **kwargs,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed: {proc.stderr.strip()}")
        return proc.stdout

    def set_branch_lock(self, branch: str, locked: bool) -> None:
        self.protections.append((branch, locked))

    def reconcile_main_protection(self, checks: Sequence[str], *, locked: bool = True) -> None:
        self.protections.append(("main", locked))

    def reconcile_integration_release_protection(
        self, branch: str, checks: Sequence[str], *, locked: bool = False
    ) -> None:
        self.protections.append((branch, locked))

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, allow_force_push))
        yield

    def list_ready_prs(self, *, today_branch: Any = None) -> List[CandidatePR]:
        return list(self.open_prs)

    def list_open_prs_for_diagnostics(self) -> List[Dict[str, Any]]:
        return []

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Dict[str, Any]:
        return self.pr_meta_by_number[pr_number]

    def get_check_runs(self, sha: str) -> List[Dict[str, Any]]:
        return [
            {
                "id": 1,
                "name": "GOV-DOC-001 structural checks",
                "status": "completed",
                "conclusion": "success",
                "created_at": "2026-12-11T00:00:00Z",
                "app": {"id": 15368},
            }
        ]

    def ensure_branch(self, branch: str, sha: str) -> None:
        out = subprocess.run(
            ["git", "--git-dir", str(self.bare_repo), "rev-parse", "--verify", f"refs/heads/{branch}"],
            text=True,
            capture_output=True,
        )
        if out.returncode != 0:
            subprocess.run(
                ["git", "--git-dir", str(self.bare_repo), "branch", branch, sha],
                check=True,
                text=True,
                capture_output=True,
            )

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        self.releases.append((tag, sha))
        return tag

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_calls.append((pr_number, reason))


class TestHolEmptyPrefixFallback(unittest.TestCase):
    """Real-git E2E tests verifying HOL deadlock recovery without weakening any gate."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="art-hol-fallback-")
        self.root = Path(self._tmp.name)
        self.bare = self.root / "origin.git"
        self.seed = self.root / "seed"
        subprocess.run(["git", "init", "--bare", "-q", str(self.bare)], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.seed)], check=True)
        _git(self.seed, "config", "user.name", "AMBA Test")
        _git(self.seed, "config", "user.email", "amba-test@example.invalid")
        (self.seed / "README.md").write_text("base\n", encoding="utf-8")
        _git(self.seed, "add", "README.md")
        _git(self.seed, "commit", "-q", "-m", "chore: base")
        self.main_sha = _git(self.seed, "rev-parse", "HEAD")
        _git(self.seed, "remote", "add", "origin", str(self.bare))
        _git(self.seed, "push", "-q", "origin", "main")

        # Create a non-ancestor side commit to trigger real prescreen_manifest_base_pointers isolation.
        _git(self.seed, "checkout", "-q", "-b", "unrelated-side", self.main_sha)
        (self.seed / "side.txt").write_text("side\n", encoding="utf-8")
        _git(self.seed, "add", "side.txt")
        _git(self.seed, "commit", "-q", "-m", "chore: unrelated side")
        self.non_ancestor_sha = _git(self.seed, "rev-parse", "HEAD")
        _git(self.seed, "push", "-q", "origin", "unrelated-side")
        _git(self.seed, "checkout", "-q", "main")

        self.today_branch = "release/2026-12-11"
        self.next_branch = "release/2026-12-12"
        self.lock_file = str(self.root / "train.lock")
        self.status_file = str(self.root / "status.json")
        self.dummy_db = self.root / "work-items.sqlite3"
        self.dummy_db.write_bytes(b"")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _remote_sha(self, ref: str) -> str:
        return subprocess.run(
            ["git", "--git-dir", str(self.bare), "rev-parse", f"refs/heads/{ref}"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()

    def _remote_tree_files(self, ref: str) -> set[str]:
        out = subprocess.run(
            ["git", "--git-dir", str(self.bare), "ls-tree", "-r", "--name-only", f"refs/heads/{ref}"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout
        return {line.strip() for line in out.splitlines() if line.strip()}

    def _commit_file(self, rel_path: str, content: str, message: str) -> str:
        target = self.seed / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        _git(self.seed, "add", rel_path)
        _git(self.seed, "commit", "-q", "-m", message)
        return _git(self.seed, "rev-parse", "HEAD")

    def _make_merged_meta(self, pr_num: int, sha: str, title: str, idx: int) -> Dict[str, Any]:
        return {
            "number": pr_num,
            "title": title,
            "state": "MERGED",
            "mergedAt": f"2026-12-11T0{idx}:00:00Z",
            "baseRefName": self.today_branch,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "createdAt": f"2026-12-11T0{idx}:00:00Z",
            "labels": [],
            "comments": [],
            "statusCheckRollup": [],
        }

    def _create_open_pr(self, pr_num: int, filename: str, created_idx: int) -> CandidatePR:
        _git(self.seed, "checkout", "-q", "-B", f"pr-branch-{pr_num}", self.main_sha)
        sha = self._commit_file(filename, f"pr-{pr_num}\n", f"feat: open PR #{pr_num}")
        _git(self.seed, "push", "-q", "origin", f"{sha}:refs/pull/{pr_num}/head")
        _git(self.seed, "checkout", "-q", "main")
        return CandidatePR(
            number=pr_num,
            title=f"feat: open PR #{pr_num}",
            head_sha=sha,
            created_at=f"2026-12-11T0{created_idx}:00:00Z",
            is_draft=False,
            labels=["ready-for-release"],
            checks={req: "success" for req in REQUIRED_CHECKS},
            comments=[],
            base_branch="main",
        )

    def _run_e2e(
        self,
        gh: _LocalBareGitHubCLI,
        *,
        max_commits: int,
        owner_approved: bool = True,
    ) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
        owner_calls: List[Dict[str, Any]] = []

        def fake_owner_gate(
            _gh: Any,
            _repo: str,
            _repo_dir: str,
            _main_sha: str,
            _integ_base: str,
            target_sha: str,
            _today_branch: str,
            _staging_branch: str,
            exact_integrated: Sequence[CandidatePR],
            exact_surviving: Sequence[CandidatePR],
            _active_required: Sequence[str],
            **kwargs: Any,
        ):
            prs = [p.number for p in [*exact_integrated, *exact_surviving]]
            owner_calls.append({
                "target_sha": target_sha,
                "prs": prs,
                "partial_batch": bool(kwargs.get("partial_batch")),
            })
            decision = SimpleNamespace(
                approved=owner_approved,
                reason="approved" if owner_approved else "owner_batch_block",
                batch_block=not owner_approved,
                rejected_owners=() if owner_approved else ("A",),
                rejected_prs=(),
            )
            return target_sha, prs, decision, [], ["A"], "A"

        fixed_now = datetime(2026, 12, 11, 14, 0, tzinfo=CST)
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=gh),
            mock.patch.object(rt, "load_required_checks", return_value=("GOV-DOC-001 structural checks",)),
            mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
            mock.patch.object(rt, "make_sqlite_session_verifier", return_value=lambda *_a, **_kw: (True, "ok")),
            mock.patch.object(rt, "verify_review_evidence", return_value=(True, "ok")),
            mock.patch("release_train_selection.verify_review_evidence", return_value=(True, "ok")),
            mock.patch(
                "release_train_integration_evidence.verify_rebased_review_evidence",
                return_value=(True, "ok", "exact"),
            ),
            mock.patch(
                "release_train_promotion_split.verify_rebased_review_evidence",
                return_value=(True, "ok", "exact"),
            ),
            mock.patch.object(
                rt,
                "resolve_target_release_branch",
                return_value=rtp2.BranchSelection(
                    target_date=date(2026, 12, 11),
                    today_branch=self.today_branch,
                    next_branch=self.next_branch,
                    today_branch_exists=True,
                    selection_status="today_branch",
                ),
            ),
            mock.patch.object(rt, "run_owner_approval_gate", side_effect=fake_owner_gate),
            mock.patch.object(
                rt,
                "run_phase2_promotion",
                side_effect=lambda *a, **kw: rtp2.run_phase2_promotion(*a, **{**kw, "now": fixed_now}),
            ),
            mock.patch.object(rt, "wait_for_required_checks", return_value=(True, [])),
        ):
            summary = rt.run_release_train(
                "oahcom/AiMemoryBrainArchitecture",
                dry_run=False,
                lock_file=self.lock_file,
                status_file=self.status_file,
                require_review_evidence=True,
                session_db=str(self.dummy_db),
                max_commits=max_commits,
            )
        return summary, owner_calls

    def test_partial_batch_with_surviving_prefix_pr_still_skips_eligible_open_prs(self) -> None:
        _git(self.seed, "checkout", "-q", "-b", self.today_branch, self.main_sha)
        s1 = self._commit_file(
            "14-ai-development/work-items/AID-2026-101/manifest.yaml",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {self.main_sha}\n",
            "feat: valid prefix 1 (#101)",
        )
        s2 = self._commit_file("prefix2.txt", "p2\n", "feat: valid prefix 2 (#102)")
        s3 = self._commit_file("tail3.txt", "p3\n", "feat: tail commit (#103)")
        _git(self.seed, "push", "-q", "origin", self.today_branch)
        _git(self.seed, "checkout", "-q", "main")

        open_pr = self._create_open_pr(3347, "pr3347.txt", 4)
        pr_meta = {
            101: self._make_merged_meta(101, s1, "feat: valid prefix 1", 1),
            102: self._make_merged_meta(102, s2, "feat: valid prefix 2", 2),
            103: self._make_merged_meta(103, s3, "feat: tail commit", 3),
        }
        gh = _LocalBareGitHubCLI(self.bare, pr_meta, [open_pr])

        summary, owner_calls = self._run_e2e(gh, max_commits=2, owner_approved=True)

        self.assertTrue(summary["promoted"])
        self.assertEqual(summary["status"], "promoted")
        self.assertTrue(summary["partial_batch"])
        self.assertEqual(summary["accepted_prs"], [101, 102])
        self.assertEqual(len(owner_calls), 1)
        self.assertEqual(owner_calls[0]["prs"], [101, 102])
        self.assertTrue(owner_calls[0]["partial_batch"])
        # today_branch must stay intact at s3; open PR #3347 must NOT have been merged.
        self.assertEqual(self._remote_sha(self.today_branch), s3)
        main_files = self._remote_tree_files("main")
        self.assertIn("prefix2.txt", main_files)
        self.assertNotIn("pr3347.txt", main_files)

    def test_partial_batch_empty_prefix_after_manifest_prescreen_falls_back_to_eligible_open_prs(self) -> None:
        _git(self.seed, "checkout", "-q", "-b", self.today_branch, self.main_sha)
        bad1 = self._commit_file(
            "14-ai-development/work-items/AID-2026-201/manifest.yaml",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {self.non_ancestor_sha}\n",
            "feat: bad manifest prefix 1 (#201)",
        )
        bad2 = self._commit_file(
            "14-ai-development/work-items/AID-2026-202/manifest.yaml",
            f"repository: oahcom/AiMemoryBrainArchitecture\nbase_commit_sha: {self.non_ancestor_sha}\n",
            "feat: bad manifest prefix 2 (#202)",
        )
        tail3 = self._commit_file("tail203.txt", "tail\n", "feat: tail commit (#203)")
        _git(self.seed, "push", "-q", "origin", self.today_branch)
        _git(self.seed, "checkout", "-q", "main")

        # Provide 3 clean ready OPEN PRs with max_commits=2 to verify both fallback and max_commits cap.
        open_3347 = self._create_open_pr(3347, "pr3347.txt", 4)
        open_3348 = self._create_open_pr(3348, "pr3348.txt", 5)
        open_3349 = self._create_open_pr(3349, "pr3349.txt", 6)
        pr_meta = {
            201: self._make_merged_meta(201, bad1, "feat: bad manifest prefix 1", 1),
            202: self._make_merged_meta(202, bad2, "feat: bad manifest prefix 2", 2),
            203: self._make_merged_meta(203, tail3, "feat: tail commit", 3),
        }
        gh = _LocalBareGitHubCLI(self.bare, pr_meta, [open_3347, open_3348, open_3349])

        summary, owner_calls = self._run_e2e(gh, max_commits=2, owner_approved=True)

        self.assertTrue(summary["promoted"])
        self.assertFalse(summary["blocked"])
        self.assertEqual(summary["status"], "promoted")
        self.assertTrue(summary["partial_batch"])
        self.assertEqual(summary["accepted_prs"], [3347, 3348])
        # Prefix PRs #201 and #202 remain audited in ejected_prs from real prescreen_manifest_base_pointers.
        ejected_nums = {item["number"] for item in summary["ejected_prs"]}
        self.assertTrue({201, 202}.issubset(ejected_nums))
        # Owner review ran once on the fallback OPEN PRs with partial_batch=True.
        self.assertEqual(len(owner_calls), 1)
        self.assertEqual(owner_calls[0]["prs"], [3347, 3348])
        self.assertTrue(owner_calls[0]["partial_batch"])
        # main has ONLY clean fallback PRs #3347 & #3348; bad manifests and #3349 are absent.
        main_files = self._remote_tree_files("main")
        self.assertIn("pr3347.txt", main_files)
        self.assertIn("pr3348.txt", main_files)
        self.assertNotIn("pr3349.txt", main_files)
        self.assertNotIn("14-ai-development/work-items/AID-2026-201/manifest.yaml", main_files)
        self.assertNotIn("14-ai-development/work-items/AID-2026-202/manifest.yaml", main_files)
        # Hard invariant: today_branch was NOT closed, rotated, or force-pushed.
        self.assertEqual(self._remote_sha(self.today_branch), tail3)
        today_pushes = [p for p in gh.pushes if any(self.today_branch in arg for arg in p)]
        self.assertEqual(today_pushes, [])

    def test_partial_batch_owner_denied_prefix_does_not_bypass_owner_gate_via_fallback(self) -> None:
        _git(self.seed, "checkout", "-q", "-b", self.today_branch, self.main_sha)
        s1 = self._commit_file("ok1.txt", "ok1\n", "feat: ok 1 (#301)")
        s2 = self._commit_file("ok2.txt", "ok2\n", "feat: ok 2 (#302)")
        s3 = self._commit_file("ok3.txt", "ok3\n", "feat: ok 3 (#303)")
        _git(self.seed, "push", "-q", "origin", self.today_branch)
        _git(self.seed, "checkout", "-q", "main")

        open_pr = self._create_open_pr(3347, "pr3347.txt", 4)
        pr_meta = {
            301: self._make_merged_meta(301, s1, "feat: ok 1", 1),
            302: self._make_merged_meta(302, s2, "feat: ok 2", 2),
            303: self._make_merged_meta(303, s3, "feat: ok 3", 3),
        }
        gh = _LocalBareGitHubCLI(self.bare, pr_meta, [open_pr])

        summary, owner_calls = self._run_e2e(gh, max_commits=2, owner_approved=False)

        self.assertFalse(summary["promoted"])
        self.assertTrue(summary["blocked"])
        self.assertEqual(summary["accepted_prs"], [])
        self.assertEqual(len(owner_calls), 1)
        self.assertEqual(owner_calls[0]["prs"], [301, 302])
        self.assertEqual(self._remote_sha("main"), self.main_sha)
        self.assertEqual(self._remote_sha(self.today_branch), s3)


if __name__ == "__main__":
    unittest.main()
