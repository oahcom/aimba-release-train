"""Unit & real bare-git E2E tests for zero-verified isolation continuing to open candidate queue."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_train as rt
import release_train_common as rtc
import release_train_phase2 as rtp2
import release_train_selection_replay as rtsr
from release_train_integration import IntegrationAuditBlockedError


class ResolveUnverifiedZeroVerifiedUnitTests(unittest.TestCase):
    """Unit tests for _resolve_unverified_isolation and isolate_unverified_with_atomic_bundles."""

    def _unverified(self) -> List[Dict[str, Any]]:
        return [{
            "pr_number": 701,
            "commit": {"sha": "a" * 40},
            "reason": "missing reviewer 2",
        }]

    def test_zero_verified_with_candidates_isolates_and_clears_prefix_truncated(self) -> None:
        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {
            "partial_batch": True,
            "total_pending_commits": 5,
            "selected_commits": 1,
        }
        kept, isolated, pb = rtsr._resolve_unverified_isolation(
            [],
            self._unverified(),
            isolate_unverified=True,
            get_pr_meta=lambda _n: {},
            ejected=ejected,
            partial_batch=True,
            batch_state=batch_state,
            has_candidate_prs=True,
        )
        self.assertEqual(kept, [])
        self.assertEqual(len(isolated), 1)
        self.assertFalse(pb)
        self.assertFalse(batch_state["prefix_truncated"])
        self.assertTrue(batch_state["has_isolated_commits"])
        self.assertFalse(batch_state["partial_batch"])
        self.assertEqual(len(batch_state["deferred_unverified_commits"]), 1)
        self.assertEqual(len(ejected), 1)
        self.assertEqual(ejected[0]["number"], 701)
        self.assertIn("missing reviewer 2", ejected[0]["reason"])

    def test_zero_verified_without_candidates_raises_fail_closed(self) -> None:
        ejected: List[Dict[str, Any]] = []
        with self.assertRaises(IntegrationAuditBlockedError) as ctx:
            rtsr._resolve_unverified_isolation(
                [],
                self._unverified(),
                isolate_unverified=True,
                get_pr_meta=lambda _n: {},
                ejected=ejected,
                partial_batch=False,
                batch_state={},
                has_candidate_prs=False,
            )
        self.assertEqual(len(ctx.exception.unverified_commits), 1)
        self.assertEqual(ctx.exception.unverified_commits[0]["pr_number"], 701)
        self.assertEqual(ejected, [])

    def test_isolate_disabled_raises_even_with_candidates(self) -> None:
        with self.assertRaises(IntegrationAuditBlockedError) as ctx:
            rtsr._resolve_unverified_isolation(
                [],
                self._unverified(),
                isolate_unverified=False,
                get_pr_meta=lambda _n: {},
                ejected=[],
                partial_batch=False,
                batch_state={},
                has_candidate_prs=True,
            )
        self.assertEqual(ctx.exception.unverified_commits[0]["pr_number"], 701)

    def test_isolate_unverified_with_atomic_bundles_respects_allow_empty_verified(self) -> None:
        ejected_default: List[Dict[str, Any]] = []
        rtc.isolate_unverified_with_atomic_bundles(
            [], self._unverified(), get_pr_meta=lambda _n: {}, ejected=ejected_default,
        )
        self.assertEqual(ejected_default, [])

        ejected_allowed: List[Dict[str, Any]] = []
        rtc.isolate_unverified_with_atomic_bundles(
            [], self._unverified(), get_pr_meta=lambda _n: {}, ejected=ejected_allowed,
            allow_empty_verified=True,
        )
        self.assertEqual(len(ejected_allowed), 1)
        self.assertEqual(ejected_allowed[0]["number"], 701)


class _RealBareGitTrainGH:
    """GitHub facade backed by a real local bare repository for E2E run_release_train tests."""

    def __init__(
        self,
        repo: str,
        bare_repo: Path,
        *,
        pr_meta: Dict[int, Dict[str, Any]],
        open_prs: Sequence[rt.CandidatePR],
    ) -> None:
        self.repo = repo
        self.dry_run = False
        self.bare_repo = bare_repo
        self.pr_meta = pr_meta
        self.open_prs = list(open_prs)
        self.ejected_calls: List[Tuple[int, str, bool]] = []
        self.locks: List[Tuple[str, bool]] = []

    def _rewrite_url(self, arg: str) -> str:
        if arg == f"https://github.com/{self.repo}.git":
            return str(self.bare_repo)
        return arg

    def _git_remote(self, args: Sequence[str], *, cwd: Optional[str] = None, timeout: int = 120) -> str:
        rewritten = [self._rewrite_url(str(a)) for a in args]
        proc = subprocess.run(
            ["git", *rewritten], cwd=cwd, text=True, capture_output=True, timeout=timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def _run(self, args: Sequence[str], *, cwd: Optional[str] = None, **kwargs: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def set_branch_lock(self, branch: str, locked: bool) -> None:
        self.locks.append((branch, locked))

    def verify_issue_exists(self, _issue_number: int) -> Tuple[bool, str]:
        return (True, "ok")

    def reconcile_main_protection(self, checks: Sequence[str], *, locked: bool = True) -> None:
        _ = checks
        self.locks.append(("main", locked))

    def reconcile_integration_release_protection(
        self, branch: str, checks: Sequence[str], *, locked: bool = False,
    ) -> None:
        _ = checks
        self.locks.append((branch, locked))

    def delete_branch(self, branch: str) -> None:
        subprocess.run(
            ["git", "--git-dir", str(self.bare_repo), "branch", "-D", branch],
            text=True, capture_output=True,
        )

    def list_open_prs(self, base_branch: Optional[str] = None) -> List[rt.CandidatePR]:
        if base_branch is None:
            return list(self.open_prs)
        return [p for p in self.open_prs if p.base_branch == base_branch]

    def list_ready_prs(self, *, today_branch: Optional[str] = None) -> List[rt.CandidatePR]:
        _ = today_branch
        return list(self.open_prs)

    def list_open_prs_for_diagnostics(self) -> List[Dict[str, Any]]:
        return []

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        return self.pr_meta.get(pr_number)

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return [{"name": "pytest", "status": "completed", "conclusion": "success"}]

    def eject_pr(self, pr_number: int, reason: str, *, is_integrated: bool = False) -> None:
        self.ejected_calls.append((pr_number, reason, is_integrated))

    def branch_exists(self, branch: str) -> bool:
        proc = subprocess.run(
            ["git", "--git-dir", str(self.bare_repo), "rev-parse", "--verify", f"refs/heads/{branch}"],
            text=True, capture_output=True,
        )
        return proc.returncode == 0


class ZeroVerifiedContinueQueueBareGitE2ETests(unittest.TestCase):
    """Real bare-git E2E tests exercising run_release_train end-to-end."""

    TODAY = "release/2026-12-12"
    NEXT = "release/2026-12-13"
    REPO = "oahcom/AiMemoryBrainArchitecture"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="amba-zero-verified-e2e-")
        root = Path(self.tmp.name)
        self.bare = root / "origin.git"
        self.seed = root / "seed"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.seed)], check=True, capture_output=True)
        self._git("config", "user.name", "E2E Test")
        self._git("config", "user.email", "e2e@example.invalid")
        self.main_sha = self._commit("base.txt", "base\n", "chore: initial main")
        self._git("remote", "add", "origin", str(self.bare))
        self._git("push", "origin", "main")

        # Create release/2026-12-12 with 1 unverified integrated PR (#701)
        self._git("checkout", "-b", self.TODAY, "main")
        self.bad_sha = self._commit("bad_701.txt", "unverified\n", "feat: bad integrated (#701)")
        self._git("push", "origin", self.TODAY)
        self._git("checkout", "main")

        self.pr_meta: Dict[int, Dict[str, Any]] = {
            701: {
                "number": 701,
                "title": "feat: bad integrated",
                "body": "Closes #9001",
                "state": "MERGED",
                "mergedAt": "2026-12-12T01:00:00Z",
                "baseRefName": self.TODAY,
                "headRefOid": self.bad_sha,
                "mergeCommit": {"oid": self.bad_sha},
                "createdAt": "2026-12-12T00:30:00Z",
                "labels": [],
                "comments": [],
                "closingIssuesReferences": [{"number": 9001, "repository": {"nameWithOwner": self.REPO}}],
                "statusCheckRollup": [],
            },
        }

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.seed, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def _commit(self, filename: str, content: str, message: str) -> str:
        target = self.seed / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self._git("add", filename)
        self._git("commit", "-m", message)
        return self._git("rev-parse", "HEAD")

    def _add_open_pr(self, pr_num: int, filename: str, content: str, title: str) -> rt.CandidatePR:
        self._git("checkout", "-B", f"pr-branch-{pr_num}", "main")
        sha = self._commit(filename, content, f"{title} (#{pr_num})")
        self._git("push", "origin", f"HEAD:refs/pull/{pr_num}/head")
        self._git("checkout", "main")
        return rt.CandidatePR(
            number=pr_num,
            title=title,
            head_sha=sha,
            created_at=f"2026-12-12T02:0{pr_num % 10}:00Z",
            is_draft=False,
            labels=["ready-for-release-train"],
            checks={"pytest": "success"},
            comments=[],
            base_branch=self.TODAY,
        )

    def _run_train(
        self,
        open_prs: Sequence[rt.CandidatePR],
        *,
        isolate_env: str = "1",
        promote_capture: Optional[Dict[str, Any]] = None,
        checks_ok: bool = True,
    ) -> Tuple[Dict[str, Any], _RealBareGitTrainGH]:
        gh = _RealBareGitTrainGH(self.REPO, self.bare, pr_meta=self.pr_meta, open_prs=open_prs)
        root = Path(self.tmp.name)
        lock_file = str(root / "train.lock")
        status_file = str(root / "status.json")
        dummy_db = root / "dummy.sqlite3"
        dummy_db.write_bytes(b"")

        def _fake_promote(
            _gh: Any, **kwargs: Any,
        ) -> Tuple[str, List[int], Any, List[Any], List[str], str, Optional[str], bool]:
            last_good = kwargs["last_good_sha"]
            surviving = list(kwargs["surviving_prs"])
            integrated = list(kwargs["integrated_prs"])
            repo_dir = kwargs["repo_dir"]
            files_in_staging = subprocess.run(
                ["git", "ls-tree", "-r", "--name-only", last_good],
                cwd=repo_dir, text=True, capture_output=True, check=True,
            ).stdout.splitlines()
            if promote_capture is not None:
                promote_capture["last_good_sha"] = last_good
                promote_capture["integrated_prs"] = [p.number for p in integrated]
                promote_capture["surviving_prs"] = [p.number for p in surviving]
                promote_capture["partial_batch"] = kwargs["partial_batch"]
                promote_capture["files_in_staging"] = files_in_staging
            accepted = [p.number for p in surviving]
            decision = mock.MagicMock(approved=bool(accepted), reason="approved" if accepted else "no_changes")
            return last_good, accepted, decision, [], [], "A", "release-2026-12-12", bool(accepted)

        env_patch = {
            "AIMBA_ISOLATE_UNVERIFIED_INTEGRATED": isolate_env,
            "AIMBA_DEFER_PHASE0_CI": "0",
        }
        with (
            mock.patch.dict(os.environ, env_patch, clear=False),
            mock.patch.object(rt, "GitHubCLI", return_value=gh),
            mock.patch.object(rt, "load_required_checks", return_value=["pytest"]),
            mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
            mock.patch.object(
                rt, "resolve_target_release_branch",
                return_value=rtp2.BranchSelection(
                    target_date=date(2026, 12, 12),
                    today_branch=self.TODAY,
                    next_branch=self.NEXT,
                    today_branch_exists=True,
                    selection_status="today_branch",
                ),
            ),
            mock.patch.object(rt, "select_eligible_prs", return_value=(list(open_prs), [])),
            mock.patch(
                "release_train_integration_evidence.verify_rebased_review_evidence",
                return_value=(False, "missing reviewer 2 evidence", ""),
            ),
            mock.patch.object(
                rt, "wait_for_required_checks",
                return_value=(checks_ok, [] if checks_ok else ["pytest failed"]),
            ),
            mock.patch.object(rt, "run_decoupled_promotion_with_owner_gate", side_effect=_fake_promote),
        ):
            summary = rt.run_release_train(
                self.REPO,
                dry_run=False,
                lock_file=lock_file,
                status_file=status_file,
                require_review_evidence=True,
                session_db=str(dummy_db),
            )
        return summary, gh

    def test_e2e_zero_verified_isolates_bad_pr_and_promotes_two_clean_candidates(self) -> None:
        pr702 = self._add_open_pr(702, "good_702.txt", "clean 702\n", "feat: clean candidate 702")
        pr703 = self._add_open_pr(703, "good_703.txt", "clean 703\n", "feat: clean candidate 703")

        captured: Dict[str, Any] = {}
        summary, gh = self._run_train([pr702, pr703], isolate_env="1", promote_capture=captured)

        self.assertTrue(summary["promoted"])
        self.assertEqual(summary["accepted_prs"], [702, 703])
        self.assertEqual(captured["integrated_prs"], [])
        self.assertEqual(captured["surviving_prs"], [702, 703])
        self.assertFalse(captured["partial_batch"])
        self.assertNotEqual(captured["last_good_sha"], self.main_sha)
        # Real git tree verification: bad_701.txt excluded, good_702.txt & good_703.txt present
        self.assertNotIn("bad_701.txt", captured["files_in_staging"])
        self.assertIn("good_702.txt", captured["files_in_staging"])
        self.assertIn("good_703.txt", captured["files_in_staging"])
        # Bad PR #701 was isolated & recorded in ejected
        self.assertTrue(any(num == 701 and is_int for num, _r, is_int in gh.ejected_calls))
        self.assertTrue(any(e.get("number") == 701 for e in summary["ejected_prs"]))

    def test_e2e_zero_verified_with_no_candidates_fails_closed(self) -> None:
        with self.assertRaises(IntegrationAuditBlockedError) as ctx:
            self._run_train([], isolate_env="1")
        self.assertEqual(len(ctx.exception.unverified_commits), 1)
        self.assertEqual(ctx.exception.unverified_commits[0]["pr_number"], 701)
        self.assertEqual(ctx.exception.unverified_commits[0]["commit_sha"], self.bad_sha)
        self.assertIn("missing reviewer 2 evidence", str(ctx.exception))

    def test_e2e_zero_verified_when_all_candidates_fail_staging_fails_closed(self) -> None:
        pr704 = self._add_open_pr(704, "failing_704.txt", "ci fails\n", "feat: failing candidate 704")
        with self.assertRaises(IntegrationAuditBlockedError) as ctx:
            self._run_train([pr704], isolate_env="1", checks_ok=False)
        self.assertEqual(len(ctx.exception.unverified_commits), 1)
        self.assertEqual(ctx.exception.unverified_commits[0]["pr_number"], 701)
        self.assertEqual(ctx.exception.unverified_commits[0]["commit_sha"], self.bad_sha)
        self.assertIn("missing reviewer 2 evidence", str(ctx.exception))

    def test_e2e_initial_verified_all_fail_replay_still_promotes_open_candidates(self) -> None:
        # Add a second integrated commit (#705) that passes initial audit but fails cherry-pick replay
        self._git("checkout", self.TODAY)
        conflict_sha = self._commit("base.txt", "release-conflict-705\n", "feat: verified but replay-fails (#705)")
        self._git("push", "origin", self.TODAY)
        # Advance main on the same file so cherry-picking #705 conflicts during replay
        self._git("checkout", "main")
        self.main_sha = self._commit("base.txt", "main-diverged\n", "fix: advance main base.txt")
        self._git("push", "origin", "main")
        self.pr_meta[705] = {
            "number": 705,
            "title": "feat: verified but replay-fails",
            "body": "Closes #9005",
            "state": "MERGED",
            "mergedAt": "2026-12-12T01:10:00Z",
            "baseRefName": self.TODAY,
            "headRefOid": conflict_sha,
            "mergeCommit": {"oid": conflict_sha},
            "createdAt": "2026-12-12T00:40:00Z",
            "labels": [],
            "comments": [],
            "closingIssuesReferences": [{"number": 9005, "repository": {"nameWithOwner": self.REPO}}],
            "statusCheckRollup": [],
        }
        pr706 = self._add_open_pr(706, "good_706.txt", "clean 706\n", "feat: clean candidate 706")
        captured: Dict[str, Any] = {}

        def _selective_evidence(_comments, head, *_args, **_kwargs):
            if head == conflict_sha:
                return (True, "ok", "direct")
            return (False, "missing reviewer 2 evidence", "")

        with mock.patch("release_train_integration_evidence.verify_rebased_review_evidence", side_effect=_selective_evidence):
            gh = _RealBareGitTrainGH(self.REPO, self.bare, pr_meta=self.pr_meta, open_prs=[pr706])
            root = Path(self.tmp.name)
            dummy_db = root / "dummy_replay.sqlite3"
            dummy_db.write_bytes(b"")
            env_patch = {"AIMBA_ISOLATE_UNVERIFIED_INTEGRATED": "1", "AIMBA_DEFER_PHASE0_CI": "0"}

            def _fake_promote(_gh: Any, **kwargs: Any):
                captured["integrated_prs"] = [p.number for p in kwargs["integrated_prs"]]
                captured["surviving_prs"] = [p.number for p in kwargs["surviving_prs"]]
                captured["partial_batch"] = kwargs["partial_batch"]
                accepted = [p.number for p in kwargs["surviving_prs"]]
                decision = mock.MagicMock(approved=bool(accepted), reason="approved")
                return kwargs["last_good_sha"], accepted, decision, [], [], "A", "release-2026-12-12", bool(accepted)

            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(rt, "GitHubCLI", return_value=gh),
                mock.patch.object(rt, "load_required_checks", return_value=["pytest"]),
                mock.patch.object(rt, "run_startup_drift_gate", return_value=None),
                mock.patch.object(
                    rt, "resolve_target_release_branch",
                    return_value=rtp2.BranchSelection(
                        target_date=date(2026, 12, 12),
                        today_branch=self.TODAY,
                        next_branch=self.NEXT,
                        today_branch_exists=True,
                        selection_status="today_branch",
                    ),
                ),
                mock.patch.object(rt, "select_eligible_prs", return_value=([pr706], [])),
                mock.patch.object(rt, "wait_for_required_checks", return_value=(True, [])),
                mock.patch.object(rt, "run_decoupled_promotion_with_owner_gate", side_effect=_fake_promote),
            ):
                summary = rt.run_release_train(
                    self.REPO,
                    dry_run=False,
                    lock_file=str(root / "train_replay.lock"),
                    status_file=str(root / "status_replay.json"),
                    require_review_evidence=True,
                    session_db=str(dummy_db),
                )

        self.assertTrue(summary["promoted"])
        self.assertEqual(captured["integrated_prs"], [])
        self.assertEqual(captured["surviving_prs"], [706])
        self.assertFalse(captured["partial_batch"])
        self.assertTrue(any(e.get("number") == 705 for e in summary["ejected_prs"]))


if __name__ == "__main__":
    unittest.main()
