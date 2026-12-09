"""Real temporary-Git integration tests for decoupled release-train promotion split."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, List, Sequence, Tuple
from types import SimpleNamespace
from unittest import mock

import scripts.ci.release_train as release_train
from scripts.ci.release_train_locking import _clear_tx_checkpoint, _load_tx_checkpoint, _write_tx_checkpoint
from scripts.ci.release_train_phase2 import assert_not_future_release_branch, run_phase2_promotion
from scripts.ci.release_train_promotion_split import (
    BaselineDriftError,
    PromotionCandidate,
    filter_idempotent_candidates,
    promote_decoupled_batch as _promote_decoupled_batch,
)
from scripts.ci.release_train_selection import CST


def promote_decoupled_batch(*args: Any, **kwargs: Any):
    kwargs.setdefault(
        "owner_approval_callback",
        lambda sha, prs: (sha, SimpleNamespace(approved=True), list(prs)),
    )
    return _promote_decoupled_batch(*args, **kwargs)


class _LocalGit:
    def __init__(self, cwd: Path):
        self.cwd = cwd

    def run(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.cwd, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        path = self.cwd / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.run("add", filename)
        self.run("commit", "-m", message)
        return self.run("rev-parse", "HEAD")


class _FakeGitHub:
    def __init__(self, cwd: Path):
        self.cwd = cwd
        self.unlocks: List[Tuple[str, bool]] = []
        self.protections: List[Tuple[str, bool]] = []
        self.created_releases: List[Tuple[str, str]] = []
        self.ensured_branches: List[Tuple[str, str]] = []
        self.pushes: List[List[str]] = []
        self.ejected_prs: List[Tuple[int, str]] = []

    def _git_remote(self, args: Sequence[str], *, cwd: Any = None, timeout: int = 180) -> str:
        if args and args[0] == "push":
            self.pushes.append(list(args))
        proc = subprocess.run(["git", *args], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args: Sequence[str], *, cwd: Any = None, **kwargs: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, allow_force_push))
        yield

    def ensure_branch(self, branch: str, sha: str) -> None:
        check = subprocess.run(
            ["git", "ls-remote", "--heads", "origin", branch],
            cwd=self.cwd,
            text=True,
            capture_output=True,
        )
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])
        self.ensured_branches.append((branch, sha))

    def reconcile_integration_release_protection(self, branch: str, checks: Sequence[str], *, locked: bool = False) -> None:
        _ = checks
        self.protections.append((branch, locked))

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        _ = notes
        self.created_releases.append((tag, sha))
        return tag

    def set_branch_lock(self, _branch: str, _locked: bool) -> None:
        pass

    def reconcile_main_protection(self, _checks: Sequence[str], *, locked: bool = True) -> None:
        _ = locked

    def branch_exists(self, _branch: str) -> bool:
        return False

    def list_ready_prs(self, *, today_branch: str | None = None) -> List[Any]:
        _ = today_branch
        return list(getattr(self, "ready_prs", []))

    def get_check_runs(self, _sha: str) -> List[dict[str, Any]]:
        return [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_prs.append((pr_number, reason))


def _make_review_verifier(approved_shas: set[str]):
    def _verify(bodies: Sequence[str], head_sha: str, **kwargs: Any) -> Tuple[bool, str]:
        _ = kwargs
        if head_sha.lower() in approved_shas and any("APPROVE" in b for b in bodies):
            return True, "verified"
        return False, f"missing valid review evidence for {head_sha[:12]}"

    return _verify


class PromotionSplitIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="aimba-promo-split-")
        self.root = Path(self.temp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git = _LocalGit(self.work)
        self.git.run("config", "user.name", "AMBA Test")
        self.git.run("config", "user.email", "amba-test@example.invalid")
        self.base = self.git.commit("shared.txt", "line1\n", "base commit")
        self.git.run("remote", "add", "origin", str(self.bare))
        self.git.run("push", "origin", "main")
        self.today = "release/2026-12-09"
        self.tomorrow = "release/2026-12-10"
        self.now = datetime(2026, 12, 9, 10, 0, tzinfo=CST)
        self.git.run("branch", self.today, self.base)
        self.git.run("push", "origin", self.today)
        self.lock_path = self.root / "train.lock"
        self.gh = _FakeGitHub(self.work)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _make_candidate_commit(self, pr_num: int, filename: str, content: str, *, base: str | None = None) -> PromotionCandidate:
        self.git.run("checkout", "-B", f"pr-{pr_num}", base or self.base)
        sha = self.git.commit(filename, content, f"feat: PR #{pr_num}")
        self.git.run("checkout", "main")
        marker = f'<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps({"head_sha": sha, "verdict": "APPROVE"})} -->'
        return PromotionCandidate(
            sha=sha,
            pr_number=pr_num,
            head_sha=sha,
            comments=[marker],
            subject=f"feat: PR #{pr_num}",
        )

    def _remote_ref(self, ref: str) -> str:
        proc = subprocess.run(["git", "rev-parse", "--verify", ref], cwd=self.bare, text=True, capture_output=True)
        return proc.stdout.strip() if proc.returncode == 0 else ""

    def _tree_files(self, sha: str) -> set[str]:
        out = self.git.run("ls-tree", "-r", "--name-only", sha)
        return set(out.splitlines())

    def test_idempotent_filter_requires_every_raw_patch_id_to_be_known_and_seen(self) -> None:
        def run_filter(groups: Sequence[Sequence[str | None]], promoted: set[str] | None = None):
            candidates = [
                PromotionCandidate(
                    sha=f"{index + 1:040x}", pr_number=1100 + index,
                    head_sha=f"{index + 1:040x}", comments=[], is_open_pr=True,
                )
                for index in range(len(groups))
            ]
            resolved_groups = iter(groups)
            patch_ids = iter(pid for group in groups for pid in group)
            with mock.patch(
                "scripts.ci.release_train_promotion_split._run_git",
                return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
            ), mock.patch(
                "scripts.ci.release_train_promotion_split._resolve_candidate_commit_shas",
                side_effect=lambda *_args, **_kwargs: (list(next(resolved_groups)), None),
            ), mock.patch(
                "scripts.ci.release_train_promotion_split._patch_id", side_effect=lambda *_args: next(patch_ids),
            ):
                remaining, skipped, invalid = filter_idempotent_candidates(
                    candidates, str(self.work), promoted or set(),
                    base_sha=self.base,
                )
            self.assertEqual(invalid, [])
            return [item.pr_number for item in remaining], [item.pr_number for item in skipped]

        self.assertEqual(run_filter([[None, None]]), ([1100], []))
        self.assertEqual(run_filter([["promoted", None]], {"promoted"}), ([1100], []))
        self.assertEqual(run_filter([["p1", "p2"]], {"p1", "p2"}), ([], [1100]))
        self.assertEqual(run_filter([["seen"], ["seen"]]), ([1100], [1101]))
        self.assertEqual(run_filter([["not-yet-seen"]]), ([1100], []))
        self.assertEqual(run_filter([[]]), ([1100], []))

    def test_1_all_green_batch_promotes_and_syncs_today_without_next_branch(self) -> None:
        c1 = self._make_candidate_commit(101, "a.txt", "a\n")
        c2 = self._make_candidate_commit(102, "b.txt", "b\n")
        c3 = self._make_candidate_commit(103, "c.txt", "c\n")
        approved = {c1.head_sha, c2.head_sha, c3.head_sha}

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (101, 102, 103))
        self.assertEqual(res.ejected, ())
        self.assertEqual(res.release_tag, "v2026.12.09")
        self.assertEqual(self._remote_ref("refs/heads/main"), res.promoted_main)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), res.promoted_main)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.tomorrow}"), "")
        self.assertTrue({"a.txt", "b.txt", "c.txt"}.issubset(self._tree_files(res.promoted_main)))
        self.assertEqual(self.gh.protections[-1], (self.today, False))
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))

    def test_2_single_bad_ci_commit_bisected_while_verified_commits_promote(self) -> None:
        c1 = self._make_candidate_commit(201, "good1.txt", "ok1\n")
        c2 = self._make_candidate_commit(202, "broken.txt", "FAIL_CI\n")
        c3 = self._make_candidate_commit(203, "good2.txt", "ok2\n")
        c4 = self._make_candidate_commit(204, "good3.txt", "ok3\n")
        approved = {c.head_sha for c in (c1, c2, c3, c4)}

        def real_tree_ci(cand_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            if "broken.txt" in self._tree_files(cand_sha):
                return False, ["rust-workspace-test:failure (broken.txt)"]
            return True, []

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3, c4],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=real_tree_ci,
            batch_size=4,
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (201, 203, 204))
        self.assertEqual(len(res.ejected), 1)
        self.assertEqual(res.ejected[0].pr_number, 202)
        self.assertEqual(res.ejected[0].stage, "ci")
        promoted_files = self._tree_files(res.promoted_main)
        self.assertTrue({"good1.txt", "good2.txt", "good3.txt"}.issubset(promoted_files))
        self.assertNotIn("broken.txt", promoted_files)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), res.promoted_main)

    def test_3_single_cherry_pick_conflict_isolated_while_others_promote(self) -> None:
        c1 = self._make_candidate_commit(301, "clean1.txt", "1\n", base=self.base)
        c2 = self._make_candidate_commit(302, "shared.txt", "pr-conflict-version\n", base=self.base)
        c3 = self._make_candidate_commit(303, "clean3.txt", "3\n", base=self.base)
        approved = {c.head_sha for c in (c1, c2, c3)}

        # Land a conflicting hotfix on origin/main
        self.git.run("checkout", "main")
        hotfix_sha = self.git.commit("shared.txt", "hotfix-main-version\n", "hotfix: update shared.txt")
        self.git.run("push", "origin", "main")

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.main_before, hotfix_sha)
        self.assertEqual(res.accepted_prs, (301, 303))
        self.assertEqual(len(res.ejected), 1)
        self.assertEqual(res.ejected[0].pr_number, 302)
        self.assertEqual(res.ejected[0].stage, "replay")
        promoted_files = self._tree_files(res.promoted_main)
        self.assertTrue({"clean1.txt", "clean3.txt"}.issubset(promoted_files))
        self.assertEqual(self.git.run("show", f"{res.promoted_main}:shared.txt"), "hotfix-main-version")

    def test_4_single_evidence_failure_isolated_without_hol_blocking(self) -> None:
        c1 = self._make_candidate_commit(401, "ev1.txt", "1\n")
        c2 = self._make_candidate_commit(402, "ev2.txt", "2\n")
        c3 = self._make_candidate_commit(403, "ev3.txt", "3\n")
        # Only c1 and c3 have valid review evidence
        approved = {c1.head_sha, c3.head_sha}

        res = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )

        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (401, 403))
        self.assertEqual(len(res.ejected), 1)
        self.assertEqual(res.ejected[0].pr_number, 402)
        self.assertEqual(res.ejected[0].stage, "evidence")
        self.assertNotIn("ev2.txt", self._tree_files(res.promoted_main))

    def test_5_cross_round_patch_id_idempotency_never_duplicates_promoted_commits(self) -> None:
        c1 = self._make_candidate_commit(501, "p1.txt", "one\n")
        c2 = self._make_candidate_commit(502, "p2.txt", "two\n")
        c3 = self._make_candidate_commit(503, "p3.txt", "three\n")
        approved = {c1.head_sha, c2.head_sha, c3.head_sha}

        # Round 1 promotes c1 and c2
        r1 = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )
        self.assertTrue(r1.promoted)
        self.assertEqual(r1.accepted_prs, (501, 502))
        main_after_r1 = self._remote_ref("refs/heads/main")

        # Round 2 re-submits original c1 & c2 (different SHAs than cherry-picked main) + new c3
        r2 = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )
        self.assertTrue(r2.promoted)
        self.assertEqual(r2.skipped_idempotent_prs, (501, 502))
        self.assertEqual(r2.accepted_prs, (503,))
        main_after_r2 = self._remote_ref("refs/heads/main")
        added_commits = self.git.run("rev-list", "--count", f"{main_after_r1}..{main_after_r2}")
        self.assertEqual(added_commits, "1")

        # Round 3 re-submits all three -> complete no-op
        pushes_before = len(self.gh.pushes)
        r3 = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1, c2, c3],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier(approved),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )
        self.assertFalse(r3.promoted)
        self.assertEqual(r3.skipped_idempotent_prs, (501, 502, 503))
        self.assertEqual(len(self.gh.pushes), pushes_before)

    def test_6_forbids_future_release_branch_fail_closed(self) -> None:
        c1 = self._make_candidate_commit(601, "future.txt", "nope\n")
        with self.assertRaisesRegex(RuntimeError, "refusing to create or promote future branch"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.tomorrow,
                tag_base="v2026.12.10",
                candidates=[c1],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                now=self.now,
            )
        with self.assertRaisesRegex(RuntimeError, "refusing to create or promote future branch"):
            assert_not_future_release_branch(self.tomorrow, now=self.now)
        self.assertEqual(self.gh.pushes, [])
        self.assertEqual(self._remote_ref(f"refs/heads/{self.tomorrow}"), "")

    def test_7_baseline_drift_toctou_aborts_fail_closed_with_safe_rollback(self) -> None:
        c1 = self._make_candidate_commit(701, "drift.txt", "drift\n")
        concurrent_sha_holder: List[str] = []

        def ci_with_concurrent_main_push(_cand_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            other_work = self.root / "concurrent-clone"
            subprocess.run(["git", "clone", "--branch", "main", str(self.bare), str(other_work)], check=True, capture_output=True)
            other_git = _LocalGit(other_work)
            other_git.run("config", "user.name", "Concurrent")
            other_git.run("config", "user.email", "concurrent@example.invalid")
            sha = other_git.commit("concurrent.txt", "concurrent\n", "concurrent main commit")
            other_git.run("push", "origin", "main")
            concurrent_sha_holder.append(sha)
            return True, []

        with self.assertRaises(BaselineDriftError):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=[c1],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                verify_candidate_ci=ci_with_concurrent_main_push,
                now=self.now,
            )

        self.assertEqual(self._remote_ref("refs/heads/main"), concurrent_sha_holder[0])
        self.assertEqual(self.gh.created_releases, [])
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self.git.run("rev-parse", "HEAD"), self.base)

    def test_7a_staging_branch_is_removed_after_success_and_failure(self) -> None:
        c1 = self._make_candidate_commit(707, "cleanup.txt", "cleanup\n")
        staging_ref = "refs/heads/release-staging/split-2026-12-09"
        result = promote_decoupled_batch(
            self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[c1],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({c1.head_sha}),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )
        self.assertTrue(result.promoted)
        self.assertEqual(
            subprocess.run(["git", "show-ref", "--verify", "--quiet", staging_ref], cwd=self.work).returncode,
            1,
        )

    def test_7b_naive_datetime_and_cst_utc_boundary_fail_closed(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "naive datetime"):
            assert_not_future_release_branch(self.today, now=datetime(2026, 12, 9, 0, 30))
        utc_before_cst_day = datetime.fromisoformat("2026-12-08T15:30:00+00:00")
        with self.assertRaisesRegex(RuntimeError, "refusing to create or promote future branch"):
            assert_not_future_release_branch(self.today, now=utc_before_cst_day)
        cst_after_midnight = datetime.fromisoformat("2026-12-08T16:30:00+00:00")
        self.assertEqual(assert_not_future_release_branch(self.today, now=cst_after_midnight).isoformat(), "2026-12-09")

    def test_7c_staging_branch_is_removed_when_candidate_ci_raises(self) -> None:
        candidate = self._make_candidate_commit(708, "ci-error.txt", "ci error\n")
        staging_ref = "refs/heads/release-staging/split-2026-12-09"

        def fail_ci(_sha: str, _subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            raise RuntimeError("simulated CI transport failure")

        with self.assertRaisesRegex(RuntimeError, "simulated CI transport failure"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=[candidate],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({candidate.head_sha}),
                verify_candidate_ci=fail_ci,
                now=self.now,
            )

        self.assertEqual(
            subprocess.run(["git", "show-ref", "--verify", "--quiet", staging_ref], cwd=self.work).returncode,
            1,
        )
        self.assertEqual(self.git.run("branch", "--show-current"), "main")

    def test_7d_injected_now_overrides_wall_clock_across_midnight(self) -> None:
        from unittest.mock import patch
        import release_train_phase2
        import release_train_selection

        c1 = self._make_candidate_commit(709, "midnight-fix.txt", "ok\n")
        cst_after = datetime.fromisoformat("2026-12-10T00:05:00+08:00")

        class _FakeDatetime(datetime):
            @classmethod
            def now(cls, tz=None):
                return cst_after.astimezone(tz) if tz is not None else cst_after.replace(tzinfo=None)

        with patch.object(release_train_selection, "datetime", _FakeDatetime), patch.object(
            release_train_phase2, "datetime", _FakeDatetime
        ):
            res = promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=[c1],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                now=self.now,
            )
        self.assertTrue(res.promoted)
        self.assertEqual(self.gh.protections[-1], (self.today, False))

    def test_production_entry_runs_split_after_owner_gate_and_isolates_bad_candidate(self) -> None:
        from datetime import date
        from types import SimpleNamespace
        from scripts.ci.release_train_selection import CandidatePR, REQUIRED_CHECKS

        root = self.root / "production-entry"
        bare = root / "origin.git"
        source = root / "source"
        root.mkdir(parents=True)
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(source)], check=True, capture_output=True)
        source_git = _LocalGit(source)
        source_git.run("config", "user.name", "Release Train Test")
        source_git.run("config", "user.email", "release-train@example.invalid")
        base = source_git.commit("base.txt", "base\n", "base")
        source_git.run("remote", "add", "origin", str(bare))
        source_git.run("push", "origin", "main")

        candidates: List[CandidatePR] = []
        candidate_shas: dict[int, str] = {}
        for index, (number, filename) in enumerate(((1001, "good-before.txt"), (1002, "bad-hol.txt"), (1003, "good-after.txt")), start=1):
            source_git.run("checkout", "-B", f"pr-{number}", base)
            sha = source_git.commit(filename, f"PR {number}\n", f"PR #{number}")
            source_git.run("push", "origin", f"{sha}:refs/pull/{number}/head")
            candidate_shas[number] = sha
            candidates.append(CandidatePR(
                number=number,
                title=f"PR #{number}",
                head_sha=sha,
                created_at=f"2026-12-08T0{index}:00:00Z",
                is_draft=False,
                labels=[],
                checks={name: "success" for name in REQUIRED_CHECKS},
                comments=[f"review evidence for {sha}"],
            ))
        source_git.run("checkout", "main")

        gh = _FakeGitHub(source)
        gh.ready_prs = candidates
        real_promote = release_train.promote_approved_candidates
        real_remote = gh._git_remote
        call_order: List[str] = []
        owner_approval_shas: List[str] = []
        owner_approval_prs: List[List[int]] = []
        session_db = root / "session.sqlite3"
        session_db.touch()

        def local_remote(args: Sequence[str], *, cwd: Any = None, timeout: int = 180) -> str:
            rewritten = [str(bare) if str(arg).startswith("https://github.com/") else str(arg) for arg in args]
            if rewritten and rewritten[0] == "clone":
                rewritten[-2] = str(bare)
            return real_remote(rewritten, cwd=cwd, timeout=timeout)

        gh._git_remote = local_remote  # type: ignore[method-assign]

        def owner_gate(*args: Any, **_kwargs: Any) -> Tuple[str, List[int], Any, List[Any], List[str], str]:
            call_order.append("owner_gate")
            approved_sha = args[5]
            owner_approval_shas.append(approved_sha)
            approved_prs = [p.number for p in args[9]]
            owner_approval_prs.append(approved_prs)
            return approved_sha, approved_prs, SimpleNamespace(approved=True, reason="approved"), [], [], "A"

        def candidate_ci(_fetch: Any, sha: str, **_kwargs: Any) -> Tuple[bool, List[str]]:
            tree = subprocess.run(
                ["git", "--git-dir", str(bare), "ls-tree", "-r", "--name-only", sha],
                text=True,
                capture_output=True,
                check=True,
            ).stdout.splitlines()
            if "bad-hol.txt" in tree:
                return False, ["simulated required CI failure for PR #1002"]
            return True, []

        def split_wrapper(*args: Any, **kwargs: Any) -> Any:
            call_order.append("split")
            return real_promote(*args, **kwargs)

        with (
            mock.patch.object(release_train, "GitHubCLI", return_value=gh),
            mock.patch.object(release_train, "daily_release_branches", return_value=("release/2026-12-08", "release/2026-12-09")),
            mock.patch.object(release_train, "daily_release_tag", return_value="v2026.12.08"),
            mock.patch.object(release_train, "load_required_checks", return_value=tuple(REQUIRED_CHECKS)),
            mock.patch.object(release_train, "make_sqlite_session_verifier", return_value=mock.Mock()),
            mock.patch.object(release_train, "run_staging_integration_batches", return_value=(candidate_shas[1003], candidates)),
            mock.patch.object(release_train, "run_owner_approval_gate", side_effect=owner_gate),
            mock.patch.object(release_train, "verify_review_evidence", side_effect=lambda _comments, sha, **_kw: (sha in candidate_shas.values(), "verified")),
            mock.patch.object(release_train, "wait_for_required_checks", side_effect=candidate_ci),
            mock.patch.object(release_train, "promote_approved_candidates", side_effect=split_wrapper),
        ):
            result = release_train.run_release_train(
                "oahcom/aimba-release-train",
                dry_run=False,
                lock_file=str(root / "train.lock"),
                require_review_evidence=True,
                session_db=str(session_db),
                release_date=date(2026, 12, 8),
            )

        self.assertEqual(call_order, ["split", "owner_gate"])
        self.assertTrue(result["promoted"])
        self.assertEqual(result["accepted_prs"], [1001, 1003])
        self.assertRegex(result["main_after"], r"^[0-9a-f]{40}$")
        self.assertEqual(result["main_after"], result["candidate_release_sha"])
        self.assertEqual(owner_approval_shas, [result["main_after"]])
        self.assertEqual(owner_approval_prs, [[1001, 1003]])
        self.assertEqual(
            subprocess.run(["git", "--git-dir", str(bare), "rev-parse", "refs/heads/release/2026-12-08"], text=True, capture_output=True, check=True).stdout.strip(),
            result["main_after"],
        )
        self.assertIn(1002, [item["number"] for item in result["ejected_prs"]])
        self.assertEqual(
            subprocess.run(["git", "--git-dir", str(bare), "rev-parse", "refs/heads/main"], text=True, capture_output=True, check=True).stdout.strip(),
            result["main_after"],
        )
        self.assertNotIn("bad-hol.txt", subprocess.run(
            ["git", "--git-dir", str(bare), "ls-tree", "-r", "--name-only", "refs/heads/main"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.splitlines())
        staging_refs = subprocess.run(
            ["git", "--git-dir", str(bare), "for-each-ref", "--format=%(refname)",
             "refs/heads/release-staging/split-2026-12-08-"],
            text=True, capture_output=True, check=True,
        ).stdout.splitlines()
        self.assertEqual(staging_refs, [])
        staging_pushes = [args for args in gh.pushes if any("release-staging/split-2026-12-08-" in arg for arg in args)]
        self.assertGreaterEqual(len(staging_pushes), 2)
        self.assertTrue(all(any("--force-with-lease=refs/heads/release-staging/" in arg for arg in args) for args in staging_pushes))

    def test_8_phase2_failure_preserves_checkpoint_and_recovers_cleanly(self) -> None:
        c1 = self._make_candidate_commit(801, "recover.txt", "recover\n")
        orig_release = self.gh.create_github_release
        attempts = {"count": 0}

        def fail_once_release(tag: str, sha: str, notes: str) -> str:
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise RuntimeError("simulated GitHub release API outage")
            return orig_release(tag, sha, notes)

        self.gh.create_github_release = fail_once_release  # type: ignore[method-assign]
        with self.assertRaisesRegex(RuntimeError, "simulated GitHub release API outage"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=[c1],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                now=self.now,
            )

        tx = _load_tx_checkpoint(self.lock_path)
        self.assertIsNotNone(tx)
        assert tx is not None
        self.assertIn("main_pushed", tx["completed_stages"])
        self.assertIn("today_synced", tx["completed_stages"])

        recovered_tag = run_phase2_promotion(
            self.gh,
            str(self.work),
            tx,
            self.lock_path,
            ("rust-workspace-test",),
            _write_tx_checkpoint,
            _clear_tx_checkpoint,
            lambda _gh, _old, _new: [],
            now=self.now,
        )
        self.assertEqual(recovered_tag, "v2026.12.09")
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self._remote_ref("refs/heads/main"), tx["target_sha"])
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), tx["target_sha"])

    def test_9_existing_pending_checkpoint_refuses_new_batch_fail_closed(self) -> None:
        c1 = self._make_candidate_commit(901, "blocked.txt", "blocked\n")
        _write_tx_checkpoint(self.lock_path, {"target_sha": self.base, "today_branch": self.today})
        with self.assertRaisesRegex(RuntimeError, "unfinished Phase 2 checkpoint"):
            promote_decoupled_batch(
                self.gh,
                repo="oahcom/AiMemoryBrainArchitecture",
                repo_dir=str(self.work),
                today_branch=self.today,
                tag_base="v2026.12.09",
                candidates=[c1],
                lock_path=self.lock_path,
                required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({c1.head_sha}),
                verify_candidate_ci=lambda _sha, _subset: (True, []),
                now=self.now,
            )
        self.assertEqual(self.gh.pushes, [])


    def test_owner_sha_mismatch_or_denial_never_writes_checkpoint_or_promotes(self) -> None:
        candidate = self._make_candidate_commit(990, "owner-guard.txt", "owner guard\n")
        common = dict(
            gh=self.gh,
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            today_branch=self.today,
            tag_base="v2026.12.09",
            candidates=[candidate],
            lock_path=self.lock_path,
            required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({candidate.head_sha}),
            verify_candidate_ci=lambda _sha, _subset: (True, []),
            now=self.now,
        )
        with self.assertRaisesRegex(RuntimeError, "Owner approval SHA mismatch"):
            _promote_decoupled_batch(
                **common,
                owner_approval_callback=lambda _sha, prs: ("f" * 40, SimpleNamespace(approved=True), list(prs)),
            )
        self.assertEqual(self._remote_ref("refs/heads/main"), self.base)
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self.gh.created_releases, [])

        denied = _promote_decoupled_batch(
            **common,
            owner_approval_callback=lambda sha, prs: (sha, SimpleNamespace(approved=False), list(prs)),
        )
        self.assertFalse(denied.promoted)
        self.assertIn("owner_approval_denied", denied.diagnostics)
        self.assertEqual(self._remote_ref("refs/heads/main"), self.base)
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        self.assertEqual(self.gh.created_releases, [])

    def test_release_branch_date_boundaries_across_month_and_year(self) -> None:
        march_first = datetime.fromisoformat("2026-03-01T12:00:00+08:00")
        self.assertEqual(
            assert_not_future_release_branch("release/2026-02-28", now=march_first).isoformat(),
            "2026-02-28",
        )
        with self.assertRaisesRegex(RuntimeError, "refusing to create or promote future branch"):
            assert_not_future_release_branch("release/2026-03-02", now=march_first)

        new_year = datetime.fromisoformat("2027-01-01T00:01:00+08:00")
        self.assertEqual(
            assert_not_future_release_branch("release/2026-12-31", now=new_year).isoformat(),
            "2026-12-31",
        )
        with self.assertRaisesRegex(RuntimeError, "refusing to create or promote future branch"):
            assert_not_future_release_branch("release/2027-01-02", now=new_year)
        with self.assertRaisesRegex(RuntimeError, "invalid release branch date"):
            assert_not_future_release_branch("release/2026-02-30", now=new_year)

    def test_partial_batch_propagates_to_phase2_tx_and_avoids_force_push_on_today_branch(self) -> None:
        from scripts.ci.release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
        from scripts.ci.release_train_selection import CandidatePR, REQUIRED_CHECKS

        # Seed today_branch with an unpromoted future commit ahead of candidate
        self.git.run("checkout", "-B", self.today, self.base)
        c1 = self.git.commit("batch-part1.txt", "part1\n", "PR #991 part1")
        c_unpromoted = self.git.commit("batch-part2-unpromoted.txt", "part2\n", "unpromoted commit")
        self.git.run("push", "origin", f"{c_unpromoted}:refs/heads/{self.today}")
        self.git.run("checkout", "main")

        integrated_pr = CandidatePR(
            number=991, title="PR #991", head_sha=c1, created_at="2026-12-09T01:00:00Z",
            is_draft=False, labels=[], checks={k: "success" for k in REQUIRED_CHECKS},
            comments=[f"APPROVE {c1}"], base_branch=self.today,
        )
        recorded_tx: List[dict[str, Any]] = []
        real_write_tx = release_train._write_tx_checkpoint

        def capture_tx(path: Path, tx: dict[str, Any]) -> Any:
            recorded_tx.append(dict(tx))
            return real_write_tx(path, tx)

        def fake_owner_gate(
            _gh: Any, _repo: str, _repo_dir: str, _main: str, _ibase: str, target_sha: str,
            _today: str, _staging: str, int_prs: Sequence[Any], surv_prs: Sequence[Any], *_rest: Any, **_kw: Any,
        ) -> Tuple[Any, ...]:
            return target_sha, [p.number for p in [*int_prs, *surv_prs]], SimpleNamespace(approved=True, reason="ok"), [], [], "A"

        final_sha, accepted, _dec, _diag, _owners, _chief, _tag, promoted = run_decoupled_promotion_with_owner_gate(
            self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
            lock_path=self.lock_path, today_branch=self.today,
            staging_branch=self.today.replace("release/", "release-staging/", 1),
            tag_base="v2026.12.09", main_sha=self.base, last_good_sha=c1,
            integrated_prs=[integrated_pr], surviving_prs=[], active_required=("rust-workspace-test",),
            timeout_per_pr=30, batch_size=4, target_now=self.now,
            chatgpt_eval_cmd=None, approval_issue=None, session_db=None, ejected=[],
            push_staging_fn=lambda: None, wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=_make_review_verifier({c1}), session_verifier=None,
            verify_owner_session_fn=lambda *_a, **_kw: (True, "ok"),
            run_owner_approval_gate_fn=fake_owner_gate, on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=capture_tx, clear_tx_checkpoint_fn=release_train._clear_tx_checkpoint,
            run_phase2_promotion_fn=release_train.run_phase2_promotion,
            partial_batch=True, integrated_commit_shas={991: c1},
        )
        self.assertTrue(promoted)
        self.assertEqual(accepted, [991])
        self.assertTrue(any(tx.get("partial_batch") is True for tx in recorded_tx))
        self.assertNotIn((self.today, True), self.gh.unlocks)
        # Unpromoted commit on today_branch must remain intact (not force-pushed away)
        self.assertEqual(self._remote_ref(f"refs/heads/{self.today}"), c_unpromoted)
        self.assertEqual(self._remote_ref("refs/heads/main"), final_sha)

    def test_multi_commit_open_pr_replays_full_commit_range_without_truncation(self) -> None:
        self.git.run("checkout", "-B", "tmp-multi-pr-992", self.base)
        self.git.commit("multi_c1.txt", "commit-1\n", "PR #992 commit 1")
        c2 = self.git.commit("multi_c2.txt", "commit-2\n", "PR #992 commit 2")
        self.git.run("checkout", "main")
        self.git.run("branch", "-D", "tmp-multi-pr-992")

        cand = PromotionCandidate(
            sha=c2, pr_number=992, head_sha=c2, comments=[f"APPROVE {c2}"], subject="PR #992", is_open_pr=True
        )
        res = _promote_decoupled_batch(
            self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
            today_branch=self.today, tag_base="v2026.12.09", candidates=[cand],
            lock_path=self.lock_path, required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({c2}), verify_candidate_ci=lambda _sha, _sub: (True, []),
            owner_approval_callback=lambda sha, prs: (sha, SimpleNamespace(approved=True), list(prs)),
            now=self.now,
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (992,))
        tree = subprocess.run(
            ["git", "--git-dir", str(self.bare), "ls-tree", "-r", "--name-only", res.promoted_main],
            text=True, capture_output=True, check=True,
        ).stdout.splitlines()
        self.assertIn("multi_c1.txt", tree)
        self.assertIn("multi_c2.txt", tree)

    def test_missing_local_commit_fetched_before_idempotency_check_promotes(self) -> None:
        other = self.root / "other-clone"
        subprocess.run(["git", "clone", "-b", "main", str(self.bare), str(other)], check=True, capture_output=True)
        other_git = _LocalGit(other)
        other_git.run("config", "user.name", "Other")
        other_git.run("config", "user.email", "other@example.invalid")
        remote_sha = other_git.commit("remote-only.txt", "fetched\n", "PR #993 remote-only")
        other_git.run("push", "origin", f"{remote_sha}:refs/pull/993/head")

        # Confirm local work repo does NOT yet have remote_sha
        pre = subprocess.run(["git", "rev-parse", "--verify", f"{remote_sha}^{{commit}}"], cwd=self.work, capture_output=True)
        self.assertNotEqual(pre.returncode, 0)

        fetched_calls: List[str] = []

        def fetch_pr_commit(sha: str) -> None:
            fetched_calls.append(sha)
            self.gh._git_remote(["fetch", "--no-tags", "origin", "refs/pull/993/head"], cwd=self.work)

        cand = PromotionCandidate(sha=remote_sha, pr_number=993, head_sha=remote_sha, comments=[f"APPROVE {remote_sha}"])
        res = _promote_decoupled_batch(
            self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
            today_branch=self.today, tag_base="v2026.12.09", candidates=[cand],
            lock_path=self.lock_path, required_checks=("rust-workspace-test",),
            review_verifier=_make_review_verifier({remote_sha}), verify_candidate_ci=lambda _sha, _sub: (True, []),
            fetch_candidate_commit=fetch_pr_commit, now=self.now,
            owner_approval_callback=lambda sha, prs: (sha, SimpleNamespace(approved=True), list(prs)),
        )
        self.assertTrue(res.promoted)
        self.assertEqual(res.accepted_prs, (993,))
        self.assertEqual(fetched_calls, [remote_sha])

    def test_approve_prepared_target_receives_split_staging_branch_and_preserves_integrated_boundary(self) -> None:
        from scripts.ci.release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
        from scripts.ci.release_train_selection import CandidatePR, REQUIRED_CHECKS

        c_int = self._make_candidate_commit(994, "int-994.txt", "int\n")
        c_open = self._make_candidate_commit(995, "open-995.txt", "open\n")
        int_pr = CandidatePR(
            number=994, title="Integrated #994", head_sha=c_int.head_sha, created_at="2026-12-09T01:00:00Z",
            is_draft=False, labels=[], checks={k: "success" for k in REQUIRED_CHECKS}, comments=["APPROVE"], base_branch=self.today,
        )
        open_pr = CandidatePR(
            number=995, title="Open #995", head_sha=c_open.head_sha, created_at="2026-12-09T02:00:00Z",
            is_draft=False, labels=[], checks={k: "success" for k in REQUIRED_CHECKS}, comments=["APPROVE"], base_branch="main",
        )
        seen_gate_args: dict[str, Any] = {}

        def capture_owner_gate(
            _gh: Any, _repo: str, _repo_dir: str, _main: str, _ibase: str, target_sha: str,
            _today: str, gate_staging: str, gate_int: Sequence[Any], gate_surv: Sequence[Any], *_rest: Any, **_kw: Any,
        ) -> Tuple[Any, ...]:
            seen_gate_args["staging_branch"] = gate_staging
            seen_gate_args["integrated"] = [p.number for p in gate_int]
            seen_gate_args["surviving"] = [p.number for p in gate_surv]
            seen_gate_args["target_sha"] = target_sha
            seen_gate_args["remote_staging_sha"] = self._remote_ref(f"refs/heads/{gate_staging}")
            return target_sha, [p.number for p in [*gate_int, *gate_surv]], SimpleNamespace(approved=True, reason="ok"), [], [], "A"

        _sha, accepted, _dec, _diag, _owners, _chief, _tag, promoted = run_decoupled_promotion_with_owner_gate(
            self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
            lock_path=self.lock_path, today_branch=self.today,
            staging_branch=self.today.replace("release/", "release-staging/", 1),
            tag_base="v2026.12.09", main_sha=self.base, last_good_sha=self.base,
            integrated_prs=[int_pr], surviving_prs=[open_pr], active_required=("rust-workspace-test",),
            timeout_per_pr=30, batch_size=4, target_now=self.now,
            chatgpt_eval_cmd=None, approval_issue=None, session_db=None, ejected=[],
            push_staging_fn=lambda: None, wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=_make_review_verifier({c_int.head_sha, c_open.head_sha}), session_verifier=None,
            verify_owner_session_fn=lambda *_a, **_kw: (True, "ok"),
            run_owner_approval_gate_fn=capture_owner_gate, on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=release_train._write_tx_checkpoint, clear_tx_checkpoint_fn=release_train._clear_tx_checkpoint,
            run_phase2_promotion_fn=release_train.run_phase2_promotion,
            integrated_commit_shas={994: c_int.sha},
        )
        self.assertTrue(promoted)
        self.assertEqual(accepted, [994, 995])
        self.assertTrue(seen_gate_args["staging_branch"].startswith("release-staging/split-"))
        self.assertEqual(seen_gate_args["remote_staging_sha"], seen_gate_args["target_sha"])
        self.assertEqual(seen_gate_args["integrated"], [994])
        self.assertEqual(seen_gate_args["surviving"], [995])

    def test_baseline_drift_during_owner_approval_leaves_no_staging_branch_and_split_ejects_open_pr(self) -> None:
        from scripts.ci.release_train_promotion_entry import run_decoupled_promotion_with_owner_gate
        from scripts.ci.release_train_selection import CandidatePR, REQUIRED_CHECKS

        cand = self._make_candidate_commit(996, "drift-window.txt", "drift\n")
        staging_name = "release-staging/split-drift-owner-window"

        def drift_during_approval(target_sha: str, prs: Sequence[int]) -> Tuple[str, Any, Sequence[int]]:
            other = self.root / "drift-clone"
            subprocess.run(["git", "clone", "-b", "main", str(self.bare), str(other)], check=True, capture_output=True)
            og = _LocalGit(other)
            og.run("config", "user.name", "Drift")
            og.run("config", "user.email", "drift@example.invalid")
            og.commit("concurrent-main.txt", "moved\n", "concurrent main hotfix")
            og.run("push", "origin", "HEAD:refs/heads/main")
            return target_sha, SimpleNamespace(approved=True), list(prs)

        with self.assertRaisesRegex(BaselineDriftError, "during Owner approval"):
            _promote_decoupled_batch(
                self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
                today_branch=self.today, tag_base="v2026.12.09", candidates=[cand],
                lock_path=self.lock_path, required_checks=("rust-workspace-test",),
                review_verifier=_make_review_verifier({cand.head_sha}),
                verify_candidate_ci=lambda _sha, _sub: (True, []),
                owner_approval_callback=drift_during_approval,
                staging_branch=staging_name, now=self.now,
            )
        self.assertIsNone(_load_tx_checkpoint(self.lock_path))
        leftover = subprocess.run(
            ["git", "show-ref", "--verify", "--quiet", f"refs/heads/{staging_name}"],
            cwd=self.work, capture_output=True,
        )
        self.assertEqual(leftover.returncode, 1)

        # Also verify split-isolated open PR triggers gh.eject_pr and skipped_idempotent_prs merges into skipped
        self.git.run("fetch", "origin", "main")
        new_base = self.git.run("rev-parse", "FETCH_HEAD")
        self.git.run("checkout", "-B", "main", new_base)
        bad_open = self._make_candidate_commit(997, "bad-ev.txt", "bad\n")
        bad_pr = CandidatePR(
            number=997, title="Bad #997", head_sha=bad_open.head_sha, created_at="2026-12-09T03:00:00Z",
            is_draft=False, labels=[], checks={k: "success" for k in REQUIRED_CHECKS}, comments=[], base_branch="main",
        )
        dup_open = self._make_candidate_commit(998, "concurrent-main.txt", "moved\n")
        dup_pr = CandidatePR(
            number=998, title="Dup #998", head_sha=dup_open.head_sha, created_at="2026-12-09T03:01:00Z",
            is_draft=False, labels=[], checks={k: "success" for k in REQUIRED_CHECKS}, comments=[], base_branch="main",
        )
        ejected_list: List[dict[str, Any]] = []
        skipped_list: List[Tuple[int, str]] = []
        _sha, accepted, _dec, _diag, _owners, _chief, _tag, promoted = run_decoupled_promotion_with_owner_gate(
            self.gh, repo="oahcom/AiMemoryBrainArchitecture", repo_dir=str(self.work),
            lock_path=self.lock_path, today_branch=self.today,
            staging_branch=self.today.replace("release/", "release-staging/", 1),
            tag_base="v2026.12.09", main_sha=new_base, last_good_sha=new_base,
            integrated_prs=[], surviving_prs=[bad_pr, dup_pr], active_required=("rust-workspace-test",),
            timeout_per_pr=30, batch_size=4, target_now=self.now,
            chatgpt_eval_cmd=None, approval_issue=None, session_db=None, ejected=ejected_list,
            skipped=skipped_list, push_staging_fn=lambda: None, wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=lambda *_a, **_kw: (False, "missing review evidence"),
            session_verifier=None, verify_owner_session_fn=lambda *_a, **_kw: (True, "ok"),
            run_owner_approval_gate_fn=lambda *_a, **_kw: (new_base, [], None, [], [], "A"),
            on_promotion_started=lambda: None,
            write_tx_checkpoint_fn=release_train._write_tx_checkpoint, clear_tx_checkpoint_fn=release_train._clear_tx_checkpoint,
            run_phase2_promotion_fn=release_train.run_phase2_promotion,
        )
        self.assertFalse(promoted)
        self.assertEqual(accepted, [])
        self.assertTrue(any(pr_num == 997 for pr_num, _reason in self.gh.ejected_prs))
        self.assertTrue(any(item["number"] == 997 for item in ejected_list))
        self.assertEqual(skipped_list, [(998, "already_promoted_patch_id")])


if __name__ == "__main__":
    unittest.main()
