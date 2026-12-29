"""Real-git regression tests for Phase 2 2-parent DAG convergence and zero-regression merge-back."""
from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, List, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (str(REPO_ROOT), _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scripts.ci._release_train_github_helpers as gh_helpers
import scripts.ci._release_train_phase2_mergeback as p2mb
import scripts.ci.release_train_main_sync as msync
import scripts.ci.release_train_phase2 as phase2

CST = timezone(timedelta(hours=8))


def _git(cwd: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed rc={proc.returncode}: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repos() -> tuple[Path, Path, Path, str]:
    root = Path(tempfile.mkdtemp(prefix="p2-dag-conv-"))
    bare = root / "origin.git"
    work = root / "work"
    _git(root, "init", "--bare", str(bare))
    _git(root, "clone", str(bare), str(work))
    _git(work, "config", "user.name", "Test User")
    _git(work, "config", "user.email", "test@example.com")
    _git(work, "checkout", "-b", "main")
    (work / "base.txt").write_text("base-v1\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "chore: init")
    _git(work, "push", "-u", "origin", "main")
    base_sha = _git(work, "rev-parse", "HEAD")
    return root, bare, work, base_sha


class _RealGitFakeGH:
    def __init__(self, work: Path, repo: str = "oahcom/AiMemoryBrainArchitecture", *, fail_first_push_non_ff: bool = False) -> None:
        self.work = work
        self.repo = repo
        self.unlock_calls: List[Tuple[str, bool, bool, bool]] = []
        self.fail_first_push_non_ff = fail_first_push_non_ff
        self._push_attempts = 0
        self.on_first_non_ff = None

    def _git_remote(self, subargs: list[str], *, cwd: str) -> str:
        if subargs and subargs[0] == "push":
            self._push_attempts += 1
            if self.fail_first_push_non_ff and self._push_attempts == 1:
                if callable(self.on_first_non_ff):
                    self.on_first_non_ff()
                raise RuntimeError("! [rejected] non-fast-forward (fetch first)")
        return _git(Path(cwd), *subargs)

    def _run(self, args: list[str], *, cwd: str) -> str:
        return _git(Path(cwd), *args[1:])

    @contextlib.contextmanager
    def brief_unlock(
        self,
        branch: str,
        *,
        allow_force_push: bool = False,
        allow_merge_commit: bool = False,
        restore_locked: bool = True,
    ):
        self.unlock_calls.append((branch, allow_force_push, allow_merge_commit, restore_locked))
        yield


class TestPhase2DAGConvergence(unittest.TestCase):
    def setUp(self) -> None:
        self.root, self.bare, self.work, self.base_sha = _init_repos()
        self.today = "release/2026-12-29"
        _git(self.work, "checkout", "-b", self.today, "main")
        _git(self.work, "push", "-u", "origin", self.today)

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def _commit(self, rel_path: str, content: str, msg: str) -> str:
        p = self.work / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _git(self.work, "add", rel_path)
        _git(self.work, "commit", "-m", msg)
        return _git(self.work, "rev-parse", "HEAD")

    def test_1_partial_batch_ancestor_prefix_conflict_converges_cleanly_with_two_parents(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("doc.txt", "line1\nv1\n", "feat: pr1 (#101)")
        c2 = self._commit("doc.txt", "line1\nv2-evolved\n", "feat: pr2 (#102)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        mt = subprocess.run(["git", "merge-tree", "--write-tree", c2, main_sha], cwd=str(self.work), capture_output=True, text=True)
        self.assertNotEqual(mt.returncode, 0)

        gh = _RealGitFakeGH(self.work)
        ok = phase2._merge_main_into_today_branch(gh, str(self.work), self.today, c2, main_sha)
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        new_rel = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "rev-list", "--parents", "-n", "1", new_rel).split(), [new_rel, c2, main_sha])
        self.assertEqual(_git(self.work, "merge-base", main_sha, new_rel), main_sha)
        self.assertEqual(_git(self.work, "show", f"{new_rel}:doc.txt"), "line1\nv2-evolved")

    def test_2_reverted_or_deleted_promoted_file_is_not_silently_resurrected(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("wave1.md", "temporary attestation\n", "feat: add wave1 (#201)")
        (self.work / "wave1.md").unlink()
        _git(self.work, "rm", "wave1.md")
        _git(self.work, "commit", "-m", "fix: remove wave1 (#202)")
        rel_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        mt = subprocess.run(["git", "merge-tree", "--write-tree", rel_sha, main_sha], cwd=str(self.work), capture_output=True, text=True)
        self.assertEqual(mt.returncode, 0)
        naive_tree = mt.stdout.splitlines()[0].strip()
        self.assertIn("wave1.md", _git(self.work, "ls-tree", "--name-only", naive_tree))

        gh = _RealGitFakeGH(self.work)
        ok = phase2._merge_main_into_today_branch(gh, str(self.work), self.today, rel_sha, main_sha)
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        new_rel = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "merge-base", main_sha, new_rel), main_sha)
        self.assertNotIn("wave1.md", _git(self.work, "ls-tree", "--name-only", new_rel))

    def test_3_feat_combine_valid_converges_and_tampered_combine_fails_closed(self) -> None:
        _git(self.work, "checkout", self.today)
        s1 = self._commit("comb.txt", "part1\n", "feat: s1 (#301)")
        s2 = self._commit("comb.txt", "part1\npart2\n", "feat: s2 (#302)")
        rel_sha = self._commit("comb.txt", "part1\npart2\npart3\n", "feat: s3 (#303)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        (self.work / "comb.txt").write_text("part1\npart2\n", encoding="utf-8")
        _git(self.work, "add", "comb.txt")
        _git(
            self.work,
            "commit",
            "-m",
            f"feat(combine): combine net diff (#301, #302)\n\n(cherry picked from commit {s1})\n(cherry picked from commit {s2})\n",
        )
        valid_main = _git(self.work, "rev-parse", "HEAD")
        plan_ok = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_sha, target_sha=valid_main)
        self.assertEqual(plan_ok.mode, "zero_diff_dag_bridge")
        self.assertEqual(plan_ok.reason, "proven_release_originated_delta")

        _git(self.work, "reset", "--hard", self.base_sha)
        (self.work / "comb.txt").write_text("part1\npart2\nEXTRA_SMUGGLED_HOTFIX\n", encoding="utf-8")
        _git(self.work, "add", "comb.txt")
        _git(
            self.work,
            "commit",
            "-m",
            f"feat(combine): combine net diff (#301, #302)\n\n(cherry picked from commit {s1})\n(cherry picked from commit {s2})\n",
        )
        tampered_main = _git(self.work, "rev-parse", "HEAD")
        plan_bad = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_sha, target_sha=tampered_main)
        self.assertEqual(plan_bad.mode, "defer_to_main_sync")

    def test_4_stale_merge_base_trusted_synced_main_sha_closes_dag_without_regression(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("policy.md", "INVALIDATED\n", "fix: main reconcile (#401)")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", self.today)
        self._commit("policy.md", "INVALIDATED\n", f"chore(release-train): sync main ({m1[:12]})\n\nSynced-Main-SHA: {m1}")
        rel_sha = self._commit("policy.md", "UNSUPPORTED\n", "docs: align to UNSUPPORTED (#402)")
        _git(self.work, "push", "origin", self.today)

        gh = _RealGitFakeGH(self.work)
        ok = phase2._merge_main_into_today_branch(
            gh, str(self.work), self.today, rel_sha, m1, verify_commit_trusted_fn=lambda _sha: True,
        )
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        new_rel = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "merge-base", m1, new_rel), m1)
        self.assertEqual(_git(self.work, "show", f"{new_rel}:policy.md"), "UNSUPPORTED")

    def test_5_stale_merge_base_prev_synced_plus_incremental_cherry_pick_closes_dag(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("hotfix_old.txt", "hf-old\n", "fix: old main hotfix")
        _git(self.work, "checkout", self.today)
        self._commit("hotfix_old.txt", "hf-old\n", f"chore(release-train): sync main ({m1[:12]})\n\nSynced-Main-SHA: {m1}")
        c_new = self._commit("feat.txt", "feat-v1\n", "feat: new feature (#501)")
        rel_sha = self._commit("feat.txt", "feat-v2\n", "feat: evolve feature (#502)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c_new)
        m2 = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        ok = phase2._merge_main_into_today_branch(
            gh, str(self.work), self.today, rel_sha, m2, verify_commit_trusted_fn=lambda _sha: True,
        )
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        new_rel = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "merge-base", m2, new_rel), m2)
        self.assertEqual(_git(self.work, "show", f"{new_rel}:feat.txt"), "feat-v2")
        self.assertEqual(_git(self.work, "show", f"{new_rel}:hotfix_old.txt"), "hf-old")

    def test_6_unsynced_main_hotfix_fail_closed_boundaries_and_spoofed_trailer(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("old.txt", "old\n", "fix: m1")
        m2 = self._commit("new_hotfix.txt", "critical-fix\n", "fix: unsynced hotfix m2")
        _git(self.work, "checkout", self.today)
        rel_sha = self._commit("old.txt", "old\n", f"chore(release-train): sync main\n\nSynced-Main-SHA: {m1}")
        plan_stale = p2mb.plan_safe_main_to_today_merge(
            str(self.work), live_today_sha=rel_sha, target_sha=m2, verify_commit_trusted_fn=lambda _sha: True,
        )
        self.assertEqual(plan_stale.mode, "defer_to_main_sync")
        self.assertEqual(plan_stale.reason, "stale_merge_base_with_unsynced_main_commits")

        rel_spoof = self._commit("rel_only.txt", "r\n", f"chore: spoof\n\nSynced-Main-SHA: {m2}")
        plan_spoof = p2mb.plan_safe_main_to_today_merge(
            str(self.work), live_today_sha=rel_spoof, target_sha=m2,
            verify_commit_trusted_fn=lambda _sha: False, allow_clean_hotfix_merge=False,
        )
        self.assertEqual(plan_spoof.mode, "defer_to_main_sync")

        _git(self.work, "checkout", self.base_sha)
        _git(self.work, "checkout", "-B", "main")
        m_conf = self._commit("base.txt", "main-hotfix-edit\n", "fix: hotfix conflict")
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        r_conf = self._commit("base.txt", "release-edit\n", "feat: release conflict")
        plan_conf = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=r_conf, target_sha=m_conf)
        self.assertEqual(plan_conf.mode, "defer_to_main_sync")
        self.assertEqual(plan_conf.reason, "merge_conflict_deferred_to_main_sync")

        _git(self.work, "checkout", "-B", "main", self.base_sha)
        m_clean = self._commit("hotfix_clean.txt", "hf\n", "fix: clean hotfix")
        _git(self.work, "push", "--force", "origin", "main")
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        r_clean = self._commit("rel_clean.txt", "rc\n", "feat: clean release")
        _git(self.work, "push", "--force", "origin", self.today)
        gh = _RealGitFakeGH(self.work)
        self.assertTrue(phase2._merge_main_into_today_branch(gh, str(self.work), self.today, r_clean, m_clean))
        _git(self.work, "fetch", "origin", self.today)
        merged = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "show", f"{merged}:hotfix_clean.txt"), "hf")
        self.assertEqual(_git(self.work, "show", f"{merged}:rel_clean.txt"), "rc")

    def test_7_restore_locked_contract_for_daytime_vs_carryover_and_helper_verification(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("m.txt", "m\n", "fix: m1")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", self.today)
        self._commit("m.txt", "m\n", f"chore(release-train): sync main\n\nSynced-Main-SHA: {m1}")
        _git(self.work, "push", "origin", self.today)

        gh_day = _RealGitFakeGH(self.work)
        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True):
            ok_day = phase2.converge_diverged_today_branch(
                gh_day, str(self.work), self.today, m1, now=datetime(2026, 12, 29, 14, 0, tzinfo=CST), zero_diff_only=True,
            )
        self.assertTrue(ok_day)
        self.assertEqual(gh_day.unlock_calls, [(self.today, False, True, False)])

        old_branch = "release/2026-12-28"
        _git(self.work, "checkout", "-b", old_branch, self.base_sha)
        self._commit("m.txt", "m\n", f"chore(release-train): sync main\n\nSynced-Main-SHA: {m1}")
        _git(self.work, "push", "-u", "origin", old_branch)
        gh_old = _RealGitFakeGH(self.work)
        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True):
            ok_old = phase2.converge_diverged_today_branch(
                gh_old, str(self.work), old_branch, m1, now=datetime(2026, 12, 29, 14, 0, tzinfo=CST), zero_diff_only=True,
            )
        self.assertTrue(ok_old)
        self.assertEqual(gh_old.unlock_calls, [(old_branch, False, True, True)])

        updates: List[dict[str, Any]] = []
        gh_helpers.relock_after_brief_unlock(
            lambda b, **kw: updates.append({"branch": b, **kw}),
            lambda _b: {},
            self.today,
            allow_force_push=False,
            allow_merge_commit=True,
            sleep_fn=lambda _s: None,
            restore_locked=False,
        )
        self.assertEqual(updates, [{"branch": self.today, "allow_force": None, "locked": False, "allow_merge_commit": False}])
        restored_ok, _ = gh_helpers.verify_brief_unlock_restored(
            lambda _b: {
                "lock_branch": {"enabled": False},
                "allow_force_pushes": {"enabled": False},
                "required_linear_history": {"enabled": True},
                "enforce_admins": {"enabled": True},
            },
            self.today,
            allow_force_push=False,
            allow_merge_commit=True,
            restore_locked=False,
        )
        self.assertTrue(restored_ok)

    def test_8_concurrent_non_ff_push_bounded_retry_and_env_bounds_fail_closed(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("a.txt", "a1\n", "feat: a1 (#801)")
        rel1 = self._commit("a.txt", "a2\n", "feat: a2 (#802)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        concurrent_work = self.root / "concurrent_work"
        _git(self.root, "clone", str(self.bare), str(concurrent_work))
        _git(concurrent_work, "config", "user.name", "Other PR")
        _git(concurrent_work, "config", "user.email", "other@example.com")
        _git(concurrent_work, "checkout", self.today)

        def land_concurrent_pr() -> None:
            (concurrent_work / "other.txt").write_text("other-pr\n", encoding="utf-8")
            _git(concurrent_work, "add", "other.txt")
            _git(concurrent_work, "commit", "-m", "feat: concurrent PR (#803)")
            _git(concurrent_work, "push", "origin", self.today)

        gh = _RealGitFakeGH(self.work, fail_first_push_non_ff=True)
        gh.on_first_non_ff = land_concurrent_pr
        ok = phase2._merge_main_into_today_branch(gh, str(self.work), self.today, rel1, main_sha)
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        final_rel = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertEqual(_git(self.work, "merge-base", main_sha, final_rel), main_sha)
        self.assertEqual(_git(self.work, "show", f"{final_rel}:other.txt"), "other-pr")

        for env_bad in (
            {p2mb.PHASE2_MERGE_GIT_TIMEOUT_ENV: "0"},
            {p2mb.PHASE2_MERGE_GIT_TIMEOUT_ENV: "9999"},
            {p2mb.PHASE2_MERGE_GIT_TIMEOUT_ENV: "abc"},
        ):
            with self.assertRaises(ValueError):
                p2mb.resolve_phase2_merge_git_timeout(env_bad)
        for env_bad in (
            {p2mb.PHASE2_MERGE_MAX_RETRIES_ENV: "0"},
            {p2mb.PHASE2_MERGE_MAX_RETRIES_ENV: "99"},
        ):
            with self.assertRaises(ValueError):
                p2mb.resolve_phase2_merge_max_retries(env_bad)
        for env_bad in (
            {p2mb.PHASE2_MERGE_SCAN_LIMIT_ENV: "0"},
            {p2mb.PHASE2_MERGE_SCAN_LIMIT_ENV: "9999"},
        ):
            with self.assertRaises(ValueError):
                p2mb.resolve_phase2_merge_scan_limit(env_bad)

    def test_9_zero_diff_only_pre_phase0_skips_unsynced_hotfix_but_bridges_trusted_sync(self) -> None:
        _git(self.work, "checkout", "main")
        m_hf = self._commit("hf.txt", "hotfix\n", "fix: real hotfix")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", self.today)
        rel_before = self._commit("r.txt", "r\n", "feat: r")
        _git(self.work, "push", "origin", self.today)

        gh = _RealGitFakeGH(self.work)
        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True):
            self.assertFalse(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, m_hf, zero_diff_only=True))
            self.assertEqual(gh.unlock_calls, [])

            rel_synced = self._commit("hf.txt", "hotfix\n", f"chore(release-train): sync main\n\nSynced-Main-SHA: {m_hf}")
            _git(self.work, "push", "origin", self.today)
            self.assertTrue(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, m_hf, zero_diff_only=True))
            _git(self.work, "fetch", "origin", self.today)
            bridged = _git(self.work, "rev-parse", f"origin/{self.today}")
            self.assertEqual(_git(self.work, "rev-list", "--parents", "-n", "1", bridged).split(), [bridged, rel_synced, m_hf])
            self.assertEqual(_git(self.work, "merge-base", m_hf, bridged), m_hf)
            self.assertNotEqual(bridged, rel_before)


    def test_10_carryover_branch_uses_wall_clock_restore_locked(self) -> None:
        import ast
        rt_tree = ast.parse((REPO_ROOT / "scripts" / "ci" / "release_train.py").read_text(encoding="utf-8"))
        conv_calls = [
            node for node in ast.walk(rt_tree)
            if isinstance(node, ast.Call)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == "converge_diverged_today_branch")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "converge_diverged_today_branch")
            )
        ]
        self.assertGreaterEqual(len(conv_calls), 2)
        for call in conv_calls:
            self.assertNotIn("now", [kw.arg for kw in call.keywords])

        historical_branch = "release/2025-01-01"
        _git(self.work, "checkout", "main")
        _git(self.work, "checkout", "-b", historical_branch)
        c1 = self._commit("hist.txt", "v1\n", "feat: hist-v1 (#1001)")
        self._commit("hist.txt", "v2\n", "feat: hist-v2 (#1002)")
        _git(self.work, "push", "-u", "origin", historical_branch)
        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        ok = phase2.converge_diverged_today_branch(gh, str(self.work), historical_branch, main_sha, zero_diff_only=True)
        self.assertTrue(ok)
        self.assertEqual(len(gh.unlock_calls), 1)
        self.assertEqual(gh.unlock_calls[0], (historical_branch, False, True, True))

    def test_11_trusted_marker_exception_fails_closed_and_respects_scan_limit(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("m1.txt", "1\n", "fix: m1")
        m2 = self._commit("m2.txt", "2\n", "fix: m2")
        m3 = self._commit("m3.txt", "3\n", "fix: m3")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", self.today)
        self._commit("s1.txt", "1\n", f"chore(release-train): sync\n\nSynced-Main-SHA: {m1}")
        self._commit("s2.txt", "2\n", f"chore(release-train): sync\n\nSynced-Main-SHA: {m2}")
        rel_head = self._commit("s3.txt", "3\n", f"chore(release-train): sync\n\nSynced-Main-SHA: {m3}")

        mb = _git(self.work, "merge-base", rel_head, m3)

        def _raising_verifier(_sha: str) -> bool:
            raise subprocess.TimeoutExpired(cmd=["gh"], timeout=5)

        self.assertIsNone(
            p2mb.find_latest_trusted_synced_main_marker(
                str(self.work),
                release_sha=rel_head,
                main_sha=m3,
                true_merge_base=mb,
                verify_commit_trusted_fn=_raising_verifier,
                env={p2mb.PHASE2_MERGE_SCAN_LIMIT_ENV: "5"},
            )
        )

        calls: list[str] = []

        def _counting_verifier(sha: str) -> bool:
            calls.append(sha)
            return False

        self.assertIsNone(
            p2mb.find_latest_trusted_synced_main_marker(
                str(self.work),
                release_sha=rel_head,
                main_sha=m3,
                true_merge_base=mb,
                verify_commit_trusted_fn=_counting_verifier,
                env={p2mb.PHASE2_MERGE_SCAN_LIMIT_ENV: "2"},
            )
        )
        self.assertEqual(len(calls), 2)

    def test_12_combine_commit_rejects_untouched_footer_path_match(self) -> None:
        _git(self.work, "checkout", self.today)
        _git(self.work, "checkout", "main")
        base_foo = self._commit("foo.txt", "base\n", "chore: base foo")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", self.today)
        _git(self.work, "merge", "--ff-only", base_foo)
        s1 = self._commit("bar.txt", "bar\n", "feat: touch bar only (#1201)")
        s2 = self._commit("foo.txt", "rel-v2\n", "feat: update foo (#1202)")
        rel_head = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        # s1 never touched foo.txt (it only inherited "base" from base_foo).
        # Make an intermediate commit on main modifying foo.txt="other", then a combine commit
        # touching bar.txt and reverting foo.txt back to "base" (matching untouched s1:foo.txt).
        (self.work / "foo.txt").write_text("other\n", encoding="utf-8")
        _git(self.work, "add", "foo.txt")
        _git(self.work, "commit", "-m", f"feat: intermediate\n\n(cherry picked from commit {s2})")
        (self.work / "bar.txt").write_text("bar\n", encoding="utf-8")
        (self.work / "foo.txt").write_text("base\n", encoding="utf-8")
        _git(self.work, "add", "foo.txt", "bar.txt")
        _git(
            self.work,
            "commit",
            "-m",
            f"feat(combine): forged combine\n\n(cherry picked from commit {s1})\n(cherry picked from commit {s2})",
        )
        main_head = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        covered = p2mb._is_combine_commit_covered_by_release(
            str(self.work), main_head, [s1, s2], release_sha=rel_head, timeout=30
        )
        self.assertFalse(covered)

    def test_13_env_validation_propagates_and_git_identity_rejects_control_chars(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("e.txt", "e1\n", "feat: e1 (#1301)")
        self._commit("e.txt", "e2\n", "feat: e2 (#1302)")
        _git(self.work, "push", "origin", self.today)
        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        with mock.patch.dict(os.environ, {p2mb.PHASE2_MERGE_MAX_RETRIES_ENV: "0"}):
            with self.assertRaises(ValueError):
                phase2.converge_diverged_today_branch(gh, str(self.work), self.today, main_sha)

        for bad_env in (
            {p2mb.PHASE2_MERGE_GIT_NAME_ENV: "bot\nAuthor: spoof"},
            {p2mb.PHASE2_MERGE_GIT_NAME_ENV: "bot\rspoof"},
            {p2mb.PHASE2_MERGE_GIT_EMAIL_ENV: "bot@example.com\x00"},
            {p2mb.PHASE2_MERGE_GIT_EMAIL_ENV: "bot@example.com\n"},
        ):
            with self.assertRaises(ValueError):
                p2mb.resolve_phase2_merge_git_identity(bad_env)

    def test_14_phase0_admits_zero_diff_dag_bridge_on_deleted_and_reverted_topologies_and_rejects_evil_ours(self) -> None:
        import scripts.ci.release_train_integration as rti

        # Scenario A: deleted promoted file on release, cherry-picked on main
        _git(self.work, "checkout", self.today)
        c1 = self._commit("wave1.md", "wave1\n", "docs: add wave1 (#1401)")
        (self.work / "wave1.md").unlink()
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "docs: remove wave1 (#1402)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        self.assertTrue(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, main_sha, zero_diff_only=True))
        _git(self.work, "fetch", "origin", self.today)
        m_a = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertTrue(rti._is_clean_main_convergence_merge(m_a, repo_dir=str(self.work), main_sha=main_sha))
        res_a = rti.audit_integrated_commits(
            [{"sha": m_a, "subject": f"chore(release-train): merge main ({main_sha[:12]}) into {self.today}"}],
            fetch_pr_meta=lambda _n: None,
            verify_evidence=lambda _m: (True, ""),
            repo_dir=str(self.work),
            main_sha=main_sha,
            integration_branch=self.today,
        )
        self.assertEqual(res_a[1], [])

        # Scenario B: stale Synced-Main-SHA + subsequent revert to exact merge-base content on release
        _git(self.work, "checkout", "main")
        base_orig = (self.work / "base.txt").read_text(encoding="utf-8")
        m_hf = self._commit("base.txt", "hotfix-v1\n", "fix: hotfix base")
        _git(self.work, "push", "origin", "main")

        _git(self.work, "checkout", self.today)
        _git(self.work, "merge", "--ff-only", f"origin/{self.today}")
        self._commit("base.txt", "hotfix-v1\n", f"chore(release-train): sync main\n\nSynced-Main-SHA: {m_hf}")
        self._commit("base.txt", base_orig, "revert: restore base (#1403)")
        _git(self.work, "push", "origin", self.today)

        with mock.patch.object(msync, "_default_verify_commit_trusted", return_value=True):
            self.assertTrue(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, m_hf, zero_diff_only=True))
        _git(self.work, "fetch", "origin", self.today)
        m_b = _git(self.work, "rev-parse", f"origin/{self.today}")
        self.assertTrue(
            rti._is_clean_main_convergence_merge(
                m_b, repo_dir=str(self.work), main_sha=m_hf, verify_commit_trusted_fn=lambda _s: True
            )
        )
        res_b = rti.audit_integrated_commits(
            [{"sha": m_b, "subject": f"chore(release-train): merge main ({m_hf[:12]}) into {self.today}"}],
            fetch_pr_meta=lambda _n: None,
            verify_evidence=lambda _m: (True, ""),
            repo_dir=str(self.work),
            main_sha=m_hf,
            integration_branch=self.today,
            verify_commit_trusted_fn=lambda _s: True,
        )
        self.assertEqual(res_b[1], [])
        self.assertFalse(rti._is_clean_main_convergence_merge(m_b, repo_dir=str(self.work), main_sha=m_hf, verify_commit_trusted_fn=None))
        self.assertFalse(
            rti._is_clean_main_convergence_merge(
                m_b, repo_dir=str(self.work), main_sha=m_hf, verify_commit_trusted_fn=lambda _s: False
            )
        )

        # Negative security check: evil -s ours dropping a real unsynced main hotfix MUST fail closed
        _git(self.work, "checkout", "main")
        m_unsynced = self._commit("sec.txt", "security-fix\n", "fix: unsynced security hotfix")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", self.today)
        _git(self.work, "merge", "--ff-only", f"origin/{self.today}")
        rel_cur = _git(self.work, "rev-parse", "HEAD")
        rel_tree = _git(self.work, "rev-parse", f"{rel_cur}^{{tree}}")
        evil_ours = _git(self.work, "commit-tree", rel_tree, "-p", rel_cur, "-p", m_unsynced, "-m", "evil ours")
        self.assertFalse(
            rti._is_clean_main_convergence_merge(
                evil_ours, repo_dir=str(self.work), main_sha=m_unsynced, verify_commit_trusted_fn=lambda _s: True
            )
        )

    def test_15_mixed_fresh_base_merge_tree_rejects_resurrected_release_file(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("wave2.md", "wave2\n", "docs: add wave2 (#1501)")
        (self.work / "wave2.md").unlink()
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "docs: remove wave2 (#1502)")
        rel_head = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        m_head = self._commit("disjoint_hf.txt", "hotfix\n", "fix: disjoint hotfix")

        plan = p2mb.plan_safe_main_to_today_merge(
            str(self.work),
            live_today_sha=rel_head,
            target_sha=m_head,
            verify_commit_trusted_fn=lambda _s: True,
            allow_clean_hotfix_merge=True,
        )
        self.assertEqual(plan.mode, "defer_to_main_sync")
        self.assertEqual(plan.reason, "mixed_release_path_mutated_by_merge_tree")

    def test_16_find_latest_trusted_synced_main_marker_edge_cases(self) -> None:
        _git(self.work, "checkout", "main")
        m1 = self._commit("x1.txt", "1\n", "fix: x1")
        m2 = self._commit("x2.txt", "2\n", "fix: x2")
        m3 = self._commit("x3.txt", "3\n", "fix: x3")

        _git(self.work, "checkout", self.today)
        trusted_c = self._commit("r1.txt", "1\n", f"chore(release-train): sync\n\nSynced-Main-SHA: {m1}")
        untrusted_c = self._commit("r2.txt", "2\n", f"chore(release-train): spoof\n\nSynced-Main-SHA: {m2}")
        mb = _git(self.work, "merge-base", untrusted_c, m3)

        # (a) verify_commit_trusted_fn=None fails closed
        self.assertIsNone(
            p2mb.find_latest_trusted_synced_main_marker(
                str(self.work), release_sha=untrusted_c, main_sha=m3, true_merge_base=mb, verify_commit_trusted_fn=None
            )
        )
        # (c) untrusted commit above earlier trusted commit skips untrusted and returns earlier trusted marker
        self.assertEqual(
            p2mb.find_latest_trusted_synced_main_marker(
                str(self.work),
                release_sha=untrusted_c,
                main_sha=m3,
                true_merge_base=mb,
                verify_commit_trusted_fn=lambda sha: sha == trusted_c,
            ),
            m1,
        )
        # (b) multi-trailer (2 distinct Synced-Main-SHA values on a trusted commit) returns None
        multi_c = self._commit(
            "r3.txt", "3\n", f"chore(release-train): multi\n\nSynced-Main-SHA: {m1}\nSynced-Main-SHA: {m2}"
        )
        self.assertIsNone(
            p2mb.find_latest_trusted_synced_main_marker(
                str(self.work),
                release_sha=multi_c,
                main_sha=m3,
                true_merge_base=mb,
                verify_commit_trusted_fn=lambda sha: sha == multi_c,
            )
        )

    def test_17_two_footer_context_drift_staging_combine_and_unproven_zero_resurrection(self) -> None:
        import scripts.ci._release_train_git_probes as probes

        # (a) 2-footer staged cherry-pick with context drift (same --unified=0 diff, different 3-line context)
        _git(self.work, "checkout", "main")
        self._commit("ctx.txt", "a\nb\nc\nd\ne\nf\ng\n", "chore: seed ctx")
        _git(self.work, "push", "origin", "main")
        _git(self.work, "checkout", self.today)
        _git(self.work, "merge", "--ff-only", "main")
        self._commit("ctx.txt", "a\nb\nC_REL_CTX\nd\ne\nf\ng\n", "feat: rel context drift (#1701)")
        r_target = self._commit("ctx.txt", "a\nb\nC_REL_CTX\nd\ne\nF_TARGET\ng\n", "feat: target edit (#1702)")
        rel_head = self._commit("ctx.txt", "a\nb\nC_REL_CTX\nd\ne\nF_TARGET_V2\ng\n", "feat: evolve target (#1703)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        missing_staging = "a" * 40
        (self.work / "ctx.txt").write_text("a\nb\nc\nd\ne\nF_TARGET\ng\n", encoding="utf-8")
        _git(self.work, "add", "ctx.txt")
        _git(
            self.work, "commit", "-m",
            f"feat: target edit (#1702)\n\n(cherry picked from commit {missing_staging})\n(cherry picked from commit {r_target})\n",
        )
        m_two_footer = _git(self.work, "rev-parse", "HEAD")
        plan_2f = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_head, target_sha=m_two_footer)
        self.assertEqual(plan_2f.mode, "zero_diff_dag_bridge")
        self.assertEqual(plan_2f.reason, "proven_release_originated_delta")

        # (b) Valid feat(combine): with 1 missing transient staging footer + 2 real B..R footers
        _git(self.work, "checkout", self.today)
        cb1 = self._commit("cb.txt", "part1\n", "feat: cb1 (#1704)")
        cb2 = self._commit("cb.txt", "part1\npart2\n", "feat: cb2 (#1705)")
        rel_cb = self._commit("cb.txt", "part1\npart2\npart3\n", "feat: cb3 (#1706)")
        _git(self.work, "checkout", "main")
        (self.work / "cb.txt").write_text("part1\npart2\n", encoding="utf-8")
        _git(self.work, "add", "cb.txt")
        _git(
            self.work, "commit", "-m",
            f"feat(combine): combine net diff (#1704, #1705)\n\n"
            f"(cherry picked from commit {'b' * 40})\n"
            f"(cherry picked from commit {cb1})\n"
            f"(cherry picked from commit {cb2})\n",
        )
        m_cb = _git(self.work, "rev-parse", "HEAD")
        plan_cb = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_cb, target_sha=m_cb)
        self.assertEqual(plan_cb.mode, "zero_diff_dag_bridge")
        self.assertEqual(plan_cb.reason, "proven_release_originated_delta")

        # (c) Staging-only attestation (rel_footers == []) touching deleted wave1.md -> MUST NOT call merge-tree
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        w1 = self._commit("wave1.md", "ephemeral\n", "docs: add wave1 (#1707)")
        (self.work / "wave1.md").unlink()
        _git(self.work, "rm", "wave1.md")
        _git(self.work, "commit", "-m", "docs: remove wave1 (#1708)")
        rel_del = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "checkout", "-B", "main", self.base_sha)
        (self.work / "wave1.md").write_text("ephemeral\n", encoding="utf-8")
        _git(self.work, "add", "wave1.md")
        _git(self.work, "commit", "-m", f"docs(attestation): staging only\n\n(cherry picked from commit {'c' * 40})\n")
        m_staging_only = _git(self.work, "rev-parse", "HEAD")

        seen_cmds: list[list[str]] = []
        real_run = p2mb.run_replay_git

        def _spy_git(cwd, args, **kw):
            seen_cmds.append(list(args))
            return real_run(cwd, args, **kw)

        with mock.patch.object(p2mb, "run_replay_git", side_effect=_spy_git):
            plan_so = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_del, target_sha=m_staging_only)
        self.assertEqual(plan_so.mode, "defer_to_main_sync")
        self.assertEqual(plan_so.reason, "unproven_cherry_pick_deferred_to_main_sync")
        self.assertFalse(any(a and a[0] == "merge-tree" for a in seen_cmds))

        # (d) Conflict-rewritten cherry-pick (has rel_footer w1 but altered content) -> Fail-Closed, zero merge-tree
        _git(self.work, "reset", "--hard", self.base_sha)
        (self.work / "wave1.md").write_text("ephemeral-rewritten\n", encoding="utf-8")
        _git(self.work, "add", "wave1.md")
        _git(self.work, "commit", "-m", f"docs: rewritten\n\n(cherry picked from commit {w1})\n")
        m_rewritten = _git(self.work, "rev-parse", "HEAD")
        seen_cmds.clear()
        with mock.patch.object(p2mb, "run_replay_git", side_effect=_spy_git):
            plan_rw = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_del, target_sha=m_rewritten)
        self.assertEqual(plan_rw.mode, "defer_to_main_sync")
        self.assertEqual(plan_rw.reason, "unproven_cherry_pick_deferred_to_main_sync")
        self.assertFalse(any(a and a[0] == "merge-tree" for a in seen_cmds))

        # (e) Stripped-subject combine & stripped-footer combine both classify as UNPROVEN_CHERRY_PICK
        _git(self.work, "reset", "--hard", self.base_sha)
        (self.work / "stripped.txt").write_text("x\n", encoding="utf-8")
        _git(self.work, "add", "stripped.txt")
        _git(self.work, "commit", "-m", "feat(combine): no footers at all")
        m_no_footers = _git(self.work, "rev-parse", "HEAD")
        self.assertEqual(
            probes.classify_main_commit_origin(str(self.work), m_no_footers, release_sha=rel_del, true_merge_base=self.base_sha),
            probes.ORIGIN_UNPROVEN_CHERRY_PICK,
        )

    def test_18_counterexamples_mixed_revert_rename_smudge_crisscross_and_main_merge(self) -> None:
        import scripts.ci._release_train_git_probes as probes

        # Counterexample A: Mixed Class 1 + Class 3 emergency Revert on same path MUST NOT be silently dropped
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        r1 = self._commit("feat.py", "v1\n", "feat: add feat (#1801)")
        rel_a = self._commit("feat.py", "v2\n", "feat: evolve feat (#1802)")
        _git(self.work, "checkout", "-B", "main", self.base_sha)
        _git(self.work, "cherry-pick", "-x", r1)
        m1 = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "revert", "--no-edit", m1)
        m_rev = _git(self.work, "rev-parse", "HEAD")
        # Confirm naive merge-tree would exit 0 and silently keep v2 (dropping the emergency revert!)
        mt = subprocess.run(["git", "merge-tree", "--write-tree", rel_a, m_rev], cwd=str(self.work), capture_output=True, text=True)
        self.assertEqual(mt.returncode, 0)
        plan_a = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_a, target_sha=m_rev)
        self.assertEqual(plan_a.mode, "defer_to_main_sync")
        self.assertEqual(plan_a.reason, "mixed_release_and_direct_main_path_overlap")

        # Counterexample B: R renames old.md -> new.md after reverting r1; mixed merge-tree smudges new.md outside P3
        _git(self.work, "checkout", "-B", "main", self.base_sha)
        body_lines = "\n".join(f"stable-line-{i}" for i in range(20)) + "\n"
        seed = self._commit("old.md", "header-v0\n" + body_lines, "chore: seed old.md")
        _git(self.work, "checkout", "-B", self.today, seed)
        r_ed = self._commit("old.md", "header-v1\n" + body_lines, "docs: edit old.md (#1803)")
        self._commit("old.md", "header-v0\n" + body_lines, "revert: restore header (#1804)")
        _git(self.work, "mv", "old.md", "new.md")
        _git(self.work, "commit", "-m", "docs: rename old.md to new.md (#1805)")
        rel_b = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "checkout", "-B", "main", seed)
        _git(self.work, "cherry-pick", "-x", r_ed)
        m_b = self._commit("hotfix_only.txt", "hf\n", "fix: disjoint hotfix")
        mt_b = subprocess.run(["git", "merge-tree", "--write-tree", rel_b, m_b], cwd=str(self.work), capture_output=True, text=True)
        self.assertEqual(mt_b.returncode, 0)
        self.assertIn("header-v1", _git(self.work, "show", f"{mt_b.stdout.splitlines()[0].strip()}:new.md"))
        plan_b = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_b, target_sha=m_b)
        self.assertEqual(plan_b.mode, "defer_to_main_sync")
        self.assertEqual(plan_b.reason, "mixed_release_path_mutated_by_merge_tree")

        # Counterexample C1: Criss-cross multiple merge-bases -> multiple_merge_bases Fail-Closed
        _git(self.work, "checkout", "-B", "cc-a", self.base_sha)
        a1 = self._commit("cc_a.txt", "a1\n", "a1")
        _git(self.work, "checkout", "-B", "cc-b", self.base_sha)
        b1 = self._commit("cc_b.txt", "b1\n", "b1")
        _git(self.work, "checkout", "cc-a")
        _git(self.work, "merge", "--no-ff", b1, "-m", "merge b1 into a")
        a2 = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "checkout", "cc-b")
        _git(self.work, "merge", "--no-ff", a1, "-m", "merge a1 into b")
        b2 = _git(self.work, "rev-parse", "HEAD")
        self.assertEqual(len(_git(self.work, "merge-base", "--all", a2, b2).splitlines()), 2)
        plan_cc = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=a2, target_sha=b2)
        self.assertEqual(plan_cc.mode, "defer_to_main_sync")
        self.assertEqual(plan_cc.reason, "multiple_merge_bases")

        # Counterexample C2: 2-parent merge commit on main -> Class 2 UNPROVEN_CHERRY_PICK
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        rel_c2 = self._commit("rel_c2.txt", "r\n", "feat: rel (#1806)")
        _git(self.work, "checkout", "-B", "side-feat", self.base_sha)
        side = self._commit("side.txt", "s\n", "feat: side")
        _git(self.work, "checkout", "-B", "main", self.base_sha)
        self._commit("main_c2.txt", "m\n", "chore: main")
        _git(self.work, "merge", "--no-ff", side, "-m", "merge side into main")
        m_merge = _git(self.work, "rev-parse", "HEAD")
        self.assertEqual(
            probes.classify_main_commit_origin(str(self.work), m_merge, release_sha=rel_c2, true_merge_base=self.base_sha),
            probes.ORIGIN_UNPROVEN_CHERRY_PICK,
        )
        plan_c2 = p2mb.plan_safe_main_to_today_merge(str(self.work), live_today_sha=rel_c2, target_sha=m_merge)
        self.assertEqual(plan_c2.mode, "defer_to_main_sync")
        self.assertEqual(plan_c2.reason, "unproven_cherry_pick_deferred_to_main_sync")

    def test_19_p1_1_two_parent_merge_commit_has_no_synced_trailer_uses_noreply_and_marker_skips_merges(self) -> None:
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        c1 = self._commit("p11.txt", "v1\n", "feat: v1 (#1901)")
        rel_sha = self._commit("p11.txt", "v2\n", "feat: v2 (#1902)")
        _git(self.work, "push", "--force", "origin", self.today)

        _git(self.work, "checkout", "-B", "main", self.base_sha)
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "--force", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        self.assertTrue(phase2._merge_main_into_today_branch(gh, str(self.work), self.today, rel_sha, main_sha))
        _git(self.work, "fetch", "origin", self.today)
        mk = _git(self.work, "rev-parse", f"origin/{self.today}")
        body = _git(self.work, "show", "-s", "--format=%B", mk)
        self.assertNotIn("Synced-Main-SHA", body)
        ident = _git(self.work, "show", "-s", "--format=%an|%ae|%cn|%ce", mk)
        self.assertEqual(
            ident,
            "oahcom|81014746+oahcom@users.noreply.github.com|oahcom|81014746+oahcom@users.noreply.github.com",
        )

        # Marker scanner uses --no-merges so a historical 2-parent merge commit with Synced-Main-SHA spends 0 REST calls
        _git(self.work, "checkout", "-B", "main", self.base_sha)
        m_hf = self._commit("hf_p11.txt", "hf\n", "fix: hotfix")
        _git(self.work, "checkout", "-B", self.today, self.base_sha)
        r_side = self._commit("r_side.txt", "rs\n", "feat: side")
        _git(self.work, "checkout", "-B", "other_side", self.base_sha)
        o_side = self._commit("o_side.txt", "os\n", "feat: other")
        _git(self.work, "checkout", self.today)
        _git(self.work, "merge", "--no-ff", o_side, "-m", f"merge with trailer\n\nSynced-Main-SHA: {m_hf}")
        rel_with_merge = _git(self.work, "rev-parse", "HEAD")
        rest_calls: list[str] = []
        found = p2mb.find_latest_trusted_synced_main_marker(
            str(self.work),
            release_sha=rel_with_merge,
            main_sha=m_hf,
            true_merge_base=self.base_sha,
            verify_commit_trusted_fn=lambda s: (rest_calls.append(s), True)[1],
        )
        self.assertIsNone(found)
        self.assertEqual(rest_calls, [])
        self.assertNotEqual(r_side, rel_with_merge)

    def test_20_p1_2_zero_diff_only_pins_caller_main_sha_and_catches_merge_base_error(self) -> None:
        _git(self.work, "checkout", self.today)
        c1 = self._commit("p12.txt", "v1\n", "feat: p12-v1 (#2001)")
        self._commit("p12.txt", "v2\n", "feat: p12-v2 (#2002)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        pinned_main = _git(self.work, "rev-parse", "HEAD")
        self._commit("later_hf.txt", "hf\n", "fix: later hotfix")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        ok = phase2.converge_diverged_today_branch(gh, str(self.work), self.today, pinned_main, zero_diff_only=True)
        self.assertTrue(ok)
        _git(self.work, "fetch", "origin", self.today)
        bridged = _git(self.work, "rev-parse", f"origin/{self.today}")
        parents = _git(self.work, "rev-list", "--parents", "-n", "1", bridged).split()
        self.assertEqual(parents[2], pinned_main)

        with mock.patch.object(phase2, "_run_phase2_git", side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=5)):
            self.assertFalse(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, pinned_main, zero_diff_only=True))

    def test_21_p1_3_brief_unlock_preserves_one_arg_get_branch_protection_compat(self) -> None:
        import json
        from scripts.ci.release_train_github import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        get_calls: list[str] = []
        put_calls: list[dict[str, Any]] = []

        def one_arg_get(branch: str) -> dict[str, Any]:
            get_calls.append(branch)
            return {
                "required_status_checks": {"strict": True, "checks": []},
                "enforce_admins": {"enabled": True},
                "required_linear_history": {"enabled": True},
                "allow_force_pushes": {"enabled": False},
                "allow_deletions": {"enabled": False},
                "block_creations": {"enabled": False},
                "required_conversation_resolution": {"enabled": False},
                "lock_branch": {"enabled": True},
                "allow_fork_syncing": {"enabled": False},
            }

        def fake_retry(args, *, input_text=None, allow_during_cleanup=False, **kwargs):
            put_calls.append({"args": list(args), "allow_during_cleanup": allow_during_cleanup, "payload": json.loads(input_text or "{}")})
            return "{}"

        with mock.patch.object(gh, "get_branch_protection", side_effect=one_arg_get), mock.patch.object(gh, "_run_with_transient_retry", side_effect=fake_retry):
            with gh.brief_unlock("release/2026-12-29", allow_merge_commit=True, restore_locked=False):
                pass
        self.assertEqual(get_calls, ["release/2026-12-29", "release/2026-12-29"])
        self.assertEqual(len(put_calls), 2)
        self.assertFalse(put_calls[0]["allow_during_cleanup"])
        self.assertTrue(put_calls[1]["allow_during_cleanup"])
        self.assertTrue(put_calls[1]["payload"]["required_linear_history"])

    def test_22_p1_4_cycle_memo_caches_clean_merge_and_isolates_u0_from_stable_patch_ids(self) -> None:
        from scripts.ci._release_train_attestation_helpers import CycleAuditMemo
        import scripts.ci._release_train_integration_helpers as ih

        _git(self.work, "checkout", self.today)
        c1 = self._commit("m22.txt", "v1\n", "feat: m22 (#2201)")
        (self.work / "m22.txt").unlink()
        _git(self.work, "add", "-A")
        _git(self.work, "commit", "-m", "feat: delete m22 (#2202)")
        _git(self.work, "push", "origin", self.today)

        _git(self.work, "checkout", "main")
        _git(self.work, "cherry-pick", "-x", c1)
        main_sha = _git(self.work, "rev-parse", "HEAD")
        _git(self.work, "push", "origin", "main")

        gh = _RealGitFakeGH(self.work)
        self.assertTrue(phase2.converge_diverged_today_branch(gh, str(self.work), self.today, main_sha, zero_diff_only=True))
        _git(self.work, "fetch", "origin", self.today)
        m_sha = _git(self.work, "rev-parse", f"origin/{self.today}")

        memo = CycleAuditMemo(enabled=True)
        sentinel = "a" * 40
        memo.put_patch_id(str(self.work), main_sha, sentinel)
        self.assertTrue(ih.is_clean_main_convergence_merge(m_sha, repo_dir=str(self.work), main_sha=main_sha, cycle_memo=memo))
        self.assertEqual(memo.get_patch_id(str(self.work), main_sha), (True, sentinel))
        self.assertTrue(memo.get_u0_patch_id(str(self.work), main_sha)[0])
        self.assertNotEqual(memo.get_u0_patch_id(str(self.work), main_sha)[1], sentinel)

        with mock.patch.object(ih, "_run_git_bytes", side_effect=AssertionError("should hit cycle_memo")):
            self.assertTrue(ih.is_clean_main_convergence_merge(m_sha, repo_dir=str(self.work), main_sha=main_sha, cycle_memo=memo))

if __name__ == "__main__":
    unittest.main()
