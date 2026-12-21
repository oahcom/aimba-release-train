"""Unit & negative tests for Issue #50 (PR-50A): Phase 1/Phase 2 lock decoupling."""
from __future__ import annotations

import contextlib, fcntl, os, subprocess, sys, tempfile, unittest
from datetime import date, datetime
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci.release_train as rt  # noqa: E402
from scripts.ci.release_train_locking import _load_tx_checkpoint, _tx_checkpoint_path  # noqa: E402
from scripts.ci.release_train_phase2 import TodayBranchSnapshotDriftError, run_phase2_promotion  # noqa: E402
from scripts.ci.release_train_selection import CST  # noqa: E402


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

class _StubGH:
    def __init__(self, m: str, t: str) -> None:
        self.m, self.t, self.last = m, t, "main"
        self.protections, self.unlocks, self.pushes, self.releases = [], [], [], []

    def _git_remote(self, args, **_kw):
        if args and args[0] == "fetch" and len(args) >= 3:
            self.last = str(args[2])
        elif args and args[0] == "push":
            self.pushes.append(list(args))
        return ""

    def _run(self, args, **_kw):
        return ((self.m if self.last == "main" else self.t) + "\n") if list(args[:3]) == ["git", "rev-parse", "FETCH_HEAD"] else ""

    @contextlib.contextmanager
    def brief_unlock(self, br: str, *, allow_force_push: bool = False):
        self.unlocks.append((br, allow_force_push))
        yield

    def ensure_branch(self, _b, _s):
        return False

    def reconcile_integration_release_protection(self, br, _c, *, locked=False):
        self.protections.append((br, bool(locked)))

    def create_github_release(self, tag, _s, _n):
        self.releases.append(tag)
        return tag


class Phase1LockDecoupleUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch_daily_batch_ff_profile())
        self.tmp = tempfile.TemporaryDirectory(prefix="aimba-pr50a-")
        self.root = Path(self.tmp.name)
        self.today, self.nxt = "release/2026-12-09", "release/2026-12-10"
        self.now = datetime(2026, 12, 9, 14, 0, tzinfo=CST)
        self.m, self.t, self.mv = "1" * 40, "2" * 40, "3" * 40

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _tx(self, **kw):
        return {"repo": "oahcom/AiMemoryBrainArchitecture", "today_branch": self.today, "next_branch": "", "tag_base": "v2026.12.09", "main_before": self.m, "target_sha": self.t, "release_notes": "t", "completed_stages": [], **kw}

    def _p2(self, gh, tx, lp, sub):
        rt._write_tx_checkpoint(lp, tx)
        kw = {"side_effect": sub} if isinstance(sub, list) else {"return_value": sub}
        with mock.patch("scripts.ci.release_train_phase2.subprocess.run", **kw):
            return run_phase2_promotion(gh, str(self.root), tx, lp, ("req",), rt._write_tx_checkpoint, rt._clear_tx_checkpoint, now=self.now)

    def test_phase1_no_lock_and_unlock_on_abnormal_exit(self) -> None:
        db, calls = self.root / "s.sqlite3", []
        db.touch()

        class _DT(datetime):
            @classmethod
            def now(cls, tz=None):
                return self.now.astimezone(tz) if tz is not None else self.now.replace(tzinfo=None)

        with contextlib.ExitStack() as st:
            for m in (rt, sys.modules[rt._may_unlock_unpromoted_release.__module__], sys.modules[rt.daily_release_branches.__module__]):
                st.enter_context(mock.patch.object(m, "datetime", _DT))
            for obj, attr, kw in [
                (rt, "daily_release_branches", {"return_value": (self.today, self.nxt)}),
                (rt, "daily_release_tag", {"return_value": "v2026.12.09"}),
                (rt, "make_sqlite_session_verifier", {"return_value": mock.Mock()}),
                (rt, "load_required_checks", {"return_value": ("req",)}),
                (rt.GitHubCLI, "branch_exists", {"return_value": True}),
                (rt.GitHubCLI, "tag_exists", {"return_value": False}),
                (rt.GitHubCLI, "list_ready_prs", {"side_effect": RuntimeError("p1 err")}),
                (rt.GitHubCLI, "reconcile_integration_release_protection", {"side_effect": lambda b, _c, *, locked=False: calls.append((b, bool(locked)))}),
            ]:
                st.enter_context(mock.patch.object(obj, attr, **kw))
            with self.assertRaisesRegex(RuntimeError, "p1 err"):
                rt.run_release_train("oahcom/AiMemoryBrainArchitecture", dry_run=False, lock_file=str(self.root / "t.lock"), require_review_evidence=True, session_db=str(db), release_date=date(2026, 12, 9))
        self.assertEqual(calls, [(self.today, False)])

    def test_phase2_drift_and_git_error(self) -> None:
        cp = lambda rc, err="": subprocess.CompletedProcess(args=[], returncode=rc, stdout="", stderr=err)
        for name, kw, sub in [("exp", {"expected_today_sha": self.t}, cp(1)), ("exact", {"require_exact_today_sha": True}, cp(1)), ("adv", {}, [cp(1), cp(0)])]:
            with self.subTest(case=name):
                lp, gh = self.root / f"{name}.lock", _StubGH(self.m, self.mv)
                with self.assertRaisesRegex(TodayBranchSnapshotDriftError, "re-snapshot required"):
                    self._p2(gh, self._tx(**kw), lp, sub)
                self.assertEqual((gh.pushes, gh.unlocks, gh.releases, gh.protections), ([], [], [], [(self.today, True), (self.today, False)]))
                self.assertIsNone(_load_tx_checkpoint(lp))
        lp_e, gh_e = self.root / "err.lock", _StubGH(self.m, self.mv)
        with self.assertRaisesRegex(RuntimeError, "cannot verify .* snapshot ancestry"):
            self._p2(gh_e, self._tx(), lp_e, [cp(1), cp(2, "corrupt")])
        self.assertEqual(gh_e.pushes, [])
        self.assertIsNotNone(_load_tx_checkpoint(lp_e))

    def test_phase2_historical_drift_and_clean_promote(self) -> None:
        not_anc = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="")
        past = "release/2026-12-08"
        lp_h, gh_h = self.root / "h.lock", _StubGH(self.m, self.mv)
        with self.assertRaises(TodayBranchSnapshotDriftError):
            self._p2(gh_h, self._tx(today_branch=past, expected_today_sha=self.t), lp_h, not_anc)
        self.assertEqual((gh_h.protections, _load_tx_checkpoint(lp_h)), ([(past, True)], None))

        lp_ok, gh_ok = self.root / "ok.lock", _StubGH(self.m, self.t)
        self.assertEqual(self._p2(gh_ok, self._tx(expected_today_sha=self.t), lp_ok, not_anc), "v2026.12.09")
        self.assertEqual((gh_ok.protections, gh_ok.unlocks, _load_tx_checkpoint(lp_ok)), ([(self.today, True), (self.today, False)], [("main", False)], None))
        self.assertEqual(gh_ok.pushes, [["push", "origin", f"{self.t}:refs/heads/main"]])

    def test_watchdog_phase_observability(self) -> None:
        repo, lp = "oahcom/AiMemoryBrainArchitecture", self.root / "wd.lock"
        fd = rt._open_lock_file(lp)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rt._write_lock_metadata(fd)
            with mock.patch.object(rt, "GitHubCLI") as gh_cls:
                r1 = rt.ensure_branch_locks(repo, now=self.now, lock_file=str(lp))
                rt._write_tx_checkpoint(lp, self._tx())
                r2 = rt.ensure_branch_locks(repo, now=self.now, lock_file=str(lp))
                _tx_checkpoint_path(lp).write_text("{corrupt", encoding="utf-8")
                r3 = rt.ensure_branch_locks(repo, now=self.now, lock_file=str(lp))
            self.assertEqual((r1["active_phase"], r1["has_phase2_checkpoint"]), ("phase1_review", False))
            self.assertEqual((r2["active_phase"], r2["checkpoint_branch"]), ("phase2_promotion", self.today))
            self.assertEqual(r3["active_phase"], "phase2_checkpoint_invalid")
            self.assertIn("checkpoint_error", r3)
            gh_cls.assert_not_called()
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

        for has_cp, phase, locked in [(True, "phase2_recovery_pending", True), (False, "idle", False)]:
            rt._write_tx_checkpoint(lp, self._tx()) if has_cp else rt._clear_tx_checkpoint(lp)
            fake = mock.Mock(tag_exists=mock.Mock(return_value=False), branch_exists=mock.Mock(side_effect=lambda b: b == self.today), list_release_branches=mock.Mock(return_value=[self.today]), get_branch_sha=mock.Mock(return_value=self.m), compare_branches=mock.Mock(return_value={"status": "identical", "ahead_by": 0, "behind_by": 0}))
            with mock.patch.object(rt, "GitHubCLI", return_value=fake), mock.patch.object(rt, "load_required_checks", return_value=("req",)):
                res = rt.ensure_branch_locks(repo, now=self.now, lock_file=str(lp))
            self.assertEqual((res["active_phase"], res["has_phase2_checkpoint"]), (phase, has_cp))
            fake.reconcile_integration_release_protection.assert_called_once_with(self.today, ("req",), locked=locked)


if __name__ == "__main__":
    unittest.main()
