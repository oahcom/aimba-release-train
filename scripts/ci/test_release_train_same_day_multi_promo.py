"""Regression tests for 4-hour same-day multi-promotion on a single daily release branch."""
from __future__ import annotations

import contextlib
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci.release_train as rt  # noqa: E402
import scripts.ci.release_train_status as rts  # noqa: E402
from scripts.ci.release_train_integration import should_keep_release_branch_locked  # noqa: E402
from scripts.ci.release_train_locking import _validate_checkpoint_for_watchdog  # noqa: E402
from scripts.ci.release_train_phase2 import run_phase2_promotion  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


class _FakePhase2GH:
    def __init__(self, bare: Path) -> None:
        self.bare = bare
        self.ensured: list[tuple[str, str]] = []
        self.protections: list[tuple[str, bool]] = []
        self.created_releases: list[tuple[str, str]] = []

    def _run(self, cmd, *, cwd=None, timeout=120):
        proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _git_remote(self, args, *, cwd=None, timeout=120):
        return self._run(["git", *args], cwd=cwd, timeout=timeout)

    @contextlib.contextmanager
    def brief_unlock(self, _branch: str, *, allow_force_push: bool = False):
        _ = allow_force_push
        yield

    def ensure_branch(self, branch: str, sha: str) -> None:
        self.ensured.append((branch, sha))
        chk = subprocess.run(
            ["git", "show-ref", "--verify", f"refs/heads/{branch}"],
            cwd=self.bare,
            capture_output=True,
        )
        if chk.returncode != 0:
            _git(self.bare, "update-ref", f"refs/heads/{branch}", sha)

    def reconcile_integration_release_protection(
        self, branch: str, _required_checks, *, locked: bool = False
    ) -> None:
        self.protections.append((branch, bool(locked)))

    def create_github_release(self, tag_base: str, target_sha: str, _notes: str) -> str:
        self.created_releases.append((tag_base, target_sha))
        return tag_base


class SameDayMultiPromotionTests(unittest.TestCase):
    def test_p0_1_phase2_same_day_promotion_keeps_today_unlocked_without_next_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            work.mkdir()
            _git(root, "init", "--bare", str(bare))
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "Test")
            _git(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "base")
            main_before = _git(work, "rev-parse", "HEAD")
            _git(work, "remote", "add", "origin", str(bare))
            _git(work, "push", "origin", "main")

            today = "release/2026-12-08"
            nxt = "release/2026-12-09"
            _git(work, "checkout", "-b", today)
            (work / "feat.txt").write_text("02:00 CST batch\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "feat: 02:00 CST batch (#101)")
            target_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "origin", today)
            _git(work, "checkout", "main")

            gh = _FakePhase2GH(bare)
            retarget_calls: list[tuple[str, str]] = []
            checkpoints: list[dict] = []
            cleared: list[Path] = []
            lock_path = root / "train.lock"
            tx = {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "today_branch": today,
                "next_branch": "",
                "tag_base": "v2026.12.08",
                "main_before": main_before,
                "target_sha": target_sha,
                "completed_stages": [],
            }

            tag = run_phase2_promotion(
                gh,
                str(work),
                tx,
                lock_path,
                ("required-check",),
                lambda _lp, payload: checkpoints.append(dict(payload)),
                lambda lp: cleared.append(lp),
                lambda _gh, old, new: retarget_calls.append((old, new)),
            )

            self.assertEqual(tag, "v2026.12.08")
            self.assertEqual(retarget_calls, [])
            self.assertNotIn(nxt, [br for br, _ in gh.ensured])
            self.assertNotIn(nxt, [br for br, _ in gh.protections])
            self.assertEqual(gh.protections, [(today, True), (today, False)])
            self.assertEqual(_git(bare, "rev-parse", "refs/heads/main"), target_sha)
            self.assertEqual(_git(bare, "rev-parse", f"refs/heads/{today}"), target_sha)
            chk_next = subprocess.run(
                ["git", "show-ref", "--verify", f"refs/heads/{nxt}"],
                cwd=bare,
                capture_output=True,
            )
            self.assertNotEqual(chk_next.returncode, 0)
            self.assertEqual(cleared, [lock_path])
            self.assertEqual(
                set(checkpoints[-1]["completed_stages"]),
                {"main_pushed", "today_synced", "release_created", "today_unlocked"},
            )

    def test_p0_2_watchdog_keeps_today_unlocked_even_when_daily_tag_exists_and_locks_past(self) -> None:
        now = datetime(2026, 12, 8, 6, 0, tzinfo=rt.CST)
        today, nxt = rt.daily_release_branches(now)
        past = "release/2026-12-07"
        self.assertFalse(
            should_keep_release_branch_locked(today, today_branch=today, next_branch=nxt, promoted_today=True)
        )
        self.assertFalse(
            should_keep_release_branch_locked(nxt, today_branch=today, next_branch=nxt, promoted_today=True)
        )
        self.assertTrue(
            should_keep_release_branch_locked(past, today_branch=today, next_branch=nxt, promoted_today=True)
        )

        calls: list[tuple[str, bool]] = []
        fake = mock.Mock()
        fake.tag_exists.return_value = True
        fake.branch_exists.side_effect = lambda br: br == today
        fake.list_release_branches.return_value = [past, today]
        fake.reconcile_main_protection.return_value = None
        fake.reconcile_integration_release_protection.side_effect = (
            lambda branch, _checks, *, locked=False: calls.append((branch, bool(locked)))
        )

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            result = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)

        self.assertEqual(calls, [(today, False), (past, True)])
        self.assertEqual(result["locked_branches"], ["main", past])

    def test_p0_3_0600_noop_run_unlocks_today_branch_when_tag_already_exists(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            work.mkdir()
            _git(root, "init", "--bare", str(bare))
            _git(work, "init", "-b", "main")
            _git(work, "config", "user.name", "Test")
            _git(work, "config", "user.email", "test@example.invalid")
            (work / "base.txt").write_text("base\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "base")
            _git(work, "remote", "add", "origin", str(bare))
            _git(work, "push", "origin", "main")
            _git(work, "branch", today)
            _git(work, "push", "origin", today)

            db = root / "session.sqlite3"
            db.touch()
            protection_calls: list[tuple[str, bool]] = []
            real_run = rt.GitHubCLI._run

            def local_remote_run(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
                rewritten = [str(bare) if str(arg).startswith("https://github.com/") else arg for arg in args]
                return real_run(self_gh, rewritten, input_text=input_text, cwd=cwd, env=env, timeout=timeout)

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "_may_unlock_unpromoted_release", return_value=True),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={}),
                mock.patch.object(rt.GitHubCLI, "_run", new=local_remote_run),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(
                    rt.GitHubCLI,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _c, *, locked=False: protection_calls.append((br, bool(locked))),
                ),
                mock.patch.object(rt.GitHubCLI, "ensure_branch", return_value=None) as ensure_mock,
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                    release_date=date(2026, 12, 8),
                )

            self.assertFalse(result["promoted"])
            self.assertEqual(protection_calls, [(today, True), (today, False)])
            ensure_mock.assert_not_called()

    def test_p0_4_classify_and_preflight_always_target_today_branch_same_day(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        open_after_promo = rts.classify_train_state(
            today_branch=today,
            next_branch=nxt,
            promoted_today=True,
            today_branch_locked=False,
            staging_branch_active=False,
        )
        self.assertEqual(open_after_promo["train_status"], "OPEN_FOR_INTEGRATION")
        self.assertEqual(open_after_promo["active_integration_branch"], today)

        running_after_promo = rts.classify_train_state(
            today_branch=today,
            next_branch=nxt,
            promoted_today=True,
            today_branch_locked=True,
            staging_branch_active=True,
        )
        self.assertEqual(running_after_promo["train_status"], "TRAIN_RUNNING")
        self.assertIsNone(running_after_promo["active_integration_branch"])

        locked_unexpected = rts.classify_train_state(
            today_branch=today,
            next_branch=nxt,
            promoted_today=True,
            today_branch_locked=True,
            staging_branch_active=False,
        )
        self.assertEqual(locked_unexpected["train_status"], "LOCKED_UNEXPECTED")
        self.assertIsNone(locked_unexpected["active_integration_branch"])

        now = datetime(2026, 12, 8, 6, 30, tzinfo=rt.CST)

        def fake_gh_optional(path: str):
            if "/git/ref/tags/" in path:
                return {"ref": "refs/tags/v2026.12.08"}
            if "/protection" in path:
                return {"lock_branch": {"enabled": False}}
            return None

        with (
            mock.patch.object(rts, "_gh_optional", side_effect=fake_gh_optional),
            mock.patch.object(rts, "_gh_api", return_value=[]),
            mock.patch.object(rts, "read_train_status", return_value=None),
        ):
            preflight = rts.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                lock_file="/tmp/nonexistent-same-day.lock",
                now=now,
            )
        self.assertEqual(preflight["train_status"], "OPEN_FOR_INTEGRATION")
        self.assertEqual(preflight["active_integration_branch"], today)

    def test_p1_1_validate_checkpoint_allows_empty_or_decoupled_next_branch(self) -> None:
        base = {
            "repo": "oahcom/AiMemoryBrainArchitecture",
            "target_sha": "a" * 40,
            "main_before": "b" * 40,
            "today_branch": "release/2026-12-08",
            "tag_base": "v2026.12.08",
        }
        valid_variants = [
            base,
            {**base, "next_branch": None},
            {**base, "next_branch": ""},
            {**base, "next_branch": "release/2026-12-08"},
            {**base, "next_branch": "release/2026-12-09"},
        ]
        for idx, payload in enumerate(valid_variants):
            with self.subTest(valid=idx):
                self.assertEqual(
                    _validate_checkpoint_for_watchdog(payload, "oahcom/AiMemoryBrainArchitecture"),
                    "release/2026-12-08",
                )

        invalid_variants = [
            {**base, "next_branch": 123},
            {**base, "next_branch": "main"},
            {**base, "next_branch": "release/2026-12-10"},
            {**base, "next_branch": "release/2026-12-07"},
            {**base, "next_branch": "release/2026-02-30"},
        ]
        for idx, payload in enumerate(invalid_variants):
            with self.subTest(invalid=idx):
                with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                    _validate_checkpoint_for_watchdog(payload, "oahcom/AiMemoryBrainArchitecture")


if __name__ == "__main__":
    unittest.main()
