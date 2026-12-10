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
                now=datetime(2026, 12, 8, 2, 0, tzinfo=rt.CST),
            )

            self.assertEqual(tag, "v2026.12.08")
            self.assertTrue(tx["today_unlocked"])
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
            self.assertEqual(protection_calls, [(today, False)])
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

    def test_revb_p0_1_watchdog_keeps_active_or_corrupt_checkpoint_branch_locked_without_sync(self) -> None:
        now = datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)
        today = "release/2026-12-08"
        repo = "oahcom/AiMemoryBrainArchitecture"

        class _StubGH:
            def __init__(self) -> None:
                self.protections: list[tuple[str, bool]] = []
                self.compare_calls: list[tuple[str, str]] = []

            def tag_exists(self, _tag: str) -> bool:
                return False

            def reconcile_main_protection(self, _checks, *, locked: bool = True) -> None:
                _ = locked

            def branch_exists(self, br: str) -> bool:
                return br == today

            def reconcile_integration_release_protection(self, br: str, _checks, *, locked: bool = False) -> None:
                self.protections.append((br, bool(locked)))

            def compare_branches(self, base: str, head: str) -> dict:
                self.compare_calls.append((base, head))
                return {"status": "identical", "ahead_by": 0, "behind_by": 0}

            def list_release_branches(self) -> list[str]:
                return [today]

        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {
                "repo": repo,
                "target_sha": "a" * 40,
                "main_before": "b" * 40,
                "today_branch": today,
                "tag_base": "v2026.12.08",
            })
            gh_active = _StubGH()
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=gh_active),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt, "sync_release_branch_to_main") as sync_mock,
            ):
                res = rt.ensure_branch_locks(repo, now=now, lock_file=str(lock_path), sync_active_branches=True)
            self.assertEqual(gh_active.protections, [(today, True)])
            self.assertIn(today, res["locked_branches"])
            sync_mock.assert_not_called()

            rt._write_tx_checkpoint(lock_path, {"repo": repo, "target_sha": "corrupt"})
            gh_corrupt = _StubGH()
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=gh_corrupt),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt, "sync_release_branch_to_main") as sync_mock2,
            ):
                with self.assertRaisesRegex(RuntimeError, "Invalid Phase 2 checkpoint"):
                    rt.ensure_branch_locks(repo, now=now, lock_file=str(lock_path), sync_active_branches=True)
            self.assertEqual(gh_corrupt.protections, [(today, True)])
            sync_mock2.assert_not_called()

    def test_revb_p0_2_phase2_keeps_today_locked_after_midnight_or_historical_catchup(self) -> None:
        cases = [
            ("after_midnight", "release/2026-12-08", "v2026.12.08", datetime(2026, 12, 9, 0, 5, tzinfo=rt.CST)),
            ("historical_catchup", "release/2026-12-06", "v2026.12.06", datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)),
        ]
        for label, branch, tag_base, now_dt in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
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
                _git(work, "checkout", "-b", branch)
                (work / "feat.txt").write_text(f"{label}\n", encoding="utf-8")
                _git(work, "add", ".")
                _git(work, "commit", "-m", f"feat: {label}")
                target_sha = _git(work, "rev-parse", "HEAD")
                _git(work, "push", "origin", branch)
                _git(work, "checkout", "main")

                gh = _FakePhase2GH(bare)
                checkpoints: list[dict] = []
                tx = {
                    "repo": "oahcom/AiMemoryBrainArchitecture",
                    "today_branch": branch,
                    "tag_base": tag_base,
                    "main_before": main_before,
                    "target_sha": target_sha,
                    "completed_stages": [],
                }
                tag = run_phase2_promotion(
                    gh,
                    str(work),
                    tx,
                    root / "train.lock",
                    ("required-check",),
                    lambda _lp, payload: checkpoints.append(dict(payload)),
                    lambda _lp: None,
                    lambda _gh, _old, _new: [],
                    now=now_dt,
                )
                self.assertEqual(tag, tag_base)
                self.assertFalse(tx["today_unlocked"])
                self.assertEqual(gh.protections, [(branch, True), (branch, True)])
                self.assertNotIn("today_unlocked", checkpoints[-1]["completed_stages"])
                self.assertIn("today_locked", checkpoints[-1]["completed_stages"])

    def test_revb_p0_3_watchdog_auto_creates_today_from_prior_release_branch(self) -> None:
        now = datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        today = "release/2026-12-08"
        older = "release/2026-12-06"
        prior = "release/2026-12-07"
        main_sha = "1" * 40
        prior_sha = "2" * 40
        older_sha = "3" * 40

        def _make_gh(compare_side_effect, *, branches=(prior,)):
            fake = mock.Mock()
            fake.tag_exists.return_value = False
            fake.branch_exists.return_value = False
            fake.list_release_branches.return_value = list(branches)
            fake.get_branch_sha.side_effect = lambda ref: {
                "main": main_sha,
                prior: prior_sha,
                older: older_sha,
            }[ref]
            fake.compare_branches.side_effect = compare_side_effect
            fake.list_open_prs_by_base.return_value = []
            return fake

        # Case 1: prior ahead == 0, behind == 0 -> cuts from prior SHA unlocked
        gh_ident = _make_gh(lambda _base, _head: {"status": "identical", "ahead_by": 0, "behind_by": 0})
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=gh_ident),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            res = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        self.assertEqual(res["status"], "reconciled")
        gh_ident.get_branch_sha.assert_called_once_with(prior)
        gh_ident.ensure_branch.assert_called_once_with(today, prior_sha)
        gh_ident.reconcile_integration_release_protection.assert_any_call(today, ("required-check",), locked=False)

        # Case 2: prior ahead > 0 (both ahead-only and diverged) -> cuts DIRECTLY from prior SHA unlocked!
        for cmp_payload in (
            {"status": "ahead", "ahead_by": 2, "behind_by": 0},
            {"status": "diverged", "ahead_by": 3, "behind_by": 1},
        ):
            with self.subTest(cmp_payload=cmp_payload):
                gh_ahead = _make_gh(lambda _base, _head, p=cmp_payload: p)
                with (
                    mock.patch.object(rt, "GitHubCLI", return_value=gh_ahead),
                    mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                ):
                    res_a = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
                self.assertEqual(res_a["status"], "reconciled")
                gh_ahead.get_branch_sha.assert_called_once_with(prior)
                gh_ahead.ensure_branch.assert_called_once_with(today, prior_sha)
                gh_ahead.reconcile_integration_release_protection.assert_any_call(today, ("required-check",), locked=False)

        # Case 3: prior ahead == 0, behind > 0 -> main moved strictly ahead -> cuts from main SHA unlocked
        gh_behind = _make_gh(lambda _base, _head: {"status": "behind", "ahead_by": 0, "behind_by": 2})
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=gh_behind),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        gh_behind.get_branch_sha.assert_called_once_with("main")
        gh_behind.ensure_branch.assert_called_once_with(today, main_sha)
        gh_behind.reconcile_integration_release_protection.assert_any_call(today, ("required-check",), locked=False)

        # Case 4: multiple prior branches (unsorted) -> picks latest (release/2026-12-07)
        gh_multi = _make_gh(
            lambda _base, _head: {"status": "ahead", "ahead_by": 1, "behind_by": 0},
            branches=[prior, older],
        )
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=gh_multi),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        gh_multi.compare_branches.assert_called_once_with("main", prior)
        gh_multi.get_branch_sha.assert_called_once_with(prior)
        gh_multi.ensure_branch.assert_called_once_with(today, prior_sha)

        # Case 5: no prior branches (bootstrap) -> cuts from main SHA unlocked
        gh_empty = _make_gh(lambda *_a: None, branches=[])
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=gh_empty),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        gh_empty.compare_branches.assert_not_called()
        gh_empty.get_branch_sha.assert_called_once_with("main")
        gh_empty.ensure_branch.assert_called_once_with(today, main_sha)

        # Case 6: compare_branches fails or returns malformed counts -> Fail-Closed, MUST NOT create
        for bad_cmp in (
            RuntimeError("HTTP 502"),
            lambda *_a: {"ahead_by": None, "behind_by": 0},
            lambda *_a: {"ahead_by": True, "behind_by": 0},
            lambda *_a: {"ahead_by": 0, "behind_by": -1},
        ):
            with self.subTest(bad_cmp=bad_cmp):
                gh_err = _make_gh(bad_cmp)
                with (
                    mock.patch.object(rt, "GitHubCLI", return_value=gh_err),
                    mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                ):
                    rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
                gh_err.ensure_branch.assert_not_called()

        # Case 7: active .tx.json checkpoint -> Fail-Closed, MUST NOT create today_branch
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "target_sha": "a" * 40,
                "main_before": "b" * 40,
                "today_branch": prior,
                "tag_base": "v2026.12.07",
            })
            gh_cp = _make_gh(lambda _base, _head: {"status": "identical", "ahead_by": 0, "behind_by": 0})
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=gh_cp),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
            ):
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=str(lock_path))
            gh_cp.ensure_branch.assert_not_called()

    def test_revb_p0_3_preflight_returns_waiting_prior_release_when_today_missing(self) -> None:
        now = datetime(2026, 12, 8, 0, 10, tzinfo=rt.CST)
        with (
            mock.patch.object(rts, "_gh_optional", return_value=None),
            mock.patch.object(rts, "_gh_api", return_value=[]),
            mock.patch.object(rts, "read_train_status", return_value=None),
        ):
            preflight = rts.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                lock_file="/tmp/nonexistent-waiting.lock",
                now=now,
            )
        self.assertEqual(preflight["train_status"], "WAITING_PRIOR_RELEASE")
        self.assertIsNone(preflight["active_integration_branch"])

        boarding = rts.evaluate_pr_boarding(
            {"number": 99, "head_sha": "a" * 40, "base_branch": "main", "state": "open", "is_draft": False},
            train_state=preflight,
            required_checks=(),
        )
        self.assertFalse(boarding["eligible"])
        self.assertIn("WAITING_PRIOR_RELEASE", boarding["blocking_reasons"][0])

    def test_revb_p1_1_preflight_returns_recovery_pending_when_tx_checkpoint_exists(self) -> None:
        now = datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "target_sha": "a" * 40,
                "main_before": "b" * 40,
                "today_branch": "release/2026-12-08",
                "tag_base": "v2026.12.08",
            })
            with (
                mock.patch.object(
                    rts,
                    "_gh_optional",
                    side_effect=lambda p: {"lock_branch": {"enabled": False}} if "/protection" in p else None,
                ),
                mock.patch.object(rts, "_gh_api", return_value=[]),
                mock.patch.object(rts, "read_train_status", return_value=None),
            ):
                preflight = rts.run_preflight(
                    "oahcom/AiMemoryBrainArchitecture",
                    lock_file=str(lock_path),
                    now=now,
                )
            self.assertEqual(preflight["train_status"], "RECOVERY_PENDING")
            self.assertIsNone(preflight["active_integration_branch"])

    def test_revb_p2_1_recover_phase2_checkpoint_handles_omitted_next_branch(self) -> None:
        for extra in ({}, {"next_branch": None}):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as td:
                fake_gh = mock.Mock()
                train_status = mock.Mock()
                pending_tx = {
                    "repo": "oahcom/AiMemoryBrainArchitecture",
                    "today_branch": "release/2026-12-08",
                    "tag_base": "v2026.12.08",
                    "main_before": "b" * 40,
                    "target_sha": "a" * 40,
                    **extra,
                }
                res = rt.recover_phase2_checkpoint(
                    fake_gh,
                    "oahcom/AiMemoryBrainArchitecture",
                    pending_tx,
                    Path(td) / "train.lock",
                    train_status,
                    load_required_checks_fn=lambda: ("required-check",),
                    run_phase2_promotion_fn=lambda *_a, **_kw: "v2026.12.08",
                )
                self.assertEqual(res["mode"], "recovered_phase2")
                self.assertEqual(res["next_branch"], "")

    def test_revb_p2_2_format_release_notes_reflects_single_branch_semantics(self) -> None:
        notes = rt.format_release_notes(
            tag="v2026.12.08",
            today_branch="release/2026-12-08",
            next_branch="release/2026-12-09",
            main_before="a" * 40,
            main_after="b" * 40,
            accepted=[101],
            ejected=[],
            skipped=[],
        )
        self.assertNotIn("permanently locked", notes)
        self.assertNotIn("pre-created & locked", notes)
        self.assertIn("single daily branch", notes)
        self.assertIn("not pre-created", notes)
        self.assertIn("release/2026-12-08", notes)
        self.assertIn("release/2026-12-09", notes)

    def test_round2_p1_1_preflight_fail_closed_on_tx_checkpoint_stat_errors(self) -> None:
        now = datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)
        for err_name, exc in (
            ("permission_denied", PermissionError(13, "Permission denied")),
            ("generic_os_error", OSError(5, "I/O error")),
        ):
            with self.subTest(case=err_name):
                with (
                    mock.patch.object(rts.os, "stat", side_effect=exc),
                    mock.patch.object(
                        rts,
                        "_gh_optional",
                        side_effect=lambda p: {"lock_branch": {"enabled": False}} if "/protection" in p else None,
                    ),
                    mock.patch.object(rts, "_gh_api", return_value=[]),
                    mock.patch.object(rts, "read_train_status", return_value=None),
                ):
                    preflight = rts.run_preflight(
                        "oahcom/AiMemoryBrainArchitecture",
                        lock_file="/var/lib/aimba-release-train/train.lock",
                        now=now,
                    )
                self.assertEqual(preflight["train_status"], "RECOVERY_PENDING")
                self.assertIsNone(preflight["active_integration_branch"])
                boarding = rts.evaluate_pr_boarding(
                    {"number": 77, "head_sha": "a" * 40, "base_branch": "release/2026-12-08", "state": "open", "is_draft": False},
                    train_state=preflight,
                    required_checks=(),
                )
                self.assertFalse(boarding["eligible"])

        # Only ENOENT (FileNotFoundError) maps to recovery_pending=False.
        with (
            mock.patch.object(rts.os, "stat", side_effect=FileNotFoundError(2, "No such file")),
            mock.patch.object(
                rts,
                "_gh_optional",
                side_effect=lambda p: {"lock_branch": {"enabled": False}} if "/protection" in p else None,
            ),
            mock.patch.object(rts, "_gh_api", return_value=[]),
            mock.patch.object(rts, "read_train_status", return_value=None),
        ):
            preflight = rts.run_preflight(
                "oahcom/AiMemoryBrainArchitecture",
                lock_file="/var/lib/aimba-release-train/train.lock",
                now=now,
            )
        self.assertEqual(preflight["train_status"], "OPEN_FOR_INTEGRATION")
        self.assertEqual(preflight["active_integration_branch"], "release/2026-12-08")

    def test_round2_p1_2_watchdog_locks_historical_active_checkpoint_branch_without_sync(self) -> None:
        now = datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)
        historical_cp = "release/2026-12-05"
        with tempfile.TemporaryDirectory() as td:
            lock_path = Path(td) / "train.lock"
            rt._write_tx_checkpoint(lock_path, {
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "target_sha": "a" * 40,
                "main_before": "b" * 40,
                "today_branch": historical_cp,
                "tag_base": "v2026.12.05",
            })
            fake_gh = mock.Mock()
            fake_gh.tag_exists.return_value = False
            fake_gh.branch_exists.side_effect = lambda br: br == "release/2026-12-08"
            fake_gh.list_release_branches.return_value = [historical_cp]
            sync_mock = mock.Mock(return_value={"branch": "release/2026-12-08", "status": "synced"})
            with (
                mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt, "sync_release_branch_to_main", sync_mock),
            ):
                res = rt.ensure_branch_locks(
                    "oahcom/AiMemoryBrainArchitecture",
                    now=now,
                    lock_file=str(lock_path),
                )
            self.assertEqual(res["status"], "reconciled")
            cp_lock_calls = [
                c for c in fake_gh.reconcile_integration_release_protection.call_args_list
                if c.args and c.args[0] == historical_cp
            ]
            self.assertEqual(len(cp_lock_calls), 1)
            self.assertEqual(cp_lock_calls[0].kwargs.get("locked"), True)
            self.assertEqual(res["locked_branches"].count(historical_cp), 1)
            synced_branches = [c.args[1] for c in sync_mock.call_args_list]
            self.assertNotIn(historical_cp, synced_branches)

    def test_round2_p1_3_watchdog_skips_auto_create_today_when_main_protection_fails(self) -> None:
        now = datetime(2026, 12, 8, 0, 5, tzinfo=rt.CST)
        prior = "release/2026-12-07"
        fake_gh = mock.Mock()
        fake_gh.reconcile_main_protection.side_effect = RuntimeError("HTTP 500")
        fake_gh.tag_exists.return_value = False
        fake_gh.branch_exists.return_value = False
        fake_gh.list_release_branches.return_value = [prior]
        fake_gh.compare_branches.return_value = {"status": "identical", "ahead_by": 0, "behind_by": 0}
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
        ):
            with self.assertRaisesRegex(RuntimeError, "main: HTTP 500"):
                rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        fake_gh.ensure_branch.assert_not_called()

    def test_round2_p1_4_watchdog_freezes_single_clock_anchor_across_midnight(self) -> None:
        import release_train_locking as rtl

        t_before = datetime(2026, 12, 7, 23, 59, 59, tzinfo=rt.CST)
        t_after = datetime(2026, 12, 8, 0, 0, 1, tzinfo=rt.CST)
        now_calls: list[Any] = []

        class _TickingDatetime:
            @classmethod
            def now(cls, tz=None):
                idx = len(now_calls)
                now_calls.append(tz)
                return t_before if idx == 0 else t_after

        seen_branch_now: list[Any] = []
        seen_tag_now: list[Any] = []
        orig_branches = rt.daily_release_branches
        orig_tag = rt.daily_release_tag

        def _spy_branches(dt_val=None):
            seen_branch_now.append(dt_val)
            return orig_branches(dt_val)

        def _spy_tag(dt_val=None):
            seen_tag_now.append(dt_val)
            return orig_tag(dt_val)

        fake_gh = mock.Mock()
        fake_gh.tag_exists.return_value = False
        fake_gh.branch_exists.side_effect = lambda br: br == "release/2026-12-07"
        fake_gh.list_release_branches.return_value = ["release/2026-12-07"]
        with (
            mock.patch.object(rtl, "datetime", _TickingDatetime),
            mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
            mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
            mock.patch.object(rt, "daily_release_branches", side_effect=_spy_branches),
            mock.patch.object(rt, "daily_release_tag", side_effect=_spy_tag),
        ):
            res = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=None, lock_file=None)
        self.assertEqual(res["status"], "reconciled")
        self.assertEqual(len(now_calls), 1)
        self.assertEqual(seen_branch_now, [t_before])
        self.assertEqual(seen_tag_now, [t_before])
        fake_gh.tag_exists.assert_called_once_with("v2026.12.07")
        self.assertNotIn("release/2026-12-07", res["locked_branches"])


if __name__ == "__main__":
    unittest.main()
