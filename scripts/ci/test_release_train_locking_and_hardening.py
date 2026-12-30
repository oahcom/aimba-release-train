#!/usr/bin/env python3
"""Consolidated locking, checkpoint durability, staging cleanup, and brief-unlock hardening tests (#2803, #2816)."""
from __future__ import annotations

import unittest

from scripts.ci.test_git_gh_helpers_support import init_git_repo, run_git


class ReleaseTrainLockingAndHardeningTests(unittest.TestCase):
    def test_lock_age_preserved_across_o_rdwr_contention(self) -> None:
        import os, tempfile, time
        from pathlib import Path
        from scripts.ci.release_train import _open_lock_file, _read_lock_hold_age, _write_lock_metadata

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            fd1 = _open_lock_file(lp)
            old_ts = time.time() - 6000
            _write_lock_metadata(fd1, acquired_at=old_ts)
            # Second opener (watchdog) must NOT truncate or reset acquired_at
            fd2 = _open_lock_file(lp)
            age = _read_lock_hold_age(lp)
            os.close(fd2)
            os.close(fd1)
            self.assertGreater(age, 5400)

    def test_write_tx_checkpoint_enforces_file_fsync_replace_dir_fsync_order(self) -> None:
        import os, tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci.release_train import _write_tx_checkpoint

        events: list[str] = []
        real_fsync = os.fsync
        real_replace = os.replace

        def track_fsync(fd):
            events.append("fsync")
            return real_fsync(fd)

        def track_replace(src, dst):
            events.append("replace")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            with mock.patch("scripts.ci.release_train.os.fsync", side_effect=track_fsync),                  mock.patch("scripts.ci.release_train.os.replace", side_effect=track_replace):
                _write_tx_checkpoint(lp, {"target_sha": "abc1234", "main_before": "def5678"})
        self.assertEqual(events, ["fsync", "replace", "fsync"])

    def test_r16_a01_brief_unlock_relocks_if_unlock_raises_and_retries_relock(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        calls = []

        def flaky_update(branch, *, allow_force=None, locked=True):
            calls.append((branch, locked))
            if not locked:
                raise RuntimeError("simulated timeout after remote unlock applied")
            if len([c for c in calls if c[1]]) == 1:
                raise RuntimeError("transient relock failure")

        with mock.patch.object(gh, "_update_protection", side_effect=flaky_update),              mock.patch("scripts.ci.release_train.time.sleep", return_value=None):
            with self.assertRaises(RuntimeError):
                with gh.brief_unlock("main", allow_force_push=False):
                    pass
        self.assertEqual(calls, [("main", False), ("main", True), ("main", True)])

    def test_2803_default_lock_file_and_flock_bounded_retry(self) -> None:
        import inspect
        from unittest import mock
        from scripts.ci import release_train as rt

        self.assertEqual(rt.DEFAULT_LOCK_FILE, "/var/lib/aimba-release-train/release-train.lock")
        self.assertEqual(
            inspect.signature(rt.run_release_train).parameters["lock_file"].default,
            rt.DEFAULT_LOCK_FILE,
        )

        # Retry succeeds on 3rd attempt
        attempts = {"n": 0}
        now = {"t": 0.0}
        def fake_flock(_fd, _flags):
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise BlockingIOError("busy")
        def fake_sleep(dt):
            now["t"] += dt
        with mock.patch.object(rt.fcntl, "flock", side_effect=fake_flock):
            rt._acquire_flock_with_retry(
                99, lock_file="/tmp/x.lock", timeout_seconds=30.0,
                poll_interval_seconds=0.5, sleep_fn=fake_sleep, clock_fn=lambda: now["t"],
            )
        self.assertEqual(attempts["n"], 3)
        self.assertAlmostEqual(now["t"], 1.0)

        # Bounded timeout raises RuntimeError cleanly
        now2 = {"t": 0.0}
        with mock.patch.object(rt.fcntl, "flock", side_effect=BlockingIOError("busy")):
            with self.assertRaisesRegex(RuntimeError, "after 30s wait"):
                rt._acquire_flock_with_retry(
                    99, lock_file="/tmp/x.lock", timeout_seconds=30.0,
                    poll_interval_seconds=5.0, sleep_fn=lambda dt: now2.__setitem__("t", now2["t"] + dt),
                    clock_fn=lambda: now2["t"],
                )
        self.assertGreaterEqual(now2["t"], 30.0)

    def test_2803_brief_unlock_relock_failure_emits_critical_and_runs_independent_get(self) -> None:
        import io
        from contextlib import redirect_stderr
        from unittest import mock
        from scripts.ci import release_train as rt

        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        calls = {"n": 0}
        def fake_update(branch, *, allow_force=None, locked=True):
            calls["n"] += 1
            if locked:
                raise RuntimeError("relock PUT failed")

        buf = io.StringIO()
        with (
            mock.patch.object(gh, "_update_protection", side_effect=fake_update),
            mock.patch.object(gh, "get_branch_protection", return_value={"lock_branch": {"enabled": False}, "allow_force_pushes": {"enabled": False}}) as mock_get,
            mock.patch.object(rt.time, "sleep", return_value=None),
            redirect_stderr(buf),
        ):
            with self.assertRaisesRegex(RuntimeError, "relock PUT failed"):
                with gh.brief_unlock("main"):
                    pass
        mock_get.assert_called_once_with("main")
        err = buf.getvalue()
        self.assertIn("CRITICAL:", err)
        self.assertIn("live_locked=False", err)

    def test_2803_wait_for_required_checks_tolerates_five_transient_timeouts_and_fails_on_sixth(self) -> None:
        import io
        from contextlib import redirect_stderr
        from scripts.ci import release_train as rt

        # 5 consecutive timeouts then success -> PASS
        calls = {"n": 0}
        now = {"t": 0.0}
        def fetch_5_then_ok(_sha):
            calls["n"] += 1
            if calls["n"] <= 5:
                raise TimeoutError("transient")
            return [{"name": "rt-gates", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]

        buf = io.StringIO()
        with redirect_stderr(buf):
            ok, details = rt.wait_for_required_checks(
                fetch_5_then_ok, "a" * 40, required=("rt-gates",),
                timeout_seconds=600, poll_interval_seconds=10,
                sleep_fn=lambda dt: now.__setitem__("t", now["t"] + dt),
                clock_fn=lambda: now["t"],
            )
        self.assertTrue(ok, details)
        self.assertEqual(calls["n"], 6)
        self.assertIn("transient timeout (5/5)", buf.getvalue())

        # 6 consecutive fetch timeouts are infrastructure failure, not a PR verdict.
        now2 = {"t": 0.0}
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(RuntimeError, "transient timeout limit exceeded"):
                rt.wait_for_required_checks(
                    lambda _sha: (_ for _ in ()).throw(TimeoutError("stuck")),
                    "b" * 40, required=("rt-gates",),
                    timeout_seconds=600, poll_interval_seconds=10,
                    sleep_fn=lambda dt: now2.__setitem__("t", now2["t"] + dt),
                    clock_fn=lambda: now2["t"],
                )

    def test_2803_f07_fallback_warning_is_non_sensitive_and_keeps_sha256_fail_closed(self) -> None:
        import hashlib, io, tempfile
        from contextlib import redirect_stderr
        from pathlib import Path
        from scripts.ci import release_train as rt

        secret_reply = "SECRET_REVIEW_BODY_TOKEN_XYZ\nFinal Verdict: APPROVE\n"
        digest = hashlib.sha256(secret_reply.encode("utf-8")).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "missing.sqlite3"
            buf = io.StringIO()
            with redirect_stderr(buf):
                txt, src = rt._resolve_verified_raw_reply(
                    db_path=db, role="reviewer_1", sid="11111111-1111-4111-8111-111111111111",
                    expected_sha256=digest, res_obj={}, evidence={"reviewer_1_reply": secret_reply},
                )
            self.assertEqual(src, "inline_evidence")
            self.assertEqual(txt, secret_reply)
            warn = buf.getvalue()
            self.assertIn("WARNING:", warn)
            self.assertIn("fallback=inline_evidence", warn)
            self.assertNotIn("SECRET_REVIEW_BODY_TOKEN_XYZ", warn)

            # Tampered SHA-256 still fails closed
            bad_txt, bad_reason = rt._resolve_verified_raw_reply(
                db_path=db, role="reviewer_1", sid="11111111-1111-4111-8111-111111111111",
                expected_sha256="0" * 64, res_obj={}, evidence={"reviewer_1_reply": secret_reply},
            )
            self.assertIsNone(bad_txt)
            self.assertIn("SHA256 mismatch", bad_reason)

    def test_2803_brief_unlock_independent_get_confirmed_locked_warns_without_critical(self) -> None:
        import io
        from contextlib import redirect_stderr
        from unittest import mock
        from scripts.ci import release_train as rt

        gh = rt.GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        def fake_update(branch, *, allow_force=None, locked=True):
            if locked:
                raise RuntimeError("transient 502 after lock applied")

        # Independent GET confirms lock_branch=True -> WARNING only, no CRITICAL, no raise
        buf = io.StringIO()
        with (
            mock.patch.object(gh, "_update_protection", side_effect=fake_update),
            mock.patch.object(gh, "get_branch_protection", return_value={"lock_branch": {"enabled": True}, "allow_force_pushes": {"enabled": False}}),
            mock.patch.object(rt.time, "sleep", return_value=None),
            redirect_stderr(buf),
        ):
            with gh.brief_unlock("main", allow_force_push=True):
                pass
        err = buf.getvalue()
        self.assertIn("WARNING:", err)
        self.assertNotIn("CRITICAL:", err)
        self.assertIn("live_locked=True", err)

        # Independent GET fails -> CRITICAL + raises
        buf2 = io.StringIO()
        with (
            mock.patch.object(gh, "_update_protection", side_effect=fake_update),
            mock.patch.object(gh, "get_branch_protection", side_effect=RuntimeError("GET 503")),
            mock.patch.object(rt.time, "sleep", return_value=None),
            redirect_stderr(buf2),
        ):
            with self.assertRaisesRegex(RuntimeError, "transient 502"):
                with gh.brief_unlock("main"):
                    pass
        err2 = buf2.getvalue()
        self.assertIn("CRITICAL:", err2)
        self.assertIn("independent_get_failed=RuntimeError: GET 503", err2)


class ReleaseTrainLockAndUnlockHardeningTests(unittest.TestCase):
    def test_2816_lock_and_staging_cleanup_across_phase0_phase2_and_corrupt_checkpoint(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci import release_train as rt

        today, nxt = "release/2026-12-06", "release/2026-12-07"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            work.mkdir()

            git = lambda cwd, *args: run_git(cwd, *args, check=True).stdout.strip()
            init_git_repo(bare, bare=True)
            init_git_repo(work, branch="main", name="Test", email="test@example.invalid")
            (work / "base.txt").write_text("base\n")
            git(work, "add", ".")
            git(work, "commit", "-m", "base")
            git(work, "remote", "add", "origin", str(bare))
            git(work, "push", "origin", "main")
            git(work, "checkout", "-b", today)
            (work / "feat.txt").write_text("feat\n")
            git(work, "add", ".")
            git(work, "commit", "-m", "feat: sample (#2789)")
            git(work, "push", "origin", today)

            db = root / "session.sqlite3"
            db.touch()

            real_run = rt.GitHubCLI._run

            def local_remote_run(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
                rewritten = [str(bare) if str(arg).startswith("https://github.com/") else arg for arg in args]
                return real_run(self_gh, rewritten, input_text=input_text, cwd=cwd, env=env, timeout=timeout)

            # Case 1: Phase 0 audit_integrated_commits fails -> today_branch unlocked, no redundant staging delete
            protection_calls = []
            def record_protection(branch, _checks, *, locked=False):
                protection_calls.append((branch, locked))

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.06"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=local_remote_run),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 0, "status": "behind"}),
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value={"status": "skipped_yesterday_missing"}),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
                mock.patch.object(rt, "audit_integrated_commits", return_value=([], [{"pr_number": 2789, "reason": "bad"}])),
            ):
                with self.assertRaisesRegex(RuntimeError, "Fail-Closed integration-branch evidence audit failed"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(root / "train1.lock"),
                        require_review_evidence=True,
                        session_db=str(db),
                    )
            self.assertEqual(protection_calls, [(today, False)])

            # Case 2: Phase 0 replay CI fails after pushing staging_branch -> BOTH staging deleted AND today_branch unlocked
            protection_calls.clear()
            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.06"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.GitHubCLI, "_run", new=local_remote_run),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 0, "status": "behind"}),
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value={"status": "skipped_yesterday_missing"}),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
                mock.patch.object(
                    rt,
                    "audit_integrated_commits",
                    side_effect=lambda commits, _meta, _ver, *, repo_dir=None,
                    fetch_commit=None, fetch_prs_for_commit=None,
                    integration_branch=None: (
                        [{"commit": commits[0], "pr_number": 2789, "pr_meta": {"number": 2789, "title": "t", "headRefOid": "a" * 40, "createdAt": "2026-12-06T00:00:00Z", "labels": [], "statusCheckRollup": [], "comments": [], "closingIssuesReferences": []}}],
                        [],
                    ),
                ),
                mock.patch.object(rt, "wait_for_required_checks", return_value=(False, ["rt-gates failed"])),
            ):
                with self.assertRaisesRegex(RuntimeError, "Replayed integration commits on current main failed required checks"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(root / "train2.lock"),
                        require_review_evidence=True,
                        session_db=str(db),
                    )
            self.assertEqual(protection_calls, [(today, False)])
            remote_heads = git(root, "--git-dir", str(bare), "for-each-ref", "--format=%(refname)", "refs/heads")
            self.assertNotIn("release-staging/2026-12-06", remote_heads)

            # Case 3: Phase 1 does NOT lock today_branch; Phase 1 failure still triggers deterministic unlock
            protection_calls.clear()
            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.06"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 0, "status": "behind"}),
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value={"status": "skipped_yesterday_missing"}),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", side_effect=RuntimeError("phase1 listing timeout")),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
            ):
                with self.assertRaisesRegex(RuntimeError, "phase1 listing timeout"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(root / "train3.lock"),
                        require_review_evidence=True,
                        session_db=str(db),
                    )
            self.assertEqual(protection_calls, [(today, False)])

            # Case 4: Corrupted Phase 2 checkpoint on disk -> MUST NOT unlock today_branch
            protection_calls.clear()
            lp4 = root / "train4.lock"
            rt._tx_checkpoint_path(lp4).write_text("{corrupt json", encoding="utf-8")
            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.06"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 0, "status": "behind"}),
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value={"status": "skipped_yesterday_missing"}),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
            ):
                with self.assertRaises((RuntimeError, ValueError)):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(lp4),
                        require_review_evidence=True,
                        session_db=str(db),
                    )
            self.assertEqual(protection_calls, [])

            # Case 5: Already released earlier today (tag_exists=True) -> same-day exception MUST still unlock today_branch
            protection_calls.clear()
            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.06"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.GitHubCLI, "compare_branches", return_value={"ahead_by": 0, "status": "behind"}),
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value={"status": "skipped_yesterday_missing"}),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", side_effect=RuntimeError("boom")),
                mock.patch.object(rt.GitHubCLI, "reconcile_integration_release_protection", side_effect=record_protection),
            ):
                with self.assertRaisesRegex(RuntimeError, "boom"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(root / "train5.lock"),
                        require_review_evidence=True,
                        session_db=str(db),
                    )
            self.assertEqual(protection_calls, [(today, False)])


    def test_2803_emergency_revert_tag_acquires_flock_before_git(self) -> None:
        import fcntl, tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci import release_train as rt

        orig_acquire = rt._acquire_flock_with_retry
        with tempfile.TemporaryDirectory() as td:
            lock_file = Path(td) / "rt.lock"
            with open(lock_file, "w", encoding="utf-8") as holder:
                fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                with mock.patch.object(
                    rt,
                    "_acquire_flock_with_retry",
                    side_effect=lambda fd, **kw: orig_acquire(fd, lock_file=kw["lock_file"], timeout_seconds=0.0),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Another release train is already running"):
                        rt.emergency_revert_tag("oahcom/AiMemoryBrainArchitecture", "v2026.12.06", lock_file=str(lock_file))

    def test_563_read_lock_hold_age_warns_on_corrupt_or_invalid_schema_and_keeps_empty_quiet(self) -> None:
        import io, tempfile
        from contextlib import redirect_stderr
        from pathlib import Path
        from scripts.ci.release_train import _read_lock_hold_age

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            # Empty file: quiet fallback to mtime
            lp.write_text("", encoding="utf-8")
            buf_empty = io.StringIO()
            with redirect_stderr(buf_empty):
                age_empty = _read_lock_hold_age(lp)
            self.assertGreaterEqual(age_empty, 0.0)
            self.assertEqual(buf_empty.getvalue(), "")

            # Corrupt JSON: explicit stderr warning + fallback to mtime
            lp.write_text("{corrupt-json", encoding="utf-8")
            buf_bad = io.StringIO()
            with redirect_stderr(buf_bad):
                age_bad = _read_lock_hold_age(lp)
            self.assertGreaterEqual(age_bad, 0.0)
            self.assertIn("corrupt lock metadata", buf_bad.getvalue())

            # Bool / invalid schema: explicit stderr warning + fallback to mtime
            lp.write_text('{"pid": 1, "acquired_at": true}', encoding="utf-8")
            buf_schema = io.StringIO()
            with redirect_stderr(buf_schema):
                age_schema = _read_lock_hold_age(lp)
            self.assertGreaterEqual(age_schema, 0.0)
            self.assertIn("invalid lock metadata schema", buf_schema.getvalue())



if __name__ == "__main__":
    unittest.main()


if __name__ == "__main__":
    unittest.main()
