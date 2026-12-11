#!/usr/bin/env python3
"""Locking, checkpoint durability, brief-unlock relock, and #2803 hardening tests split from test_release_train.py (Part of #105)."""
from __future__ import annotations

import unittest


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

if __name__ == "__main__":
    unittest.main()
