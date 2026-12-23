"""Unit tests for bounded env-var configuration introduced for Issue #463."""
from __future__ import annotations

import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.ci._release_train_turbo_helpers as turbo_helpers
import scripts.ci.owner_gate_state as og_state
import scripts.ci.release_train_common as rt_common


class TestReleaseTrainBoundedEnvParams(unittest.TestCase):
    def setUp(self) -> None:
        turbo_helpers._clear_release_protection_cache()

    def tearDown(self) -> None:
        turbo_helpers._clear_release_protection_cache()

    def test_release_protection_ttl_warnings_and_contract(self) -> None:
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": ""}, clear=False):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 300.0)
            self.assertEqual(err.getvalue(), "")

        for bad in ("abc", "nan", "inf", "-inf"):
            with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": bad}, clear=False):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 300.0)
                self.assertIn("WARNING", err.getvalue())

        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "99999"}, clear=False):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 3600.0)
            self.assertIn("clamping", err.getvalue())

        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "-5"}, clear=False):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(turbo_helpers._resolve_release_protection_ttl_seconds(), 0.0)
            self.assertIn("clamping", err.getvalue())

    def test_release_protection_cache_max_entries_override_and_bounds(self) -> None:
        from scripts.ci.release_train_github import GitHubCLI

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            with mock.patch.dict(
                os.environ,
                {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "300", "AIMBA_RELEASE_PROTECTION_CACHE_MAX_ENTRIES": "2"},
                clear=False,
            ), mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
               mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
               mock.patch.object(GitHubCLI, "reconcile_integration_release_protection"), \
               contextlib.redirect_stdout(io.StringIO()):
                for i in range(4):
                    turbo_helpers._reconcile_active_release_protection("oahcom/r", f"release/2026-12-0{i + 1}", tmp)
                self.assertEqual(len(turbo_helpers._RELEASE_PROTECTION_CACHE), 2)

            for bad in ("0", "1025", "abc"):
                with mock.patch.dict(
                    os.environ,
                    {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "300", "AIMBA_RELEASE_PROTECTION_CACHE_MAX_ENTRIES": bad},
                    clear=False,
                ), mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
                   mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
                   mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put:
                    res = turbo_helpers._reconcile_active_release_protection("oahcom/r", "release/2026-12-10", tmp)
                    self.assertEqual(res["status"], "error")
                    self.assertIn("invalid", res["error"])
                    self.assertEqual(mock_put.call_count, 0)

    def test_enrich_prs_parallel_workers_bounds(self) -> None:
        import io
        from contextlib import redirect_stderr

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_PR_ENRICH_WORKERS", None)
            self.assertEqual(rt_common._resolve_pr_enrich_workers(), 8)
            out = rt_common.enrich_prs_parallel([1, 2, 3], lambda n: {"number": n})
            self.assertEqual(sorted(out.keys()), [1, 2, 3])

        with mock.patch.dict(os.environ, {"AIMBA_PR_ENRICH_WORKERS": "2"}, clear=False):
            self.assertEqual(rt_common._resolve_pr_enrich_workers(), 2)
            out = rt_common.enrich_prs_parallel([1, 2, 3], lambda n: {"number": n})
            self.assertEqual(sorted(out.keys()), [1, 2, 3])
            single = rt_common.enrich_prs_parallel([7], lambda n: {"number": n})
            self.assertEqual(single, {7: {"number": 7}})

        for raw, expected in (("0", 1), ("-1", 1), ("9", 8), ("99", 8), ("abc", 8), ("1.5", 8)):
            with self.subTest(raw=raw, expected=expected):
                buf = io.StringIO()
                with mock.patch.dict(os.environ, {"AIMBA_PR_ENRICH_WORKERS": raw}, clear=False), redirect_stderr(buf):
                    self.assertEqual(rt_common._resolve_pr_enrich_workers(), expected)
                    multi = rt_common.enrich_prs_parallel([1, 2], lambda n: {"number": n})
                    single = rt_common.enrich_prs_parallel([1], lambda n: {"number": n})
                self.assertEqual(sorted(multi.keys()), [1, 2])
                self.assertEqual(single, {1: {"number": 1}})
                self.assertIn("WARNING", buf.getvalue())

    def test_required_checks_git_timeout_default_override_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            seen_timeouts: list[float] = []

            def _fake_run(cmd, **kwargs):
                seen_timeouts.append(kwargs["timeout"])
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("AIMBA_REQUIRED_CHECKS_GIT_TIMEOUT_SECONDS", None)
                with mock.patch.object(rt_common.subprocess, "run", side_effect=_fake_run):
                    self.assertIsNone(rt_common.read_origin_main_required_checks_raw(root))
            self.assertEqual(seen_timeouts, [15.0])

            seen_timeouts.clear()
            with mock.patch.dict(os.environ, {"AIMBA_REQUIRED_CHECKS_GIT_TIMEOUT_SECONDS": "45.5"}, clear=False):
                with mock.patch.object(rt_common.subprocess, "run", side_effect=_fake_run):
                    self.assertIsNone(rt_common.read_origin_main_required_checks_raw(root))
            self.assertEqual(seen_timeouts, [45.5])

            for bad in ("0.5", "121", "nan", "inf", "abc"):
                with mock.patch.dict(os.environ, {"AIMBA_REQUIRED_CHECKS_GIT_TIMEOUT_SECONDS": bad}, clear=False):
                    with self.assertRaises(ValueError):
                        rt_common.read_origin_main_required_checks_raw(root)

    def test_owner_eval_timeout_bounds_including_upper_cap(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS", None)
            self.assertEqual(og_state._resolve_owner_eval_timeout(None), 2400)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_TIMEOUT_SECONDS": "3600"}, clear=False):
            self.assertEqual(og_state._resolve_owner_eval_timeout(None), 3600)
        self.assertEqual(og_state._resolve_owner_eval_timeout(120), 120)
        for bad in ("59", "7201", "abc", "0", "-10"):
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_EVAL_TIMEOUT_SECONDS": bad}, clear=False):
                with self.assertRaises(ValueError):
                    og_state._resolve_owner_eval_timeout(None)
        for bad_exp in (59, 7201, True, False):
            with self.assertRaises(ValueError):
                og_state._resolve_owner_eval_timeout(bad_exp)  # type: ignore[arg-type]

    def test_owner_gate_events_timeout_and_max_pages_bounds(self) -> None:
        seen_timeouts: list[float] = []

        def _fake_run(cmd, **kwargs):
            seen_timeouts.append(kwargs["timeout"])
            return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_OWNER_GATE_EVENTS_TIMEOUT_SECONDS", None)
            with mock.patch.object(og_state.subprocess, "run", side_effect=_fake_run):
                self.assertEqual(og_state._default_fetch_issue_events_page("oahcom/r", 1, 1), [])
        self.assertEqual(seen_timeouts, [30.0])

        seen_timeouts.clear()
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_EVENTS_TIMEOUT_SECONDS": "60"}, clear=False):
            with mock.patch.object(og_state.subprocess, "run", side_effect=_fake_run):
                self.assertEqual(og_state._default_fetch_issue_events_page("oahcom/r", 1, 1), [])
        self.assertEqual(seen_timeouts, [60.0])

        for bad in ("0.5", "301", "nan", "abc"):
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_EVENTS_TIMEOUT_SECONDS": bad}, clear=False):
                with self.assertRaises(ValueError):
                    og_state._default_fetch_issue_events_page("oahcom/r", 1, 1)

        with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_EVENTS_MAX_PAGES": "2"}, clear=False):
            calls = [0]

            def _full_page(_repo, _pr, _page):
                calls[0] += 1
                return [{"event": "other"}] * 100

            ok, reason = og_state.verify_trusted_p0_hotfix_actor(
                "oahcom/r", 1, trusted_logins=frozenset({"oahcom"}), fetch_events_fn=_full_page
            )
            self.assertFalse(ok)
            self.assertEqual(reason, "p0_hotfix_denied_pagination_limit")
            self.assertEqual(calls[0], 2)

        for bad in ("0", "51", "abc"):
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_EVENTS_MAX_PAGES": bad}, clear=False):
                with self.assertRaises(ValueError):
                    og_state.verify_trusted_p0_hotfix_actor(
                        "oahcom/r", 1, trusted_logins=frozenset({"oahcom"}), fetch_events_fn=lambda *_: []
                    )

    def test_owner_gate_lock_timeout_bounds(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS", None)
            self.assertEqual(og_state._resolve_owner_gate_lock_timeout_seconds(), 15.0)
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "45"}, clear=False):
            self.assertEqual(og_state._resolve_owner_gate_lock_timeout_seconds(), 45.0)
        self.assertEqual(
            og_state._resolve_owner_gate_lock_timeout_seconds(env={"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "22.5"}),
            22.5,
        )
        for bad in ("0.5", "301", "inf", "abc"):
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": bad}, clear=False):
                with self.assertRaises(ValueError):
                    og_state._resolve_owner_gate_lock_timeout_seconds()
            with self.assertRaises(ValueError):
                og_state._resolve_owner_gate_lock_timeout_seconds(env={"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": bad})

    def test_owner_gate_lock_timeout_with_lock_entrypoints_fail_closed_and_env_passthrough(self) -> None:
        seen_timeouts: list[float] = []

        @contextlib.contextmanager
        def _fake_lock(_path: Path, *, timeout_seconds: float):
            seen_timeouts.append(timeout_seconds)
            yield

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempt_state.json"
            sha = "a" * 40

            # 1. try_reserve_attempt_with_lock respects explicit env= over os.environ
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "99"}, clear=False):
                ok = og_state.try_reserve_attempt_with_lock(
                    state_path, "oahcom/r", 1, 1, sha,
                    lock_fn=_fake_lock, max_runs=2,
                    env={"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "42.5"},
                )
            self.assertTrue(ok)
            self.assertEqual(seen_timeouts, [42.5])

            # 2. try_reserve_attempt_with_lock fails closed on invalid env= without acquiring lock
            seen_timeouts.clear()
            for bad in ("0.5", "301", "abc"):
                with self.assertRaises(ValueError):
                    og_state.try_reserve_attempt_with_lock(
                        state_path, "oahcom/r", 1, 2, sha,
                        lock_fn=_fake_lock, max_runs=2,
                        env={"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": bad},
                    )
            self.assertEqual(seen_timeouts, [])

            # 3. mark_attempt_outcome_with_lock(raise_on_error=False) does NOT swallow invalid env ValueError
            for bad in ("0.5", "301", "inf", "abc"):
                with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": bad}, clear=False):
                    with self.assertRaises(ValueError):
                        og_state.mark_attempt_outcome_with_lock(
                            state_path, "oahcom/r", 1, 1, sha,
                            outcome_status="completed", lock_fn=_fake_lock, raise_on_error=False,
                        )
            self.assertEqual(seen_timeouts, [])

            # 4. mark_attempt_outcome_with_lock passes valid override timeout to lock_fn
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "27.5"}, clear=False):
                og_state.mark_attempt_outcome_with_lock(
                    state_path, "oahcom/r", 1, 1, sha,
                    outcome_status="completed", lock_fn=_fake_lock, raise_on_error=False,
                )
            self.assertEqual(seen_timeouts, [27.5])

            # 5. release_reserved_attempt*_with_lock fail closed on invalid env
            seen_timeouts.clear()
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS": "bad"}, clear=False):
                with self.assertRaises(ValueError):
                    og_state.release_reserved_attempt_with_lock(
                        state_path, "oahcom/r", 1, 1, sha, lock_fn=_fake_lock,
                    )
                with self.assertRaises(ValueError):
                    og_state.release_reserved_attempt_on_transient_error_with_lock(
                        state_path, "oahcom/r", 1, 1, sha, lock_fn=_fake_lock,
                    )
            self.assertEqual(seen_timeouts, [])


if __name__ == "__main__":
    unittest.main()
