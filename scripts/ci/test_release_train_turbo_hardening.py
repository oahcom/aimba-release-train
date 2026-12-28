#!/usr/bin/env python3
"""Real-subprocess and boundary hardening tests for release_train_turbo and phase2."""
from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import time
import unittest
from datetime import datetime
from pathlib import Path
from typing import Any
from unittest import mock

import scripts.ci._release_train_turbo_helpers as helpers
import scripts.ci.release_train_phase2 as phase2
import scripts.ci.release_train_status as rts
import scripts.ci.release_train_turbo as turbo
from scripts.ci.release_train_selection import CST


class _PathEnvGuard:
    """Temporarily prepend a fake bin directory to PATH and set env overrides."""

    def __init__(self, fake_bin: Path, extra_env: dict[str, str] | None = None) -> None:
        self._fake_bin = fake_bin
        self._extra = dict(extra_env or {})
        self._saved: dict[str, str | None] = {}

    def __enter__(self) -> _PathEnvGuard:
        self._saved["PATH"] = os.environ.get("PATH")
        os.environ["PATH"] = f"{self._fake_bin}:{self._saved['PATH'] or ''}"
        for k, v in self._extra.items():
            self._saved[k] = os.environ.get(k)
            os.environ[k] = v
        return self

    def __exit__(self, *_exc: Any) -> None:
        for k, old in self._saved.items():
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old


class TurboHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.lock_file = str(self.tmp / "train.lock")
        self.digest_path = self.tmp / "baseline_digest.md"

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_fake_gh(self, script_body: str) -> Path:
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir(exist_ok=True)
        gh_path = fake_bin / "gh"
        gh_path.write_text("#!/usr/bin/env python3\n" + script_body, encoding="utf-8")
        gh_path.chmod(0o755)
        return fake_bin

    def test_01_compute_transient_backoff_large_streak_no_overflow_and_bounds(self) -> None:
        # Huge streaks must cap cleanly instead of raising OverflowError.
        self.assertEqual(helpers.compute_transient_backoff(1025, 60.0, 600.0), 600.0)
        self.assertEqual(helpers.compute_transient_backoff(10_000, 1.0, 600.0), 600.0)
        self.assertEqual(helpers.compute_transient_backoff(10**6, 0.5, 30.0), 30.0)
        # Extremely small base (where cap / base overflows float to inf) must not raise OverflowError.
        self.assertEqual(helpers.compute_transient_backoff(2, 1e-308, 600.0), 2e-308)
        self.assertEqual(helpers.compute_transient_backoff(2000, 1e-308, 600.0), 600.0)
        # Normal exponential doubling and non-positive streak clamping.
        self.assertEqual(
            [helpers.compute_transient_backoff(s, 60.0, 600.0) for s in (0, 1, 2, 3, 4, 5)],
            [60.0, 60.0, 120.0, 240.0, 480.0, 600.0],
        )
        self.assertEqual(helpers.compute_transient_backoff(5, 600.0, 600.0), 600.0)
        # Invalid bounds must fail closed.
        for bad_base, bad_max in (
            (0.0, 600.0),
            (-10.0, 600.0),
            (60.0, 0.0),
            (601.0, 600.0),
            (float("nan"), 600.0),
            (60.0, float("inf")),
            (float("-inf"), 600.0),
        ):
            with self.assertRaises(ValueError):
                helpers.compute_transient_backoff(2, bad_base, bad_max)

    def test_02_carryover_lookback_days_env_override_and_fail_closed(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(phase2.CARRYOVER_LOOKBACK_DAYS_ENV, None)
            self.assertEqual(phase2.resolve_carryover_lookback_days(), phase2.CARRYOVER_LOOKBACK_DAYS)

        with mock.patch.dict(os.environ, {phase2.CARRYOVER_LOOKBACK_DAYS_ENV: "3"}, clear=False):
            self.assertEqual(phase2.resolve_carryover_lookback_days(), 3)
            gh_stub = mock.MagicMock()
            gh_stub.branch_exists.return_value = False
            now = datetime(2026, 12, 14, 12, 0, tzinfo=CST)
            sel = phase2.resolve_target_release_branch(gh_stub, now=now)
            self.assertFalse(sel.today_branch_exists)
            # 1 check for today + 3 lookback days = 4 total checks.
            self.assertEqual(gh_stub.branch_exists.call_count, 4)

        for bad in ("0", "-1", "91", "abc", "1.5", "NaN", "inf"):
            with mock.patch.dict(os.environ, {phase2.CARRYOVER_LOOKBACK_DAYS_ENV: bad}, clear=False):
                with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                    phase2.resolve_carryover_lookback_days()
                # Must fail closed at entry even when today's release branch already exists.
                gh_today = mock.MagicMock()
                gh_today.branch_exists.return_value = True
                with self.assertRaises(ValueError, msg=f"expected entry fail-closed for {bad!r}"):
                    phase2.resolve_target_release_branch(
                        gh_today, now=datetime(2026, 12, 14, 12, 0, tzinfo=CST),
                    )
                self.assertEqual(gh_today.branch_exists.call_count, 0)

    def test_03_turbo_supervisor_env_overrides_and_fail_closed_bounds(self) -> None:
        valid_env = {
            turbo.IDLE_POLL_SECONDS_ENV: "15.5",
            turbo.TRANSIENT_BASE_SECONDS_ENV: "20.0",
            turbo.TRANSIENT_MAX_SECONDS_ENV: "180.0",
            turbo.PERMANENT_POLL_SECONDS_ENV: "45.0",
            turbo.DIGEST_WAIT_TIMEOUT_SECONDS_ENV: "90",
            turbo.MAX_CONSECUTIVE_RECOVERY_FAILURES_ENV: "5",
            turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "12.5",
            turbo.GH_PR_LIST_LIMIT_ENV: "350",
        }
        with mock.patch.dict(os.environ, valid_env, clear=False):
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=("true",),
                lock_file=self.lock_file,
                baseline_digest_path=self.digest_path,
            )
            self.assertEqual(sup.idle_poll_seconds, 15.5)
            self.assertEqual(sup.transient_base_seconds, 20.0)
            self.assertEqual(sup.transient_max_seconds, 180.0)
            self.assertEqual(sup.permanent_poll_seconds, 45.0)
            self.assertEqual(sup.digest_wait_timeout_seconds, 90)
            self.assertEqual(sup.max_consecutive_recovery_failures, 5)
            self.assertEqual(sup.gh_query_timeout_seconds, 12.5)
            self.assertEqual(sup.gh_pr_list_limit, 350)

        invalid_cases: list[dict[str, str]] = [
            {turbo.IDLE_POLL_SECONDS_ENV: "0"},
            {turbo.IDLE_POLL_SECONDS_ENV: "-5"},
            {turbo.IDLE_POLL_SECONDS_ENV: "NaN"},
            {turbo.IDLE_POLL_SECONDS_ENV: "Inf"},
            {turbo.IDLE_POLL_SECONDS_ENV: "3601"},
            {turbo.TRANSIENT_BASE_SECONDS_ENV: "700", turbo.TRANSIENT_MAX_SECONDS_ENV: "600"},
            {turbo.TRANSIENT_MAX_SECONDS_ENV: "86401"},
            {turbo.PERMANENT_POLL_SECONDS_ENV: "-inf"},
            {turbo.DIGEST_WAIT_TIMEOUT_SECONDS_ENV: "0"},
            {turbo.DIGEST_WAIT_TIMEOUT_SECONDS_ENV: "1.5"},
            {turbo.DIGEST_WAIT_TIMEOUT_SECONDS_ENV: "3601"},
            {turbo.MAX_CONSECUTIVE_RECOVERY_FAILURES_ENV: "0"},
            {turbo.MAX_CONSECUTIVE_RECOVERY_FAILURES_ENV: "101"},
            {turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "0"},
            {turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "301"},
            {turbo.GH_PR_LIST_LIMIT_ENV: "0"},
            {turbo.GH_PR_LIST_LIMIT_ENV: "1001"},
            {turbo.GH_PR_LIST_LIMIT_ENV: "abc"},
        ]
        for bad_env in invalid_cases:
            with mock.patch.dict(os.environ, bad_env, clear=False):
                with self.assertRaises(ValueError, msg=f"expected ValueError for {bad_env}"):
                    turbo.TurboSupervisor(
                        repo="oahcom/AiMemoryBrainArchitecture",
                        release_train_cmd=("true",),
                        lock_file=self.lock_file,
                        baseline_digest_path=self.digest_path,
                    )

    def test_04_safe_error_redacts_url_userinfo_and_auth_headers_multiline(self) -> None:
        raw = (
            "remote: failed to fetch https://deploy-bot:s3cr3tPass!@github.com/oahcom/repo.git\n"
            "remote2: https://:emptyUserSecret@github.com/oahcom/repo.git\n"
            "remote3: https://user:p@ssword@github.com/oahcom/repo.git\n"
            "header1: Authorization: Basic dXNlcjpwYXNzMTIz\n"
            "header2: authorization: token tok_secret_xyz987\n"
            "status: HTTP 401 Unauthorized"
        )
        sanitized = rts._safe_error(raw)
        self.assertIn("[REDACTED]", sanitized)
        self.assertIn("https://[REDACTED]@github.com/oahcom/repo.git", sanitized)
        self.assertIn("HTTP 401 Unauthorized", sanitized)
        for secret in (
            "deploy-bot", "s3cr3tPass!", "emptyUserSecret", "p@ssword", "ssword",
            "dXNlcjpwYXNzMTIz", "tok_secret_xyz987",
        ):
            self.assertNotIn(secret, sanitized)

    def test_05_real_subprocess_nonzero_multiline_credentials_redacted_end_to_end(self) -> None:
        fake_bin = self._write_fake_gh(
            "import sys\n"
            "sys.stderr.write(\n"
            "    'fatal: unable to access https://ci-user:mySecretPass@github.com/oahcom/repo.git\\n'\n"
            "    'Authorization: Basic Y2ktdXNlcjpteVNlY3JldFBhc3M=\\n'\n"
            "    'Authorization: token my_raw_token_value_42\\n'\n"
            ")\n"
            "sys.exit(1)\n"
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("true",),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
        )
        buf = io.StringIO()
        with _PathEnvGuard(fake_bin), contextlib.redirect_stdout(buf):
            action, delay = sup.run_once()
        self.assertEqual(action, "work_identity_error")
        self.assertGreater(delay, 0.0)
        logged = buf.getvalue()
        self.assertIn("event=work_identity_error", logged)
        self.assertIn("[REDACTED]", logged)
        for secret in ("ci-user", "mySecretPass", "Y2ktdXNlcjpteVNlY3JldFBhc3M=", "my_raw_token_value_42"):
            self.assertNotIn(secret, logged)

    def test_06_real_subprocess_timeout_triggers_work_identity_error(self) -> None:
        fake_bin = self._write_fake_gh(
            "import time\n"
            "time.sleep(5.0)\n"
        )
        with _PathEnvGuard(fake_bin, {turbo.GH_QUERY_TIMEOUT_SECONDS_ENV: "0.2"}):
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=("true",),
                lock_file=self.lock_file,
                baseline_digest_path=self.digest_path,
                health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            )
            buf = io.StringIO()
            t0 = time.monotonic()
            with contextlib.redirect_stdout(buf):
                action, _delay = sup.run_once()
            elapsed = time.monotonic() - t0
        self.assertEqual(action, "work_identity_error")
        self.assertLess(elapsed, 3.0)
        self.assertIn("event=work_identity_error", buf.getvalue())
        self.assertIn("timed out", buf.getvalue().lower())

    def test_07_real_subprocess_pr_list_limit_and_branch_sha_validation(self) -> None:
        main_sha = "a" * 40
        good_branch_sha = "b" * 40
        pr_log = self.tmp / "pr_list_args.log"
        fake_bin = self._write_fake_gh(
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "branch_sha = os.environ.get('FAKE_BRANCH_SHA', '')\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/main']:\n"
            f"    print({main_sha!r} if '--jq' in args else json.dumps({{'object': {{'sha': {main_sha!r}}}}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/release/2026-12-14']:\n"
            "    print(branch_sha if '--jq' in args else json.dumps({'object': {'sha': branch_sha}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['pr', 'list']:\n"
            f"    open({str(pr_log)!r}, 'a', encoding='utf-8').write(json.dumps(args) + '\\n')\n"
            "    print(json.dumps([{'number': 41}, {'number': 42}]))\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('HTTP 404 Not Found\\n')\n"
            "sys.exit(1)\n"
        )
        with _PathEnvGuard(
            fake_bin,
            {turbo.GH_PR_LIST_LIMIT_ENV: "250", "FAKE_BRANCH_SHA": good_branch_sha},
        ):
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=("true",),
                lock_file=self.lock_file,
                baseline_digest_path=self.digest_path,
            )
            wid = sup._default_fetch_work_identity("2026-12-14")
            self.assertEqual(wid.today_branch_sha, good_branch_sha)
            self.assertEqual(wid.eligible_prs, (41, 42))
            recorded = json.loads(pr_log.read_text(encoding="utf-8").strip().splitlines()[-1])
            self.assertIn("--limit", recorded)
            self.assertEqual(recorded[recorded.index("--limit") + 1], "250")

        for bad_sha in ("not-a-hex-sha", "abcd1234", "g" * 40):
            with _PathEnvGuard(fake_bin, {"FAKE_BRANCH_SHA": bad_sha}):
                sup = turbo.TurboSupervisor(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    release_train_cmd=("true",),
                    lock_file=self.lock_file,
                    baseline_digest_path=self.digest_path,
                )
                with self.assertRaises(turbo.WorkIdentityFetchError, msg=f"expected fail-closed for {bad_sha!r}"):
                    sup._default_fetch_work_identity("2026-12-14")

    def test_08_pre_cycle_hooks_align_with_carryover_branch_selection(self) -> None:
        carryover_sha = "c" * 40
        fake_bin = self._write_fake_gh(
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/release/2026-12-13']:\n"
            f"    print(json.dumps({{'object': {{'sha': {carryover_sha!r}}}}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/compare/main...release%2F2026-12-13']:\n"
            "    print(json.dumps({'ahead_by': 2}))\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('HTTP 404 Not Found\\n')\n"
            "sys.exit(1)\n"
        )
        with _PathEnvGuard(fake_bin):
            resolved = helpers.resolve_active_release_branch_for_cst_date(
                "oahcom/AiMemoryBrainArchitecture", "2026-12-14",
            )
        self.assertEqual(resolved, "release/2026-12-13")

        seen_sync: dict[str, Any] = {}
        seen_gate: dict[str, Any] = {}
        summary = helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-14",
            repo_dir=self.tmp,
            resolve_branch_fn=lambda _r, _d: resolved,
            main_sync_fn=lambda **kw: (seen_sync.update(kw), type("R", (), {"action": "in_sync", "pr_number": None})())[1],
            owner_gate_fn=lambda **kw: (seen_gate.update(kw), [])[1],
        )
        self.assertEqual(summary["active_release_branch"], "release/2026-12-13")
        self.assertEqual(seen_sync["active_release_branch"], "release/2026-12-13")
        self.assertEqual(seen_gate["active_release_branch"], "release/2026-12-13")

    def test_09_pre_cycle_hooks_fail_closed_on_empty_or_failing_branch_resolution_and_redact(self) -> None:
        called: list[str] = []
        # Empty/whitespace branch from resolve_branch_fn must fail closed without invoking hooks.
        for bad_branch in ("", "   "):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                res = helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-14",
                    repo_dir=self.tmp,
                    resolve_branch_fn=lambda _r, _d, b=bad_branch: b,
                    main_sync_fn=lambda **_kw: (called.append("sync"), None)[1],
                    owner_gate_fn=lambda **_kw: (called.append("gate"), [])[1],
                )
            self.assertTrue(res["main_sync_blocked"])
            self.assertEqual(res["main_sync"]["action"], "branch_resolve_failed")
            self.assertEqual(res["active_release_branch"], "release/2026-12-14")
        self.assertEqual(called, [])

        # Exception from resolve_branch_fn containing credentials must be caught and redacted.
        secret_exc = RuntimeError(
            "fatal https://:topSecretPass@github.com/o/r Authorization: Basic dXNlcjpwYXNz"
        )
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            res_exc = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-14",
                repo_dir=self.tmp,
                resolve_branch_fn=lambda _r, _d: (_ for _ in ()).throw(secret_exc),
                main_sync_fn=lambda **_kw: (called.append("sync"), None)[1],
            )
        self.assertTrue(res_exc["main_sync_blocked"])
        self.assertEqual(res_exc["main_sync"]["action"], "branch_resolve_failed")
        self.assertEqual(called, [])
        for secret in ("topSecretPass", "dXNlcjpwYXNz"):
            self.assertNotIn(secret, res_exc["main_sync"]["error"])
            self.assertNotIn(secret, err_buf.getvalue())
        self.assertIn("[REDACTED]", res_exc["main_sync"]["error"])
        self.assertIn("[REDACTED]", err_buf.getvalue())

        # Production default path (resolve_branch_fn=None, all hooks None) uses carryover subprocess and redacts errors.
        fake_bin = self._write_fake_gh(
            "import sys\n"
            "sys.stderr.write('https://user:p@ss99@github.com/o/r Authorization: token prodTok77\\n')\n"
            "sys.exit(1)\n"
        )
        err_prod = io.StringIO()
        with _PathEnvGuard(fake_bin), contextlib.redirect_stderr(err_prod):
            res_prod = helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-14",
                repo_dir=self.tmp,
                run_owner_gate=False,
            )
        self.assertTrue(res_prod["main_sync_blocked"])
        self.assertEqual(res_prod["main_sync"]["action"], "branch_resolve_failed")
        for secret in ("p@ss99", "ss99", "prodTok77"):
            self.assertNotIn(secret, res_prod["main_sync"]["error"])
            self.assertNotIn(secret, err_prod.getvalue())

    def test_10_supervisor_run_once_propagates_resolved_hook_branch_to_owner_gate_bg(self) -> None:
        import threading
        for mode in ("explicit", "kwargs"):
            received: list[tuple[str, str | None]] = []
            bg_ran = threading.Event()
            if mode == "explicit":
                def _bg(cst_date: str, active_branch: str | None = None) -> None:
                    received.append((cst_date, active_branch))
                    bg_ran.set()
            else:
                def _bg(cst_date: str, **kwargs: Any) -> None:
                    received.append((cst_date, kwargs.get("active_branch")))
                    bg_ran.set()

            def _run_cycle(_cmd: Any, _d: str) -> tuple[int, str, str]:
                bg_ran.wait(timeout=5.0)
                return 0, json.dumps({"status": "idle", "retry_class": "idle"}), ""

            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=("true",),
                lock_file=self.lock_file,
                baseline_digest_path=self.digest_path,
                health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d, main_sha="a" * 40, today_branch="release/2026-12-13",
                    today_branch_sha="b" * 40, eligible_prs=(),
                ),
                run_cycle_fn=_run_cycle,
                pre_cycle_hooks_fn=lambda _d: {
                    "active_release_branch": "release/2026-12-13",
                    "main_sync": {"action": "in_sync"},
                    "main_sync_blocked": False,
                    "main_sync_wait_mode": "none",
                },
                owner_gate_bg_fn=_bg,
                now_utc_fn=lambda: datetime(2026, 12, 14, 4, 0, tzinfo=CST),
            )
            with contextlib.redirect_stdout(io.StringIO()):
                action, _delay = sup.run_once()
            if sup._owner_gate_thread is not None:
                sup._owner_gate_thread.join(timeout=5.0)
            self.assertEqual(action, "wait_idle")
            self.assertEqual(received, [("2026-12-14", "release/2026-12-13")], msg=f"mode={mode}")

    def test_11_pre_cycle_hooks_reconcile_release_protection_strict_false_before_owner_gate(self) -> None:
        order: list[str] = []
        summary = helpers.run_pre_cycle_governance_hooks(
            repo="oahcom/AiMemoryBrainArchitecture",
            cst_date="2026-12-14",
            repo_dir=self.tmp,
            resolve_branch_fn=lambda _r, _d: "release/2026-12-14",
            main_sync_fn=lambda **_kw: (order.append("main_sync"), type("R", (), {"action": "in_sync", "pr_number": None})())[1],
            reconcile_protection_fn=lambda _r, br, _d: (order.append(f"reconcile:{br}"), {"branch": br, "status": "reconciled", "strict": False})[1],
            owner_gate_fn=lambda **_kw: (order.append("owner_gate"), [])[1],
        )
        self.assertEqual(order, ["main_sync", "reconcile:release/2026-12-14", "owner_gate"])
        self.assertEqual(summary["release_protection"]["status"], "reconciled")
        self.assertFalse(summary["release_protection"]["strict"])

        # Production helper reconciles existing branch with strict=False, locked=False
        from scripts.ci.release_train_github import GitHubCLI
        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate", "rust-gates", "ci-contract"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_rec, \
             contextlib.redirect_stdout(io.StringIO()):
            res_ok = helpers._reconcile_active_release_protection("oahcom/AiMemoryBrainArchitecture", "release/2026-12-14", self.tmp)
        self.assertEqual(res_ok["status"], "reconciled")
        mock_rec.assert_called_once_with("release/2026-12-14", ["pr-gate", "rust-gates", "ci-contract"], locked=False)

        # Failure (e.g. HTTP 403) logs explicitly instead of silently swallowing
        err_buf = io.StringIO()
        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection", side_effect=RuntimeError("HTTP 403 Forbidden")), \
             contextlib.redirect_stderr(err_buf), \
             contextlib.redirect_stdout(io.StringIO()):
            res_err = helpers._reconcile_active_release_protection("oahcom/AiMemoryBrainArchitecture", "release/2026-12-14", self.tmp)
        self.assertEqual(res_err["status"], "error")
        self.assertIn("release branch protection reconcile failed", err_buf.getvalue())


class TestLockContentionClassification(unittest.TestCase):
    def test_blocked_and_cas_contention_path_not_misclassified_as_lock_contention(self) -> None:
        """Regression: 'blocked' ('lock' substring) + file path containing 'contention' must not trigger lock_contention."""
        prod_reason = (
            "Release rejected by owner(s): C, E; "
            "#4167: cherry_pick_blocked_by_missing_ancestor; "
            "#3918: merge_back_conflict_with_release_branch: "
            "03-memory-brain/canonical-version-layout-cas-contention-and-asof-pagination-contract.md"
        )
        ejected = [
            {"number": 4167, "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True},
            {
                "number": 3918,
                "reason": "merge_back_conflict_with_release_branch: 03-memory-brain/canonical-version-layout-cas-contention-and-asof-pagination-contract.md",
                "transient": False,
            },
        ]
        rc, after, blk = helpers.classify_retry_outcome_impl(
            status="blocked",
            promoted=False,
            partial_batch=True,
            ejected=ejected,
            blocking_reason=prod_reason,
        )
        self.assertEqual((rc, after, blk), ("blocked_permanent", 300, "owner_rejected"))

        # Even without owner rejection or ejected items, blocked + cas-contention path must not be lock_contention
        reason_without_owner = (
            "#4167: cherry_pick_blocked_by_missing_ancestor; "
            "#3918: merge_back_conflict_with_release_branch: "
            "03-memory-brain/canonical-version-layout-cas-contention-and-asof-pagination-contract.md"
        )
        rc2, after2, blk2 = helpers.classify_retry_outcome_impl(
            status="blocked",
            promoted=False,
            ejected=ejected,
            blocking_reason=reason_without_owner,
        )
        self.assertEqual((rc2, after2, blk2), ("blocked_permanent", 120, "ejected_prs"))

        rc3, after3, blk3 = helpers.classify_retry_outcome_impl(
            status="blocked",
            promoted=False,
            ejected=(),
            blocking_reason=reason_without_owner,
        )
        self.assertNotEqual(blk3, "lock_contention")
        self.assertEqual((rc3, after3, blk3), ("blocked_permanent", 300, "owner_rejected"))

        # Kebab-case filename containing 'lock-contention' must also not trigger lock_contention
        rc4, _after4, blk4 = helpers.classify_retry_outcome_impl(
            status="blocked",
            promoted=False,
            ejected=(),
            blocking_reason="merge_back_conflict_with_release_branch: 03-memory-brain/lock-contention-contract.md",
        )
        self.assertNotEqual(blk4, "lock_contention")

    def test_real_lock_contention_signals_classified_as_lock_contention(self) -> None:
        """Positive cases: explicit structured lock signals and real runtime lock contention errors still map to lock_contention."""
        positive_cases = [
            ("blocked", "", "lock_contention"),
            ("blocked", "", "lock_timeout: repo lock unavailable"),
            ("blocked", "", "lock_held by pid 4242"),
            ("blocked", "", "lock_busy"),
            ("failed", "", "Another release train is already running (/var/tmp/release-train.lock) after 30s wait"),
            ("failed", "", "Timed out after 60.0s waiting for repo lock: /tmp/repo.lock"),
            ("blocked", "", "Watchdog alert: release train lock /tmp/release-train.lock held for 15000s (> 14400s)"),
            ("blocked", "", "release train lock is held by another worker."),
            ("blocked", "", "lock file is busy."),
            ("blocked", "", "contention on repo lock"),
            ("blocked", "", "failed to acquire attempt state lock"),
            ("blocked", "LockContentionError", "opaque error text"),
            ("failed", "LockTimeoutError", "opaque error text"),
        ]
        for status, error_type, reason in positive_cases:
            with self.subTest(status=status, error_type=error_type, reason=reason):
                rc, after, blk = helpers.classify_retry_outcome_impl(
                    status=status,
                    promoted=False,
                    error_type=error_type,
                    blocking_reason=reason,
                )
                self.assertEqual((rc, after, blk), ("blocked_transient", 60, "lock_contention"))


if __name__ == "__main__":
    unittest.main()
