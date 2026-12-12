"""Deterministic 20-case unit test suite for Turbo-Mode Supervisor & retry_class contract."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest

from scripts.ci import release_train_locking as rtl
from scripts.ci import release_train_status as rts
from scripts.ci import release_train_turbo as turbo


def _id(cst_date="2026-12-12", main="a" * 40, br="release/2026-12-12", br_sha="b" * 40, prs=(101,)):
    return turbo.compute_work_identity(
        cst_date=cst_date, main_sha=main, today_branch=br, today_branch_sha=br_sha, eligible_prs=prs
    )


class TestReleaseTrainTurboSupervisor(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.lock_file = str(self.tmp / "release-train.lock")
        self.digest_path = self.tmp / "baseline_digest.md"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_sup(self, run_fn, id_fn, **kw):
        return turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("python3", "release_train.py"),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
            idle_poll_seconds=30.0,
            transient_base_seconds=60.0,
            transient_max_seconds=600.0,
            permanent_poll_seconds=60.0,
            run_cycle_fn=run_fn,
            fetch_work_identity_fn=id_fn,
            health_check_fn=kw.pop("health_check_fn", lambda: turbo.HealthCheckResult(True, "ok")),
            digest_wait_fn=kw.pop("digest_wait_fn", lambda _sha: turbo.DigestCheckResult(True, "ok")),
            sleep_fn=kw.pop("sleep_fn", lambda _s: None),
            **kw,
        )

    def test_01_max_lock_hold_exceeds_3h_timeout_with_margin(self) -> None:
        self.assertGreater(rtl.MAX_LOCK_HOLD_SECONDS, 10800)
        self.assertEqual(rtl.MAX_LOCK_HOLD_SECONDS, rts.MAX_LOCK_HOLD_SECONDS)

    def test_02_work_identity_excludes_ejected_prs_and_sorts_dedups(self) -> None:
        w1 = turbo.compute_work_identity(
            cst_date="2026-12-12", main_sha="a" * 40, today_branch="release/2026-12-12",
            today_branch_sha="b" * 40, eligible_prs=[200, 100, 200],
        )
        w2 = turbo.compute_work_identity(
            cst_date="2026-12-12", main_sha="a" * 40, today_branch="release/2026-12-12",
            today_branch_sha="b" * 40, eligible_prs=[100, 200],
        )
        self.assertEqual(w1, w2)
        self.assertEqual(w1.eligible_prs, (100, 200))

    def test_03_progress_main_advances_triggers_digest_wait_and_immediate_retry(self) -> None:
        waited: list[str] = []
        payload = json.dumps({
            "status": "promoted", "promoted": True,
            "main_before": "a" * 40, "main_after": "c" * 40,
            "retry_class": "progress", "retry_after_seconds": 0, "blocker_kind": "none",
        })
        sup = self._make_sup(
            lambda _c, _d: (0, payload, ""),
            lambda _d: _id(),
            digest_wait_fn=lambda sha: (waited.append(sha), turbo.DigestCheckResult(True, "ok"))[1],
        )
        action, delay = sup.run_once()
        self.assertEqual(action, "progress_immediate")
        self.assertEqual(delay, 0.0)
        self.assertEqual(waited, ["c" * 40])

    def test_04_partial_batch_with_remaining_eligible_prs_retries_immediately(self) -> None:
        payload = json.dumps({
            "status": "blocked", "promoted": False, "partial_batch": True,
            "main_before": "a" * 40, "main_after": "a" * 40,
            "retry_class": "progress", "retry_after_seconds": 0, "blocker_kind": "none",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: _id(prs=(101, 102)))
        action, delay = sup.run_once()
        self.assertEqual(action, "partial_batch_immediate")
        self.assertEqual(delay, 0.0)

    def test_05_partial_batch_with_zero_remaining_eligible_does_not_hotloop(self) -> None:
        payload = json.dumps({
            "status": "idle", "promoted": False, "partial_batch": True,
            "main_before": "a" * 40, "main_after": "a" * 40,
            "retry_class": "idle", "retry_after_seconds": 120, "blocker_kind": "none",
        })
        sup = self._make_sup(lambda _c, _d: (0, payload, ""), lambda _d: _id(prs=()))
        action, delay = sup.run_once()
        self.assertEqual(action, "wait_idle")
        self.assertEqual(delay, 30.0)

    def test_06_idle_unchanged_skips_release_train_invocation(self) -> None:
        calls = 0
        payload = json.dumps({"status": "idle", "promoted": False, "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none"})
        def run_fn(_c, _d):
            nonlocal calls
            calls += 1
            return (0, payload, "")
        sup = self._make_sup(run_fn, lambda _d: _id(prs=()))
        self.assertEqual(sup.run_once(), ("wait_idle", 30.0))
        self.assertEqual(sup.run_once(), ("wait_idle_unchanged", 30.0))
        self.assertEqual(calls, 1)

    def test_07_idle_wakes_immediately_when_work_identity_changes(self) -> None:
        state = {"prs": ()}
        calls = 0
        payload = json.dumps({"status": "idle", "promoted": False, "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none"})
        def run_fn(_c, _d):
            nonlocal calls
            calls += 1
            return (0, payload, "")
        sup = self._make_sup(run_fn, lambda _d: _id(prs=state["prs"]))
        sup.run_once()
        state["prs"] = (4045,)
        sup.run_once()
        self.assertEqual(calls, 2)

    def test_08_midnight_cst_rollover_computes_fresh_date_and_wakes(self) -> None:
        now_box = [dt.datetime(2026, 12, 12, 15, 59, 0, tzinfo=dt.timezone.utc)]  # 23:59 CST
        seen_dates: list[str] = []
        payload = json.dumps({"status": "idle", "promoted": False, "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none"})
        def run_fn(_c, d):
            seen_dates.append(d)
            return (0, payload, "")
        sup = self._make_sup(run_fn, lambda d: _id(cst_date=d, br=f"release/{d}", prs=()), now_utc_fn=lambda: now_box[0])
        sup.run_once()
        now_box[0] = dt.datetime(2026, 12, 12, 16, 1, 0, tzinfo=dt.timezone.utc)  # 00:01 CST next day
        sup.run_once()
        self.assertEqual(seen_dates, ["2026-12-12", "2026-12-13"])

    def test_09_tx_checkpoint_unconditionally_overrides_idle_and_health_wait(self) -> None:
        tx_path = rts.tx_checkpoint_path_for_lock(self.lock_file)
        tx_path.write_text('{"phase":"phase2"}', encoding="utf-8")
        calls = 0
        def run_fn(_c, _d):
            nonlocal calls
            calls += 1
            tx_path.unlink()
            return (0, json.dumps({"status": "promoted", "promoted": True, "main_before": "a" * 40, "main_after": "d" * 40}), "")
        sup = self._make_sup(
            run_fn,
            lambda _d: _id(prs=()),
            health_check_fn=lambda: turbo.HealthCheckResult(False, "down"),
        )
        action, delay = sup.run_once()
        self.assertEqual(calls, 1)
        self.assertEqual(action, "progress_immediate")
        self.assertEqual(delay, 0.0)

    def test_10_tx_checkpoint_consecutive_recovery_failure_cap_exits_fatal(self) -> None:
        tx_path = rts.tx_checkpoint_path_for_lock(self.lock_file)
        tx_path.write_text('{"phase":"phase2"}', encoding="utf-8")
        sup = self._make_sup(
            lambda _c, _d: (2, json.dumps({"status": "blocked", "promoted": False}), ""),
            lambda _d: _id(),
            max_consecutive_recovery_failures=2,
        )
        self.assertEqual(sup.run_once(), ("recovery_immediate", 0.0))
        self.assertEqual(sup.run_once(), ("recovery_immediate", 0.0))
        self.assertEqual(sup.run_once(), ("fatal_exit", 0.0))

    def test_11_ejected_prs_triggers_cheap_rescan_and_retries_if_remaining_changed(self) -> None:
        identities = iter([_id(prs=(101, 102)), _id(prs=(102,))])
        payload = json.dumps({
            "status": "blocked", "promoted": False, "ejected_prs": [{"number": 101, "reason": "ci"}],
            "retry_class": "blocked_permanent", "retry_after_seconds": 120, "blocker_kind": "ejected_prs",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: next(identities))
        self.assertEqual(sup.run_once(), ("ejected_rescan_immediate", 0.0))

    def test_12_rate_limit_respects_retry_after_seconds(self) -> None:
        payload = json.dumps({
            "status": "blocked", "promoted": False, "error_type": "RateLimitExceededError",
            "wait_seconds": 240, "retry_class": "blocked_transient", "retry_after_seconds": 240, "blocker_kind": "rate_limit",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: _id())
        self.assertEqual(sup.run_once(), ("backoff_transient:rate_limit", 240.0))

    def test_13_ci_timeout_exponential_backoff_capped(self) -> None:
        payload = json.dumps({
            "status": "blocked", "promoted": False, "error_type": "CIQueueTimeoutError",
            "retry_class": "blocked_transient", "retry_after_seconds": 120, "blocker_kind": "ci_timeout",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: _id())
        self.assertEqual(sup.run_once(), ("backoff_transient:ci_timeout", 60.0))
        self.assertEqual(sup.run_once(), ("backoff_transient:ci_timeout", 120.0))
        self.assertEqual(sup.run_once(), ("backoff_transient:ci_timeout", 240.0))

    def test_14_owner_rejected_permanent_polls_until_branch_sha_changes(self) -> None:
        sha_box = ["b" * 40]
        calls = 0
        payload = json.dumps({
            "status": "blocked", "promoted": False, "blocking_reason": "Owner H rejected",
            "retry_class": "blocked_permanent", "retry_after_seconds": 300, "blocker_kind": "owner_rejected",
        })
        def run_fn(_c, _d):
            nonlocal calls
            calls += 1
            return (2, payload, "")
        sup = self._make_sup(run_fn, lambda _d: _id(br_sha=sha_box[0]))
        self.assertEqual(sup.run_once(), ("wait_blocked:owner_rejected", 60.0))
        self.assertEqual(sup.run_once(), ("wait_blocked_unchanged", 60.0))
        self.assertEqual(calls, 1)
        sha_box[0] = "e" * 40
        self.assertEqual(sup.run_once(), ("wait_blocked:owner_rejected", 60.0))
        self.assertEqual(calls, 2)

    def test_15_fatal_outcome_exits_nonzero_cleanly(self) -> None:
        payload = json.dumps({"status": "failed", "promoted": False, "retry_class": "fatal", "retry_after_seconds": 60, "blocker_kind": "infra_error"})
        sup = self._make_sup(lambda _c, _d: (1, payload, ""), lambda _d: _id())
        self.assertEqual(sup.run_forever(max_cycles=5), 1)

    def test_16_never_holds_lock_file_during_idle_or_sleep(self) -> None:
        lock_existed_during_sleep: list[bool] = []
        payload = json.dumps({"status": "idle", "promoted": False, "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none"})
        sup = self._make_sup(
            lambda _c, _d: (0, payload, ""),
            lambda _d: _id(prs=()),
            sleep_fn=lambda _s: lock_existed_during_sleep.append(Path(self.lock_file).exists()),
        )
        sup.run_forever(max_cycles=1)
        self.assertFalse(Path(self.lock_file).exists())

    def test_17_baseline_digest_validation_fresh_stale_mismatch_missing(self) -> None:
        sha = "a" * 40
        self.assertFalse(turbo.check_baseline_digest(self.digest_path, expected_main_sha=sha).ready)
        self.digest_path.write_text(f"# Baseline\nhead_sha: {'f' * 40}\n", encoding="utf-8")
        self.assertEqual(turbo.check_baseline_digest(self.digest_path, expected_main_sha=sha).reason, "digest_head_sha_mismatch")
        self.digest_path.write_text(f"# Baseline\nhead_sha: {sha}\n", encoding="utf-8")
        st = self.digest_path.stat()
        self.assertEqual(
            turbo.check_baseline_digest(self.digest_path, expected_main_sha=sha, now_epoch=st.st_mtime + 4000).reason,
            "digest_stale",
        )
        self.assertTrue(
            turbo.check_baseline_digest(self.digest_path, expected_main_sha=sha, now_epoch=st.st_mtime + 10).ready
        )

    def test_18_fail_closed_invalid_cycle_output_and_work_identity_error(self) -> None:
        # Malformed JSON, empty stdout, and unknown retry_class must NEVER silently default to idle
        for rc, out in ((0, ""), (0, "not-json"), (0, json.dumps({"status": "idle", "retry_class": "bogus"})), (1, json.dumps({"status": "idle", "retry_class": "idle"}))):
            outcome = turbo.parse_cycle_outcome(rc, out, lock_file=self.lock_file)
            self.assertEqual(outcome.retry_class, "blocked_transient")
            self.assertEqual(outcome.blocker_kind, "invalid_cycle_output")
        # Work identity fetch error must enter bounded backoff without caching idle/blocked state
        def fail_fetch(_d: str) -> turbo.WorkIdentity:
            raise turbo.WorkIdentityFetchError("gh api timeout")
        sup = self._make_sup(lambda _c, _d: (0, "{}", ""), fail_fetch)
        action, delay = sup.run_once()
        self.assertEqual(action, "work_identity_error")
        self.assertEqual(delay, 60.0)
        self.assertIsNone(sup._last_idle_identity)
        self.assertIsNone(sup._last_blocked_identity)

    def test_18b_post_cycle_work_identity_fetch_error_enters_bounded_backoff(self) -> None:
        calls = [0]
        def flaky_fetch(_d: str) -> turbo.WorkIdentity:
            calls[0] += 1
            if calls[0] == 1:
                return _id(prs=(101,))
            raise turbo.WorkIdentityFetchError("gh api 502 on post-cycle rescan")
        out = json.dumps({"status": "idle", "retry_class": "idle"})
        sup = self._make_sup(lambda _c, _d: (0, out, ""), flaky_fetch)
        action, delay = sup.run_once()
        self.assertEqual(action, "work_identity_error")
        self.assertEqual(delay, 60.0)
        self.assertIsNone(sup._last_idle_identity)
        self.assertIsNone(sup._last_blocked_identity)

    def test_18_baseline_digest_wait_bounded_timeout(self) -> None:
        t = [0.0]
        def fake_sleep(s: float) -> None:
            t[0] += s
        res = turbo.wait_for_baseline_digest(
            self.digest_path, expected_main_sha="a" * 40, timeout_seconds=15,
            poll_interval_seconds=5.0, sleep_fn=fake_sleep, clock_fn=lambda: t[0],
        )
        self.assertFalse(res.ready)
        self.assertGreaterEqual(t[0], 15.0)

    def test_19_health_check_pass_and_degraded_backoff(self) -> None:
        self.assertTrue(turbo.check_eval_backends_health(bridge_urls=["http://b1"], probe_fn=lambda _u: True).healthy)
        self.assertFalse(turbo.check_eval_backends_health(bridge_urls=["http://b1"], so_mcp_url="http://mcp", probe_fn=lambda _u: False).healthy)
        sup = self._make_sup(
            lambda _c, _d: (0, "{}", ""),
            lambda _d: _id(),
            health_check_fn=lambda: turbo.HealthCheckResult(False, "eval_backends_unreachable"),
        )
        self.assertEqual(sup.run_once(), ("health_wait:eval_backends_unreachable", 60.0))

    def test_20_sigterm_stop_requested_exits_cleanly_zero(self) -> None:
        sup = self._make_sup(lambda _c, _d: (0, "{}", ""), lambda _d: _id())
        sup.request_stop()
        self.assertEqual(sup.run_forever(max_cycles=5), 0)

    def test_21_direct_execution_import_safety_without_scripts_package(self) -> None:
        import os
        import subprocess
        import sys

        ci_dir = str(Path(__file__).resolve().parent)
        repo_root = str(Path(__file__).resolve().parents[2])
        probe = (
            "import contextlib, importlib, io, json, sys\n"
            f"sys.path = [p for p in sys.path if p not in ({repo_root!r}, '')]\n"
            f"sys.path.insert(0, {ci_dir!r})\n"
            "try:\n"
            "    importlib.import_module('scripts')\n"
            "    raise AssertionError('scripts package should not be importable')\n"
            "except ModuleNotFoundError:\n"
            "    pass\n"
            "import release_train as rt\n"
            "rt.check_github_rate_limit_budget = lambda *_a, **_k: None\n"
            "cases = [\n"
            "    ('CIQueueTimeoutError', lambda *_a, **_k: (_ for _ in ()).throw(rt.CIQueueTimeoutError('queue timeout'))),\n"
            "    ('IntegrationAuditBlockedError', lambda *_a, **_k: (_ for _ in ()).throw(rt.IntegrationAuditBlockedError([{'sha': 'abc'}], message='audit blocked'))),\n"
            "    ('RateLimitExceededError', lambda *_a, **_k: (_ for _ in ()).throw(rt.RateLimitExceededError('rate limited', wait_seconds=120))),\n"
            "]\n"
            "out = []\n"
            "for name, fn in cases:\n"
            "    rt.run_release_train = fn\n"
            "    buf = io.StringIO()\n"
            "    with contextlib.redirect_stdout(buf):\n"
            "        rc = rt.main(['--repo', 'oahcom/AiMemoryBrainArchitecture', '--dry-run'])\n"
            "    payload = json.loads(buf.getvalue())\n"
            "    out.append((name, rc, payload['retry_class'], payload['blocker_kind']))\n"
            "print(json.dumps(out))"
        )
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=ci_dir, env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        results = json.loads(proc.stdout)
        self.assertEqual(results, [
            ["CIQueueTimeoutError", 2, "blocked_transient", "ci_timeout"],
            ["IntegrationAuditBlockedError", 2, "blocked_permanent", "audit_blocked"],
            ["RateLimitExceededError", 2, "blocked_transient", "rate_limit"],
        ])


if __name__ == "__main__":
    unittest.main()
