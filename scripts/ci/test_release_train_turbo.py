"""Deterministic 20-case unit test suite for Turbo-Mode Supervisor & retry_class contract."""
from __future__ import annotations

import datetime as dt
import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
import tempfile
import unittest

from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import chatgpt_eval_dispatch as eval_dispatch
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

    def test_21_valid_retry_classes_single_source_and_parse_roundtrip_all_branches(self) -> None:
        self.assertIs(turbo.VALID_RETRY_CLASSES, turbo_helpers.VALID_RETRY_CLASSES)
        self.assertIn("progress", turbo.VALID_RETRY_CLASSES)
        cases = [
            (0, {"status": "promoted", "promoted": True, "main_before": "a" * 40, "main_after": "b" * 40}, "progress", "none"),
            (0, {"status": "idle", "promoted": False}, "idle", "none"),
            (0, {"status": "promoted", "retry_class": "immediate", "retry_after_seconds": 0, "blocker_kind": "none"}, "immediate", "none"),
            (2, {"status": "blocked", "promoted": False, "error_type": "RateLimitExceededError", "wait_seconds": 180}, "blocked_transient", "rate_limit"),
            (2, {"status": "blocked", "promoted": False, "error_type": "CIQueueTimeoutError"}, "blocked_transient", "ci_timeout"),
            (2, {"status": "blocked", "promoted": False, "error_type": "IntegrationAuditBlockedError"}, "blocked_permanent", "audit_blocked"),
            (2, {"status": "blocked", "promoted": False, "blocking_reason": "Owner B rejected"}, "blocked_permanent", "owner_rejected"),
            (2, {"status": "blocked", "promoted": False, "ejected_prs": [{"number": 101, "reason": "conflict"}]}, "blocked_permanent", "ejected_prs"),
            (2, {"status": "blocked", "promoted": False, "retry_class": "recovery_required", "retry_after_seconds": 0, "blocker_kind": "phase2_recovery"}, "recovery_required", "phase2_recovery"),
            (1, {"status": "failed", "promoted": False}, "fatal", "infra_error"),
        ]
        for rc, summary, expected_rc, expected_blocker in cases:
            if "retry_class" not in summary:
                cls, after, blk = turbo.classify_retry_outcome(
                    status=summary["status"],
                    promoted=bool(summary.get("promoted")),
                    main_before=str(summary.get("main_before") or ""),
                    main_after=str(summary.get("main_after") or ""),
                    ejected=summary.get("ejected_prs") or (),
                    blocking_reason=str(summary.get("blocking_reason") or ""),
                    error_type=str(summary.get("error_type") or ""),
                    wait_seconds=summary.get("wait_seconds"),
                )
                payload = dict(summary, retry_class=cls, retry_after_seconds=after, blocker_kind=blk)
            else:
                payload = dict(summary)
            outcome = turbo.parse_cycle_outcome(rc, f"log line\n{json.dumps(payload)}\n", lock_file=self.lock_file)
            self.assertEqual(outcome.retry_class, expected_rc, msg=f"failed for {payload}")
            self.assertEqual(outcome.blocker_kind, expected_blocker, msg=f"failed for {payload}")

    def test_22_transient_only_ejected_not_classified_as_blocked_permanent(self) -> None:
        transient_only = [{"number": 4029, "reason": "cherry_pick_blocked_by_missing_ancestor", "transient": True}]
        rc, after, blk = turbo.classify_retry_outcome(
            status="blocked", promoted=False, ejected=transient_only,
            blocking_reason="#4029: cherry_pick_blocked_by_missing_ancestor",
        )
        self.assertEqual(rc, "blocked_transient")
        self.assertEqual(blk, "transient_replay_blocked")
        self.assertGreater(after, 0)

        rc_pb, after_pb, blk_pb = turbo.classify_retry_outcome(
            status="blocked", promoted=False, partial_batch=True, ejected=transient_only,
            blocking_reason="#4029: cherry_pick_blocked_by_missing_ancestor",
        )
        self.assertEqual((rc_pb, after_pb, blk_pb), ("progress", 0, "none"))

        mixed = transient_only + [{"number": 5002, "reason": "cherry_pick_conflict_after_main_hotfix"}]
        rc_mix, _after_mix, blk_mix = turbo.classify_retry_outcome(
            status="blocked", promoted=False, ejected=mixed,
            blocking_reason="#5002: cherry_pick_conflict_after_main_hotfix",
        )
        self.assertEqual((rc_mix, blk_mix), ("blocked_permanent", "ejected_prs"))

    def test_23_baseline_digest_default_path_aligned_with_eval_dispatch(self) -> None:
        self.assertEqual(turbo.DEFAULT_BASELINE_DIGEST_PATH, "/var/lib/aimba/baseline_digest.md")
        self.assertEqual(turbo.DEFAULT_BASELINE_DIGEST_PATH, eval_dispatch.DEFAULT_BASELINE_DIGEST_PATH)

    def test_24_default_run_cycle_streams_stdout_and_propagates_sigterm_to_process_group(self) -> None:
        script = self.tmp / "emit_cycle.py"
        script.write_text(
            "import json, sys\n"
            "print('streaming progress line', flush=True)\n"
            "print(json.dumps({'status': 'promoted', 'promoted': True, 'retry_class': 'progress', 'retry_after_seconds': 0, 'blocker_kind': 'none'}), flush=True)\n",
            encoding="utf-8",
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(script)),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc, out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-13")
        self.assertEqual(rc, 0)
        self.assertIn("streaming progress line", buf.getvalue())
        outcome = turbo.parse_cycle_outcome(rc, out, lock_file=self.lock_file)
        self.assertEqual(outcome.retry_class, "progress")

        sleeper = self.tmp / "sleep_cycle.py"
        sleeper.write_text(
            "import signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda s, f: sys.exit(143))\n"
            "print('READY', flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        sup2 = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(sleeper)),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        result_box: list[int] = []

        def _runner() -> None:
            rc2, _out2, _err2 = sup2._default_run_cycle(sup2.release_train_cmd, "2026-12-13")
            result_box.append(rc2)

        t = threading.Thread(target=_runner, daemon=True)
        t.start()
        deadline = time.monotonic() + 5.0
        while sup2._active_proc is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIsNotNone(sup2._active_proc)
        sup2.request_stop(signal.SIGTERM)
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(len(result_box), 1)
        self.assertNotEqual(result_box[0], 0)

    def test_25_structured_transition_logs_emitted_on_run_once(self) -> None:
        payload = json.dumps({
            "status": "idle", "promoted": False,
            "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none",
        })
        sup = self._make_sup(lambda _c, _d: (0, payload, ""), lambda _d: _id(prs=()))
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sup.run_once()
        out = buf.getvalue()
        self.assertIn("event=cycle_start", out)
        self.assertIn("event=cycle_end", out)
        self.assertIn("action=wait_idle", out)
        self.assertIn("retry_class=idle", out)
        self.assertIn("blocker_kind=none", out)
        self.assertIn("sleep_seconds=30.0", out)
        self.assertIn("exit_code=0", out)

    def test_26_main_thread_sigterm_signal_handler_reentry_does_not_deadlock(self) -> None:
        sleeper = self.tmp / "sleep_reentry.py"
        sleeper.write_text(
            "import signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda s, f: sys.exit(143))\n"
            "print('READY', flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(sleeper)),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        prev_handler = signal.getsignal(signal.SIGTERM)

        def _send_sigterm_to_self() -> None:
            deadline = time.monotonic() + 5.0
            while sup._active_proc is None and time.monotonic() < deadline:
                time.sleep(0.02)
            os.kill(os.getpid(), signal.SIGTERM)

        signal.signal(signal.SIGTERM, lambda signum, _frame: sup.request_stop(signum))
        sender = threading.Thread(target=_send_sigterm_to_self, daemon=True)
        sender.start()
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc, _out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-13")
        finally:
            signal.signal(signal.SIGTERM, prev_handler)
            sender.join(timeout=5.0)
        self.assertTrue(sup._stop_requested)
        self.assertIsNone(sup._active_proc)
        self.assertNotEqual(rc, 0)

    def test_27_default_run_cycle_handles_non_utf8_bytes_without_crashing(self) -> None:
        script = self.tmp / "non_utf8_cycle.py"
        script.write_text(
            "import json, sys\n"
            "sys.stdout.buffer.write(b'\\xff\\xfe invalid bytes\\n')\n"
            "sys.stdout.buffer.flush()\n"
            "print(json.dumps({'status': 'idle', 'promoted': False, 'retry_class': 'idle', 'retry_after_seconds': 30, 'blocker_kind': 'none'}), flush=True)\n",
            encoding="utf-8",
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(script)),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc, out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-13")
        self.assertEqual(rc, 0)
        self.assertIn("\ufffd", out)
        outcome = turbo.parse_cycle_outcome(rc, out, lock_file=self.lock_file)
        self.assertEqual(outcome.retry_class, "idle")

    def test_28_leader_exits_early_grandchild_holding_stdout_terminated_by_sigterm(self) -> None:
        pid_file = self.tmp / "grandchild.pid"
        grandchild = self.tmp / "grandchild.py"
        grandchild.write_text(
            "import os, signal, sys, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, lambda s, f: sys.exit(143))\n"
            f"Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
            "print('GRANDCHILD_READY', flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        leader = self.tmp / "leader_exit_early.py"
        leader.write_text(
            "import subprocess, sys\n"
            f"subprocess.Popen([sys.executable, {str(grandchild)!r}])\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(leader)),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )

        def _wait_for_zombie_leader_then_stop() -> None:
            deadline = time.monotonic() + 5.0
            while (sup._active_proc is None or not pid_file.exists()) and time.monotonic() < deadline:
                time.sleep(0.02)
            proc = sup._active_proc
            if proc is not None:
                stat_path = Path(f"/proc/{proc.pid}/stat")
                while time.monotonic() < deadline and stat_path.exists():
                    try:
                        if ") Z " in stat_path.read_text(encoding="utf-8", errors="replace"):
                            break
                    except OSError:
                        break
                    time.sleep(0.02)
            sup.request_stop(signal.SIGTERM)

        stopper = threading.Thread(target=_wait_for_zombie_leader_then_stop, daemon=True)
        stopper.start()
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            _rc, out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-13")
        elapsed = time.monotonic() - t0
        stopper.join(timeout=5.0)

        self.assertLess(elapsed, 5.0)
        self.assertIn("GRANDCHILD_READY", out)
        self.assertIsNone(sup._active_proc)
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"grandchild PID {gc_pid} survived SIGTERM as orphan")

    def test_29_leader_exits_after_spawning_detached_stdout_grandchild_no_orphan_left(self) -> None:
        pid_file = self.tmp / "orphan_gc.pid"
        grandchild = self.tmp / "orphan_gc.py"
        grandchild.write_text(
            "import os, signal, sys, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, lambda s, f: sys.exit(143))\n"
            f"Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        leader = self.tmp / "leader_spawn_detached_gc.py"
        leader.write_text(
            "import json, subprocess, sys, time\n"
            "from pathlib import Path\n"
            f"subprocess.Popen([sys.executable, {str(grandchild)!r}], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"deadline = time.monotonic() + 5.0\n"
            f"while not Path({str(pid_file)!r}).exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.02)\n"
            "print(json.dumps({'status': 'idle', 'promoted': False, 'retry_class': 'idle', 'retry_after_seconds': 30, 'blocker_kind': 'none'}), flush=True)\n"
            "sys.exit(0)\n",
            encoding="utf-8",
        )
        active_box: list[object] = [None]
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            rc, out, _err = turbo_helpers.run_cycle_streaming(
                [sys.executable, str(leader)],
                set_active_proc=lambda p: active_box.__setitem__(0, p),
                is_stop_requested=lambda: False,
                stop_grace_seconds=0.5,
            )
        elapsed = time.monotonic() - t0
        self.assertEqual(rc, 0)
        self.assertLess(elapsed, 5.0)
        self.assertIsNone(active_box[0])
        self.assertEqual(turbo.parse_cycle_outcome(rc, out, lock_file=self.lock_file).retry_class, "idle")
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"detached-stdout grandchild PID {gc_pid} survived as orphan")

    def test_30_sigterm_ignoring_grandchild_holding_stdout_escalates_to_sigkill(self) -> None:
        pid_file = self.tmp / "stubborn_gc.pid"
        grandchild = self.tmp / "stubborn_gc.py"
        grandchild.write_text(
            "import os, signal, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"Path({str(pid_file)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
            "print('STUBBORN_READY', flush=True)\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        leader = self.tmp / "leader_stubborn.py"
        leader.write_text(
            "import signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"subprocess.Popen([sys.executable, {str(grandchild)!r}])\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        stop_flag = [False]
        active_box: list[object] = [None]

        def _trigger_stop() -> None:
            deadline = time.monotonic() + 5.0
            while (active_box[0] is None or not pid_file.exists()) and time.monotonic() < deadline:
                time.sleep(0.02)
            stop_flag[0] = True
            turbo_helpers.signal_process_group(active_box[0], signal.SIGTERM)

        stopper = threading.Thread(target=_trigger_stop, daemon=True)
        stopper.start()
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            rc, out, _err = turbo_helpers.run_cycle_streaming(
                [sys.executable, str(leader)],
                set_active_proc=lambda p: active_box.__setitem__(0, p),
                is_stop_requested=lambda: stop_flag[0],
                stop_grace_seconds=0.4,
                poll_interval_seconds=0.05,
            )
        elapsed = time.monotonic() - t0
        stopper.join(timeout=5.0)

        self.assertLess(elapsed, 5.0)
        self.assertIn("STUBBORN_READY", out)
        self.assertIsNone(active_box[0])
        self.assertNotEqual(rc, 0)
        gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"SIGTERM-ignoring grandchild PID {gc_pid} survived SIGKILL escalation")

    def test_31_closed_stdout_sigterm_ignoring_leader_escalates_to_sigkill_during_wait(self) -> None:
        closed_marker = self.tmp / "stdout_closed.flag"
        child = self.tmp / "close_stdout_and_hang.py"
        child.write_text(
            "import os, signal, time\n"
            "from pathlib import Path\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "print('BEFORE_CLOSE', flush=True)\n"
            "os.close(1)\n"
            f"Path({str(closed_marker)!r}).write_text(str(os.getpid()), encoding='utf-8')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        stop_flag = [False]
        active_box: list[object] = [None]

        def _trigger_stop_after_eof() -> None:
            deadline = time.monotonic() + 5.0
            while (active_box[0] is None or not closed_marker.exists()) and time.monotonic() < deadline:
                time.sleep(0.02)
            # Give run_cycle_streaming time to observe EOF and enter the post-EOF wait loop
            time.sleep(0.15)
            stop_flag[0] = True
            turbo_helpers.signal_process_group(active_box[0], signal.SIGTERM)

        stopper = threading.Thread(target=_trigger_stop_after_eof, daemon=True)
        stopper.start()
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()):
            rc, out, _err = turbo_helpers.run_cycle_streaming(
                [sys.executable, str(child)],
                set_active_proc=lambda p: active_box.__setitem__(0, p),
                is_stop_requested=lambda: stop_flag[0],
                stop_grace_seconds=0.4,
                poll_interval_seconds=0.05,
            )
        elapsed = time.monotonic() - t0
        stopper.join(timeout=5.0)

        self.assertLess(elapsed, 5.0)
        self.assertIn("BEFORE_CLOSE", out)
        self.assertIsNone(active_box[0])
        self.assertNotEqual(rc, 0)
        child_pid = int(closed_marker.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"closed-stdout leader PID {child_pid} survived SIGKILL escalation")

    def test_32_default_run_cycle_does_not_force_release_date_flag(self) -> None:
        script = self.tmp / "echo_argv.py"
        script.write_text(
            "import json, sys\n"
            "print(json.dumps({'status': 'idle', 'promoted': False, 'argv': sys.argv[1:]}), flush=True)\n",
            encoding="utf-8",
        )
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=(sys.executable, str(script), "--repo", "oahcom/AiMemoryBrainArchitecture"),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rc, out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-14")
        self.assertEqual(rc, 0)
        parsed = json.loads(out.strip())
        self.assertNotIn("--release-date", parsed["argv"])
        self.assertEqual(parsed["argv"], ["--repo", "oahcom/AiMemoryBrainArchitecture"])

    def test_33_default_fetch_work_identity_aligns_with_carryover_and_skips_missing_branch(self) -> None:
        main_sha = "1" * 40
        carryover_sha = "2" * 40
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir()
        gh_path = fake_bin / "gh"
        pr_log = self.tmp / "pr_list_calls.log"
        gh_path.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "args = sys.argv[1:]\n"
            "mode = os.environ.get('FAKE_GH_MODE', 'carryover')\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/main']:\n"
            f"    print({main_sha!r} if '--jq' in args else json.dumps({{'object': {{'sha': {main_sha!r}}}}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/git/ref/heads/release/2026-12-13'] and mode == 'carryover':\n"
            f"    print({carryover_sha!r} if '--jq' in args else json.dumps({{'object': {{'sha': {carryover_sha!r}}}}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['api', 'repos/oahcom/AiMemoryBrainArchitecture/compare/main...release%2F2026-12-13'] and mode == 'carryover':\n"
            "    print(json.dumps({'ahead_by': 2}))\n"
            "    sys.exit(0)\n"
            "if args[:1] == ['pr'] and 'list' in args:\n"
            f"    open({str(pr_log)!r}, 'a', encoding='utf-8').write(' '.join(args) + '\\n')\n"
            "    print(json.dumps([{'number': 301}]))\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('HTTP 404 Not Found\\n')\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        gh_path.chmod(0o755)
        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("python3", "release_train.py"),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
        )
        old_path = os.environ.get("PATH", "")
        old_mode = os.environ.get("FAKE_GH_MODE")
        try:
            os.environ["PATH"] = f"{fake_bin}:{old_path}"
            os.environ["FAKE_GH_MODE"] = "carryover"
            wid_carry = sup._default_fetch_work_identity("2026-12-14")
            self.assertEqual(wid_carry.cst_date, "2026-12-14")
            self.assertEqual(wid_carry.main_sha, main_sha)
            self.assertEqual(wid_carry.today_branch, "release/2026-12-13")
            self.assertEqual(wid_carry.today_branch_sha, carryover_sha)
            self.assertEqual(wid_carry.eligible_prs, (301,))

            pr_log.unlink(missing_ok=True)
            os.environ["FAKE_GH_MODE"] = "missing"
            wid_missing = sup._default_fetch_work_identity("2026-12-14")
            self.assertEqual(wid_missing.today_branch, "release/2026-12-14")
            self.assertEqual(wid_missing.today_branch_sha, "")
            self.assertEqual(wid_missing.eligible_prs, ())
            self.assertFalse(pr_log.exists())
        finally:
            os.environ["PATH"] = old_path
            if old_mode is None:
                os.environ.pop("FAKE_GH_MODE", None)
            else:
                os.environ["FAKE_GH_MODE"] = old_mode

    def test_34_work_identity_fetch_error_logs_sanitized_summary_without_credentials(self) -> None:
        secret_err = "gh api failed: ghp_secret1234567890abcdef token=abc123"
        sup = self._make_sup(
            lambda _c, _d: (0, json.dumps({"status": "idle", "retry_class": "idle"}), ""),
            lambda _d: (_ for _ in ()).throw(turbo.WorkIdentityFetchError(secret_err)),
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            action, _delay = sup.run_once()
        self.assertEqual(action, "work_identity_error")
        out = buf.getvalue()
        self.assertIn("event=work_identity_error", out)
        self.assertIn("phase=prepare", out)
        self.assertIn("[REDACTED]", out)
        self.assertNotIn("ghp_secret1234567890abcdef", out)
        self.assertNotIn("abc123", out)

        tx_path = rts.tx_checkpoint_path_for_lock(self.lock_file)
        tx_path.write_text('{"phase":"phase2"}', encoding="utf-8")
        buf_tx = io.StringIO()
        with contextlib.redirect_stdout(buf_tx):
            ident, pre = sup._prepare_cycle_identity("2026-12-14", True)
        self.assertIsNotNone(ident)
        self.assertIsNone(pre)
        self.assertIn("phase=prepare_tx", buf_tx.getvalue())
        self.assertNotIn("ghp_secret1234567890abcdef", buf_tx.getvalue())

        buf_post = io.StringIO()
        with contextlib.redirect_stdout(buf_post):
            post_act, _post_delay = sup._decide_post_cycle(
                turbo.CycleOutcome(0, {"status": "idle"}, "idle", 30, "none"),
                _id(),
                False,
            )
        self.assertEqual(post_act, "work_identity_error")
        self.assertIn("phase=post_cycle", buf_post.getvalue())
        self.assertNotIn("ghp_secret1234567890abcdef", buf_post.getvalue())
    def test_standalone_script_import_outside_repo_root_resolves_scripts_package(self) -> None:
        """Regression (#221): standalone execution from outside repo root must resolve scripts.ci.*."""
        ci_dir = Path(__file__).resolve().parent
        repo_root = ci_dir.parents[1]
        fake_repo = self.tmp / "managed-repo"
        (fake_repo / ".git").mkdir(parents=True)
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

        probe = (
            "import subprocess, sys\n"
            "from pathlib import Path\n"
            f"repo_root = {str(repo_root)!r}\n"
            f"ci_dir = {str(ci_dir)!r}\n"
            "sys.path = [p for p in sys.path if p != repo_root]\n"
            "sys.path.insert(0, ci_dir)\n"
            "import _release_train_turbo_helpers as h\n"
            "def fake_run(cmd, **kw):\n"
            "    if cmd[:3] == ['git', 'rev-parse', '--is-bare-repository']:\n"
            "        return subprocess.CompletedProcess(cmd, 0, 'false\\n', '')\n"
            "    if cmd[:3] == ['git', 'remote', 'get-url']:\n"
            "        return subprocess.CompletedProcess(cmd, 0, 'https://github.com/oahcom/AiMemoryBrainArchitecture.git\\n', '')\n"
            "    return subprocess.CompletedProcess(cmd, 0, '', '')\n"
            f"dest = h.ensure_managed_target_repo('oahcom/AiMemoryBrainArchitecture', target_dir=Path({str(fake_repo)!r}), run_fn=fake_run)\n"
            "assert dest == Path("
            f"{str(fake_repo)!r}), f'unexpected dest: {{dest}}'\n"
            "from scripts.ci.release_train_main_sync import sync_main_to_active_release\n"
            "from scripts.ci.release_train_pr_owner_gate import default_attempt_state_path, scan_release_prs_for_owner_gate\n"
            "assert callable(sync_main_to_active_release) and callable(scan_release_prs_for_owner_gate) and callable(default_attempt_state_path)\n"
            "print('OK_HELPERS')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=tempfile.gettempdir(),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout!r} stderr={proc.stderr!r}")
        self.assertIn("OK_HELPERS", proc.stdout)

        turbo_script = ci_dir / "release_train_turbo.py"
        turbo_probe = (
            "import runpy, sys\n"
            f"repo_root = {str(repo_root)!r}\n"
            "sys.path = [p for p in sys.path if p != repo_root]\n"
            f"ns = runpy.run_path({str(turbo_script)!r}, run_name='turbo_standalone_probe')\n"
            "assert repo_root in sys.path, 'repo root missing from sys.path'\n"
            "assert 'scripts.ci._release_train_turbo_helpers' in sys.modules\n"
            "assert callable(ns['_turbo_helpers'].run_pre_cycle_governance_hooks)\n"
            "print('OK_TURBO')\n"
        )
        proc2 = subprocess.run(
            [sys.executable, "-c", turbo_probe],
            cwd=tempfile.gettempdir(),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc2.returncode, 0, f"stdout={proc2.stdout!r} stderr={proc2.stderr!r}")
        self.assertIn("OK_TURBO", proc2.stdout)

    def test_request_stop_interrupts_pre_cycle_owner_gate_subprocess(self) -> None:
        from scripts.ci import _release_train_turbo_helpers as helpers
        from scripts.ci import pr_preflight_cli
        from scripts.ci import release_train_pr_owner_gate as owner_gate

        cycle_calls: list[str] = []
        reviewed_prs: list[int] = []
        proc_started = threading.Event()

        with tempfile.TemporaryDirectory() as td:
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=["true"],
                lock_file=Path(td) / "lock.json",
                baseline_digest_path=Path(td) / "digest.json",
                run_cycle_fn=lambda _cmd, d: (cycle_calls.append(d), (0, "", ""))[1],
            )

            orig_set_active = sup._set_active_proc

            def _tracking_set_active(proc):
                orig_set_active(proc)
                if proc is not None:
                    proc_started.set()

            def _fake_owner_review(_repo, pr, *, eval_cmd, repo_root, stop_requested_fn=None, set_active_proc=None):
                reviewed_prs.append(int(pr["number"]))
                plan = {
                    "base_sha": "a" * 40,
                    "head_sha": "b" * 40,
                    "chief_owner": "A",
                    "prompts": {"owner_A": {"prompt": "test prompt"}},
                }
                pr_preflight_cli.dispatch_preflight_prompts(
                    plan,
                    eval_cmd=f"{sys.executable} -c 'import time; time.sleep(60)'",
                    timeout_seconds=30,
                    stop_requested_fn=stop_requested_fn,
                    set_active_proc=set_active_proc,
                )
                return owner_gate.OwnerReviewOutcome(status="passed")

            prs = [
                {
                    "number": 901,
                    "baseRefName": "release/2026-12-14",
                    "baseRefOid": "a" * 40,
                    "headRefOid": "b" * 40,
                    "author": {"login": "oahcom"},
                    "labels": [],
                    "isDraft": False,
                },
                {
                    "number": 902,
                    "baseRefName": "release/2026-12-14",
                    "baseRefOid": "a" * 40,
                    "headRefOid": "c" * 40,
                    "author": {"login": "oahcom"},
                    "labels": [],
                    "isDraft": False,
                },
            ]

            sup._pre_cycle_hooks_fn = lambda d: helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date=d,
                eval_cmd="stub",
                repo_dir=Path(td),
                main_sync_fn=lambda **_k: type("R", (), {"action": "in_sync", "pr_number": None})(),
                owner_gate_fn=lambda **kw: owner_gate.scan_release_prs_for_owner_gate(
                    kw["repo"],
                    active_release_branch=kw["active_release_branch"],
                    eval_cmd=kw["eval_cmd"],
                    repo_root=kw["repo_root"],
                    trusted_logins=("oahcom",),
                    list_prs_fn=lambda _r, _b: prs,
                    get_comments_fn=lambda _r, _n: [],
                    run_owner_review_fn=_fake_owner_review,
                    post_comment_fn=lambda *_a, **_k: None,
                    rerun_pr_gate_fn=lambda *_a, **_k: 0,
                    stop_requested_fn=kw.get("stop_requested_fn"),
                    set_active_proc=kw.get("set_active_proc"),
                ),
                stop_requested_fn=lambda: sup._stop_requested,
                set_active_proc=_tracking_set_active,
            )

            def _stopper() -> None:
                self.assertTrue(proc_started.wait(timeout=5.0))
                sup.request_stop(signal.SIGTERM)

            t = threading.Thread(target=_stopper, daemon=True)
            t.start()
            t0 = time.monotonic()
            action, sleep_sec = sup.run_once()
            elapsed = time.monotonic() - t0
            t.join(timeout=5.0)

        self.assertEqual((action, sleep_sec), ("stopped", 0.0))
        self.assertLess(elapsed, 5.0, f"request_stop took too long: {elapsed:.2f}s")
        self.assertEqual(reviewed_prs, [901], "must not start second PR after stop request")
        self.assertEqual(cycle_calls, [], "must not start release train cycle after stop request")
        self.assertIsNone(sup._active_proc)

if __name__ == "__main__":
    unittest.main()
