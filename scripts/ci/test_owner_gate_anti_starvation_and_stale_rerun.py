"""Tests for Issue #487: owner-gate-bg anti-starvation & idempotent stale pr-gate rerun."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CI_DIR.parents[1]
for _p in (str(_CI_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _pr_owner_gate_dispatch as dispatch_mod
from scripts.ci import _release_train_auto_merge as auto_merge_mod
from scripts.ci import _release_train_auto_merge_helpers as am_helpers
from scripts.ci import _release_train_turbo_lifecycle as turbo_lc
from scripts.ci import pr_owner_gate as owner_gate
from scripts.ci import release_train_turbo as turbo
from scripts.ci.owner_gate_state import PRGateAction


def _fixed_now_utc_2026_12_26() -> datetime:
    return datetime(2026, 12, 25, 20, 0, tzinfo=timezone.utc)  # 2026-12-26 04:00 CST


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), text=True, capture_output=True, check=True)
    return proc.stdout.strip()


def _init_temp_git_repo(root: Path) -> tuple[str, str]:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Test User")
    _git(root, "config", "user.email", "test@example.com")
    (root / "README.md").write_text("base\n", encoding="utf-8")
    _git(root, "add", "README.md")
    _git(root, "commit", "-m", "base commit")
    base_sha = _git(root, "rev-parse", "HEAD")
    (root / "feature.txt").write_text("feature change\n", encoding="utf-8")
    _git(root, "add", "feature.txt")
    _git(root, "commit", "-m", "feature commit")
    head_sha = _git(root, "rev-parse", "HEAD")
    return base_sha, head_sha


def _make_receipt_comment(head_sha: str, created_at: str, *, run: int = 1, status: str = "passed") -> dict[str, object]:
    return {
        "author": {"login": "oahcom0831"},
        "createdAt": created_at,
        "body": f"<!-- aimba-owner-gate: run={run}/2 head={head_sha} status={status} -->\nApproved.",
    }


def _make_review_evidence_comment(
    head_sha: str,
    created_at: str,
    *,
    worker: str = "11111111-1111-4111-8111-111111111111",
    rev1: str = "22222222-2222-4222-8222-222222222222",
    rev2: str = "33333333-3333-4333-8333-333333333333",
    verdict: str = "APPROVE_2X",
) -> dict[str, object]:
    payload = {
        "schema_version": 2,
        "head_sha": head_sha,
        "verdict": verdict,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "reviewer_1_prompt_sha256": "1" * 64,
        "reviewer_2_prompt_sha256": "2" * 64,
        "reviewer_1_reply": "Looks good.\nFINAL_VERDICT: APPROVE",
        "reviewer_2_reply": "Verified.\nFINAL_VERDICT: APPROVE",
        "review_provider": "chatgpt",
        "reviewer_1_verdict": "APPROVE",
        "reviewer_2_verdict": "APPROVE",
    }
    return {
        "author": {"login": "dev-user"},
        "createdAt": created_at,
        "body": f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->",
    }


class TestOwnerGateAntiStarvationAndEnvBounds(unittest.TestCase):
    """Verify bounded env parsing and periodic owner-gate-bg anti-starvation with real subprocess."""

    def test_env_resolvers_defaults_and_bounds(self) -> None:
        self.assertTrue(turbo_lc.resolve_owner_gate_bg_loop_enabled(env={}))
        self.assertFalse(turbo_lc.resolve_owner_gate_bg_loop_enabled(env={"AIMBA_OWNER_GATE_BG_LOOP_ENABLED": "0"}))
        self.assertEqual(turbo_lc.resolve_owner_gate_bg_interval_seconds(env={}), 90.0)
        self.assertEqual(turbo_lc.resolve_owner_gate_bg_interval_seconds(env={"AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS": "15"}), 15.0)
        with self.assertRaises(ValueError):
            turbo_lc.resolve_owner_gate_bg_interval_seconds(env={"AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS": "14.9"})
        with self.assertRaises(ValueError):
            turbo_lc.resolve_owner_gate_bg_interval_seconds(env={"AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS": "1801"})
        self.assertEqual(turbo_lc.resolve_owner_gate_bg_max_runs_per_cycle(env={}), 40)
        self.assertEqual(turbo_lc.resolve_owner_gate_bg_max_runs_per_cycle(env={"AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE": "200"}), 200)
        with self.assertRaises(ValueError):
            turbo_lc.resolve_owner_gate_bg_max_runs_per_cycle(env={"AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE": "0"})
        with self.assertRaises(ValueError):
            turbo_lc.resolve_owner_gate_bg_max_runs_per_cycle(env={"AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE": "201"})
        self.assertTrue(am_helpers.is_stale_rerun_enabled(env={}))
        self.assertFalse(am_helpers.is_stale_rerun_enabled(env={"AIMBA_OWNER_GATE_STALE_RERUN_ENABLED": "0"}))
        self.assertEqual(am_helpers.resolve_stale_rerun_max_per_head(env={}), 2)
        with self.assertRaises(ValueError):
            am_helpers.resolve_stale_rerun_max_per_head(env={"AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD": "0"})
        with self.assertRaises(ValueError):
            am_helpers.resolve_stale_rerun_max_per_head(env={"AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD": "6"})

    def test_long_cycle_real_subprocess_triggers_periodic_owner_gate_ticks_and_caps_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            lock_file = str(tmp / "release-train.lock")
            digest_path = tmp / "baseline_digest.md"
            marker = tmp / "cycle_running.flag"
            ticks: list[tuple[int, bool]] = []
            tick_lock = threading.Lock()
            merged_during_cycle = threading.Event()

            # Real subprocess simulating a long-running release_train.py cycle.
            cycle_script = tmp / "slow_cycle.py"
            cycle_script.write_text(
                "import json, pathlib, sys, time\n"
                "flag = pathlib.Path(sys.argv[1])\n"
                "flag.write_text('running')\n"
                "time.sleep(0.9)\n"
                "flag.unlink(missing_ok=True)\n"
                "print(json.dumps({'status': 'idle', 'promoted': False}))\n",
                encoding="utf-8",
            )

            def _bg_fn(cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None) -> dict[str, object]:
                with tick_lock:
                    idx = len(ticks) + 1
                    was_running = marker.exists()
                    ticks.append((idx, was_running))
                    auto_merged = 1 if idx == 2 else 0
                    if auto_merged and was_running:
                        merged_during_cycle.set()
                return {
                    "active_release_branch": active_branch or f"release/{cst_date}",
                    "owner_gate_stats": {"auto_merged": auto_merged, "stale_reruns": 0},
                }

            identity = turbo.compute_work_identity(
                cst_date="2026-12-26", main_sha="a" * 40, today_branch="release/2026-12-26",
                today_branch_sha="b" * 40, eligible_prs=(4860,),
            )
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, str(cycle_script), str(marker)),
                lock_file=lock_file,
                baseline_digest_path=digest_path,
                fetch_work_identity_fn=lambda _d: identity,
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                owner_gate_bg_fn=_bg_fn,
                owner_gate_bg_loop_enabled=True,
                owner_gate_bg_interval_seconds=0.12,
                owner_gate_bg_max_runs_per_cycle=3,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            buf = io.StringIO()
            try:
                with redirect_stdout(buf):
                    sup.run_once()
                if sup._owner_gate_thread is not None:
                    sup._owner_gate_thread.join(timeout=3.0)
            finally:
                sup.close()

            self.assertGreaterEqual(len(ticks), 2, f"expected >=2 ticks during long cycle, got {ticks}")
            self.assertLessEqual(len(ticks), 3, f"ticks must not exceed max_runs_per_cycle=3, got {ticks}")
            self.assertTrue(merged_during_cycle.is_set(), f"expected auto-merge while cycle still running: {ticks}")
            out = buf.getvalue()
            self.assertIn("event=owner_gate_bg_tick branch=release/2026-12-26 tick_index=1 auto_merged=0 stale_reruns=0", out)
            self.assertIn("event=owner_gate_bg_tick branch=release/2026-12-26 tick_index=2 auto_merged=1 stale_reruns=0", out)

    def test_bg_loop_disabled_runs_exactly_once_and_main_sync_waiting_allows_readonly_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            calls: list[dict[str, object]] = []

            def _bg_fn(cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None) -> dict[str, object]:
                calls.append({"cst_date": cst_date, "branch": active_branch, "auto_squash_merge": auto_squash_merge})
                return {"active_release_branch": active_branch or f"release/{cst_date}", "owner_gate_stats": {"auto_merged": 0, "stale_reruns": 0}}

            # 1) Loop disabled -> single run during long cycle.
            sup1 = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, "-c", "import json,time; time.sleep(0.35); print(json.dumps({'status':'idle','promoted':False}))"),
                lock_file=str(tmp / "l1.lock"),
                baseline_digest_path=tmp / "d1.md",
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(cst_date=d, main_sha="a" * 40, today_branch=f"release/{d}", today_branch_sha="b" * 40, eligible_prs=()),
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                owner_gate_bg_fn=_bg_fn,
                owner_gate_bg_loop_enabled=False,
                owner_gate_bg_interval_seconds=0.05,
                owner_gate_bg_max_runs_per_cycle=5,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            try:
                sup1.run_once()
                if sup1._owner_gate_thread is not None:
                    sup1._owner_gate_thread.join(timeout=2.0)
            finally:
                sup1.close()
            self.assertEqual(len(calls), 1)

            # 2) main_sync_wait_mode == "waiting" -> runs owner_gate with auto_squash_merge=False.
            calls.clear()
            sup2 = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, "-c", "pass"),
                lock_file=str(tmp / "l2.lock"),
                baseline_digest_path=tmp / "d2.md",
                pre_cycle_hooks_fn=lambda d: {"active_release_branch": f"release/{d}", "main_sync_blocked": True, "main_sync_wait_mode": "waiting"},
                owner_gate_bg_fn=_bg_fn,
                owner_gate_bg_loop_enabled=True,
                owner_gate_bg_interval_seconds=0.05,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            try:
                act, _ = sup2.run_once()
                if sup2._owner_gate_thread is not None:
                    sup2._owner_gate_thread.join(timeout=2.0)
            finally:
                sup2.close()
            self.assertEqual(act, "wait_main_sync_pending")
            self.assertEqual(len(calls), 1)
            self.assertIs(calls[0]["auto_squash_merge"], False)

            # 3) main_sync_blocked permanent (real conflict) -> fail-closed, does NOT trigger owner_gate.
            calls.clear()
            sup3 = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, "-c", "pass"),
                lock_file=str(tmp / "l3.lock"),
                baseline_digest_path=tmp / "d3.md",
                pre_cycle_hooks_fn=lambda d: {"active_release_branch": f"release/{d}", "main_sync_blocked": True, "main_sync_wait_mode": "permanent"},
                owner_gate_bg_fn=_bg_fn,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            try:
                act3, _ = sup3.run_once()
            finally:
                sup3.close()
            self.assertEqual(act3, "wait_blocked:main_sync_blocked")
            self.assertEqual(len(calls), 0)

    def test_cross_cycle_handoff_waiting_to_long_cycle_and_fast_to_long_cycle_never_starves(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # Case 1: waiting cycle (loop_enabled=False, allow_auto_merge=False) still in-flight
            # when long cycle (loop_enabled=True, allow_auto_merge=None) begins -> must hand off, never starve.
            waiting_entered = threading.Event()
            release_waiting_tick = threading.Event()
            long_cycle_entered = threading.Event()
            calls: list[dict[str, object]] = []
            calls_lock = threading.Lock()
            cycle_no = {"n": 0}

            def _pre_hooks(d: str) -> dict[str, object]:
                cycle_no["n"] += 1
                if cycle_no["n"] == 1:
                    return {"active_release_branch": f"release/{d}", "main_sync_blocked": True, "main_sync_wait_mode": "waiting"}
                return {"active_release_branch": f"release/{d}", "main_sync_blocked": False}

            def _bg_waiting_to_long(
                cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None,
            ) -> dict[str, object]:
                with calls_lock:
                    calls.append({"branch": active_branch, "auto_squash_merge": auto_squash_merge})
                    idx = len(calls)
                if idx == 1:
                    waiting_entered.set()
                    release_waiting_tick.wait(timeout=3.0)
                return {"active_release_branch": active_branch or f"release/{cst_date}", "owner_gate_stats": {"auto_merged": 0, "stale_reruns": 0}}

            def _run_long_cycle(_cmd: object, _d: str) -> tuple[int, str, str]:
                long_cycle_entered.set()
                release_waiting_tick.set()
                time.sleep(0.55)
                return 0, json.dumps({"status": "idle", "promoted": False}), ""

            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, "-c", "pass"),
                lock_file=str(tmp / "w2l.lock"),
                baseline_digest_path=tmp / "w2l.md",
                pre_cycle_hooks_fn=_pre_hooks,
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d, main_sha="a" * 40, today_branch=f"release/{d}", today_branch_sha="b" * 40, eligible_prs=(4870,),
                ),
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                run_cycle_fn=_run_long_cycle,
                owner_gate_bg_fn=_bg_waiting_to_long,
                owner_gate_bg_loop_enabled=True,
                owner_gate_bg_interval_seconds=0.08,
                owner_gate_bg_max_runs_per_cycle=5,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            try:
                act1, _ = sup.run_once()
                self.assertEqual(act1, "wait_main_sync_pending")
                self.assertTrue(waiting_entered.wait(timeout=2.0))
                self.assertIsNotNone(sup._owner_gate_thread)
                self.assertTrue(sup._owner_gate_thread.is_alive())
                act2, _ = sup.run_once()
                self.assertEqual(act2, "wait_idle")
                if sup._owner_gate_thread is not None:
                    sup._owner_gate_thread.join(timeout=3.0)
            finally:
                release_waiting_tick.set()
                sup.close()

            self.assertEqual(calls[0]["auto_squash_merge"], False)
            long_calls = [c for c in calls[1:] if c["auto_squash_merge"] is None]
            self.assertGreaterEqual(len(long_calls), 2, f"expected >=2 handed-off long-cycle ticks, got {calls}")

            # Case 2: fast cycle finishes while its bg tick is still alive, followed immediately by a long cycle.
            fast_entered = threading.Event()
            release_fast_tick = threading.Event()
            fast_calls: list[int] = []
            run_idx = {"n": 0}

            def _bg_fast_to_long(
                cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None,
            ) -> dict[str, object]:
                fast_calls.append(run_idx["n"])
                if len(fast_calls) == 1:
                    fast_entered.set()
                    release_fast_tick.wait(timeout=3.0)
                return {"active_release_branch": active_branch or f"release/{cst_date}", "owner_gate_stats": {"auto_merged": 0, "stale_reruns": 0}}

            def _run_fast_then_long(_cmd: object, _d: str) -> tuple[int, str, str]:
                run_idx["n"] += 1
                if run_idx["n"] == 1:
                    fast_entered.wait(timeout=2.0)
                    return 0, json.dumps({"status": "idle", "promoted": False}), ""
                release_fast_tick.set()
                time.sleep(0.55)
                return 0, json.dumps({"status": "idle", "promoted": False}), ""

            sup2 = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, "-c", "pass"),
                lock_file=str(tmp / "f2l.lock"),
                baseline_digest_path=tmp / "f2l.md",
                fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                    cst_date=d, main_sha="a" * 40, today_branch=f"release/{d}", today_branch_sha="b" * 40, eligible_prs=(4871,),
                ),
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                run_cycle_fn=_run_fast_then_long,
                owner_gate_bg_fn=_bg_fast_to_long,
                owner_gate_bg_loop_enabled=True,
                owner_gate_bg_interval_seconds=0.08,
                owner_gate_bg_max_runs_per_cycle=5,
                now_utc_fn=_fixed_now_utc_2026_12_26,
            )
            try:
                sup2.run_once()  # fast cycle ends while bg tick 1 is still blocked
                sup2._last_idle_identity = None  # force immediate second cycle
                self.assertIsNotNone(sup2._owner_gate_thread)
                self.assertTrue(sup2._owner_gate_thread.is_alive())
                sup2.run_once()  # long cycle must hand off and run multiple ticks
                if sup2._owner_gate_thread is not None:
                    sup2._owner_gate_thread.join(timeout=3.0)
            finally:
                release_fast_tick.set()
                sup2.close()

            self.assertGreaterEqual(len(fast_calls), 3, f"expected fast-to-long handoff ticks >=3, got {fast_calls}")


class TestStaleCheckIdempotentRerunAndMergeContract(unittest.TestCase):
    """Verify evidence_anchor_ts, forged-comment rejection, idempotency, cap, transient failure, and %B merge contract."""

    def test_late_valid_review_evidence_advances_anchor_and_forged_comment_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            base_sha, head_sha = _init_temp_git_repo(repo_dir)
            state_path = Path(td) / "pr_owner_gate_attempts.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = {"number": 4850, "baseRefOid": base_sha, "headRefOid": head_sha, "baseRefName": "release/2026-12-26"}

            receipt = _make_receipt_comment(head_sha, "2026-12-25T14:53:18Z")
            forged_ev = _make_review_evidence_comment("f" * 40, "2026-12-25T15:05:00Z")
            valid_ev = _make_review_evidence_comment(head_sha, "2026-12-25T15:01:38Z")
            failed_run = [{"databaseId": 51802458839, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-25T14:55:53Z", "createdAt": "2026-12-25T14:55:50Z"}]
            ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")

            # 1) Only forged comment after failure -> anchor stays at receipt (14:53:18Z) < run (14:55:53Z) -> NO rerun.
            run_mock = mock.MagicMock(return_value=ok_proc)
            with mock.patch.object(owner_gate, "_gh_json", return_value=failed_run), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act_forged = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, forged_ev], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act_forged.action, "already_passed")
            self.assertEqual(act_forged.stale_reruns, 0)
            run_mock.assert_not_called()

            # 2) Session verifier rejects evidence -> anchor NOT advanced -> NO rerun.
            run_mock.reset_mock()
            with mock.patch.object(owner_gate, "_gh_json", return_value=failed_run), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act_unverified = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, valid_ev], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (False, "unverified session"),
                )
            self.assertEqual(act_unverified.stale_reruns, 0)
            run_mock.assert_not_called()

            # 3) Valid verified 2/2 Review Evidence at 15:01:38Z > run 14:55:53Z -> triggers exactly 1 rerun.
            run_mock.reset_mock()
            err_buf = io.StringIO()
            with redirect_stderr(err_buf), \
                 mock.patch.object(owner_gate, "_gh_json", return_value=failed_run), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act_ok = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, valid_ev], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act_ok.stale_reruns, 1)
            run_mock.assert_called_once()
            self.assertIn("event=stale_check_rerun pr=#4850", err_buf.getvalue())
            self.assertIn("attempt=1/2", err_buf.getvalue())

            # 4) Same (run_id, evidence_anchor_ts) scanned again -> idempotent, NO second rerun.
            run_mock.reset_mock()
            with mock.patch.object(owner_gate, "_gh_json", return_value=failed_run), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act_dup = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, valid_ev], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act_dup.stale_reruns, 0)
            run_mock.assert_not_called()

            # 5) Second distinct failed run with later valid evidence -> attempt 2/2 succeeds; third hits cap.
            failed_run2 = [{"databaseId": 51802458840, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-25T15:02:00Z"}]
            valid_ev2 = _make_review_evidence_comment(head_sha, "2026-12-25T15:03:00Z")
            run_mock.reset_mock()
            with mock.patch.object(owner_gate, "_gh_json", return_value=failed_run2), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act2 = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, valid_ev, valid_ev2], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act2.stale_reruns, 1)
            run_mock.assert_called_once()

            failed_run3 = [{"databaseId": 51802458841, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-25T15:04:00Z"}]
            valid_ev3 = _make_review_evidence_comment(head_sha, "2026-12-25T15:05:00Z")
            run_mock.reset_mock()
            cap_buf = io.StringIO()
            with redirect_stderr(cap_buf), \
                 mock.patch.object(owner_gate, "_gh_json", return_value=failed_run3), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=run_mock)):
                act3 = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt, valid_ev, valid_ev2, valid_ev3], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act3.stale_reruns, 0)
            run_mock.assert_not_called()
            self.assertIn("event=stale_check_rerun_cap_reached pr=#4850", cap_buf.getvalue())

    def test_in_progress_transient_failure_and_kill_switch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            base_sha, head_sha = _init_temp_git_repo(repo_dir)
            state_path = Path(td) / "attempts.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = {"number": 4860, "baseRefOid": base_sha, "headRefOid": head_sha, "baseRefName": "release/2026-12-26"}
            receipt = _make_receipt_comment(head_sha, "2026-12-26T07:28:28Z")
            ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")
            err_proc = subprocess.CompletedProcess(args=["gh"], returncode=1, stdout="", stderr="HTTP 502 Bad Gateway")

            # 1) in_progress run is NEVER rerun.
            in_prog = [{"databaseId": 7001, "conclusion": "failure", "status": "in_progress", "startedAt": "2026-12-26T07:25:00Z"}]
            with mock.patch.object(owner_gate, "_gh_json", return_value=in_prog), \
                 mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc) as run_mock:
                act_ip = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                )
            self.assertEqual(act_ip.stale_reruns, 0)
            run_mock.assert_not_called()

            # 2) Transient API failure does NOT consume quota; next attempt succeeds.
            failed = [{"databaseId": 7002, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-26T07:25:46Z"}]
            with mock.patch.object(owner_gate, "_gh_json", return_value=failed), \
                 mock.patch.object(dispatch_mod.subprocess, "run", return_value=err_proc):
                act_err = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                )
            self.assertEqual(act_err.stale_reruns, 0)
            self.assertFalse(state_path.exists())

            with mock.patch.object(owner_gate, "_gh_json", return_value=failed), \
                 mock.patch.object(dispatch_mod.subprocess, "run", return_value=ok_proc):
                act_retry = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                )
            self.assertEqual(act_retry.stale_reruns, 1)

            # 3) Kill switch AIMBA_OWNER_GATE_STALE_RERUN_ENABLED=0 skips rerun completely.
            custom_rerun = mock.MagicMock(return_value=1)
            with mock.patch.dict(os.environ, {"AIMBA_OWNER_GATE_STALE_RERUN_ENABLED": "0"}):
                act_off = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[receipt], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path, rerun_pr_gate_fn=custom_rerun,
                )
            self.assertEqual(act_off.stale_reruns, 0)
            custom_rerun.assert_not_called()

    def test_merge_body_contract_preserves_retroactive_and_combine_markers_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            base_sha, head_sha = _init_temp_git_repo(repo_dir)
            body = (
                "Fix summary\n\n"
                f"<!-- aimba-retroactive-attestation: {json.dumps({'version': 1, 'attested_commits': [base_sha]})} -->\n"
                f"Aimba-Combine-With-Commit: {head_sha}\n"
            )
            pr = {"number": 4861, "title": "fix: test", "body": body, "headRefOid": head_sha}
            prepared, err = auto_merge_mod._prepare_and_validate_merge_body(
                4861, head_sha, pr, subject="fix: test (#4861)",
            )
            self.assertIsNone(err)
            assert prepared is not None
            self.assertIn(base_sha, prepared)
            self.assertIn(head_sha, prepared)
            self.assertIn("aimba-retroactive-attestation:", prepared)

            # Fail-closed when body builder drops the attestation marker.
            aborted_body, abort_err = auto_merge_mod._prepare_and_validate_merge_body(
                4861, head_sha, pr, subject="fix: test (#4861)",
                body_builder_fn=lambda _pr, _body: "stripped body",
            )
            self.assertIsNone(aborted_body)
            self.assertIsNotNone(abort_err)

    def test_resolve_latest_valid_review_evidence_fails_closed_without_verifier_or_db(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            base_sha, head_sha = _init_temp_git_repo(repo_dir)
            repo = "oahcom/AiMemoryBrainArchitecture"
            ev_comment = _make_review_evidence_comment(head_sha, "2026-12-26T08:00:00Z")

            # session_verifier=None and session_db=None -> strictly Fail-Closed (returns None).
            ts_none = am_helpers.resolve_latest_valid_review_evidence_created_at(
                [ev_comment], head_sha, repo=repo, pr_number=4872,
                repo_root=repo_dir, base_sha=base_sha, session_verifier=None, session_db=None,
            )
            self.assertIsNone(ts_none)

            # Non-existent session_db path -> strictly Fail-Closed (returns None).
            ts_missing_db = am_helpers.resolve_latest_valid_review_evidence_created_at(
                [ev_comment], head_sha, repo=repo, pr_number=4872,
                repo_root=repo_dir, base_sha=base_sha, session_verifier=None,
                session_db=Path(td) / "does_not_exist.sqlite3",
            )
            self.assertIsNone(ts_missing_db)

    def test_reviewed_run1_persists_real_utc_anchor_ts_not_immediate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            base_sha, head_sha = _init_temp_git_repo(repo_dir)
            state_path = Path(td) / "attempts.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            pr = {"number": 4873, "baseRefOid": base_sha, "headRefOid": head_sha, "baseRefName": "release/2026-12-26"}
            failed_run = [{"databaseId": 99001, "conclusion": "failure", "status": "completed", "startedAt": "2025-01-01T00:00:00Z"}]
            ok_proc = subprocess.CompletedProcess(args=["gh"], returncode=0, stdout="", stderr="")

            with mock.patch.object(owner_gate, "_gh_json", return_value=failed_run), \
                 mock.patch.object(dispatch_mod, "subprocess", SimpleNamespace(run=mock.MagicMock(return_value=ok_proc))):
                act = owner_gate.evaluate_pr_owner_gate(
                    repo, pr, comments=[], trusted_logins=frozenset({"oahcom0831"}),
                    repo_root=repo_dir, attempt_state_path=state_path,
                    run_owner_review_fn=lambda *_a, **_k: owner_gate.OwnerReviewOutcome("passed", "ok"),
                    post_comment_fn=lambda *_a: None,
                    session_verifier=lambda _ev, _sha: (True, "ok"),
                )
            self.assertEqual(act.action, "reviewed_run1")
            self.assertEqual(act.stale_reruns, 1)
            state = json.loads(state_path.read_text(encoding="utf-8"))
            head_key = f"{repo.lower()}#4873:{head_sha}"
            anchor_saved = state["_stale_reruns"][head_key]["runs"]["99001"]
            self.assertNotEqual(anchor_saved, "immediate")
            self.assertRegex(anchor_saved, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_stale_reruns_bounded_pruning_by_ttl_and_max_entries(self) -> None:
        from scripts.ci.release_train_git_utils import managed_repo_lock

        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "attempts.json"
            repo = "oahcom/AiMemoryBrainArchitecture"
            now_ts = 1_800_000_000.0
            old_ts = now_ts - (31.0 * 86400.0)
            # Seed 1 expired entry (>30d) + 5 recent entries.
            seeded: dict[str, object] = {
                f"{repo.lower()}#1:{'0' * 40}": {"count": 1, "runs": {"1": "2026-01-01T00:00:00Z"}, "updated_at": old_ts},
            }
            for i in range(5):
                seeded[f"{repo.lower()}#{10 + i}:{'1' * 39}{i}"] = {
                    "count": 1, "runs": {str(10 + i): "2026-12-20T00:00:00Z"}, "updated_at": now_ts - (50 - i * 5),
                }
            state_path.write_text(json.dumps({"_stale_reruns": seeded}), encoding="utf-8")

            new_count = am_helpers.record_stale_rerun_success_with_lock(
                state_path, repo, 99, "f" * 40, 999, "2026-12-26T09:00:00Z",
                lock_fn=managed_repo_lock, now_fn=lambda: now_ts, max_entries=3,
            )
            self.assertEqual(new_count, 1)
            after = json.loads(state_path.read_text(encoding="utf-8"))["_stale_reruns"]
            self.assertEqual(len(after), 3)
            self.assertNotIn(f"{repo.lower()}#1:{'0' * 40}", after)  # expired >30d evicted
            self.assertIn(f"{repo.lower()}#99:{'f' * 40}", after)    # newest retained
            self.assertIn(f"{repo.lower()}#14:{'1' * 39}4", after)   # 2nd newest retained
            self.assertIn(f"{repo.lower()}#13:{'1' * 39}3", after)   # 3rd newest retained



    def test_stale_rerun_dedup_utc_time_order_plus_minus_1s_and_fallback(self) -> None:
        """±1s clock skew: cur_dt <= prev_dt is covered (no duplicate rerun); +1s newer anchor is allowed; non-ISO falls back to exact string."""
        from scripts.ci._release_train_auto_merge_helpers import (
            check_stale_rerun_eligibility_with_lock,
            record_stale_rerun_success_with_lock,
        )
        from scripts.ci.release_train_git_utils import managed_repo_lock

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "owner_gate_state.json"
            head_sha = "b" * 40
            record_stale_rerun_success_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99100,
                "2026-12-26T10:00:05Z", lock_fn=managed_repo_lock,
            )
            # -1s (GitHub server created_at 1s earlier than local UTC): already covered
            ok_m1, reason_m1, cnt_m1 = check_stale_rerun_eligibility_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99100,
                "2026-12-26T10:00:04Z", max_per_head=3, lock_fn=managed_repo_lock,
            )
            self.assertFalse(ok_m1)
            self.assertEqual(reason_m1, "already_rerun")
            self.assertEqual(cnt_m1, 1)

            # Equal timestamp (different ISO offset representation +00:00 vs Z): already covered
            ok_eq, reason_eq, _ = check_stale_rerun_eligibility_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99100,
                "2026-12-26T10:00:05+00:00", max_per_head=3, lock_fn=managed_repo_lock,
            )
            self.assertFalse(ok_eq)
            self.assertEqual(reason_eq, "already_rerun")

            # +1s newer valid evidence anchor: eligible to rerun
            ok_p1, reason_p1, cnt_p1 = check_stale_rerun_eligibility_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99100,
                "2026-12-26T10:00:06Z", max_per_head=3, lock_fn=managed_repo_lock,
            )
            self.assertTrue(ok_p1)
            self.assertEqual(reason_p1, "ok")
            self.assertEqual(cnt_p1, 1)

            # Unparseable anchor falls back to exact string equality
            record_stale_rerun_success_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99101,
                "legacy-non-iso-anchor", lock_fn=managed_repo_lock,
            )
            ok_fb_eq, reason_fb_eq, _ = check_stale_rerun_eligibility_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99101,
                "legacy-non-iso-anchor", max_per_head=5, lock_fn=managed_repo_lock,
            )
            self.assertFalse(ok_fb_eq)
            self.assertEqual(reason_fb_eq, "already_rerun")
            ok_fb_diff, reason_fb_diff, _ = check_stale_rerun_eligibility_with_lock(
                state_path, "oahcom/AiMemoryBrainArchitecture", 4879, head_sha, 99101,
                "legacy-non-iso-anchor-2", max_per_head=5, lock_fn=managed_repo_lock,
            )
            self.assertTrue(ok_fb_diff)
            self.assertEqual(reason_fb_diff, "ok")



    def test_boolean_rollback_toggles_fail_closed_with_stderr_warning(self) -> None:
        """Both AIMBA_OWNER_GATE_STALE_RERUN_ENABLED and AIMBA_OWNER_GATE_BG_LOOP_ENABLED must fail closed with stderr WARNING on invalid values."""
        import contextlib
        import io
        from scripts.ci._release_train_auto_merge_helpers import (
            OWNER_GATE_STALE_RERUN_ENABLED_ENV,
            is_stale_rerun_enabled,
        )
        from scripts.ci._release_train_turbo_lifecycle import (
            OWNER_GATE_BG_LOOP_ENABLED_ENV,
            resolve_owner_gate_bg_loop_enabled,
        )

        cases = [
            (OWNER_GATE_STALE_RERUN_ENABLED_ENV, lambda e: is_stale_rerun_enabled(env=e)),
            (OWNER_GATE_BG_LOOP_ENABLED_ENV, lambda e: resolve_owner_gate_bg_loop_enabled(env=e)),
        ]
        for env_name, fn in cases:
            # Unset or empty -> default True, no warning
            for raw_env in ({}, {env_name: ""}, {env_name: "   "}):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    self.assertTrue(fn(raw_env), msg=f"{env_name} {raw_env!r}")
                self.assertEqual(buf.getvalue(), "")

            # Valid truthy -> True, no warning
            for val in ("1", "true", "TRUE", "Yes", " on "):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    self.assertTrue(fn({env_name: val}), msg=f"{env_name}={val!r}")
                self.assertEqual(buf.getvalue(), "")

            # Valid falsy -> False, no warning
            for val in ("0", "false", "FALSE", "No", " off "):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    self.assertFalse(fn({env_name: val}), msg=f"{env_name}={val!r}")
                self.assertEqual(buf.getvalue(), "")

            # Invalid spellings -> Fail-Closed False + stderr WARNING
            for bad in ("offf", "falsee", "disabled", "2"):
                buf = io.StringIO()
                with contextlib.redirect_stderr(buf):
                    self.assertFalse(fn({env_name: bad}), msg=f"{env_name}={bad!r}")
                err_out = buf.getvalue()
                self.assertIn("WARNING", err_out, msg=f"{env_name}={bad!r}")
                self.assertIn(env_name, err_out, msg=f"{env_name}={bad!r}")



    def test_stale_rerun_hot_path_short_circuit_on_kill_switch_and_status_check_rollup(self) -> None:
        """P1-1: kill-switch=0 and non-failing PR Gate statusCheckRollup must short-circuit with 0 evidence/gh calls; FAILURE or missing rollup proceeds."""
        from scripts.ci import pr_owner_gate as og

        head_sha = "c" * 40
        repo = "oahcom/AiMemoryBrainArchitecture"
        base_pr = {"number": 4888, "headRefOid": head_sha, "baseRefOid": "d" * 40}

        def _invoke(pr_obj: dict[str, object], *, env_override: dict[str, str] | None = None) -> tuple[int, int, int]:
            ev_calls = 0
            rerun_calls = 0

            def _fake_resolve(*_args: object, **_kwargs: object) -> str | None:
                nonlocal ev_calls
                ev_calls += 1
                return "2026-12-26T12:00:00Z"

            def _fake_rerun(*_args: object, **_kwargs: object) -> int:
                nonlocal rerun_calls
                rerun_calls += 1
                return 1

            env_patch = mock.patch.dict(os.environ, env_override or {}, clear=False)
            with env_patch, mock.patch.object(og, "resolve_latest_valid_review_evidence_created_at", side_effect=_fake_resolve):
                rc = og._maybe_rerun_stale_pr_gate_for_receipt(
                    _fake_rerun, repo, pr_obj,
                    comments=[], head_sha=head_sha, pr_number=4888,
                    receipt_created_at="2026-12-26T11:55:00Z",
                    repo_root=Path("."), attempt_state_path=None,
                )
            return rc, ev_calls, rerun_calls

        # (1) Kill-switch=0 -> 0 calls to resolve_latest_valid_review_evidence_created_at and rerun_pr_gate_fn
        rc, ev_c, rr_c = _invoke(
            {**base_pr, "statusCheckRollup": [{"name": "PR Gate", "conclusion": "FAILURE"}]},
            env_override={"AIMBA_OWNER_GATE_STALE_RERUN_ENABLED": "0"},
        )
        self.assertEqual((rc, ev_c, rr_c), (0, 0, 0))

        # (2) statusCheckRollup shows PR Gate SUCCESS or IN_PROGRESS -> 0 calls
        for rollup in (
            [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "SUCCESS"}],
            [{"name": "pr-gate", "status": "IN_PROGRESS", "conclusion": None}],
            [{"name": "PR Gate", "workflowName": "pr-gate.yml", "state": "QUEUED"}],
        ):
            rc, ev_c, rr_c = _invoke(
                {**base_pr, "statusCheckRollup": rollup},
                env_override={"AIMBA_OWNER_GATE_STALE_RERUN_ENABLED": "1"},
            )
            self.assertEqual((rc, ev_c, rr_c), (0, 0, 0), msg=f"rollup={rollup!r}")

        # (3) statusCheckRollup shows PR Gate FAILURE, or rollup missing/empty -> proceeds to verify & rerun
        for rollup_pr in (
            {**base_pr, "statusCheckRollup": [{"name": "PR Gate", "status": "COMPLETED", "conclusion": "FAILURE"}]},
            {**base_pr, "statusCheckRollup": []},
            dict(base_pr),
        ):
            rc, ev_c, rr_c = _invoke(
                rollup_pr,
                env_override={"AIMBA_OWNER_GATE_STALE_RERUN_ENABLED": "1"},
            )
            self.assertEqual((rc, ev_c, rr_c), (1, 1, 1), msg=f"pr={rollup_pr!r}")


if __name__ == "__main__":
    unittest.main()


def test_has_non_failing_pr_gate_rollup_ignores_zero_time_completed_at_placeholder() -> None:
    from scripts.ci._release_train_auto_merge_helpers import has_non_failing_pr_gate_rollup

    pr = {
        "statusCheckRollup": [
            {
                "name": "BMCP conformance suite (hard gate)",
                "workflowName": "PR Gate",
                "status": "COMPLETED",
                "conclusion": "FAILURE",
                "startedAt": "2026-12-26T12:00:00Z",
                "completedAt": "2026-12-26T12:02:00Z",
            },
            {
                "name": "BMCP conformance suite (hard gate)",
                "workflowName": "PR Gate",
                "status": "IN_PROGRESS",
                "conclusion": "",
                "startedAt": "2026-12-26T12:05:00Z",
                "completedAt": "0001-01-01T00:00:00Z",
            },
        ]
    }
    assert has_non_failing_pr_gate_rollup(pr) is True
