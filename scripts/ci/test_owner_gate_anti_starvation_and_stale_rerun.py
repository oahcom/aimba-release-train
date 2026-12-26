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
            )
            try:
                act3, _ = sup3.run_once()
            finally:
                sup3.close()
            self.assertEqual(act3, "wait_blocked:main_sync_blocked")
            self.assertEqual(len(calls), 0)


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


if __name__ == "__main__":
    unittest.main()
