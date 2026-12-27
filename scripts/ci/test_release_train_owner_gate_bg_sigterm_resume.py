"""Real-subprocess SIGTERM cleanup (with grandchildren) & restart-resume hard gate for Issue #487."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CI_DIR.parents[1]
for _p in (str(_CI_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from _sigterm_subprocess_test_helpers import (
    assert_pgid_dead,
    assert_pid_dead,
    build_turbo_test_env,
    kill_process_group_quietly,
    wait_for_json,
    write_script,
)


class TestOwnerGateBgRealSubprocessSigtermAndResume(unittest.TestCase):
    """CI hard gate: real TurboSupervisor + main cycle + owner-gate-bg + grandchildren SIGTERM & resume."""

    def test_sigterm_reaps_main_cycle_and_owner_gate_bg_grandchildren_and_resumes_idempotent_rerun_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba_bg_sigterm_") as td:
            tmp = Path(td)
            lock_file = tmp / "release-train.lock"
            digest_path = tmp / "baseline_digest.md"
            attempt_state_path = tmp / "pr_owner_gate_attempts.json"
            cycle_pids_file = tmp / "cycle_pids.json"
            bg_pids_file = tmp / "bg_pids.json"
            rerun_log_file = tmp / "rerun_log.jsonl"

            cycle_worker = write_script(
                tmp / "cycle_worker.py",
                """
                import json, os, pathlib, subprocess, sys, time
                out_path = pathlib.Path(sys.argv[1])
                grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
                out_path.write_text(
                    json.dumps({
                        "child_pid": os.getpid(),
                        "child_pgid": os.getpgrp(),
                        "grandchild_pid": grandchild.pid,
                        "grandchild_pgid": os.getpgid(grandchild.pid),
                    }),
                    encoding="utf-8",
                )
                time.sleep(120)
                """,
            )
            bg_worker = write_script(
                tmp / "bg_worker.py",
                """
                import json, os, pathlib, subprocess, sys, time
                out_path = pathlib.Path(sys.argv[1])
                grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
                out_path.write_text(
                    json.dumps({
                        "bg_child_pid": os.getpid(),
                        "bg_child_pgid": os.getpgrp(),
                        "bg_grandchild_pid": grandchild.pid,
                        "bg_grandchild_pgid": os.getpgid(grandchild.pid),
                    }),
                    encoding="utf-8",
                )
                time.sleep(120)
                """,
            )
            supervisor_runner = write_script(
                tmp / "run_supervisor.py",
                """
                from datetime import datetime, timezone
                import json, os, pathlib, signal, subprocess, sys
                from scripts.ci import _release_train_auto_merge_helpers as am_helpers
                from scripts.ci import release_train_turbo as turbo
                from scripts.ci.release_train_git_utils import managed_repo_lock

                mode = sys.argv[1]
                lock_file = sys.argv[2]
                digest_path = pathlib.Path(sys.argv[3])
                attempt_state_path = pathlib.Path(sys.argv[4])
                cycle_worker = sys.argv[5]
                cycle_pids_file = sys.argv[6]
                bg_worker = sys.argv[7]
                bg_pids_file = sys.argv[8]
                rerun_log_file = pathlib.Path(sys.argv[9])

                head_sha = "a" * 40
                repo = "oahcom/AiMemoryBrainArchitecture"

                def _fake_gh_json(_args):
                    if mode == "first":
                        return [{"databaseId": 9001, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-26T07:00:00Z"}]
                    return [
                        {"databaseId": 9001, "conclusion": "failure", "status": "completed", "startedAt": "2026-12-26T07:00:00Z"},
                    ]

                def _fake_write(cmd, **_kw):
                    with rerun_log_file.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps({"mode": mode, "cmd": list(cmd)}) + "\\n")
                    return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

                tick_counter = {"n": 0}

                def _bg_fn(cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None):
                    tick_counter["n"] += 1
                    reruns = am_helpers.run_stale_pr_gate_rerun(
                        repo, head_sha, workflow_name="pr-gate.yml",
                        gh_json_fn=_fake_gh_json, write_fn=_fake_write, run_fn=subprocess.run,
                        lock_fn=managed_repo_lock, only_before_created_at="2026-12-26T07:30:00Z",
                        pr_number=4860, attempt_state_path=attempt_state_path, max_per_head=2,
                    )
                    if mode == "first" and tick_counter["n"] >= 2:
                        sup._run_interruptible_gh([sys.executable, bg_worker, bg_pids_file], timeout_seconds=60.0)
                    return {
                        "active_release_branch": active_branch or f"release/{cst_date}",
                        "owner_gate_stats": {"auto_merged": 0, "stale_reruns": reruns},
                    }

                identity = turbo.compute_work_identity(
                    cst_date="2026-12-26", main_sha="1" * 40, today_branch="release/2026-12-26",
                    today_branch_sha="2" * 40, eligible_prs=(4860,),
                )
                cmd = (
                    (sys.executable, cycle_worker, cycle_pids_file)
                    if mode == "first"
                    else (sys.executable, "-c", "import json; print(json.dumps({'status': 'idle', 'promoted': False}))")
                )
                sup = turbo.TurboSupervisor(
                    repo=repo,
                    release_train_cmd=cmd,
                    lock_file=lock_file,
                    baseline_digest_path=digest_path,
                    bg_join_timeout_seconds=8.0,
                    now_utc_fn=lambda: datetime(2026, 12, 25, 20, 0, 0, tzinfo=timezone.utc),
                    fetch_work_identity_fn=lambda _d: identity,
                    health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                    owner_gate_bg_fn=_bg_fn,
                    owner_gate_bg_loop_enabled=True,
                    owner_gate_bg_interval_seconds=0.1,
                    owner_gate_bg_max_runs_per_cycle=5,
                )
                signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
                raise SystemExit(sup.run_forever(max_cycles=1 if mode == "resume" else None))
                """,
            )

            env = build_turbo_test_env(_REPO_ROOT, ci_dir=_CI_DIR, extra={"AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD": "2"})
            proc1 = subprocess.Popen(
                [
                    sys.executable, str(supervisor_runner), "first", str(lock_file), str(digest_path),
                    str(attempt_state_path), str(cycle_worker), str(cycle_pids_file),
                    str(bg_worker), str(bg_pids_file), str(rerun_log_file),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True,
            )
            try:
                cycle_info = wait_for_json(cycle_pids_file, timeout=10.0)
                bg_info = wait_for_json(bg_pids_file, timeout=10.0)
                os.kill(proc1.pid, signal.SIGTERM)
                stdout1, stderr1 = proc1.communicate(timeout=12.0)
                self.assertEqual(proc1.returncode, 0, f"proc1 rc={proc1.returncode}\nstdout={stdout1}\nstderr={stderr1}")
                for pid_key in ("child_pid", "grandchild_pid"):
                    assert_pid_dead(int(cycle_info[pid_key]), timeout=5.0)
                assert_pgid_dead(int(cycle_info["child_pgid"]), timeout=5.0)
                for pid_key in ("bg_child_pid", "bg_grandchild_pid"):
                    assert_pid_dead(int(bg_info[pid_key]), timeout=5.0)
                assert_pgid_dead(int(bg_info["bg_child_pgid"]), timeout=5.0)
            finally:
                kill_process_group_quietly(proc1)

            # State file must be intact valid JSON with count=1 for run 9001.
            state = json.loads(attempt_state_path.read_text(encoding="utf-8"))
            head_key = f"oahcom/aimemorybrainarchitecture#4860:{'a' * 40}"
            self.assertEqual(state["_stale_reruns"][head_key]["count"], 1)
            self.assertEqual(state["_stale_reruns"][head_key]["runs"]["9001"], "2026-12-26T07:30:00Z")

            # Restart supervisor: same (run_id=9001, anchor_ts) must NOT trigger a duplicate rerun.
            proc2 = subprocess.Popen(
                [
                    sys.executable, str(supervisor_runner), "resume", str(lock_file), str(digest_path),
                    str(attempt_state_path), str(cycle_worker), str(cycle_pids_file),
                    str(bg_worker), str(bg_pids_file), str(rerun_log_file),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True,
            )
            try:
                stdout2, stderr2 = proc2.communicate(timeout=12.0)
                self.assertEqual(proc2.returncode, 0, f"proc2 rc={proc2.returncode}\nstdout={stdout2}\nstderr={stderr2}")
            finally:
                kill_process_group_quietly(proc2)

            log_lines = [json.loads(line) for line in rerun_log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertEqual(len(log_lines), 1, f"expected strictly 1 idempotent rerun across restart, got {log_lines}")
            self.assertIn("event=owner_gate_bg_tick", stdout1)
            self.assertIn("event=owner_gate_bg_tick", stdout2)

    def test_sigterm_interrupts_long_owner_gate_bg_self_pipe_wait_immediately(self) -> None:
        with tempfile.TemporaryDirectory(prefix="aimba_bg_wait_") as td:
            tmp = Path(td)
            ready_file = tmp / "ready.json"
            runner = write_script(
                tmp / "run_wait.py",
                """
                from datetime import datetime, timezone
                import json, pathlib, signal, sys, time
                from scripts.ci import release_train_turbo as turbo

                ready_path = pathlib.Path(sys.argv[1])
                lock_file = sys.argv[2]
                digest_path = pathlib.Path(sys.argv[3])

                def _bg_fn(cst_date: str, active_branch: str | None = None, auto_squash_merge: bool | None = None):
                    ready_path.write_text(json.dumps({"tick": 1}), encoding="utf-8")
                    return {"active_release_branch": active_branch or f"release/{cst_date}", "owner_gate_stats": {"auto_merged": 0, "stale_reruns": 0}}

                identity = turbo.compute_work_identity(
                    cst_date="2026-12-26", main_sha="1" * 40, today_branch="release/2026-12-26",
                    today_branch_sha="2" * 40, eligible_prs=(),
                )
                sup = turbo.TurboSupervisor(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    release_train_cmd=(sys.executable, "-c", "import time; time.sleep(60)"),
                    lock_file=lock_file,
                    baseline_digest_path=digest_path,
                    bg_join_timeout_seconds=5.0,
                    now_utc_fn=lambda: datetime(2026, 12, 25, 20, 0, 0, tzinfo=timezone.utc),
                    fetch_work_identity_fn=lambda _d: identity,
                    health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                    owner_gate_bg_fn=_bg_fn,
                    owner_gate_bg_loop_enabled=True,
                    owner_gate_bg_interval_seconds=60.0,
                    owner_gate_bg_max_runs_per_cycle=10,
                )
                signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
                raise SystemExit(sup.run_forever())
                """,
            )
            env = build_turbo_test_env(_REPO_ROOT, ci_dir=_CI_DIR)
            proc = subprocess.Popen(
                [sys.executable, str(runner), str(ready_file), str(tmp / "l.lock"), str(tmp / "d.md")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, start_new_session=True,
            )
            try:
                wait_for_json(ready_file, timeout=8.0)
                time.sleep(0.15)  # allow bg thread to enter self-pipe selectors wait(60.0)
                t0 = time.monotonic()
                os.kill(proc.pid, signal.SIGTERM)
                stdout, stderr = proc.communicate(timeout=8.0)
                elapsed = time.monotonic() - t0
                self.assertEqual(proc.returncode, 0, f"rc={proc.returncode}\nstdout={stdout}\nstderr={stderr}")
                self.assertLess(elapsed, 3.0, f"self-pipe wait(60s) should wake immediately on SIGTERM, took {elapsed:.2f}s")
            finally:
                kill_process_group_quietly(proc)


if __name__ == "__main__":
    unittest.main()
