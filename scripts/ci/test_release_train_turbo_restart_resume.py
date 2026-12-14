#!/usr/bin/env python3
"""Real cross-process SIGTERM + restart-resume and --max-cycles boundary tests."""
from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import scripts.ci.release_train_turbo as turbo
from scripts.ci.release_train_status import tx_checkpoint_path_for_lock

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TURBO_SCRIPT = _REPO_ROOT / "scripts" / "ci" / "release_train_turbo.py"


def _proc_stat_state(pid: int) -> str | None:
    """Return single-character Linux /proc/<pid>/stat state, or None if missing."""
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 1 :].split()
    return fields[0] if fields else None


def _is_pid_alive_non_zombie(pid: int) -> bool:
    """Return True iff pid exists in the OS process table and is not a zombie."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
    state = _proc_stat_state(pid)
    if state is not None and state == "Z":
        return False
    return True


def _wait_for_pid_gone(pid: int, *, timeout: float = 3.0) -> bool:
    """Poll until pid is completely gone (ESRCH and no /proc/<pid>/stat)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        gone_kill = False
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            gone_kill = True
        except OSError as exc:
            if exc.errno == errno.ESRCH:
                gone_kill = True
        if gone_kill and _proc_stat_state(pid) is None:
            return True
        time.sleep(0.03)
    return False


def _wait_for_file(path: Path, *, timeout: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file() and path.stat().st_size > 0:
            return True
        time.sleep(0.03)
    return False


class TurboRealSigtermRestartResumeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aimba-turbo-e2e-")
        self.tmp = Path(self._td.name)
        self.state_dir = self.tmp / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.lock_file = self.state_dir / "release-train.lock"
        self.status_file = self.state_dir / "status.json"
        self.digest_path = self.state_dir / "baseline_digest.md"
        self.origin_bare = self.tmp / "origin.git"
        self.sync_repo = self.tmp / "sync-repo"
        self.fake_bin = self.tmp / "bin"
        self.fake_bin.mkdir(parents=True, exist_ok=True)
        self.repo = "oahcom/AiMemoryBrainArchitecture"
        self._init_local_sync_repo()
        self._write_fake_gh()

    def tearDown(self) -> None:
        self._td.cleanup()

    def _init_local_sync_repo(self) -> None:
        subprocess.run(
            ["git", "init", "-q", "--bare", str(self.origin_bare)],
            check=True,
            capture_output=True,
            text=True,
        )
        self.sync_repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "init", "-q", "-b", "main"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "config", "user.name", "Test User"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        (self.sync_repo / "README.md").write_text("seed\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "README.md"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "commit", "-q", "-m", "seed"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "remote", "add", "origin", str(self.origin_bare)],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "push", "-q", "origin", "main"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["git", "remote", "set-url", "origin", f"https://github.com/{self.repo}.git"],
            cwd=str(self.sync_repo),
            check=True,
            capture_output=True,
            text=True,
        )

    def _write_fake_gh(self) -> None:
        main_sha = "a" * 40
        gh_path = self.fake_bin / "gh"
        gh_path.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "args = sys.argv[1:]\n"
            f"main_sha = {main_sha!r}\n"
            f"if args[:2] == ['api', 'repos/{self.repo}/git/ref/heads/main']:\n"
            "    print(main_sha if '--jq' in args else json.dumps({'object': {'sha': main_sha}}))\n"
            "    sys.exit(0)\n"
            "if args[:2] == ['pr', 'list']:\n"
            "    print('[]')\n"
            "    sys.exit(0)\n"
            "sys.stderr.write('HTTP 404 Not Found\\n')\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        gh_path.chmod(0o755)

    def _write_cycle_script(
        self,
        *,
        ready_file: Path,
        resume_file: Path,
        tx_id: str,
        ignore_sigterm_in_grandchild: bool,
    ) -> Path:
        script = self.tmp / "fake_release_train_cycle.py"
        main_before = "a" * 40
        main_after = "b" * 40
        gc_script = self.tmp / "fake_grandchild.py"
        gc_ready_file = self.tmp / "grandchild_ready.json"

        gc_script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, signal, sys, time\n"
            "from pathlib import Path\n"
            f"ignore_term = {ignore_sigterm_in_grandchild!r}\n"
            f"gc_ready = Path({str(gc_ready_file)!r})\n"
            "if ignore_term:\n"
            "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "tmp = gc_ready.with_suffix('.tmp')\n"
            "tmp.write_text(json.dumps({'pid': os.getpid(), 'pgid': os.getpgrp(), 'sig_ign': ignore_term}), encoding='utf-8')\n"
            "os.replace(tmp, gc_ready)\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        gc_script.chmod(0o755)

        script.write_text(
            "#!/usr/bin/env python3\n"
            "import argparse, json, os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "parser = argparse.ArgumentParser()\n"
            "parser.add_argument('--repo', required=True)\n"
            "parser.add_argument('--lock-file', required=True)\n"
            "parser.add_argument('--status-file', default=None)\n"
            "parser.add_argument('--require-review-evidence', action='store_true', default=False)\n"
            "parser.add_argument('--session-db', default=None)\n"
            "parser.add_argument('--chatgpt-eval-cmd', default=None)\n"
            "args, _unknown = parser.parse_known_args()\n"
            "lock_path = Path(args.lock_file)\n"
            "tx_path = lock_path.with_suffix(lock_path.suffix + '.tx.json')\n"
            f"ready_file = Path({str(ready_file)!r})\n"
            f"resume_file = Path({str(resume_file)!r})\n"
            f"digest_path = Path({str(self.digest_path)!r})\n"
            f"gc_script = Path({str(gc_script)!r})\n"
            f"gc_ready = Path({str(gc_ready_file)!r})\n"
            f"expected_tx_id = {tx_id!r}\n"
            f"main_before = {main_before!r}\n"
            f"main_after = {main_after!r}\n"
            "if tx_path.is_file():\n"
            "    payload = json.loads(tx_path.read_text(encoding='utf-8'))\n"
            "    if payload.get('tx_id') != expected_tx_id:\n"
            "        sys.stderr.write(f'tx_id mismatch: {payload!r}\\n')\n"
            "        sys.exit(1)\n"
            "    resume_tmp = resume_file.with_suffix('.tmp')\n"
            "    resume_tmp.write_text(\n"
            "        json.dumps({'resumed_tx_id': payload['tx_id'], 'target_sha': payload.get('target_sha'), 'pid': os.getpid()}),\n"
            "        encoding='utf-8',\n"
            "    )\n"
            "    os.replace(resume_tmp, resume_file)\n"
            "    digest_path.write_text(f'head_sha: {main_after}\\n', encoding='utf-8')\n"
            "    tx_path.unlink()\n"
            "    print(json.dumps({\n"
            "        'status': 'promoted',\n"
            "        'promoted': True,\n"
            "        'main_before': main_before,\n"
            "        'main_after': main_after,\n"
            "        'retry_class': 'progress',\n"
            "        'retry_after_seconds': 0,\n"
            "        'blocker_kind': 'none',\n"
            "    }), flush=True)\n"
            "    sys.exit(0)\n"
            "# Gen 1: persist tx_checkpoint atomically, spawn real grandchild, publish readiness, block.\n"
            "tx_payload = {\n"
            "    'schema_version': 1,\n"
            "    'tx_id': expected_tx_id,\n"
            "    'phase': 'phase2_push',\n"
            "    'target_sha': main_after,\n"
            "    'child_pid': os.getpid(),\n"
            "}\n"
            "tx_tmp = tx_path.with_suffix('.tx.tmp')\n"
            "with open(tx_tmp, 'w', encoding='utf-8') as fh:\n"
            "    json.dump(tx_payload, fh)\n"
            "    fh.flush()\n"
            "    os.fsync(fh.fileno())\n"
            "os.replace(tx_tmp, tx_path)\n"
            "gc = subprocess.Popen([sys.executable, str(gc_script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            "deadline = time.monotonic() + 5.0\n"
            "while time.monotonic() < deadline and not gc_ready.is_file():\n"
            "    time.sleep(0.02)\n"
            "if not gc_ready.is_file():\n"
            "    sys.stderr.write('grandchild failed to signal readiness\\n')\n"
            "    sys.exit(1)\n"
            "ready_tmp = ready_file.with_suffix('.tmp')\n"
            "ready_tmp.write_text(\n"
            "    json.dumps({'child_pid': os.getpid(), 'grandchild_pid': gc.pid, 'pgid': os.getpgrp()}),\n"
            "    encoding='utf-8',\n"
            ")\n"
            "os.replace(ready_tmp, ready_file)\n"
            "print(f'CYCLE_READY child={os.getpid()} grandchild={gc.pid}', flush=True)\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return script

    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = dict(os.environ)
        env["PATH"] = f"{self.fake_bin}:{env.get('PATH', '')}"
        env["PYTHONPATH"] = str(_REPO_ROOT)
        env["AIMBA_SYNC_REPO_DIR"] = str(self.sync_repo)
        env["AIMBA_STATE_DIR"] = str(self.state_dir)
        env["AIMBA_CARRYOVER_LOOKBACK_DAYS"] = "1"
        env["AIMBA_TURBO_STOP_GRACE_SECONDS"] = "5.0"
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"url.{self.origin_bare.as_uri()}.insteadOf"
        env["GIT_CONFIG_VALUE_0"] = f"https://github.com/{self.repo}.git"
        env.pop("AIMBA_TURBO_MAX_CYCLES", None)
        env.pop("AIMBA_GEMINI_BRIDGE_URLS", None)
        env.pop("AIMBA_SO_MCP_HEALTH_URL", None)
        if extra:
            env.update(extra)
        return env

    def _run_sigterm_then_resume_scenario(
        self,
        *,
        tx_id: str,
        ignore_sigterm_in_grandchild: bool,
    ) -> None:
        ready_file = self.tmp / f"ready_{tx_id}.json"
        resume_file = self.tmp / f"resume_{tx_id}.json"
        cycle_script = self._write_cycle_script(
            ready_file=ready_file,
            resume_file=resume_file,
            tx_id=tx_id,
            ignore_sigterm_in_grandchild=ignore_sigterm_in_grandchild,
        )
        tx_path = tx_checkpoint_path_for_lock(str(self.lock_file))

        # Generation 1: launch real release_train_turbo.py subprocess.
        gen1_cmd = [
            sys.executable,
            str(_TURBO_SCRIPT),
            "--repo",
            self.repo,
            "--lock-file",
            str(self.lock_file),
            "--status-file",
            str(self.status_file),
            "--baseline-digest",
            str(self.digest_path),
            "--release-train-script",
            str(cycle_script),
            "--idle-poll-seconds",
            "60",
            "--permanent-poll-seconds",
            "60",
        ]
        gen1 = subprocess.Popen(
            gen1_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=self._base_env(),
        )
        child_pid = -1
        grandchild_pid = -1
        try:
            self.assertTrue(
                _wait_for_file(ready_file, timeout=8.0),
                msg=f"Gen 1 cycle script did not reach ready state; poll={gen1.poll()}",
            )
            ready = json.loads(ready_file.read_text(encoding="utf-8"))
            child_pid = int(ready["child_pid"])
            grandchild_pid = int(ready["grandchild_pid"])

            # Verify child, grandchild, and persisted tx_checkpoint are live before SIGTERM.
            self.assertTrue(_is_pid_alive_non_zombie(child_pid), f"child {child_pid} not alive")
            self.assertTrue(
                _is_pid_alive_non_zombie(grandchild_pid),
                f"grandchild {grandchild_pid} not alive",
            )
            self.assertTrue(tx_path.is_file(), "tx_checkpoint missing before SIGTERM")

            # Send real SIGTERM to Generation 1 release_train_turbo.py process.
            gen1.send_signal(signal.SIGTERM)
            gen1_out, gen1_err = gen1.communicate(timeout=12.0)

            # (a) Generation 1 exited cleanly.
            self.assertEqual(
                gen1.returncode,
                0,
                msg=f"Gen 1 rc={gen1.returncode}\nstdout:\n{gen1_out}\nstderr:\n{gen1_err}",
            )
            self.assertIn("event=supervisor_exit", gen1_out)
            self.assertIn("action=stop_requested", gen1_out)

            # (b) Child and grandchild are both truly reaped (no remnants, no orphans).
            self.assertTrue(
                _wait_for_pid_gone(child_pid, timeout=3.0),
                f"child {child_pid} survived SIGTERM (stat={_proc_stat_state(child_pid)!r})",
            )
            self.assertTrue(
                _wait_for_pid_gone(grandchild_pid, timeout=3.0),
                f"grandchild {grandchild_pid} survived SIGTERM (stat={_proc_stat_state(grandchild_pid)!r})",
            )

            # (c) tx_checkpoint remains intact and uncorrupted on disk.
            self.assertTrue(tx_path.is_file(), "tx_checkpoint was lost after Gen 1 SIGTERM")
            persisted = json.loads(tx_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["tx_id"], tx_id)
            self.assertEqual(persisted["phase"], "phase2_push")
        finally:
            if gen1.poll() is None:
                gen1.kill()
                gen1.wait(timeout=5.0)
            for stray in (child_pid, grandchild_pid):
                if stray > 0 and _is_pid_alive_non_zombie(stray):
                    try:
                        os.kill(stray, signal.SIGKILL)
                    except OSError:
                        pass

        # Generation 2: launch a brand-new real release_train_turbo.py pointing to same state dir.
        # Configure an unreachable health endpoint + 60s idle poll to prove has_tx=True bypasses both.
        gen2_cmd = [
            sys.executable,
            str(_TURBO_SCRIPT),
            "--repo",
            self.repo,
            "--lock-file",
            str(self.lock_file),
            "--status-file",
            str(self.status_file),
            "--baseline-digest",
            str(self.digest_path),
            "--release-train-script",
            str(cycle_script),
            "--idle-poll-seconds",
            "60",
            "--permanent-poll-seconds",
            "60",
            "--max-cycles",
            "1",
        ]
        t0 = time.monotonic()
        gen2 = subprocess.run(
            gen2_cmd,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
            env=self._base_env({"AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:1/unreachable"}),
        )
        gen2_elapsed = time.monotonic() - t0

        self.assertEqual(
            gen2.returncode,
            0,
            msg=f"Gen 2 rc={gen2.returncode}\nstdout:\n{gen2.stdout}\nstderr:\n{gen2.stderr}",
        )
        self.assertLess(
            gen2_elapsed,
            5.0,
            f"Gen 2 took {gen2_elapsed:.2f}s (expected immediate TX resume bypassing idle/health wait)",
        )
        self.assertIn("event=cycle_start", gen2.stdout)
        self.assertIn("has_tx=True", gen2.stdout)
        self.assertIn("event=cycle_end", gen2.stdout)
        self.assertLess(
            gen2.stdout.index("event=cycle_start"),
            gen2.stdout.index("event=cycle_end"),
        )
        self.assertNotIn("health_wait:", gen2.stdout)
        self.assertNotIn("wait_idle", gen2.stdout)
        self.assertFalse(tx_path.exists(), "Gen 2 did not clear tx_checkpoint after resuming")
        self.assertTrue(resume_file.is_file(), "Gen 2 did not record resume receipt")
        receipt = json.loads(resume_file.read_text(encoding="utf-8"))
        self.assertEqual(receipt["resumed_tx_id"], tx_id)

    def test_01_real_sigterm_reaps_child_and_grandchild_then_gen2_resumes_tx(self) -> None:
        self._run_sigterm_then_resume_scenario(
            tx_id="tx-normal-sigterm",
            ignore_sigterm_in_grandchild=False,
        )

    def test_02_real_sigterm_reaps_sig_ign_grandchild_via_sigkill_then_gen2_resumes_tx(self) -> None:
        self._run_sigterm_then_resume_scenario(
            tx_id="tx-sig-ign-grandchild",
            ignore_sigterm_in_grandchild=True,
        )


class TurboMaxCyclesBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aimba-turbo-maxcycles-")
        self.tmp = Path(self._td.name)
        self.lock_file = self.tmp / "release-train.lock"
        self.status_file = self.tmp / "status.json"
        self.digest_path = self.tmp / "baseline_digest.md"

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_01_resolve_max_cycles_env_default_and_bounds(self) -> None:
        self.assertIsNone(turbo.resolve_max_cycles(None, env={}))
        self.assertIsNone(turbo.resolve_max_cycles(None, env={turbo.MAX_CYCLES_ENV: "   "}))
        self.assertEqual(turbo.resolve_max_cycles(None, env={turbo.MAX_CYCLES_ENV: "0"}), 0)
        self.assertEqual(turbo.resolve_max_cycles(None, env={turbo.MAX_CYCLES_ENV: "1"}), 1)
        self.assertEqual(
            turbo.resolve_max_cycles(None, env={turbo.MAX_CYCLES_ENV: str(turbo.MAX_CYCLES_LIMIT)}),
            turbo.MAX_CYCLES_LIMIT,
        )
        # Explicit argument overrides env.
        self.assertEqual(
            turbo.resolve_max_cycles(3, env={turbo.MAX_CYCLES_ENV: "99"}),
            3,
        )
        # Invalid or out-of-bounds env values fail closed.
        for bad_env in ("-1", "-999", str(turbo.MAX_CYCLES_LIMIT + 1), "abc", "1.5", "NaN"):
            with self.assertRaises(ValueError, msg=f"expected ValueError for env={bad_env!r}"):
                turbo.resolve_max_cycles(None, env={turbo.MAX_CYCLES_ENV: bad_env})
        # Invalid or out-of-bounds explicit values fail closed.
        for bad_val in (-1, turbo.MAX_CYCLES_LIMIT + 1, True, False):
            with self.assertRaises(ValueError, msg=f"expected ValueError for explicit={bad_val!r}"):
                turbo.resolve_max_cycles(bad_val, env={})

    def test_02_cli_rejects_out_of_bounds_and_honors_env_max_cycles(self) -> None:
        base_env = dict(os.environ)
        base_env["PYTHONPATH"] = str(_REPO_ROOT)
        base_env.pop(turbo.MAX_CYCLES_ENV, None)

        # CLI out-of-bounds must fail closed with non-zero exit code.
        for bad_arg in ("-1", str(turbo.MAX_CYCLES_LIMIT + 1)):
            proc = subprocess.run(
                [
                    sys.executable,
                    str(_TURBO_SCRIPT),
                    "--lock-file",
                    str(self.lock_file),
                    "--max-cycles",
                    bad_arg,
                ],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
                env=base_env,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected non-zero exit for --max-cycles {bad_arg}")
            self.assertIn(turbo.MAX_CYCLES_ENV, proc.stderr)

        # Env out-of-bounds or non-integer must fail closed with non-zero exit code.
        for bad_env in ("-2", str(turbo.MAX_CYCLES_LIMIT + 1), "not_a_number"):
            env = dict(base_env)
            env[turbo.MAX_CYCLES_ENV] = bad_env
            proc = subprocess.run(
                [
                    sys.executable,
                    str(_TURBO_SCRIPT),
                    "--lock-file",
                    str(self.lock_file),
                ],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
                env=env,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"expected non-zero exit for env={bad_env!r}")
            self.assertIn(turbo.MAX_CYCLES_ENV, proc.stderr)

        # --max-cycles 0 exits cleanly with 0 cycles executed.
        proc_zero = subprocess.run(
            [
                sys.executable,
                str(_TURBO_SCRIPT),
                "--lock-file",
                str(self.lock_file),
                "--max-cycles",
                "0",
            ],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
            env=base_env,
        )
        self.assertEqual(proc_zero.returncode, 0, msg=proc_zero.stderr)
        self.assertIn("action=max_cycles_zero", proc_zero.stdout)
        self.assertIn("cycles=0", proc_zero.stdout)

        # Env AIMBA_TURBO_MAX_CYCLES=1 controls cycle count without --max-cycles flag.
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        gh_path = fake_bin / "gh"
        gh_path.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "sys.stderr.write('HTTP 404 Not Found\\n')\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        gh_path.chmod(0o755)
        tx_path = tx_checkpoint_path_for_lock(str(self.lock_file))
        tx_path.write_text(json.dumps({"tx_id": "env-max-cycles-1"}), encoding="utf-8")
        cycle_script = self.tmp / "one_shot_cycle.py"
        cycle_script.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "from pathlib import Path\n"
            f"Path({str(tx_path)!r}).unlink(missing_ok=True)\n"
            "print(json.dumps({'status': 'idle', 'promoted': False, 'retry_class': 'idle'}), flush=True)\n",
            encoding="utf-8",
        )
        cycle_script.chmod(0o755)
        env_one = dict(base_env)
        env_one["PATH"] = f"{fake_bin}:{env_one.get('PATH', '')}"
        env_one[turbo.MAX_CYCLES_ENV] = "1"
        env_one["AIMBA_GEMINI_BRIDGE_URLS"] = "http://127.0.0.1:1/unreachable"
        proc_env = subprocess.run(
            [
                sys.executable,
                str(_TURBO_SCRIPT),
                "--lock-file",
                str(self.lock_file),
                "--status-file",
                str(self.status_file),
                "--baseline-digest",
                str(self.digest_path),
                "--release-train-script",
                str(cycle_script),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
            env=env_one,
        )
        self.assertEqual(proc_env.returncode, 0, msg=f"stdout:\n{proc_env.stdout}\nstderr:\n{proc_env.stderr}")
        self.assertIn("event=cycle_start", proc_env.stdout)
        self.assertIn("has_tx=True", proc_env.stdout)
        self.assertIn("event=supervisor_exit", proc_env.stdout)
        self.assertIn("cycles=1", proc_env.stdout)
        self.assertFalse(tx_path.exists())

    def test_03_run_forever_rejects_out_of_bounds_and_supports_zero(self) -> None:
        calls = 0

        def _run_cycle(_cmd: Any, _d: str) -> tuple[int, str, str]:
            nonlocal calls
            calls += 1
            return 0, json.dumps({"status": "idle", "retry_class": "idle"}), ""

        sup = turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("true",),
            lock_file=str(self.lock_file),
            baseline_digest_path=self.digest_path,
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
                cst_date=d, main_sha="a" * 40, today_branch=f"release/{d}",
                today_branch_sha="", eligible_prs=(),
            ),
            run_cycle_fn=_run_cycle,
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(turbo.MAX_CYCLES_ENV, None)
            self.assertEqual(sup.run_forever(max_cycles=0), 0)
            self.assertEqual(calls, 0)
            with self.assertRaises(ValueError):
                sup.run_forever(max_cycles=-1)
            with self.assertRaises(ValueError):
                sup.run_forever(max_cycles=turbo.MAX_CYCLES_LIMIT + 1)


if __name__ == "__main__":
    unittest.main()
