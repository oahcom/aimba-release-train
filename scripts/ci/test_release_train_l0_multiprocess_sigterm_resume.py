"""L0 real-multiprocess CI regression gate for Cycle-1 SIGTERM zero-orphan
reclamation and Cycle-2 restart-resume across release_train_turbo.py.

Zero pure mocks:
- Launches real `release_train_turbo.py` supervisor processes via
  `subprocess.Popen(..., start_new_session=True)`.
- Runs a real child `release_train.py` worker holding a real `fcntl.flock` lock,
  real `_TrainStatusScope` writing `status.json`, real `ShutdownSignalGuard`,
  and real busy descendants (including a live `git` binary subprocess and nested
  grandchild/great-grandchild processes).
- Delivers real `os.killpg(os.getpgid(proc.pid), signal.SIGTERM)` mid-cycle and
  verifies `survivors == 0` via OS-level `/proc/<pid>/stat` starttime + PGID
  checks, released flock, and clean uncorrupted `status.json`.
- Starts a second real `release_train_turbo.py` instance reusing the exact same
  state directory, lock file, and `status.json`, verifying zero deadlock and a
  completed Cycle-2 with real cycle logs and updated `status.json`.
"""
from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path
from typing import Any, Callable

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_DIR = Path(__file__).resolve().parent
REAL_TURBO_SCRIPT = CI_DIR / "release_train_turbo.py"

if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

from _sigterm_subprocess_test_helpers import (  # noqa: E402
    build_turbo_test_env as _build_turbo_test_env,
    is_flock_held as _is_flock_held,
)


def _env_float(name: str, default: float, *, min_val: float = 0.01, max_val: float = 120.0) -> float:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    val = float(raw)
    if not (min_val <= val <= max_val):
        raise ValueError(f"{name}={val} out of bounds [{min_val}, {max_val}]")
    return val


def _ready_timeout() -> float:
    return _env_float("AIMBA_TEST_SIGTERM_READY_TIMEOUT_SECONDS", 20.0, min_val=1.0, max_val=120.0)


def _exit_timeout() -> float:
    return _env_float("AIMBA_TEST_SIGTERM_EXIT_TIMEOUT_SECONDS", 20.0, min_val=1.0, max_val=120.0)


def _reclaim_timeout() -> float:
    return _env_float("AIMBA_TEST_SIGTERM_RECLAIM_TIMEOUT_SECONDS", 5.0, min_val=0.5, max_val=60.0)


def _poll_interval() -> float:
    return _env_float("AIMBA_TEST_SIGTERM_POLL_INTERVAL_SECONDS", 0.05, min_val=0.01, max_val=2.0)


def _wait_until(predicate: Callable[[], bool], *, timeout: float) -> bool:
    interval = _poll_interval()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _read_proc_starttime(pid: int) -> int | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat.rfind(")")
        if rparen < 0:
            return None
        fields = stat[rparen + 2 :].split()
        return int(fields[19])
    except (OSError, ValueError, IndexError):
        return None


def _pid_same_instance_alive(pid: int, expected_starttime: int | None) -> bool:
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat.rfind(")")
        if rparen >= 0:
            fields = stat[rparen + 2 :].split()
            if fields and fields[0] in ("Z", "X", "x"):
                return False
            if expected_starttime is not None:
                return len(fields) > 19 and int(fields[19]) == expected_starttime
    except (OSError, ValueError, IndexError):
        return False
    if expected_starttime is None:
        return True
    cur = _read_proc_starttime(pid)
    return cur is not None and cur == expected_starttime


def _pgid_living_pids(pgid: int) -> list[int]:
    alive: list[int] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return alive
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            if os.getpgid(pid) == pgid:
                stat = (entry / "stat").read_text(encoding="utf-8")
                rparen = stat.rfind(")")
                if rparen >= 0:
                    state_char = stat[rparen + 2 :].split()[0]
                    if state_char == "Z":
                        continue
                alive.append(pid)
        except (OSError, IndexError):
            continue
    return alive


def _write_executable(path: Path, content: str) -> Path:
    import textwrap
    dedented = textwrap.dedent(content).lstrip("\n")
    path.write_text(dedented.rstrip() + "\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _init_local_git_repo(tmp_path: Path) -> tuple[Path, Path, str]:
    bare = tmp_path / "origin.git"
    work = tmp_path / "seed_work"
    sync = tmp_path / "sync_repo"
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "ART L0 Test",
        "GIT_AUTHOR_EMAIL": "art-l0@example.com",
        "GIT_COMMITTER_NAME": "ART L0 Test",
        "GIT_COMMITTER_EMAIL": "art-l0@example.com",
    }
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True)
    (work / "README.md").write_text("l0 multiprocess sigterm resume test\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True, env=git_env)
    subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, env=git_env, capture_output=True)
    subprocess.run(["git", "-C", str(work), "push", "origin", "main"], check=True, env=git_env, capture_output=True)
    sha = subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "clone", str(bare), str(sync)], check=True, capture_output=True)
    return bare, sync, sha


def _create_fake_gh(fake_bin: Path, main_sha: str) -> None:
    fake_bin.mkdir(parents=True, exist_ok=True)
    _write_executable(
        fake_bin / "gh",
        f"""
        #!/usr/bin/env python3
        import sys
        args = sys.argv[1:]
        joined = " ".join(args)
        if args[:2] == ["api", "repos/oahcom/l0-e2e-repo/git/ref/heads/main"]:
            print({main_sha!r})
            raise SystemExit(0)
        if args[:2] == ["pr", "list"]:
            print("[]")
            raise SystemExit(0)
        if args and args[0] == "api":
            if "/branches" in joined:
                if "--jq" in args:
                    raise SystemExit(0)
                print("[]")
                raise SystemExit(0)
            if "graphql" in args:
                print('[{{"data":{{"repository":{{"pullRequests":{{"nodes":[],"pageInfo":{{"hasNextPage":false,"endCursor":null}}}}}}}}}}]')
                raise SystemExit(0)
            if "/git/matching-refs/" in joined:
                print("[]")
                raise SystemExit(0)
            if "/git/ref/heads/release/" in joined:
                print("gh: Not Found (HTTP 404)", file=sys.stderr)
                raise SystemExit(1)
            print("{{}}")
            raise SystemExit(0)
        if args[:2] == ["auth", "token"]:
            print("fake-l0-e2e-token")
            raise SystemExit(0)
        print("[]")
        raise SystemExit(0)
        """,
    )


def _create_l0_cycle_worker(
    runner_dir: Path,
    *,
    lock_file: Path,
    status_file: Path,
    ready_file: Path,
    pids_file: Path,
    resume_file: Path,
    main_sha: str,
    tx_id: str,
    ignore_sigterm_in_grandchild: bool,
) -> Path:
    script = f"""
    #!/usr/bin/env python3
    import fcntl
    import json
    import os
    import signal
    import subprocess
    import sys
    import time
    from pathlib import Path

    sys.path.insert(0, {str(CI_DIR)!r})
    from release_train_status import _TrainStatusScope, TrainSignalAbort

    lock_path = Path({str(lock_file)!r})
    tx_path = Path(f"{{lock_path}}.tx.json")
    status_path = Path({str(status_file)!r})
    ready_path = Path({str(ready_file)!r})
    pids_path = Path({str(pids_file)!r})
    resume_path = Path({str(resume_file)!r})
    main_sha = {main_sha!r}
    tx_id = {tx_id!r}
    ignore_sigterm_gc = {ignore_sigterm_in_grandchild!r}

    def _read_starttime(pid: int) -> int | None:
        try:
            stat = Path(f"/proc/{{pid}}/stat").read_text(encoding="utf-8")
            rparen = stat.rfind(")")
            return int(stat[rparen + 2:].split()[19]) if rparen >= 0 else None
        except Exception:
            return None

    def _atomic_write_json(path: Path, payload: object) -> None:
        tmp = path.with_name(f".{{path.name}}.{{os.getpid()}}.tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(tmp, path)

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(json.dumps({{"status": "blocked", "error_type": "LockContentionError"}}), flush=True)
        os.close(fd)
        raise SystemExit(99)

    exit_code = 0
    try:
        try:
            with _TrainStatusScope(str(lock_path), dry_run=False, status_file=str(status_path)) as status:
                reconciled = status.reconcile_stale()
                if tx_path.is_file():
                    tx_data = json.loads(tx_path.read_text(encoding="utf-8"))
                    status.mark_running("release/2026-12-18", "release/2026-12-19", phase="cycle2_resume")
                    git_sha = subprocess.check_output(
                        ["git", "-C", os.environ["AIMBA_SYNC_REPO_DIR"], "rev-parse", "HEAD"],
                        text=True,
                    ).strip()
                    tx_path.unlink()
                    _atomic_write_json(
                        resume_path,
                        {{
                            "resumed_tx_id": tx_data["tx_id"],
                            "resumed_phase": tx_data["phase"],
                            "resumed_by_pid": os.getpid(),
                            "reconciled_prior_state": (reconciled or {{}}).get("state", ""),
                            "verified_git_sha": git_sha,
                        }},
                    )
                    status.mark_finished(
                        state="promoted",
                        phase="completed",
                        target_sha=git_sha,
                    )
                    print(
                        json.dumps(
                            {{
                                "status": "promoted",
                                "promoted": True,
                                "main_before": main_sha,
                                "main_after": git_sha,
                                "retry_class": "progress",
                                "retry_after_seconds": 0,
                                "blocker_kind": "none",
                            }}
                        ),
                        flush=True,
                    )
                else:
                    status.mark_running("release/2026-12-18", "release/2026-12-19", phase="phase2_in_progress")
                    _atomic_write_json(
                        tx_path,
                        {{
                            "tx_id": tx_id,
                            "phase": "phase2_in_progress",
                            "target_sha": main_sha,
                            "worker_pid": os.getpid(),
                        }},
                    )
                    git_proc = subprocess.Popen(
                        ["git", "-C", os.environ["AIMBA_SYNC_REPO_DIR"], "hash-object", "--stdin"],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                    )
                    gg_file = Path({str(ready_file.parent / "gg.pid")!r})
                    gc_code = (
                        "import os, signal, subprocess, sys, time; "
                        + ("signal.signal(signal.SIGTERM, signal.SIG_IGN); " if ignore_sigterm_gc else "")
                        + "gg = subprocess.Popen([sys.executable, '-c', "
                        + ("'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)'"
                           if ignore_sigterm_gc else "'import time; time.sleep(120)'")
                        + "], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
                        f"open({{str(gg_file)!r}}, 'w').write(str(gg.pid)); "
                        "time.sleep(120)"
                    )
                    gc_proc = subprocess.Popen(
                        [sys.executable, "-c", gc_code],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    gg_pid = None
                    dl = time.monotonic() + 10.0
                    while time.monotonic() < dl:
                        if gg_file.is_file():
                            raw = gg_file.read_text(encoding="utf-8").strip()
                            if raw.isdigit():
                                gg_pid = int(raw)
                                break
                        time.sleep(0.02)
                    tracked = [
                        {{"role": "worker", "pid": os.getpid(), "pgid": os.getpgrp(), "starttime": _read_starttime(os.getpid())}},
                        {{"role": "real_git", "pid": git_proc.pid, "pgid": os.getpgid(git_proc.pid), "starttime": _read_starttime(git_proc.pid)}},
                        {{"role": "grandchild", "pid": gc_proc.pid, "pgid": os.getpgid(gc_proc.pid), "starttime": _read_starttime(gc_proc.pid)}},
                    ]
                    if gg_pid is not None:
                        tracked.append(
                            {{"role": "great_grandchild", "pid": gg_pid, "pgid": os.getpgid(gg_pid), "starttime": _read_starttime(gg_pid)}}
                        )
                    _atomic_write_json(pids_path, tracked)
                    ready_path.write_text("ready" + chr(10), encoding="utf-8")
                    try:
                        wait_dl = time.monotonic() + 30.0
                        while time.monotonic() < wait_dl:
                            time.sleep(0.03)
                    finally:
                        for p in (git_proc, gc_proc):
                            if p.poll() is None:
                                try:
                                    p.terminate()
                                except OSError:
                                    pass
        except TrainSignalAbort:
            print(
                json.dumps(
                    {{
                        "status": "aborted",
                        "promoted": False,
                        "retry_class": "recovery_required",
                        "retry_after_seconds": 0,
                        "blocker_kind": "tx_checkpoint",
                    }}
                ),
                flush=True,
            )
            exit_code = 0
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    raise SystemExit(exit_code)
    """
    return _write_executable(runner_dir / "release_train.py", script)


def _run_l0_cycle1_sigterm_and_cycle2_resume(
    tmp_path: Path,
    *,
    ignore_sigterm_in_grandchild: bool,
    tx_id: str,
) -> None:
    bare_repo, sync_repo, main_sha = _init_local_git_repo(tmp_path)
    fake_bin = tmp_path / "fake_bin"
    _create_fake_gh(fake_bin, main_sha)

    runner_dir = tmp_path / "runner"
    runner_dir.mkdir()
    runner_turbo = runner_dir / "release_train_turbo.py"
    shutil.copy2(REAL_TURBO_SCRIPT, runner_turbo)

    state_dir = tmp_path / "state"
    state_dir.mkdir()
    lock_file = state_dir / "release-train.lock"
    tx_path = Path(f"{lock_file}.tx.json")
    status_file = state_dir / "status.json"
    digest_file = state_dir / "baseline_digest.md"
    ready_file = state_dir / "cycle1.ready"
    pids_file = state_dir / "cycle1.pids.json"
    resume_file = state_dir / "cycle2.resume.json"

    _create_l0_cycle_worker(
        runner_dir,
        lock_file=lock_file,
        status_file=status_file,
        ready_file=ready_file,
        pids_file=pids_file,
        resume_file=resume_file,
        main_sha=main_sha,
        tx_id=tx_id,
        ignore_sigterm_in_grandchild=ignore_sigterm_in_grandchild,
    )

    stop_grace = os.environ.get("AIMBA_TURBO_STOP_GRACE_SECONDS", "5.0")
    env = _build_turbo_test_env(
        REPO_ROOT,
        ci_dir=CI_DIR,
        extra={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "AIMBA_SYNC_REPO_DIR": str(sync_repo),
            "AIMBA_STATE_DIR": str(state_dir),
            "AIMBA_GEMINI_BRIDGE_URLS": "",
            "AIMBA_SO_MCP_HEALTH_URL": "",
            "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS": "10.0",
            "AIMBA_TURBO_STOP_GRACE_SECONDS": stop_grace,
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{bare_repo}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/oahcom/l0-e2e-repo.git",
        },
    )

    base_cmd = [
        sys.executable,
        str(runner_turbo),
        "--repo",
        "oahcom/l0-e2e-repo",
        "--lock-file",
        str(lock_file),
        "--status-file",
        str(status_file),
        "--baseline-digest",
        str(digest_file),
    ]

    # --- Cycle-1: real supervisor + busy real git/grandchild tree -> real os.killpg(..., SIGTERM) ---
    proc1 = subprocess.Popen(
        [*base_cmd, "--max-cycles", "5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    proc1_pgid = os.getpgid(proc1.pid)
    tracked_pids: list[dict[str, Any]] = []
    worker_pgid: int | None = None
    reclaimed_ok = False
    try:
        reached = _wait_until(
            lambda: (ready_file.is_file() and pids_file.is_file()) or proc1.poll() is not None,
            timeout=_ready_timeout(),
        )
        if not (reached and ready_file.is_file() and pids_file.is_file()):
            out_dbg, err_dbg = proc1.communicate(timeout=5.0)
            raise AssertionError(
                f"Cycle-1 did not reach busy ready state (rc={proc1.returncode})\n"
                f"stdout:\n{out_dbg}\nstderr:\n{err_dbg}"
            )

        tracked_pids = json.loads(pids_file.read_text(encoding="utf-8"))
        assert len(tracked_pids) == 4, f"expected worker + real_git + grandchild + great_grandchild, got {tracked_pids}"
        worker_pgid = int(tracked_pids[0]["pgid"])
        assert worker_pgid != os.getpgid(0), "worker must run in isolated process group"
        assert _is_flock_held(lock_file), "Cycle-1 must hold real flock before SIGTERM"
        assert status_file.is_file(), "Cycle-1 must persist running status.json before SIGTERM"
        pre_status = json.loads(status_file.read_text(encoding="utf-8"))
        assert pre_status["state"] == "running", f"expected running status.json before SIGTERM, got {pre_status}"

        for entry in tracked_pids:
            assert _pid_same_instance_alive(entry["pid"], entry["starttime"]), f"expected live descendant: {entry}"

        # Send real SIGTERM to the entire supervisor process group.
        os.killpg(proc1_pgid, signal.SIGTERM)
        out1, err1 = proc1.communicate(timeout=_exit_timeout())
        assert proc1.returncode == 0, f"Cycle-1 non-zero exit on SIGTERM: rc={proc1.returncode}\nout={out1}\nerr={err1}"

        # Verify zero orphan survivors across BOTH supervisor pgid and worker pgid + all tracked PIDs.
        def _zero_survivors() -> bool:
            tracked_alive = [e for e in tracked_pids if _pid_same_instance_alive(e["pid"], e["starttime"])]
            pg1_alive = _pgid_living_pids(proc1_pgid)
            pg2_alive = _pgid_living_pids(worker_pgid) if worker_pgid is not None else []
            return not tracked_alive and not pg1_alive and not pg2_alive

        assert _wait_until(_zero_survivors, timeout=_reclaim_timeout()), (
            f"Orphan survivors after SIGTERM: "
            f"tracked={[e for e in tracked_pids if _pid_same_instance_alive(e['pid'], e['starttime'])]}, "
            f"proc1_pgid={_pgid_living_pids(proc1_pgid)}, "
            f"worker_pgid={_pgid_living_pids(worker_pgid) if worker_pgid is not None else []}"
        )
        reclaimed_ok = True
    finally:
        if proc1.poll() is None:
            try:
                os.killpg(proc1_pgid, signal.SIGKILL)
            except OSError:
                pass
            proc1.wait(timeout=5.0)
        if not reclaimed_ok:
            for entry in tracked_pids:
                if _pid_same_instance_alive(entry["pid"], entry["starttime"]):
                    try:
                        os.kill(entry["pid"], signal.SIGKILL)
                    except OSError:
                        pass
            for pg in (proc1_pgid, worker_pgid):
                if pg is not None:
                    for pid in _pgid_living_pids(pg):
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass

    # Lock file must be cleanly released (non-blocking exclusive flock succeeds).
    assert not _is_flock_held(lock_file), "lock_file must be released after Cycle-1 SIGTERM exit"

    # status.json must be clean valid JSON and not corrupted (and if graceful, terminal aborted state).
    assert status_file.is_file(), "status.json missing after Cycle-1 SIGTERM"
    post_status1 = json.loads(status_file.read_text(encoding="utf-8"))
    assert isinstance(post_status1, dict) and "state" in post_status1, f"corrupted status.json: {post_status1}"
    if not ignore_sigterm_in_grandchild:
        assert post_status1["state"] == "aborted", f"expected clean aborted status.json, got {post_status1}"
    assert not list(state_dir.glob("*.tmp")), f"leftover temp files in state_dir: {list(state_dir.iterdir())}"
    assert tx_path.is_file(), f"tx checkpoint must persist after Cycle-1 SIGTERM: {tx_path}"

    # --- Cycle-2: restart fresh supervisor reusing the exact same state_dir, lock_file, status.json ---
    proc2 = subprocess.Popen(
        [*base_cmd, "--max-cycles", "1"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    proc2_pgid = os.getpgid(proc2.pid)
    try:
        out2, err2 = proc2.communicate(timeout=_exit_timeout())
    finally:
        if proc2.poll() is None:
            try:
                os.killpg(proc2_pgid, signal.SIGKILL)
            except OSError:
                pass
            proc2.wait(timeout=5.0)

    assert proc2.returncode == 0, f"Cycle-2 restart failed: rc={proc2.returncode}\nout={out2}\nerr={err2}"
    combined2 = f"{out2}\n{err2}"
    assert "[turbo] event=cycle_start" in combined2 and "has_tx=True" in combined2, combined2
    assert "[turbo] event=cycle_end" in combined2, combined2
    assert "[turbo] event=supervisor_exit" in combined2 and "exit_code=0" in combined2, combined2

    assert not tx_path.exists(), "Cycle-2 must consume and clear tx checkpoint"
    assert resume_file.is_file(), "Cycle-2 must execute resumed cycle worker"
    resumed = json.loads(resume_file.read_text(encoding="utf-8"))
    assert resumed["resumed_tx_id"] == tx_id
    assert resumed["verified_git_sha"] == main_sha
    assert resumed["resumed_by_pid"] != tracked_pids[0]["pid"]

    post_status2 = json.loads(status_file.read_text(encoding="utf-8"))
    assert post_status2["state"] == "promoted", f"Cycle-2 must update status.json cleanly: {post_status2}"
    assert post_status2["target_sha"] == main_sha
    assert post_status2["pid"] == resumed["resumed_by_pid"]

    assert not _is_flock_held(lock_file), "lock_file must be released after Cycle-2 completion"
    assert _wait_until(lambda: _pgid_living_pids(proc2_pgid) == [], timeout=_reclaim_timeout())


def test_cycle1_killpg_sigterm_zero_orphans_lock_status_and_cycle2_restart_resume(
    tmp_path: Path,
) -> None:
    """Cycle-1 graceful os.killpg SIGTERM reclaims real git + grandchild tree (survivors=0),
    releases flock, writes clean aborted status.json; Cycle-2 resumes cleanly."""
    _run_l0_cycle1_sigterm_and_cycle2_resume(
        tmp_path,
        ignore_sigterm_in_grandchild=False,
        tx_id="tx-l0-graceful-sigterm-01",
    )


def test_cycle1_sigterm_ignoring_grandchild_sigkill_zero_orphans_and_cycle2_resume(
    tmp_path: Path,
) -> None:
    """Cycle-1 with SIGTERM-ignoring grandchild + great-grandchild still reclaims all
    processes to survivors=0 via bounded SIGKILL escalation, releases flock, and Cycle-2
    restarts cleanly reusing the same lock/status directory."""
    _run_l0_cycle1_sigterm_and_cycle2_resume(
        tmp_path,
        ignore_sigterm_in_grandchild=True,
        tx_id="tx-l0-stubborn-sigkill-02",
    )
