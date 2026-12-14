"""Real-subprocess E2E tests for release_train_turbo.py SIGTERM reclamation and tx_checkpoint resume.

Covers Issue #281:
- Launch literal release_train_turbo.py subprocess (Process 1), send real SIGTERM mid-cycle,
  verify process group & grandchild processes are fully reclaimed with zero residue and
  `<lock>.tx.json` checkpoint persists on disk.
- Launch a second literal release_train_turbo.py subprocess (Process 2), verify it resumes
  from the persisted tx checkpoint (`has_tx=True`), emits real `cycle_end` telemetry, and
  exits cleanly (`exit_code=0`).
- Verify invalid/out-of-bounds runtime env vars fail closed with non-zero exit.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_TURBO_SCRIPT = Path(__file__).resolve().parent / "release_train_turbo.py"


def _write_executable(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _read_proc_starttime(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19], 10)
    except ValueError:
        return None


def _pid_still_same_instance(pid: int, starttime: int | None) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    cur_start = _read_proc_starttime(pid)
    if cur_start is None:
        return False
    if starttime is not None and cur_start != starttime:
        return False
    return True


def _pgid_living_pids(pgid: int) -> list[int]:
    """Return any PIDs currently in `/proc` belonging to `pgid`."""
    found: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rparen = raw.rfind(")")
        if rparen == -1:
            continue
        fields = raw[rparen + 1 :].split()
        if len(fields) <= 2:
            continue
        try:
            proc_pgid = int(fields[2], 10)
        except ValueError:
            continue
        if proc_pgid == pgid:
            found.append(int(entry.name, 10))
    return found


def _wait_until(predicate: Any, *, timeout: float, poll: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(poll)
    return bool(predicate())


def _init_local_git_repo(tmp_path: Path) -> tuple[Path, Path, str]:
    bare = tmp_path / "origin.git"
    work = tmp_path / "sync-repo"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True, text=True)
    subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "ci@example.com"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.name", "CI"], check=True)
    (work / "README.md").write_text("seed\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-m", "seed"], check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(work), "push", "-u", "origin", "main"], check=True, capture_output=True, text=True)
    sha = subprocess.run(
        ["git", "-C", str(work), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return bare, work, sha


def _create_fake_gh(bin_dir: Path, main_sha: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = f"""#!/usr/bin/env python3
import json
import sys

args = sys.argv[1:]
joined = " ".join(args)

if args[:2] == ["api", "repos/oahcom/e2e-repo/git/ref/heads/main"]:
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
    if "/git/ref/heads/release/" in joined:
        sys.stderr.write("gh: Not Found (HTTP 404)\\n")
        raise SystemExit(1)
    print("{{}}")
    raise SystemExit(0)

if args[:2] == ["auth", "token"]:
    print("fake-e2e-token")
    raise SystemExit(0)

print("[]")
raise SystemExit(0)
"""
    return _write_executable(bin_dir / "gh", script)


def _create_real_cycle_worker(
    runner_dir: Path,
    *,
    lock_file: Path,
    ready_file: Path,
    pids_file: Path,
    resume_file: Path,
    main_sha: str,
    tx_id: str,
) -> Path:
    """Create a real release_train.py child that spawns grandchildren and uses real tx_checkpoint."""
    script = f"""#!/usr/bin/env python3
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

CI_DIR = Path({str(REPO_ROOT / "scripts" / "ci")!r})
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_train_locking

LOCK_FILE = Path({str(lock_file)!r})
READY_FILE = Path({str(ready_file)!r})
PIDS_FILE = Path({str(pids_file)!r})
RESUME_FILE = Path({str(resume_file)!r})
MAIN_SHA = {main_sha!r}
TX_ID = {tx_id!r}


def _read_starttime(pid: int):
    try:
        raw = Path(f"/proc/{{pid}}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen != -1:
            fields = raw[rparen + 1 :].split()
            if len(fields) > 19:
                return int(fields[19], 10)
    except Exception:
        return None
    return None


def main() -> int:
    # Cycle 2: resume from persisted tx checkpoint.
    tx_data = release_train_locking._load_tx_checkpoint(LOCK_FILE)
    if tx_data is not None:
        if tx_data.get("target_sha") != MAIN_SHA:
            raise RuntimeError(f"unexpected target_sha: {{tx_data.get('target_sha')!r}}")
        RESUME_FILE.write_text(
            json.dumps(
                {{
                    "resumed_tx_id": tx_data.get("tx_id"),
                    "resumed_phase": tx_data.get("phase"),
                    "resumed_target_sha": tx_data.get("target_sha"),
                    "resumed_by_pid": os.getpid(),
                }}
            ),
            encoding="utf-8",
        )
        release_train_locking._clear_tx_checkpoint(LOCK_FILE)
        summary = {{
            "status": "idle",
            "promoted": False,
            "main_before": MAIN_SHA,
            "main_after": MAIN_SHA,
            "partial_batch": False,
            "ejected_prs": [],
            "resumed_from_tx": tx_data.get("tx_id"),
        }}
        print(json.dumps(summary), flush=True)
        return 0

    # Cycle 1: spawn real grandchildren in the same process group, persist tx checkpoint, wait for SIGTERM.
    grandchild_code = (
        "import subprocess, sys, time; "
        "gg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); "
        "print(gg.pid, flush=True); "
        "time.sleep(120)"
    )
    gc1 = subprocess.Popen(
        [sys.executable, "-c", grandchild_code],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    gc2 = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(120)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    gg_line = gc1.stdout.readline().strip() if gc1.stdout else ""
    gg_pid = int(gg_line) if gg_line.isdigit() else None

    # Persist atomic tx checkpoint using production release_train_locking schema & fsync writer.
    release_train_locking._write_tx_checkpoint(
        LOCK_FILE,
        {{
            "tx_id": TX_ID,
            "phase": "phase2_in_progress",
            "target_sha": MAIN_SHA,
            "worker_pid": os.getpid(),
            "worker_pgid": os.getpgid(0),
        }},
    )

    tracked = [
        {{"role": "child", "pid": os.getpid(), "pgid": os.getpgid(0), "starttime": _read_starttime(os.getpid())}},
        {{"role": "grandchild_1", "pid": gc1.pid, "pgid": os.getpgid(gc1.pid), "starttime": _read_starttime(gc1.pid)}},
        {{"role": "grandchild_2", "pid": gc2.pid, "pgid": os.getpgid(gc2.pid), "starttime": _read_starttime(gc2.pid)}},
    ]
    if gg_pid is not None:
        tracked.append(
            {{"role": "great_grandchild", "pid": gg_pid, "pgid": os.getpgid(gg_pid), "starttime": _read_starttime(gg_pid)}}
        )
    PIDS_FILE.write_text(json.dumps(tracked), encoding="utf-8")

    got_sigterm = {{"flag": False}}

    def _on_term(_signum, _frame):
        got_sigterm["flag"] = True

    signal.signal(signal.SIGTERM, _on_term)
    READY_FILE.write_text("ready\\n", encoding="utf-8")

    deadline = time.monotonic() + 60.0
    while not got_sigterm["flag"] and time.monotonic() < deadline:
        time.sleep(0.05)

    # Child exits on SIGTERM intentionally leaving grandchildren in its process group
    # so release_train_turbo.py must reclaim the entire process group with zero residue.
    return 143 if got_sigterm["flag"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
"""
    return _write_executable(runner_dir / "release_train.py", script)


def test_real_turbo_subprocess_sigterm_reclaims_pgroup_and_resumes_from_tx_checkpoint(
    tmp_path: Path,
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
    tx_id = "tx-sigterm-e2e-281"

    _create_real_cycle_worker(
        runner_dir,
        lock_file=lock_file,
        ready_file=ready_file,
        pids_file=pids_file,
        resume_file=resume_file,
        main_sha=main_sha,
        tx_id=tx_id,
    )

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"
    env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}".rstrip(":")
    env["AIMBA_SYNC_REPO_DIR"] = str(sync_repo)
    env["AIMBA_STATE_DIR"] = str(state_dir)
    env["AIMBA_GEMINI_BRIDGE_URLS"] = ""
    env["AIMBA_SO_MCP_HEALTH_URL"] = ""
    env["AIMBA_TURBO_IDLE_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_PERMANENT_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_BASE_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_MAX_SECONDS"] = "1.0"
    env["AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS"] = "10.0"
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = f"url.{bare_repo}.insteadOf"
    env["GIT_CONFIG_VALUE_0"] = "https://github.com/oahcom/e2e-repo.git"

    base_cmd = [
        sys.executable,
        str(runner_turbo),
        "--repo",
        "oahcom/e2e-repo",
        "--lock-file",
        str(lock_file),
        "--status-file",
        str(status_file),
        "--baseline-digest",
        str(digest_file),
    ]

    # --- Process 1: real release_train_turbo.py interrupted mid-cycle by real SIGTERM ---
    proc1 = subprocess.Popen(
        [*base_cmd, "--max-cycles", "5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    tracked_pids: list[dict[str, Any]] = []
    expected_pgid: int | None = None
    reclaimed_ok = False
    try:
        reached = _wait_until(
            lambda: (ready_file.is_file() and pids_file.is_file()) or proc1.poll() is not None,
            timeout=20.0,
        )
        if not (reached and ready_file.is_file() and pids_file.is_file()):
            out_dbg, err_dbg = proc1.communicate(timeout=5.0)
            raise AssertionError(
                f"Process 1 did not reach mid-cycle ready state (rc={proc1.returncode})\n"
                f"stdout:\n{out_dbg}\nstderr:\n{err_dbg}"
            )

        tracked_pids = json.loads(pids_file.read_text(encoding="utf-8"))
        assert len(tracked_pids) >= 4, f"expected child + grandchildren + great-grandchild, got {tracked_pids}"
        expected_pgid = int(tracked_pids[0]["pgid"])
        assert expected_pgid != os.getpgid(0), "worker must run in its own process group"
        for entry in tracked_pids:
            assert int(entry["pgid"]) == expected_pgid, f"unexpected pgid for {entry} (expected {expected_pgid})"
            assert _pid_still_same_instance(entry["pid"], entry["starttime"]), f"expected live pid before SIGTERM: {entry}"

        # Send real SIGTERM to Process 1 mid-cycle.
        os.kill(proc1.pid, signal.SIGTERM)
        out1, err1 = proc1.communicate(timeout=20.0)

        assert proc1.returncode == 0, f"Process 1 failed on graceful SIGTERM: rc={proc1.returncode}\nout={out1}\nerr={err1}"

        # Verify zero surviving child / grandchild / great-grandchild processes or pgid residue
        # BEFORE any finally safety cleanup runs.
        def _all_reclaimed() -> bool:
            return (
                all(not _pid_still_same_instance(e["pid"], e["starttime"]) for e in tracked_pids)
                and _pgid_living_pids(expected_pgid) == []
            )

        assert _wait_until(_all_reclaimed, timeout=5.0), (
            f"Surviving processes after SIGTERM: tracked={tracked_pids}, pgid_residue={_pgid_living_pids(expected_pgid)}"
        )
        reclaimed_ok = True
    finally:
        if proc1.poll() is None:
            proc1.kill()
            proc1.wait(timeout=5.0)
        if not reclaimed_ok:
            if not tracked_pids and pids_file.is_file():
                try:
                    loaded = json.loads(pids_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, list):
                        tracked_pids = loaded
                        if expected_pgid is None and tracked_pids:
                            expected_pgid = int(tracked_pids[0]["pgid"])
                except Exception:
                    pass
            for entry in tracked_pids:
                if _pid_still_same_instance(entry["pid"], entry["starttime"]):
                    try:
                        os.kill(entry["pid"], signal.SIGKILL)
                    except OSError:
                        pass
            if expected_pgid is not None:
                for pid in _pgid_living_pids(expected_pgid):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except OSError:
                        pass

    # Verify tx checkpoint persisted cleanly on disk.
    assert tx_path.is_file(), f"tx checkpoint missing after SIGTERM: {tx_path}"
    persisted_tx = json.loads(tx_path.read_text(encoding="utf-8"))
    assert persisted_tx["tx_id"] == tx_id
    assert persisted_tx["phase"] == "phase2_in_progress"
    assert persisted_tx["target_sha"] == main_sha

    # --- Process 2: fresh real release_train_turbo.py resumes from tx checkpoint and emits cycle_end ---
    proc2 = subprocess.run(
        [*base_cmd, "--max-cycles", "1"],
        capture_output=True,
        text=True,
        env=env,
        timeout=20.0,
        check=False,
    )
    assert proc2.returncode == 0, f"Process 2 failed: rc={proc2.returncode}\nout={proc2.stdout}\nerr={proc2.stderr}"

    combined2 = f"{proc2.stdout}\n{proc2.stderr}"
    assert "[turbo] event=cycle_start" in combined2 and "has_tx=True" in combined2, combined2
    assert "[turbo] event=cycle_end" in combined2, combined2
    assert "[turbo] event=supervisor_exit" in combined2 and "exit_code=0" in combined2, combined2

    assert not tx_path.exists(), "tx checkpoint should be consumed and removed after resumed cycle completes"
    assert resume_file.is_file(), "Process 2 did not invoke cycle worker to resume tx checkpoint"
    resumed = json.loads(resume_file.read_text(encoding="utf-8"))
    assert resumed["resumed_tx_id"] == tx_id
    assert resumed["resumed_phase"] == "phase2_in_progress"
    assert resumed["resumed_by_pid"] != persisted_tx["worker_pid"]


@pytest.mark.parametrize(
    ("env_key", "bad_val"),
    [
        ("AIMBA_TURBO_IDLE_POLL_SECONDS", "-1"),
        ("AIMBA_TURBO_IDLE_POLL_SECONDS", "9999"),
        ("AIMBA_TURBO_TRANSIENT_BASE_SECONDS", "not-a-number"),
        ("AIMBA_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS", "0"),
    ],
)
def test_real_turbo_subprocess_invalid_env_bounds_fail_closed(
    tmp_path: Path, env_key: str, bad_val: str
) -> None:
    env = os.environ.copy()
    env[env_key] = bad_val
    proc = subprocess.run(
        [
            sys.executable,
            str(REAL_TURBO_SCRIPT),
            "--repo",
            "oahcom/e2e-repo",
            "--lock-file",
            str(tmp_path / "release-train.lock"),
            "--max-cycles",
            "1",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
        check=False,
    )
    assert proc.returncode != 0
    assert env_key in (proc.stderr + proc.stdout)
