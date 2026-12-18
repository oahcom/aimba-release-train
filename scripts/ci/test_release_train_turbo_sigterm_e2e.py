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
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))
REAL_TURBO_SCRIPT = Path(__file__).resolve().parent / "release_train_turbo.py"

from _sigterm_subprocess_test_helpers import (  # noqa: E402
    build_turbo_test_env as _build_turbo_test_env,
    pgid_living_pids as _pgid_living_pids,
    pid_still_same_instance as _pid_still_same_instance,
    wait_until as _wait_until,
    write_script as _write_script,
)


def _write_executable(path: Path, content: str) -> Path:
    return _write_script(path, content, executable=True)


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

    env = _build_turbo_test_env(
        REPO_ROOT,
        extra={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "AIMBA_SYNC_REPO_DIR": str(sync_repo),
            "AIMBA_STATE_DIR": str(state_dir),
            "AIMBA_GEMINI_BRIDGE_URLS": "",
            "AIMBA_SO_MCP_HEALTH_URL": "",
            "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS": "10.0",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{bare_repo}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/oahcom/e2e-repo.git",
        },
    )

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
        ("AIMBA_TURBO_CYCLE_TIMEOUT_SECONDS", "59"),
        ("AIMBA_TURBO_CYCLE_TIMEOUT_SECONDS", "14401"),
        ("AIMBA_TURBO_MAX_CAPTURED_STDOUT_BYTES", "1024"),
        ("AIMBA_TURBO_MAX_CAPTURED_STDOUT_BYTES", "16777217"),
        ("AIMBA_TURBO_BG_JOIN_TIMEOUT_SECONDS", "0.5"),
        ("AIMBA_TURBO_BG_JOIN_TIMEOUT_SECONDS", "61"),
        ("AIMBA_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS", "0.5"),
        ("AIMBA_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS", "31"),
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


def _parse_health_v1_states(output: str) -> list[str]:
    prefix = "[aimba-health-v1] "
    states: list[str] = []
    for line in output.splitlines():
        if line.startswith(prefix):
            payload = json.loads(line[len(prefix) :])
            states.append(str(payload["state"]))
    return states


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal/process-group E2E test")
def test_busy_sigterm_exits_under_3s_skips_post_cycle_gh_no_cycle_ok_and_resumes_cycle_ok(
    tmp_path: Path,
) -> None:
    """Busy-state SIGTERM must exit <3s, skip post-cycle gh, omit cycle_ok, keep tx, and resume to cycle_ok.

    Pre-fix regression proof:
    - Before P0-2, run_once() called _decide_post_cycle() after SIGTERM, hitting the 15s post-cycle
      gh stall (>3s timeout failure) AND emitting `[aimba-health-v1] {"state": "cycle_ok"}` on cancelled exit.
    """
    bare_repo, sync_repo, main_sha = _init_local_git_repo(tmp_path)
    new_sha = "b" * 40
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    ready_file = state_dir / "busy.ready"
    post_cycle_gh_marker = state_dir / "post_cycle_gh.called"
    lock_file = state_dir / "release-train.lock"
    tx_path = Path(f"{lock_file}.tx.json")
    status_file = state_dir / "status.json"
    digest_file = state_dir / "baseline_digest.md"
    digest_file.write_text(f"head_sha: {new_sha}\n", encoding="utf-8")

    # Fake gh: fast pre-cycle; if called after busy.ready exists (i.e. post-cycle during SIGTERM),
    # record marker and sleep 15s to prove _decide_post_cycle() is skipped.
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "gh",
        f"""#!/usr/bin/env python3
import sys, time
from pathlib import Path

READY = Path({str(ready_file)!r})
MARKER = Path({str(post_cycle_gh_marker)!r})
args = sys.argv[1:]
joined = " ".join(args)

if READY.is_file():
    MARKER.write_text(joined + "\\n", encoding="utf-8")
    time.sleep(15.0)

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
print("[]")
raise SystemExit(0)
""",
    )

    runner_dir = tmp_path / "runner"
    runner_dir.mkdir()
    runner_turbo = runner_dir / "release_train_turbo.py"
    shutil.copy2(REAL_TURBO_SCRIPT, runner_turbo)

    tx_id = "tx-busy-sigterm-p0-2"
    _write_executable(
        runner_dir / "release_train.py",
        f"""#!/usr/bin/env python3
import json, os, signal, sys, time
from pathlib import Path

CI_DIR = Path({str(REPO_ROOT / "scripts" / "ci")!r})
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))
import release_train_locking

LOCK_FILE = Path({str(lock_file)!r})
READY_FILE = Path({str(ready_file)!r})
MAIN_SHA = {main_sha!r}
NEW_SHA = {new_sha!r}
TX_ID = {tx_id!r}

tx = release_train_locking._load_tx_checkpoint(LOCK_FILE)
if tx is not None:
    release_train_locking._clear_tx_checkpoint(LOCK_FILE)
    print(json.dumps({{
        "status": "promoted",
        "promoted": True,
        "main_before": MAIN_SHA,
        "main_after": NEW_SHA,
        "retry_class": "progress",
        "retry_after_seconds": 0,
        "blocker_kind": "none",
    }}), flush=True)
    raise SystemExit(0)

release_train_locking._write_tx_checkpoint(LOCK_FILE, {{
    "tx_id": TX_ID,
    "phase": "phase2_in_progress",
    "target_sha": MAIN_SHA,
}})
got = {{"term": False}}
signal.signal(signal.SIGTERM, lambda _s, _f: got.__setitem__("term", True))
READY_FILE.write_text("busy\\n", encoding="utf-8")
deadline = time.monotonic() + 30.0
while not got["term"] and time.monotonic() < deadline:
    time.sleep(0.02)
raise SystemExit(143 if got["term"] else 1)
""",
    )

    env = _build_turbo_test_env(
        REPO_ROOT,
        extra={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "AIMBA_SYNC_REPO_DIR": str(sync_repo),
            "AIMBA_STATE_DIR": str(state_dir),
            "AIMBA_GEMINI_BRIDGE_URLS": "",
            "AIMBA_SO_MCP_HEALTH_URL": "",
            "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS": "10.0",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{bare_repo}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/oahcom/e2e-repo.git",
        },
    )
    base_cmd = [
        sys.executable,
        str(runner_turbo),
        "--repo", "oahcom/e2e-repo",
        "--lock-file", str(lock_file),
        "--status-file", str(status_file),
        "--baseline-digest", str(digest_file),
    ]

    proc1 = subprocess.Popen(
        [*base_cmd, "--max-cycles", "5"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        assert _wait_until(lambda: ready_file.is_file() or proc1.poll() is not None, timeout=15.0)
        assert ready_file.is_file(), "worker did not reach busy state"
        t0 = time.monotonic()
        os.kill(proc1.pid, signal.SIGTERM)
        out1, err1 = proc1.communicate(timeout=10.0)
        elapsed = time.monotonic() - t0
    finally:
        if proc1.poll() is None:
            proc1.kill()
            proc1.wait(timeout=5.0)

    assert proc1.returncode == 0, f"rc={proc1.returncode}\nout={out1}\nerr={err1}"
    assert elapsed < 3.0, f"busy SIGTERM took {elapsed:.2f}s (expected <3.0s; post-cycle gh may have run)"
    assert not post_cycle_gh_marker.exists(), f"post-cycle gh was called after SIGTERM: {post_cycle_gh_marker.read_text()}"
    assert "event=cycle_end" in out1 and "action=stop_requested" in out1 and "blocker_kind=cancelled" in out1, out1
    states1 = _parse_health_v1_states(out1)
    assert states1 == ["ready"], f"expected only ['ready'] on cancelled busy SIGTERM, got {states1}\nout={out1}"
    assert tx_path.is_file(), "tx_checkpoint must persist across busy SIGTERM"

    # Remove ready_file so Process 2's pre-cycle gh works normally.
    ready_file.unlink()
    proc2 = subprocess.run(
        [*base_cmd, "--max-cycles", "1"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15.0,
        check=False,
    )
    assert proc2.returncode == 0, f"Process 2 failed: rc={proc2.returncode}\nout={proc2.stdout}\nerr={proc2.stderr}"
    assert "event=cycle_start" in proc2.stdout and "has_tx=True" in proc2.stdout, proc2.stdout
    assert "event=cycle_end" in proc2.stdout and "action=progress_immediate" in proc2.stdout, proc2.stdout
    states2 = _parse_health_v1_states(proc2.stdout)
    assert states2 == ["ready", "cycle_ok"], f"expected ['ready', 'cycle_ok'] on resumed business cycle, got {states2}"
    assert not tx_path.exists(), "tx_checkpoint must be cleared after resumed promotion"


@pytest.mark.skipif(os.name != "posix", reason="POSIX process-group/signal boundary test")
def test_process_tree_sigkill_escalation_and_pgid_escape_boundary(tmp_path: Path) -> None:
    """Verify real grandchild/great-grandchild reclamation vs PGID-escape (process_group=0) boundary.

    - Same-PGID child + grandchild + great-grandchild ignoring SIGTERM are reclaimed via SIGKILL escalation.
    - A grandchild that calls os.setsid() (switching PGID) escapes killpg; only OS cgroup (systemd KillMode)
      can reclaim it. We assert this real boundary honestly without mocking and clean up in finally.
    """
    import _release_train_turbo_helpers as helpers

    pids_file = tmp_path / "tree_pids.json"
    worker = _write_executable(
        tmp_path / "stubborn_tree.py",
        f"""#!/usr/bin/env python3
import json, os, signal, subprocess, sys, time
from pathlib import Path

signal.signal(signal.SIGTERM, signal.SIG_IGN)

gg_code = (
    "import signal, time; "
    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    "time.sleep(120)"
)
gc_code = (
    "import signal, subprocess, sys, time; "
    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
    f"gg = subprocess.Popen([sys.executable, '-c', {{gg_code!r}}]); "
    "print(gg.pid, flush=True); "
    "time.sleep(120)"
)
gc_same = subprocess.Popen([sys.executable, "-c", gc_code], stdout=subprocess.PIPE, text=True)
gg_pid = int(gc_same.stdout.readline().strip())

# Grandchild that switches PGID via start_new_session=True (equivalent to process_group=0).
gc_escaped = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(120)"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)

Path({str(pids_file)!r}).write_text(json.dumps({{
    "child": os.getpid(),
    "pgid": os.getpgid(0),
    "gc_same": gc_same.pid,
    "gg_same": gg_pid,
    "gc_escaped": gc_escaped.pid,
    "gc_escaped_pgid": os.getpgid(gc_escaped.pid),
}}), encoding="utf-8")
print("TREE_READY", flush=True)
time.sleep(120)
""",
    )

    stop_flag = {"v": False}
    rfd, wfd = os.pipe()
    os.set_blocking(rfd, False)
    os.set_blocking(wfd, False)
    info: dict[str, int] = {}
    try:
        import threading

        def _trigger_stop() -> None:
            if _wait_until(lambda: pids_file.is_file(), timeout=10.0):
                stop_flag["v"] = True
                try:
                    os.write(wfd, b"\x01")
                except OSError:
                    pass

        t = threading.Thread(target=_trigger_stop, daemon=True)
        t.start()
        rc, _out, _err = helpers.run_cycle_streaming(
            [sys.executable, str(worker)],
            set_active_proc=lambda _p: None,
            is_stop_requested=lambda: stop_flag["v"],
            stop_grace_seconds=0.4,
            wakeup_rfd=rfd,
        )
        t.join(timeout=5.0)
        assert rc != 0
        info = json.loads(pids_file.read_text(encoding="utf-8"))
        assert info["gc_escaped_pgid"] != info["pgid"]

        # Same-PGID child, grandchild, and great-grandchild MUST all be dead via SIGKILL escalation.
        assert _wait_until(lambda: _pgid_living_pids(info["pgid"]) == [], timeout=3.0), (
            f"same-PGID residue survived SIGKILL escalation: {_pgid_living_pids(info['pgid'])}"
        )
        # Honest OS boundary: PGID-switched grandchild escaped killpg (requires systemd cgroup).
        try:
            os.kill(info["gc_escaped"], 0)
            escaped_alive = True
        except ProcessLookupError:
            escaped_alive = False
        assert escaped_alive, (
            "expected PGID-switched grandchild to survive killpg (cgroup-only boundary)"
        )
    finally:
        for fd in (rfd, wfd):
            try:
                os.close(fd)
            except OSError:
                pass
        if info.get("gc_escaped"):
            try:
                os.kill(info["gc_escaped"], signal.SIGKILL)
            except OSError:
                pass


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal reentrancy stress test")
def test_high_frequency_sigterm_during_proc_wait_zero_deadlock(tmp_path: Path) -> None:
    """Flood real SIGTERM signals while supervisor is blocked in proc.wait() (after stdout EOF)."""
    import release_train_turbo as turbo

    ready_file = tmp_path / "stdout_closed.ready"
    worker = _write_executable(
        tmp_path / "close_stdout_then_sleep.py",
        f"""#!/usr/bin/env python3
import os, signal, sys, time
from pathlib import Path

signal.signal(signal.SIGTERM, lambda _s, _f: os._exit(143))
sys.stdout.flush()
os.close(1)
Path({str(ready_file)!r}).write_text("closed\\n", encoding="utf-8")
time.sleep(30)
""",
    )
    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=(sys.executable, str(worker)),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
    )
    prev = signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
    import threading

    done_sending = threading.Event()

    def _flood_sigterm() -> None:
        if _wait_until(lambda: ready_file.is_file(), timeout=10.0):
            time.sleep(0.05)  # Let main thread enter proc.wait() phase after stdout EOF.
            for _ in range(40):
                if done_sending.is_set():
                    break
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(0.005)

    sender = threading.Thread(target=_flood_sigterm, daemon=True)
    sender.start()
    t0 = time.monotonic()
    try:
        rc, _out, _err = sup._default_run_cycle(sup.release_train_cmd, "2026-12-16")
        elapsed = time.monotonic() - t0
    finally:
        done_sending.set()
        sender.join(timeout=5.0)
        signal.signal(signal.SIGTERM, prev)
        sup.close()

    assert sup._stop_requested is True
    assert sup._active_proc is None
    assert rc != 0
    assert elapsed < 3.0, f"high-frequency SIGTERM took {elapsed:.2f}s"


@pytest.mark.skipif(os.name != "posix", reason="POSIX SIGKILL parent-death boundary test")
def test_parent_sigkill_leaves_child_session_for_cgroup_cleanup_honest_boundary(tmp_path: Path) -> None:
    """When supervisor itself receives SIGKILL, user-space cleanup cannot run (systemd cgroup boundary).

    We verify this real OS behavior without mocking and explicitly clean up the orphaned session in finally.
    """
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
    ready_file = state_dir / "child.ready"
    pids_file = state_dir / "child.pids.json"
    resume_file = state_dir / "resume.json"
    _create_real_cycle_worker(
        runner_dir,
        lock_file=lock_file,
        ready_file=ready_file,
        pids_file=pids_file,
        resume_file=resume_file,
        main_sha=main_sha,
        tx_id="tx-parent-sigkill-boundary",
    )
    env = _build_turbo_test_env(
        REPO_ROOT,
        extra={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "AIMBA_SYNC_REPO_DIR": str(sync_repo),
            "AIMBA_STATE_DIR": str(state_dir),
            "AIMBA_GEMINI_BRIDGE_URLS": "",
            "AIMBA_SO_MCP_HEALTH_URL": "",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{bare_repo}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/oahcom/e2e-repo.git",
        },
    )
    proc = subprocess.Popen(
        [
            sys.executable, str(runner_turbo),
            "--repo", "oahcom/e2e-repo",
            "--lock-file", str(lock_file),
            "--status-file", str(state_dir / "status.json"),
            "--baseline-digest", str(state_dir / "digest.md"),
            "--max-cycles", "2",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    child_pgid: int | None = None
    try:
        assert _wait_until(lambda: ready_file.is_file() and pids_file.is_file(), timeout=15.0)
        tracked = json.loads(pids_file.read_text(encoding="utf-8"))
        child_pgid = int(tracked[0]["pgid"])
        # SIGKILL the supervisor directly (non-catchable by user-space Python).
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=5.0)
        assert proc.returncode == -int(signal.SIGKILL)
        # Because the worker runs in start_new_session=True, without a systemd cgroup teardown
        # the child PGID remains alive until OS cgroup/test cleanup kills it.
        assert len(_pgid_living_pids(child_pgid)) >= 1
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
        if child_pgid is not None:
            try:
                os.killpg(child_pgid, signal.SIGKILL)
            except OSError:
                pass
            _wait_until(lambda: _pgid_living_pids(child_pgid) == [], timeout=3.0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX cycle timeout & bounded stdout test")
def test_cycle_timeout_and_bounded_stdout_tail_capture(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify real subprocess cycle total timeout and bounded stdout tail capture with live passthrough."""
    import _release_train_turbo_helpers as helpers
    import release_train_turbo as turbo

    # 1) Total cycle timeout terminates sleeping child promptly.
    sleeper = _write_executable(
        tmp_path / "slow_cycle.py",
        "#!/usr/bin/env python3\nimport time\nprint('STARTED', flush=True)\ntime.sleep(30)\n",
    )
    t0 = time.monotonic()
    rc, _out, _err = helpers.run_cycle_streaming(
        [sys.executable, str(sleeper)],
        set_active_proc=lambda _p: None,
        is_stop_requested=lambda: False,
        stop_grace_seconds=0.2,
        cycle_timeout_seconds=0.4,
    )
    elapsed = time.monotonic() - t0
    assert rc != 0
    assert elapsed < 3.0, f"cycle timeout took {elapsed:.2f}s"
    capsys.readouterr()

    # 2) Bounded stdout tail capture preserves full live passthrough and trailing JSON summary.
    noisy = _write_executable(
        tmp_path / "noisy_cycle.py",
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "for i in range(400):\n"
        "    print(f'noise-line-{i:04d}-' + ('x' * 120), flush=True)\n"
        "print(json.dumps({'status': 'promoted', 'promoted': True, 'retry_class': 'progress', 'retry_after_seconds': 0, 'blocker_kind': 'none'}), flush=True)\n",
    )
    rc2, captured, _err2 = helpers.run_cycle_streaming(
        [sys.executable, str(noisy)],
        set_active_proc=lambda _p: None,
        is_stop_requested=lambda: False,
        max_captured_stdout_bytes=2048,
    )
    live_out = capsys.readouterr().out
    assert rc2 == 0
    assert len(live_out.encode("utf-8")) > 40_000, "live passthrough must remain untruncated"
    assert len(captured.encode("utf-8")) <= 2048, f"captured stdout exceeded bound: {len(captured.encode('utf-8'))}"
    outcome = turbo.parse_cycle_outcome(rc2, captured, lock_file=str(tmp_path / "train.lock"))
    assert outcome.retry_class == "progress"


def test_health_v1_truthfulness_and_pipe_hygiene(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Non-business / cancelled / idle / unchanged cycle_end must not emit cycle_ok; pipe close & EINTR safe."""
    import _release_train_turbo_helpers as helpers
    import release_train_turbo as turbo

    for fields in (
        dict(action="wait_blocked_unchanged", retry_class="none", blocker_kind="none", exit_code="none"),
        dict(action="wait_idle_unchanged", retry_class="none", blocker_kind="none", exit_code="none"),
        dict(action="wait_idle", retry_class="idle", blocker_kind="none", exit_code=0),
        dict(action="wait_blocked:main_sync_blocked", retry_class="blocked_permanent", blocker_kind="main_sync_blocked", exit_code="none"),
        dict(action="stop_requested", retry_class="none", blocker_kind="cancelled", exit_code=143),
        dict(action="backoff_transient:invalid_cycle_output", retry_class="blocked_transient", blocker_kind="invalid_cycle_output", exit_code=143),
        dict(action="health_wait:eval_backends_unreachable", retry_class="none", blocker_kind="none", exit_code="none"),
    ):
        helpers.log_turbo_event("cycle_end", **fields)
    out_no_ok = capsys.readouterr().out
    assert _parse_health_v1_states(out_no_ok) == [], f"unexpected health_v1 states: {out_no_ok}"

    # Real completed business cycles — including blocked outcomes (e.g. wait_blocked:ejected_prs) —
    # MUST still emit cycle_ok so deploy gates accept valid lifecycle completion.
    helpers.log_turbo_event("cycle_end", action="progress_immediate", retry_class="progress", blocker_kind="none", exit_code=0)
    helpers.log_turbo_event("cycle_end", action="wait_blocked:ejected_prs", retry_class="blocked_permanent", blocker_kind="ejected_prs", exit_code=2)
    helpers.log_turbo_event("cycle_end", action="wait_blocked:owner_rejected", retry_class="blocked_permanent", blocker_kind="owner_rejected", exit_code=2)
    helpers.log_turbo_event("cycle_end", action="backoff_transient:transient_replay_blocked", retry_class="blocked_transient", blocker_kind="transient_replay_blocked", exit_code=2)
    helpers.log_turbo_event("cycle_end", action="fatal_exit", retry_class="fatal", blocker_kind="infra_error", exit_code=1)
    assert _parse_health_v1_states(capsys.readouterr().out) == [
        "cycle_ok",
        "cycle_ok",
        "cycle_ok",
        "cycle_ok",
        "fatal",
    ]

    # EINTR resilience in drain_wakeup_pipe: InterruptedError must continue draining.
    calls = {"n": 0}
    orig_read = os.read

    def _fake_read(fd: int, size: int) -> bytes:
        calls["n"] += 1
        if calls["n"] == 1:
            raise InterruptedError("simulated EINTR")
        if calls["n"] == 2:
            return b"\x01"
        raise BlockingIOError()

    helpers.os.read = _fake_read  # type: ignore[assignment]
    try:
        helpers.drain_wakeup_pipe(999)
    finally:
        helpers.os.read = orig_read  # type: ignore[assignment]
    assert calls["n"] == 3

    # Idempotent close() and safe post-close request_stop() (no write to closed/reused FD).
    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
    )
    sup.close()
    sup.close()
    assert sup._wakeup_rfd is None and sup._wakeup_wfd is None
    sup.request_stop(signal.SIGTERM)
    assert sup._stop_requested is True


@pytest.mark.skipif(os.name != "posix", reason="POSIX post-cycle gh interrupt test")
def test_post_cycle_gh_blocked_sigterm_interrupts_under_3s(tmp_path: Path) -> None:
    """SIGTERM arriving while _decide_post_cycle() is blocked in live gh must abort gh and exit <3s."""
    bare_repo, sync_repo, main_sha = _init_local_git_repo(tmp_path)
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    cycle_done_marker = state_dir / "cycle.done"
    post_gh_started = state_dir / "post_gh.started"
    post_gh_pid_file = state_dir / "post_gh.pid"
    lock_file = state_dir / "release-train.lock"
    status_file = state_dir / "status.json"
    digest_file = state_dir / "baseline_digest.md"

    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    _write_executable(
        fake_bin / "gh",
        f"""#!/usr/bin/env python3
import os, sys, time
from pathlib import Path

CYCLE_DONE = Path({str(cycle_done_marker)!r})
POST_STARTED = Path({str(post_gh_started)!r})
POST_PID = Path({str(post_gh_pid_file)!r})
args = sys.argv[1:]
joined = " ".join(args)

if CYCLE_DONE.is_file():
    POST_PID.write_text(str(os.getpid()), encoding="utf-8")
    POST_STARTED.write_text("blocking\\n", encoding="utf-8")
    time.sleep(25.0)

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
print("[]")
raise SystemExit(0)
""",
    )

    runner_dir = tmp_path / "runner"
    runner_dir.mkdir()
    runner_turbo = runner_dir / "release_train_turbo.py"
    shutil.copy2(REAL_TURBO_SCRIPT, runner_turbo)

    _write_executable(
        runner_dir / "release_train.py",
        f"""#!/usr/bin/env python3
import json
from pathlib import Path

Path({str(cycle_done_marker)!r}).write_text("done\\n", encoding="utf-8")
print(json.dumps({{
    "status": "idle",
    "promoted": False,
    "retry_class": "idle",
    "retry_after_seconds": 30,
    "blocker_kind": "none",
}}), flush=True)
raise SystemExit(0)
""",
    )

    env = _build_turbo_test_env(
        REPO_ROOT,
        extra={
            "PATH": f"{fake_bin}:{os.environ.get('PATH', '')}",
            "AIMBA_SYNC_REPO_DIR": str(sync_repo),
            "AIMBA_STATE_DIR": str(state_dir),
            "AIMBA_GEMINI_BRIDGE_URLS": "",
            "AIMBA_SO_MCP_HEALTH_URL": "",
            "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS": "25.0",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{bare_repo}.insteadOf",
            "GIT_CONFIG_VALUE_0": "https://github.com/oahcom/e2e-repo.git",
        },
    )
    proc = subprocess.Popen(
        [
            sys.executable, str(runner_turbo),
            "--repo", "oahcom/e2e-repo",
            "--lock-file", str(lock_file),
            "--status-file", str(status_file),
            "--baseline-digest", str(digest_file),
            "--max-cycles", "5",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        start_new_session=True,
    )
    try:
        assert _wait_until(lambda: post_gh_started.is_file() or proc.poll() is not None, timeout=15.0)
        assert post_gh_started.is_file(), "post-cycle gh did not enter blocking state"
        t0 = time.monotonic()
        os.kill(proc.pid, signal.SIGTERM)
        out, err = proc.communicate(timeout=10.0)
        elapsed = time.monotonic() - t0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    assert proc.returncode == 0, f"rc={proc.returncode}\nout={out}\nerr={err}"
    assert elapsed < 3.0, f"post-cycle gh SIGTERM took {elapsed:.2f}s (expected <3.0s)"
    assert "event=cycle_end" in out and "action=stop_requested" in out, out
    assert _parse_health_v1_states(out) == ["ready"], f"unexpected health_v1 states: {out}"
    gh_pid = int(post_gh_pid_file.read_text(encoding="utf-8").strip())
    def _gh_dead() -> bool:
        try:
            os.kill(gh_pid, 0)
            return False
        except ProcessLookupError:
            return True
    assert _wait_until(_gh_dead, timeout=3.0), f"blocked post-cycle gh PID {gh_pid} survived SIGTERM"


def test_owner_gate_bg_thread_join_timeout_exits_nonzero_and_emits_fatal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """If _owner_gate_thread is still alive after join(timeout), run_forever must log fatal and return 1."""
    import threading
    import release_train_turbo as turbo

    started = threading.Event()
    release = threading.Event()

    def _stuck_owner_gate(_cst_date: str) -> None:
        started.set()
        release.wait(timeout=10.0)

    wid = turbo.compute_work_identity(
        cst_date="2026-12-16",
        main_sha="a" * 40,
        today_branch="release/2026-12-16",
        today_branch_sha="b" * 40,
        eligible_prs=(1,),
    )
    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
        bg_join_timeout_seconds=0.2,
        run_cycle_fn=lambda _c, _d: (
            0,
            json.dumps({"status": "idle", "promoted": False, "retry_class": "idle", "retry_after_seconds": 30, "blocker_kind": "none"}),
            "",
        ),
        fetch_work_identity_fn=lambda _d: wid,
        health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
        owner_gate_bg_fn=_stuck_owner_gate,
    )
    try:
        rc = sup.run_forever(max_cycles=1)
    finally:
        release.set()
        if sup._owner_gate_thread is not None:
            sup._owner_gate_thread.join(timeout=2.0)
        sup.close()

    out = capsys.readouterr().out
    assert started.is_set()
    assert rc == 1, f"expected non-zero exit when bg thread join times out, got {rc}\nout={out}"
    assert "event=owner_gate_bg_join_timeout" in out, out
    assert "event=supervisor_exit action=fatal_exit" in out and "exit_code=1" in out, out
    assert "fatal" in _parse_health_v1_states(out), f"expected fatal health-v1 event, got: {out}"


def test_interruptible_gh_cli_timeout_bounds_and_arg_forwarding(tmp_path: Path) -> None:
    """_InterruptibleGitHubCLI._run must reject non-positive timeouts and forward cwd/env/allow_during_cleanup."""
    import release_train_turbo as turbo

    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
        gh_query_timeout_seconds=12.0,
    )
    cli = sup._build_interruptible_gh_cli()
    try:
        # 1) Non-positive / non-finite / bool timeouts must fail closed (never expand to 7200s).
        for bad_timeout in (0, -1, -0.01, float("nan"), float("inf"), True):
            with pytest.raises(ValueError, match="positive finite"):
                cli._run([sys.executable, "-c", "print('x')"], timeout=bad_timeout)  # type: ignore[arg-type]

        # 2) Valid positive timeouts (smaller, larger clamped, and None default) pass exact bounded values.
        seen_timeouts: list[float] = []
        orig_run = sup._run_interruptible_gh

        def _spy_run(argv: Any, **kw: Any) -> subprocess.CompletedProcess[str]:
            seen_timeouts.append(float(kw["timeout_seconds"]))
            return orig_run(argv, **kw)

        sup._run_interruptible_gh = _spy_run  # type: ignore[method-assign]
        try:
            assert cli._run([sys.executable, "-c", "print('a')"], timeout=5).strip() == "a"
            assert cli._run([sys.executable, "-c", "print('b')"], timeout=120).strip() == "b"
            assert cli._run([sys.executable, "-c", "print('c')"], timeout=None).strip() == "c"
        finally:
            sup._run_interruptible_gh = orig_run  # type: ignore[method-assign]
        assert seen_timeouts == [5.0, 12.0, 12.0]

        # 3) Real subprocess verification of cwd and env forwarding.
        sub_dir = tmp_path / "custom_cwd"
        sub_dir.mkdir()
        custom_env = dict(os.environ, CUSTOM_GH_FORWARD="yes-forwarded")
        out = cli._run(
            [sys.executable, "-c", "import json, os; print(json.dumps({'cwd': os.getcwd(), 'v': os.environ.get('CUSTOM_GH_FORWARD')}))"],
            cwd=str(sub_dir),
            env=custom_env,
            timeout=5,
        )
        parsed = json.loads(out)
        assert Path(parsed["cwd"]).resolve() == sub_dir.resolve()
        assert parsed["v"] == "yes-forwarded"

        # 4) allow_during_cleanup=False aborts on stop_requested; allow_during_cleanup=True still executes.
        sup.request_stop(signal.SIGTERM)
        with pytest.raises(InterruptedError):
            cli._run([sys.executable, "-c", "print('blocked')"], timeout=5, allow_during_cleanup=False)
        cleanup_out = cli._run(
            [sys.executable, "-c", "print('cleanup-ok')"],
            timeout=5,
            allow_during_cleanup=True,
        )
        assert cleanup_out.strip() == "cleanup-ok"
    finally:
        sup.close()


def test_sleep_interruptible_selector_error_paths_still_stop_promptly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_sleep_interruptible must handle DefaultSelector creation/register/select failures and still stop promptly."""
    import threading
    import release_train_turbo as turbo

    class _RegisterFailSelector:
        def register(self, *_a: Any, **_kw: Any) -> None:
            raise ValueError("simulated bad fd on register")

        def close(self) -> None:
            pass

    class _SelectFailSelector:
        def register(self, *_a: Any, **_kw: Any) -> None:
            pass

        def select(self, timeout: float | None = None) -> list[Any]:
            raise OSError("simulated select EBADF")

        def close(self) -> None:
            pass

    factories = [
        ("ctor_emfile", lambda: (_ for _ in ()).throw(OSError("EMFILE"))),
        ("register_valerr", _RegisterFailSelector),
        ("select_oserr", _SelectFailSelector),
    ]
    for label, factory in factories:
        sup = turbo.TurboSupervisor(
            repo="oahcom/e2e-repo",
            release_train_cmd=("true",),
            lock_file=str(tmp_path / f"{label}.lock"),
            baseline_digest_path=tmp_path / f"{label}.md",
        )
        monkeypatch.setattr(turbo.selectors, "DefaultSelector", factory)
        stopper = threading.Thread(target=lambda s=sup: (time.sleep(0.08), s.request_stop()), daemon=True)
        t0 = time.monotonic()
        stopper.start()
        try:
            sup._sleep_interruptible(5.0)
            elapsed = time.monotonic() - t0
        finally:
            stopper.join(timeout=2.0)
            sup.close()
        assert sup._stop_requested is True, label
        assert elapsed < 1.5, f"{label}: _sleep_interruptible took {elapsed:.2f}s"


def test_helpers_to_runtime_reexport_identity_and_callability() -> None:
    """All symbols split into _release_train_turbo_runtime must preserve exact identity in _release_train_turbo_helpers."""
    import scripts.ci._release_train_turbo_helpers as helpers
    import scripts.ci._release_train_turbo_runtime as runtime

    fn_names = (
        "parse_bounded_float_env",
        "parse_bounded_int_env",
        "resolve_stop_grace_seconds",
        "resolve_cycle_timeout_seconds",
        "resolve_max_captured_stdout_bytes",
        "resolve_bg_join_timeout_seconds",
        "resolve_sigkill_reap_timeout_seconds",
        "drain_wakeup_pipe",
        "signal_process_group",
        "_terminate_remaining_process_group",
        "run_cycle_streaming",
        "run_interruptible_subprocess",
        "UnreapedChildProcessError",
    )
    for name in fn_names:
        h_obj = getattr(helpers, name)
        r_obj = getattr(runtime, name)
        assert h_obj is r_obj, f"re-export identity mismatch for {name}"
        assert callable(h_obj), f"re-export not callable for {name}"

    const_names = (
        "DEFAULT_TURBO_STOP_GRACE_SECONDS",
        "TURBO_STOP_GRACE_SECONDS_ENV",
        "DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS",
        "TURBO_CYCLE_TIMEOUT_SECONDS_ENV",
        "DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES",
        "TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV",
        "DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS",
        "TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV",
        "DEFAULT_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS",
        "TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV",
    )
    for name in const_names:
        assert getattr(helpers, name) == getattr(runtime, name), f"constant mismatch for {name}"

    # Smoke-call through the legacy helpers module path.
    assert helpers.resolve_sigkill_reap_timeout_seconds(7.5) == 7.5
    assert helpers.resolve_cycle_timeout_seconds(120.0) == 120.0
    assert helpers.resolve_max_captured_stdout_bytes(65536) == 65536


def test_run_cycle_streaming_sigkill_reap_timeout_fails_closed_and_keeps_active_proc(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-001: If proc.wait() times out after SIGKILL, fail closed and never clear active_proc."""
    import scripts.ci._release_train_turbo_runtime as runtime

    class _FakeUnreapableProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid
            self.returncode: Optional[int] = None
            rfd, wfd = os.pipe()
            os.close(wfd)  # immediate EOF on stdout so wait loop runs immediately
            self.stdout = os.fdopen(rfd, "rb", buffering=0)
            self.wait_calls: list[Optional[float]] = []

        def wait(self, timeout: Optional[float] = None) -> int:
            self.wait_calls.append(timeout)
            raise subprocess.TimeoutExpired(cmd=["fake"], timeout=timeout or 0.0)

        def poll(self) -> Optional[int]:
            return None

    # Case 1: Main wait loop SIGKILL -> proc.wait(timeout=eff_reap_timeout) TimeoutExpired.
    fake_proc = _FakeUnreapableProc(pid=424242)
    sent_signals: list[int] = []
    active_history: list[object] = []
    monkeypatch.setattr(runtime.subprocess, "Popen", lambda *a, **kw: fake_proc)
    monkeypatch.setattr(runtime, "signal_process_graceful", lambda p, sig: sent_signals.append(int(sig)))
    monkeypatch.setattr(runtime, "signal_process_group", lambda p, sig: sent_signals.append(int(sig)))
    monkeypatch.setattr(runtime, "_terminate_remaining_process_group", lambda pgid, grace_seconds: None)

    with pytest.raises(runtime.UnreapedChildProcessError) as exc_info:
        runtime.run_cycle_streaming(
            ["fake-cmd"],
            set_active_proc=active_history.append,
            is_stop_requested=lambda: True,
            stop_grace_seconds=0.0,
            poll_interval_seconds=0.01,
            sigkill_reap_timeout_seconds=1.0,
        )

    assert exc_info.value.pid == 424242
    assert exc_info.value.timeout_seconds == 1.0
    assert int(signal.SIGKILL) in sent_signals
    assert active_history == [fake_proc], f"active_proc must not be cleared when unreaped: {active_history}"
    assert fake_proc.wait_calls == [1.0], f"unexpected wait calls (must not double-wait in finally): {fake_proc.wait_calls}"

    # Case 2: Exception during stdout read -> finally sends SIGTERM -> SIGKILL -> reap TimeoutExpired.
    fake_proc2 = _FakeUnreapableProc(pid=434343)
    rfd2, wfd2 = os.pipe()
    fake_proc2.stdout.close()
    fake_proc2.stdout = os.fdopen(rfd2, "rb", buffering=0)
    os.write(wfd2, b"x")
    sent_signals2: list[int] = []
    active_history2: list[object] = []
    monkeypatch.setattr(runtime.subprocess, "Popen", lambda *a, **kw: fake_proc2)
    monkeypatch.setattr(runtime, "signal_process_graceful", lambda p, sig: sent_signals2.append(int(sig)))
    monkeypatch.setattr(runtime, "signal_process_group", lambda p, sig: sent_signals2.append(int(sig)))

    def _boom_read(fd: int, n: int) -> bytes:
        raise RuntimeError("simulated read failure")

    monkeypatch.setattr(runtime.os, "read", _boom_read)
    try:
        with pytest.raises(runtime.UnreapedChildProcessError) as exc_info2:
            runtime.run_cycle_streaming(
                ["fake-cmd"],
                set_active_proc=active_history2.append,
                is_stop_requested=lambda: False,
                stop_grace_seconds=0.0,
                poll_interval_seconds=0.01,
                sigkill_reap_timeout_seconds=1.0,
            )
    finally:
        os.close(wfd2)

    assert exc_info2.value.pid == 434343
    assert int(signal.SIGTERM) in sent_signals2
    assert int(signal.SIGKILL) in sent_signals2
    assert active_history2 == [fake_proc2], f"active_proc must stay tracked on finally reap timeout: {active_history2}"


def test_run_interruptible_subprocess_sigkill_reap_timeout_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P1-001: run_interruptible_subprocess fails closed on SIGKILL reap timeout and bypasses WorkIdentityFetchError."""
    import scripts.ci._release_train_turbo_runtime as runtime
    import scripts.ci.release_train_turbo as turbo

    class _FakeInterruptibleProc:
        def __init__(self) -> None:
            self.pid = 515151
            self.returncode: Optional[int] = None
            self.stdin = None
            self.stdout = None
            self.stderr = None
            self.wait_calls: list[Optional[float]] = []

        def communicate(self, input: Optional[str] = None, timeout: Optional[float] = None) -> tuple[str, str]:
            raise subprocess.TimeoutExpired(cmd=["gh"], timeout=timeout or 0.0)

        def wait(self, timeout: Optional[float] = None) -> int:
            self.wait_calls.append(timeout)
            raise subprocess.TimeoutExpired(cmd=["gh"], timeout=timeout or 0.0)

    fake_proc = _FakeInterruptibleProc()
    sent_signals: list[int] = []
    monkeypatch.setattr(runtime.subprocess, "Popen", lambda *a, **kw: fake_proc)
    monkeypatch.setattr(runtime, "signal_process_group", lambda p, sig: sent_signals.append(int(sig)))
    monkeypatch.setattr(runtime, "_terminate_remaining_process_group", lambda pgid, grace_seconds: None)

    with pytest.raises(runtime.UnreapedChildProcessError) as exc_info:
        runtime.run_interruptible_subprocess(
            ["gh", "api", "repos/oahcom/example/git/ref/heads/main"],
            timeout_seconds=0.05,
            poll_interval=0.01,
            grace_seconds=0.05,
            sigkill_reap_timeout_seconds=1.0,
        )

    assert exc_info.value.pid == 515151
    assert sent_signals == [int(signal.SIGTERM), int(signal.SIGKILL)]
    assert len(fake_proc.wait_calls) == 2 and fake_proc.wait_calls[1] == 1.0

    # Verify TurboSupervisor._default_fetch_work_identity does NOT swallow UnreapedChildProcessError.
    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
        sigkill_reap_timeout_seconds=1.0,
    )
    try:
        def _raise_unreaped(*args: Any, **kwargs: Any) -> Any:
            raise runtime.UnreapedChildProcessError(515151, 1.0)

        monkeypatch.setattr(sup, "_run_interruptible_gh", _raise_unreaped)
        with pytest.raises(runtime.UnreapedChildProcessError):
            sup._default_fetch_work_identity("2026-12-18")
    finally:
        sup.close()


def test_health_v1_pending_tx_recovery_immediate_never_emits_cycle_ok(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """P1-002: recovery_immediate / recovery_required with pending TX checkpoint must never emit cycle_ok."""
    import scripts.ci._release_train_turbo_helpers as helpers
    import scripts.ci.release_train_turbo as turbo

    # Unit coverage of _classify_health_v1_cycle_end
    assert helpers._classify_health_v1_cycle_end(
        {"action": "recovery_immediate", "retry_class": "recovery_required", "blocker_kind": "phase2_recovery", "exit_code": 0}
    ) is None
    assert helpers._classify_health_v1_cycle_end(
        {"action": "recovery_immediate", "retry_class": "progress", "blocker_kind": "none", "exit_code": 0}
    ) is None
    assert helpers._classify_health_v1_cycle_end(
        {"action": "wait_blocked:tx", "retry_class": "recovery_required", "blocker_kind": "tx_checkpoint", "exit_code": 2}
    ) is None
    assert helpers._classify_health_v1_cycle_end(
        {"action": "fatal_exit", "retry_class": "recovery_required", "blocker_kind": "phase2_recovery", "exit_code": 2}
    ) == "fatal"

    # End-to-end TurboSupervisor.run_once() with post_tx=True -> recovery_immediate, then fatal_exit on streak exhaustion.
    lock_file = str(tmp_path / "train.lock")
    tx_path = turbo.tx_checkpoint_path_for_lock(lock_file)

    def _cycle_leaving_tx(cmd: Any, cst_date: str) -> tuple[int, str, str]:
        tx_path.write_text(json.dumps({"phase": "phase2", "status": "in_progress"}), encoding="utf-8")
        return 0, json.dumps({"status": "blocked", "promoted": False}), ""

    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=lock_file,
        baseline_digest_path=tmp_path / "digest.md",
        max_consecutive_recovery_failures=1,
        fetch_work_identity_fn=lambda d: turbo.compute_work_identity(
            cst_date=d, main_sha="a" * 40, today_branch=f"release/{d}", today_branch_sha="b" * 40, eligible_prs=(1,)
        ),
        run_cycle_fn=_cycle_leaving_tx,
        health_check_fn=lambda: helpers.HealthCheckResult(healthy=True, reason="ok"),
    )
    try:
        action1, delay1 = sup.run_once()
        out1 = capsys.readouterr().out
        assert (action1, delay1) == ("recovery_immediate", 0.0)
        assert _parse_health_v1_states(out1) == [], f"recovery_immediate must not emit cycle_ok: {out1}"
        assert "action=recovery_immediate" in out1 and "retry_class=recovery_required" in out1

        # Second consecutive pending TX exceeds max_consecutive_recovery_failures=1 -> fatal_exit emits fatal.
        action2, delay2 = sup.run_once()
        out2 = capsys.readouterr().out
        assert (action2, delay2) == ("fatal_exit", 0.0)
        assert _parse_health_v1_states(out2) == ["fatal"], f"recovery exhaustion must emit fatal: {out2}"
    finally:
        sup.close()


def test_bounded_env_vars_for_digest_health_git_and_poll_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All remaining runtime parameters (digest max_age/poll, health probe, git timeouts, poll/grace) are env-bounded."""
    import scripts.ci._release_train_turbo_helpers as helpers
    import scripts.ci.release_train_turbo as turbo

    # 1. Valid bounded env overrides are picked up by resolvers and TurboSupervisor.
    valid_env = {
        turbo.BASELINE_DIGEST_MAX_AGE_SECONDS_ENV: "120",
        turbo.DIGEST_POLL_INTERVAL_SECONDS_ENV: "0.25",
        turbo.HEALTH_PROBE_TIMEOUT_SECONDS_ENV: "1.5",
        turbo.GIT_CMD_TIMEOUT_SECONDS_ENV: "22.0",
        turbo.GIT_CLONE_TIMEOUT_SECONDS_ENV: "180.0",
        turbo.POLL_INTERVAL_SECONDS_ENV: "0.05",
        turbo.SUBPROCESS_GRACE_SECONDS_ENV: "2.5",
    }
    for k, v in valid_env.items():
        monkeypatch.setenv(k, v)

    sup = turbo.TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
    )
    try:
        assert sup.baseline_digest_max_age_seconds == 120
        assert sup.digest_poll_interval_seconds == 0.25
        assert sup.health_probe_timeout_seconds == 1.5
        assert sup.git_cmd_timeout_seconds == 22.0
        assert sup.git_clone_timeout_seconds == 180.0
        assert sup.poll_interval_seconds == 0.05
        assert sup.subprocess_grace_seconds == 2.5
    finally:
        sup.close()

    # 2. check_baseline_digest respects AIMBA_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS (120s).
    sha = "a" * 40
    digest_path = tmp_path / "digest.md"
    digest_path.write_text(f"head_sha: {sha}\n", encoding="utf-8")
    mtime = digest_path.stat().st_mtime
    assert helpers.check_baseline_digest(digest_path, expected_main_sha=sha, now_epoch=mtime + 119).ready is True
    assert helpers.check_baseline_digest(digest_path, expected_main_sha=sha, now_epoch=mtime + 121).reason == "digest_stale"

    # 3. ensure_managed_target_repo forwards bounded git cmd/clone timeouts from env.
    seen_timeouts: list[tuple[str, float]] = []
    target_repo = tmp_path / "managed_repo"
    (target_repo / ".git").mkdir(parents=True)

    def _fake_git_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_timeouts.append((cmd[1], float(kwargs["timeout"])))
        if cmd[1] == "rev-parse":
            return subprocess.CompletedProcess(cmd, 0, "false\n", "")
        if cmd[1] == "remote" and cmd[2] == "get-url":
            return subprocess.CompletedProcess(cmd, 0, "https://github.com/oahcom/e2e-repo.git\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    helpers.ensure_managed_target_repo(
        "oahcom/e2e-repo",
        target_dir=target_repo,
        env=dict(os.environ),
        run_fn=_fake_git_run,
    )
    assert ("rev-parse", 22.0) in seen_timeouts
    assert ("remote", 22.0) in seen_timeouts

    # 4. Out-of-bounds or non-finite env values fail closed with ValueError.
    bad_cases = (
        (turbo.BASELINE_DIGEST_MAX_AGE_SECONDS_ENV, "10"),
        (turbo.BASELINE_DIGEST_MAX_AGE_SECONDS_ENV, "999999"),
        (turbo.DIGEST_POLL_INTERVAL_SECONDS_ENV, "0"),
        (turbo.DIGEST_POLL_INTERVAL_SECONDS_ENV, "9999"),
        (turbo.HEALTH_PROBE_TIMEOUT_SECONDS_ENV, "0.1"),
        (turbo.HEALTH_PROBE_TIMEOUT_SECONDS_ENV, "inf"),
        (turbo.GIT_CMD_TIMEOUT_SECONDS_ENV, "0.5"),
        (turbo.GIT_CMD_TIMEOUT_SECONDS_ENV, "999"),
        (turbo.GIT_CLONE_TIMEOUT_SECONDS_ENV, "5"),
        (turbo.GIT_CLONE_TIMEOUT_SECONDS_ENV, "99999"),
        (turbo.POLL_INTERVAL_SECONDS_ENV, "0.001"),
        (turbo.POLL_INTERVAL_SECONDS_ENV, "60"),
        (turbo.SUBPROCESS_GRACE_SECONDS_ENV, "0.01"),
        (turbo.SUBPROCESS_GRACE_SECONDS_ENV, "999"),
    )
    for env_key, bad_val in bad_cases:
        with monkeypatch.context() as mp:
            mp.setenv(env_key, bad_val)
            with pytest.raises(ValueError, match=env_key):
                turbo.TurboSupervisor(
                    repo="oahcom/e2e-repo",
                    release_train_cmd=("true",),
                    lock_file=str(tmp_path / "train.lock"),
                    baseline_digest_path=digest_path,
                )

    # 5. exit_code == 124 (cycle timeout) must never emit cycle_ok even if blocker_kind is generic.
    assert helpers._classify_health_v1_cycle_end(
        {"action": "wait_blocked:ejected_prs", "retry_class": "blocked_permanent", "blocker_kind": "ejected_prs", "exit_code": 124}
    ) is None
