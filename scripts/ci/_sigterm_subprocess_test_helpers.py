"""Shared real-subprocess OS process/pgid/flock/wait helpers for SIGTERM tests (#282 & #283)."""

from __future__ import annotations

import fcntl
import json
import os
import signal
import stat
import subprocess
import textwrap
import time
from pathlib import Path
from typing import Any, Callable


def wait_until(predicate: Callable[[], Any], *, timeout: float, poll: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(poll)
    return bool(predicate())


def wait_for_json(path: Path, *, timeout: float = 10.0, poll: float = 0.03) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        time.sleep(poll)
    raise AssertionError(f"timed out waiting for valid JSON at {path}")


def read_proc_starttime(pid: int) -> int | None:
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


def pid_still_same_instance(pid: int, starttime: int | None) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    cur_start = read_proc_starttime(pid)
    if cur_start is None:
        return False
    if starttime is not None and cur_start != starttime:
        return False
    return True


def pgid_living_pids(pgid: int) -> list[int]:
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


def assert_pid_dead(pid: int, *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            pass  # EPERM means the process still exists (owned by another UID/protected)
        time.sleep(0.03)
    raise AssertionError(f"leaked live process detected: pid={pid}")


def assert_pgid_dead(pgid: int, *, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except PermissionError:
            pass  # EPERM means the process group still exists (owned by another UID/protected)
        time.sleep(0.03)
    raise AssertionError(f"leaked live process group detected: pgid={pgid}")


def is_flock_held(lock_path: Path) -> bool:
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def write_script(path: Path, body: str, *, executable: bool = False) -> Path:
    path.write_text(textwrap.dedent(body).lstrip("\n"), encoding="utf-8")
    if executable:
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def build_turbo_test_env(
    repo_root: Path,
    *,
    ci_dir: Path | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    if ci_dir is not None:
        env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{ci_dir}"
    else:
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{repo_root}:{existing}".rstrip(":")
    env["AIMBA_TURBO_IDLE_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_PERMANENT_POLL_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_BASE_SECONDS"] = "0.1"
    env["AIMBA_TURBO_TRANSIENT_MAX_SECONDS"] = "1.0"
    if extra:
        env.update(extra)
    return env


def kill_process_group_quietly(proc: subprocess.Popen[str], *, wait_timeout: float = 3.0) -> None:
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
        try:
            proc.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            pass
