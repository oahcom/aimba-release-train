"""Cooperative SIGTERM/SIGINT guard and tracked process-group subprocess runner.

Key safety invariants:
- Never uses `preexec_fn` (which can deadlock in multithreaded Python via fork()).
  On POSIX (Python 3.11+), uses `subprocess.Popen(..., process_group=0)` which is
  posix_spawn-safe and isolates each child + its grandchildren in its own PGID.
- Signal handler (`_handle_signal`) is strictly lock-free (sets pure Python scalar
  flags only, never acquires threading.Event locks) to eliminate main-thread
  re-entrancy self-deadlock.
- Tracks every active child process group in a thread-safe ChildProcessRegistry so
  receiving SIGTERM/SIGINT terminates the entire descendant tree (SIGTERM -> bounded
  grace -> SIGKILL) before local worktree/tmp and remote staging cleanup run.
"""
from __future__ import annotations

import math
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

sys.modules.setdefault("release_train_signal_guard", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_signal_guard", sys.modules[__name__])

_IS_POSIX = os.name == "posix"
_HEX40_PATH_RE = re.compile(r"^[0-9a-f]{40}$")
_CACHED_SCRIPTS_SHA: Optional[str] = None


class RunCancelledError(BaseException):
    """Raised when an active release-train run is cancelled by SIGTERM/SIGINT or circuit-breaker.

    Inherits directly from BaseException (like KeyboardInterrupt/SystemExit) so business-layer
    `except Exception:` handlers cannot accidentally swallow cancellation signals.
    """


def current_invocation_id() -> str:
    return (os.environ.get("INVOCATION_ID") or "").strip() or "none"


def resolve_scripts_sha() -> str:
    """Resolve current control-plane scripts git SHA (from snapshot dir name or git rev-parse)."""
    global _CACHED_SCRIPTS_SHA
    if _CACHED_SCRIPTS_SHA is not None:
        return _CACHED_SCRIPTS_SHA
    here = Path(__file__).resolve()
    for parent in here.parents:
        if _HEX40_PATH_RE.fullmatch(parent.name.lower()):
            _CACHED_SCRIPTS_SHA = parent.name.lower()
            return _CACHED_SCRIPTS_SHA
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(here.parent),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        sha = (proc.stdout or "").strip().lower()
        if proc.returncode == 0 and _HEX40_PATH_RE.fullmatch(sha):
            _CACHED_SCRIPTS_SHA = sha
            return _CACHED_SCRIPTS_SHA
    except Exception:
        pass
    _CACHED_SCRIPTS_SHA = "unknown"
    return _CACHED_SCRIPTS_SHA


def _is_leader_zombie_or_exited(proc: subprocess.Popen[Any]) -> bool:
    if proc.poll() is not None:
        return True
    try:
        raw = Path(f"/proc/{proc.pid}/stat").read_text(encoding="utf-8", errors="replace")
        rparen = raw.rfind(")")
        if rparen != -1:
            fields = raw[rparen + 1 :].split()
            if fields and fields[0] == "Z":
                return True
    except OSError:
        pass
    return False


def signal_process_graceful(proc: Optional[subprocess.Popen[Any]], signum: int) -> None:
    """Send a graceful stop signal to the child leader PID first (not killpg).

    Avoids interrupting in-flight git children mid-write so the child leader can
    orchestrate clean process-group shutdown, worktree removal, and remote cleanup;
    if the leader has already exited/zombied (e.g. grandchild still holding stdout),
    fall back to signaling the process group so descendants receive SIGTERM promptly.
    """
    if proc is not None and proc.pid > 0:
        if _is_leader_zombie_or_exited(proc):
            _kill_pgid_best_effort(proc.pid, signum)
            return
        try:
            os.kill(proc.pid, signum)
        except (ProcessLookupError, PermissionError, OSError):
            _kill_pgid_best_effort(proc.pid, signum)


def _kill_pgid_best_effort(pgid: int, signum: int) -> None:
    if not _IS_POSIX or pgid <= 0:
        return
    try:
        os.killpg(pgid, signum)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def signal_process_group(proc: Optional[subprocess.Popen[Any]], signum: int) -> None:
    """Best-effort propagate a signal to an active child process group (valid until reaped)."""
    if proc is not None and proc.pid > 0:
        _kill_pgid_best_effort(proc.pid, signum)


def _pgid_is_alive(pgid: int) -> bool:
    if not _IS_POSIX or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        return True


def terminate_remaining_process_group(pgid: int, *, grace_seconds: float = 2.0) -> None:
    """Ensure no descendant remains alive in pgid (SIGTERM -> bounded wait -> SIGKILL)."""
    if not _IS_POSIX or pgid <= 0:
        return
    if not _pgid_is_alive(pgid):
        return
    _kill_pgid_best_effort(pgid, signal.SIGTERM)
    deadline = time.monotonic() + max(0.0, float(grace_seconds))
    while time.monotonic() < deadline:
        if not _pgid_is_alive(pgid):
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    if _pgid_is_alive(pgid):
        _kill_pgid_best_effort(pgid, signal.SIGKILL)
        kill_deadline = time.monotonic() + 1.0
        while time.monotonic() < kill_deadline and _pgid_is_alive(pgid):
            _kill_pgid_best_effort(pgid, signal.SIGKILL)
            time.sleep(0.02)


def terminate_process_group(
    proc: subprocess.Popen[Any],
    *,
    pgid: Optional[int] = None,
    grace_seconds: float = 2.0,
) -> None:
    """Terminate a child process and its entire process group (SIGTERM -> grace -> SIGKILL)."""
    target_pgid = pgid if pgid is not None else proc.pid
    if _IS_POSIX and target_pgid > 0:
        _kill_pgid_best_effort(target_pgid, signal.SIGTERM)
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.monotonic() + max(0.05, float(grace_seconds))
    while time.monotonic() < deadline:
        proc_done = proc.poll() is not None
        pg_alive = _pgid_is_alive(target_pgid) if _IS_POSIX else (not proc_done)
        if proc_done and not pg_alive:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if not proc_done:
            try:
                proc.wait(timeout=min(0.05, remaining))
            except subprocess.TimeoutExpired:
                pass
        else:
            time.sleep(min(0.05, remaining))

    if _IS_POSIX and target_pgid > 0 and _pgid_is_alive(target_pgid):
        _kill_pgid_best_effort(target_pgid, signal.SIGKILL)
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass
    if _IS_POSIX and target_pgid > 0:
        kill_deadline = time.monotonic() + 1.0
        while time.monotonic() < kill_deadline and _pgid_is_alive(target_pgid):
            _kill_pgid_best_effort(target_pgid, signal.SIGKILL)
            time.sleep(0.02)


class ChildProcessRegistry:
    """Thread-safe registry of in-flight child subprocesses and their process groups."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: Dict[int, Tuple[subprocess.Popen[Any], int]] = {}

    def register(self, proc: subprocess.Popen[Any], *, pgid: Optional[int] = None) -> None:
        if proc.pid <= 0:
            return
        resolved_pgid = pgid if pgid is not None else proc.pid
        with self._lock:
            self._active[proc.pid] = (proc, resolved_pgid)

    def spawn_and_register(
        self,
        argv: Sequence[str],
        popen_kwargs: Mapping[str, Any],
        *,
        before_spawn_check: Optional[Callable[[], None]] = None,
    ) -> subprocess.Popen[Any]:
        """Atomically verify cancellation, spawn Popen, and register its PGID under _lock."""
        with self._lock:
            if before_spawn_check is not None:
                before_spawn_check()
            proc = subprocess.Popen(list(argv), **dict(popen_kwargs))
            if proc.pid > 0:
                self._active[proc.pid] = (proc, proc.pid)
            return proc

    def unregister(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._active.pop(proc.pid, None)

    def active_pids(self) -> Set[int]:
        with self._lock:
            return set(self._active.keys())

    def terminate_all(self, *, grace_seconds: float = 2.5) -> int:
        """Terminate registered groups and return only the number confirmed fully gone."""
        with self._lock:
            snapshot = list(self._active.values())
        if not snapshot:
            return 0

        for proc, pgid in snapshot:
            if _IS_POSIX and pgid > 0:
                _kill_pgid_best_effort(pgid, signal.SIGTERM)
            else:
                try:
                    proc.terminate()
                except OSError:
                    pass

        deadline = time.monotonic() + max(0.05, float(grace_seconds))
        while time.monotonic() < deadline:
            still_alive = False
            for proc, pgid in snapshot:
                if proc.poll() is None or (_IS_POSIX and _pgid_is_alive(pgid)):
                    still_alive = True
            if not still_alive:
                break
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

        survivors: List[Tuple[subprocess.Popen[Any], int]] = []
        for proc, pgid in snapshot:
            if proc.poll() is None or (_IS_POSIX and pgid > 0 and _pgid_is_alive(pgid)):
                survivors.append((proc, pgid))
                if _IS_POSIX and pgid > 0:
                    _kill_pgid_best_effort(pgid, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass

        if survivors:
            kill_deadline = time.monotonic() + min(2.0, max(0.2, float(grace_seconds)))
            while time.monotonic() < kill_deadline:
                any_alive = False
                for proc, pgid in survivors:
                    if proc.poll() is None or (_IS_POSIX and pgid > 0 and _pgid_is_alive(pgid)):
                        any_alive = True
                        if _IS_POSIX and pgid > 0:
                            _kill_pgid_best_effort(pgid, signal.SIGKILL)
                if not any_alive:
                    break
                time.sleep(min(0.02, max(0.0, kill_deadline - time.monotonic())))

        remaining: List[Tuple[subprocess.Popen[Any], int]] = []
        for proc, pgid in snapshot:
            process_alive = proc.poll() is None
            group_alive = _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid)
            if process_alive or group_alive:
                remaining.append((proc, pgid))
                print(
                    f"[signal-guard] ERROR: process-group cleanup incomplete "
                    f"pid={proc.pid} pgid={pgid} process_alive={process_alive} group_alive={group_alive}",
                    file=sys.stderr,
                )

        with self._lock:
            remaining_pids = {proc.pid for proc, _pgid in remaining}
            for proc, _pgid in snapshot:
                if proc.pid not in remaining_pids:
                    self._active.pop(proc.pid, None)
        return len(snapshot) - len(remaining)


_GLOBAL_GUARD_LOCK = threading.Lock()
_ACTIVE_GUARD: Optional["ShutdownSignalGuard"] = None


def get_active_signal_guard() -> Optional["ShutdownSignalGuard"]:
    with _GLOBAL_GUARD_LOCK:
        return _ACTIVE_GUARD


class ShutdownSignalGuard:
    """Context manager installing lock-free SIGTERM/SIGINT handlers and child tracking."""

    def __init__(
        self,
        *,
        cleanup_budget_seconds: float = 24.0,
        child_terminate_grace_seconds: float = 3.0,
        install_handlers: bool = True,
    ) -> None:
        self.cleanup_budget_seconds = max(1.0, float(cleanup_budget_seconds))
        self.child_terminate_grace_seconds = max(0.2, float(child_terminate_grace_seconds))
        self.install_handlers = bool(install_handlers)
        self.cancel_event = threading.Event()
        self.registry = ChildProcessRegistry()
        self._cancelled = False
        self._signal_received: Optional[int] = None
        self._shutdown_deadline: Optional[float] = None
        self._prev_handlers: Dict[int, Any] = {}
        self._prev_guard: Optional[ShutdownSignalGuard] = None

    @property
    def signal_received(self) -> Optional[int]:
        return self._signal_received

    def is_cancelled(self) -> bool:
        if self._cancelled:
            if not self.cancel_event.is_set():
                self.cancel_event.set()
            return True
        return self.cancel_event.is_set()

    def request_cancel(self, signum: Optional[int] = None) -> None:
        if self._signal_received is None and signum is not None:
            self._signal_received = int(signum)
        if self._shutdown_deadline is None:
            self._shutdown_deadline = time.monotonic() + self.cleanup_budget_seconds
        self._cancelled = True
        self.cancel_event.set()

    def remaining_cleanup_budget(self, *, floor_seconds: float = 0.0) -> float:
        if self._shutdown_deadline is None:
            return self.cleanup_budget_seconds
        return max(floor_seconds, self._shutdown_deadline - time.monotonic())

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        # Strictly lock-free & re-entrant: never acquire threading.Event locks here.
        if self._signal_received is None:
            self._signal_received = int(signum)
        if self._shutdown_deadline is None:
            self._shutdown_deadline = time.monotonic() + self.cleanup_budget_seconds
        self._cancelled = True

    def __enter__(self) -> "ShutdownSignalGuard":
        global _ACTIVE_GUARD
        with _GLOBAL_GUARD_LOCK:
            self._prev_guard = _ACTIVE_GUARD
            _ACTIVE_GUARD = self
        if self.install_handlers and threading.current_thread() is threading.main_thread():
            for sig_name in ("SIGTERM", "SIGINT"):
                sig = getattr(signal, sig_name, None)
                if sig is None:
                    continue
                try:
                    self._prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, self._handle_signal)
                except (ValueError, OSError):
                    pass
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        global _ACTIVE_GUARD
        try:
            if self._cancelled:
                self.cancel_event.set()
            grace = min(
                self.child_terminate_grace_seconds,
                self.remaining_cleanup_budget(floor_seconds=0.2),
            )
            self.registry.terminate_all(grace_seconds=grace)
        finally:
            for sig, prev in list(self._prev_handlers.items()):
                try:
                    signal.signal(sig, prev)
                except (ValueError, OSError):
                    pass
            self._prev_handlers.clear()
            with _GLOBAL_GUARD_LOCK:
                _ACTIVE_GUARD = self._prev_guard


def _is_cancelled(guard: Optional[ShutdownSignalGuard], cancel_event: Optional[threading.Event]) -> bool:
    if guard is not None and guard.is_cancelled():
        return True
    return cancel_event is not None and cancel_event.is_set()


def _close_stream_quietly(stream: Any) -> None:
    if stream is not None:
        try:
            stream.close()
        except OSError:
            pass


def _communicate_cancellable(
    proc: subprocess.Popen[bytes],
    argv: Sequence[str],
    *,
    input_bytes: Optional[bytes],
    timeout_val: Optional[float],
    active_guard: Optional[ShutdownSignalGuard],
    cancel_event: Optional[threading.Event],
    poll_interval: float,
    allow_during_cleanup: bool,
) -> Tuple[str, str]:
    """Multiplex non-blocking stdin/stdout/stderr with cancellation checks and zero >64KB data loss."""
    deadline = (time.monotonic() + timeout_val) if timeout_val is not None else None
    out_chunks: List[bytes] = []
    err_chunks: List[bytes] = []
    in_view = memoryview(input_bytes) if input_bytes else None
    in_offset = 0
    sel = selectors.DefaultSelector()
    try:
        if proc.stdin is not None:
            if in_view is None or len(in_view) == 0:
                _close_stream_quietly(proc.stdin)
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        for stream, tag in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, tag)

        while True:
            if _is_cancelled(active_guard, cancel_event):
                if not allow_during_cleanup:
                    raise RunCancelledError(f"cancelled during subprocess: {argv[0] if argv else ''}")
                if active_guard is not None and active_guard.is_cancelled():
                    rem_budget = active_guard.remaining_cleanup_budget(floor_seconds=0.0)
                    if rem_budget <= 0.0:
                        raise RunCancelledError(
                            f"cleanup budget exhausted during subprocess: {argv[0] if argv else ''}"
                        )
                    budget_deadline = time.monotonic() + rem_budget
                    deadline = min(deadline, budget_deadline) if deadline is not None else budget_deadline
            wait_step = max(0.02, float(poll_interval))
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(list(argv), timeout_val or 0.0)
                wait_step = min(wait_step, remaining)

            if sel.get_map():
                for key, _mask in sel.select(timeout=wait_step):
                    stream = key.fileobj
                    fd = stream.fileno()
                    if key.data == "stdin":
                        assert in_view is not None
                        try:
                            written = os.write(fd, in_view[in_offset : in_offset + 65536])
                            in_offset += written
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            sel.unregister(stream)
                            _close_stream_quietly(stream)
                            continue
                        except OSError as exc:
                            print(
                                f"[signal-guard] ERROR: subprocess stdin write failed "
                                f"pid={proc.pid} errno={exc.errno}: {exc}",
                                file=sys.stderr,
                            )
                            raise
                        if in_offset >= len(in_view):
                            sel.unregister(stream)
                            _close_stream_quietly(stream)
                    else:
                        try:
                            chunk = os.read(fd, 65536)
                        except BlockingIOError:
                            continue
                        except OSError as exc:
                            print(
                                f"[signal-guard] ERROR: subprocess {key.data} read failed "
                                f"pid={proc.pid} errno={exc.errno}: {exc}",
                                file=sys.stderr,
                            )
                            raise
                        if not chunk:
                            sel.unregister(stream)
                            _close_stream_quietly(stream)
                        elif key.data == "stdout":
                            out_chunks.append(chunk)
                        else:
                            err_chunks.append(chunk)
            else:
                try:
                    proc.wait(timeout=wait_step)
                    return (
                        b"".join(out_chunks).decode("utf-8", errors="replace"),
                        b"".join(err_chunks).decode("utf-8", errors="replace"),
                    )
                except subprocess.TimeoutExpired:
                    continue
    finally:
        sel.close()


def run_cancellable_subprocess(
    argv: Sequence[str],
    *,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    input_text: Optional[str] = None,
    timeout: Optional[float] = 120.0,
    guard: Optional[ShutdownSignalGuard] = None,
    cancel_event: Optional[threading.Event] = None,
    poll_interval: float = 0.1,
    grace_seconds: float = 2.0,
    allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group (process_group=0 on POSIX) with cooperative cancellation."""
    if timeout is not None:
        if isinstance(timeout, bool):
            raise ValueError(f"invalid timeout={timeout!r}: must be a positive finite number")
        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError(f"invalid timeout={timeout!r}: must be > 0 and finite")
    else:
        timeout_val = None

    active_guard = guard if guard is not None else get_active_signal_guard()

    def _check_before_launch() -> None:
        nonlocal timeout_val
        if _is_cancelled(active_guard, cancel_event):
            if not allow_during_cleanup:
                raise RunCancelledError(f"cancelled before launching subprocess: {argv[0] if argv else ''}")
            if active_guard is not None and active_guard.is_cancelled():
                rem_budget = active_guard.remaining_cleanup_budget(floor_seconds=0.0)
                if rem_budget <= 0.0:
                    raise RunCancelledError(
                        f"cleanup budget exhausted before launching subprocess: {argv[0] if argv else ''}"
                    )
                timeout_val = min(timeout_val, rem_budget) if timeout_val is not None else rem_budget

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": False,
        "cwd": cwd,
        "env": None if env is None else dict(env),
    }
    if _IS_POSIX:
        popen_kwargs["process_group"] = 0

    if active_guard is not None:
        proc = active_guard.registry.spawn_and_register(
            argv, popen_kwargs, before_spawn_check=_check_before_launch
        )
    else:
        _check_before_launch()
        proc = subprocess.Popen(list(argv), **popen_kwargs)
    pgid = proc.pid
    input_bytes = input_text.encode("utf-8") if input_text is not None else None
    try:
        out, err = _communicate_cancellable(
            proc,
            argv,
            input_bytes=input_bytes,
            timeout_val=timeout_val,
            active_guard=active_guard,
            cancel_event=cancel_event,
            poll_interval=poll_interval,
            allow_during_cleanup=allow_during_cleanup,
        )
        return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
    except BaseException:
        eff_grace = float(grace_seconds)
        if active_guard is not None:
            eff_grace = min(eff_grace, active_guard.remaining_cleanup_budget(floor_seconds=0.1))
        try:
            terminate_process_group(proc, pgid=pgid, grace_seconds=eff_grace)
        except subprocess.TimeoutExpired:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            _close_stream_quietly(stream)
        raise
    finally:
        if active_guard is not None:
            active_guard.registry.unregister(proc)


def format_cancelled_run_payload(repo: str, *, dry_run: bool, reason: str) -> Dict[str, Any]:
    """Build structured JSON payload when a release-train run exits cleanly on SIGTERM/SIGINT."""
    return {
        "mode": "dry_run" if dry_run else "execute",
        "repo": repo,
        "status": "cancelled",
        "blocked": False,
        "promoted": False,
        "error_type": "RunCancelledError",
        "blocking_reason": reason,
        "retry_class": "blocked_transient",
        "retry_after_seconds": 0,
        "blocker_kind": "cancelled",
    }
