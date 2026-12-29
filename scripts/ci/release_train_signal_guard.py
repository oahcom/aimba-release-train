"""Cooperative SIGTERM/SIGINT guard and tracked process-group subprocess runner.

Key safety invariants:
- Never uses `preexec_fn` (which can deadlock in multithreaded Python via fork()).
  On POSIX (Python 3.11+), uses `subprocess.Popen(..., start_new_session=True)` which is
  posix_spawn-safe and isolates each child + its grandchildren in its own PGID.
- Signal handler (`_handle_signal`) is strictly lock-free (sets pure Python scalar
  flags only, never acquires threading.Event locks) to eliminate main-thread
  re-entrancy self-deadlock.
- Tracks every active child process group in a thread-safe ChildProcessRegistry so
  receiving SIGTERM/SIGINT terminates the entire descendant tree (SIGTERM -> bounded
  grace -> SIGKILL) before local worktree/tmp and remote staging cleanup run.
"""
from __future__ import annotations

import locale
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
from typing import Any, Dict, Mapping, Optional, Sequence, Set, Tuple

sys.modules.setdefault("release_train_signal_guard", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_signal_guard", sys.modules[__name__])

_IS_POSIX = os.name == "posix"
_HEX40_PATH_RE = re.compile(r"^[0-9a-f]{40}$")
_CACHED_SCRIPTS_SHA: Optional[str] = None


class RunCancelledError(BaseException):
    """Raised when an active release-train run is cancelled by SIGTERM/SIGINT or circuit-breaker."""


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
    if proc.poll() is None:
        print(
            f"[release-train] WARNING: process pid={proc.pid} remained alive after SIGKILL (possible D-state)",
            file=sys.stderr,
        )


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

    def unregister(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._active.pop(proc.pid, None)

    def active_pids(self) -> Set[int]:
        with self._lock:
            return set(self._active.keys())

    def terminate_all(self, *, grace_seconds: float = 2.5) -> int:
        """Send SIGTERM to all registered process groups, wait up to grace, then SIGKILL."""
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
                if (_IS_POSIX and _pgid_is_alive(pgid)) or proc.poll() is None:
                    still_alive = True
                    break
            if not still_alive:
                break
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

        for proc, pgid in snapshot:
            if _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid):
                _kill_pgid_best_effort(pgid, signal.SIGKILL)
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
            if _IS_POSIX and pgid > 0:
                _kill_pgid_best_effort(pgid, signal.SIGKILL)
            if proc.poll() is None:
                print(
                    f"[release-train] WARNING: process pid={proc.pid} remained alive after SIGKILL (possible D-state)",
                    file=sys.stderr,
                )

        with self._lock:
            for proc, _pgid in snapshot:
                if proc.poll() is not None:
                    self._active.pop(proc.pid, None)
        return len(snapshot)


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


def _resolve_subprocess_io(
    input_text: Optional[str], input_bytes: Optional[bytes], text: bool,
) -> Tuple[Any, Any]:
    if not isinstance(text, bool):
        raise ValueError("text must be a bool")
    if text:
        if input_bytes is not None:
            raise ValueError("input_bytes requires text=False")
        if input_text is not None and not isinstance(input_text, str):
            raise TypeError("input_text must be str or None when text=True")
        return input_text, ""
    if input_text is not None:
        raise ValueError("input_text requires text=True")
    if input_bytes is not None and not isinstance(input_bytes, (bytes, bytearray)):
        raise TypeError("input_bytes must be bytes or None when text=False")
    return input_bytes, b""


def _close_stream_quietly(stream: Any) -> None:
    if stream is None:
        return
    try:
        stream.close()
    except OSError:
        pass


def _check_loop_deadline(
    argv: Sequence[str],
    timeout_val: Optional[float],
    deadline: Optional[float],
    active_guard: Optional[ShutdownSignalGuard],
    cancel_event: Optional[threading.Event],
    allow_during_cleanup: bool,
    poll_interval: float,
) -> Tuple[Optional[float], float]:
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
    return deadline, wait_step


def _unregister_and_close(sel: selectors.BaseSelector, fileobj: Any) -> None:
    try:
        sel.unregister(fileobj)
    except (KeyError, ValueError):
        pass
    _close_stream_quietly(fileobj)


def _drain_pipe_event(
    sel: selectors.BaseSelector,
    key: selectors.SelectorKey,
    view: memoryview,
    in_offset: int,
    out_chunks: list[bytes],
    err_chunks: list[bytes],
) -> int:
    if key.data == "stdin":
        try:
            written = os.write(key.fd, view[in_offset:in_offset + 65536])
        except (BlockingIOError, InterruptedError):
            return in_offset
        except OSError:
            _unregister_and_close(sel, key.fileobj)
            return len(view)
        if written <= 0 or in_offset + written >= len(view):
            _unregister_and_close(sel, key.fileobj)
            return len(view)
        return in_offset + written
    try:
        chunk = os.read(key.fd, 65536)
    except (BlockingIOError, InterruptedError):
        return in_offset
    if not chunk:
        _unregister_and_close(sel, key.fileobj)
        return in_offset
    (out_chunks if key.data == "stdout" else err_chunks).append(chunk)
    return in_offset


def _communicate_posix_with_stdin(
    proc: subprocess.Popen[bytes],
    raw_send: bytes,
    argv: Sequence[str],
    timeout_val: Optional[float],
    deadline: Optional[float],
    active_guard: Optional[ShutdownSignalGuard],
    cancel_event: Optional[threading.Event],
    allow_during_cleanup: bool,
    poll_interval: float,
) -> Tuple[bytes, bytes]:
    """Stream stdin/stdout/stderr via non-blocking selectors to avoid CPython >64KB pipe deadlock."""
    view = memoryview(raw_send)
    in_offset = 0
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    with selectors.DefaultSelector() as sel:
        if proc.stdin is not None:
            if not raw_send:
                _close_stream_quietly(proc.stdin)
            else:
                os.set_blocking(proc.stdin.fileno(), False)
                sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        for stream, tag in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            if stream is not None:
                os.set_blocking(stream.fileno(), False)
                sel.register(stream, selectors.EVENT_READ, tag)
        while sel.get_map():
            deadline, wait_step = _check_loop_deadline(
                argv, timeout_val, deadline, active_guard, cancel_event, allow_during_cleanup, poll_interval,
            )
            try:
                events = sel.select(wait_step)
            except InterruptedError:
                continue
            for key, _mask in events:
                in_offset = _drain_pipe_event(sel, key, view, in_offset, out_chunks, err_chunks)
    while proc.poll() is None:
        deadline, wait_step = _check_loop_deadline(
            argv, timeout_val, deadline, active_guard, cancel_event, allow_during_cleanup, poll_interval,
        )
        try:
            proc.wait(timeout=wait_step)
        except subprocess.TimeoutExpired:
            continue
    return b"".join(out_chunks), b"".join(err_chunks)


def _start_stdin_feeder(stream: Any, raw_send: bytes) -> threading.Thread:
    def _feed() -> None:
        view = memoryview(raw_send)
        offset = 0
        try:
            while offset < len(view):
                offset += stream.write(view[offset:offset + 65536])
        except (OSError, ValueError):
            pass
        finally:
            _close_stream_quietly(stream)

    thread = threading.Thread(target=_feed, daemon=True)
    thread.start()
    return thread


def _decode_subprocess_output(data: bytes, encoding: str, errors: str = "strict") -> str:
    return data.decode(encoding, errors=errors).replace("\r\n", "\n").replace("\r", "\n")


def _validate_timeout_and_preflight(
    argv: Sequence[str],
    timeout: Optional[float],
    active_guard: Optional[ShutdownSignalGuard],
    cancel_event: Optional[threading.Event],
    allow_during_cleanup: bool,
) -> Optional[float]:
    timeout_val: Optional[float] = None
    if timeout is not None:
        if isinstance(timeout, bool):
            raise ValueError(f"invalid timeout={timeout!r}: must be a positive finite number")
        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError(f"invalid timeout={timeout!r}: must be > 0 and finite")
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
    return timeout_val


def _run_communicate_loop(
    proc: subprocess.Popen[Any],
    argv: Sequence[str],
    timeout_val: Optional[float],
    deadline: Optional[float],
    active_guard: Optional[ShutdownSignalGuard],
    cancel_event: Optional[threading.Event],
    allow_during_cleanup: bool,
    poll_interval: float,
    decode_text_enc: str,
    empty_out: Any,
    errors: str = "strict",
) -> Tuple[Any, Any]:
    while True:
        deadline, wait_step = _check_loop_deadline(
            argv, timeout_val, deadline, active_guard, cancel_event, allow_during_cleanup, poll_interval,
        )
        try:
            out_raw, err_raw = proc.communicate(input=None, timeout=wait_step)
        except subprocess.TimeoutExpired:
            continue
        if decode_text_enc:
            return (
                _decode_subprocess_output(out_raw or b"", decode_text_enc, errors=errors),
                _decode_subprocess_output(err_raw or b"", decode_text_enc, errors=errors),
            )
        return out_raw or empty_out, err_raw or empty_out


def _cleanup_failed_subprocess(
    proc: subprocess.Popen[Any],
    pgid: int,
    active_guard: Optional[ShutdownSignalGuard],
    grace_seconds: float,
    feeder: Optional[threading.Thread],
    stdin_stream: Any,
) -> None:
    eff_grace = float(grace_seconds)
    if active_guard is not None:
        eff_grace = min(eff_grace, active_guard.remaining_cleanup_budget(floor_seconds=0.1))
    terminate_process_group(proc, pgid=pgid, grace_seconds=eff_grace)
    if feeder is not None:
        feeder.join(timeout=0.5)
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        _close_stream_quietly(stream)
    if stdin_stream is not None and (feeder is None or not feeder.is_alive()):
        _close_stream_quietly(stdin_stream)


def run_cancellable_subprocess(
    argv: Sequence[str],
    *,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    input_text: Optional[str] = None,
    input_bytes: Optional[bytes] = None,
    text: bool = True,
    timeout: Optional[float] = 120.0,
    guard: Optional[ShutdownSignalGuard] = None,
    cancel_event: Optional[threading.Event] = None,
    poll_interval: float = 0.1,
    grace_seconds: float = 2.0,
    allow_during_cleanup: bool = False,
    errors: str = "strict",
) -> subprocess.CompletedProcess[Any]:
    """Run argv in its own process group (start_new_session=True on POSIX) with cooperative cancellation."""
    send_data, empty_out = _resolve_subprocess_io(input_text, input_bytes, text)
    active_guard = guard if guard is not None else get_active_signal_guard()
    timeout_val = _validate_timeout_and_preflight(argv, timeout, active_guard, cancel_event, allow_during_cleanup)

    # Use raw bytes when stdin is piped so multi-poll streaming never hits CPython's
    # Popen.communicate(input=None) >64KB pipe deadlock across TimeoutExpired retries.
    use_raw_stdin = send_data is not None
    text_enc = locale.getpreferredencoding(False) if (use_raw_stdin and text) else ""
    raw_send = (send_data.encode(text_enc, errors=errors) if text else bytes(send_data)) if use_raw_stdin else b""
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE if use_raw_stdin else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": False if use_raw_stdin else text,
        "cwd": cwd,
        "env": None if env is None else dict(env),
    }
    if (not use_raw_stdin) and text:
        popen_kwargs["errors"] = errors
    if _IS_POSIX:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(list(argv), **popen_kwargs)
    pgid = proc.pid
    if active_guard is not None:
        active_guard.registry.register(proc, pgid=pgid)

    deadline = (time.monotonic() + timeout_val) if timeout_val is not None else None
    feeder: Optional[threading.Thread] = None
    stdin_stream: Any = None
    try:
        if use_raw_stdin and _IS_POSIX:
            out_b, err_b = _communicate_posix_with_stdin(
                proc, raw_send, argv, timeout_val, deadline,
                active_guard, cancel_event, allow_during_cleanup, poll_interval,
            )
            out: Any = _decode_subprocess_output(out_b, text_enc, errors=errors) if text else out_b
            err: Any = _decode_subprocess_output(err_b, text_enc, errors=errors) if text else err_b
            return subprocess.CompletedProcess(list(argv), proc.returncode, out or empty_out, err or empty_out)
        if use_raw_stdin and proc.stdin is not None:
            # Detach stdin ownership so Windows Popen._communicate(input=None) cannot
            # close proc.stdin while the feeder thread is still writing to it.
            stdin_stream = proc.stdin
            proc.stdin = None
            if not raw_send:
                _close_stream_quietly(stdin_stream)
            else:
                feeder = _start_stdin_feeder(stdin_stream, raw_send)
        out, err = _run_communicate_loop(
            proc, argv, timeout_val, deadline, active_guard, cancel_event,
            allow_during_cleanup, poll_interval, text_enc, empty_out, errors=errors,
        )
        return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
    except BaseException:
        _cleanup_failed_subprocess(proc, pgid, active_guard, grace_seconds, feeder, stdin_stream)
        raise
    finally:
        if feeder is not None:
            feeder.join(timeout=0.5)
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
