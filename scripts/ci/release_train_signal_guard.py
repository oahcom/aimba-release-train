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
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Set, Tuple

sys.modules.setdefault("release_train_signal_guard", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_signal_guard", sys.modules[__name__])

_IS_POSIX = os.name == "posix"
_HEX40_PATH_RE = re.compile(r"^[0-9a-f]{40}$")
_CACHED_SCRIPTS_SHA: Optional[str] = None

ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS = "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS"
DEFAULT_CLEANUP_BUDGET_SECONDS = 24.0
ENV_CHILD_TERMINATE_GRACE_SECONDS = "AIMBA_CHILD_TERMINATE_GRACE_SECONDS"
DEFAULT_CHILD_TERMINATE_GRACE_SECONDS = 3.0
ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS = "AIMBA_SUBPROCESS_TERMINATE_GRACE_SECONDS"
DEFAULT_SUBPROCESS_TERMINATE_GRACE_SECONDS = 2.0
ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS = "AIMBA_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS"
DEFAULT_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS = 5.0
ENV_SIGNAL_GUARD_PGID_REAP_SECONDS = "AIMBA_SIGNAL_GUARD_PGID_REAP_SECONDS"
DEFAULT_SIGNAL_GUARD_PGID_REAP_SECONDS = 1.0
ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS = "AIMBA_SIGNAL_GUARD_POLL_INTERVAL_SECONDS"
DEFAULT_SIGNAL_GUARD_POLL_INTERVAL_SECONDS = 0.1


def _parse_bounded_float_env(
    env_name: str,
    default: float,
    *,
    min_value: float,
    max_value: float,
    strict_min: bool = False,
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    if explicit is not None:
        if isinstance(explicit, bool):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number")
        try:
            val = float(explicit)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number") from exc
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = float(default)
        else:
            try:
                val = float(raw)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be a finite number") from exc
    if not math.isfinite(val):
        raise ValueError(f"invalid {env_name}={val!r}: must be finite")
    if (val <= min_value) if strict_min else (val < min_value):
        op = ">" if strict_min else ">="
        raise ValueError(f"invalid {env_name}={val!r}: must be {op} {min_value}")
    if val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be <= {max_value}")
    return val


def resolve_cleanup_budget_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve cleanup budget: env enforces [3.0, 90.0]; explicit allows [1.0, 90.0]."""
    return _parse_bounded_float_env(
        ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS,
        DEFAULT_CLEANUP_BUDGET_SECONDS,
        min_value=1.0 if explicit is not None else 3.0,
        max_value=90.0,
        explicit=explicit,
        env=env,
    )


def resolve_child_terminate_grace_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve child terminate grace: enforces [0.2, 60.0]."""
    return _parse_bounded_float_env(
        ENV_CHILD_TERMINATE_GRACE_SECONDS,
        DEFAULT_CHILD_TERMINATE_GRACE_SECONDS,
        min_value=0.2,
        max_value=60.0,
        explicit=explicit,
        env=env,
    )


def resolve_subprocess_terminate_grace_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve subprocess terminate grace: env enforces [0.2, 60.0]; explicit allows [0.05, 60.0]."""
    return _parse_bounded_float_env(
        ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS,
        DEFAULT_SUBPROCESS_TERMINATE_GRACE_SECONDS,
        min_value=0.05 if explicit is not None else 0.2,
        max_value=60.0,
        explicit=explicit,
        env=env,
    )


def resolve_signal_guard_sigkill_wait_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve post-SIGKILL wait timeout: env enforces [0.5, 30.0]; explicit allows [0.1, 30.0]."""
    return _parse_bounded_float_env(
        ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
        DEFAULT_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
        min_value=0.1 if explicit is not None else 0.5,
        max_value=30.0,
        explicit=explicit,
        env=env,
    )


def resolve_signal_guard_pgid_reap_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve post-SIGKILL pgid reap timeout: env enforces [0.1, 30.0]; explicit allows [0.05, 30.0]."""
    return _parse_bounded_float_env(
        ENV_SIGNAL_GUARD_PGID_REAP_SECONDS,
        DEFAULT_SIGNAL_GUARD_PGID_REAP_SECONDS,
        min_value=0.05 if explicit is not None else 0.1,
        max_value=30.0,
        explicit=explicit,
        env=env,
    )


def resolve_signal_guard_poll_interval_seconds(
    explicit: Optional[float] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve cancellable subprocess poll interval: enforces [0.02, 5.0]."""
    return _parse_bounded_float_env(
        ENV_SIGNAL_GUARD_POLL_INTERVAL_SECONDS,
        DEFAULT_SIGNAL_GUARD_POLL_INTERVAL_SECONDS,
        min_value=0.02,
        max_value=5.0,
        explicit=explicit,
        env=env,
    )


def _resolve_teardown_float_or_default(
    resolver: Callable[[Optional[float]], float],
    env_name: str,
    default: float,
    explicit: Optional[float] = None,
) -> float:
    try:
        return resolver(explicit)
    except ValueError as exc:
        print(
            f"[signal-guard] WARNING: invalid teardown param {env_name} ({exc}); "
            f"falling back to default {default}s to preserve process-group cleanup",
            file=sys.stderr,
        )
        return float(default)


class RunCancelledError(BaseException):
    """Raised when an active release-train run is cancelled by SIGTERM/SIGINT or circuit-breaker."""


class UnreapedChildProcessError(RuntimeError):
    """Fail-closed error raised when one or more child processes/groups survive SIGKILL teardown."""

    def __init__(
        self,
        pid_or_message: int | str | None = None,
        timeout_seconds: Optional[float] = None,
        message: Optional[str] = None,
        *,
        pid: Optional[int] = None,
    ) -> None:
        if isinstance(pid_or_message, str):
            resolved_pid: Optional[int] = pid
            resolved_timeout: Optional[float] = timeout_seconds
            resolved_msg: str = pid_or_message
        else:
            resolved_pid = pid if pid is not None else pid_or_message
            resolved_timeout = timeout_seconds
            if message is not None:
                resolved_msg = message
            elif resolved_pid is not None and resolved_timeout is not None:
                resolved_msg = (
                    f"child process pid={resolved_pid} did not exit within {resolved_timeout:.2f}s "
                    "after SIGKILL; refusing to drop active tracking or continue"
                )
            else:
                resolved_msg = "child process group remained alive after SIGKILL teardown"
        self.pid: Optional[int] = resolved_pid
        self.timeout_seconds: Optional[float] = resolved_timeout
        super().__init__(resolved_msg)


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
    grace_seconds: Optional[float] = None,
    sigkill_wait_seconds: Optional[float] = None,
    pgid_reap_seconds: Optional[float] = None,
) -> None:
    """Terminate a child process and its entire process group (SIGTERM -> grace -> SIGKILL)."""
    target_pgid = pgid if pgid is not None else proc.pid
    eff_grace = _resolve_teardown_float_or_default(
        resolve_subprocess_terminate_grace_seconds,
        ENV_SUBPROCESS_TERMINATE_GRACE_SECONDS,
        DEFAULT_SUBPROCESS_TERMINATE_GRACE_SECONDS,
        grace_seconds,
    )
    sigkill_wait = _resolve_teardown_float_or_default(
        resolve_signal_guard_sigkill_wait_seconds,
        ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
        DEFAULT_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
        sigkill_wait_seconds,
    )
    pgid_reap = _resolve_teardown_float_or_default(
        resolve_signal_guard_pgid_reap_seconds,
        ENV_SIGNAL_GUARD_PGID_REAP_SECONDS,
        DEFAULT_SIGNAL_GUARD_PGID_REAP_SECONDS,
        pgid_reap_seconds,
    )
    if _IS_POSIX and target_pgid > 0:
        _kill_pgid_best_effort(target_pgid, signal.SIGTERM)
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.monotonic() + eff_grace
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
        proc.wait(timeout=sigkill_wait)
    except subprocess.TimeoutExpired:
        pass
    if _IS_POSIX and target_pgid > 0:
        kill_deadline = time.monotonic() + pgid_reap
        while time.monotonic() < kill_deadline and _pgid_is_alive(target_pgid):
            _kill_pgid_best_effort(target_pgid, signal.SIGKILL)
            rem_sleep = kill_deadline - time.monotonic()
            if rem_sleep <= 0:
                break
            time.sleep(min(0.02, rem_sleep))

    leader_reaped = proc.poll() is not None
    pg_alive = target_pgid is not None and target_pgid > 0 and _pgid_is_alive(target_pgid)
    if not leader_reaped or pg_alive:
        msg = (
            f"[signal-guard] ERROR: child process group pid={proc.pid}(pgid={target_pgid}, "
            f"leader_reaped={leader_reaped}, pgid_alive={pg_alive}) remained alive after "
            f"SIGKILL teardown (sigkill_wait={sigkill_wait:.2f}s, pgid_reap={pgid_reap:.2f}s)"
        )
        print(msg, file=sys.stderr)
        raise UnreapedChildProcessError(
            msg,
            pid=proc.pid,
            timeout_seconds=sigkill_wait + pgid_reap,
        )


class ChildProcessRegistry:
    """Thread-safe registry of in-flight child subprocesses and their process groups."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active: Dict[int, Tuple[subprocess.Popen[Any], int]] = {}
        self._terminating_depth = 0

    @property
    def _terminating(self) -> bool:
        return self._terminating_depth > 0

    def register(self, proc: subprocess.Popen[Any], *, pgid: Optional[int] = None) -> None:
        if proc.pid <= 0:
            return
        resolved_pgid = pgid if pgid is not None else proc.pid
        with self._lock:
            if self._terminating_depth > 0:
                raise RunCancelledError(
                    f"cannot register child pid={proc.pid} (pgid={resolved_pgid}): "
                    "registry teardown in progress"
                )
            self._active[proc.pid] = (proc, resolved_pgid)

    def unregister(self, proc: subprocess.Popen[Any]) -> None:
        with self._lock:
            self._active.pop(proc.pid, None)

    def active_pids(self) -> Set[int]:
        with self._lock:
            return set(self._active.keys())

    def terminate_all(
        self,
        *,
        grace_seconds: Optional[float] = None,
        sigkill_wait_seconds: Optional[float] = None,
        pgid_reap_seconds: Optional[float] = None,
    ) -> int:
        """Send SIGTERM to all registered process groups, wait up to grace, then SIGKILL under one shared deadline."""
        eff_grace = _resolve_teardown_float_or_default(
            resolve_child_terminate_grace_seconds,
            ENV_CHILD_TERMINATE_GRACE_SECONDS,
            DEFAULT_CHILD_TERMINATE_GRACE_SECONDS,
            grace_seconds,
        )
        eff_sigkill_wait = _resolve_teardown_float_or_default(
            resolve_signal_guard_sigkill_wait_seconds,
            ENV_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
            DEFAULT_SIGNAL_GUARD_SIGKILL_WAIT_SECONDS,
            sigkill_wait_seconds,
        )
        eff_pgid_reap = _resolve_teardown_float_or_default(
            resolve_signal_guard_pgid_reap_seconds,
            ENV_SIGNAL_GUARD_PGID_REAP_SECONDS,
            DEFAULT_SIGNAL_GUARD_PGID_REAP_SECONDS,
            pgid_reap_seconds,
        )
        with self._lock:
            self._terminating_depth += 1
            snapshot = list(self._active.values())
        try:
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

            grace_deadline = time.monotonic() + eff_grace
            while True:
                still_alive = False
                for proc, pgid in snapshot:
                    leader_done = proc.poll() is not None
                    pg_alive = _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid)
                    if not leader_done or pg_alive:
                        still_alive = True
                        break
                if not still_alive:
                    break
                remaining = grace_deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.05, remaining))

            for proc, pgid in snapshot:
                if _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid):
                    _kill_pgid_best_effort(pgid, signal.SIGKILL)
                if proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass

            kill_budget = eff_sigkill_wait + eff_pgid_reap
            kill_deadline = time.monotonic() + kill_budget
            while True:
                pending = [
                    (proc, pgid)
                    for proc, pgid in snapshot
                    if proc.poll() is None or (_IS_POSIX and pgid > 0 and _pgid_is_alive(pgid))
                ]
                if not pending:
                    break
                remaining = kill_deadline - time.monotonic()
                if remaining <= 0:
                    break
                waited = False
                for proc, pgid in pending:
                    rem_now = kill_deadline - time.monotonic()
                    if rem_now <= 0:
                        break
                    if _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid):
                        _kill_pgid_best_effort(pgid, signal.SIGKILL)
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=min(0.02, rem_now))
                        except subprocess.TimeoutExpired:
                            waited = True
                if not waited:
                    rem_sleep = kill_deadline - time.monotonic()
                    if rem_sleep <= 0:
                        break
                    time.sleep(min(0.02, rem_sleep))

            reaped = []
            survivors = []
            for proc, pgid in snapshot:
                leader_reaped = proc.poll() is not None
                pg_alive = _IS_POSIX and pgid > 0 and _pgid_is_alive(pgid)
                if leader_reaped and not pg_alive:
                    reaped.append((proc, pgid))
                else:
                    survivors.append(
                        f"pid={proc.pid}(pgid={pgid},leader_reaped={leader_reaped},pgid_alive={pg_alive})"
                    )

            with self._lock:
                for proc, pgid in reaped:
                    if self._active.get(proc.pid) == (proc, pgid):
                        self._active.pop(proc.pid, None)

            if survivors:
                msg = (
                    f"[signal-guard] ERROR: {len(survivors)}/{len(snapshot)} registered child process group(s) "
                    f"remained alive after shared SIGKILL deadline ({kill_budget:.2f}s): "
                    + ", ".join(survivors)
                )
                print(msg, file=sys.stderr)
                raise UnreapedChildProcessError(msg, timeout_seconds=kill_budget)

            return len(reaped)
        finally:
            with self._lock:
                self._terminating_depth = max(0, self._terminating_depth - 1)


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
        cleanup_budget_seconds: Optional[float] = None,
        child_terminate_grace_seconds: Optional[float] = None,
        install_handlers: bool = True,
    ) -> None:
        self.cleanup_budget_seconds = resolve_cleanup_budget_seconds(cleanup_budget_seconds)
        self.child_terminate_grace_seconds = resolve_child_terminate_grace_seconds(child_terminate_grace_seconds)
        self.subprocess_terminate_grace_seconds = resolve_subprocess_terminate_grace_seconds()
        self.sigkill_wait_seconds = resolve_signal_guard_sigkill_wait_seconds()
        self.pgid_reap_seconds = resolve_signal_guard_pgid_reap_seconds()
        self.poll_interval_seconds = resolve_signal_guard_poll_interval_seconds()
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
            rem_budget = self.remaining_cleanup_budget(floor_seconds=0.2)
            grace = min(self.child_terminate_grace_seconds, rem_budget)
            if self._shutdown_deadline is not None:
                post_kill_cap = max(0.15, rem_budget - grace)
                eff_sigkill_wait = min(self.sigkill_wait_seconds, max(0.1, post_kill_cap))
                eff_pgid_reap = min(
                    self.pgid_reap_seconds,
                    max(0.05, post_kill_cap - eff_sigkill_wait),
                )
            else:
                eff_sigkill_wait = self.sigkill_wait_seconds
                eff_pgid_reap = self.pgid_reap_seconds
            self.registry.terminate_all(
                grace_seconds=grace,
                sigkill_wait_seconds=eff_sigkill_wait,
                pgid_reap_seconds=eff_pgid_reap,
            )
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


def run_cancellable_subprocess(
    argv: Sequence[str],
    *,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    input_text: Optional[str] = None,
    timeout: Optional[float] = 120.0,
    guard: Optional[ShutdownSignalGuard] = None,
    cancel_event: Optional[threading.Event] = None,
    poll_interval: Optional[float] = None,
    grace_seconds: Optional[float] = None,
    allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group (process_group=0 on POSIX) with cooperative cancellation."""
    eff_poll = resolve_signal_guard_poll_interval_seconds(poll_interval)
    eff_grace_default = resolve_subprocess_terminate_grace_seconds(grace_seconds)
    eff_sigkill_wait_default = resolve_signal_guard_sigkill_wait_seconds()
    eff_pgid_reap_default = resolve_signal_guard_pgid_reap_seconds()
    if timeout is not None:
        if isinstance(timeout, bool):
            raise ValueError(f"invalid timeout={timeout!r}: must be a positive finite number")
        timeout_val = float(timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError(f"invalid timeout={timeout!r}: must be > 0 and finite")
    else:
        timeout_val = None

    active_guard = guard if guard is not None else get_active_signal_guard()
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
        "text": True,
        "cwd": cwd,
        "env": None if env is None else dict(env),
    }
    if _IS_POSIX:
        popen_kwargs["process_group"] = 0

    proc = subprocess.Popen(list(argv), **popen_kwargs)
    pgid = proc.pid
    registered = False

    deadline = (time.monotonic() + timeout_val) if timeout_val is not None else None
    first = True
    try:
        if active_guard is not None:
            active_guard.registry.register(proc, pgid=pgid)
            registered = True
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
            wait_step = eff_poll
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(list(argv), timeout_val or 0.0)
                wait_step = min(wait_step, remaining)
            try:
                out, err = proc.communicate(input=input_text if first else None, timeout=wait_step)
                return subprocess.CompletedProcess(list(argv), proc.returncode, out or "", err or "")
            except subprocess.TimeoutExpired:
                first = False
    except BaseException:
        eff_grace = eff_grace_default
        eff_sigkill_wait = eff_sigkill_wait_default
        eff_pgid_reap = eff_pgid_reap_default
        if active_guard is not None:
            rem_budget = active_guard.remaining_cleanup_budget(floor_seconds=0.1)
            eff_grace = min(eff_grace, rem_budget)
            rem_after_grace = rem_budget - eff_grace
            eff_sigkill_wait = min(
                active_guard.sigkill_wait_seconds,
                max(0.1, rem_after_grace),
            )
            eff_pgid_reap = min(
                active_guard.pgid_reap_seconds,
                max(0.05, rem_after_grace - eff_sigkill_wait),
            )
        try:
            terminate_process_group(
                proc,
                pgid=pgid,
                grace_seconds=eff_grace,
                sigkill_wait_seconds=eff_sigkill_wait,
                pgid_reap_seconds=eff_pgid_reap,
            )
        except subprocess.TimeoutExpired:
            pass
        finally:
            for stream in (proc.stdin, proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        raise
    finally:
        if active_guard is not None and registered:
            leader_reaped = proc.poll() is not None
            pg_alive = pgid is not None and pgid > 0 and _pgid_is_alive(pgid)
            if leader_reaped and not pg_alive:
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
