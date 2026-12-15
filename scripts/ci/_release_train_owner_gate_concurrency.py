"""Concurrency primitives and serialized GitHub write helpers for release_train_pr_owner_gate."""
from __future__ import annotations

import functools
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Sequence

sys.modules.setdefault("_release_train_owner_gate_concurrency", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_owner_gate_concurrency", sys.modules[__name__])

DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS = 10.0
DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES = 2
DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS = 1.0

_GH_WRITE_429_RE = re.compile(
    r"(?:\bhttp\s*(?:error\s*)?429\b|\bstatus(?:_code)?\s*[:=]?\s*429\b|\b429\s+too\s+many\s+requests\b)",
    re.IGNORECASE,
)
_GH_WRITE_RATE_LIMIT_MARKER_RE = re.compile(
    r"(?:secondary\s+rate\s+limit|api\s+rate\s+limit\s+exceeded|\brate\s+limit\s+exceeded\b"
    r"|abuse\s+detection|\bretry-after\b|x-ratelimit-remaining\s*:\s*0\b)",
    re.IGNORECASE,
)
_GITHUB_WRITE_LOCK = threading.RLock()


class PreDispatchBudgetExhaustedError(TimeoutError):
    """Pre-dispatch cycle budget exhaustion; releases attempt without consuming transient retry quota."""
    transient = True
    consume_transient_quota = False


class SharedAbortController:
    """Coordinates abort_event and a single shared absolute SIGTERM->SIGKILL deadline across concurrent workers."""

    def __init__(
        self,
        *,
        grace_seconds: float = DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.event = threading.Event()
        self._grace = max(0.05, float(grace_seconds))
        self._clock = clock_fn
        self._lock = threading.Lock()
        self._shutdown_deadline: float | None = None

    def trigger(self) -> None:
        with self._lock:
            if self._shutdown_deadline is None:
                self._shutdown_deadline = self._clock() + self._grace
            self.event.set()

    def is_set(self) -> bool:
        return self.event.is_set()

    def shutdown_deadline(self) -> float | None:
        with self._lock:
            return self._shutdown_deadline


class _SubmitStaggerGate:
    """Thread-safe stagger gate: reserves next_submit_at in short lock, waits outside lock on abort_event."""

    def __init__(
        self,
        interval_seconds: float,
        *,
        clock_fn: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._interval = max(0.0, float(interval_seconds))
        self._clock = clock_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._next_allowed: float | None = None

    def wait_turn(
        self,
        *,
        stop_requested_fn: Callable[[], bool] | None = None,
        deadline_monotonic: float | None = None,
        abort_event: threading.Event | None = None,
    ) -> None:
        if self._interval <= 0.0:
            return
        with self._lock:
            now = self._clock()
            target = now if (self._next_allowed is None or now >= self._next_allowed) else self._next_allowed
            self._next_allowed = target + self._interval
        while True:
            if (abort_event is not None and abort_event.is_set()) or (
                stop_requested_fn is not None and stop_requested_fn()
            ):
                raise InterruptedError("stop requested during submit stagger wait")
            now = self._clock()
            if deadline_monotonic is not None and now >= deadline_monotonic:
                raise PreDispatchBudgetExhaustedError("cycle deadline reached during submit stagger wait")
            remaining = target - now
            if remaining <= 0.0:
                return
            if deadline_monotonic is not None and target >= deadline_monotonic:
                raise PreDispatchBudgetExhaustedError("cycle deadline would be exceeded by submit stagger wait")
            wait_slice = min(remaining, 0.1)
            if abort_event is not None:
                if abort_event.wait(timeout=wait_slice):
                    raise InterruptedError("stop requested during submit stagger wait")
            else:
                self._sleep(wait_slice)


def is_github_write_rate_limit_error(stderr: str, stdout: str = "") -> bool:
    """Return True ONLY for HTTP 429 or rate-limit 403 (never auth/permission 403)."""
    combined = f"{stderr or ''}\n{stdout or ''}"
    if _GH_WRITE_429_RE.search(combined):
        return True
    return _GH_WRITE_RATE_LIMIT_MARKER_RE.search(combined) is not None


def run_github_write_with_retry(
    cmd: Sequence[str],
    *,
    timeout: int = 30,
    max_retries: int = DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES,
    base_delay_seconds: float = DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    abort_event: threading.Event | None = None,
) -> subprocess.CompletedProcess[str]:
    """Serialize GitHub writes under lock; sleep OUTSIDE lock with bounded retry on rate-limit 403/429 only."""
    retries = max(0, int(max_retries))
    runner = subprocess.run if run_fn is None else run_fn
    attempt = 0
    while True:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested before GitHub write")
        with _GITHUB_WRITE_LOCK:
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("stop requested while waiting for GitHub write lock")
            proc = runner(list(cmd), capture_output=True, text=True, timeout=timeout, check=False)
        if proc.returncode == 0 or attempt >= retries:
            return proc
        if not is_github_write_rate_limit_error(proc.stderr or "", proc.stdout or ""):
            return proc
        attempt += 1
        delay = max(0.0, float(base_delay_seconds)) * attempt
        if delay > 0.0:
            if abort_event is not None:
                if abort_event.wait(timeout=delay):
                    raise InterruptedError("stop requested during GitHub write rate-limit backoff")
            else:
                sleep_fn(delay)


def _wrap_serialized_write(
    fn: Callable[..., Any], *, abort_event: threading.Event | None = None,
) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        if abort_event is not None and abort_event.is_set():
            raise InterruptedError("stop requested before serialized GitHub write")
        with _GITHUB_WRITE_LOCK:
            if abort_event is not None and abort_event.is_set():
                raise InterruptedError("stop requested while waiting for GitHub write lock")
            return fn(*args, **kwargs)
    return _wrapped


def _prepare_github_write_fn(
    fn: Callable[..., Any],
    *,
    abort_event: threading.Event | None,
    serialize_custom: bool,
    built_in_fns: Sequence[Callable[..., Any]] = (),
) -> Callable[..., Any]:
    """Pass abort_event to built-in write helpers WITHOUT outer lock re-entry; serialize custom callbacks only."""
    if fn in built_in_fns or getattr(fn, "_uses_internal_github_write_lock", False) is True:
        @functools.wraps(fn)
        def _with_abort(*args: Any, **kwargs: Any) -> Any:
            kwargs.setdefault("abort_event", abort_event)
            return fn(*args, **kwargs)
        return _with_abort
    return _wrap_serialized_write(fn, abort_event=abort_event) if serialize_custom else fn
