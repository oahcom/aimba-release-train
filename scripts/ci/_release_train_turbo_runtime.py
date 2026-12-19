"""Private stdlib-only runtime helpers for release_train_turbo bounded envs, self-pipe, and subprocess execution."""
from __future__ import annotations

import codecs
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("_release_train_turbo_runtime", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_turbo_runtime", sys.modules[__name__])

try:
    from scripts.ci.release_train_signal_guard import (
        RunCancelledError,
        current_invocation_id,
        resolve_scripts_sha as _signal_resolve_scripts_sha,
        signal_process_graceful,
    )
except ImportError:  # pragma: no cover
    from release_train_signal_guard import (  # type: ignore[no-redef]
        RunCancelledError,
        current_invocation_id,
        resolve_scripts_sha as _signal_resolve_scripts_sha,
        signal_process_graceful,
    )

DEFAULT_TURBO_STOP_GRACE_SECONDS = 30.0
TURBO_STOP_GRACE_SECONDS_ENV = "AIMBA_TURBO_STOP_GRACE_SECONDS"
DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS = 7200.0
TURBO_CYCLE_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_CYCLE_TIMEOUT_SECONDS"
DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES = 1048576
TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV = "AIMBA_TURBO_MAX_CAPTURED_STDOUT_BYTES"
DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS = 10.0
TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_BG_JOIN_TIMEOUT_SECONDS"
DEFAULT_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS = 5.0
TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS"
DEFAULT_TURBO_POLL_INTERVAL_SECONDS = 0.1
TURBO_POLL_INTERVAL_SECONDS_ENV = "AIMBA_TURBO_POLL_INTERVAL_SECONDS"
DEFAULT_TURBO_SUBPROCESS_GRACE_SECONDS = 1.0
TURBO_SUBPROCESS_GRACE_SECONDS_ENV = "AIMBA_TURBO_SUBPROCESS_GRACE_SECONDS"
DEFAULT_TURBO_POST_EXIT_PIPE_DRAIN_SECONDS = 1.0
TURBO_POST_EXIT_PIPE_DRAIN_SECONDS_ENV = "AIMBA_TURBO_POST_EXIT_PIPE_DRAIN_SECONDS"
DEFAULT_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS = 3600
TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV = "AIMBA_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS"
DEFAULT_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS = 180
TURBO_DIGEST_WAIT_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS"
DEFAULT_TURBO_DIGEST_POLL_INTERVAL_SECONDS = 5.0
TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV = "AIMBA_TURBO_DIGEST_POLL_INTERVAL_SECONDS"
DEFAULT_TURBO_HEALTH_PROBE_TIMEOUT_SECONDS = 3.0
TURBO_HEALTH_PROBE_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_HEALTH_PROBE_TIMEOUT_SECONDS"
DEFAULT_TURBO_GIT_CMD_TIMEOUT_SECONDS = 15.0
TURBO_GIT_CMD_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_GIT_CMD_TIMEOUT_SECONDS"
DEFAULT_TURBO_GIT_CLONE_TIMEOUT_SECONDS = 300.0
TURBO_GIT_CLONE_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_GIT_CLONE_TIMEOUT_SECONDS"
DEFAULT_TURBO_IDLE_POLL_SECONDS = 30.0
TURBO_IDLE_POLL_SECONDS_ENV = "AIMBA_TURBO_IDLE_POLL_SECONDS"
DEFAULT_TURBO_TRANSIENT_BASE_SECONDS = 60.0
TURBO_TRANSIENT_BASE_SECONDS_ENV = "AIMBA_TURBO_TRANSIENT_BASE_SECONDS"
DEFAULT_TURBO_TRANSIENT_MAX_SECONDS = 600.0
TURBO_TRANSIENT_MAX_SECONDS_ENV = "AIMBA_TURBO_TRANSIENT_MAX_SECONDS"
DEFAULT_TURBO_PERMANENT_POLL_SECONDS = 60.0
TURBO_PERMANENT_POLL_SECONDS_ENV = "AIMBA_TURBO_PERMANENT_POLL_SECONDS"
DEFAULT_TURBO_GH_QUERY_TIMEOUT_SECONDS = 20.0
TURBO_GH_QUERY_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS"
DEFAULT_TURBO_RATE_LIMIT_MIN_SECONDS = 30.0
TURBO_RATE_LIMIT_MIN_SECONDS_ENV = "AIMBA_TURBO_RATE_LIMIT_MIN_SECONDS"
DEFAULT_TURBO_RATE_LIMIT_MAX_SECONDS = 3600.0
TURBO_RATE_LIMIT_MAX_SECONDS_ENV = "AIMBA_TURBO_RATE_LIMIT_MAX_SECONDS"
MAX_TURBO_CYCLES_UPPER_BOUND = 100000
MAX_COMMITS_PER_BATCH_ENV = "AIMBA_MAX_COMMITS_PER_BATCH"
MAX_COMMITS_PER_BATCH_UPPER_BOUND = 500


class UnreapedChildProcessError(RuntimeError):
    """Fail-closed error raised when a child process is not reaped after SIGKILL."""

    def __init__(self, pid: int, timeout_seconds: float, message: Optional[str] = None) -> None:
        self.pid = pid
        self.timeout_seconds = timeout_seconds
        super().__init__(
            message
            or (
                f"child process pid={pid} did not exit within {timeout_seconds:.2f}s "
                "after SIGKILL; refusing to drop active tracking or continue"
            )
        )


def parse_bounded_float_env(
    env_name: str,
    default: float,
    *,
    min_value: float = 0.0,
    max_value: float,
    strict_min: bool = True,
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve a finite bounded float from explicit value or env (fail-closed)."""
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


def parse_bounded_int_env(
    env_name: str,
    default: int,
    *,
    min_value: int = 1,
    max_value: int,
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve a bounded integer from explicit value or env (fail-closed)."""
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be an integer")
        val = explicit
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = int(default)
        else:
            try:
                val = int(raw, 10)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be an integer") from exc
    if val < min_value or val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be in [{min_value}, {max_value}]")
    return val


def resolve_stop_grace_seconds(explicit: Optional[float] = None) -> float:
    """Resolve turbo stop grace seconds: env enforces [5.0, 120.0]; explicit allows >= 0.0 for unit tests."""
    if explicit is not None:
        return parse_bounded_float_env(
            TURBO_STOP_GRACE_SECONDS_ENV,
            DEFAULT_TURBO_STOP_GRACE_SECONDS,
            min_value=0.0,
            max_value=120.0,
            strict_min=False,
            explicit=explicit,
        )
    return parse_bounded_float_env(
        TURBO_STOP_GRACE_SECONDS_ENV,
        DEFAULT_TURBO_STOP_GRACE_SECONDS,
        min_value=5.0,
        max_value=120.0,
        strict_min=False,
    )


def resolve_cycle_timeout_seconds(explicit: Optional[float] = None) -> float:
    """Resolve total cycle timeout: env enforces [60, 14400]; explicit allows > 0 for unit tests."""
    if explicit is not None:
        return parse_bounded_float_env(
            TURBO_CYCLE_TIMEOUT_SECONDS_ENV,
            DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS,
            min_value=0.0,
            max_value=14400.0,
            strict_min=True,
            explicit=explicit,
        )
    return parse_bounded_float_env(
        TURBO_CYCLE_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS,
        min_value=60.0,
        max_value=14400.0,
        strict_min=False,
    )


def resolve_max_captured_stdout_bytes(explicit: Optional[int] = None) -> int:
    """Resolve bounded stdout tail capture limit: env enforces [65536, 16777216]; explicit allows >= 1024 for tests."""
    if explicit is not None:
        return parse_bounded_int_env(
            TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV,
            DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES,
            min_value=1024,
            max_value=16777216,
            explicit=explicit,
        )
    return parse_bounded_int_env(
        TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV,
        DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES,
        min_value=65536,
        max_value=16777216,
    )


def resolve_bg_join_timeout_seconds(explicit: Optional[float] = None) -> float:
    """Resolve background thread join timeout: env enforces [1.0, 60.0]; explicit allows > 0 for unit tests."""
    if explicit is not None:
        return parse_bounded_float_env(
            TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV,
            DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS,
            min_value=0.0,
            max_value=60.0,
            strict_min=True,
            explicit=explicit,
        )
    return parse_bounded_float_env(
        TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS,
        min_value=1.0,
        max_value=60.0,
        strict_min=False,
    )


def resolve_sigkill_reap_timeout_seconds(explicit: Optional[float] = None) -> float:
    """Resolve post-SIGKILL reap wait timeout: enforces [1.0, 30.0]."""
    return parse_bounded_float_env(
        TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS,
        min_value=1.0,
        max_value=30.0,
        strict_min=False,
        explicit=explicit,
    )


def resolve_poll_interval_seconds(explicit: Optional[float] = None) -> float:
    """Resolve selector/wait poll interval: env enforces [0.01, 5.0]; explicit allows (0.0, 5.0]."""
    return parse_bounded_float_env(
        TURBO_POLL_INTERVAL_SECONDS_ENV,
        DEFAULT_TURBO_POLL_INTERVAL_SECONDS,
        min_value=0.0 if explicit is not None else 0.01,
        max_value=5.0,
        strict_min=(explicit is not None),
        explicit=explicit,
    )


def resolve_subprocess_grace_seconds(explicit: Optional[float] = None) -> float:
    """Resolve interruptible subprocess SIGTERM grace: env enforces [0.05, 120.0]; explicit allows (0.0, 120.0]."""
    return parse_bounded_float_env(
        TURBO_SUBPROCESS_GRACE_SECONDS_ENV,
        DEFAULT_TURBO_SUBPROCESS_GRACE_SECONDS,
        min_value=0.0 if explicit is not None else 0.05,
        max_value=120.0,
        strict_min=(explicit is not None),
        explicit=explicit,
    )


def resolve_post_exit_pipe_drain_seconds(explicit: Optional[float] = None) -> float:
    """Bound how long stdout may remain open after the cycle leader exits."""
    return parse_bounded_float_env(
        TURBO_POST_EXIT_PIPE_DRAIN_SECONDS_ENV,
        DEFAULT_TURBO_POST_EXIT_PIPE_DRAIN_SECONDS,
        min_value=0.0 if explicit is not None else 0.1,
        max_value=30.0,
        strict_min=True,
        explicit=explicit,
    )


def resolve_baseline_digest_max_age_seconds(
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve baseline digest max age: env enforces [60, 86400]; explicit allows [1, 86400]."""
    return parse_bounded_int_env(
        TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV,
        DEFAULT_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS,
        min_value=1 if explicit is not None else 60,
        max_value=86400,
        explicit=explicit,
        env=env,
    )


def resolve_digest_wait_timeout_seconds(
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve digest wait timeout: env enforces [1, 3600]; explicit allows [0, 3600]."""
    return parse_bounded_int_env(
        TURBO_DIGEST_WAIT_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS,
        min_value=0 if explicit is not None else 1,
        max_value=3600,
        explicit=explicit,
        env=env,
    )


def resolve_digest_poll_interval_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve digest wait poll interval: env enforces [0.05, 300.0]; explicit allows (0.0, 300.0]."""
    return parse_bounded_float_env(
        TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV,
        DEFAULT_TURBO_DIGEST_POLL_INTERVAL_SECONDS,
        min_value=0.0 if explicit is not None else 0.05,
        max_value=300.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_health_probe_timeout_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve HTTP health probe timeout: env enforces [0.5, 60.0]; explicit allows (0.0, 60.0]."""
    return parse_bounded_float_env(
        TURBO_HEALTH_PROBE_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_HEALTH_PROBE_TIMEOUT_SECONDS,
        min_value=0.0 if explicit is not None else 0.5,
        max_value=60.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_git_cmd_timeout_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve short git metadata command timeout: env enforces [1.0, 300.0]; explicit allows (0.0, 300.0]."""
    return parse_bounded_float_env(
        TURBO_GIT_CMD_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_GIT_CMD_TIMEOUT_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=300.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_git_clone_timeout_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve git clone timeout: env enforces [10.0, 3600.0]; explicit allows (0.0, 3600.0]."""
    return parse_bounded_float_env(
        TURBO_GIT_CLONE_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_GIT_CLONE_TIMEOUT_SECONDS,
        min_value=0.0 if explicit is not None else 10.0,
        max_value=3600.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_idle_poll_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve idle poll interval: env enforces [1.0, 3600.0]; explicit allows (0.0, 3600.0]."""
    return parse_bounded_float_env(
        TURBO_IDLE_POLL_SECONDS_ENV,
        DEFAULT_TURBO_IDLE_POLL_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=3600.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_transient_base_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve transient base backoff: env enforces [1.0, 3600.0]; explicit allows (0.0, 3600.0]."""
    return parse_bounded_float_env(
        TURBO_TRANSIENT_BASE_SECONDS_ENV,
        DEFAULT_TURBO_TRANSIENT_BASE_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=3600.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_transient_max_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve transient max backoff: env enforces [1.0, 86400.0]; explicit allows (0.0, 86400.0]."""
    return parse_bounded_float_env(
        TURBO_TRANSIENT_MAX_SECONDS_ENV,
        DEFAULT_TURBO_TRANSIENT_MAX_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=86400.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_permanent_poll_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve permanent blocker poll interval: env enforces [1.0, 3600.0]; explicit allows (0.0, 3600.0]."""
    return parse_bounded_float_env(
        TURBO_PERMANENT_POLL_SECONDS_ENV,
        DEFAULT_TURBO_PERMANENT_POLL_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=3600.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_gh_query_timeout_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve gh query timeout: env enforces [0.1, 300.0]; explicit allows (0.0, 300.0]."""
    return parse_bounded_float_env(
        TURBO_GH_QUERY_TIMEOUT_SECONDS_ENV,
        DEFAULT_TURBO_GH_QUERY_TIMEOUT_SECONDS,
        min_value=0.0 if explicit is not None else 0.1,
        max_value=300.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_rate_limit_min_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve rate-limit lower clamp: env enforces [1.0, 3600.0]; explicit allows (0.0, 3600.0]."""
    return parse_bounded_float_env(
        TURBO_RATE_LIMIT_MIN_SECONDS_ENV,
        DEFAULT_TURBO_RATE_LIMIT_MIN_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=3600.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_rate_limit_max_seconds(
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve rate-limit upper clamp: env enforces [1.0, 86400.0]; explicit allows (0.0, 86400.0]."""
    return parse_bounded_float_env(
        TURBO_RATE_LIMIT_MAX_SECONDS_ENV,
        DEFAULT_TURBO_RATE_LIMIT_MAX_SECONDS,
        min_value=0.0 if explicit is not None else 1.0,
        max_value=86400.0,
        strict_min=(explicit is not None),
        explicit=explicit,
        env=env,
    )


def resolve_max_cycles(
    max_cycles: Optional[int] = None,
    *,
    max_value: int = MAX_TURBO_CYCLES_UPPER_BOUND,
) -> Optional[int]:
    """Validate optional --max-cycles bound: None (unlimited) or integer in [1, max_value]."""
    if max_cycles is None:
        return None
    if isinstance(max_cycles, bool) or not isinstance(max_cycles, int) or max_cycles < 1 or max_cycles > max_value:
        raise ValueError(f"invalid max_cycles={max_cycles!r}: must be an integer in [1, {max_value}]")
    return max_cycles


def resolve_max_commits_per_batch(
    max_commits: Optional[int] = None,
    *,
    env_value: Optional[str] = None,
    max_value: int = MAX_COMMITS_PER_BATCH_UPPER_BOUND,
) -> int:
    """Resolve bounded non-negative batch commit limit (0 = unlimited; upper bound max_value)."""
    if max_commits is not None:
        if isinstance(max_commits, bool) or not isinstance(max_commits, int) or max_commits < 0:
            raise ValueError(f"max_commits must be a non-negative integer, got {max_commits!r}")
        if max_commits > max_value:
            raise ValueError(f"max_commits must be <= {max_value}, got {max_commits!r}")
        return max_commits
    raw = os.environ.get(MAX_COMMITS_PER_BATCH_ENV, "") if env_value is None else env_value
    text = str(raw).strip()
    if not text:
        return 0
    if not re.fullmatch(r"[0-9]+", text):
        raise ValueError(f"{MAX_COMMITS_PER_BATCH_ENV} must be a non-negative integer, got {raw!r}")
    val = int(text)
    if val > max_value:
        raise ValueError(f"{MAX_COMMITS_PER_BATCH_ENV} must be <= {max_value}, got {val}")
    return val


def drain_wakeup_pipe(rfd: int) -> None:
    """Drain all pending wakeup bytes from a non-blocking self-pipe read end."""
    while True:
        try:
            chunk = os.read(rfd, 1024)
        except InterruptedError:
            continue
        except (BlockingIOError, OSError):
            break
        if not chunk:
            break


def signal_process_group(proc: Optional[subprocess.Popen[Any]], signum: int) -> None:
    """Best-effort propagate a signal to an active child process group (valid until reaped)."""
    if proc is not None and proc.pid > 0:
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _process_group_has_active_members(pgid: int) -> Optional[bool]:
    """Return whether /proc shows a non-zombie member; None means inspection was inconclusive."""
    try:
        with os.scandir("/proc") as iterator:
            entries = list(iterator)
    except OSError:
        return None
    uncertain = False
    for entry in entries:
        if not entry.name.isdecimal():
            continue
        try:
            raw = Path(entry.path, "stat").read_text(encoding="ascii")
        except FileNotFoundError:
            continue
        except OSError:
            uncertain = True
            continue
        close = raw.rfind(")")
        if close < 0:
            uncertain = True
            continue
        fields = raw[close + 1 :].split()
        if len(fields) < 3:
            uncertain = True
            continue
        try:
            state = fields[0]
            member_pgid = int(fields[2])
        except (TypeError, ValueError):
            uncertain = True
            continue
        if member_pgid == pgid and state not in {"Z", "X"}:
            return True
    return None if uncertain else False


def _terminate_remaining_process_group(pgid: int, *, grace_seconds: float) -> None:
    """Ensure no descendant remains alive in pgid (SIGTERM -> bounded wait -> SIGKILL)."""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        active = _process_group_has_active_members(pgid)
        if active is False:
            return
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except (PermissionError, OSError):
            # Inconclusive visibility is not proof that the group is empty.
            pass
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def run_cycle_streaming(
    full_cmd: Sequence[str],
    *,
    set_active_proc: Callable[[Optional[subprocess.Popen[Any]]], None],
    is_stop_requested: Callable[[], bool],
    stop_grace_seconds: Optional[float] = None,
    poll_interval_seconds: Optional[float] = None,
    wakeup_rfd: Optional[int] = None,
    get_stop_signum: Optional[Callable[[], int]] = None,
    cycle_timeout_seconds: Optional[float] = None,
    max_captured_stdout_bytes: Optional[int] = None,
    sigkill_reap_timeout_seconds: Optional[float] = None,
    post_exit_pipe_drain_seconds: Optional[float] = None,
) -> tuple[int, str, str]:
    """Run a single cycle in its own session, inheriting stderr and tee-streaming stdout."""
    eff_grace = resolve_stop_grace_seconds(stop_grace_seconds)
    eff_poll_interval = resolve_poll_interval_seconds(poll_interval_seconds)
    eff_cycle_timeout = resolve_cycle_timeout_seconds(cycle_timeout_seconds)
    eff_max_stdout_bytes = resolve_max_captured_stdout_bytes(max_captured_stdout_bytes)
    eff_reap_timeout = resolve_sigkill_reap_timeout_seconds(sigkill_reap_timeout_seconds)
    eff_post_exit_pipe_drain = resolve_post_exit_pipe_drain_seconds(post_exit_pipe_drain_seconds)
    cycle_deadline = time.monotonic() + eff_cycle_timeout
    proc = subprocess.Popen(
        list(full_cmd),
        stdout=subprocess.PIPE,
        stderr=None,
        bufsize=0,
        start_new_session=True,
    )
    pgid = proc.pid
    set_active_proc(proc)
    stop_deadline: Optional[float] = None
    timed_out = False

    def _signal_active_child(signum: int) -> None:
        if signum in (signal.SIGTERM, signal.SIGINT):
            signal_process_graceful(proc, signum)
        else:
            signal_process_group(proc, signum)

    def _maybe_trigger_stop() -> None:
        nonlocal stop_deadline, timed_out
        if stop_deadline is not None:
            return
        if is_stop_requested():
            stop_deadline = time.monotonic() + max(0.0, eff_grace)
            sig = int(get_stop_signum()) if get_stop_signum is not None else int(signal.SIGTERM)
            _signal_active_child(sig)
        elif time.monotonic() >= cycle_deadline:
            timed_out = True
            stop_deadline = time.monotonic() + max(0.0, eff_grace)
            signal_process_graceful(proc, signal.SIGTERM)

    _maybe_trigger_stop()
    reaped = False
    sigkill_reap_failed = False
    post_exit_pipe_drain_timed_out = False
    captured_chunks: deque[bytes] = deque()
    captured_bytes = 0

    def _append_bounded_stdout(raw: bytes) -> None:
        nonlocal captured_bytes
        if not raw:
            return
        if len(raw) >= eff_max_stdout_bytes:
            captured_chunks.clear()
            tail_slice = raw[-eff_max_stdout_bytes:]
            captured_chunks.append(tail_slice)
            captured_bytes = len(tail_slice)
            return
        captured_chunks.append(raw)
        captured_bytes += len(raw)
        while captured_bytes > eff_max_stdout_bytes and captured_chunks:
            excess = captured_bytes - eff_max_stdout_bytes
            head = captured_chunks[0]
            if len(head) <= excess:
                captured_chunks.popleft()
                captured_bytes -= len(head)
            else:
                captured_chunks[0] = head[excess:]
                captured_bytes -= excess
                break

    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    sel: Optional[selectors.BaseSelector] = None
    try:
        sel = selectors.DefaultSelector()
        if proc.stdout is not None:
            fd = proc.stdout.fileno()
            sel.register(fd, selectors.EVENT_READ, data="stdout")
            parent_exit_drain_deadline: Optional[float] = None
            registered_wakeup_fd: Optional[int] = None
            if wakeup_rfd is not None:
                try:
                    sel.register(wakeup_rfd, selectors.EVENT_READ, data="wakeup")
                    registered_wakeup_fd = wakeup_rfd
                except (OSError, ValueError):
                    registered_wakeup_fd = None
            while True:
                _maybe_trigger_stop()
                now = time.monotonic()
                if proc.poll() is not None and parent_exit_drain_deadline is None:
                    parent_exit_drain_deadline = now + eff_post_exit_pipe_drain
                if parent_exit_drain_deadline is not None and now >= parent_exit_drain_deadline:
                    try:
                        sel.unregister(fd)
                    except (KeyError, OSError, ValueError):
                        pass
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                    post_exit_pipe_drain_timed_out = True
                    break
                if stop_deadline is not None:
                    remaining = stop_deadline - now
                    if remaining <= 0:
                        break
                    wait_t = min(eff_poll_interval, remaining)
                else:
                    wait_t = min(eff_poll_interval, max(0.0, cycle_deadline - now))
                if parent_exit_drain_deadline is not None:
                    wait_t = min(wait_t, max(0.0, parent_exit_drain_deadline - now))
                try:
                    events = sel.select(timeout=wait_t)
                except InterruptedError:
                    continue
                if not events:
                    continue
                eof_reached = False
                for key, _mask in events:
                    if key.data == "wakeup":
                        if registered_wakeup_fd is not None:
                            drain_wakeup_pipe(registered_wakeup_fd)
                        _maybe_trigger_stop()
                    elif key.data == "stdout":
                        try:
                            chunk = os.read(fd, 4096)
                        except InterruptedError:
                            continue
                        if not chunk:
                            tail = decoder.decode(b"", final=True)
                            if tail:
                                sys.stdout.write(tail)
                                sys.stdout.flush()
                            eof_reached = True
                            break
                        _append_bounded_stdout(chunk)
                        text = decoder.decode(chunk)
                        if text:
                            sys.stdout.write(text)
                            sys.stdout.flush()
                if eof_reached:
                    break
        while True:
            _maybe_trigger_stop()
            now = time.monotonic()
            if stop_deadline is not None:
                remaining = stop_deadline - now
                if remaining <= 0:
                    signal_process_group(proc, signal.SIGKILL)
                    try:
                        returncode = proc.wait(timeout=eff_reap_timeout)
                    except subprocess.TimeoutExpired as exc:
                        sigkill_reap_failed = True
                        raise UnreapedChildProcessError(proc.pid, eff_reap_timeout) from exc
                    reaped = True
                    break
                wait_t = min(eff_poll_interval, remaining)
            else:
                wait_t = min(eff_poll_interval, max(0.0, cycle_deadline - now))
            try:
                returncode = proc.wait(timeout=wait_t)
                reaped = True
                break
            except subprocess.TimeoutExpired:
                continue
        set_active_proc(None)
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc.stdout is not None:
            proc.stdout.close()
        reap_error: Optional[UnreapedChildProcessError] = None
        if not reaped and not sigkill_reap_failed:
            signal_process_graceful(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=max(0.0, eff_grace))
                reaped = True
            except subprocess.TimeoutExpired:
                signal_process_group(proc, signal.SIGKILL)
                try:
                    proc.wait(timeout=eff_reap_timeout)
                    reaped = True
                except subprocess.TimeoutExpired as exc:
                    sigkill_reap_failed = True
                    reap_error = UnreapedChildProcessError(proc.pid, eff_reap_timeout)
                    reap_error.__cause__ = exc
        if reaped:
            set_active_proc(None)
        remaining_grace = (
            max(0.0, stop_deadline - time.monotonic())
            if stop_deadline is not None
            else max(0.0, eff_grace)
        )
        _terminate_remaining_process_group(
            pgid,
            grace_seconds=(
                0.0 if sigkill_reap_failed
                else min(remaining_grace, eff_post_exit_pipe_drain) if post_exit_pipe_drain_timed_out
                else remaining_grace
            ),
        )
        if reap_error is not None:
            raise reap_error
    if timed_out and returncode == 0:
        returncode = 124
    captured_text = b"".join(captured_chunks).decode("utf-8", errors="replace")
    return returncode, captured_text, ""


def run_interruptible_subprocess(
    argv: Sequence[str],
    *,
    input_text: str = "",
    timeout_seconds: Optional[float] = None,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    poll_interval: Optional[float] = None,
    grace_seconds: Optional[float] = None,
    shutdown_deadline_fn: Optional[Callable[[], Optional[float]]] = None,
    sigkill_reap_timeout_seconds: Optional[float] = None,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group, aborting promptly via SIGTERM->SIGKILL on stop_requested_fn."""
    eff_limit = resolve_cycle_timeout_seconds(timeout_seconds)
    eff_poll = resolve_poll_interval_seconds(poll_interval)
    eff_grace = resolve_subprocess_grace_seconds(grace_seconds)
    eff_reap_timeout = resolve_sigkill_reap_timeout_seconds(sigkill_reap_timeout_seconds)
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before subprocess launch")
    proc = subprocess.Popen(
        list(argv),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=None if env is None else dict(env),
        start_new_session=True,
    )
    deadline = time.monotonic() + eff_limit
    first = True
    try:
        while True:
            if stop_requested_fn is not None and stop_requested_fn():
                raise InterruptedError("stop requested during subprocess execution")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(list(argv), eff_limit)
            try:
                out, err = proc.communicate(
                    input=input_text if first else None,
                    timeout=min(eff_poll, remaining),
                )
                return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
            except subprocess.TimeoutExpired:
                first = False
    except BaseException:
        reap_error: Optional[UnreapedChildProcessError] = None
        signal_process_group(proc, signal.SIGTERM)
        wait_grace = max(0.05, eff_grace)
        if shutdown_deadline_fn is not None:
            shared_deadline = shutdown_deadline_fn()
            if shared_deadline is not None:
                wait_grace = max(0.01, min(wait_grace, shared_deadline - time.monotonic()))
        try:
            proc.wait(timeout=wait_grace)
        except subprocess.TimeoutExpired:
            signal_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=eff_reap_timeout)
            except subprocess.TimeoutExpired as exc:
                reap_error = UnreapedChildProcessError(proc.pid, eff_reap_timeout)
                reap_error.__cause__ = exc
        _terminate_remaining_process_group(proc.pid, grace_seconds=0.0 if reap_error is not None else 0.2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if reap_error is not None:
            raise reap_error
        raise
