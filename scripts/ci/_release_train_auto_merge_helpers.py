"""Bounded env resolvers and transient mergeable=UNKNOWN retry helpers for auto-squash-merge."""
from __future__ import annotations

import math
import inspect
import os
import sys
import threading
import time
from typing import Any, Callable, Mapping

AUTO_SQUASH_MERGE_ENV = "AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE"
MAX_AUTO_MERGES_PER_CYCLE_ENV = "AIMBA_OWNER_GATE_MAX_AUTO_MERGES_PER_CYCLE"
MIN_AUTO_MERGES_PER_CYCLE = 1
DEFAULT_MAX_AUTO_MERGES_PER_CYCLE = 5
MAX_ALLOWED_AUTO_MERGES_PER_CYCLE = 20

AUTO_MERGE_GH_READ_TIMEOUT_ENV = "AIMBA_AUTO_MERGE_GH_READ_TIMEOUT_SECONDS"
MIN_GH_READ_TIMEOUT_SECONDS = 5
DEFAULT_GH_READ_TIMEOUT_SECONDS = 30
MAX_GH_READ_TIMEOUT_SECONDS = 120

AUTO_MERGE_GH_READ_RETRIES_ENV = "AIMBA_AUTO_MERGE_GH_READ_RETRIES"
MIN_GH_READ_RETRIES = 1
DEFAULT_GH_READ_RETRIES = 3
MAX_GH_READ_RETRIES = 5

AUTO_MERGE_GH_MERGE_TIMEOUT_ENV = "AIMBA_AUTO_MERGE_GH_MERGE_TIMEOUT_SECONDS"
MIN_GH_MERGE_TIMEOUT_SECONDS = 10
DEFAULT_GH_MERGE_TIMEOUT_SECONDS = 60
MAX_GH_MERGE_TIMEOUT_SECONDS = 300

AUTO_MERGE_UNKNOWN_RETRIES_ENV = "AIMBA_AUTO_MERGE_UNKNOWN_RETRIES"
MIN_UNKNOWN_RETRIES = 1
DEFAULT_UNKNOWN_RETRIES = 4
MAX_UNKNOWN_RETRIES = 6

AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV = "AIMBA_AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS"
MIN_UNKNOWN_BACKOFF_SECONDS = 0.5
DEFAULT_UNKNOWN_BACKOFF_SECONDS = 1.5
MAX_UNKNOWN_BACKOFF_SECONDS = 10.0

AUTO_MERGE_LOCKED_UNKNOWN_RETRIES_ENV = "AIMBA_AUTO_MERGE_LOCKED_UNKNOWN_RETRIES"
MIN_LOCKED_UNKNOWN_RETRIES = 0
DEFAULT_LOCKED_UNKNOWN_RETRIES = 3
MAX_LOCKED_UNKNOWN_RETRIES = 4

AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS_ENV = "AIMBA_AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS"
MIN_LOCKED_UNKNOWN_BACKOFF_SECONDS = 0.25
DEFAULT_LOCKED_UNKNOWN_BACKOFF_SECONDS = 1.5
MAX_LOCKED_UNKNOWN_BACKOFF_SECONDS = 3.0

LOCKED_UNKNOWN_MAX_WAIT_SECONDS = 8.0


def _resolve_bounded_int(
    explicit: int | None,
    *,
    env_var: str,
    default: int,
    min_value: int,
    max_value: int,
    env: Mapping[str, Any] | None = None,
) -> int:
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit < min_value:
            print(
                f"[owner-gate] WARNING: invalid {env_var} override={explicit!r}; falling back to {default}",
                file=sys.stderr,
            )
            return default
        if explicit > max_value:
            print(
                f"[owner-gate] WARNING: clamping {env_var} override={explicit} to {max_value}",
                file=sys.stderr,
            )
            return max_value
        return explicit
    raw = (os.environ if env is None else env).get(env_var)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, bool) or not isinstance(raw, (str, int)):
        print(f"[owner-gate] WARNING: invalid {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return default
    try:
        parsed = int(str(raw).strip())
    except ValueError:
        print(f"[owner-gate] WARNING: invalid {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return default
    if parsed < min_value:
        print(f"[owner-gate] WARNING: out-of-range {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return default
    if parsed > max_value:
        print(f"[owner-gate] WARNING: clamping {env_var}={parsed} to {max_value}", file=sys.stderr)
        return max_value
    return parsed


def _resolve_bounded_float(
    explicit: float | int | None,
    *,
    env_var: str,
    default: float,
    min_value: float,
    max_value: float,
    min_inclusive: bool = True,
    clamp_max: bool = True,
    param_name: str | None = None,
    env: Mapping[str, Any] | None = None,
) -> float:
    def _below_min(v: float) -> bool:
        return v < min_value if min_inclusive else v <= min_value

    label = param_name or f"{env_var} override"
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, (int, float)):
            print(
                f"[owner-gate] WARNING: invalid {label}={explicit!r}; falling back to {default}",
                file=sys.stderr,
            )
            return float(default)
        try:
            val = float(explicit)
        except OverflowError:
            print(
                f"[owner-gate] WARNING: invalid {label}={explicit!r}; falling back to {default}",
                file=sys.stderr,
            )
            return float(default)
        if not math.isfinite(val) or _below_min(val) or (not clamp_max and val > max_value):
            print(
                f"[owner-gate] WARNING: invalid {label}={explicit!r}; falling back to {default}",
                file=sys.stderr,
            )
            return float(default)
        if clamp_max and val > max_value:
            print(
                f"[owner-gate] WARNING: clamping {label}={val} to {max_value}",
                file=sys.stderr,
            )
            return float(max_value)
        return val
    raw = (os.environ if env is None else env).get(env_var)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return float(default)
    if isinstance(raw, bool) or not isinstance(raw, (str, int, float)):
        print(f"[owner-gate] WARNING: invalid {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return float(default)
    try:
        parsed = float(str(raw).strip())
    except (TypeError, ValueError, OverflowError):
        print(f"[owner-gate] WARNING: invalid {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return float(default)
    if not math.isfinite(parsed) or _below_min(parsed) or (not clamp_max and parsed > max_value):
        print(f"[owner-gate] WARNING: out-of-range {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return float(default)
    if clamp_max and parsed > max_value:
        print(f"[owner-gate] WARNING: clamping {env_var}={parsed} to {max_value}", file=sys.stderr)
        return float(max_value)
    return parsed


def resolve_max_auto_merges_per_cycle(
    max_auto_merges_per_cycle: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        max_auto_merges_per_cycle,
        env_var=MAX_AUTO_MERGES_PER_CYCLE_ENV,
        default=DEFAULT_MAX_AUTO_MERGES_PER_CYCLE,
        min_value=MIN_AUTO_MERGES_PER_CYCLE,
        max_value=MAX_ALLOWED_AUTO_MERGES_PER_CYCLE,
        env=env,
    )


def resolve_gh_read_timeout_seconds(
    timeout: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        timeout,
        env_var=AUTO_MERGE_GH_READ_TIMEOUT_ENV,
        default=DEFAULT_GH_READ_TIMEOUT_SECONDS,
        min_value=MIN_GH_READ_TIMEOUT_SECONDS,
        max_value=MAX_GH_READ_TIMEOUT_SECONDS,
        env=env,
    )


def resolve_gh_read_retries(
    attempts: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        attempts,
        env_var=AUTO_MERGE_GH_READ_RETRIES_ENV,
        default=DEFAULT_GH_READ_RETRIES,
        min_value=MIN_GH_READ_RETRIES,
        max_value=MAX_GH_READ_RETRIES,
        env=env,
    )


def resolve_gh_merge_timeout_seconds(
    timeout: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        timeout,
        env_var=AUTO_MERGE_GH_MERGE_TIMEOUT_ENV,
        default=DEFAULT_GH_MERGE_TIMEOUT_SECONDS,
        min_value=MIN_GH_MERGE_TIMEOUT_SECONDS,
        max_value=MAX_GH_MERGE_TIMEOUT_SECONDS,
        env=env,
    )


def resolve_unknown_retries(
    retries: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        retries,
        env_var=AUTO_MERGE_UNKNOWN_RETRIES_ENV,
        default=DEFAULT_UNKNOWN_RETRIES,
        min_value=MIN_UNKNOWN_RETRIES,
        max_value=MAX_UNKNOWN_RETRIES,
        env=env,
    )


def resolve_unknown_backoff_seconds(
    backoff: float | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> float:
    return _resolve_bounded_float(
        backoff,
        env_var=AUTO_MERGE_UNKNOWN_BACKOFF_SECONDS_ENV,
        default=DEFAULT_UNKNOWN_BACKOFF_SECONDS,
        min_value=MIN_UNKNOWN_BACKOFF_SECONDS,
        max_value=MAX_UNKNOWN_BACKOFF_SECONDS,
        env=env,
    )


def resolve_locked_unknown_retries(
    retries: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        retries,
        env_var=AUTO_MERGE_LOCKED_UNKNOWN_RETRIES_ENV,
        default=DEFAULT_LOCKED_UNKNOWN_RETRIES,
        min_value=MIN_LOCKED_UNKNOWN_RETRIES,
        max_value=MAX_LOCKED_UNKNOWN_RETRIES,
        env=env,
    )


def resolve_locked_unknown_backoff_seconds(
    backoff: float | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> float:
    return _resolve_bounded_float(
        backoff,
        env_var=AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS_ENV,
        default=DEFAULT_LOCKED_UNKNOWN_BACKOFF_SECONDS,
        min_value=MIN_LOCKED_UNKNOWN_BACKOFF_SECONDS,
        max_value=MAX_LOCKED_UNKNOWN_BACKOFF_SECONDS,
        env=env,
    )


def _is_aborted(
    stop_requested_fn: Callable[[], bool] | None,
    abort_event: threading.Event | None,
) -> bool:
    if abort_event is not None and abort_event.is_set():
        return True
    if stop_requested_fn is not None and bool(stop_requested_fn()):
        return True
    return False


def _is_mergeable_unknown(pr: Mapping[str, Any]) -> bool:
    mergeable = pr.get("mergeable")
    if mergeable is None:
        return True
    if isinstance(mergeable, str) and mergeable.strip().upper() in ("", "UNKNOWN"):
        return True
    return False


def _should_retry_unknown_mergeable(
    pr: Mapping[str, Any],
    *,
    expected_head_sha: str,
) -> bool:
    """Return True only when PR is open at expected HEAD and mergeability is still being recomputed."""
    if not _is_mergeable_unknown(pr):
        return False
    state = str(pr.get("state") or "").strip().upper()
    if state != "OPEN":
        return False
    live_head = str(pr.get("headRefOid") or "").strip().lower()
    if live_head != expected_head_sha:
        return False
    if bool(pr.get("isCrossRepository")) or bool(pr.get("isDraft") or pr.get("draft")):
        return False
    return True


LOCKED_RECHECK_MAX_TIMEOUT_SECONDS = 10.0


def _compute_locked_probe_timeout(
    cycle_deadline: float | None,
    clock_fn: Callable[[], float],
) -> float | None:
    """Return single-shot probe timeout <= LOCKED_RECHECK_MAX_TIMEOUT_SECONDS, or None when budget exhausted."""
    if cycle_deadline is None:
        return LOCKED_RECHECK_MAX_TIMEOUT_SECONDS
    remaining = cycle_deadline - clock_fn()
    if remaining <= 0.0:
        return None
    return min(LOCKED_RECHECK_MAX_TIMEOUT_SECONDS, remaining)


def _locked_remaining_timeout(locked_deadline: float | None) -> float | None:
    """Return remaining seconds (>0.0) before locked_deadline, 0.0 if exhausted, or None if unlocked."""
    if locked_deadline is None:
        return None
    rem = locked_deadline - time.monotonic()
    return rem if rem > 0.0 else 0.0


def _invoke_locked_probe(
    fn: Callable[..., Any],
    repo: str,
    pr_number: int,
    *,
    timeout: float,
) -> Any:
    """Call a probe with single-shot attempts=1 and bounded timeout when supported by its signature."""
    kwargs: dict[str, Any] = {}
    try:
        sig = inspect.signature(fn)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_var_kw or "timeout" in sig.parameters:
            kwargs["timeout"] = timeout
        if has_var_kw or "attempts" in sig.parameters:
            kwargs["attempts"] = 1
    except (TypeError, ValueError):
        pass
    return fn(repo, pr_number, **kwargs)


def _sleep_for_unknown_retry(
    delay_seconds: float,
    *,
    stop_requested_fn: Callable[[], bool] | None,
    abort_event: threading.Event | None,
    cycle_deadline: float | None,
    clock_fn: Callable[[], float],
    sleep_fn: Callable[[float], None],
) -> str | None:
    """Sleep up to delay_seconds outside write lock; return abort reason if interrupted or deadline hit."""
    if _is_aborted(stop_requested_fn, abort_event):
        return "stop requested during mergeable=UNKNOWN retry backoff"
    wait_sec = max(0.0, float(delay_seconds))
    if cycle_deadline is not None:
        remaining = cycle_deadline - clock_fn()
        if remaining <= 0:
            return "cycle_deadline exhausted during mergeable=UNKNOWN retry backoff"
        wait_sec = min(wait_sec, remaining)
    if sleep_fn is time.sleep:
        slept = 0.0
        while slept < wait_sec:
            if _is_aborted(stop_requested_fn, abort_event):
                return "stop requested during mergeable=UNKNOWN retry backoff"
            if cycle_deadline is not None and clock_fn() >= cycle_deadline:
                return "cycle_deadline exhausted during mergeable=UNKNOWN retry backoff"
            chunk = min(0.05, wait_sec - slept)
            if cycle_deadline is not None:
                chunk = min(chunk, max(0.0, cycle_deadline - clock_fn()))
            if chunk <= 0:
                return "cycle_deadline exhausted during mergeable=UNKNOWN retry backoff"
            if abort_event is not None:
                if abort_event.wait(timeout=chunk):
                    return "stop requested during mergeable=UNKNOWN retry backoff"
            else:
                time.sleep(chunk)
            slept += chunk
    else:
        sleep_fn(wait_sec)
    if _is_aborted(stop_requested_fn, abort_event):
        return "stop requested during mergeable=UNKNOWN retry backoff"
    if cycle_deadline is not None and clock_fn() >= cycle_deadline:
        return "cycle_deadline exhausted during mergeable=UNKNOWN retry backoff"
    return None


def _fetch_pr_with_locked_unknown_retry(
    get_pr_fn: Callable[..., Any],
    repo: str,
    pr_number: int,
    *,
    expected_head_sha: str,
    locked_timeout: float,
    env: Mapping[str, Any] | None = None,
    stop_requested_fn: Callable[[], bool] | None = None,
    abort_event: threading.Event | None = None,
    cycle_deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    sleep_fn: Callable[[float], None] = time.sleep,
    max_total_wait_seconds: float = LOCKED_UNKNOWN_MAX_WAIT_SECONDS,
) -> tuple[Any, str | None]:
    """Probe live PR under write lock with bounded short retries only for mergeable=UNKNOWN/None."""
    retries = resolve_locked_unknown_retries(env=env)
    backoff = resolve_locked_unknown_backoff_seconds(env=env)
    start_ts = clock_fn()
    retry_deadline = start_ts + min(float(locked_timeout), float(max_total_wait_seconds))
    if cycle_deadline is not None:
        retry_deadline = min(retry_deadline, float(cycle_deadline))

    fetched: Any = None
    for attempt in range(retries + 1):
        if attempt == 0:
            probe_timeout = float(locked_timeout)
            if cycle_deadline is not None:
                rem_cycle = float(cycle_deadline) - clock_fn()
                if rem_cycle <= 0.0:
                    return None, "cycle_deadline exhausted during pre-merge locked PR refresh"
                probe_timeout = min(probe_timeout, rem_cycle)
        else:
            rem = retry_deadline - clock_fn()
            if rem <= 0.0:
                break
            probe_timeout = min(float(locked_timeout), rem)

        fetched = _invoke_locked_probe(get_pr_fn, repo, pr_number, timeout=probe_timeout)
        if not isinstance(fetched, Mapping):
            return fetched, None
        if not _should_retry_unknown_mergeable(fetched, expected_head_sha=expected_head_sha):
            return fetched, None
        if attempt >= retries:
            return fetched, None

        rem_before_sleep = retry_deadline - clock_fn()
        if rem_before_sleep <= 0.0:
            return fetched, None
        delay = min(MAX_LOCKED_UNKNOWN_BACKOFF_SECONDS, backoff * (attempt + 1), rem_before_sleep)
        print(
            f"[owner-gate] INFO: PR #{pr_number} pre-merge locked recheck "
            f"mergeable={fetched.get('mergeable')!r}; "
            f"retrying ({attempt + 1}/{retries}) after {delay:.2f}s backoff",
            file=sys.stderr,
        )
        abort_reason = _sleep_for_unknown_retry(
            delay,
            stop_requested_fn=stop_requested_fn,
            abort_event=abort_event,
            cycle_deadline=retry_deadline,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
        )
        if abort_reason is not None:
            if _is_aborted(stop_requested_fn, abort_event):
                return None, abort_reason
            if cycle_deadline is not None and clock_fn() >= float(cycle_deadline):
                return None, abort_reason
            return fetched, None
    return fetched, None
