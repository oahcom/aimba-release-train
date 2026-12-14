#!/usr/bin/env python3
"""Config & atomic attempt-state helpers for release_train_pr_owner_gate."""
from __future__ import annotations

import datetime as dt
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from scripts.ci.release_approval import (
    VERDICT_APPROVE,
    VERDICT_CLASSIFICATION_APPROVED,
    VERDICT_CLASSIFICATION_BUG,
    VERDICT_CLASSIFICATION_BUSINESS_REJECT,
    VERDICT_REJECT,
    VERDICT_UNKNOWN,
    build_unknown_bug_diagnostic,
    classify_unknown_bug_code,
    classify_verdict,
)
from scripts.ci.release_approval_dispatch import (
    _EXPLICIT_NON_RETRYABLE_RE,
    _EXPLICIT_RETRYABLE_TRUE_RE,
    _OWNER_NON_TRANSIENT_ERROR_RE,
    _OWNER_TRANSIENT_ERROR_RE,
    _STRUCTURED_SO_MCP_CODE_RE,
)
from scripts.ci.release_train_gemini_receipts import _SAFE_FAILOVER_RUNTIME_RE

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("_release_train_owner_gate_state", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_owner_gate_state", sys.modules[__name__])

DEFAULT_ATTEMPT_STATE_FILENAME = "pr_owner_gate_attempts.json"
DEFAULT_MAX_PRS_PER_CYCLE = 2
MAX_ALLOWED_PRS_PER_CYCLE = 50
MAX_PRS_PER_CYCLE_ENV = "AIMBA_OWNER_GATE_MAX_PRS_PER_CYCLE"
DEFAULT_TIME_BUDGET_SECONDS = 180
MAX_ALLOWED_TIME_BUDGET_SECONDS = 3600
TIME_BUDGET_SECONDS_ENV = "AIMBA_OWNER_GATE_TIME_BUDGET_SECONDS"
DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS = 7200
MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS = 86400
MAX_TRANSIENT_RETRIES = 1
MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT = MAX_TRANSIENT_RETRIES
TRANSIENT_ROLLBACKS_STATE_KEY = "_transient_rollbacks"
DEFAULT_MAX_CONCURRENT_PRS = 1
MAX_ALLOWED_CONCURRENT_PRS = 6
MAX_CONCURRENT_PRS_ENV = "AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS"
DEFAULT_MAX_IN_FLIGHT_DISPATCHES = 2
MAX_ALLOWED_IN_FLIGHT_DISPATCHES = 6
MAX_IN_FLIGHT_DISPATCHES_ENV = "AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES"
DEFAULT_SUBMIT_STAGGER_SECONDS = 4.0
MAX_ALLOWED_SUBMIT_STAGGER_SECONDS = 30.0
SUBMIT_STAGGER_SECONDS_ENV = "AIMBA_OWNER_GATE_SUBMIT_STAGGER_SECONDS"
DEFAULT_MIN_DISPATCH_BUDGET_SECONDS = 5.0
DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS = 10.0
DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES = 2
DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS = 1.0
_BENIGN_STALE_DIGEST_RE = re.compile(r"stale\s+baseline\s+digest", re.IGNORECASE)
_BENIGN_SHA_DRIFT_RE = re.compile(
    r"baseline\s+head_sha\s+invalid/mismatch\s*\(\s*[0-9a-f]{7,40}\s*!=\s*[0-9a-f]{7,40}\s*\)",
    re.IGNORECASE,
)
_NON_TRANSIENT_DISPATCH_EXTRA_RE = re.compile(
    r"(?:\boutcome_unknown\s+after\s+\d+\s+attempts?\b|\bafter\s+\d+\s+attempt(?:\(s\)|s)?\s+due\s+to\s+outcome_unknown\b"
    r"|\brequest_changes\b|\bmissing/empty\s+baseline\s+digest\b"
    r"|\binvalid\s+baseline\s+digest\s+json\b|\binvalid\s+aimba_baseline_max_age_seconds\b"
    r"|\bcorrupt\b|\bbad\s+credentials\b|\bresource\s+not\s+accessible\b)",
    re.IGNORECASE,
)
_TRANSIENT_DISPATCH_EXTRA_RE = re.compile(
    r"(?:\bhttp\s*(?:error\s*)?(?:429|503)\b"
    r"|\bstatus(?:_code)?\s*[:=]?\s*(?:429|503)\b"
    r"|\b503\s*:?\s*service\s+unavailable\b"
    r"|\b429\s*:?\s*too\s+many\s+requests\b"
    r"|\bgemini_clients_busy\b"
    r"|\bconnection(?:error|refusederror|reseterror|abortederror)\b)",
    re.IGNORECASE,
)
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


class TransientOwnerReviewError(RuntimeError):
    """Transient dispatch failure eligible for bounded attempt reservation rollback."""
    transient = True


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


def is_transient_dispatch_result(res: Mapping[str, Any]) -> bool:
    rc = res.get("returncode")
    stderr = str(res.get("stderr") or "")
    stdout = str(res.get("stdout") or "")
    reason = str(res.get("validation_reason") or "")
    detail = str(res.get("detail") or "")
    combined = "\n".join(part for part in (stderr, reason, detail) if part).strip()
    drift_combined = "\n".join(part for part in (stderr, stdout, reason, detail) if part).strip()
    verdict = str(res.get("verdict") or "").strip().upper()
    if verdict in ("REJECT", "REQUEST_CHANGES"):
        return False
    is_fatal = bool(
        combined and (
            _OWNER_NON_TRANSIENT_ERROR_RE.search(combined)
            or _EXPLICIT_NON_RETRYABLE_RE.search(combined)
            or _NON_TRANSIENT_DISPATCH_EXTRA_RE.search(combined)
        )
    )
    if isinstance(rc, int) and not isinstance(rc, bool):
        if rc == 0:
            if res.get("validation_ok") or is_fatal:
                return False
            return re.search(r"\boutcome_unknown\b", reason, re.IGNORECASE) is not None
        if rc in (4, 6):
            return False
        if rc == 5:
            return (
                _BENIGN_STALE_DIGEST_RE.search(drift_combined) is not None
                and _OWNER_NON_TRANSIENT_ERROR_RE.search(drift_combined) is None
                and _NON_TRANSIENT_DISPATCH_EXTRA_RE.search(drift_combined) is None
            )
        if rc == 7:
            return (
                _BENIGN_SHA_DRIFT_RE.search(drift_combined) is not None
                and _OWNER_NON_TRANSIENT_ERROR_RE.search(drift_combined) is None
                and _NON_TRANSIENT_DISPATCH_EXTRA_RE.search(drift_combined) is None
            )
        if rc == 124:
            return not is_fatal
    if not combined or is_fatal:
        return False
    if _STRUCTURED_SO_MCP_CODE_RE.search(combined):
        return _EXPLICIT_RETRYABLE_TRUE_RE.search(combined) is not None
    return (
        _OWNER_TRANSIENT_ERROR_RE.search(combined) is not None
        or _SAFE_FAILOVER_RUNTIME_RE.search(combined) is not None
        or _TRANSIENT_DISPATCH_EXTRA_RE.search(combined) is not None
    )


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


def default_attempt_state_path() -> Path:
    state_dir = (os.environ.get("AIMBA_STATE_DIR") or "/var/lib/aimba-release-train").strip() or "/var/lib/aimba-release-train"
    return Path(state_dir) / DEFAULT_ATTEMPT_STATE_FILENAME


def resolve_max_prs_per_cycle(max_prs_per_cycle: int | None = None) -> int:
    if max_prs_per_cycle is not None:
        if (
            isinstance(max_prs_per_cycle, bool)
            or not isinstance(max_prs_per_cycle, int)
            or max_prs_per_cycle <= 0
            or max_prs_per_cycle > MAX_ALLOWED_PRS_PER_CYCLE
        ):
            print(
                f"[owner-gate] WARNING: invalid max_prs_per_cycle={max_prs_per_cycle!r}; "
                f"falling back to {DEFAULT_MAX_PRS_PER_CYCLE}",
                file=sys.stderr,
            )
            return DEFAULT_MAX_PRS_PER_CYCLE
        return max_prs_per_cycle
    raw = os.environ.get(MAX_PRS_PER_CYCLE_ENV)
    if raw is None or not raw.strip():
        return DEFAULT_MAX_PRS_PER_CYCLE
    try:
        parsed = int(raw.strip())
    except ValueError:
        print(
            f"[owner-gate] WARNING: invalid {MAX_PRS_PER_CYCLE_ENV}={raw!r}; "
            f"falling back to {DEFAULT_MAX_PRS_PER_CYCLE}",
            file=sys.stderr,
        )
        return DEFAULT_MAX_PRS_PER_CYCLE
    if parsed <= 0 or parsed > MAX_ALLOWED_PRS_PER_CYCLE:
        print(
            f"[owner-gate] WARNING: out-of-range {MAX_PRS_PER_CYCLE_ENV}={raw!r}; "
            f"falling back to {DEFAULT_MAX_PRS_PER_CYCLE}",
            file=sys.stderr,
        )
        return DEFAULT_MAX_PRS_PER_CYCLE
    return parsed


def resolve_time_budget_seconds(time_budget_seconds: float | int | None = None) -> float:
    """Resolve per-cycle admission time budget (seconds) for starting new owner reviews."""
    if time_budget_seconds is not None:
        try:
            if isinstance(time_budget_seconds, bool) or not isinstance(time_budget_seconds, (int, float)):
                raise TypeError("invalid time_budget_seconds type")
            val = float(time_budget_seconds)
        except (TypeError, ValueError, OverflowError):
            print(
                f"[owner-gate] WARNING: invalid time_budget_seconds={time_budget_seconds!r}; "
                f"falling back to {DEFAULT_TIME_BUDGET_SECONDS}",
                file=sys.stderr,
            )
            return float(DEFAULT_TIME_BUDGET_SECONDS)
        if not math.isfinite(val) or val <= 0.0 or val > MAX_ALLOWED_TIME_BUDGET_SECONDS:
            print(
                f"[owner-gate] WARNING: invalid time_budget_seconds={time_budget_seconds!r}; "
                f"falling back to {DEFAULT_TIME_BUDGET_SECONDS}",
                file=sys.stderr,
            )
            return float(DEFAULT_TIME_BUDGET_SECONDS)
        return val
    raw = os.environ.get(TIME_BUDGET_SECONDS_ENV)
    if raw is None or not raw.strip():
        return float(DEFAULT_TIME_BUDGET_SECONDS)
    try:
        parsed = float(raw.strip())
    except (TypeError, ValueError, OverflowError):
        print(
            f"[owner-gate] WARNING: invalid {TIME_BUDGET_SECONDS_ENV}={raw!r}; "
            f"falling back to {DEFAULT_TIME_BUDGET_SECONDS}",
            file=sys.stderr,
        )
        return float(DEFAULT_TIME_BUDGET_SECONDS)
    if not math.isfinite(parsed) or parsed <= 0.0 or parsed > MAX_ALLOWED_TIME_BUDGET_SECONDS:
        print(
            f"[owner-gate] WARNING: out-of-range {TIME_BUDGET_SECONDS_ENV}={raw!r}; "
            f"falling back to {DEFAULT_TIME_BUDGET_SECONDS}",
            file=sys.stderr,
        )
        return float(DEFAULT_TIME_BUDGET_SECONDS)
    return parsed


def resolve_owner_gate_dispatch_timeout(env: Mapping[str, Any] | None = None) -> int:
    raw = (os.environ if env is None else env).get("AIMBA_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS")
    if isinstance(raw, bool) or not isinstance(raw, str):
        return DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS
    try:
        val = int(raw.strip())
    except ValueError:
        return DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS
    return val if 0 < val <= MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS else DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS


def _resolve_clamped_positive_int(
    explicit: int | None,
    *,
    env_var: str,
    default: int,
    max_allowed: int,
    env: Mapping[str, Any] | None = None,
) -> int:
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit <= 0:
            print(
                f"[owner-gate] WARNING: invalid {env_var} override={explicit!r}; falling back to {default}",
                file=sys.stderr,
            )
            return default
        if explicit > max_allowed:
            print(
                f"[owner-gate] WARNING: clamping {env_var} override={explicit} to {max_allowed}",
                file=sys.stderr,
            )
            return max_allowed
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
    if parsed <= 0:
        print(f"[owner-gate] WARNING: out-of-range {env_var}={raw!r}; falling back to {default}", file=sys.stderr)
        return default
    if parsed > max_allowed:
        print(f"[owner-gate] WARNING: clamping {env_var}={parsed} to {max_allowed}", file=sys.stderr)
        return max_allowed
    return parsed


def resolve_max_concurrent_prs(
    max_concurrent_prs: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_clamped_positive_int(
        max_concurrent_prs,
        env_var=MAX_CONCURRENT_PRS_ENV,
        default=DEFAULT_MAX_CONCURRENT_PRS,
        max_allowed=MAX_ALLOWED_CONCURRENT_PRS,
        env=env,
    )


def resolve_max_in_flight_dispatches(
    max_in_flight_dispatches: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_clamped_positive_int(
        max_in_flight_dispatches,
        env_var=MAX_IN_FLIGHT_DISPATCHES_ENV,
        default=DEFAULT_MAX_IN_FLIGHT_DISPATCHES,
        max_allowed=MAX_ALLOWED_IN_FLIGHT_DISPATCHES,
        env=env,
    )


def resolve_submit_stagger_seconds(
    submit_stagger_seconds: float | int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> float:
    if submit_stagger_seconds is not None:
        if (
            isinstance(submit_stagger_seconds, bool)
            or not isinstance(submit_stagger_seconds, (int, float))
            or not math.isfinite(float(submit_stagger_seconds))
            or float(submit_stagger_seconds) < 0.0
        ):
            print(
                f"[owner-gate] WARNING: invalid submit_stagger_seconds={submit_stagger_seconds!r}; "
                f"falling back to {DEFAULT_SUBMIT_STAGGER_SECONDS}",
                file=sys.stderr,
            )
            return float(DEFAULT_SUBMIT_STAGGER_SECONDS)
        val = float(submit_stagger_seconds)
        if val > MAX_ALLOWED_SUBMIT_STAGGER_SECONDS:
            print(
                f"[owner-gate] WARNING: clamping submit_stagger_seconds={val} to {MAX_ALLOWED_SUBMIT_STAGGER_SECONDS}",
                file=sys.stderr,
            )
            return float(MAX_ALLOWED_SUBMIT_STAGGER_SECONDS)
        return val
    raw = (os.environ if env is None else env).get(SUBMIT_STAGGER_SECONDS_ENV)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return float(DEFAULT_SUBMIT_STAGGER_SECONDS)
    if isinstance(raw, bool):
        return float(DEFAULT_SUBMIT_STAGGER_SECONDS)
    try:
        parsed = float(str(raw).strip())
    except ValueError:
        print(
            f"[owner-gate] WARNING: invalid {SUBMIT_STAGGER_SECONDS_ENV}={raw!r}; "
            f"falling back to {DEFAULT_SUBMIT_STAGGER_SECONDS}",
            file=sys.stderr,
        )
        return float(DEFAULT_SUBMIT_STAGGER_SECONDS)
    if not math.isfinite(parsed) or parsed < 0.0:
        print(
            f"[owner-gate] WARNING: out-of-range {SUBMIT_STAGGER_SECONDS_ENV}={raw!r}; "
            f"falling back to {DEFAULT_SUBMIT_STAGGER_SECONDS}",
            file=sys.stderr,
        )
        return float(DEFAULT_SUBMIT_STAGGER_SECONDS)
    if parsed > MAX_ALLOWED_SUBMIT_STAGGER_SECONDS:
        print(
            f"[owner-gate] WARNING: clamping {SUBMIT_STAGGER_SECONDS_ENV}={parsed} to {MAX_ALLOWED_SUBMIT_STAGGER_SECONDS}",
            file=sys.stderr,
        )
        return float(MAX_ALLOWED_SUBMIT_STAGGER_SECONDS)
    return parsed


def _entry_run_int(val: Any) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return 0


def _save_attempt_state_atomic(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def try_reserve_attempt_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any], max_runs: int,
) -> bool:
    """Atomically check-and-reserve an attempt under bounded lock; fail-closed (False) on timeout/corrupt state."""
    if path is None:
        return True
    try:
        with lock_fn(path, timeout_seconds=15.0):
            state: dict[str, Any] = {}
            if path.exists():
                try:
                    raw = json.loads(path.read_text(encoding="utf-8"))
                except json.JSONDecodeError as exc:
                    print(f"[owner-gate] WARNING: corrupt attempt state {path} (fail-closed): {exc}", file=sys.stderr)
                    return False
                if not isinstance(raw, dict):
                    print(f"[owner-gate] WARNING: invalid attempt state root in {path} (fail-closed)", file=sys.stderr)
                    return False
                state = raw
            key = f"{repo.lower()}#{pr_number}"
            raw_entries = state.get(key)
            if raw_entries is not None and not isinstance(raw_entries, list):
                print(f"[owner-gate] WARNING: invalid attempt entries for {key} in {path} (fail-closed)", file=sys.stderr)
                return False
            entries: list[Any] = list(raw_entries) if isinstance(raw_entries, list) else []
            if len(entries) >= max_runs or any(
                isinstance(e, Mapping) and _entry_run_int(e.get("run")) == run_number and str(e.get("head") or "").lower() == head_sha
                for e in entries
            ):
                return False
            entries.append({"run": run_number, "head": head_sha})
            state[key] = entries
            _save_attempt_state_atomic(path, state)
            return True
    except TimeoutError as exc:
        print(f"[owner-gate] WARNING: attempt state lock timeout for {path} (fail-closed): {exc}", file=sys.stderr)
        return False


def release_reserved_attempt_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any],
) -> bool:
    """Atomically roll back a freshly reserved attempt under bounded lock on interruption.

    Returns True only when the reservation was actually removed and persisted (or when
    attempt-state persistence is disabled via path=None); returns False on failure.
    """
    if path is None:
        return True
    if not path.exists():
        return False
    head_lc, key = head_sha.lower(), f"{repo.lower()}#{pr_number}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return False
            raw = json.loads(path.read_text(encoding="utf-8"))
            entries = raw.get(key) if isinstance(raw, dict) else None
            if not isinstance(entries, list):
                return False
            kept = [
                e for e in entries
                if not (isinstance(e, Mapping) and _entry_run_int(e.get("run")) == run_number and str(e.get("head") or "").lower() == head_lc)
            ]
            if len(kept) == len(entries):
                return False
            if kept:
                raw[key] = kept
            else:
                raw.pop(key, None)
            _save_attempt_state_atomic(path, raw)
            return True
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        print(f"[owner-gate] WARNING: release attempt {key} run {run_number} failed: {exc}", file=sys.stderr)
        return False


def release_reserved_attempt_on_transient_error_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any], max_rollbacks: int = MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
) -> bool:
    """Atomically roll back a reserved attempt on transient error up to max_rollbacks; fail-closed once cap reached."""
    if max_rollbacks <= 0:
        return False
    if path is None:
        return True
    if not path.exists():
        return False
    head_lc = head_sha.lower()
    key = f"{repo.lower()}#{pr_number}"
    rb_key = f"{key}:{run_number}:{head_lc}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return False
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return False
            entries = raw.get(key)
            if not isinstance(entries, list):
                return False
            kept = [
                e for e in entries
                if not (isinstance(e, Mapping) and _entry_run_int(e.get("run")) == run_number and str(e.get("head") or "").lower() == head_lc)
            ]
            if len(kept) == len(entries):
                return False
            raw_rb = raw.get(TRANSIENT_ROLLBACKS_STATE_KEY)
            if raw_rb is not None and not isinstance(raw_rb, dict):
                print(f"[owner-gate] WARNING: invalid {TRANSIENT_ROLLBACKS_STATE_KEY} in {path} (fail-closed)", file=sys.stderr)
                return False
            rb_map: dict[str, int] = dict(raw_rb) if isinstance(raw_rb, dict) else {}
            raw_prior = rb_map.get(rb_key, 0)
            if not isinstance(raw_prior, int) or isinstance(raw_prior, bool) or raw_prior < 0:
                return False
            prior_count = raw_prior
            if prior_count >= max_rollbacks:
                print(
                    f"[owner-gate] WARNING: transient rollback cap reached for {rb_key} "
                    f"({prior_count}/{max_rollbacks}); keeping attempt reservation fail-closed",
                    file=sys.stderr,
                )
                return False
            rb_map[rb_key] = prior_count + 1
            raw[TRANSIENT_ROLLBACKS_STATE_KEY] = rb_map
            if kept:
                raw[key] = kept
            else:
                raw.pop(key, None)
            _save_attempt_state_atomic(path, raw)
            return True
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        print(f"[owner-gate] WARNING: transient rollback for {rb_key} failed (fail-closed): {exc}", file=sys.stderr)
        return False


_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_BQ_LINE_RE = re.compile(r"^[ ]{0,3}>")
_BQ_PREFIX_RE = re.compile(r"^(?:[ ]{0,3}>[ \t]?)+")
_BQ_BREAK_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]|$)|(?:`{3,}|~{3,})|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$|(?:[-*+]|1[.)])[ \t]+)")
_NONPARA_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]+|$)|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$)")
_READY_FOR_RELEASE_LABEL = "ready-for-release"


def _pr_has_conflict(pr: Mapping[str, Any]) -> bool:
    mergeable = pr.get("mergeable")
    if mergeable is False:
        return True
    if isinstance(mergeable, str) and mergeable.strip().upper() == "CONFLICTING":
        return True
    state = str(pr.get("mergeable_state") or pr.get("mergeStateStatus") or "").strip().lower()
    return state in ("dirty", "conflicting")


def _is_transient_owner_review_error(exc: BaseException) -> bool:
    return (
        isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, ConnectionError))
        or getattr(exc, "transient", False) is True
    )


def _pr_scan_priority(pr: Mapping[str, Any]) -> int:
    if _pr_has_conflict(pr):
        return 2
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    return 0 if _READY_FOR_RELEASE_LABEL in labels else 1


def strip_markdown_non_prose(text: str) -> str:
    """Strip fenced/indented code blocks and blockquotes (aligned 1:1 with AIMBA markdown_strip.py)."""
    kept: list[str] = []
    fence: tuple[str, int] | None = None
    bq_fence: tuple[str, int] | None = None
    para = indented = in_blockquote = False
    for line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if fence is not None:
            m = _FENCE_CLOSE_RE.fullmatch(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                para, fence = False, None
            continue
        if _BQ_LINE_RE.match(line):
            rem = _BQ_PREFIX_RE.sub("", line)
            if bq_fence is not None:
                m = _FENCE_CLOSE_RE.fullmatch(rem)
                if m and m.group(1)[0] == bq_fence[0] and len(m.group(1)) >= bq_fence[1]:
                    bq_fence = None
                in_blockquote = False
            else:
                op = _FENCE_OPEN_RE.match(rem)
                if op and (op.group(1)[0] == "~" or "`" not in op.group(2)):
                    bq_fence, in_blockquote = (op.group(1)[0], len(op.group(1))), False
                else:
                    in_blockquote = bool(rem.strip(" \t"))
            para, indented = False, False
            continue
        bq_fence = None
        if in_blockquote:
            if not line.strip(" \t") or _BQ_BREAK_RE.match(line):
                in_blockquote = False
            else:
                continue
        opened = _FENCE_OPEN_RE.match(line)
        if opened and (opened.group(1)[0] == "~" or "`" not in opened.group(2)):
            fence = (opened.group(1)[0], len(opened.group(1)))
            continue
        is_blank = not line.strip(" \t")
        exp = line.expandtabs(4)
        cols = len(exp) - len(exp.lstrip(" "))
        if indented and (is_blank or cols >= 4):
            if is_blank:
                kept.append("")
            continue
        indented = False
        if cols >= 4 and not para:
            indented = True
            continue
        para = not (is_blank or bool(_NONPARA_RE.match(line)))
        kept.append(line)
    return "\n".join(kept)


def _parse_iso_utc(ts: str) -> dt.datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=dt.timezone.utc) if parsed.tzinfo is None else parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()


def _normalize_rest_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    base_repo = (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), Mapping) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), Mapping) else ""
    return {
        "number": raw.get("number"), "title": raw.get("title") or "",
        "baseRefName": base.get("ref") or raw.get("baseRefName") or "",
        "baseRefOid": base.get("sha") or raw.get("baseRefOid") or "",
        "headRefName": head.get("ref") or raw.get("headRefName") or "",
        "headRefOid": head.get("sha") or raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("draft") or raw.get("isDraft")),
        "isCrossRepository": bool(base_repo and head_repo and str(base_repo).lower() != str(head_repo).lower()),
        "author": raw.get("user") or raw.get("author") or {},
        "labels": raw.get("labels") or [],
        "mergeable": raw.get("mergeable"),
        "mergeable_state": raw.get("mergeable_state") or raw.get("mergeStateStatus") or "",
    }


_OPEN_PRS_GRAPHQL_QUERY = """
query($owner: String!, $name: String!, $baseRefName: String, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(
      states: OPEN
      baseRefName: $baseRefName
      orderBy: {field: CREATED_AT, direction: DESC}
      first: 100
      after: $endCursor
    ) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        title
        baseRefName
        baseRefOid
        headRefName
        headRefOid
        isDraft
        isCrossRepository
        mergeable
        mergeStateStatus
        author { login }
        labels(first: 50) { nodes { name } }
      }
    }
  }
}
""".strip()


def _normalize_graphql_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    raw_labels = raw.get("labels")
    if isinstance(raw_labels, Mapping) and isinstance(raw_labels.get("nodes"), list):
        labels = [n for n in raw_labels["nodes"] if isinstance(n, Mapping)]
    elif isinstance(raw_labels, list):
        labels = raw_labels
    else:
        labels = []
    merge_state = str(raw.get("mergeStateStatus") or raw.get("mergeable_state") or "")
    return {
        "number": raw.get("number"),
        "title": raw.get("title") or "",
        "baseRefName": raw.get("baseRefName") or "",
        "baseRefOid": raw.get("baseRefOid") or "",
        "headRefName": raw.get("headRefName") or "",
        "headRefOid": raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("isDraft")),
        "isCrossRepository": bool(raw.get("isCrossRepository")),
        "author": raw.get("author") if isinstance(raw.get("author"), Mapping) else {},
        "labels": labels,
        "mergeable": raw.get("mergeable"),
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
    }


@dataclass(frozen=True)
class OwnerGateReceipt:
    run: int; head: str; status: str
    created_at: str = ""; author: str = ""; comment_index: int = -1


class OwnerReviewProtocolBugError(RuntimeError):
    """Raised fail-closed when an Owner review produces verdict=UNKNOWN (system/protocol/parser bug)."""

    def __init__(
        self,
        message: str,
        *,
        pr_number: int,
        bug_diagnostics: Sequence[Mapping[str, Any]] = (),
        bug_code: str = "unknown_protocol_bug",
    ) -> None:
        super().__init__(message)
        self.pr_number = pr_number
        self.verdict = VERDICT_UNKNOWN
        self.verdict_classification = VERDICT_CLASSIFICATION_BUG
        self.is_bug = True
        self.bug_code = (bug_code or "").strip() or "unknown_protocol_bug"
        self.bug_diagnostics: tuple[dict[str, Any], ...] = tuple(dict(d) for d in bug_diagnostics)


@dataclass(frozen=True)
class OwnerReviewOutcome:
    status: str; summary: str = ""
    verdict: str = ""  # "APPROVE" | "REJECT" | "UNKNOWN"
    verdict_classification: str = ""  # "approved" | "business_reject" | "bug"
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        raw_verdict = self.verdict
        if not raw_verdict:
            if self.status == "passed":
                raw_verdict = VERDICT_APPROVE
            elif self.status == "changes_requested":
                raw_verdict = VERDICT_REJECT
            else:
                raw_verdict = VERDICT_UNKNOWN
        norm_verdict, norm_cls, _ = classify_verdict(raw_verdict)
        object.__setattr__(self, "verdict", norm_verdict)
        if not self.verdict_classification or norm_verdict == VERDICT_UNKNOWN:
            object.__setattr__(self, "verdict_classification", norm_cls)

    @property
    def is_bug(self) -> bool:
        return (
            self.verdict == VERDICT_UNKNOWN
            or self.verdict_classification == VERDICT_CLASSIFICATION_BUG
            or bool(self.bug_diagnostics)
        )


@dataclass(frozen=True)
class PRGateAction:
    pr_number: int; head_sha: str; action: str
    run_number: int = 0; status: str = ""; detail: str = ""
    verdict: str = ""
    verdict_classification: str = ""
    is_bug: bool = False
    bug_code: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()


def _needs_live_dispatch(
    plan: Mapping[str, Any],
    reusable_receipts: Mapping[str, Mapping[str, Any]] | None,
) -> bool:
    chief_owner = str(plan.get("chief_owner") or "A").strip().upper()
    for key, entry in (plan.get("prompts") or {}).items():
        if "owner" not in entry or not isinstance(reusable_receipts, Mapping):
            return True
        oid = str(entry["owner"]).strip().upper()
        is_chief = bool(entry.get("is_chief_owner")) or oid == chief_owner
        reused = reusable_receipts.get(key)
        if not (
            not is_chief
            and isinstance(reused, Mapping)
            and reused.get("reusable") is True
            and str(reused.get("verdict") or "").strip().upper() == "APPROVE"
            and str(reused.get("session_id") or "").strip()
        ):
            return True
    return False


def _validate_outcome_for_receipt(outcome: OwnerReviewOutcome, pr_number: int, head_sha: str) -> None:
    if outcome.status == "unknown_bug" or outcome.is_bug:
        if outcome.status not in ("unknown_bug", "passed", "changes_requested"):
            raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
        diags = outcome.bug_diagnostics or (
            build_unknown_bug_diagnostic(
                owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate",
                reason=outcome.summary or "Owner review returned verdict=UNKNOWN",
                bug_code=outcome.bug_code or None,
            ),
        )
        raise OwnerReviewProtocolBugError(
            outcome.summary or f"PR #{pr_number} owner review returned verdict=UNKNOWN (bug)",
            pr_number=pr_number, bug_diagnostics=diags, bug_code=outcome.bug_code or diags[0]["bug_code"],
        )
    if outcome.status not in ("passed", "changes_requested"):
        raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
    expected_pair = (
        (VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED)
        if outcome.status == "passed"
        else (VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT)
    )
    if (outcome.verdict, outcome.verdict_classification) != expected_pair:
        reason = (
            f"PR #{pr_number} owner review outcome mismatch: status={outcome.status!r} "
            f"requires verdict={expected_pair[0]!r}/classification={expected_pair[1]!r}, "
            f"got verdict={outcome.verdict!r}/classification={outcome.verdict_classification!r}"
        )
        diags = (
            build_unknown_bug_diagnostic(
                owner="", pr_number=pr_number, release_sha=head_sha, phase="pr_owner_gate",
                reason=reason, bug_code="outcome_verdict_mismatch",
            ),
        )
        raise OwnerReviewProtocolBugError(reason, pr_number=pr_number, bug_diagnostics=diags, bug_code="outcome_verdict_mismatch")


def _make_unexpected_error_action(
    pr_number: int, head_sha: str, exc: Exception, *, run_number: int = 0,
) -> PRGateAction:
    bug_code = classify_unknown_bug_code(str(exc))
    diag = build_unknown_bug_diagnostic(
        owner="", pr_number=pr_number, release_sha=head_sha,
        phase="pr_owner_gate", reason=str(exc), bug_code=bug_code,
    )
    return PRGateAction(
        pr_number=pr_number, head_sha=head_sha, action="error", run_number=run_number, detail=str(exc),
        verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
        is_bug=True, bug_code=bug_code, bug_diagnostics=(diag,),
    )
