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

from scripts.ci._release_train_auto_merge_helpers import _resolve_bounded_int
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
from scripts.ci._release_train_owner_gate_concurrency import (
    DEFAULT_ABORT_SHUTDOWN_GRACE_SECONDS,
    DEFAULT_GH_WRITE_RATE_LIMIT_RETRIES,
    DEFAULT_GH_WRITE_RETRY_BASE_DELAY_SECONDS,
    PreDispatchBudgetExhaustedError,
    SharedAbortController,
    _GH_WRITE_429_RE,
    _GH_WRITE_RATE_LIMIT_MARKER_RE,
    _GITHUB_WRITE_LOCK,
    _SubmitStaggerGate,
    _prepare_github_write_fn,
    _wrap_serialized_write,
    is_github_write_rate_limit_error,
    run_github_write_with_retry,
)
from scripts.ci._release_train_pr_owner_gate_gh import (
    _BQ_BREAK_RE,
    _BQ_LINE_RE,
    _BQ_PREFIX_RE,
    _FENCE_CLOSE_RE,
    _FENCE_OPEN_RE,
    _NONPARA_RE,
    _OPEN_PRS_GRAPHQL_QUERY,
    _parse_iso_utc,
    _normalize_graphql_pr,
    _normalize_rest_pr,
    strip_markdown_non_prose,
)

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
ATTEMPT_META_STATE_KEY = "_attempt_meta"
STALE_RECOVERIES_STATE_KEY = "_stale_recoveries"
STALE_ATTEMPT_TTL_SECONDS_ENV = "AIMBA_OWNER_GATE_STALE_ATTEMPT_TTL_SECONDS"
MIN_STALE_ATTEMPT_TTL_SECONDS = 60
DEFAULT_STALE_ATTEMPT_TTL_SECONDS = 1800
MAX_STALE_ATTEMPT_TTL_SECONDS = 86400
MAX_STALE_RECOVERIES_ENV = "AIMBA_OWNER_GATE_MAX_STALE_RECOVERIES"
MIN_STALE_RECOVERIES = 0
DEFAULT_STALE_RECOVERIES = 2
MAX_ALLOWED_STALE_RECOVERIES = 3
DEFAULT_MAX_CONCURRENT_PRS = 1
MAX_ALLOWED_CONCURRENT_PRS = 16
MAX_CONCURRENT_PRS_ENV = "AIMBA_OWNER_GATE_MAX_CONCURRENT_PRS"
DEFAULT_MAX_IN_FLIGHT_DISPATCHES = 2
MAX_ALLOWED_IN_FLIGHT_DISPATCHES = 16
MAX_IN_FLIGHT_DISPATCHES_ENV = "AIMBA_OWNER_GATE_MAX_IN_FLIGHT_DISPATCHES"
DEFAULT_SUBMIT_STAGGER_SECONDS = 4.0
MAX_ALLOWED_SUBMIT_STAGGER_SECONDS = 30.0
SUBMIT_STAGGER_SECONDS_ENV = "AIMBA_OWNER_GATE_SUBMIT_STAGGER_SECONDS"
DEFAULT_MIN_DISPATCH_BUDGET_SECONDS = 5.0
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


class TransientOwnerReviewError(RuntimeError):
    """Transient dispatch failure eligible for bounded attempt reservation rollback."""
    transient = True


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


def resolve_stale_attempt_ttl_seconds(
    ttl: int | None = None, *, env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        ttl,
        env_var=STALE_ATTEMPT_TTL_SECONDS_ENV,
        default=DEFAULT_STALE_ATTEMPT_TTL_SECONDS,
        min_value=MIN_STALE_ATTEMPT_TTL_SECONDS,
        max_value=MAX_STALE_ATTEMPT_TTL_SECONDS,
        env=env,
    )


def resolve_max_stale_recoveries(
    cap: int | None = None, *, env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        cap,
        env_var=MAX_STALE_RECOVERIES_ENV,
        default=DEFAULT_STALE_RECOVERIES,
        min_value=MIN_STALE_RECOVERIES,
        max_value=MAX_ALLOWED_STALE_RECOVERIES,
        env=env,
    )


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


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
    now_fn: Callable[[], float] = time.time,
    pid_fn: Callable[[], int] = os.getpid,
    is_pid_alive_fn: Callable[[int], bool] = _is_pid_alive,
    env: Mapping[str, Any] | None = None,
) -> bool:
    """Atomically check-and-reserve an attempt under bounded lock; fail-closed (False) on timeout/corrupt state."""
    if path is None:
        return True
    head_lc = head_sha.lower()
    stale_ttl = resolve_stale_attempt_ttl_seconds(env=env)
    max_stale_recoveries = resolve_max_stale_recoveries(env=env)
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
            rb_key = f"{key}:{run_number}:{head_lc}"
            raw_entries = state.get(key)
            if raw_entries is not None and not isinstance(raw_entries, list):
                print(f"[owner-gate] WARNING: invalid attempt entries for {key} in {path} (fail-closed)", file=sys.stderr)
                return False
            entries: list[Any] = list(raw_entries) if isinstance(raw_entries, list) else []
            raw_meta = state.get(ATTEMPT_META_STATE_KEY)
            meta_map: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            raw_sr = state.get(STALE_RECOVERIES_STATE_KEY)
            sr_map: dict[str, int] = dict(raw_sr) if isinstance(raw_sr, dict) else {}
            now_ts = float(now_fn())
            cur_pid = int(pid_fn())
            already_same = any(
                isinstance(e, Mapping) and _entry_run_int(e.get("run")) == run_number and str(e.get("head") or "").lower() == head_lc
                for e in entries
            )
            if already_same:
                meta = meta_map.get(rb_key)
                if isinstance(meta, Mapping) and meta.get("status") in ("completed", "failed_terminal"):
                    print(
                        f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} "
                        f"status={meta.get('status')} pid={meta.get('pid')} (fail-closed)",
                        file=sys.stderr,
                    )
                    return False
                stale_reason: str | None = None
                if not isinstance(meta, Mapping):
                    stale_reason = "legacy_missing_metadata"
                else:
                    rec_pid = _entry_run_int(meta.get("pid"))
                    try:
                        rec_at = float(meta.get("reserved_at"))
                    except (TypeError, ValueError):
                        rec_at = 0.0
                    if rec_pid > 0 and rec_pid != cur_pid and not is_pid_alive_fn(rec_pid):
                        stale_reason = f"dead_pid:{rec_pid}"
                    elif rec_at <= 0.0 or (now_ts - rec_at) >= stale_ttl:
                        age = max(0.0, now_ts - rec_at) if rec_at > 0.0 else float(stale_ttl)
                        stale_reason = f"ttl_expired:{age:.0f}s>={stale_ttl}s"
                if stale_reason is None:
                    print(
                        f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} "
                        f"active_in_flight pid={meta.get('pid') if isinstance(meta, Mapping) else None} (fail-closed)",
                        file=sys.stderr,
                    )
                    return False
                raw_prior_sr = sr_map.get(rb_key, 0)
                prior_sr = raw_prior_sr if (isinstance(raw_prior_sr, int) and not isinstance(raw_prior_sr, bool) and raw_prior_sr >= 0) else max_stale_recoveries
                if prior_sr >= max_stale_recoveries:
                    print(
                        f"[owner-gate] WARNING [ATTEMPT_ALREADY_RECORDED]: {rb_key} stale recovery cap reached "
                        f"({prior_sr}/{max_stale_recoveries}, reason={stale_reason}); keeping fail-closed",
                        file=sys.stderr,
                    )
                    return False
                sr_map[rb_key] = prior_sr + 1
                meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
                state[STALE_RECOVERIES_STATE_KEY] = sr_map
                state[ATTEMPT_META_STATE_KEY] = meta_map
                _save_attempt_state_atomic(path, state)
                print(
                    f"[owner-gate] WARNING: recovering stale attempt {rb_key} "
                    f"(reason={stale_reason}, recovery={prior_sr + 1}/{max_stale_recoveries})",
                    file=sys.stderr,
                )
                return True
            if len(entries) >= max_runs:
                print(
                    f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: {rb_key} "
                    f"max_runs={max_runs} reached ({len(entries)} entries, fail-closed)",
                    file=sys.stderr,
                )
                return False
            entries.append({"run": run_number, "head": head_lc})
            state[key] = entries
            meta_map[rb_key] = {"status": "in_flight", "pid": cur_pid, "reserved_at": now_ts}
            state[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(path, state)
            return True
    except TimeoutError as exc:
        print(f"[owner-gate] WARNING: attempt state lock timeout for {path} (fail-closed): {exc}", file=sys.stderr)
        return False


def mark_attempt_outcome_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, outcome_status: str, lock_fn: Callable[..., Any], now_fn: Callable[[], float] = time.time,
) -> None:
    """Record terminal attempt outcome ('completed' | 'failed_terminal') in _attempt_meta."""
    if path is None or not path.exists():
        return
    rb_key = f"{repo.lower()}#{pr_number}:{run_number}:{head_sha.lower()}"
    try:
        with lock_fn(path, timeout_seconds=15.0):
            if not path.exists():
                return
            raw = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            raw_meta = raw.get(ATTEMPT_META_STATE_KEY)
            meta_map: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
            cur = dict(meta_map.get(rb_key)) if isinstance(meta_map.get(rb_key), Mapping) else {}
            cur["status"] = outcome_status
            cur["finished_at"] = float(now_fn())
            meta_map[rb_key] = cur
            raw[ATTEMPT_META_STATE_KEY] = meta_map
            _save_attempt_state_atomic(path, raw)
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        print(f"[owner-gate] WARNING: failed to mark attempt outcome for {rb_key}: {exc}", file=sys.stderr)


def release_reserved_attempt_with_lock(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, lock_fn: Callable[..., Any],
) -> bool:
    """Atomically roll back a freshly reserved attempt under bounded lock on interruption.

    Returns True only when the reservation was actually removed and persisted;
    returns False (Fail-Closed) when path is None or on failure.
    """
    if path is None:
        return False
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
            rb_key = f"{key}:{run_number}:{head_lc}"
            raw_meta = raw.get(ATTEMPT_META_STATE_KEY)
            if isinstance(raw_meta, dict) and rb_key in raw_meta:
                raw_meta.pop(rb_key, None)
                if not raw_meta:
                    raw.pop(ATTEMPT_META_STATE_KEY, None)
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
        return False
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
            raw_meta = raw.get(ATTEMPT_META_STATE_KEY)
            if isinstance(raw_meta, dict) and rb_key in raw_meta:
                raw_meta.pop(rb_key, None)
                if not raw_meta:
                    raw.pop(ATTEMPT_META_STATE_KEY, None)
            _save_attempt_state_atomic(path, raw)
            return True
    except (OSError, json.JSONDecodeError, TimeoutError) as exc:
        print(f"[owner-gate] WARNING: transient rollback for {rb_key} failed (fail-closed): {exc}", file=sys.stderr)
        return False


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


def _pr_scan_priority(pr: Mapping[str, Any]) -> tuple[int, int]:
    from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
    from scripts.ci.release_train_selection import BLOCKING_LABELS

    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        pr_number = 0
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if _pr_has_conflict(pr) or any(lb.lower() in labels for lb in BLOCKING_LABELS):
        return (2, pr_number)
    is_draft = bool(pr.get("isDraft") or pr.get("draft"))
    if not is_draft and parse_retroactive_attestation_commits(pr.get("body")):
        return (-1, pr_number)
    if _READY_FOR_RELEASE_LABEL in labels:
        return (0, pr_number)
    return (1, pr_number)


def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()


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


from scripts.ci.release_approval import build_unknown_bug_diagnostic, classify_unknown_bug_code
_DETERMINISTIC_PROTOCOL_BUG_CODES = frozenset({
    "missing_approval_block", "invalid_verdict_token", "binding_protocol_error",
    "malformed_approval_block", "conflicting_verdict_declaration", "eleven_questions_protocol_error",
})
_NON_DETERMINISTIC_TRANSPORT_BUG_CODES = frozenset({"dispatch_protocol_error"})


def _has_deterministic_protocol_bug_code(res: Mapping[str, Any]) -> bool:
    raw_code = str(res.get("bug_code") or "").strip().lower()
    if raw_code in _NON_DETERMINISTIC_TRANSPORT_BUG_CODES:
        return False
    reason = str(res.get("validation_reason") or "")
    structured = None if raw_code in ("", "unknown_protocol_bug") else raw_code
    return classify_unknown_bug_code(reason, structured_code=structured) in _DETERMINISTIC_PROTOCOL_BUG_CODES


def _is_transient_dispatch_failure(res: Mapping[str, Any]) -> bool:
    rc = res.get("returncode")
    if rc == 0:
        if _has_deterministic_protocol_bug_code(res):
            return False
        if is_transient_dispatch_result(res):
            return True
        raw_code = str(res.get("bug_code") or "").strip().lower()
        return raw_code in _NON_DETERMINISTIC_TRANSPORT_BUG_CODES and bool(re.search(r'(?:\b429\b|\b502\b|\b503\b|\b504\b|timed?\s*out|timeout|rate\s*limit|temporarily\s*unavailable|connection\s*(?:reset|refused|aborted)|gateway\s+timeout)', str(res.get("validation_reason") or ""), re.IGNORECASE))
    return is_transient_dispatch_result(res)


def _check_dispatch_session_uniqueness(
    pr_number: int, head_sha: str, key: str, res: Mapping[str, Any], seen_sessions: dict[str, str],
) -> dict[str, Any] | None:
    owner_label = str(res.get("owner") or (key[6:] if key.startswith("owner_") else key)).strip().upper()
    sid = str(res.get("verified_conversation_id") or "").strip()
    if not sid:
        return None
    prev_owner = seen_sessions.get(sid)
    if prev_owner is not None and prev_owner != owner_label:
        return build_unknown_bug_diagnostic(
            owner=owner_label, pr_number=pr_number, session_id=sid, release_sha=head_sha,
            phase="pr_owner_gate_dispatch", bug_code="binding_protocol_error",
            reason=f"Owner {owner_label} reused verified_conversation_id {sid!r} already used by Owner {prev_owner}",
        )
    seen_sessions[sid] = owner_label
    return None