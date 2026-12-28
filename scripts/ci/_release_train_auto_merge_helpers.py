"""Bounded env resolvers and transient mergeable=UNKNOWN retry helpers for auto-squash-merge."""
from __future__ import annotations

import math
import datetime as dt
import inspect
import json
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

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


OWNER_GATE_STALE_RERUN_ENABLED_ENV = "AIMBA_OWNER_GATE_STALE_RERUN_ENABLED"
OWNER_GATE_STALE_RERUN_MAX_PER_HEAD_ENV = "AIMBA_OWNER_GATE_STALE_RERUN_MAX_PER_HEAD"
DEFAULT_STALE_RERUN_MAX_PER_HEAD = 2
MIN_STALE_RERUN_MAX_PER_HEAD = 1
MAX_STALE_RERUN_MAX_PER_HEAD = 5
STALE_RERUNS_STATE_KEY = "_stale_reruns"
STALE_RERUNS_TTL_SECONDS = 30.0 * 86400.0
STALE_RERUNS_MAX_ENTRIES = 500


_PR_GATE_ROLLUP_FAILING_STATES = frozenset({
    "FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE", "ERROR",
})
_PR_GATE_ROLLUP_NON_FAILING_STATES = frozenset({
    "SUCCESS", "IN_PROGRESS", "QUEUED", "PENDING", "NEUTRAL", "SKIPPED", "WAITING", "REQUESTED", "EXPECTED",
})


def _is_pr_gate_rollup_entry(entry: Mapping[str, Any]) -> bool:
    name = str(entry.get("name") or entry.get("context") or "").strip().lower()
    wf = str(entry.get("workflowName") or "").strip().lower()
    return any(tok in name or tok in wf for tok in ("pr-gate", "pr gate", "pr_gate"))


_ACTIONS_RUN_ID_RE = re.compile(r"/actions/runs/(\d+)(?:/job/(\d+))?")
_ACTIVE_CHECK_STATUSES = frozenset({"QUEUED", "IN_PROGRESS", "PENDING", "WAITING", "REQUESTED", "EXPECTED"})


def _parse_rollup_iso_ts(raw: Any) -> float | None:
    text = str(raw or "").strip()
    if not text or text.startswith("0001-01-01"):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def _rollup_actions_ids(entry: Mapping[str, Any]) -> tuple[int | None, int | None]:
    match = _ACTIONS_RUN_ID_RE.search(str(entry.get("detailsUrl") or ""))
    if not match:
        return None, None
    return int(match.group(1)), (int(match.group(2)) if match.group(2) else None)


def _rollup_sort_key(
    pair: tuple[int, Mapping[str, Any]], use_run_id: bool, use_job_id: bool,
) -> tuple[Any, ...]:
    idx, c = pair
    started_ts = _parse_rollup_iso_ts(c.get("startedAt"))
    created_ts = _parse_rollup_iso_ts(c.get("createdAt"))
    completed_ts = _parse_rollup_iso_ts(c.get("completedAt"))
    status = str(c.get("status") or "").strip().upper()
    conclusion = str(c.get("conclusion") or c.get("state") or "").strip().upper()
    is_active = 1 if (
        status in _ACTIVE_CHECK_STATUSES
        or conclusion in _ACTIVE_CHECK_STATUSES
        or (not conclusion and completed_ts is None)
    ) else 0
    primary_ts = started_ts if started_ts is not None else (created_ts if created_ts is not None else completed_ts)
    unstarted_active = 1 if (is_active and primary_ts is None) else 0
    if use_run_id:
        run_id, job_id = _rollup_actions_ids(c)
        return (run_id or 0, (job_id or 0) if use_job_id else 0, unstarted_active, primary_ts or 0.0, is_active, completed_ts or 0.0, idx)
    return (unstarted_active, primary_ts or 0.0, is_active, completed_ts or 0.0, idx)


def order_status_check_rollup_entries(
    raw_checks: Sequence[Mapping[str, Any]],
) -> list[tuple[int, Mapping[str, Any]]]:
    """Order statusCheckRollup entries oldest->newest per check name (handles 0001-01-01, QUEUED, re-runs, slow cancel)."""
    by_name: dict[str, list[tuple[int, Mapping[str, Any]]]] = {}
    for idx, entry in enumerate(raw_checks):
        name = str(entry.get("name") or entry.get("context") or "").strip().lower()
        by_name.setdefault(name, []).append((idx, entry))

    ordered: list[tuple[int, Mapping[str, Any]]] = []
    for group in by_name.values():
        ids = [_rollup_actions_ids(c) for _, c in group]
        use_run_id = all(rid is not None for rid, _ in ids)
        use_job_id = use_run_id and all(jid is not None for _, jid in ids)
        ordered.extend(sorted(group, key=lambda pair: _rollup_sort_key(pair, use_run_id, use_job_id)))
    return ordered


def has_non_failing_pr_gate_rollup(pr: Mapping[str, Any]) -> bool:
    """Return True only when statusCheckRollup has >=1 PR Gate check and ALL are non-failing (Fail-Safe)."""
    raw = pr.get("statusCheckRollup")
    if isinstance(raw, Mapping):
        raw = raw.get("nodes")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)) or not raw:
        return False
    entries = [c for c in raw if isinstance(c, Mapping) and _is_pr_gate_rollup_entry(c)]
    if not entries:
        return False
    ordered = order_status_check_rollup_entries(entries)
    latest_by_name: dict[str, str] = {}
    for idx, c in ordered:
        key = str(c.get("name") or c.get("context") or f"pr-gate-{idx}").strip().lower()
        latest_by_name[key] = str(c.get("conclusion") or c.get("status") or c.get("state") or "").strip().upper()
    return bool(latest_by_name) and all(
        st in _PR_GATE_ROLLUP_NON_FAILING_STATES and st not in _PR_GATE_ROLLUP_FAILING_STATES
        for st in latest_by_name.values()
    )


def is_stale_rerun_enabled(*, env: Mapping[str, str] | None = None) -> bool:
    """Return whether stale pr-gate auto-rerun is enabled (Fail-Closed on invalid values)."""
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(
        OWNER_GATE_STALE_RERUN_ENABLED_ENV,
        default=True,
        env=env,
        on_invalid="false",
        log_prefix="[owner-gate]",
    )


def resolve_stale_rerun_max_per_head(
    explicit: int | None = None, *, env: Mapping[str, str] | None = None,
) -> int:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env

    return parse_bounded_int_env(
        OWNER_GATE_STALE_RERUN_MAX_PER_HEAD_ENV,
        DEFAULT_STALE_RERUN_MAX_PER_HEAD,
        min_value=MIN_STALE_RERUN_MAX_PER_HEAD,
        max_value=MAX_STALE_RERUN_MAX_PER_HEAD,
        explicit=explicit,
        env=env,
    )


def resolve_default_session_verifier(
    repo: str,
    *,
    session_db: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> Callable[[dict[str, str], str], tuple[bool, str]] | None:
    """Resolve read-only SQLite provenance verifier for production auto-merge (None if DB absent -> Fail-Closed)."""
    from scripts.ci.release_train_evidence import DEFAULT_SESSION_DB, make_sqlite_session_verifier

    src = os.environ if env is None else env
    raw_db = (
        str(session_db).strip()
        if (session_db is not None and str(session_db).strip())
        else str(src.get("AIMBA_SESSION_DB") or DEFAULT_SESSION_DB).strip()
    )
    if not raw_db:
        return None
    db_path = Path(raw_db)
    if not db_path.is_file():
        return None
    return make_sqlite_session_verifier(db_path, repo=repo)


def resolve_latest_valid_review_evidence_created_at(
    comments: Sequence[Mapping[str, Any]],
    head_sha: str,
    *,
    repo: str,
    pr_number: int,
    repo_root: Path | None = None,
    base_sha: str | None = None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    session_db: Path | str | None = None,
) -> str | None:
    """Return the latest createdAt among comments passing verify_review_evidence for head_sha."""
    from scripts.ci.release_train_common import parse_iso_utc as _parse_iso_utc
    from scripts.ci.release_train_evidence import verify_review_evidence

    eff_verifier = session_verifier
    if eff_verifier is None and session_db is not None:
        db_str = str(session_db).strip()
        if db_str and Path(db_str).is_file():
            eff_verifier = resolve_default_session_verifier(repo, session_db=db_str)
    if eff_verifier is None:
        return None
    best_dt = None
    best_ts: str | None = None
    for comment in comments or ():
        if not isinstance(comment, Mapping):
            continue
        body = str(comment.get("body") or "")
        if "AIMBA_REVIEW_EVIDENCE" not in body:
            continue
        raw_ts = str(comment.get("createdAt") or comment.get("created_at") or "").strip()
        ts_dt = _parse_iso_utc(raw_ts)
        if ts_dt is None:
            continue
        ok, _ = verify_review_evidence(
            [body], head_sha, session_verifier=eff_verifier, pr_number=pr_number,
            repo=repo, repo_root=repo_root, base_sha=base_sha,
        )
        if ok and (best_dt is None or ts_dt > best_dt):
            best_dt, best_ts = ts_dt, raw_ts
    return best_ts


def compute_evidence_anchor_ts(
    receipt_created_at: str | None,
    latest_valid_evidence_created_at: str | None,
) -> str | None:
    """Return max(receipt_created_at, latest_valid_evidence_created_at) using UTC timestamps."""
    from scripts.ci.release_train_common import parse_iso_utc as _parse_iso_utc

    r_ts = (receipt_created_at or "").strip() or None
    e_ts = (latest_valid_evidence_created_at or "").strip() or None
    r_dt = _parse_iso_utc(r_ts) if r_ts else None
    e_dt = _parse_iso_utc(e_ts) if e_ts else None
    if r_dt is not None and e_dt is not None:
        return e_ts if e_dt > r_dt else r_ts
    if e_dt is not None:
        return e_ts
    return r_ts if r_dt is not None else None


def _stale_rerun_head_key(repo: str, pr_number: int, head_sha: str) -> str:
    return f"{repo.strip().lower()}#{int(pr_number)}:{head_sha.strip().lower()}"


def _is_stale_rerun_anchor_covered(prev_anchor: str, cur_anchor: str) -> bool:
    """Return True when cur_anchor is covered by prev_anchor (UTC time order with string fallback)."""
    from scripts.ci.release_train_common import parse_iso_utc as _parse_iso_utc

    prev_s = str(prev_anchor or "").strip()
    cur_s = str(cur_anchor or "").strip()
    if not prev_s:
        return False
    prev_dt = _parse_iso_utc(prev_s)
    cur_dt = _parse_iso_utc(cur_s)
    if prev_dt is not None and cur_dt is not None:
        return cur_dt <= prev_dt
    return prev_s == cur_s


def check_stale_rerun_eligibility_with_lock(
    attempt_state_path: Path,
    repo: str,
    pr_number: int,
    head_sha: str,
    run_id: int | str,
    anchor_ts: str,
    *,
    max_per_head: int,
    lock_fn: Callable[..., Any],
) -> tuple[bool, str, int]:
    """Check idempotency and per-head cap for stale pr-gate reruns under file lock."""
    from scripts.ci.release_train_common import resolve_owner_gate_lock_timeout_seconds as _resolve_owner_gate_lock_timeout_seconds

    head_key = _stale_rerun_head_key(repo, pr_number, head_sha)
    try:
        with lock_fn(attempt_state_path, timeout_seconds=_resolve_owner_gate_lock_timeout_seconds()):
            if not attempt_state_path.exists():
                return True, "ok", 0
            raw = json.loads(attempt_state_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return False, "state_error", 0
            sr_map = raw.get(STALE_RERUNS_STATE_KEY)
            entry = sr_map.get(head_key) if isinstance(sr_map, Mapping) else None
            if not isinstance(entry, Mapping):
                return True, "ok", 0
            count = int(entry.get("count") or 0)
            runs = entry.get("runs") if isinstance(entry.get("runs"), Mapping) else {}
            if str(run_id) in runs and _is_stale_rerun_anchor_covered(str(runs.get(str(run_id)) or ""), str(anchor_ts or "")):
                return False, "already_rerun", count
            if count >= max_per_head:
                return False, "cap_reached", count
            return True, "ok", count
    except (OSError, json.JSONDecodeError, TimeoutError, ValueError) as exc:
        print(f"[owner-gate] WARNING: stale rerun state check failed for {head_key} (fail-closed): {exc}", file=sys.stderr)
        return False, "state_error", 0


def _prune_stale_reruns_map(
    sr_map: Mapping[str, Any],
    *,
    now_ts: float,
    ttl_seconds: float = STALE_RERUNS_TTL_SECONDS,
    max_entries: int = STALE_RERUNS_MAX_ENTRIES,
) -> dict[str, Any]:
    """Bound _stale_reruns by TTL (default 30d) and entry count (default 500) using updated_at."""
    cutoff = float(now_ts) - max(0.0, float(ttl_seconds))
    kept: list[tuple[float, str, dict[str, Any]]] = []
    for key, val in sr_map.items():
        if not isinstance(val, Mapping):
            continue
        try:
            updated_at = float(val.get("updated_at") or 0.0)
        except (TypeError, ValueError):
            updated_at = 0.0
        if updated_at < cutoff:
            continue
        kept.append((updated_at, str(key), dict(val)))
    cap = max(1, int(max_entries))
    if len(kept) > cap:
        kept.sort(key=lambda item: (item[0], item[1]), reverse=True)
        kept = kept[:cap]
    return {key: val for _, key, val in kept}


def record_stale_rerun_success_with_lock(
    attempt_state_path: Path,
    repo: str,
    pr_number: int,
    head_sha: str,
    run_id: int | str,
    anchor_ts: str,
    *,
    lock_fn: Callable[..., Any],
    now_fn: Callable[[], float] = time.time,
    ttl_seconds: float = STALE_RERUNS_TTL_SECONDS,
    max_entries: int = STALE_RERUNS_MAX_ENTRIES,
) -> int:
    """Atomically persist a successful stale pr-gate rerun under file lock."""
    from scripts.ci.release_train_common import (
        resolve_owner_gate_lock_timeout_seconds as _resolve_owner_gate_lock_timeout_seconds,
        save_json_atomic as _save_attempt_state_atomic,
    )

    head_key = _stale_rerun_head_key(repo, pr_number, head_sha)
    now_ts = float(now_fn())
    with lock_fn(attempt_state_path, timeout_seconds=_resolve_owner_gate_lock_timeout_seconds()):
        state: dict[str, Any] = {}
        if attempt_state_path.exists():
            raw = json.loads(attempt_state_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                state = raw
        sr_map = dict(state.get(STALE_RERUNS_STATE_KEY)) if isinstance(state.get(STALE_RERUNS_STATE_KEY), dict) else {}
        entry = dict(sr_map.get(head_key)) if isinstance(sr_map.get(head_key), Mapping) else {}
        runs = dict(entry.get("runs")) if isinstance(entry.get("runs"), Mapping) else {}
        new_count = int(entry.get("count") or 0) + 1
        runs[str(run_id)] = str(anchor_ts or "")
        entry.update(count=new_count, runs=runs, last_anchor_ts=str(anchor_ts or ""), last_run_id=int(run_id), updated_at=now_ts)
        sr_map[head_key] = entry
        state[STALE_RERUNS_STATE_KEY] = _prune_stale_reruns_map(
            sr_map, now_ts=now_ts, ttl_seconds=ttl_seconds, max_entries=max_entries,
        )
        _save_attempt_state_atomic(attempt_state_path, state)
        return new_count


def _select_stale_failed_run_id(
    data: Any,
    *,
    only_before_created_at: str | None,
) -> int | None:
    """Return latest failed completed pr-gate run_id older than only_before_created_at."""
    from scripts.ci.release_train_common import effective_run_dt as _effective_run_dt, parse_iso_utc as _parse_iso_utc

    runs = [item for item in (data if isinstance(data, list) else ()) if isinstance(item, dict) and item.get("databaseId")]
    if not runs:
        return None
    runs.sort(key=lambda r: (str(r.get("startedAt") or r.get("createdAt") or ""), int(r.get("databaseId") or 0)), reverse=True)
    latest = runs[0]
    if str(latest.get("conclusion") or "").lower() != "failure":
        return None
    raw_status = str(latest.get("status") or "").strip().lower()
    if raw_status and raw_status != "completed":
        return None
    if only_before_created_at is not None:
        run_dt, receipt_dt = _effective_run_dt(latest), _parse_iso_utc(only_before_created_at)
        if run_dt is None or receipt_dt is None or run_dt >= receipt_dt:
            return None
    return int(latest["databaseId"])


def run_stale_pr_gate_rerun(
    repo: str,
    head_sha: str,
    *,
    workflow_name: str,
    gh_json_fn: Callable[..., Any],
    write_fn: Callable[..., Any],
    run_fn: Callable[..., Any],
    lock_fn: Callable[..., Any],
    only_before_created_at: str | None = None,
    abort_event: threading.Event | None = None,
    pr_number: int | None = None,
    attempt_state_path: Path | None = None,
    max_per_head: int | None = None,
) -> int:
    """Idempotently rerun a stale failed pr-gate workflow run with persistent per-head cap."""
    if not is_stale_rerun_enabled():
        return 0
    data = gh_json_fn([
        "run", "list", "--repo", repo, "--workflow", workflow_name,
        "--commit", head_sha, "--json", "databaseId,conclusion,status,createdAt,startedAt",
    ])
    run_id = _select_stale_failed_run_id(data, only_before_created_at=only_before_created_at)
    if run_id is None:
        return 0
    anchor_label = str(
        only_before_created_at
        or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    eff_max = resolve_stale_rerun_max_per_head(max_per_head)
    track_state = attempt_state_path is not None and pr_number is not None
    if track_state:
        assert attempt_state_path is not None and pr_number is not None
        allowed, reason, cur_count = check_stale_rerun_eligibility_with_lock(
            attempt_state_path, repo, pr_number, head_sha, run_id, anchor_label,
            max_per_head=eff_max, lock_fn=lock_fn,
        )
        if not allowed:
            if reason == "cap_reached":
                print(
                    f"[owner-gate] event=stale_check_rerun_cap_reached pr=#{pr_number} head={head_sha[:12]} "
                    f"run_id={run_id} anchor_ts={anchor_label} count={cur_count}/{eff_max}",
                    file=sys.stderr,
                )
            return 0
    proc = write_fn(
        ["gh", "run", "rerun", str(run_id), "--repo", repo, "--failed"],
        timeout=30, run_fn=run_fn, abort_event=abort_event,
    )
    if proc.returncode != 0:
        return 0
    if track_state:
        assert attempt_state_path is not None and pr_number is not None
        new_count = record_stale_rerun_success_with_lock(
            attempt_state_path, repo, pr_number, head_sha, run_id, anchor_label, lock_fn=lock_fn,
        )
        print(
            f"[owner-gate] event=stale_check_rerun pr=#{pr_number} head={head_sha[:12]} "
            f"run_id={run_id} anchor_ts={anchor_label} attempt={new_count}/{eff_max}",
            file=sys.stderr,
        )
    return 1
