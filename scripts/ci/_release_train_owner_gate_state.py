#!/usr/bin/env python3
"""Config & atomic attempt-state helpers for release_train_pr_owner_gate."""
from __future__ import annotations

import json
import math
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping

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
            if isinstance(raw_prior, bool):
                return False
            try:
                prior_count = int(raw_prior)
            except (TypeError, ValueError):
                return False
            if prior_count < 0:
                return False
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
