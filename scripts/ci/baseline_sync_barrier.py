"""Causal baseline sync barrier for aimba-release-train (fail-closed exit_code=7)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import tempfile
import threading
from typing import Callable, Optional, TypeVar

EXIT_CODE_BASELINE_MISMATCH = 7
_T = TypeVar("_T")
_STATE_FIELDS = ("repo", "last_sync_attempt_at", "last_sync_success_at", "last_sync_error", "last_synced_sha")
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _normalize_sha(sha: Optional[str]) -> Optional[str]:
    if not isinstance(sha, str):
        return None
    cleaned = sha.strip()
    if not _HEX_SHA_RE.fullmatch(cleaned):
        return None
    return cleaned.lower()


def _resolve_lock_path(state_path: Path, lock_path: Optional[str | Path]) -> Path:
    return Path(lock_path) if lock_path is not None else state_path.with_name(f"{state_path.name}.lock")


def _get_thread_lock(lock_path: Path) -> threading.Lock:
    key = lock_path.resolve(strict=False)
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@dataclass(frozen=True)
class BaselineSyncState:
    repo: str
    last_sync_attempt_at: Optional[str] = None
    last_sync_success_at: Optional[str] = None
    last_sync_error: Optional[str] = None
    last_synced_sha: Optional[str] = None

    def to_dict(self) -> dict[str, Optional[str]]:
        return asdict(self)


@dataclass(frozen=True)
class BaselineSyncDiagnostic:
    repo: str
    remote_sha: str
    local_sha: Optional[str]
    last_sync_attempt_at: Optional[str]
    last_sync_success_at: Optional[str]
    last_sync_error: Optional[str]
    on_demand_refresh_triggered: bool
    reason: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class BaselineSyncResult:
    repo: str
    head_sha: str
    refreshed: bool
    diagnostic: BaselineSyncDiagnostic


class BaselineStateError(RuntimeError):
    """Fail-closed error raised when the sync state JSON file is corrupted."""

    def __init__(self, state_path: Path, detail: str) -> None:
        self.state_path = state_path
        self.detail = detail
        super().__init__(f"Fail-Closed corrupted baseline sync state ({state_path}): {detail}")


class BaselineHeadMismatchError(RuntimeError):
    """Fail-closed error (exit_code=7) carrying structured sync diagnostics."""

    def __init__(self, diagnostic: BaselineSyncDiagnostic, *, exit_code: int = EXIT_CODE_BASELINE_MISMATCH) -> None:
        self.exit_code = exit_code
        self.diagnostic = diagnostic
        payload = json.dumps(diagnostic.to_dict(), sort_keys=True, ensure_ascii=False)
        super().__init__(
            f"chatgpt_eval_dispatch: Fail-Closed baseline head_sha mismatch "
            f"({diagnostic.remote_sha} != {diagnostic.local_sha}) "
            f"[exit_code={exit_code}] diagnostic={payload}"
        )


def _with_file_lock(lock_path: Path, lock_mode: int, fn: Callable[[], _T]) -> _T:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    thread_lock = _get_thread_lock(lock_path)
    thread_lock.acquire()
    try:
        with lock_path.open("a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), lock_mode)
            try:
                return fn()
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    finally:
        thread_lock.release()


def _read_state_unlocked(state_path: Path, default_repo: str) -> BaselineSyncState:
    if not state_path.exists():
        return BaselineSyncState(repo=default_repo)
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise BaselineStateError(state_path, f"invalid JSON ({exc})") from exc
    if not isinstance(raw, dict):
        raise BaselineStateError(state_path, f"expected JSON object, got {type(raw).__name__}")
    missing = [field for field in _STATE_FIELDS if field not in raw]
    if missing:
        raise BaselineStateError(state_path, f"missing required fields: {', '.join(missing)}")
    for field in _STATE_FIELDS:
        val = raw[field]
        if val is not None and not isinstance(val, str):
            raise BaselineStateError(state_path, f"field '{field}' must be str or null")
    repo_val = raw["repo"]
    if not isinstance(repo_val, str) or not repo_val.strip():
        raise BaselineStateError(state_path, "field 'repo' must be a non-empty string")
    return BaselineSyncState(
        repo=repo_val.strip(),
        last_sync_attempt_at=raw["last_sync_attempt_at"],
        last_sync_success_at=raw["last_sync_success_at"],
        last_sync_error=raw["last_sync_error"],
        last_synced_sha=raw["last_synced_sha"],
    )


def _write_state_unlocked(state_path: Path, state: BaselineSyncState) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state.to_dict(), sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=state_path.parent,
            prefix=f".{state_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(payload)
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, state_path)
    except BaseException:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def read_sync_state(
    state_path: str | Path, *, default_repo: str = "", lock_path: Optional[str | Path] = None
) -> BaselineSyncState:
    path = Path(state_path)
    return _with_file_lock(_resolve_lock_path(path, lock_path), fcntl.LOCK_SH, lambda: _read_state_unlocked(path, default_repo))


def write_sync_state(
    state_path: str | Path, state: BaselineSyncState, *, lock_path: Optional[str | Path] = None
) -> None:
    path = Path(state_path)
    _with_file_lock(_resolve_lock_path(path, lock_path), fcntl.LOCK_EX, lambda: _write_state_unlocked(path, state))


def _diag(
    repo: str, remote_sha: str, local_sha: Optional[str], state: BaselineSyncState, refreshed: bool, reason: str
) -> BaselineSyncDiagnostic:
    return BaselineSyncDiagnostic(
        repo, remote_sha, local_sha,
        state.last_sync_attempt_at, state.last_sync_success_at, state.last_sync_error,
        refreshed, reason,
    )


def ensure_baseline_head_aligned(
    repo: str,
    *,
    get_local_sha: Callable[[str], Optional[str]],
    get_remote_sha: Callable[[str], str],
    refresh_fn: Callable[[str], None],
    state_path: str | Path,
    lock_path: Optional[str | Path] = None,
    now_fn: Callable[[], datetime] = _utc_now,
) -> BaselineSyncResult:
    """Verify local baseline SHA equals remote main SHA with at most 1 locked refresh."""
    if not isinstance(repo, str) or not repo.strip():
        raise ValueError("repo must be a non-empty string")
    target = repo.strip()
    remote_sha = _normalize_sha(get_remote_sha(target))
    if not remote_sha:
        raise ValueError(f"remote head_sha for '{target}' must be a valid 40-char hex SHA")

    spath = Path(state_path)
    lpath = _resolve_lock_path(spath, lock_path)
    local_sha = _normalize_sha(get_local_sha(target))
    if local_sha == remote_sha:
        state = read_sync_state(spath, default_repo=target, lock_path=lpath)
        return BaselineSyncResult(target, remote_sha, False, _diag(target, remote_sha, local_sha, state, False, "already_aligned"))

    def _locked_barrier() -> BaselineSyncResult:
        state = _read_state_unlocked(spath, target)
        cur_local = _normalize_sha(get_local_sha(target))
        if cur_local == remote_sha:
            return BaselineSyncResult(target, remote_sha, False, _diag(target, remote_sha, cur_local, state, False, "aligned_by_concurrent_refresh"))

        attempt_ts = now_fn().astimezone(timezone.utc).isoformat()
        try:
            refresh_fn(target)
        except Exception as exc:
            err_state = BaselineSyncState(target, attempt_ts, state.last_sync_success_at, f"{type(exc).__name__}: {exc}", state.last_synced_sha)
            _write_state_unlocked(spath, err_state)
            raise BaselineHeadMismatchError(_diag(target, remote_sha, cur_local, err_state, True, "sync_pipeline_error")) from exc

        post_local = _normalize_sha(get_local_sha(target))
        if post_local == remote_sha:
            ok_state = BaselineSyncState(target, attempt_ts, now_fn().astimezone(timezone.utc).isoformat(), None, post_local)
            _write_state_unlocked(spath, ok_state)
            return BaselineSyncResult(target, post_local, True, _diag(target, remote_sha, post_local, ok_state, True, "aligned_after_on_demand_refresh"))

        bad_state = BaselineSyncState(target, attempt_ts, state.last_sync_success_at, f"post_refresh_mismatch: remote={remote_sha} local={post_local}", state.last_synced_sha)
        _write_state_unlocked(spath, bad_state)
        raise BaselineHeadMismatchError(_diag(target, remote_sha, post_local, bad_state, True, "post_refresh_head_sha_mismatch"))

    return _with_file_lock(lpath, fcntl.LOCK_EX, _locked_barrier)
