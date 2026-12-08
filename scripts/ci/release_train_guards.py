"""Minimal, fail-closed incremental guard for aimba-release-train.

Provides only the non-duplicative increment missing from aimba-release-train:
- FileETagCache + build_conditional_headers: flock-protected disk ETag cache for HTTP 304 polls.
"""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import tempfile
import threading
from typing import Callable, Mapping, Optional, TypeVar

_T = TypeVar("_T")
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}


def _get_thread_lock(lock_path: Path) -> threading.Lock:
    key = lock_path.resolve(strict=False)
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


class FileETagCache:
    """Disk-persisted JSON ETag cache guarded by thread lock + fcntl.flock for short-lived systemd runs."""

    def __init__(self, cache_path: str | Path) -> None:
        self.cache_path = Path(cache_path)
        self._lock_path = self.cache_path.with_name(f"{self.cache_path.name}.lock")

    def _read_unlocked(self) -> dict[str, str]:
        if not self.cache_path.exists():
            return {}
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}

    def _write_unlocked(self, data: Mapping[str, str]) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(dict(data), sort_keys=True)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self.cache_path.parent,
                prefix=f".{self.cache_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tf:
                tmp_path = Path(tf.name)
                tf.write(payload)
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_path, self.cache_path)
        except BaseException:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

    def _with_lock(self, lock_mode: int, fn: Callable[[], _T]) -> _T:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        thread_lock = _get_thread_lock(self._lock_path)
        thread_lock.acquire()
        try:
            with self._lock_path.open("a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), lock_mode)
                try:
                    return fn()
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        finally:
            thread_lock.release()

    def get(self, key: str) -> Optional[str]:
        if not key:
            return None
        return self._with_lock(fcntl.LOCK_SH, lambda: self._read_unlocked().get(key))

    def set(self, key: str, etag: Optional[str]) -> None:
        if not key or not etag or not etag.strip():
            return
        cleaned = etag.strip()

        def _put() -> None:
            data = self._read_unlocked()
            data[key] = cleaned
            self._write_unlocked(data)

        self._with_lock(fcntl.LOCK_EX, _put)

    def delete(self, key: str) -> None:
        if not key:
            return

        def _rm() -> None:
            if not self.cache_path.exists():
                return
            data = self._read_unlocked()
            if data.pop(key, None) is not None:
                self._write_unlocked(data)

        self._with_lock(fcntl.LOCK_EX, _rm)


def build_conditional_headers(
    base_headers: Optional[Mapping[str, str]] = None, *, etag: Optional[str] = None
) -> dict[str, str]:
    """Attach If-None-Match when an ETag is cached to enable HTTP 304 zero-quota polls."""
    headers = dict(base_headers or {})
    if etag and etag.strip():
        headers["If-None-Match"] = etag.strip()
    return headers
