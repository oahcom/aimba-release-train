"""L0 symlink-safe, flock-serialized, fail-closed atomic JSON state I/O helpers."""
from __future__ import annotations

import contextlib, errno, fcntl, json, os, stat, tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, TypeVar, Union

PathLike = Union[str, Path]
T = TypeVar("T")
_DEFAULT_MAX_STATE_BYTES = 1_048_576
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


class StateIOError(RuntimeError):
    """Fail-closed error raised on corrupt, oversized, or non-regular state files."""

def _reject_symlink_or_non_regular(target: Path) -> None:
    try:
        st = os.lstat(str(target))
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(target))
    if not stat.S_ISREG(st.st_mode):
        raise StateIOError(f"Refusing non-regular state file: {target}")

def _fsync_parent_dir(parent_dir: Path) -> None:
    dir_fd = os.open(str(parent_dir), os.O_RDONLY | _O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

def open_nofollow_lock_file(lock_path: PathLike, mode: int = 0o600) -> int:
    """Open or create a 0o600 regular lock file with O_NOFOLLOW (never truncates)."""
    target_lock = Path(lock_path)
    target_lock.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(target_lock), os.O_CREAT | os.O_RDWR | _O_NOFOLLOW, mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StateIOError(f"Refusing non-regular lock file: {target_lock}")
        os.fchmod(fd, mode)
    except BaseException:
        os.close(fd)
        raise
    return fd

def companion_lock_path(state_path: PathLike) -> Path:
    """Return the Tier-2 companion lock path `<state_path>.lock`."""
    return Path(f"{os.fspath(state_path)}.lock")

@contextlib.contextmanager
def locked_state_file(state_path: PathLike, *, shared: bool = False) -> Iterator[int]:
    """Serialize access to `state_path` via flock on its `<state_path>.lock` companion."""
    lock_fd = open_nofollow_lock_file(companion_lock_path(state_path))
    locked = False
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        locked = True
        yield lock_fd
    finally:
        if locked:
            try: fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError: pass
        os.close(lock_fd)

def read_text_nofollow(file_path: PathLike, *, max_bytes: int = _DEFAULT_MAX_STATE_BYTES) -> Optional[str]:
    """Read a bounded UTF-8 regular file with O_NOFOLLOW; return None if absent."""
    target = Path(file_path)
    try:
        fd = os.open(str(target), os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StateIOError(f"Refusing non-regular state file: {target}")
        chunks, remaining = [], max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk: break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise StateIOError(f"State file exceeds {max_bytes} bytes: {target}")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StateIOError(f"Invalid UTF-8 in state file {target}: {exc}") from exc

def read_json_object_nofollow(file_path: PathLike, *, max_bytes: int = _DEFAULT_MAX_STATE_BYTES) -> Optional[Dict[str, Any]]:
    """Read a JSON object with O_NOFOLLOW; Fail-Closed with StateIOError on corruption."""
    text = read_text_nofollow(file_path, max_bytes=max_bytes)
    if text is None:
        return None
    try:
        parsed = json.loads(text)
    except Exception as exc:
        raise StateIOError(f"Corrupt JSON state file {file_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise StateIOError(f"Expected JSON object in state file {file_path}, got {type(parsed).__name__}")
    return parsed

def write_json_atomic(
    file_path: PathLike, payload: Dict[str, Any], *,
    indent: Optional[int] = None, sort_keys: bool = True, ensure_ascii: bool = True,
) -> Path:
    """Atomically write a 0o600 JSON object with symlink refusal, fsync, replace, and dir fsync."""
    if not isinstance(payload, dict):
        raise StateIOError(f"Refusing to write non-object JSON payload to {file_path}")
    target = Path(file_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    _reject_symlink_or_non_regular(target)
    serialized = json.dumps(payload, indent=indent, sort_keys=sort_keys, ensure_ascii=ensure_ascii)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    fd_owned = True
    try:
        os.fchmod(tmp_fd, 0o600)
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fd_owned = False
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        _reject_symlink_or_non_regular(target)
        os.replace(tmp_name, target)
    except BaseException:
        if fd_owned:
            try: os.close(tmp_fd)
            except OSError: pass
        try: os.unlink(tmp_name)
        except OSError: pass
        raise
    _fsync_parent_dir(target.parent)
    return target

def rmw_json_object(
    file_path: PathLike, mutator: Callable[[Dict[str, Any]], T], *,
    indent: Optional[int] = None, sort_keys: bool = True, ensure_ascii: bool = True,
    max_bytes: int = _DEFAULT_MAX_STATE_BYTES, write_when: Optional[Callable[[T], bool]] = None,
) -> T:
    """Execute a flock-serialized Fail-Closed read-modify-write on a JSON object state file."""
    with locked_state_file(file_path, shared=False):
        loaded = read_json_object_nofollow(file_path, max_bytes=max_bytes)
        state: Dict[str, Any] = {} if loaded is None else loaded
        result = mutator(state)
        if write_when is None or write_when(result):
            write_json_atomic(file_path, state, indent=indent, sort_keys=sort_keys, ensure_ascii=ensure_ascii)
        return result
