"""Cross-repo SQLite lease-based global evaluation concurrency pool (Fail-Closed)."""
from __future__ import annotations

import contextlib
import errno
import math
import os
import sqlite3
import stat
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

DEFAULT_EVAL_SLOTS_DB_PATH = "/var/lib/aimba-release-train/eval_slots.sqlite3"
EVAL_SLOTS_DB_PATH_ENV = "AIMBA_EVAL_SLOTS_DB_PATH"
GLOBAL_EVAL_MAX_CONCURRENCY_ENV = "AIMBA_GLOBAL_EVAL_MAX_CONCURRENCY"
EVAL_SLOT_WAIT_TIMEOUT_ENV = "AIMBA_EVAL_SLOT_WAIT_TIMEOUT_SECONDS"
EVAL_SLOT_LEASE_ENV = "AIMBA_EVAL_SLOT_LEASE_SECONDS"
EVAL_SLOT_POLL_ENV = "AIMBA_EVAL_SLOT_POLL_SECONDS"

DEFAULT_MAX_CONCURRENCY = 3
MIN_MAX_CONCURRENCY = 1
MAX_MAX_CONCURRENCY = 8

DEFAULT_WAIT_TIMEOUT_SECONDS = 180
MIN_WAIT_TIMEOUT_SECONDS = 10
MAX_WAIT_TIMEOUT_SECONDS = 1800

DEFAULT_LEASE_SECONDS = 600
MIN_LEASE_SECONDS = 30
MAX_LEASE_SECONDS = 3600

DEFAULT_POLL_SECONDS = 0.5
MIN_POLL_SECONDS = 0.05
MAX_POLL_SECONDS = 10.0

_BUSY_TIMEOUT_MS = 15000
_MIN_WAITER_LEASE_SECONDS = (_BUSY_TIMEOUT_MS / 1000.0) + 15.0
_THREAD_HELD_SLOTS = threading.local()


def is_eval_slot_held_by_thread(db_path: Path, repo: str) -> bool:
    """Return True if the current thread already holds an eval slot for (db_path, repo)."""
    held: set[tuple[str, str]] = getattr(_THREAD_HELD_SLOTS, "keys", set())
    return (os.path.normpath(str(db_path)), repo.strip().lower()) in held


def _start_lease_heartbeat(
    lease: EvalSlotLease,
    *,
    lease_seconds: float,
    interval_seconds: float,
    stop_event: threading.Event,
    stop_requested_fn: Optional[Callable[[], bool]],
    clock_fn: Callable[[], float],
    lease_lost_event: Optional[threading.Event] = None,
) -> threading.Thread:
    def _beat() -> None:
        while not stop_event.wait(interval_seconds):
            if stop_requested_fn is not None and stop_requested_fn():
                return
            try:
                if not renew_eval_slot(lease, lease_seconds=lease_seconds, clock_fn=clock_fn):
                    print(f"[eval-pool] ERROR: lease lost slot={lease.slot_id} repo={lease.repo}", file=sys.stderr)
                    if lease_lost_event is not None:
                        lease_lost_event.set()
                    return
            except (EvalSlotError, sqlite3.Error, OSError) as exc:
                print(f"[eval-pool] ERROR: lease renew failed slot={lease.slot_id}: {type(exc).__name__}: {exc}", file=sys.stderr)
                if lease_lost_event is not None:
                    lease_lost_event.set()
                return

    t = threading.Thread(target=_beat, name=f"eval-slot-renew-{lease.slot_id}", daemon=True)
    t.start()
    return t
_DB_FILE_MODE = 0o600
_SIDECARS = ("", "-wal", "-shm", "-journal")
_RETRYABLE_SQLITE_MARKERS = ("locked", "busy")


class EvalSlotError(RuntimeError):
    """Base error for cross-repo evaluation concurrency pool failures."""


class EvalSlotConfigError(EvalSlotError):
    """Raised Fail-Closed on invalid pool environment configuration or unsafe DB path."""


class EvalSlotTimeoutError(EvalSlotError):
    """Raised when waiting for a global evaluation slot exceeds the configured timeout."""


class EvalSlotCancelledError(EvalSlotError):
    """Raised when stop_requested_fn signals cancellation while waiting for a slot."""


@dataclass(frozen=True)
class EvalPoolConfig:
    db_path: Path
    max_concurrency: int
    wait_timeout_seconds: int
    lease_seconds: int
    poll_seconds: float


@dataclass(frozen=True)
class EvalSlotLease:
    db_path: Path
    slot_id: int
    holder_token: str
    repo: str
    pid: int
    owner_label: str
    acquired_at: float
    lease_expires_at: float
    lease_lost: threading.Event = field(default_factory=threading.Event, compare=False, hash=False, repr=False)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _parse_bounded_int(env: Mapping[str, str], name: str, default: int, lo: int, hi: int) -> int:
    raw = str(env.get(name, "") or "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError as exc:
        raise EvalSlotConfigError(f"Invalid integer for {name}={raw!r}") from exc
    if val < lo or val > hi:
        raise EvalSlotConfigError(f"{name}={val} out of bounds [{lo}, {hi}]")
    return val


def _parse_bounded_float(env: Mapping[str, str], name: str, default: float, lo: float, hi: float) -> float:
    raw = str(env.get(name, "") or "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError as exc:
        raise EvalSlotConfigError(f"Invalid float for {name}={raw!r}") from exc
    if not math.isfinite(val) or val < lo or val > hi:
        raise EvalSlotConfigError(f"{name}={val!r} out of bounds [{lo}, {hi}]")
    return val


def _validate_repo_slug(repo: str) -> str:
    norm = str(repo or "").strip()
    if not norm or _has_control_chars(norm):
        raise EvalSlotConfigError(f"Invalid repo identifier for eval slot: {repo!r}")
    return norm


def resolve_eval_pool_config(env: Optional[Mapping[str, str]] = None) -> EvalPoolConfig:
    """Resolve and strictly bound global evaluation concurrency pool settings."""
    eff_env = os.environ if env is None else env
    raw_path = str(eff_env.get(EVAL_SLOTS_DB_PATH_ENV, "") or "").strip() or DEFAULT_EVAL_SLOTS_DB_PATH
    if _has_control_chars(raw_path):
        raise EvalSlotConfigError(f"Control characters forbidden in {EVAL_SLOTS_DB_PATH_ENV}")
    db_path = Path(raw_path)
    if not db_path.is_absolute() or ".." in db_path.parts or not db_path.name:
        raise EvalSlotConfigError(f"{EVAL_SLOTS_DB_PATH_ENV} must be a safe absolute file path: {raw_path!r}")
    return EvalPoolConfig(
        db_path=db_path,
        max_concurrency=_parse_bounded_int(
            eff_env, GLOBAL_EVAL_MAX_CONCURRENCY_ENV, DEFAULT_MAX_CONCURRENCY, MIN_MAX_CONCURRENCY, MAX_MAX_CONCURRENCY
        ),
        wait_timeout_seconds=_parse_bounded_int(
            eff_env, EVAL_SLOT_WAIT_TIMEOUT_ENV, DEFAULT_WAIT_TIMEOUT_SECONDS, MIN_WAIT_TIMEOUT_SECONDS, MAX_WAIT_TIMEOUT_SECONDS
        ),
        lease_seconds=_parse_bounded_int(
            eff_env, EVAL_SLOT_LEASE_ENV, DEFAULT_LEASE_SECONDS, MIN_LEASE_SECONDS, MAX_LEASE_SECONDS
        ),
        poll_seconds=_parse_bounded_float(
            eff_env, EVAL_SLOT_POLL_ENV, DEFAULT_POLL_SECONDS, MIN_POLL_SECONDS, MAX_POLL_SECONDS
        ),
    )


def _check_parent_entry_lstat(name: str, *, parent: Path, dir_fd: Optional[int], euid: Optional[int]) -> None:
    try:
        st = os.lstat(name, dir_fd=dir_fd) if dir_fd is not None else os.lstat(parent / name)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise EvalSlotConfigError(f"Symlink rejected for eval slots file: {parent / name}")
    if not stat.S_ISREG(st.st_mode):
        raise EvalSlotConfigError(f"Non-regular file rejected for eval slots path: {parent / name}")
    if euid == 0 and st.st_uid != 0:
        raise EvalSlotConfigError(f"Eval slots file not owned by root: {parent / name} uid={st.st_uid}")


def _validate_ancestor_symlinks(path: Path) -> None:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                return
            cur = parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise EvalSlotConfigError(f"Symlink rejected in eval slots path: {cur}")
        parent = cur.parent
        if parent == cur:
            return
        cur = parent


def _validate_root_ancestor_chain(parent: Path) -> None:
    anc = parent
    while True:
        try:
            ast_st = os.lstat(anc)
        except FileNotFoundError:
            if anc.parent == anc:
                return
            anc = anc.parent
            continue
        if stat.S_ISLNK(ast_st.st_mode):
            raise EvalSlotConfigError(f"Symlink rejected in eval slots ancestor path: {anc}")
        if stat.S_ISDIR(ast_st.st_mode) and (ast_st.st_uid != 0 or (stat.S_IMODE(ast_st.st_mode) & 0o022)):
            raise EvalSlotConfigError(
                f"Eval slots ancestor directory must be root-owned and non-writable by group/other: {anc}"
            )
        if anc.parent == anc:
            return
        anc = anc.parent


def _validate_pool_db_path(db_path: Path, *, create_parent: bool) -> None:
    _validate_ancestor_symlinks(db_path)
    parent = db_path.parent
    euid_fn = getattr(os, "geteuid", None)
    euid = euid_fn() if callable(euid_fn) else None
    if euid == 0:
        _validate_root_ancestor_chain(parent)
    if create_parent:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _validate_ancestor_symlinks(parent)
    if not parent.is_dir():
        raise EvalSlotConfigError(f"Eval slots parent directory does not exist: {parent}")

    o_dir = getattr(os, "O_DIRECTORY", 0)
    o_nofol = getattr(os, "O_NOFOLLOW", 0)
    dir_fd: Optional[int] = None
    if os.name != "nt" and o_dir:
        try:
            dir_fd = os.open(str(parent), os.O_RDONLY | o_dir | o_nofol)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise EvalSlotConfigError(f"Symlink rejected for eval slots directory: {parent}") from exc
            raise
    try:
        if dir_fd is not None:
            pst = os.fstat(dir_fd)
            if not stat.S_ISDIR(pst.st_mode):
                raise EvalSlotConfigError(f"Eval slots parent is not a directory: {parent}")
            if euid == 0 and (pst.st_uid != 0 or (stat.S_IMODE(pst.st_mode) & 0o022)):
                raise EvalSlotConfigError(
                    f"Eval slots parent directory must be root-owned and non-writable by group/other: {parent}"
                )
        for suffix in _SIDECARS:
            _check_parent_entry_lstat(f"{db_path.name}{suffix}", parent=parent, dir_fd=dir_fd, euid=euid)
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


def _ensure_pool_file_mode(db_path: Path) -> None:
    for suffix in _SIDECARS:
        target = db_path.parent / f"{db_path.name}{suffix}"
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise EvalSlotConfigError(f"Unsafe eval slots file after open: {target}")
        if stat.S_IMODE(st.st_mode) != _DB_FILE_MODE:
            try:
                os.chmod(target, _DB_FILE_MODE)
            except OSError as exc:
                raise EvalSlotConfigError(f"Failed to secure eval slots file mode on {target}: {exc}") from exc


def _open_pool_connection(db_path: Path, *, create_parent: bool = True) -> sqlite3.Connection:
    _validate_pool_db_path(db_path, create_parent=create_parent)
    con = sqlite3.connect(str(db_path), timeout=_BUSY_TIMEOUT_MS / 1000.0, isolation_level=None)
    try:
        con.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        row = con.execute("PRAGMA journal_mode").fetchone()
        if not row or str(row[0]).strip().lower() != "wal":
            con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=FULL")
        con.execute(
            "CREATE TABLE IF NOT EXISTS eval_slots ("
            "  slot_id INTEGER PRIMARY KEY CHECK (slot_id >= 1),"
            "  holder_token TEXT NOT NULL UNIQUE,"
            "  repo TEXT NOT NULL,"
            "  pid INTEGER NOT NULL CHECK (pid > 0),"
            "  owner_label TEXT NOT NULL DEFAULT '',"
            "  acquired_at REAL NOT NULL,"
            "  lease_expires_at REAL NOT NULL"
            ")"
        )
        con.execute(
            "CREATE TABLE IF NOT EXISTS eval_slot_waiters ("
            "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  waiter_token TEXT NOT NULL UNIQUE,"
            "  repo TEXT NOT NULL,"
            "  pid INTEGER NOT NULL CHECK (pid > 0),"
            "  enqueued_at REAL NOT NULL,"
            "  lease_expires_at REAL NOT NULL"
            ")"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_eval_slots_exp ON eval_slots(lease_expires_at)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_eval_waiters_exp ON eval_slot_waiters(lease_expires_at)")
    except BaseException:
        con.close()
        raise
    _ensure_pool_file_mode(db_path)
    return con


def _is_retryable_sqlite_error(exc: sqlite3.OperationalError) -> bool:
    msg = str(exc).lower()
    return any(tok in msg for tok in _RETRYABLE_SQLITE_MARKERS)


def _purge_expired(con: sqlite3.Connection, now_epoch: float) -> None:
    con.execute("DELETE FROM eval_slots WHERE lease_expires_at <= ?", (now_epoch,))
    con.execute("DELETE FROM eval_slot_waiters WHERE lease_expires_at <= ?", (now_epoch,))


def _rollback_quietly(con: sqlite3.Connection) -> None:
    if con.in_transaction:
        with contextlib.suppress(sqlite3.Error):
            con.execute("ROLLBACK")


def _remove_waiter_best_effort(db_path: Path, waiter_token: str) -> None:
    try:
        con = _open_pool_connection(db_path, create_parent=False)
    except (EvalSlotError, sqlite3.Error, OSError):
        return
    try:
        con.execute("BEGIN IMMEDIATE")
        con.execute("DELETE FROM eval_slot_waiters WHERE waiter_token = ?", (waiter_token,))
        con.execute("COMMIT")
        _ensure_pool_file_mode(db_path)
    except (sqlite3.Error, EvalSlotError):
        _rollback_quietly(con)
    finally:
        con.close()


def _release_lease_best_effort(lease: EvalSlotLease) -> None:
    try:
        release_eval_slot(lease)
    except (EvalSlotError, sqlite3.Error, OSError) as exc:
        print(
            f"[eval-pool] WARNING: failed to release slot={lease.slot_id} repo={lease.repo} "
            f"error={type(exc).__name__}: {exc}",
            file=sys.stderr,
        )


def _attempt_claim_slot(
    con: sqlite3.Connection,
    *,
    db_path: Path,
    repo: str,
    owner_label: str,
    max_concurrency: int,
    lease_seconds: float,
    waiter_token: str,
    waiter_lease_seconds: float,
    now_epoch: float,
    non_blocking: bool = False,
    on_lease_committed: Optional[Callable[[EvalSlotLease], None]] = None,
) -> Optional[EvalSlotLease]:
    """Run one atomic FIFO acquire step; non_blocking=True never inserts into eval_slot_waiters."""
    con.execute("BEGIN IMMEDIATE")
    try:
        _purge_expired(con, now_epoch)
        if non_blocking:
            ahead_count = int(con.execute("SELECT COUNT(*) FROM eval_slot_waiters").fetchone()[0])
        else:
            row = con.execute("SELECT seq FROM eval_slot_waiters WHERE waiter_token = ?", (waiter_token,)).fetchone()
            if row is None:
                con.execute(
                    "INSERT INTO eval_slot_waiters(waiter_token, repo, pid, enqueued_at, lease_expires_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (waiter_token, repo, os.getpid(), now_epoch, now_epoch + waiter_lease_seconds),
                )
                my_seq = int(con.execute("SELECT seq FROM eval_slot_waiters WHERE waiter_token = ?", (waiter_token,)).fetchone()[0])
            else:
                my_seq = int(row[0])
                con.execute(
                    "UPDATE eval_slot_waiters SET lease_expires_at = ? WHERE waiter_token = ?",
                    (now_epoch + waiter_lease_seconds, waiter_token),
                )
            ahead_count = int(con.execute("SELECT COUNT(*) FROM eval_slot_waiters WHERE seq < ?", (my_seq,)).fetchone()[0])

        active_rows = con.execute("SELECT slot_id FROM eval_slots ORDER BY slot_id ASC").fetchall()
        used_ids = {int(r[0]) for r in active_rows}
        free_slots = max_concurrency - len(used_ids)
        if free_slots <= 0 or ahead_count >= free_slots:
            con.execute("COMMIT")
            _ensure_pool_file_mode(db_path)
            return None

        chosen_slot = next((sid for sid in range(1, max_concurrency + 1) if sid not in used_ids), None)
        if chosen_slot is None:
            con.execute("COMMIT")
            _ensure_pool_file_mode(db_path)
            return None

        holder_token = uuid.uuid4().hex
        expires_at = now_epoch + lease_seconds
        if not non_blocking:
            con.execute("DELETE FROM eval_slot_waiters WHERE waiter_token = ?", (waiter_token,))
        con.execute(
            "INSERT INTO eval_slots(slot_id, holder_token, repo, pid, owner_label, acquired_at, lease_expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (chosen_slot, holder_token, repo, os.getpid(), owner_label, now_epoch, expires_at),
        )
        con.execute("COMMIT")
        lease = EvalSlotLease(
            db_path=db_path,
            slot_id=chosen_slot,
            holder_token=holder_token,
            repo=repo,
            pid=os.getpid(),
            owner_label=owner_label,
            acquired_at=now_epoch,
            lease_expires_at=expires_at,
        )
        try:
            if on_lease_committed is not None:
                on_lease_committed(lease)
            _ensure_pool_file_mode(db_path)
        except BaseException:
            _release_lease_best_effort(lease)
            raise
        return lease
    except BaseException:
        _rollback_quietly(con)
        raise


def try_acquire_eval_slot(
    repo: str,
    *,
    owner_label: str = "",
    config: Optional[EvalPoolConfig] = None,
    env: Optional[Mapping[str, str]] = None,
    clock_fn: Callable[[], float] = time.time,
) -> Optional[EvalSlotLease]:
    """Single non-blocking FIFO attempt; never enqueues a waiter row."""
    cfg = resolve_eval_pool_config(env) if config is None else config
    norm_repo = _validate_repo_slug(repo)
    con = _open_pool_connection(cfg.db_path)
    try:
        return _attempt_claim_slot(
            con,
            db_path=cfg.db_path,
            repo=norm_repo,
            owner_label=str(owner_label or ""),
            max_concurrency=cfg.max_concurrency,
            lease_seconds=float(cfg.lease_seconds),
            waiter_token="",
            waiter_lease_seconds=0.0,
            now_epoch=float(clock_fn()),
            non_blocking=True,
        )
    finally:
        con.close()


def renew_eval_slot(
    lease: EvalSlotLease,
    *,
    lease_seconds: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
    clock_fn: Callable[[], float] = time.time,
) -> bool:
    """Extend an active lease only if slot_id and holder_token still match and remain unexpired."""
    eff_lease = float(resolve_eval_pool_config(env).lease_seconds if lease_seconds is None else lease_seconds)
    if not math.isfinite(eff_lease) or eff_lease < MIN_LEASE_SECONDS or eff_lease > MAX_LEASE_SECONDS:
        raise EvalSlotConfigError(f"lease_seconds={eff_lease!r} out of bounds [{MIN_LEASE_SECONDS}, {MAX_LEASE_SECONDS}]")
    now_epoch = float(clock_fn())
    con = _open_pool_connection(lease.db_path, create_parent=False)
    try:
        con.execute("BEGIN IMMEDIATE")
        try:
            cur = con.execute(
                "UPDATE eval_slots SET lease_expires_at = ? "
                "WHERE slot_id = ? AND holder_token = ? AND lease_expires_at > ?",
                (now_epoch + eff_lease, lease.slot_id, lease.holder_token, now_epoch),
            )
            con.execute("COMMIT")
            _ensure_pool_file_mode(lease.db_path)
            return cur.rowcount == 1
        except BaseException:
            _rollback_quietly(con)
            raise
    finally:
        con.close()


def release_eval_slot(lease: EvalSlotLease) -> bool:
    """Release a slot strictly by (slot_id, holder_token); returns False if already reclaimed/expired."""
    con = _open_pool_connection(lease.db_path, create_parent=False)
    try:
        con.execute("BEGIN IMMEDIATE")
        try:
            cur = con.execute(
                "DELETE FROM eval_slots WHERE slot_id = ? AND holder_token = ?",
                (lease.slot_id, lease.holder_token),
            )
            con.execute("COMMIT")
            _ensure_pool_file_mode(lease.db_path)
            return cur.rowcount == 1
        except BaseException:
            _rollback_quietly(con)
            raise
    finally:
        con.close()


def list_active_eval_slots(
    db_path: Path,
    *,
    clock_fn: Callable[[], float] = time.time,
) -> list[dict[str, Any]]:
    """Return unexpired active slot leases without modifying existing rows."""
    if not db_path.exists():
        return []
    _validate_pool_db_path(db_path, create_parent=False)
    from release_train_receipt_ledger import _readonly_sqlite_authorizer
    now_epoch = float(clock_fn())
    con = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=_BUSY_TIMEOUT_MS / 1000.0)
    try:
        con.set_authorizer(_readonly_sqlite_authorizer)
        tbl = con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='eval_slots'").fetchone()
        if tbl is None:
            return []
        rows = con.execute(
            "SELECT slot_id, holder_token, repo, pid, owner_label, acquired_at, lease_expires_at "
            "FROM eval_slots WHERE lease_expires_at > ? ORDER BY slot_id ASC",
            (now_epoch,),
        ).fetchall()
    finally:
        con.close()
    return [
        {
            "slot_id": int(r[0]),
            "holder_token": str(r[1]),
            "repo": str(r[2]),
            "pid": int(r[3]),
            "owner_label": str(r[4]),
            "acquired_at": float(r[5]),
            "lease_expires_at": float(r[6]),
        }
        for r in rows
    ]


def _check_wait_cancel(stop_requested_fn: Optional[Callable[[], bool]]) -> None:
    if stop_requested_fn is not None and stop_requested_fn():
        raise EvalSlotCancelledError("Cancellation requested while waiting for eval concurrency slot")


@contextlib.contextmanager
def acquire_eval_slot(
    repo: str,
    *,
    owner_label: str = "",
    config: Optional[EvalPoolConfig] = None,
    env: Optional[Mapping[str, str]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.time,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> Iterator[EvalSlotLease]:
    """Acquire a global FIFO evaluation slot with lease expiration and guaranteed cleanup."""
    cfg = resolve_eval_pool_config(env) if config is None else config
    norm_repo = _validate_repo_slug(repo)
    waiter_token = uuid.uuid4().hex
    waiter_lease = max(float(cfg.poll_seconds) * 6.0, _MIN_WAITER_LEASE_SECONDS)
    deadline = float(monotonic_fn()) + float(cfg.wait_timeout_seconds)
    lease: Optional[EvalSlotLease] = None
    claimed_leases: list[EvalSlotLease] = []
    con: Optional[sqlite3.Connection] = None

    try:
        while True:
            _check_wait_cancel(stop_requested_fn)
            try:
                if con is None:
                    con = _open_pool_connection(cfg.db_path)
                lease = _attempt_claim_slot(
                    con,
                    db_path=cfg.db_path,
                    repo=norm_repo,
                    owner_label=str(owner_label or ""),
                    max_concurrency=cfg.max_concurrency,
                    lease_seconds=float(cfg.lease_seconds),
                    waiter_token=waiter_token,
                    waiter_lease_seconds=waiter_lease,
                    now_epoch=float(clock_fn()),
                    on_lease_committed=claimed_leases.append,
                )
            except sqlite3.OperationalError as exc:
                if not _is_retryable_sqlite_error(exc):
                    raise
                if float(monotonic_fn()) >= deadline:
                    raise EvalSlotTimeoutError(
                        f"Timed out waiting for eval slot DB lock ({cfg.wait_timeout_seconds}s) for {norm_repo}"
                    ) from exc
            if lease is not None:
                break
            remaining = deadline - float(monotonic_fn())
            if remaining <= 0.0:
                raise EvalSlotTimeoutError(
                    f"Timed out waiting for global eval slot ({cfg.wait_timeout_seconds}s, max={cfg.max_concurrency}) for {norm_repo}"
                )
            sleep_fn(min(float(cfg.poll_seconds), remaining))
            _check_wait_cancel(stop_requested_fn)
        if con is not None:
            con.close()
            con = None
    except BaseException:
        if con is not None:
            with contextlib.suppress(BaseException):
                con.close()
            con = None
        to_release = lease if lease is not None else (claimed_leases[-1] if claimed_leases else None)
        if to_release is not None:
            _release_lease_best_effort(to_release)
        _remove_waiter_best_effort(cfg.db_path, waiter_token)
        raise

    hb_stop = threading.Event()
    hb_interval = max(0.2, min(float(cfg.lease_seconds) / 3.0, 60.0))
    hb_thread = _start_lease_heartbeat(
        lease, lease_seconds=float(cfg.lease_seconds), interval_seconds=hb_interval,
        stop_event=hb_stop, stop_requested_fn=stop_requested_fn, clock_fn=clock_fn,
        lease_lost_event=lease.lease_lost,
    )
    held_key = (os.path.normpath(str(cfg.db_path)), norm_repo.lower())
    held_set: set[tuple[str, str]] = getattr(_THREAD_HELD_SLOTS, "keys", None) or set()
    _THREAD_HELD_SLOTS.keys = held_set
    held_set.add(held_key)
    try:
        yield lease
    finally:
        held_set.discard(held_key)
        hb_stop.set()
        hb_thread.join(timeout=2.0)
        _release_lease_best_effort(lease)
    if lease.lease_lost.is_set():
        raise EvalSlotError(f"Global eval slot lease lost during execution slot={lease.slot_id} repo={lease.repo}")


DEFAULT_JTI_REPLAY_DB_PATH = "/var/lib/aimba-release-train/oidc_jti_replay.sqlite3"
_JWT_LEEWAY_SECONDS = 30
_JTI_RETENTION_MARGIN_SECONDS = 60
PRE_REVIEW_TIMEOUT_ENV = "AIMBA_OWNER_GATE_PRE_REVIEW_TIMEOUT_SECONDS"
PRE_REVIEW_TIMEOUT_BOUNDS = (30, 1200)
_OUTCOME_SENTINEL = "__AIMBA_OWNER_OUTCOME__:"


class OIDCJtiReplayStore:
    """SQLite WAL single-use jti anti-replay store (zero raw os.open on DB/sidecars)."""

    def __init__(self, db_path: Path | str = DEFAULT_JTI_REPLAY_DB_PATH) -> None:
        p = Path(db_path)
        if not p.is_absolute() or ".." in p.parts or not p.name or _has_control_chars(str(p)):
            raise ValueError(f"Unsafe OIDC jti replay DB path: {db_path!r}")
        self.db_path = p

    def _connect(self) -> sqlite3.Connection:
        _validate_pool_db_path(self.db_path, create_parent=True)
        con = sqlite3.connect(str(self.db_path), timeout=_BUSY_TIMEOUT_MS / 1000.0, isolation_level=None)
        try:
            con.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            row = con.execute("PRAGMA journal_mode").fetchone()
            if not row or str(row[0]).strip().lower() != "wal":
                con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=FULL")
            con.execute(
                "CREATE TABLE IF NOT EXISTS oidc_jti_replay ("
                "  jti TEXT PRIMARY KEY,"
                "  repo TEXT NOT NULL,"
                "  exp_epoch INTEGER NOT NULL,"
                "  seen_at INTEGER NOT NULL"
                ")"
            )
            con.execute("CREATE INDEX IF NOT EXISTS idx_oidc_jti_exp ON oidc_jti_replay(exp_epoch)")
        except BaseException:
            con.close()
            raise
        _ensure_pool_file_mode(self.db_path)
        return con

    def claim(self, jti: str, repo: str, exp_epoch: int | float, *, now_epoch: int | None = None) -> bool:
        """Atomically record jti; returns False if already seen within exp + leeway margin."""
        if not isinstance(jti, str) or not (1 <= len(jti) <= 256) or _has_control_chars(jti):
            raise ValueError("Invalid OIDC jti claim")
        if isinstance(exp_epoch, bool) or not isinstance(exp_epoch, (int, float)) or not math.isfinite(float(exp_epoch)):
            raise ValueError("Invalid OIDC exp claim")
        now_i = int(time.time()) if now_epoch is None else int(now_epoch)
        exp_i = int(exp_epoch)
        if exp_i < now_i - _JTI_RETENTION_MARGIN_SECONDS:
            raise ValueError("Expired OIDC jti claim")
        con = self._connect()
        try:
            con.execute("BEGIN IMMEDIATE")
            try:
                con.execute("DELETE FROM oidc_jti_replay WHERE exp_epoch <= ?", (now_i - _JTI_RETENTION_MARGIN_SECONDS,))
                con.execute(
                    "INSERT INTO oidc_jti_replay(jti, repo, exp_epoch, seen_at) VALUES (?, ?, ?, ?)",
                    (jti, repo.lower(), exp_i, now_i),
                )
                con.execute("COMMIT")
                _ensure_pool_file_mode(self.db_path)
                return True
            except sqlite3.IntegrityError:
                _rollback_quietly(con)
                _ensure_pool_file_mode(self.db_path)
                return False
            except BaseException:
                _rollback_quietly(con)
                raise
        finally:
            con.close()


ISOLATED_REVIEW_RUNNER = (
    "import dataclasses, json, sys\n"
    "from pathlib import Path\n"
    "d = json.loads(sys.stdin.read())\n"
    "sys.path[:0] = [d['repo_root_mod'], d['ci_dir']]\n"
    "from scripts.ci.pr_owner_gate import _default_run_owner_review\n"
    "try:\n"
    "    out = _default_run_owner_review(\n"
    "        d['repo'], d['pr'], eval_cmd=d['eval_cmd'], repo_root=Path(d['repo_root']),\n"
    "        session_db=d['session_db'], abort_grace_seconds=d['abort_grace_seconds'],\n"
    "    )\n"
    "    print(d['sentinel'] + json.dumps({'ok': True, 'outcome': dataclasses.asdict(out)}), flush=True)\n"
    "except Exception as exc:\n"
    "    err = {'ok': False, 'error_type': type(exc).__name__, 'error': str(exc)[:400]}\n"
    "    if hasattr(exc, 'bug_code'):\n"
    "        err['bug_code'] = str(exc.bug_code)\n"
    "        err['bug_diagnostics'] = [dict(x) for x in (getattr(exc, 'bug_diagnostics', ()) or ())]\n"
    "        err['pr_number'] = int(getattr(exc, 'pr_number', 0) or 0)\n"
    "    print(d['sentinel'] + json.dumps(err), flush=True)\n"
    "    sys.exit(1)\n"
)


def _raise_isolated_error(parsed: Mapping[str, Any]) -> None:
    from owner_gate_state import OwnerReviewProtocolBugError, PreDispatchBudgetExhaustedError, TransientOwnerReviewError
    etype = str(parsed.get("error_type") or "")
    msg = str(parsed.get("error") or "isolated pre_review_only review failed")
    if etype == "OwnerReviewProtocolBugError":
        raise OwnerReviewProtocolBugError(
            msg,
            pr_number=int(parsed.get("pr_number") or 0),
            bug_diagnostics=tuple(parsed.get("bug_diagnostics") or ()),
            bug_code=str(parsed.get("bug_code") or "unknown_protocol_bug"),
        )
    exc_map = {
        "TransientOwnerReviewError": TransientOwnerReviewError,
        "PreDispatchBudgetExhaustedError": PreDispatchBudgetExhaustedError,
        "InterruptedError": InterruptedError,
    }
    raise exc_map.get(etype, RuntimeError)(msg)


def _resolve_pre_review_timeout(base_env: Optional[Mapping[str, str]]) -> float:
    eff = os.environ if base_env is None else base_env
    try:
        return float(_parse_bounded_int(eff, PRE_REVIEW_TIMEOUT_ENV, 600, PRE_REVIEW_TIMEOUT_BOUNDS[0], PRE_REVIEW_TIMEOUT_BOUNDS[1]))
    except EvalSlotConfigError as exc:
        raise ValueError(str(exc)) from exc


def make_isolated_pre_review_runner(
    ro_env: dict[str, str],
    *,
    repo_root_mod: str,
    ci_dir: str,
    runner_code_fn: Callable[[], str],
    base_env: Optional[Mapping[str, str]] = None,
) -> Callable[..., Any]:
    """Run _default_run_owner_review in a read-only-token subprocess preserving transient error semantics."""
    import json
    from owner_gate_state import OwnerReviewOutcome
    from release_train_signal_guard import run_cancellable_subprocess

    timeout_sec = _resolve_pre_review_timeout(base_env)

    def _run(repo: str, pr: Mapping[str, Any], **kw: Any) -> OwnerReviewOutcome:
        stop_fn = kw.get("stop_requested_fn")
        if stop_fn is not None and stop_fn():
            raise InterruptedError("stop requested before isolated pre_review_only owner review")
        cancel_evt = threading.Event()
        watch_stop = threading.Event()
        watcher: Optional[threading.Thread] = None
        if stop_fn is not None:
            def _watch() -> None:
                while not watch_stop.wait(0.1):
                    if stop_fn():
                        cancel_evt.set()
                        return
            watcher = threading.Thread(target=_watch, name="pre-review-cancel-watch", daemon=True)
            watcher.start()
        req = {
            "repo_root_mod": repo_root_mod, "ci_dir": ci_dir, "sentinel": _OUTCOME_SENTINEL,
            "repo": repo, "pr": dict(pr), "eval_cmd": kw.get("eval_cmd") or "",
            "repo_root": str(kw.get("repo_root") or repo_root_mod),
            "session_db": None if kw.get("session_db") is None else str(kw["session_db"]),
            "abort_grace_seconds": kw.get("abort_grace_seconds"),
        }
        from release_train_signal_guard import RunCancelledError
        try:
            proc = run_cancellable_subprocess(
                [sys.executable, "-c", runner_code_fn()],
                env=ro_env, input_text=json.dumps(req), timeout=timeout_sec, cancel_event=cancel_evt,
            )
        except RunCancelledError as exc:
            raise InterruptedError(str(exc)) from exc
        finally:
            watch_stop.set()
            if watcher is not None:
                watcher.join(timeout=1.0)
        for line in reversed((proc.stdout or "").splitlines()):
            if line.startswith(_OUTCOME_SENTINEL):
                parsed = json.loads(line.removeprefix(_OUTCOME_SENTINEL))
                if parsed.get("ok") is True:
                    outcome = dict(parsed["outcome"])
                    if "bug_diagnostics" in outcome:
                        outcome["bug_diagnostics"] = tuple(dict(x) for x in (outcome.get("bug_diagnostics") or ()))
                    return OwnerReviewOutcome(**outcome)
                _raise_isolated_error(parsed)
        if proc.returncode != 0:
            raise RuntimeError(f"isolated pre_review_only review failed rc={proc.returncode}: {(proc.stderr or proc.stdout)[:240]}")
        raise RuntimeError("isolated pre_review_only review missing outcome sentinel")

    return _run
