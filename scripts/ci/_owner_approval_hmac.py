#!/usr/bin/env python3
"""Stage-separated HMAC-SHA256 anti-forgery attestation for release-train Owner approvals."""
from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import sys
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

if __package__:
    from . import _owner_approval_stage as _stage
else:
    import _owner_approval_stage as _stage

OWNER_APPROVAL_ATTESTATIONS_DB_NAME = "owner_approval_attestations.sqlite3"
OWNER_APPROVAL_ATTESTATIONS_TABLE = "owner_approval_attestations"
OWNER_RELEASE_APPROVAL_HMAC_DOMAIN = "aimba-release-owner-approval-v1"
OWNER_MAIN_PROMOTION_HMAC_DOMAIN = "aimba-main-promotion-approval-v1"
OWNER_RELEASE_APPROVAL_HMAC_V2_DOMAIN = "aimba-release-owner-approval-v2"
OWNER_MAIN_PROMOTION_HMAC_V2_DOMAIN = "aimba-main-promotion-approval-v2"
DEFAULT_AMBA_REPO = "oahcom/aimemorybrainarchitecture"
OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV = "AIMBA_OWNER_HMAC_V1_AMBA_CUTOFF_ISO"
REQUIRE_OWNER_HMAC_ENV = "AIMBA_REQUIRE_OWNER_HMAC"
OWNER_APPROVAL_HMAC_KEY_FILE_ENV = "AIMBA_OWNER_APPROVAL_HMAC_KEY_FILE"
DEFAULT_OWNER_APPROVAL_HMAC_KEY_FILE = "/etc/aimba/owner-approval-hmac.key"
ROOT_PREFLIGHT_STAMP_WRAPPER = "/usr/local/sbin/aimba-pr-preflight-stamp"
_NON_ROOT_HMAC_KEY_HINT = (
    " (this key is root-only; non-privileged users such as ubuntu must run "
    f"preflight stamping via the root allowlisted wrapper {ROOT_PREFLIGHT_STAMP_WRAPPER} "
    "instead of reading the HMAC key directly)"
)
OWNER_ATTESTATION_DB_PATH_ENV = "AIMBA_OWNER_ATTESTATION_DB_PATH"
_SO_MCP_STATE_ROOT = Path("/var/lib/so-mcp")
DEFAULT_ROOT_OWNER_ATTESTATION_DB = Path("/var/lib/aimba-release-train/owner-attestations") / OWNER_APPROVAL_ATTESTATIONS_DB_NAME
_MIN_OWNER_HMAC_KEY_BYTES = 16
_MAX_OWNER_HMAC_KEY_FILE_BYTES = 4096
_ATTESTATION_DIR_MODE = 0o755
_ATTESTATION_DB_MODE = 0o644
_ATTESTATION_WRITE_LOCK = threading.Lock()

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REQUIRED_ATTESTATION_COLS = (
    "approval_tag", "owner", "release_sha", "prompt_sha256", "reply_sha256", "created_at", "receipt_hmac",
)


def _attestation_table_ddl(table_name: str = OWNER_APPROVAL_ATTESTATIONS_TABLE) -> str:
    return (
        f"CREATE TABLE IF NOT EXISTS {table_name} ("
        "session_id TEXT PRIMARY KEY NOT NULL, approval_tag TEXT NOT NULL, owner TEXT NOT NULL, "
        "release_sha TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, reply_sha256 TEXT NOT NULL, "
        "provider TEXT NOT NULL DEFAULT 'unknown', created_at TEXT NOT NULL, receipt_hmac TEXT NOT NULL, "
        "repo TEXT NOT NULL DEFAULT '', "
        "hmac_version INTEGER NOT NULL DEFAULT 1 CHECK(hmac_version IN (1, 2)), "
        "CHECK((hmac_version = 1 AND repo = '') OR (hmac_version = 2 AND repo != '')))"
    )


OWNER_APPROVAL_ATTESTATIONS_DDL: Tuple[str, ...] = (
    _attestation_table_ddl(OWNER_APPROVAL_ATTESTATIONS_TABLE),
    "CREATE TRIGGER IF NOT EXISTS trg_owner_approval_attestations_immutable "
    "BEFORE UPDATE ON owner_approval_attestations "
    "BEGIN SELECT RAISE(ABORT, 'owner approval attestation is immutable'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_owner_approval_attestations_no_delete "
    "BEFORE DELETE ON owner_approval_attestations "
    "BEGIN SELECT RAISE(ABORT, 'owner approval attestation cannot be deleted'); END",
)


def _ledger_mod() -> Any:
    mod = sys.modules.get("release_train_receipt_ledger") or sys.modules.get("scripts.ci.release_train_receipt_ledger")
    if mod is None:
        mod = (
            __import__(f"{__package__}.release_train_receipt_ledger", fromlist=["release_train_receipt_ledger"])
            if __package__
            else __import__("release_train_receipt_ledger")
        )
    return mod


def _is_under_so_mcp_dir(path: Path) -> bool:
    raw_norm = Path(os.path.normpath(str(path)))
    candidates = [raw_norm]
    try:
        resolved = path.resolve(strict=False)
        if resolved != raw_norm:
            candidates.append(resolved)
    except OSError:
        pass
    for cand in candidates:
        try:
            cand.relative_to(_SO_MCP_STATE_ROOT)
            return True
        except ValueError:
            continue
    return False


def resolve_owner_attestation_db_path(
    session_db: Path,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Path:
    """Return the dedicated attestation SQLite path (root-exclusive dir for /var/lib/so-mcp)."""
    env_map = os.environ if env is None else env
    env_val = str(env_map.get(OWNER_ATTESTATION_DB_PATH_ENV) or "").strip()
    if env_val:
        return Path(env_val)
    db_path = Path(session_db)
    if _is_under_so_mcp_dir(db_path):
        return DEFAULT_ROOT_OWNER_ATTESTATION_DB
    return db_path.with_name(OWNER_APPROVAL_ATTESTATIONS_DB_NAME)


def _validate_owner_hmac_key_stat(st: os.stat_result, key_path: Path, *, euid: int) -> Tuple[bool, str]:
    if not stat.S_ISREG(st.st_mode):
        return False, f"owner approval HMAC key path must be a regular file: {key_path}"
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        return (
            False,
            f"owner approval HMAC key file {key_path} must not grant group/other permissions "
            f"(got {oct(mode)}, expected 0400 or 0600)",
        )
    if euid == 0:
        if st.st_uid != 0:
            return False, f"owner approval HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0)"
    elif st.st_uid != euid:
        return (
            False,
            f"owner approval HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected {euid})"
            f"{_NON_ROOT_HMAC_KEY_HINT}",
        )
    return True, "ok"


def load_owner_approval_hmac_key(
    hmac_key_file: Optional[Path] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[bytes], str]:
    """Load the dedicated owner-approval HMAC key with strict 0400/0600 regular-file checks.

    Never falls back to AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE or /etc/aimba/gemini-receipt-hmac.key.
    """
    if hmac_key_file is not None:
        key_path = Path(hmac_key_file)
    else:
        env_map = os.environ if env is None else env
        env_val = str(env_map.get(OWNER_APPROVAL_HMAC_KEY_FILE_ENV) or "").strip()
        key_path = Path(env_val or DEFAULT_OWNER_APPROVAL_HMAC_KEY_FILE)
    try:
        fd = os.open(str(key_path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        hint = (
            _NON_ROOT_HMAC_KEY_HINT
            if (isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM)) and os.geteuid() != 0
            else ""
        )
        return None, f"owner approval HMAC key unavailable at {key_path}: {exc}{hint}"
    try:
        st = os.fstat(fd)
        ok_st, st_err = _validate_owner_hmac_key_stat(st, key_path, euid=os.geteuid())
        if not ok_st:
            return None, st_err
        if st.st_size > _MAX_OWNER_HMAC_KEY_FILE_BYTES:
            return None, f"owner approval HMAC key file {key_path} exceeds maximum size ({_MAX_OWNER_HMAC_KEY_FILE_BYTES} bytes)"
        chunks, total, limit = [], 0, _MAX_OWNER_HMAC_KEY_FILE_BYTES + 1
        while total < limit and (chunk := os.read(fd, limit - total)):
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_OWNER_HMAC_KEY_FILE_BYTES:
            return None, f"owner approval HMAC key file {key_path} exceeds maximum size ({_MAX_OWNER_HMAC_KEY_FILE_BYTES} bytes)"
    except OSError as exc:
        hint = (
            _NON_ROOT_HMAC_KEY_HINT
            if (isinstance(exc, PermissionError) or exc.errno in (errno.EACCES, errno.EPERM)) and os.geteuid() != 0
            else ""
        )
        return None, f"owner approval HMAC key read error at {key_path}: {exc}{hint}"
    finally:
        os.close(fd)
    key_bytes = b"".join(chunks).rstrip(b"\r\n")
    if not key_bytes:
        return None, f"owner approval HMAC key file {key_path} is empty"
    if len(key_bytes) < _MIN_OWNER_HMAC_KEY_BYTES:
        return None, f"owner approval HMAC key too short (minimum {_MIN_OWNER_HMAC_KEY_BYTES} bytes required)"
    return key_bytes, "ok"


def _validate_attestation_path(target: Path, *, expect_dir: bool) -> Optional[os.stat_result]:
    """Fail-closed lstat check rejecting symlinks and unexpected file types on attestation paths."""
    try:
        st = target.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"refusing symlink in owner attestation path: {target}")
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"owner attestation parent path must be a directory: {target}")
    elif not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"owner attestation file path must be a regular file: {target}")
    return st


def _check_attestation_db_trust_boundary(
    db_path: Path, att_db: Path, *, allow_missing: bool = False,
) -> Tuple[bool, str]:
    """Fail-Closed trust-boundary check for the isolated owner_approval_attestations.sqlite3 DB."""
    lock_path = att_db.with_name(f".{att_db.name}.lock")
    stats: Dict[Path, Optional[os.stat_result]] = {}
    for target, expect_dir in (
        (att_db.parent, True),
        (att_db, False),
        (Path(f"{att_db}-journal"), False),
        (Path(f"{att_db}-wal"), False),
        (Path(f"{att_db}-shm"), False),
        (lock_path, False),
    ):
        try:
            stats[target] = _validate_attestation_path(target, expect_dir=expect_dir)
        except (OSError, RuntimeError) as exc:
            return False, str(exc)
    euid = os.geteuid()
    parent_st = stats.get(att_db.parent)
    lock_st = stats.get(lock_path)
    if euid == 0:
        if parent_st is not None:
            if parent_st.st_uid != 0:
                return False, f"owner approval attestation parent dir {att_db.parent} owner uid {parent_st.st_uid} untrusted (expected 0)"
            if (stat.S_IMODE(parent_st.st_mode) & 0o022) != 0:
                return False, f"owner approval attestation parent dir {att_db.parent} must not be group/world writable (got {oct(stat.S_IMODE(parent_st.st_mode))})"
        if lock_st is not None and lock_st.st_uid != 0:
            return False, f"owner approval attestation lock file {lock_path} owner uid {lock_st.st_uid} untrusted (expected 0)"
    st = stats.get(att_db)
    if st is None:
        if allow_missing:
            return True, "ok"
        return False, f"owner approval attestation DB absent at {att_db}"
    if (stat.S_IMODE(st.st_mode) & 0o022) != 0:
        return False, f"owner approval attestation DB {att_db} must not be group/world writable (got {oct(stat.S_IMODE(st.st_mode))})"
    if euid == 0:
        if st.st_uid != 0:
            return False, f"owner approval attestation DB {att_db} owner uid {st.st_uid} untrusted (expected 0)"
    else:
        allowed_uids = {0, euid}
        try:
            if db_path.is_file():
                allowed_uids.add(db_path.stat().st_uid)
        except OSError:
            pass
        if st.st_uid not in allowed_uids:
            return False, f"owner approval attestation DB {att_db} owner uid {st.st_uid} untrusted"
    return True, "ok"


@contextmanager
def _attestation_write_lock(att_db: Path) -> Iterator[None]:
    """Serialize writes to owner_approval_attestations.sqlite3 across threads and processes via flock."""
    with _ATTESTATION_WRITE_LOCK:
        parent_st = _validate_attestation_path(att_db.parent, expect_dir=True)
        euid = os.geteuid()
        if parent_st is None:
            att_db.parent.mkdir(parents=True, mode=_ATTESTATION_DIR_MODE, exist_ok=True)
            parent_st = _validate_attestation_path(att_db.parent, expect_dir=True)
            if parent_st is not None and euid == 0 and stat.S_IMODE(parent_st.st_mode) != _ATTESTATION_DIR_MODE:
                os.chmod(att_db.parent, _ATTESTATION_DIR_MODE)
                parent_st = _validate_attestation_path(att_db.parent, expect_dir=True)
        if euid == 0 and parent_st is not None:
            if parent_st.st_uid != 0:
                raise RuntimeError(f"owner approval attestation parent dir {att_db.parent} owner uid {parent_st.st_uid} untrusted (expected 0)")
            if (stat.S_IMODE(parent_st.st_mode) & 0o022) != 0:
                raise RuntimeError(f"owner approval attestation parent dir {att_db.parent} must not be group/world writable")
        lock_path = att_db.with_name(f".{att_db.name}.lock")
        _validate_attestation_path(lock_path, expect_dir=False)
        try:
            lock_fd = os.open(
                str(lock_path),
                os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise RuntimeError(f"refusing symlink in owner attestation lock path: {lock_path}") from exc
            raise
        try:
            lock_st = os.fstat(lock_fd)
            if not stat.S_ISREG(lock_st.st_mode):
                raise RuntimeError(f"owner attestation lock path must be a regular file: {lock_path}")
            if euid == 0 and lock_st.st_uid != 0:
                raise RuntimeError(f"owner approval attestation lock file {lock_path} owner uid {lock_st.st_uid} untrusted (expected 0)")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _validate_dir_fd_and_entries(att_db: Path, *, euid: int) -> None:
    """Pin parent directory via O_DIRECTORY|O_NOFOLLOW and lstat DB/sidecars without opening DB inodes."""
    _validate_attestation_path(att_db.parent, expect_dir=True)
    if os.name != "posix":
        for target in (att_db, Path(f"{att_db}-journal"), Path(f"{att_db}-wal"), Path(f"{att_db}-shm")):
            _validate_attestation_path(target, expect_dir=False)
        return
    dflags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(str(att_db.parent), dflags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RuntimeError(f"refusing symlink or non-directory in owner attestation parent: {att_db.parent}") from exc
        raise
    try:
        d_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(d_st.st_mode):
            raise RuntimeError(f"owner attestation parent path must be a directory: {att_db.parent}")
        if euid == 0:
            if d_st.st_uid != 0:
                raise RuntimeError(f"owner approval attestation parent dir {att_db.parent} owner uid {d_st.st_uid} untrusted (expected 0)")
            if (stat.S_IMODE(d_st.st_mode) & 0o022) != 0:
                raise RuntimeError(f"owner approval attestation parent dir {att_db.parent} must not be group/world writable")
        for fname in (att_db.name, f"{att_db.name}-journal", f"{att_db.name}-wal", f"{att_db.name}-shm"):
            try:
                st = os.lstat(fname, dir_fd=dir_fd)
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"refusing symlink in owner attestation path: {att_db.parent / fname}")
            if not stat.S_ISREG(st.st_mode):
                raise RuntimeError(f"owner attestation file path must be a regular file: {att_db.parent / fname}")
            if euid == 0 and st.st_uid != 0:
                raise RuntimeError(f"owner approval attestation path {att_db.parent / fname} owner uid {st.st_uid} untrusted (expected 0)")
    finally:
        os.close(dir_fd)


def _ensure_db_mode(att_db: Path) -> None:
    st = _validate_attestation_path(att_db, expect_dir=False)
    if st is not None and os.name == "posix" and stat.S_IMODE(st.st_mode) != _ATTESTATION_DB_MODE:
        os.chmod(att_db, _ATTESTATION_DB_MODE)


def _open_attestation_db_rw(att_db: Path) -> sqlite3.Connection:
    """Open owner_approval_attestations.sqlite3 without raw DB os.open (POSIX fcntl-safe), mode 0644, journal_mode=DELETE."""
    _validate_dir_fd_and_entries(att_db, euid=os.geteuid())
    con = sqlite3.connect(str(att_db), timeout=15.0, isolation_level=None)
    try:
        _ensure_db_mode(att_db)
        con.execute("PRAGMA busy_timeout=15000")
        cur_jm = con.execute("PRAGMA journal_mode").fetchone()
        if str(cur_jm[0] if cur_jm else "").lower() != "delete":
            con.execute("PRAGMA journal_mode=DELETE")
        ensure_owner_approval_attestations_schema(con)
        _ensure_db_mode(att_db)
    except Exception:
        con.close()
        raise
    return con


def _parse_strict_utc_iso(raw: str, *, label: str) -> datetime:
    text = str(raw or "").strip()
    if not text:
        raise ValueError(f"{label} must be a non-empty ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp for {label}: {raw!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include explicit UTC/timezone offset: {raw!r}")
    return parsed.astimezone(timezone.utc)


def _check_v1_allowed(
    *, expected_repo: Optional[str], created_at_iso: Optional[str],
    env: Optional[Mapping[str, str]], for_write: bool,
) -> Tuple[bool, str]:
    if expected_repo and expected_repo != DEFAULT_AMBA_REPO:
        return False, f"owner approval HMAC v1 forbidden for non-AMBA repo {expected_repo!r} (v2 required)"
    env_map = os.environ if env is None else env
    cutoff_raw = str(env_map.get(OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV) or "").strip()
    if not cutoff_raw:
        return True, "ok"
    try:
        cutoff_dt = _parse_strict_utc_iso(cutoff_raw, label=OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV)
    except ValueError as exc:
        return False, f"{exc} (Fail-Closed)"
    if for_write:
        if datetime.now(timezone.utc) >= cutoff_dt:
            return False, f"new v1 owner approval attestation disabled past {OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV}={cutoff_raw}; explicit repo required for v2"
        if created_at_iso is not None:
            try:
                created_dt = _parse_strict_utc_iso(created_at_iso, label="attestation created_at")
            except ValueError as exc:
                return False, f"{exc} (Fail-Closed)"
            if created_dt >= cutoff_dt:
                return False, f"v1 owner approval attestation created_at {created_at_iso!r} reaches/exceeds {OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV}={cutoff_raw}"
        return True, "ok"
    try:
        created_dt = _parse_strict_utc_iso(str(created_at_iso or ""), label="attestation created_at")
    except ValueError as exc:
        return False, f"{exc} (Fail-Closed)"
    if created_dt >= cutoff_dt:
        return False, f"v1 owner approval attestation created_at {created_at_iso!r} reaches/exceeds {OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV}={cutoff_raw}"
    return True, "ok"


def _normalize_repo_arg(repo: Optional[str], *, allow_empty: bool = True) -> str:
    if repo is None:
        return "" if allow_empty else _raise_bad_repo(repo)
    raw = str(repo).strip()
    if not raw:
        return "" if allow_empty else _raise_bad_repo(repo)
    norm = _stage.normalize_target_repo(raw)
    if norm is None:
        _raise_bad_repo(repo)
    return str(norm)


def _raise_bad_repo(repo: Any) -> str:
    raise ValueError(f"invalid repository identifier for owner approval attestation: {repo!r}")


def hmac_domain_for_approval_tag(approval_tag: str, *, hmac_version: int = 1) -> str:
    """Return the stage- and version-separated HMAC domain for a canonical approval tag."""
    norm = _stage.normalize_approval_tag(approval_tag)
    if hmac_version == 1:
        return OWNER_RELEASE_APPROVAL_HMAC_DOMAIN if norm == _stage.PR_CANDIDATE_APPROVAL_TAG else OWNER_MAIN_PROMOTION_HMAC_DOMAIN
    if hmac_version == 2:
        return OWNER_RELEASE_APPROVAL_HMAC_V2_DOMAIN if norm == _stage.PR_CANDIDATE_APPROVAL_TAG else OWNER_MAIN_PROMOTION_HMAC_V2_DOMAIN
    raise ValueError(f"unsupported owner approval hmac_version: {hmac_version!r}")


def compute_owner_approval_hmac(
    *, key: bytes, approval_tag: str, session_id: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str, created_at: str,
    repo: str = "", hmac_version: Optional[int] = None,
) -> str:
    """Compute stage-separated (and v2 repo-bound) HMAC-SHA256 over canonical Owner approval fields."""
    norm_tag = _stage.normalize_approval_tag(approval_tag)
    norm_repo = _normalize_repo_arg(repo, allow_empty=True)
    ver = (2 if norm_repo else 1) if hmac_version is None else hmac_version
    if isinstance(ver, bool) or ver not in (1, 2):
        raise ValueError(f"unsupported owner approval hmac_version: {hmac_version!r}")
    if (ver == 1 and norm_repo) or (ver == 2 and not norm_repo):
        raise ValueError(f"hmac_version={ver} incompatible with repo={repo!r}")
    domain = hmac_domain_for_approval_tag(norm_tag, hmac_version=ver)
    tail = [
        str(session_id or "").strip().lower(), str(owner or "").strip().upper(),
        str(release_sha or "").strip().lower(), str(prompt_sha256 or "").strip().lower(),
        str(reply_sha256 or "").strip().lower(), str(created_at or "").strip(),
    ]
    fields = [domain, norm_tag, *([norm_repo] if ver == 2 else []), *tail]
    canonical = json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _schema_needs_v2_rebuild(con: sqlite3.Connection) -> bool:
    row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name = ?",
        (OWNER_APPROVAL_ATTESTATIONS_TABLE,),
    ).fetchone()
    if row is None:
        return False
    cols = {str(r[1]) for r in con.execute(f"PRAGMA table_info({OWNER_APPROVAL_ATTESTATIONS_TABLE})").fetchall()}
    sql_norm = re.sub(r"\s+", " ", str(row[0] or "")).lower()
    has_ver_chk = bool(re.search(r"check\s*\(\s*hmac_version\s+in\s*\(\s*1\s*,\s*2\s*\)\s*\)", sql_norm))
    has_repo_chk = bool(re.search(r"repo\s*!=\s*''", sql_norm))
    return not ({"repo", "hmac_version"}.issubset(cols) and has_ver_chk and has_repo_chk)


def _rebuild_attestations_table_v2(con: sqlite3.Connection) -> None:
    tmp_tbl = f"{OWNER_APPROVAL_ATTESTATIONS_TABLE}_v2_tmp"
    cols = {str(r[1]) for r in con.execute(f"PRAGMA table_info({OWNER_APPROVAL_ATTESTATIONS_TABLE})").fetchall()}
    repo_expr = "repo" if "repo" in cols else "''"
    ver_expr = "hmac_version" if "hmac_version" in cols else "1"
    con.execute("DROP TRIGGER IF EXISTS trg_owner_approval_attestations_immutable")
    con.execute("DROP TRIGGER IF EXISTS trg_owner_approval_attestations_no_delete")
    con.execute(f"DROP TABLE IF EXISTS {tmp_tbl}")
    con.execute(_attestation_table_ddl(tmp_tbl))
    con.execute(
        f"INSERT INTO {tmp_tbl} "
        "(session_id,approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac,repo,hmac_version) "
        f"SELECT session_id,approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac,{repo_expr},{ver_expr} "
        f"FROM {OWNER_APPROVAL_ATTESTATIONS_TABLE}"
    )
    con.execute(f"DROP TABLE {OWNER_APPROVAL_ATTESTATIONS_TABLE}")
    con.execute(f"ALTER TABLE {tmp_tbl} RENAME TO {OWNER_APPROVAL_ATTESTATIONS_TABLE}")
    for ddl in OWNER_APPROVAL_ATTESTATIONS_DDL[1:]:
        con.execute(ddl)


def _schema_is_current_v2(con: sqlite3.Connection) -> bool:
    row = con.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name = ?",
        (OWNER_APPROVAL_ATTESTATIONS_TABLE,),
    ).fetchone()
    if row is None or _schema_needs_v2_rebuild(con):
        return False
    trgs = {
        str(r[0]) for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name = ?",
            (OWNER_APPROVAL_ATTESTATIONS_TABLE,),
        ).fetchall()
    }
    return {"trg_owner_approval_attestations_immutable", "trg_owner_approval_attestations_no_delete"}.issubset(trgs)


def ensure_owner_approval_attestations_schema(con: sqlite3.Connection) -> None:
    """Create or atomically rebuild owner_approval_attestations (v2 + CHECK + immutable triggers) inside BEGIN IMMEDIATE."""
    if _schema_is_current_v2(con):
        return
    owns_tx = not con.in_transaction
    if owns_tx:
        con.execute("BEGIN IMMEDIATE")
    try:
        if _schema_needs_v2_rebuild(con):
            _rebuild_attestations_table_v2(con)
        else:
            for ddl in OWNER_APPROVAL_ATTESTATIONS_DDL:
                con.execute(ddl)
        if owns_tx:
            con.execute("COMMIT")
    except Exception:
        if owns_tx and con.in_transaction:
            con.execute("ROLLBACK")
        raise


def _validate_attestation_fields(
    *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str,
    repo: Optional[str] = None,
) -> Tuple[str, str, str, str, str, str, str]:
    norm_sid = str(session_id or "").strip().lower()
    if not norm_sid:
        raise ValueError("session_id must be a non-empty string")
    norm_tag = _stage.normalize_approval_tag(approval_tag)
    norm_owner = str(owner or "").strip().upper()
    if not _stage.is_valid_owner_id(norm_owner):
        raise ValueError(f"invalid owner id {owner!r} (expected valid non-reserved ^[A-Z][A-Z0-9_]{{0,15}}$)")
    norm_sha = str(release_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(norm_sha):
        raise ValueError(f"release_sha must be a 40-char hex SHA, got {release_sha!r}")
    norm_psha, norm_rsha = str(prompt_sha256 or "").strip().lower(), str(reply_sha256 or "").strip().lower()
    if not (_HEX64_RE.fullmatch(norm_psha) and _HEX64_RE.fullmatch(norm_rsha)):
        raise ValueError("prompt_sha256 and reply_sha256 must be 64-char hex SHA256 digests")
    norm_repo = _normalize_repo_arg(repo, allow_empty=True)
    return norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, norm_repo


def _idempotent_existing_result(
    con: sqlite3.Connection, att_db: Path, *,
    norm_sid: str, norm_tag: str, norm_owner: str, norm_sha: str,
    norm_psha: str, norm_rsha: str, norm_repo: str, norm_ver: int, norm_provider: str,
) -> Optional[Dict[str, Any]]:
    existing = con.execute(
        "SELECT approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac,repo,hmac_version "
        "FROM owner_approval_attestations WHERE session_id = ? LIMIT 1",
        (norm_sid,),
    ).fetchone()
    if existing is None:
        return None
    ex_tag, ex_owner, ex_sha, ex_psha, ex_rsha, ex_prov, ex_ts, ex_hmac, ex_repo, ex_ver = existing
    if (
        str(ex_tag or "").strip().upper(), str(ex_owner or "").strip().upper(),
        str(ex_sha or "").strip().lower(), str(ex_psha or "").strip().lower(),
        str(ex_rsha or "").strip().lower(), str(ex_repo or "").strip().lower(), int(ex_ver or 0),
    ) != (norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, norm_repo, norm_ver):
        raise ValueError(
            f"owner approval attestation conflict for session {norm_sid}: "
            f"existing binding mismatch (expected tag={norm_tag} owner={norm_owner} sha={norm_sha[:12]} repo={norm_repo!r} v={norm_ver})"
        )
    return {
        "session_id": norm_sid, "approval_tag": norm_tag, "owner": norm_owner, "release_sha": norm_sha,
        "prompt_sha256": norm_psha, "reply_sha256": norm_rsha, "provider": str(ex_prov or norm_provider),
        "created_at": str(ex_ts or ""), "receipt_hmac": str(ex_hmac or ""), "repo": norm_repo,
        "hmac_version": norm_ver, "attestation_db": str(att_db), "receipts_db": str(att_db), "already_recorded": True,
    }


def record_owner_approval_attestation(
    session_db: Path, *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str,
    provider: str = "unknown", hmac_key_file: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
    created_at: Optional[str] = None, allow_missing_session_db: bool = False,
    allow_idempotent_same: bool = False,
    repo: str = "", hmac_version: Optional[int] = None,
) -> Dict[str, Any]:
    """Record an immutable HMAC-signed Owner approval attestation in owner_approval_attestations.sqlite3."""
    ledger = _ledger_mod()
    norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, norm_repo = _validate_attestation_fields(
        session_id=session_id, approval_tag=approval_tag, owner=owner,
        release_sha=release_sha, prompt_sha256=prompt_sha256, reply_sha256=reply_sha256, repo=repo,
    )
    norm_ver = (2 if norm_repo else 1) if hmac_version is None else hmac_version
    if isinstance(norm_ver, bool) or norm_ver not in (1, 2) or (norm_ver == 1 and norm_repo) or (norm_ver == 2 and not norm_repo):
        raise ValueError(f"hmac_version={hmac_version!r} incompatible with repo={repo!r}")
    ts = str(created_at or "").strip() or ledger._now_iso()
    if norm_ver == 1:
        ok_v1, err_v1 = _check_v1_allowed(expected_repo=None, created_at_iso=ts, env=env, for_write=True)
        if not ok_v1:
            raise ValueError(err_v1)
    db_path = Path(session_db)
    if not db_path.is_file() and not allow_missing_session_db:
        raise ValueError(f"session provenance DB missing at {db_path}")
    att_db = resolve_owner_attestation_db_path(db_path, env=env)
    hmac_key, key_err = load_owner_approval_hmac_key(hmac_key_file, env=env)
    if hmac_key is None:
        raise ValueError(key_err)
    norm_provider = str(provider or "unknown").strip() or "unknown"
    sig = compute_owner_approval_hmac(
        key=hmac_key, approval_tag=norm_tag, session_id=norm_sid, owner=norm_owner,
        release_sha=norm_sha, prompt_sha256=norm_psha, reply_sha256=norm_rsha,
        created_at=ts, repo=norm_repo, hmac_version=norm_ver,
    )
    with _attestation_write_lock(att_db):
        tb_ok, tb_err = _check_attestation_db_trust_boundary(db_path, att_db, allow_missing=True)
        if not tb_ok:
            if "symlink" in tb_err.lower():
                raise RuntimeError(tb_err)
            raise ValueError(tb_err)
        with closing(_open_attestation_db_rw(att_db)) as con:
            if allow_idempotent_same:
                hit = _idempotent_existing_result(
                    con, att_db, norm_sid=norm_sid, norm_tag=norm_tag, norm_owner=norm_owner,
                    norm_sha=norm_sha, norm_psha=norm_psha, norm_rsha=norm_rsha,
                    norm_repo=norm_repo, norm_ver=norm_ver, norm_provider=norm_provider,
                )
                if hit is not None:
                    return hit
            con.execute(
                "INSERT INTO owner_approval_attestations "
                "(session_id,approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac,repo,hmac_version) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, norm_provider, ts, sig, norm_repo, norm_ver),
            )
    return {
        "session_id": norm_sid, "approval_tag": norm_tag, "owner": norm_owner, "release_sha": norm_sha,
        "prompt_sha256": norm_psha, "reply_sha256": norm_rsha, "provider": norm_provider,
        "created_at": ts, "receipt_hmac": sig, "repo": norm_repo, "hmac_version": norm_ver,
        "attestation_db": str(att_db), "receipts_db": str(att_db), "already_recorded": False,
    }


def maybe_record_owner_approval_attestation_from_dispatch(
    session_db: Path, *, session_id: str, prompt: str, reply: str,
    provider: str = "unknown", env: Optional[Mapping[str, str]] = None,
    hmac_key_file: Optional[Path] = None, require_hmac: bool = True,
    allow_missing_session_db: bool = False, repo: Optional[str] = None,
) -> Tuple[bool, str]:
    """Sign and store an owner approval attestation when dispatching an Owner prompt (v2 when repo bound)."""
    ledger = _ledger_mod()
    tag, tag_err = _stage.resolve_bridge_approval_tag(prompt)
    if tag_err is not None:
        raise ValueError(tag_err)
    if tag is None:
        return False, "not_owner_prompt"
    prompt_repo, prompt_repo_ok = _stage.extract_prompt_target_repo(prompt)
    if not prompt_repo_ok:
        raise ValueError("owner approval prompt has malformed or ambiguous Target Repository header (Fail-Closed)")
    caller_repo = _normalize_repo_arg(repo, allow_empty=True)
    if caller_repo and prompt_repo and caller_repo != prompt_repo:
        raise ValueError(f"owner approval repo mismatch: caller={caller_repo!r} != prompt={prompt_repo!r}")
    eff_repo = caller_repo or prompt_repo or ""
    owner, release_sha = ledger._extract_expected_approval_target(prompt, expected_approval_tag=tag)
    norm_sid = str(session_id or "").strip().lower()
    if not (owner and release_sha and norm_sid and reply):
        return False, "missing_owner_sha_session_or_reply"
    eff_env = os.environ if env is None else env
    key, key_err = load_owner_approval_hmac_key(hmac_key_file, env=eff_env)
    if key is None:
        must_fail = require_hmac or str(eff_env.get(REQUIRE_OWNER_HMAC_ENV) or "").strip().lower() in ("1", "true", "yes")
        if must_fail:
            raise RuntimeError(f"Fail-Closed owner approval HMAC attestation unavailable: {key_err}")
        return False, key_err
    recorded = record_owner_approval_attestation(
        Path(session_db), session_id=norm_sid, approval_tag=tag, owner=owner, release_sha=release_sha,
        prompt_sha256=ledger.sha256_text(prompt), reply_sha256=ledger.sha256_text(reply),
        provider=provider, hmac_key_file=hmac_key_file, env=eff_env, allow_missing_session_db=allow_missing_session_db,
        allow_idempotent_same=True, repo=eff_repo,
    )
    return (True, "already_recorded") if recorded.get("already_recorded") else (True, "ok")


def _fetch_attestation_row(r_db: Path, norm_sid: str, ledger: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    try:
        with closing(ledger.open_readonly_sqlite(r_db)) as con:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (OWNER_APPROVAL_ATTESTATIONS_TABLE,)).fetchone() is None:
                return None, f"owner session {norm_sid} {OWNER_APPROVAL_ATTESTATIONS_TABLE} table missing in {r_db} (Fail-Closed)"
            cur = con.execute("SELECT * FROM owner_approval_attestations WHERE session_id = ?", (norm_sid,))
            row = cur.fetchone()
            if row is None:
                return None, f"owner session {norm_sid} missing release-train HMAC attestation (Fail-Closed)"
            col_names = [str(d[0]) for d in (cur.description or ())]
            rec = dict(zip(col_names, row))
            if any(c not in rec for c in _REQUIRED_ATTESTATION_COLS):
                return None, f"owner session {norm_sid} attestation schema missing required columns (Fail-Closed)"
            return rec, "ok"
    except sqlite3.Error as exc:
        return None, f"owner session {norm_sid} attestation DB read error: {exc}"


def _verify_row_repo_and_version(
    rec: Mapping[str, Any], *, norm_sid: str, expected_repo: str,
    created_s: str, env: Optional[Mapping[str, str]],
) -> Tuple[Optional[Tuple[str, int]], str]:
    raw_ver = rec["hmac_version"] if "hmac_version" in rec else 1
    if isinstance(raw_ver, bool) or raw_ver not in (1, 2):
        return None, f"owner session {norm_sid} attestation has invalid hmac_version {raw_ver!r}"
    row_ver = int(raw_ver)
    raw_repo = rec["repo"] if "repo" in rec else ""
    if row_ver == 1:
        if str(raw_repo or "").strip():
            return None, f"owner session {norm_sid} v1 attestation must not carry repo {raw_repo!r}"
        ok_v1, err_v1 = _check_v1_allowed(
            expected_repo=expected_repo or None, created_at_iso=created_s, env=env, for_write=False,
        )
        return (("", 1), "ok") if ok_v1 else (None, f"owner session {norm_sid} {err_v1}")
    row_repo = _stage.normalize_target_repo(raw_repo)
    if row_repo is None:
        return None, f"owner session {norm_sid} v2 attestation missing or invalid repo {raw_repo!r}"
    if not expected_repo:
        return None, f"owner session {norm_sid} v2 attestation requires explicit repo binding (Fail-Closed)"
    if row_repo != expected_repo:
        return None, f"owner session {norm_sid} attestation repo mismatch ({row_repo!r} != {expected_repo!r})"
    return (row_repo, 2), "ok"


def verify_owner_approval_attestation(
    session_db: Path, *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str, hmac_key_file: Optional[Path] = None,
    repo: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
) -> Tuple[bool, str]:
    """Fail-Closed verification of release-train-only HMAC attestation (v1 cutoff / v2 repo binding)."""
    ledger = _ledger_mod()
    try:
        norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, exp_repo = _validate_attestation_fields(
            session_id=session_id, approval_tag=approval_tag, owner=owner,
            release_sha=release_sha, prompt_sha256=prompt_sha256, reply_sha256=reply_sha256, repo=repo,
        )
    except ValueError as exc:
        return False, f"owner approval attestation invalid inputs: {exc}"
    db_path = Path(session_db)
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    att_db = resolve_owner_attestation_db_path(db_path, env=env)
    tb_ok, tb_err = _check_attestation_db_trust_boundary(db_path, att_db)
    if not tb_ok:
        return False, f"owner session {norm_sid} {tb_err}"
    hmac_key, key_err = load_owner_approval_hmac_key(hmac_key_file, env=env)
    if hmac_key is None:
        return False, f"owner session {norm_sid} {key_err}"
    rec, row_err = _fetch_attestation_row(att_db, norm_sid, ledger)
    if rec is None:
        return False, row_err
    created_s, stored_hmac = str(rec["created_at"] or "").strip(), str(rec["receipt_hmac"] or "").strip().lower()
    if not created_s or not _HEX64_RE.fullmatch(stored_hmac):
        return False, f"owner session {norm_sid} attestation missing or invalid receipt_hmac"
    if (
        str(rec["approval_tag"] or "").strip().upper(), str(rec["owner"] or "").strip().upper(),
        str(rec["release_sha"] or "").strip().lower(), str(rec["prompt_sha256"] or "").strip().lower(),
        str(rec["reply_sha256"] or "").strip().lower(),
    ) != (norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha):
        return False, f"owner session {norm_sid} attestation binding mismatch (expected tag={norm_tag} owner={norm_owner} sha={norm_sha[:12]})"
    rv, rv_err = _verify_row_repo_and_version(rec, norm_sid=norm_sid, expected_repo=exp_repo, created_s=created_s, env=env)
    if rv is None:
        return False, rv_err
    row_repo, row_ver = rv
    exp_hmac = compute_owner_approval_hmac(
        key=hmac_key, approval_tag=norm_tag, session_id=norm_sid, owner=norm_owner,
        release_sha=norm_sha, prompt_sha256=norm_psha, reply_sha256=norm_rsha,
        created_at=created_s, repo=row_repo, hmac_version=row_ver,
    )
    if not hmac.compare_digest(stored_hmac, exp_hmac):
        return False, f"owner session {norm_sid} owner approval HMAC verification failed"
    return True, "ok"
