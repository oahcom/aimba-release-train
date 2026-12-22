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
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional, Tuple

if __package__:
    from . import _owner_approval_stage as _stage
else:
    import _owner_approval_stage as _stage

OWNER_APPROVAL_ATTESTATIONS_DB_NAME = "owner_approval_attestations.sqlite3"
OWNER_APPROVAL_ATTESTATIONS_TABLE = "owner_approval_attestations"
OWNER_RELEASE_APPROVAL_HMAC_DOMAIN = "aimba-release-owner-approval-v1"
OWNER_MAIN_PROMOTION_HMAC_DOMAIN = "aimba-main-promotion-approval-v1"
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

_OWNER_ID_RE = re.compile(r"^[A-K]$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

OWNER_APPROVAL_ATTESTATIONS_DDL: Tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS owner_approval_attestations ("
    "session_id TEXT PRIMARY KEY NOT NULL, approval_tag TEXT NOT NULL, owner TEXT NOT NULL, "
    "release_sha TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, reply_sha256 TEXT NOT NULL, "
    "provider TEXT NOT NULL DEFAULT 'unknown', created_at TEXT NOT NULL, receipt_hmac TEXT NOT NULL)",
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


def _open_attestation_db_rw(att_db: Path) -> sqlite3.Connection:
    """Open owner_approval_attestations.sqlite3 with O_NOFOLLOW, mode 0644, and journal_mode=DELETE."""
    _validate_attestation_path(att_db.parent, expect_dir=True)
    for target in (att_db, Path(f"{att_db}-journal"), Path(f"{att_db}-wal"), Path(f"{att_db}-shm")):
        _validate_attestation_path(target, expect_dir=False)
    try:
        fd = os.open(
            str(att_db),
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            _ATTESTATION_DB_MODE,
        )
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise RuntimeError(f"refusing symlink in owner attestation path: {att_db}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"owner attestation file path must be a regular file: {att_db}")
        if stat.S_IMODE(st.st_mode) != _ATTESTATION_DB_MODE:
            os.fchmod(fd, _ATTESTATION_DB_MODE)
    finally:
        os.close(fd)
    con = sqlite3.connect(str(att_db), timeout=15.0)
    try:
        con.execute("PRAGMA busy_timeout=15000")
        con.execute("PRAGMA journal_mode=DELETE")
        ensure_owner_approval_attestations_schema(con)
        con.commit()
    except Exception:
        con.close()
        raise
    return con


def hmac_domain_for_approval_tag(approval_tag: str) -> str:
    """Return the stage-separated HMAC domain for a canonical approval tag."""
    norm = _stage.normalize_approval_tag(approval_tag)
    return OWNER_RELEASE_APPROVAL_HMAC_DOMAIN if norm == _stage.PR_CANDIDATE_APPROVAL_TAG else OWNER_MAIN_PROMOTION_HMAC_DOMAIN


def compute_owner_approval_hmac(
    *, key: bytes, approval_tag: str, session_id: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str, created_at: str,
) -> str:
    """Compute stage-separated HMAC-SHA256 over canonical Owner approval fields."""
    norm_tag = _stage.normalize_approval_tag(approval_tag)
    fields = [
        hmac_domain_for_approval_tag(norm_tag), norm_tag,
        str(session_id or "").strip().lower(), str(owner or "").strip().upper(),
        str(release_sha or "").strip().lower(), str(prompt_sha256 or "").strip().lower(),
        str(reply_sha256 or "").strip().lower(), str(created_at or "").strip(),
    ]
    canonical = json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def ensure_owner_approval_attestations_schema(con: sqlite3.Connection) -> None:
    """Create the immutable owner_approval_attestations table and triggers if absent."""
    for ddl in OWNER_APPROVAL_ATTESTATIONS_DDL:
        con.execute(ddl)


def _validate_attestation_fields(
    *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str,
) -> Tuple[str, str, str, str, str, str]:
    norm_sid = str(session_id or "").strip().lower()
    if not norm_sid:
        raise ValueError("session_id must be a non-empty string")
    norm_tag = _stage.normalize_approval_tag(approval_tag)
    norm_owner = str(owner or "").strip().upper()
    if not _OWNER_ID_RE.fullmatch(norm_owner):
        raise ValueError(f"owner must be A-K, got {owner!r}")
    norm_sha = str(release_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(norm_sha):
        raise ValueError(f"release_sha must be a 40-char hex SHA, got {release_sha!r}")
    norm_psha, norm_rsha = str(prompt_sha256 or "").strip().lower(), str(reply_sha256 or "").strip().lower()
    if not (_HEX64_RE.fullmatch(norm_psha) and _HEX64_RE.fullmatch(norm_rsha)):
        raise ValueError("prompt_sha256 and reply_sha256 must be 64-char hex SHA256 digests")
    return norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha


def record_owner_approval_attestation(
    session_db: Path, *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str,
    provider: str = "unknown", hmac_key_file: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
    created_at: Optional[str] = None, allow_missing_session_db: bool = False,
    allow_idempotent_same: bool = False,
) -> Dict[str, Any]:
    """Record an immutable HMAC-signed Owner approval attestation in owner_approval_attestations.sqlite3."""
    ledger = _ledger_mod()
    norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha = _validate_attestation_fields(
        session_id=session_id, approval_tag=approval_tag, owner=owner,
        release_sha=release_sha, prompt_sha256=prompt_sha256, reply_sha256=reply_sha256,
    )
    db_path = Path(session_db)
    if not db_path.is_file() and not allow_missing_session_db:
        raise ValueError(f"session provenance DB missing at {db_path}")
    att_db = resolve_owner_attestation_db_path(db_path, env=env)
    hmac_key, key_err = load_owner_approval_hmac_key(hmac_key_file, env=env)
    if hmac_key is None:
        raise ValueError(key_err)
    ts = str(created_at or "").strip() or ledger._now_iso()
    norm_provider = str(provider or "unknown").strip() or "unknown"
    sig = compute_owner_approval_hmac(
        key=hmac_key, approval_tag=norm_tag, session_id=norm_sid, owner=norm_owner,
        release_sha=norm_sha, prompt_sha256=norm_psha, reply_sha256=norm_rsha, created_at=ts,
    )
    with _attestation_write_lock(att_db):
        tb_ok, tb_err = _check_attestation_db_trust_boundary(db_path, att_db, allow_missing=True)
        if not tb_ok:
            if "symlink" in tb_err.lower():
                raise RuntimeError(tb_err)
            raise ValueError(tb_err)
        with closing(_open_attestation_db_rw(att_db)) as con:
            if allow_idempotent_same:
                existing = con.execute(
                    "SELECT approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac "
                    "FROM owner_approval_attestations WHERE session_id = ? LIMIT 1",
                    (norm_sid,),
                ).fetchone()
                if existing is not None:
                    ex_tag, ex_owner, ex_sha, ex_psha, ex_rsha, ex_prov, ex_ts, ex_hmac = existing
                    if (
                        str(ex_tag or "").strip().upper(),
                        str(ex_owner or "").strip().upper(),
                        str(ex_sha or "").strip().lower(),
                        str(ex_psha or "").strip().lower(),
                        str(ex_rsha or "").strip().lower(),
                    ) != (norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha):
                        raise ValueError(
                            f"owner approval attestation conflict for session {norm_sid}: "
                            f"existing binding mismatch (expected tag={norm_tag} owner={norm_owner} sha={norm_sha[:12]})"
                        )
                    return {
                        "session_id": norm_sid, "approval_tag": norm_tag, "owner": norm_owner, "release_sha": norm_sha,
                        "prompt_sha256": norm_psha, "reply_sha256": norm_rsha, "provider": str(ex_prov or norm_provider),
                        "created_at": str(ex_ts or ""), "receipt_hmac": str(ex_hmac or ""),
                        "attestation_db": str(att_db), "receipts_db": str(att_db), "already_recorded": True,
                    }
            con.execute(
                "INSERT INTO owner_approval_attestations "
                "(session_id,approval_tag,owner,release_sha,prompt_sha256,reply_sha256,provider,created_at,receipt_hmac) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha, norm_provider, ts, sig),
            )
            con.commit()
    return {
        "session_id": norm_sid, "approval_tag": norm_tag, "owner": norm_owner, "release_sha": norm_sha,
        "prompt_sha256": norm_psha, "reply_sha256": norm_rsha, "provider": norm_provider,
        "created_at": ts, "receipt_hmac": sig, "attestation_db": str(att_db), "receipts_db": str(att_db),
        "already_recorded": False,
    }


def maybe_record_owner_approval_attestation_from_dispatch(
    session_db: Path, *, session_id: str, prompt: str, reply: str,
    provider: str = "unknown", env: Optional[Mapping[str, str]] = None,
    hmac_key_file: Optional[Path] = None, require_hmac: bool = True,
    allow_missing_session_db: bool = False,
) -> Tuple[bool, str]:
    """Sign and store an owner approval attestation when dispatching an Owner prompt."""
    ledger = _ledger_mod()
    tag, tag_err = _stage.resolve_bridge_approval_tag(prompt)
    if tag_err is not None:
        raise ValueError(tag_err)
    if tag is None:
        return False, "not_owner_prompt"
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
        allow_idempotent_same=True,
    )
    if recorded.get("already_recorded"):
        return True, "already_recorded"
    return True, "ok"


def _fetch_attestation_row(r_db: Path, norm_sid: str, ledger: Any) -> Tuple[Optional[Tuple[Any, ...]], str]:
    try:
        with closing(ledger.open_readonly_sqlite(r_db)) as con:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (OWNER_APPROVAL_ATTESTATIONS_TABLE,)).fetchone() is None:
                return None, f"owner session {norm_sid} {OWNER_APPROVAL_ATTESTATIONS_TABLE} table missing in {r_db} (Fail-Closed)"
            row = con.execute(
                "SELECT approval_tag,owner,release_sha,prompt_sha256,reply_sha256,created_at,receipt_hmac "
                "FROM owner_approval_attestations WHERE session_id = ?", (norm_sid,),
            ).fetchone()
    except sqlite3.Error as exc:
        return None, f"owner session {norm_sid} attestation DB read error: {exc}"
    return (row, "ok") if row is not None else (None, f"owner session {norm_sid} missing release-train HMAC attestation (Fail-Closed)")


def verify_owner_approval_attestation(
    session_db: Path, *, session_id: str, approval_tag: str, owner: str,
    release_sha: str, prompt_sha256: str, reply_sha256: str, hmac_key_file: Optional[Path] = None,
) -> Tuple[bool, str]:
    """Fail-Closed verification of release-train-only HMAC attestation in owner_approval_attestations.sqlite3."""
    ledger = _ledger_mod()
    try:
        norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha = _validate_attestation_fields(
            session_id=session_id, approval_tag=approval_tag, owner=owner,
            release_sha=release_sha, prompt_sha256=prompt_sha256, reply_sha256=reply_sha256,
        )
    except ValueError as exc:
        return False, f"owner approval attestation invalid inputs: {exc}"
    db_path = Path(session_db)
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    att_db = resolve_owner_attestation_db_path(db_path)
    tb_ok, tb_err = _check_attestation_db_trust_boundary(db_path, att_db)
    if not tb_ok:
        return False, f"owner session {norm_sid} {tb_err}"
    hmac_key, key_err = load_owner_approval_hmac_key(hmac_key_file)
    if hmac_key is None:
        return False, f"owner session {norm_sid} {key_err}"
    row, row_err = _fetch_attestation_row(att_db, norm_sid, ledger)
    if row is None:
        return False, row_err
    r_tag, r_owner, r_sha, r_psha, r_rsha, r_created, r_hmac = row
    created_s, stored_hmac = str(r_created or "").strip(), str(r_hmac or "").strip().lower()
    if not created_s or not _HEX64_RE.fullmatch(stored_hmac):
        return False, f"owner session {norm_sid} attestation missing or invalid receipt_hmac"
    if (str(r_tag or "").strip().upper(), str(r_owner or "").strip().upper(), str(r_sha or "").strip().lower(),
            str(r_psha or "").strip().lower(), str(r_rsha or "").strip().lower()) != (norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha):
        return False, f"owner session {norm_sid} attestation binding mismatch (expected tag={norm_tag} owner={norm_owner} sha={norm_sha[:12]})"
    exp_hmac = compute_owner_approval_hmac(
        key=hmac_key, approval_tag=norm_tag, session_id=norm_sid, owner=norm_owner,
        release_sha=norm_sha, prompt_sha256=norm_psha, reply_sha256=norm_rsha, created_at=created_s,
    )
    if not hmac.compare_digest(stored_hmac, exp_hmac):
        return False, f"owner session {norm_sid} owner approval HMAC verification failed"
    return True, "ok"
