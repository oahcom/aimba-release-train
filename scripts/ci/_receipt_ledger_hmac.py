#!/usr/bin/env python3
"""Trust-boundary, archive verification, and HMAC helpers for Gemini receipt ledgers."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Callable, Collection, Optional, Tuple

sys.modules.setdefault("_receipt_ledger_hmac", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._receipt_ledger_hmac", sys.modules[__name__])

if __package__:
    from . import release_train_common as _common
else:
    import release_train_common as _common

ARCHIVES_DIR_NAME = "archives"
HMAC_KEY_FILE_ENV = "AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE"
DEFAULT_HMAC_KEY_FILE = "/etc/aimba/gemini-receipt-hmac.key"
_ALLOWED_SELF_KEY_MODES = frozenset({0o400, 0o600})
_ALLOWED_ROOT_EUID_KEY_MODES = frozenset({0o400, 0o600, 0o440})
_ALLOWED_ROOT_SHARED_KEY_MODE = 0o440
_MIN_HMAC_KEY_BYTES = 16
_MAX_HMAC_KEY_FILE_BYTES = 4096
_RECEIPT_HMAC_DOMAIN = "aimba-gemini-pr-review-receipt-v1"


def _check_receipts_trust_boundary(session_db: Path, r_db: Path, *, allow_missing: bool = False) -> Tuple[bool, str]:
    if r_db.parent.is_symlink() or r_db.is_symlink() or Path(f"{r_db}-wal").is_symlink() or Path(f"{r_db}-shm").is_symlink():
        return False, f"gemini receipts directory/DB/sidecar must not be a symlink: {r_db}"
    try:
        base_uid = session_db.stat().st_uid
    except OSError as exc:
        return False, f"gemini receipts stat error: {exc}"
    for target, expect_dir, label in ((r_db.parent, True, "directory"), (r_db, False, "DB")):
        try:
            st = target.lstat()
        except FileNotFoundError:
            if allow_missing:
                continue
            return False, f"gemini receipts DB absent at {r_db}"
        except OSError as exc:
            return False, f"gemini receipts stat error: {exc}"
        if (expect_dir and not stat.S_ISDIR(st.st_mode)) or (not expect_dir and not stat.S_ISREG(st.st_mode)):
            return False, f"gemini receipts {label} has invalid file type: {target}"
        if st.st_uid != base_uid:
            return False, "gemini receipts UID mismatch against session_db authority"
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return False, "gemini receipts directory/DB permissions must be private (0700/0600)"
    return True, "ok"


def _read_verified_archive(r_db: Path, archive_path: str, expected_sha: str, expected_uid: int) -> Tuple[Optional[str], str]:
    try:
        ap = Path(archive_path).resolve(strict=True)
        ap.relative_to((r_db.parent / ARCHIVES_DIR_NAME).resolve(strict=True))
        st = ap.stat()
        if st.st_uid != expected_uid or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            return None, "gemini archive ownership/mode violates private boundary"
        raw = ap.read_bytes()
    except Exception as exc:
        return None, f"gemini archive unavailable: {exc}"
    return (raw.decode("utf-8", errors="replace"), "gemini_archive") if hashlib.sha256(raw).hexdigest() == expected_sha else (None, "gemini archive SHA256 tampered")


def _validate_hmac_key_stat(
    st: os.stat_result,
    key_path: Path,
    *,
    euid: int,
    egid: int,
    supplementary_gids: Optional[Collection[int]] = None,
) -> Tuple[bool, str]:
    if not stat.S_ISREG(st.st_mode):
        return False, f"gemini receipt HMAC key path must be a regular file: {key_path}"
    mode = stat.S_IMODE(st.st_mode)
    if euid == 0:
        if st.st_uid != 0:
            return False, f"gemini receipt HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0)"
        if mode not in _ALLOWED_ROOT_EUID_KEY_MODES:
            return False, f"gemini receipt HMAC key file {key_path} permissions must be 0400, 0600, or 0440 (got {oct(mode)})"
        return True, "ok"
    if st.st_uid == euid:
        return (True, "ok") if mode in _ALLOWED_SELF_KEY_MODES else (False, f"gemini receipt HMAC key file {key_path} permissions must be 0400 or 0600 (got {oct(mode)})")
    if st.st_uid == 0:
        if st.st_gid not in ({egid} | set(supplementary_gids or ())):
            return False, f"gemini receipt HMAC key file {key_path} group gid {st.st_gid} untrusted (expected {egid})"
        return (True, "ok") if mode == _ALLOWED_ROOT_SHARED_KEY_MODE else (False, f"gemini receipt HMAC key file {key_path} permissions must be 0440 for root-owned shared key (got {oct(mode)})")
    return False, f"gemini receipt HMAC key file {key_path} owner uid {st.st_uid} untrusted (expected 0 or {euid})"


def load_gemini_receipt_hmac_key(
    hmac_key_file: Optional[Path] = None,
    *,
    validate_stat_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    os_mod: Any = os,
) -> Tuple[Optional[bytes], str]:
    key_path = Path((str(hmac_key_file) if hmac_key_file is not None else os.environ.get(HMAC_KEY_FILE_ENV, "").strip()) or DEFAULT_HMAC_KEY_FILE)
    validator = validate_stat_fn if validate_stat_fn is not None else _validate_hmac_key_stat
    try:
        fd = os_mod.open(str(key_path), os_mod.O_RDONLY | getattr(os_mod, "O_NOFOLLOW", 0) | getattr(os_mod, "O_NONBLOCK", 0))
    except OSError as exc:
        return None, f"gemini receipt HMAC key unavailable at {key_path}: {exc}"
    try:
        st = os_mod.fstat(fd)
        if not (ok_st := validator(st, key_path, euid=os_mod.geteuid(), egid=os_mod.getegid(), supplementary_gids=getattr(os_mod, "getgroups", tuple)()))[0]:
            return None, ok_st[1]
        if st.st_size > _MAX_HMAC_KEY_FILE_BYTES:
            return None, f"gemini receipt HMAC key file {key_path} exceeds maximum size ({_MAX_HMAC_KEY_FILE_BYTES} bytes)"
        chunks, total, limit = [], 0, _MAX_HMAC_KEY_FILE_BYTES + 1
        while total < limit and (chunk := os_mod.read(fd, limit - total)):
            chunks.append(chunk)
            total += len(chunk)
        if total > _MAX_HMAC_KEY_FILE_BYTES:
            return None, f"gemini receipt HMAC key file {key_path} exceeds maximum size ({_MAX_HMAC_KEY_FILE_BYTES} bytes)"
    except OSError as exc:
        return None, f"gemini receipt HMAC key read error at {key_path}: {exc}"
    finally:
        os_mod.close(fd)
    key_bytes = b"".join(chunks).rstrip(b"\r\n")
    return (key_bytes, "ok") if len(key_bytes) >= _MIN_HMAC_KEY_BYTES else (None, f"gemini receipt HMAC key too short (minimum {_MIN_HMAC_KEY_BYTES} bytes required)")


def compute_gemini_pr_receipt_hmac(
    *,
    key: bytes,
    review_id: str,
    repo: str,
    pr_number: int,
    head_sha: str,
    reviewer_slot: str,
    prompt_sha256: str,
    reply_sha256: str,
    created_at: str,
) -> str:
    fields = [
        _RECEIPT_HMAC_DOMAIN,
        review_id.strip().lower(),
        repo.strip().lower(),
        int(pr_number),
        head_sha.strip().lower(),
        reviewer_slot.strip(),
        prompt_sha256.strip().lower(),
        reply_sha256.strip().lower(),
        created_at.strip(),
    ]
    canonical = json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def _validate_pr_target(
    repo: Optional[str],
    pr_number: Optional[int],
    head_sha: str,
    integration_commit_sha: Optional[str],
) -> Tuple[Optional[Tuple[str, int, str, Optional[str]]], str]:
    if not (clean_repo := _common.validate_repo_slug(repo)):
        return None, f"invalid repository {repo!r} (expected owner/name)"
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        return None, f"pr_number must be a positive integer, got {pr_number!r}"
    if not _common.HEX40_RE.fullmatch(clean_head := str(head_sha or "").strip().lower()):
        return None, f"head_sha must be a 40-char hex SHA, got {head_sha!r}"
    clean_int = (
        (str(integration_commit_sha).strip().lower() if isinstance(integration_commit_sha, str) else "")
        if integration_commit_sha is not None
        else None
    )
    if clean_int is not None and not _common.HEX40_RE.fullmatch(clean_int):
        return None, f"integration_commit_sha must be a 40-char hex SHA, got {integration_commit_sha!r}"
    return (clean_repo, pr_number, clean_head, clean_int), "ok"


def _prompt_binds_sha(prompt: str, clean_head: str, clean_int: Optional[str]) -> bool:
    return clean_head in prompt.lower() or (clean_int is not None and clean_int in prompt.lower())
