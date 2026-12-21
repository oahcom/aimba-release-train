#!/usr/bin/env python3
"""Stage-separated HMAC-SHA256 anti-forgery attestation for release-train Owner approvals."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

if __package__:
    from . import _owner_approval_stage as _stage
else:
    import _owner_approval_stage as _stage

OWNER_APPROVAL_ATTESTATIONS_TABLE = "owner_approval_attestations"
OWNER_RELEASE_APPROVAL_HMAC_DOMAIN = "aimba-release-owner-approval-v1"
OWNER_MAIN_PROMOTION_HMAC_DOMAIN = "aimba-main-promotion-approval-v1"
REQUIRE_OWNER_HMAC_ENV = "AIMBA_REQUIRE_OWNER_HMAC"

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
    created_at: Optional[str] = None, allow_missing_session_db: bool = False,
) -> Dict[str, Any]:
    """Record an immutable HMAC-signed Owner approval attestation in receipts.sqlite3."""
    ledger = _ledger_mod()
    norm_sid, norm_tag, norm_owner, norm_sha, norm_psha, norm_rsha = _validate_attestation_fields(
        session_id=session_id, approval_tag=approval_tag, owner=owner,
        release_sha=release_sha, prompt_sha256=prompt_sha256, reply_sha256=reply_sha256,
    )
    db_path = Path(session_db)
    r_db = ledger.receipts_db_path_for(db_path)
    if db_path.is_file():
        tb_ok, tb_err = ledger._check_receipts_trust_boundary(db_path, r_db, allow_missing=True)
        if not tb_ok:
            raise ValueError(tb_err)
    elif not allow_missing_session_db:
        raise ValueError(f"session provenance DB missing at {db_path}")
    hmac_key, key_err = ledger.load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None:
        raise ValueError(key_err)
    ts = str(created_at or "").strip() or ledger._now_iso()
    norm_provider = str(provider or "unknown").strip() or "unknown"
    sig = compute_owner_approval_hmac(
        key=hmac_key, approval_tag=norm_tag, session_id=norm_sid, owner=norm_owner,
        release_sha=norm_sha, prompt_sha256=norm_psha, reply_sha256=norm_rsha, created_at=ts,
    )
    with closing(ledger._init_receipts_db(r_db)) as con:
        ensure_owner_approval_attestations_schema(con)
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
        "created_at": ts, "receipt_hmac": sig, "receipts_db": str(r_db),
    }


def _attestation_already_exists(r_db: Path, norm_sid: str, ledger: Any) -> bool:
    if not r_db.is_file():
        return False
    try:
        with closing(ledger.open_readonly_sqlite(r_db)) as con:
            if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name = ?", (OWNER_APPROVAL_ATTESTATIONS_TABLE,)).fetchone() is None:
                return False
            return con.execute("SELECT 1 FROM owner_approval_attestations WHERE session_id = ? LIMIT 1", (norm_sid,)).fetchone() is not None
    except sqlite3.Error:
        return False


def maybe_record_owner_approval_attestation_from_dispatch(
    session_db: Path, *, session_id: str, prompt: str, reply: str,
    provider: str = "unknown", env: Optional[Mapping[str, str]] = None,
    hmac_key_file: Optional[Path] = None, require_hmac: bool = False,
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
    r_db = ledger.receipts_db_path_for(Path(session_db))
    if _attestation_already_exists(r_db, norm_sid, ledger):
        return True, "already_recorded"
    eff_env = env or {}
    env_key = str(eff_env.get(ledger.HMAC_KEY_FILE_ENV) or "").strip()
    eff_key_file = hmac_key_file if hmac_key_file is not None else (Path(env_key) if env_key else None)
    key, key_err = ledger.load_gemini_receipt_hmac_key(eff_key_file)
    if key is None:
        must_fail = require_hmac or str(eff_env.get(REQUIRE_OWNER_HMAC_ENV) or "").strip().lower() in ("1", "true", "yes")
        if must_fail:
            raise RuntimeError(f"Fail-Closed owner approval HMAC attestation unavailable: {key_err}")
        print(f"WARNING: skipping owner approval HMAC attestation ({key_err})", file=sys.stderr)
        return False, key_err
    record_owner_approval_attestation(
        Path(session_db), session_id=norm_sid, approval_tag=tag, owner=owner, release_sha=release_sha,
        prompt_sha256=ledger.sha256_text(prompt), reply_sha256=ledger.sha256_text(reply),
        provider=provider, hmac_key_file=eff_key_file, allow_missing_session_db=allow_missing_session_db,
    )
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
    """Fail-Closed verification of release-train-only HMAC attestation in receipts.sqlite3."""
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
    r_db = ledger.receipts_db_path_for(db_path)
    tb_ok, tb_err = ledger._check_receipts_trust_boundary(db_path, r_db)
    if not tb_ok:
        return False, f"owner session {norm_sid} {tb_err}"
    hmac_key, key_err = ledger.load_gemini_receipt_hmac_key(hmac_key_file)
    if hmac_key is None:
        return False, f"owner session {norm_sid} {key_err}"
    row, row_err = _fetch_attestation_row(r_db, norm_sid, ledger)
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
