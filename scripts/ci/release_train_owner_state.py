"""Fail-Closed Owner state persistence & reuse helpers (canonical exact-SHA + Stage 1 module-scope diff-hash).

Two strictly bounded, cryptographically verified reuse layers over the immutable
``so-mcp``-owned ``gemini_owner_receipts`` ledger:

1. Exact-``target_sha`` canonical restart reuse (Stage 1 Module Owners & Stage 2 Chief Owner):
   Strips ONLY the ephemeral random suffix of ``release-staging/split-YYYY-MM-DD-<hex>``
   while requiring exact 40-char ``release_sha``, exact ``owner_id``, intact ``0700/0600``
   UID-verified archive SHA256, and latest-verdict == ``APPROVE`` (Fail-Closed on newer ``REJECT``).

2. Stage 1 Module-Scope cryptographic diff-hash reuse (Stage 1 Module Owners ``B..I`` ONLY):
   Never applies to Stage 2 Chief Owner ``A`` (Chief Owner always reviews the exact final
   ``target_sha``). Reuses a prior verified ``APPROVE`` from ``S_old`` onto ``S_new`` ONLY when:
   - ``main_sha`` is identical;
   - ``owners_cfg["owners"][owner_id]`` rule spec hash is identical;
   - ``baseline_only`` and ``partial_batch`` flags are identical;
   - The sorted owned file set mapped by ``map_changed_paths_to_owners()`` and the exact
     ``git diff --binary --no-ext-diff --no-textconv --full-index <main_sha>..<S>`` bytes
     over those owned paths produce an identical ``scope_diff_sha256``;
   - The immutable ``so-mcp``-owned receipt & archive re-verify cleanly for ``S_old``;
   - The newest indexed verdict for ``(owner_id, main_sha, scope_diff_sha256)`` is ``APPROVE``
     (Fail-Closed: any newer ``REJECT`` blocks reusing an older ``APPROVE``);
   - ``session_id`` is not in ``forbidden_sessions``.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as ra
from release_approval_roster import map_changed_paths_to_owners

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OWNER_ID_RE = re.compile(r"^[A-Z]$")
EPHEMERAL_STAGING_BRANCH_RE = re.compile(
    r"\brelease-staging/split-(\d{4}-\d{2}-\d{2})-[0-9a-f]{6,16}\b"
)
OWNER_SCOPE_VERSION = "AIMBA_OWNER_SCOPE_V1"

ENV_SCOPE_OWNER_ID = "AIMBA_OWNER_SCOPE_ID"
ENV_SCOPE_MAIN_SHA = "AIMBA_OWNER_SCOPE_MAIN_SHA"
ENV_SCOPE_RELEASE_SHA = "AIMBA_OWNER_SCOPE_RELEASE_SHA"
ENV_SCOPE_DIFF_SHA256 = "AIMBA_OWNER_SCOPE_DIFF_SHA256"
ENV_CANONICAL_PROMPT_SHA256 = "AIMBA_OWNER_CANONICAL_PROMPT_SHA256"


@dataclass(frozen=True)
class OwnerScopeContext:
    """Cryptographic scope & canonical prompt identity for a single Owner evaluation."""

    owner_id: str
    main_sha: str
    release_sha: str
    canonical_prompt_sha256: str
    scope_diff_sha256: str = ""
    owned_paths: Tuple[str, ...] = ()

    def to_dispatch_env(self) -> Dict[str, str]:
        env: Dict[str, str] = {
            ENV_SCOPE_OWNER_ID: self.owner_id,
            ENV_SCOPE_MAIN_SHA: self.main_sha,
            ENV_SCOPE_RELEASE_SHA: self.release_sha,
            ENV_CANONICAL_PROMPT_SHA256: self.canonical_prompt_sha256,
        }
        if self.scope_diff_sha256:
            env[ENV_SCOPE_DIFF_SHA256] = self.scope_diff_sha256
        return env


def canonicalize_owner_prompt_for_reuse(prompt: str) -> str:
    """Normalize ONLY ephemeral random split-staging branch suffixes for restart reuse."""
    return EPHEMERAL_STAGING_BRANCH_RE.sub(
        r"release-staging/split-\1-<ephemeral>", prompt or ""
    )


def canonical_prompt_sha256(prompt: str) -> str:
    """Return SHA-256 of ``prompt`` with ephemeral staging-branch UUID suffixes normalized."""
    return hashlib.sha256(
        canonicalize_owner_prompt_for_reuse(prompt).encode("utf-8")
    ).hexdigest()


def build_chief_canonical_context(
    *,
    owner_id: str,
    main_sha: str,
    release_sha: str,
    prompt: str,
) -> Optional[OwnerScopeContext]:
    """Build exact-SHA canonical context for Stage 2 Chief Owner (never cross-SHA scope reuse)."""
    oid = (owner_id or "").strip().upper()
    m_sha = (main_sha or "").strip().lower()
    r_sha = (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(m_sha) and _HEX40_RE.fullmatch(r_sha)):
        return None
    return OwnerScopeContext(
        owner_id=oid,
        main_sha=m_sha,
        release_sha=r_sha,
        canonical_prompt_sha256=canonical_prompt_sha256(prompt),
        scope_diff_sha256="",
        owned_paths=(),
    )


def compute_owner_scope_context(
    repo_root: Path,
    *,
    main_sha: str,
    release_sha: str,
    owner_id: str,
    owners_cfg: Mapping[str, Any],
    changed_files: Sequence[str],
    prompt: str,
    baseline_only: bool = False,
    partial_batch: bool = False,
) -> Optional[OwnerScopeContext]:
    """Compute Stage 1 per-owner cryptographic diff-hash over exact owned paths (Fail-Closed)."""
    oid = (owner_id or "").strip().upper()
    m_sha = (main_sha or "").strip().lower()
    r_sha = (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(m_sha) and _HEX40_RE.fullmatch(r_sha)):
        return None
    if "chief_owner" not in owners_cfg:
        return None
    chief = str(owners_cfg.get("chief_owner") or "A").strip().upper()
    if oid == chief:
        return None
    owners_map = owners_cfg.get("owners")
    if not isinstance(owners_map, Mapping):
        return None
    spec = owners_map.get(oid)
    if spec is None:
        return None

    matched_by_owner, _ = map_changed_paths_to_owners(changed_files, owners_cfg)
    owned_paths = tuple(matched_by_owner.get(oid) or ())
    canon_sha = canonical_prompt_sha256(prompt)
    if not owned_paths:
        return OwnerScopeContext(
            owner_id=oid,
            main_sha=m_sha,
            release_sha=r_sha,
            canonical_prompt_sha256=canon_sha,
            scope_diff_sha256="",
            owned_paths=(),
        )

    pathspec_payload = ("\x00".join(owned_paths) + "\x00").encode("utf-8")
    spec_hash = hashlib.sha256(
        json.dumps(spec, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    h = hashlib.sha256()
    h.update(f"{OWNER_SCOPE_VERSION}\0{m_sha}\0{oid}\0{spec_hash}\0".encode("utf-8"))
    h.update(f"{1 if baseline_only else 0}\0{1 if partial_batch else 0}\0".encode("utf-8"))
    h.update(pathspec_payload)
    h.update(b"\0DIFF\0")
    chunk_size = 200
    for idx in range(0, len(owned_paths), chunk_size):
        chunk = list(owned_paths[idx : idx + chunk_size])
        try:
            proc = subprocess.run(
                [
                    "git",
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--binary",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--full-index",
                    f"{m_sha}..{r_sha}",
                    "--",
                    *chunk,
                ],
                cwd=str(repo_root),
                capture_output=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return OwnerScopeContext(
                owner_id=oid,
                main_sha=m_sha,
                release_sha=r_sha,
                canonical_prompt_sha256=canon_sha,
                scope_diff_sha256="",
                owned_paths=owned_paths,
            )
        if proc.returncode != 0:
            return OwnerScopeContext(
                owner_id=oid,
                main_sha=m_sha,
                release_sha=r_sha,
                canonical_prompt_sha256=canon_sha,
                scope_diff_sha256="",
                owned_paths=owned_paths,
            )
        h.update(proc.stdout)
    return OwnerScopeContext(
        owner_id=oid,
        main_sha=m_sha,
        release_sha=r_sha,
        canonical_prompt_sha256=canon_sha,
        scope_diff_sha256=h.hexdigest(),
        owned_paths=owned_paths,
    )


def build_stage1_scope_contexts(
    repo_root: Path,
    *,
    main_sha: str,
    release_sha: str,
    owners_cfg: Mapping[str, Any],
    changed_files: Sequence[str],
    owner_prompts: Sequence[Tuple[str, str]],
    baseline_only: bool = False,
    partial_batch: bool = False,
) -> Dict[str, OwnerScopeContext]:
    """Compute Stage 1 per-owner scope contexts for all impacted module owners."""
    out: Dict[str, OwnerScopeContext] = {}
    for oid, prompt in owner_prompts:
        ctx = compute_owner_scope_context(
            repo_root,
            main_sha=main_sha,
            release_sha=release_sha,
            owner_id=oid,
            owners_cfg=owners_cfg,
            changed_files=changed_files,
            prompt=prompt,
            baseline_only=baseline_only,
            partial_batch=partial_batch,
        )
        if ctx is not None:
            out[oid] = ctx
    return out


def ensure_owner_scope_index_schema(con: sqlite3.Connection) -> None:
    """Create append-only immutable companion index table in receipts.sqlite3."""
    con.execute(
        """CREATE TABLE IF NOT EXISTS gemini_owner_scope_index (
            session_id TEXT PRIMARY KEY NOT NULL REFERENCES gemini_owner_receipts(session_id),
            owner_id TEXT NOT NULL,
            main_sha TEXT NOT NULL,
            release_sha TEXT NOT NULL,
            scope_diff_sha256 TEXT NOT NULL DEFAULT '',
            canonical_prompt_sha256 TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK(verdict IN ('APPROVE','REJECT','UNKNOWN')),
            created_at TEXT NOT NULL
        )"""
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_gemini_scope_lookup "
        "ON gemini_owner_scope_index(owner_id, main_sha, scope_diff_sha256)"
    )
    con.execute(
        "CREATE INDEX IF NOT EXISTS idx_gemini_canonical_lookup "
        "ON gemini_owner_scope_index(owner_id, release_sha, canonical_prompt_sha256)"
    )
    con.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_gemini_scope_index_immutable "
        "BEFORE UPDATE ON gemini_owner_scope_index "
        "BEGIN SELECT RAISE(ABORT, 'gemini scope index is immutable'); END"
    )
    con.execute(
        "CREATE TRIGGER IF NOT EXISTS trg_gemini_scope_index_no_delete "
        "BEFORE DELETE ON gemini_owner_scope_index "
        "BEGIN SELECT RAISE(ABORT, 'gemini scope index cannot be deleted'); END"
    )


def record_owner_scope_index_row(
    con: sqlite3.Connection,
    *,
    session_id: str,
    prompt: str,
    reply: str,
    env: Mapping[str, str],
    created_at: str,
) -> bool:
    """Persist validated append-only scope index row inside the receipts transaction."""
    oid = (env.get(ENV_SCOPE_OWNER_ID) or "").strip().upper()
    m_sha = (env.get(ENV_SCOPE_MAIN_SHA) or "").strip().lower()
    r_sha = (env.get(ENV_SCOPE_RELEASE_SHA) or "").strip().lower()
    scope_sha = (env.get(ENV_SCOPE_DIFF_SHA256) or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(m_sha) and _HEX40_RE.fullmatch(r_sha)):
        return False
    if r_sha not in prompt:
        return False
    if scope_sha and not _HEX64_RE.fullmatch(scope_sha):
        return False
    canon_sha = canonical_prompt_sha256(prompt)
    parsed, _ = ra.parse_owner_approval(
        reply,
        expected_owner=oid,
        expected_sha=r_sha,
        expected_session_id=session_id,
        require_expected_session_id=True,
    )
    verdict = parsed.verdict if parsed is not None and parsed.verdict in ("APPROVE", "REJECT") else "UNKNOWN"
    con.execute(
        """INSERT INTO gemini_owner_scope_index
           (session_id,owner_id,main_sha,release_sha,scope_diff_sha256,canonical_prompt_sha256,verdict,created_at)
           VALUES(?,?,?,?,?,?,?,?)""",
        (session_id, oid, m_sha, r_sha, scope_sha, canon_sha, verdict, created_at),
    )
    return True


def _verify_receipt_row_for_reuse(
    r_db: Path,
    *,
    sid: str,
    prompt_text: str,
    reply_sha: str,
    archive_path: str,
    archive_sha: str,
    base_uid: int,
    expected_owner: str,
    expected_release_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    read_archive_fn: Callable[[Path, str, str, int], Tuple[Optional[str], str]],
) -> Optional[ra.OwnerApproval]:
    if expected_release_sha not in prompt_text or not owner_prompt_matcher(prompt_text, expected_owner):
        return None
    if not reply_sha or reply_sha != archive_sha:
        return None
    reply_text, _ = read_archive_fn(r_db, archive_path, reply_sha, base_uid)
    if reply_text is None:
        return None
    parsed, _ = ra.parse_owner_approval(
        reply_text,
        expected_owner=expected_owner,
        expected_sha=expected_release_sha,
        expected_session_id=sid,
        require_expected_session_id=True,
    )
    return parsed


def _lookup_canonical_exact_sha(
    con: sqlite3.Connection,
    r_db: Path,
    *,
    release_sha: str,
    oid: str,
    canon_sha: str,
    base_uid: int,
    forbidden: set[str],
    owner_prompt_matcher: Callable[[str, str], bool],
    read_archive_fn: Callable[[Path, str, str, int], Tuple[Optional[str], str]],
) -> Tuple[Optional[Tuple[ra.OwnerApproval, str]], bool]:
    rows = con.execute(
        "SELECT session_id,prompt_text,reply_sha256,archive_path,archive_sha256 "
        "FROM gemini_owner_receipts WHERE instr(prompt_text, ?) > 0 ORDER BY rowid DESC",
        (release_sha,),
    ).fetchall()
    for sid, prompt_text, reply_sha, archive_path, archive_sha in rows:
        if not owner_prompt_matcher(prompt_text, oid):
            continue
        if canonical_prompt_sha256(prompt_text) != canon_sha:
            continue
        parsed = _verify_receipt_row_for_reuse(
            r_db,
            sid=sid,
            prompt_text=prompt_text,
            reply_sha=reply_sha,
            archive_path=archive_path,
            archive_sha=archive_sha,
            base_uid=base_uid,
            expected_owner=oid,
            expected_release_sha=release_sha,
            owner_prompt_matcher=owner_prompt_matcher,
            read_archive_fn=read_archive_fn,
        )
        # Fail-Closed: if the latest matching receipt for this exact commit is REJECT or invalid,
        # block fallback to any older scope-diff receipt.
        if parsed is None or parsed.verdict != "APPROVE":
            return None, True
        if sid.lower() in forbidden:
            continue
        return (parsed, "canonical_exact_sha"), False
    return None, False


def _lookup_module_scope_diff(
    con: sqlite3.Connection,
    r_db: Path,
    *,
    release_sha: str,
    oid: str,
    scope_context: OwnerScopeContext,
    base_uid: int,
    forbidden: set[str],
    owner_prompt_matcher: Callable[[str, str], bool],
    read_archive_fn: Callable[[Path, str, str, int], Tuple[Optional[str], str]],
) -> Optional[Tuple[ra.OwnerApproval, str]]:
    has_tbl = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='gemini_owner_scope_index'"
    ).fetchone()
    if has_tbl is None:
        return None
    rows = con.execute(
        "SELECT s.session_id, s.release_sha, s.verdict, "
        "       r.prompt_text, r.reply_sha256, r.archive_path, r.archive_sha256 "
        "FROM gemini_owner_scope_index s "
        "JOIN gemini_owner_receipts r ON r.session_id = s.session_id "
        "WHERE s.owner_id=? AND s.main_sha=? AND s.scope_diff_sha256=? "
        "ORDER BY s.rowid DESC",
        (oid, scope_context.main_sha, scope_context.scope_diff_sha256),
    ).fetchall()
    for sid, old_sha, indexed_verdict, prompt_text, reply_sha, archive_path, archive_sha in rows:
        if indexed_verdict != "APPROVE":
            return None
        parsed = _verify_receipt_row_for_reuse(
            r_db,
            sid=sid,
            prompt_text=prompt_text,
            reply_sha=reply_sha,
            archive_path=archive_path,
            archive_sha=archive_sha,
            base_uid=base_uid,
            expected_owner=oid,
            expected_release_sha=old_sha,
            owner_prompt_matcher=owner_prompt_matcher,
            read_archive_fn=read_archive_fn,
        )
        if parsed is None or parsed.verdict != "APPROVE":
            return None
        if sid.lower() in forbidden:
            continue
        prefix = f"[reused scope_diff={scope_context.scope_diff_sha256[:12]} from {old_sha[:12]}]"
        summary = f"{prefix} {parsed.summary}".strip() if parsed.summary else prefix
        rebound = ra.OwnerApproval(
            owner=parsed.owner,
            release_sha=release_sha,
            session_id=parsed.session_id,
            verdict="APPROVE",
            rejected_prs=(),
            summary=summary,
            batch_block=False,
        )
        return rebound, f"module_scope_diff:{old_sha[:12]}:{scope_context.scope_diff_sha256[:12]}"
    return None


def find_reusable_owner_approval_in_receipts(
    session_db: Path,
    *,
    release_sha: str,
    expected_owner: str,
    expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    forbidden_sessions: Sequence[str] = (),
    scope_context: Optional[OwnerScopeContext] = None,
    chief_owner: str = "A",
) -> Optional[Tuple[ra.OwnerApproval, str]]:
    """Fail-Closed lookup of reusable verified Gemini Owner APPROVE (canonical exact-SHA or Stage 1 scope diff)."""
    from release_train_gemini_receipts import (
        _check_receipts_trust_boundary,
        _read_verified_archive,
        receipts_db_path_for,
    )

    oid = (expected_owner or "").strip().upper()
    r_sha = (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(r_sha)):
        return None
    r_db = receipts_db_path_for(session_db)
    ok_tb, _ = _check_receipts_trust_boundary(session_db, r_db)
    if not ok_tb:
        return None
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    base_uid = session_db.stat().st_uid
    canon_sha = canonical_prompt_sha256(expected_prompt)
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            exact, blocked = _lookup_canonical_exact_sha(
                con,
                r_db,
                release_sha=r_sha,
                oid=oid,
                canon_sha=canon_sha,
                base_uid=base_uid,
                forbidden=forbidden,
                owner_prompt_matcher=owner_prompt_matcher,
                read_archive_fn=_read_verified_archive,
            )
            if blocked:
                return None
            if exact is not None:
                return exact
            if (
                oid != (chief_owner or "A").strip().upper()
                and scope_context is not None
                and scope_context.owner_id == oid
                and _HEX64_RE.fullmatch(scope_context.scope_diff_sha256)
            ):
                return _lookup_module_scope_diff(
                    con,
                    r_db,
                    release_sha=r_sha,
                    oid=oid,
                    scope_context=scope_context,
                    base_uid=base_uid,
                    forbidden=forbidden,
                    owner_prompt_matcher=owner_prompt_matcher,
                    read_archive_fn=_read_verified_archive,
                )
            return None
        finally:
            con.close()
    except sqlite3.Error:
        return None
