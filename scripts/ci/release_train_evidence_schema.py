"""Canonical AIMBA_REVIEW_EVIDENCE schema, single-source normalizer/hasher, and non-retroactive cutoff policy.

Design Invariants (Fail-Closed):
  - V1 (Baseline Security Floor, IMMUTABLE): exact head_sha (>=12 hex, no padding),
    APPROVE_2X, 3 distinct valid sessions (no backticks or embedded whitespace),
    cold-start session.create + latest SHA-bound session.send, review intent / PR /
    repo / supersedes bindings, durable receipt + SHA256 raw reply verification,
    strict APPROVE verdict, non-duplicate reviewer replies, and exact digest match
    for any declared digest fields. NEVER relaxed for any historical commit.
  - V2 (Canonical 11-Field Strict Format, NON-RETROACTIVE): requires full 40-char
    hex head_sha and all 11 canonical fields (including 64-char prompt/reply SHA256
    digests and inline replies matching reply_sha256). Enforced for commits with
    commit_timestamp >= cutoff or explicit min_schema_version >= 2; never
    retroactively poisons historical pre-cutoff commits already merged into release/*.
  - No self-downgrade: a marker declaring schema_version < required_schema_version
    is rejected Fail-Closed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$", re.IGNORECASE)
GEMINI_REVIEWER_RE = re.compile(r"^gemini-[a-z0-9][a-z0-9._-]{2,63}$", re.IGNORECASE)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.IGNORECASE)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)

CHATGPT_REVIEW_PROVIDERS = frozenset({"chatgpt", "so-mcp"})
GEMINI_REVIEW_PROVIDERS = frozenset({"gemini", "gemini-subagent"})
ALLOWED_REVIEW_PROVIDERS = CHATGPT_REVIEW_PROVIDERS | GEMINI_REVIEW_PROVIDERS

EVIDENCE_SCHEMA_V1 = 1
EVIDENCE_SCHEMA_V2 = 2
LATEST_EVIDENCE_SCHEMA_VERSION = EVIDENCE_SCHEMA_V2
DEFAULT_SCHEMA_V2_CUTOFF_UTC = "2026-12-10T06:00:00Z"
SCHEMA_CUTOFF_ENV_VAR = "AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF"

CANONICAL_EVIDENCE_FIELDS: Tuple[str, ...] = (
    "head_sha",
    "worker_session",
    "reviewer_1",
    "reviewer_2",
    "verdict",
    "reviewer_1_prompt_sha256",
    "reviewer_2_prompt_sha256",
    "reviewer_1_reply_sha256",
    "reviewer_2_reply_sha256",
    "reviewer_1_reply",
    "reviewer_2_reply",
)
REVIEW_PROMPT_INTENT_RE = re.compile(
    r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验",
    re.IGNORECASE,
)


def sha256_text(text: str) -> str:
    """Single canonical UTF-8 SHA256 hasher shared by publisher and verifier."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_timestamp_field(value: Any) -> str:
    """Normalize an optional metadata timestamp field to a stripped string."""
    return str(value or "").strip()


def normalize_review_provider(raw: Any) -> Tuple[Optional[str], str]:
    """Normalize optional review_provider field (defaults to 'chatgpt'; Fail-Closed on unknown values)."""
    if raw is None:
        return "chatgpt", "ok"
    if not isinstance(raw, str):
        return None, f"invalid review_provider {raw!r}: must be a string"
    cleaned = raw.strip().lower()
    if not cleaned:
        return None, "review_provider must not be empty"
    if cleaned in ALLOWED_REVIEW_PROVIDERS:
        return cleaned, "ok"
    return None, (
        f"unsupported review_provider {raw!r}; expected one of "
        "chatgpt, so-mcp, gemini, gemini-subagent"
    )


def is_gemini_review_provider(provider: Optional[str]) -> bool:
    """Return True iff the review provider designates independent Gemini dual-review."""
    return str(provider or "").strip().lower() in GEMINI_REVIEW_PROVIDERS


def resolve_reviewer_providers(
    review_provider: Any = None,
    reviewer_1_provider: Any = None,
    reviewer_2_provider: Any = None,
) -> Tuple[Optional[str], Optional[str], Optional[str], str]:
    """Resolve global + per-reviewer providers (optional per-reviewer overrides fall back to review_provider)."""
    norm_global, g_err = normalize_review_provider(review_provider)
    if norm_global is None:
        return None, None, None, g_err
    resolved: Dict[str, str] = {}
    for field, raw_val in (("reviewer_1_provider", reviewer_1_provider), ("reviewer_2_provider", reviewer_2_provider)):
        if raw_val is None:
            resolved[field] = norm_global
        else:
            norm_slot, s_err = normalize_review_provider(raw_val)
            if norm_slot is None:
                return None, None, None, s_err.replace("review_provider", field)
            resolved[field] = norm_slot
    return norm_global, resolved["reviewer_1_provider"], resolved["reviewer_2_provider"], "ok"


def validate_session_ids(
    worker: str,
    rev1: str,
    rev2: str,
    *,
    review_provider: Optional[str] = None,
    reviewer_1_provider: Optional[str] = None,
    reviewer_2_provider: Optional[str] = None,
) -> Tuple[bool, str, bool]:
    """Validate 3-session format and distinctness (Fail-Closed; rejects backticks and newlines)."""
    norm_provider, prov1, prov2, prov_err = resolve_reviewer_providers(
        review_provider, reviewer_1_provider, reviewer_2_provider,
    )
    if norm_provider is None:
        return False, prov_err, False
    for role, sid in (("worker_session", worker), ("reviewer_1", rev1), ("reviewer_2", rev2)):
        if "`" in sid:
            return False, f"{role} {sid!r} must not contain backticks", False
    worker_is_uuid = bool(UUID_SESSION_RE.fullmatch(worker))
    if not worker_is_uuid and not NON_CHATGPT_WORKER_RE.fullmatch(worker):
        return False, (
            f"worker_session {worker!r} is neither a valid UUID nor a valid "
            "gemini/opencode session ID"
        ), False
    for role, sid, slot_prov in (("reviewer_1", rev1, prov1), ("reviewer_2", rev2, prov2)):
        if is_gemini_review_provider(slot_prov):
            if not (UUID_SESSION_RE.fullmatch(sid) or GEMINI_REVIEWER_RE.fullmatch(sid)):
                return False, f"{role} {sid!r} is neither a valid UUID nor a valid gemini reviewer ID", False
        else:
            if not UUID_SESSION_RE.fullmatch(sid):
                return False, f"{role} {sid!r} is not a valid UUID", False
    if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
        return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct", False
    return True, "ok", worker_is_uuid


def _parse_utc_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timezone-aware timestamp into UTC (Fail-Closed on naive/invalid)."""
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    iso = cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)


def get_schema_version_cutoffs(
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Dict[int, datetime]:
    """Return parsed UTC cutoff timestamps keyed by schema version."""
    if rule_cutoffs is not None:
        raw_map: Mapping[int, str] = rule_cutoffs
    else:
        env_cutoff = os.environ.get(SCHEMA_CUTOFF_ENV_VAR, "").strip()
        raw_map = {EVIDENCE_SCHEMA_V2: env_cutoff or DEFAULT_SCHEMA_V2_CUTOFF_UTC}
    parsed: Dict[int, datetime] = {}
    for ver, raw_ts in raw_map.items():
        if (
            isinstance(ver, bool)
            or not isinstance(ver, int)
            or ver < EVIDENCE_SCHEMA_V2
            or ver > LATEST_EVIDENCE_SCHEMA_VERSION
        ):
            raise ValueError(f"unsupported cutoff schema version {ver!r}")
        parsed[ver] = _parse_utc_timestamp(raw_ts)
    return parsed


def resolve_required_schema_version(
    *,
    commit_timestamp: Optional[str] = None,
    min_schema_version: Optional[int] = None,
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Tuple[Optional[int], Optional[str]]:
    """Resolve minimum required evidence schema version from trusted commit timestamp + cutoffs."""
    floor_ver = EVIDENCE_SCHEMA_V1
    if min_schema_version is not None:
        if (
            isinstance(min_schema_version, bool)
            or not isinstance(min_schema_version, int)
            or not (EVIDENCE_SCHEMA_V1 <= min_schema_version <= LATEST_EVIDENCE_SCHEMA_VERSION)
        ):
            return None, f"invalid min_schema_version {min_schema_version!r}"
        floor_ver = min_schema_version

    cutoff_ver = EVIDENCE_SCHEMA_V1
    if commit_timestamp is not None:
        if not isinstance(commit_timestamp, str) or not commit_timestamp.strip():
            return None, f"invalid commit_timestamp {commit_timestamp!r}"
        try:
            commit_dt = _parse_utc_timestamp(commit_timestamp)
        except ValueError as exc:
            return None, f"invalid commit_timestamp {commit_timestamp!r}: {exc}"
        try:
            cutoffs = get_schema_version_cutoffs(rule_cutoffs)
        except ValueError as exc:
            return None, f"invalid schema cutoff configuration: {exc}"
        for ver, cutoff_dt in sorted(cutoffs.items()):
            if commit_dt >= cutoff_dt:
                cutoff_ver = ver
    return max(floor_ver, cutoff_ver), None


def resolve_selection_commit_timestamp(
    created_at: str,
    now: Optional[datetime] = None,
) -> str:
    """Compute effective boarding timestamp max(created_at, now_utc) for cutoff checks."""
    cleaned = str(created_at or "").strip()
    if not cleaned:
        return ""
    try:
        created_dt = _parse_utc_timestamp(cleaned)
    except ValueError:
        return cleaned
    if now is None:
        now_utc = datetime.now(timezone.utc)
    else:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now must be timezone-aware")
        now_utc = now.astimezone(timezone.utc)
    effective_dt = max(created_dt, now_utc)
    return effective_dt.isoformat().replace("+00:00", "Z")


def _resolve_effective_schema_version(
    obj: Dict[str, Any],
    required_ver: int,
) -> Tuple[Optional[int], str]:
    """Validate optional declared schema_version and forbid downgrade below required_ver."""
    if "schema_version" in obj and obj["schema_version"] is not None:
        declared = obj["schema_version"]
        if (
            isinstance(declared, bool)
            or not isinstance(declared, int)
            or not (EVIDENCE_SCHEMA_V1 <= declared <= LATEST_EVIDENCE_SCHEMA_VERSION)
        ):
            return None, f"invalid evidence schema_version {declared!r}"
        if declared < required_ver:
            return None, (
                f"evidence schema_version {declared} is below required v{required_ver} "
                "(cannot downgrade past cutoff)"
            )
        return max(required_ver, declared), "ok"
    return required_ver, "ok"


def _validate_v2_canonical_fields(
    obj: Dict[str, Any],
    head_sha: str,
    *,
    strict_verdict_fn: Any = None,
) -> Tuple[bool, str]:
    """Enforce V2 canonical 11-field format, digest parity, and strict inline verdicts."""
    ev_sha = str(obj.get("head_sha") or "")
    if not HEX40_RE.fullmatch(ev_sha):
        return False, f"schema v2 requires full 40-char hex head_sha, got {ev_sha!r}"
    if ev_sha.lower() != head_sha.strip().lower():
        return False, f"schema v2 head_sha {ev_sha[:12]} does not exactly match {head_sha[:12]}"
    for field in CANONICAL_EVIDENCE_FIELDS:
        val = obj.get(field)
        if not isinstance(val, str) or not val.strip():
            return False, f"schema v2 missing or empty required field {field!r}"
    for key in (
        "reviewer_1_prompt_sha256",
        "reviewer_2_prompt_sha256",
        "reviewer_1_reply_sha256",
        "reviewer_2_reply_sha256",
    ):
        if not SHA256_HEX_RE.fullmatch(obj[key]):
            return False, f"schema v2 invalid 64-char hex digest for {key}"
    if obj["reviewer_1_reply_sha256"].lower() == obj["reviewer_2_reply_sha256"].lower():
        return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    for role in ("reviewer_1", "reviewer_2"):
        if sha256_text(obj[f"{role}_reply"]) != obj[f"{role}_reply_sha256"].lower():
            return False, f"schema v2 {role}_reply does not match {role}_reply_sha256"
        if strict_verdict_fn is not None:
            ok_v, v_reason = strict_verdict_fn(obj[f"{role}_reply"])
            if not ok_v:
                return False, f"schema v2 {role}_reply strict verdict check failed: {v_reason}"
    return True, "ok"


def validate_schema_version_and_v2_fields(
    obj: Dict[str, Any],
    head_sha: str,
    required_ver: int,
    *,
    strict_verdict_fn: Any = None,
) -> Tuple[bool, str]:
    """Validate optional schema_version (no downgrade) and enforce V2 canonical 11-field rules."""
    effective_ver, ver_reason = _resolve_effective_schema_version(obj, required_ver)
    if effective_ver is None:
        return False, ver_reason
    if effective_ver < EVIDENCE_SCHEMA_V2:
        return True, "ok"
    return _validate_v2_canonical_fields(obj, head_sha, strict_verdict_fn=strict_verdict_fn)


def render_review_evidence_marker(payload: Mapping[str, Any]) -> str:
    """Render a single-line AIMBA_REVIEW_EVIDENCE HTML comment marker safely."""
    encoded = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":"))
    encoded = encoded.replace("-->", "--\\u003e")
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {encoded} -->"


def find_sha_bound_send_turn(
    send_rows: Sequence[Tuple[Any, Any]],
    head_sha: str,
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """Return the latest (prompt_text, result_obj) turn bound to head_sha."""
    for raw_args, raw_res in send_rows:
        try:
            args_obj = json.loads(raw_args or "{}")
            res_obj = json.loads(raw_res or "{}")
        except json.JSONDecodeError:
            continue
        if not isinstance(args_obj, dict) or not isinstance(res_obj, dict):
            continue
        prompt_text = str(args_obj.get("prompt") or "")
        if head_sha in prompt_text:
            return prompt_text, res_obj
    return None, None


def validate_reviewer_prompt_bindings(
    prompt_text: str,
    *,
    role: str,
    sid: str,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify reviewer prompt intent, PR number binding, and repository binding."""
    if not REVIEW_PROMPT_INTENT_RE.search(prompt_text):
        return False, f"{role} {sid} prompt lacks PR review/audit instructions (Fail-Closed)"
    ev_pr_num = str(pr_number) if pr_number is not None else ""
    if ev_pr_num.isdigit() and not re.search(rf"(?:#|\bPR\s*#?|\bpull/){re.escape(ev_pr_num)}\b", prompt_text, re.IGNORECASE):
        return False, f"{role} {sid} prompt is not bound to PR #{ev_pr_num}"
    target_repo = (repo or "").strip()
    if target_repo and target_repo.lower() not in prompt_text.lower():
        return False, f"{role} {sid} prompt is not bound to repository {target_repo}"
    return True, "ok"


def validate_reviewer_receipt_digests(
    prompt_text: str,
    res_obj: Mapping[str, Any],
    *,
    role: str,
    sid: str,
    expected_prompt_sha256: str = "",
    expected_reply_sha256: str = "",
) -> Tuple[Optional[str], Optional[str], str]:
    """Verify prompt digest, durable reply capture flags, and reply_sha256 parity."""
    actual_p_sha = sha256_text(prompt_text)
    if expected_prompt_sha256 and actual_p_sha != expected_prompt_sha256.strip().lower():
        return None, None, f"{role} {sid} prompt_sha256 mismatch"
    if res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable"):
        return None, None, f"{role} {sid} latest reply is not durably captured"
    r_sha = str(res_obj.get("reply_sha256") or "").strip().lower()
    if not r_sha:
        return None, None, f"{role} {sid} missing reply_sha256 in durable receipt"
    if expected_reply_sha256 and expected_reply_sha256.strip().lower() != r_sha:
        return None, None, f"{role} {sid} reply_sha256 mismatch"
    return actual_p_sha, r_sha, "ok"


def build_session_verifier_evidence(
    obj: Mapping[str, Any],
    *,
    worker: str,
    rev1: str,
    rev2: str,
    pr_number: Optional[int],
    repo: Optional[str],
    sup_shas: Sequence[str],
    integration_commit_sha: Optional[str],
) -> Dict[str, Any]:
    """Build normalized evidence mapping passed to session_verifier."""
    ev: Dict[str, Any] = {
        "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2,
        "reviewer_1_reply_sha256": str(obj.get("reviewer_1_reply_sha256") or "").strip(),
        "reviewer_2_reply_sha256": str(obj.get("reviewer_2_reply_sha256") or "").strip(),
        "reviewer_1_prompt_sha256": str(obj.get("reviewer_1_prompt_sha256") or "").strip(),
        "reviewer_2_prompt_sha256": str(obj.get("reviewer_2_prompt_sha256") or "").strip(),
        "reviewer_1_reply": str(obj.get("reviewer_1_reply") or ""),
        "reviewer_2_reply": str(obj.get("reviewer_2_reply") or ""),
        "pr_number": str(pr_number) if pr_number is not None else "",
        "repo": repo or "",
        "supersedes_commits": list(sup_shas or ()),
        "integration_commit_sha": (integration_commit_sha or "").strip(),
    }
    if "head_sha" in obj and obj.get("head_sha") is not None:
        ev["head_sha"] = str(obj.get("head_sha") or "").strip()
    if "verdict" in obj and obj.get("verdict") is not None:
        ev["verdict"] = str(obj.get("verdict") or "").strip()
    for pkey in ("review_provider", "reviewer_1_provider", "reviewer_2_provider"):
        if pkey in obj and obj.get(pkey) is not None:
            ev[pkey] = str(obj.get(pkey) or "").strip()
    return ev


def verify_gemini_dual_review_evidence(
    evidence: Mapping[str, Any],
    head_sha: str,
    *,
    db_path: Path,
    worker: str,
    worker_is_uuid: bool,
    rev1: str,
    rev2: str,
    pr_number: Optional[int],
    repo: Optional[str],
    strict_verdict_fn: Any,
) -> Tuple[bool, str]:
    """Fail-Closed verification for independent Gemini / gemini-subagent dual-review evidence."""
    clean_head = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_head):
        return False, f"gemini review evidence requires full 40-char hex head_sha, got {head_sha!r}"
    declared_sha = str(evidence.get("head_sha") or "").strip().lower()
    if not declared_sha:
        return False, "gemini review evidence missing required head_sha"
    if declared_sha != clean_head:
        return False, f"gemini review evidence head_sha {declared_sha[:12]} does not match {clean_head[:12]}"
    declared_verdict = str(evidence.get("verdict") or "").strip().upper()
    if not declared_verdict:
        return False, "gemini review evidence missing required verdict"
    if declared_verdict != "APPROVE_2X":
        return False, f"gemini review verdict is {declared_verdict!r}, expected APPROVE_2X"

    for key in (
        "reviewer_1_prompt_sha256",
        "reviewer_2_prompt_sha256",
        "reviewer_1_reply_sha256",
        "reviewer_2_reply_sha256",
    ):
        if not SHA256_HEX_RE.fullmatch(str(evidence.get(key) or "").strip()):
            return False, f"gemini review evidence invalid 64-char hex digest for {key}"

    if str(evidence["reviewer_1_reply_sha256"]).strip().lower() == str(evidence["reviewer_2_reply_sha256"]).strip().lower():
        return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"

    if not db_path or not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    if worker_is_uuid:
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            try:
                if not con.execute(
                    "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                    (worker,),
                ).fetchone():
                    return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
            finally:
                con.close()
        except sqlite3.Error as exc:
            return False, f"session provenance DB read error: {exc}"

    from release_train_gemini_pr_receipts import verify_gemini_pr_review_receipt
    for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
        rec, reason = verify_gemini_pr_review_receipt(
            db_path=db_path,
            role=role,
            sid=sid,
            head_sha=clean_head,
            pr_number=pr_number,
            repo=repo,
            expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
            expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(),
            inline_reply=str(evidence.get(f"{role}_reply") or ""),
            strict_verdict_fn=strict_verdict_fn,
        )
        if rec is None:
            return False, reason
    return True, "ok"


def verify_review_sessions_with_providers(
    evidence: Mapping[str, Any],
    head_sha: str,
    *,
    db_path: Path,
    repo: Optional[str],
    extract_sqlite_fn: Any,
    strict_verdict_fn: Any,
) -> Tuple[bool, str]:
    """Read-only per-reviewer provenance verifier supporting ChatGPT so-mcp, Gemini receipts, and mixed dual-review."""
    worker = str(evidence.get("worker_session") or "")
    rev1 = str(evidence.get("reviewer_1") or "")
    rev2 = str(evidence.get("reviewer_2") or "")
    norm_provider, prov1, prov2, prov_err = resolve_reviewer_providers(
        evidence.get("review_provider"),
        evidence.get("reviewer_1_provider"),
        evidence.get("reviewer_2_provider"),
    )
    if norm_provider is None:
        return False, prov_err
    ok_ids, id_reason, worker_is_uuid = validate_session_ids(
        worker, rev1, rev2,
        review_provider=norm_provider,
        reviewer_1_provider=prov1,
        reviewer_2_provider=prov2,
    )
    if not ok_ids:
        return False, id_reason
    ev_pr_raw = str(evidence.get("pr_number") or "").strip()
    ev_pr_num = int(ev_pr_raw) if ev_pr_raw.isdigit() else None
    target_repo = str(evidence.get("repo") or "").strip() or (repo or "").strip()
    g1, g2 = is_gemini_review_provider(prov1), is_gemini_review_provider(prov2)
    if g1 and g2:
        return verify_gemini_dual_review_evidence(
            evidence, head_sha, db_path=db_path, worker=worker, worker_is_uuid=worker_is_uuid,
            rev1=rev1, rev2=rev2, pr_number=ev_pr_num, repo=target_repo or None,
            strict_verdict_fn=strict_verdict_fn,
        )
    if g1 or g2:
        clean_head = str(head_sha or "").strip().lower()
        if not HEX40_RE.fullmatch(clean_head):
            return False, f"gemini review evidence requires full 40-char hex head_sha, got {head_sha!r}"
        declared_sha = str(evidence.get("head_sha") or "").strip().lower()
        if not declared_sha or declared_sha != clean_head:
            return False, f"gemini review evidence head_sha {declared_sha[:12]!r} missing or does not match {clean_head[:12]}"
        declared_verdict = str(evidence.get("verdict") or "").strip().upper()
        if declared_verdict != "APPROVE_2X":
            return False, f"gemini review verdict is {declared_verdict!r}, expected APPROVE_2X"
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    from release_train_gemini_pr_receipts import verify_gemini_pr_review_receipt
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            if worker_is_uuid and not con.execute(
                "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                (worker,),
            ).fetchone():
                return False, f"worker_session {worker} has no succeeded execution record in so-mcp"
            reply_digests: Dict[str, str] = {}
            for role, sid, is_gem in (("reviewer_1", rev1, g1), ("reviewer_2", rev2, g2)):
                if is_gem:
                    receipt, reason = verify_gemini_pr_review_receipt(
                        db_path=db_path, role=role, sid=sid, head_sha=head_sha,
                        pr_number=ev_pr_num, repo=target_repo or None,
                        expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
                        expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(),
                        inline_reply=str(evidence.get(f"{role}_reply") or ""),
                        strict_verdict_fn=strict_verdict_fn,
                    )
                else:
                    receipt, reason = extract_sqlite_fn(
                        con, db_path, role=role, sid=sid, head_sha=head_sha,
                        pr_number=ev_pr_num, repo=target_repo or None,
                        supersedes_commits=evidence.get("supersedes_commits") or (),
                        integration_commit_sha=evidence.get("integration_commit_sha") or None,
                        expected_prompt_sha256=str(evidence.get(f"{role}_prompt_sha256") or "").strip(),
                        expected_reply_sha256=str(evidence.get(f"{role}_reply_sha256") or "").strip(),
                        inline_reply=str(evidence.get(f"{role}_reply") or ""),
                    )
                if receipt is None:
                    return False, reason
                reply_digests[role] = receipt["reply_sha256"]
            if reply_digests["reviewer_1"] == reply_digests["reviewer_2"]:
                return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"session provenance DB read error: {exc}"
    return True, "ok"


_RC, _I = re.compile, re.I
_HT_RE, _AH_RE = _RC(r"<[^>]+>"), _RC(r"^\s*(#{1,6})\s+(.*?)\s*#*\s*$")
_VSH_RE = _RC(r"(?:final[\s_-]+verdict|verdict|final[\s_-]+decision|最终裁决|最终结论|裁决)", _I)
_NEG, _WLD = r"cannot|can['’]t|do\s+not|don['’]t", r"would\s+not|wouldn['’]t"
_TGT, _REJ = r"(?:(?:this|the)(?:\s+proposed)?\s+)?(?:pr|change|commit|patch|release)", r"reject(?:s|ed|ing)?"
_ZERO, _COND, _SP, _AP = r"(?:none|0|no|n/a|无)\b", r"conditional|revoked|withdrawn|rescinded", r"[\s_-]+", r"approv\w*"
_NO_AP_SAFE = r"(?:blocker|issue|defect|problem|concern|warning|error|gap|item|comment|note|feedback|change|conflict|failure|finding|risk)s?\b"
_AP_AUX = r"(?:is|was|remains|has\s+been|will\s+be|should\s+be|must\s+be|can\s+be)"
_AP_ACT = r"(?:granted|given|issued|provided|approved|recommended|warranted|justified)"
_HVB = (
    rf"(?:(?<![A-Za-z])(?:(?:{_NEG}|{_WLD}|will\s+not|won['’]t|unable\s+to|refuse(?:s|d)?\s+to)\s+approve"
    rf"|not{_SP}approve(?:d)?|no{_SP}approve|not\s+approving|(?:{_NEG})\s+merge"
    rf"|no\s+approval(?:\s+(?:{_AP_AUX}\s+)?{_AP_ACT}|(?!\s+{_NO_AP_SAFE}))"
    rf"|approval\s+(?:(?:{_AP_AUX}\s+)?(?:not\s+{_AP_ACT}|denied|rejected|withheld|refused|blocked|{_COND}|contingent|subject\s+to)"
    rf"|(?:(?:is|was|has|have|should|must)n['’]t|won['’]t|can['’]t|cannot|(?:has|have|will|should|must|can)\s+not)\s+(?:been\s+|be\s+)?{_AP_ACT})"
    rf"|(?:withhold(?:s|ing)?|deny(?:ing)?|denies|denied|refus(?:e|es|ed|ing)|decline(?:s|d|ing)?|not\s+(?:grant(?:ing)?|giv(?:e|ing)))\s+(?:the\s+|this\s+)?approval"
    rf"|accept{_SP}with{_SP}changes|request(?:ing)?{_SP}changes|changes{_SP}requested(?!\s*[:：]\s*{_ZERO})|needs{_SP}changes"
    rf"|disapprov(?:e|es|ed|ing|al)|(?:i|we|reviewer|this\s+review)\s+{_REJ}|{_REJ}\s+{_TGT}"
    rf"|{_TGT}\s+(?:is|was|has\s+been|should\s+be|must\s+be)\s+rejected|rejected\s+by\s+(?:the\s+)?reviewer"
    rf"|(?:{_COND})\s+approval|conditional(?:ly)?{_SP}{_AP}|not\s+an\s+unconditional\s+approval"
    rf"|(?:{_NEG}|{_WLD}|unable\s+to|not)\s+recommend(?:ing)?\s+{_AP}"
    rf"|recommend\s+against\s+{_AP}|not\s+recommended\s+for\s+(?:{_AP}|merge|merging|release)|oppose\s+{_AP})(?=$|[^A-Za-z])"
    r"|不予批准|不能批准|不批准|不予通过|不建议批准|不建议通过|拒绝合入|驳回发布|暂不合入|有条件批准)"
)
_VBC = (
    rf"(?:(?<![A-Za-z])(?:{_REJ}(?!\s+prs?\s*[:：]\s*{_ZERO})|prohibited|cannot\s+proceed"
    r"|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because))(?=$|[^A-Za-z])"
    r"|拒绝|驳回|打回|退回修改|需修改|需要修改|不通过|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻|有条件通过)"
)
_HARD_VETO_RE = _RC(_HVB, _I)
_GLOBAL_CONFLICT_RE = _NARRATIVE_CONFLICT_RE = _RC(rf"(?:{_HVB}|{_VBC})", _I)
_NEGATED_REJ_PREFIX_RE = _RC(
    r"(?:(?:does|do|did|would|will|should)[ \t]+not[ \t]+(?:warrant|justify|require|merit)"
    r"|(?:doesn['’]t|don['’]t|didn['’]t|wouldn['’]t|won['’]t)[ \t]+(?:warrant|justify|require|merit)"
    r"|no[ \t]+(?:reason|need|basis|grounds)[ \t]+to|not[ \t]+(?:warranting|justifying|requiring))[ \t]+$",
    _I,
)
_VERDICT_KEY_PREFIX_RE = _RC(
    r'''(?:(?:verdict|decision|status|conclusion|审查结论|结论|裁决|判定)[ \t"'`*\]\)]*|^[^\n\w]*)[ \t]*[:：=][ \t"'\[\(`*]*$''',
    _I,
)
_DOMAIN_REJECTED_SUFFIX_RE = _RC(
    r"^(?:[ \t]*(?:与|和|/|or|and)[ \t]*consolidated|[ \t]+(?:state|status|lifecycle|variant|enum|状态|状态机)(?=$|[^A-Za-z]))",
    _I,
)


def _has_hard_veto(text: str) -> bool:
    for m in _HARD_VETO_RE.finditer(text):
        if m.group(0).lower().startswith("reject"):
            prefix = text[max(0, m.start() - 64) : m.start()]
            if _NEGATED_REJ_PREFIX_RE.search(prefix):
                continue
        return True
    return False


def _has_global_conflict(vcb: str) -> bool:
    for m in _GLOBAL_CONFLICT_RE.finditer(vcb):
        tok = m.group(0).lower()
        if tok.startswith("reject"):
            prefix = vcb[max(0, m.start() - 64) : m.start()]
            if _NEGATED_REJ_PREFIX_RE.search(prefix):
                continue
            if (
                tok == "rejected"
                and not _VERDICT_KEY_PREFIX_RE.search(prefix)
                and _DOMAIN_REJECTED_SUFFIX_RE.search(vcb[m.end() : m.end() + 48])
            ):
                continue
        return True
    return False
_PEO_RE = _RC(r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-I])\b|^\s*owner\s*:\s*([A-I])\b)", _I | re.M)
_OF_RE = _RC(r"^(?:Owner\s+)?([A-I])$", _I)
def _evcb(text, jr, kr, sr, lr, tks, nrm):
 def _hv(ls):
  if jr.search("\n".join(ls)): return True
  for r in ls:
   if not (p := _HT_RE.sub("", r).strip()): continue
   kv, nm = kr.match(p), sr.match(p)
   if (kv and kv.group(1).strip("*_ \t")) or nrm(p).upper() in tks or (nm and (lr.match(nrm(nm.group(1))) or _GLOBAL_CONFLICT_RE.search(nm.group(1)))): return True
  return False
 sc, lv, hd, bf = [], 0, "", []
 for ln in text.splitlines():
  if m := _AH_RE.match(ln):
   if bf or lv: sc.append((lv, hd, bf))
   lv, hd, bf = len(m.group(1)), _HT_RE.sub("", m.group(2)).strip(), [ln]
  else: bf.append(ln)
 if bf or lv: sc.append((lv, hd, bf))
 if len(sc) <= 1 and (not sc or sc[0][0] == 0): return text
 out, sb = [], None
 for lv, hd, ls in sc:
  iv = False
  if lv:
   if _VSH_RE.search(hd): iv, sb = True, lv
   elif sb is not None and lv > sb: iv = True
   else: sb = None
  if iv or _hv(ls): out.extend(ls)
 return "\n".join(out)
def _rsr(db, sid, sha, con=None):
 if con is None and not db.is_file(): return None
 try:
  sc = con if con is not None else sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5.0)
  try: row = sc.execute("SELECT messages_json FROM chatgpt_conversation_snapshots WHERE conversation_id = ? LIMIT 1", (sid,)).fetchone()
  finally:
   if con is None: sc.close()
  msgs = json.loads(row[0]) if row and row[0] else None
  if isinstance(msgs, list):
   for m in reversed(msgs):
    if isinstance(m, dict) and str(m.get("role") or "").lower() == "assistant" and isinstance(c := m.get("content"), str) and c and sha256_text(c) == sha: return c
 except (sqlite3.Error, json.JSONDecodeError, UnicodeDecodeError, TypeError): pass
 return None
def _hts(low, sl): return sl in low or (len(sl) >= 12 and sl[:12] in low) or any(sl.startswith(h) for h in re.findall(r"\b[0-9a-f]{7,39}\b", low))
def _vrbo(obj, oid, sha):
 pt, ro = str(obj.get("prompt") or ""), obj.get("owner")
 ow = {(m.group(1) or m.group(2)).upper() for m in _PEO_RE.finditer(pt)}
 if isinstance(ro, str) and (mo := _OF_RE.match(ro.strip())): ow.add(mo.group(1).upper())
 if (oid not in ow) if ow else (not re.search(rf"\bOwner\s+{re.escape(oid)}\b", pt, _I)): return False
 return _hts(f"{pt}\n{obj.get('release_sha') or ''}".lower(), sha.lower())
def _crbo(raw, oid, sha):
 txt = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw or "")
 low, sl = txt.lower(), sha.lower()
 ow = {m.group(1).upper() for m in re.finditer(r"(?:Role\s*:\s*Owner\s+|\\?['\"]?owner\\?['\"]?\s*:\s*\\?['\"]?|\bOwner\s+)([A-I])\b", txt, _I)}
 ht = _hts(low, sl)
 if not ow: return ht
 if oid not in ow: return False
 if len(ow) > 1 or ht: return True
 rk = r"(?:release\s+sha|\\?['\"]?release_sha\\?['\"]?)\s*:"
 bnd = {m.group(1).lower() for m in re.finditer(rk + r"\s*\\?['\"]?([0-9a-fA-F]{40})\b", txt, _I)}
 return len(bnd) != 1 or len(re.findall(rk, low)) != 1 or {s.lower() for s in re.findall(r"\b[0-9a-fA-F]{40}\b", txt)} != bnd or sl in bnd
