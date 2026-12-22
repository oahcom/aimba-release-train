#!/usr/bin/env python3
"""Dual-DB (Gemini + ChatGPT chatgpt_jobs) Canonical / Scope / Per-PR Owner Receipt Reuse."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

sys.modules.setdefault("_owner_gate_receipt_reuse", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._owner_gate_receipt_reuse", sys.modules[__name__])

from scripts.ci._owner_approval_stage import (
    MAIN_PROMOTION_APPROVAL_TAG,
    infer_approval_tag_from_prompt,
    resolve_expected_approval_tag,
)
from scripts.ci.owner_scope_roster import collect_disjoint_pr_owner_scopes
from scripts.ci.owner_verdict import OwnerApproval, parse_owner_approval
from scripts.ci.release_train_drift_gate import normalize_repo_id
from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OWNER_ID_RE = re.compile(r"^[A-Z]$")
EPHEMERAL_STAGING_BRANCH_RE = re.compile(r"\brelease-staging/split-(\d{4}-\d{2}-\d{2})-[0-9a-f]{6,16}\b")
_TARGET_REPO_MENTION_RE = re.compile(r"(?im)^\s*[-*]?\s*(?:target\s+repository|目标仓库)\b")
_TARGET_REPO_RE = re.compile(r"^-\s*(?:Target Repository:|目标仓库：)\s*`([^`\n]+)`$", re.MULTILINE)
_EXACT_DIFF_RANGE_RE = re.compile(
    r"^-\s*(?:Exact Diff Range \(`base\.\.head`\):|精确 Diff 范围（`base\.\.head`）：)\s*`([0-9a-f]{40})\.\.([0-9a-f]{40})`$",
    re.MULTILINE,
)
_CANDIDATE_HEAD_SHA_RE = re.compile(
    r"^-\s*(?:Candidate HEAD SHA \(must match verbatim\)"
    r"|PR Candidate HEAD SHA \(bind `release_sha` verbatim to this PR head commit; this is the unmerged PR branch HEAD, NOT the current tip of `[^`\n]+` — do NOT reject because `[^`\n]+` has moved ahead\)"
    r"|候选 HEAD SHA（必须原样匹配）"
    r"|PR 候选 HEAD SHA（将 `release_sha` 原样绑定至此未合入 PR 提交，切勿因 `[^`\n]+` 已向前推进而拒收）)[:：]\s*`([0-9a-f]{40})`$",
    re.MULTILINE,
)
_DOMAIN_SCOPE_FP_RE = re.compile(
    r"^-\s*(?:Domain Scope Fingerprint \(`base\.\.head`\):|领域范围指纹（`base\.\.head`）：)\s*`([0-9a-f]{64})`$",
    re.MULTILINE,
)
_STAGE1_HEADER_ANCHOR = "# MODULE OWNER RELEASE GATE"
_CORE_FOOTER_ANCHOR = "## Anti-Bias & Independent Verification"
_TRUNCATION_NOTICE_ANCHOR = "## Prompt Budget Truncation Notice"
DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS = 86400.0
_VerdictRecord = Tuple[str, OwnerApproval, Optional[float], int]
_ScopeMatchSpec = Tuple[str, str, str, bool]


def canonicalize_owner_prompt_for_reuse(prompt: str) -> str:
    """Normalize ONLY ephemeral random split-staging branch suffixes for exact-SHA restart reuse."""
    return EPHEMERAL_STAGING_BRANCH_RE.sub(r"release-staging/split-\1-<ephemeral>", prompt or "")


def canonical_prompt_sha256(prompt: str) -> str:
    return hashlib.sha256(canonicalize_owner_prompt_for_reuse(prompt).encode("utf-8")).hexdigest()


def prompt_core_spec_sha256(prompt: str, *, release_sha: str) -> Optional[str]:
    """Hash immutable Stage 1 prompt core spec (mission + global contract + owner baseline + normalized protocol/contract)."""
    text = prompt or ""
    r_sha = (release_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(r_sha) or _TRUNCATION_NOTICE_ANCHOR in text or "[PROMPT_BUDGET_TRUNCATED:" in text:
        return None
    c_idx = text.find("\n## 候选范围与变更\n")
    r_idx = text.rfind("\n## 架构红线与领域职责\n")
    if c_idx >= 0 and r_idx > c_idx:
        prefix, tail = text[:c_idx].rstrip("\n"), text[r_idx + 1:]
    else:
        h_idx, f_idx = text.rfind(_STAGE1_HEADER_ANCHOR), text.rfind(_CORE_FOOTER_ANCHOR)
        if h_idx < 0 or f_idx <= h_idx:
            return None
        prefix, tail = text[:h_idx], text[f_idx:]
    norm_footer = canonicalize_owner_prompt_for_reuse(tail).replace(r_sha, "<release_sha>")
    return hashlib.sha256(f"{prefix}\n---\n{norm_footer}".encode("utf-8")).hexdigest()


def _extract_domain_scope_binding(prompt_text: str) -> Optional[Tuple[str, str, str]]:
    text = prompt_text or ""
    diff_m = _EXACT_DIFF_RANGE_RE.findall(text)
    head_m = _CANDIDATE_HEAD_SHA_RE.findall(text)
    fp_m = _DOMAIN_SCOPE_FP_RE.findall(text)
    if len(diff_m) != 1 or len(head_m) != 1 or len(fp_m) != 1:
        return None
    b_sha, r_sha = diff_m[0][0].lower(), diff_m[0][1].lower()
    if head_m[0].lower() != r_sha:
        return None
    return b_sha, r_sha, fp_m[0].lower()


def _extract_target_repo(prompt_text: str) -> Tuple[Optional[str], bool]:
    text = prompt_text or ""
    mention_count = len(_TARGET_REPO_MENTION_RE.findall(text))
    if mention_count == 0:
        return None, True
    matches = _TARGET_REPO_RE.findall(text)
    if mention_count != len(matches) or len(matches) != 1:
        return None, False
    norm = normalize_repo_id(matches[0])
    return (norm, True) if norm is not None else (None, False)


def _match_prompt_for_reuse(
    prompt_text: str, *, oid: str, release_sha: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool], scope_match: Optional[_ScopeMatchSpec],
    expected_repo: Optional[str] = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Optional[str]:
    if not owner_prompt_matcher(prompt_text, oid):
        return None
    cand_tag = infer_approval_tag_from_prompt(prompt_text, default=MAIN_PROMOTION_APPROVAL_TAG)
    if cand_tag != expected_approval_tag:
        return None
    cand_repo, cand_repo_ok = _extract_target_repo(prompt_text)
    if not cand_repo_ok or cand_repo != expected_repo:
        return None
    if scope_match is None:
        return release_sha if (release_sha in prompt_text and canonical_prompt_sha256(prompt_text) == canon_sha) else None
    base_sha, fp, core_sha, req_eq = scope_match
    if fp not in prompt_text:
        return None
    binding = _extract_domain_scope_binding(prompt_text)
    if binding is None or binding[0] != base_sha or binding[2] != fp:
        return None
    if prompt_requires_eleven_questions(prompt_text) != req_eq:
        return None
    if prompt_core_spec_sha256(prompt_text, release_sha=binding[1]) != core_sha:
        return None
    return binding[1]


def _parse_utc_timestamp(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    text = str(raw).strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.timestamp() if parsed.tzinfo is not None else None


def _is_reject_blocking_approve(rej: _VerdictRecord, app: _VerdictRecord) -> bool:
    """Fail-Closed: block reuse on same-DB newer/concurrent/clock-skewed REJECT or any cross-DB REJECT."""
    rej_src, _rej_ap, rej_ts, rej_rowid = rej
    app_src, _app_ap, app_ts, app_rowid = app
    return rej_src != app_src or rej_rowid > app_rowid or (rej_ts is not None and app_ts is not None and rej_ts >= app_ts)


def _scan_gemini_receipts_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    scope_match: Optional[_ScopeMatchSpec] = None, expected_repo: Optional[str] = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Tuple[List[_VerdictRecord], bool]:
    from scripts.ci.release_train_receipt_ledger import (
        _check_receipts_trust_boundary, _read_verified_archive, receipts_db_path_for,
    )
    from scripts.ci._owner_approval_hmac import verify_owner_approval_attestation

    r_db = receipts_db_path_for(session_db)
    if not r_db.exists():
        return [], False
    if not _check_receipts_trust_boundary(session_db, r_db)[0]:
        return [], True
    base_uid = session_db.stat().st_uid
    records: List[_VerdictRecord] = []
    needle = scope_match[1] if scope_match is not None else release_sha
    if not needle:
        return [], False
    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            rows = con.execute(
                "SELECT rowid,session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,created_at "
                "FROM gemini_owner_receipts WHERE instr(prompt_text, ?) > 0 ORDER BY rowid DESC", (needle,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for rowid, sid, prompt_text, prompt_sha, reply_sha, archive_path, archive_sha, created_at in rows:
        norm_prompt_sha = str(prompt_sha or "").strip().lower()
        if (
            not isinstance(prompt_text, str)
            or not prompt_text
            or not _HEX64_RE.fullmatch(norm_prompt_sha)
            or hashlib.sha256(prompt_text.encode("utf-8")).hexdigest() != norm_prompt_sha
        ):
            return [], True
        matched_sha = _match_prompt_for_reuse(
            prompt_text, oid=oid, release_sha=release_sha, canon_sha=canon_sha,
            owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
            expected_approval_tag=expected_approval_tag,
        )
        if matched_sha is None:
            continue
        if not reply_sha or reply_sha != archive_sha:
            return [], True
        reply_text, _ = _read_verified_archive(r_db, archive_path, reply_sha, base_uid)
        if reply_text is None:
            return [], True
        parsed, _ = parse_owner_approval(
            reply_text, expected_owner=oid, expected_sha=matched_sha, expected_session_id=sid,
            require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
            expected_approval_tag=expected_approval_tag,
        )
        if parsed is not None and (
            parsed.verdict != "APPROVE"
            or verify_owner_approval_attestation(
                session_db, session_id=sid, approval_tag=expected_approval_tag,
                owner=oid, release_sha=matched_sha, prompt_sha256=norm_prompt_sha,
                reply_sha256=reply_sha,
            )[0]
        ):
            records.append(("gemini", parsed, _parse_utc_timestamp(created_at), int(rowid)))
    return records, False


def _parse_chatgpt_job_payload(op: str, raw_args: Any, raw_res: Any) -> Optional[Tuple[str, dict[str, Any]]]:
    try:
        args_obj, res_obj = json.loads(raw_args or "{}"), json.loads(raw_res or "{}")
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    if not (isinstance(args_obj, dict) and isinstance(res_obj, dict)):
        return None
    prompt_text = str(args_obj.get("prompt") or "")
    if op == "session.create" and prompt_text.strip().lower() in ("", "ping"):
        return None
    return prompt_text, res_obj


def _evaluate_chatgpt_job_row(
    row: Tuple[Any, ...], *, session_db: Path, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool], verify_fn: Callable[..., Tuple[bool, str]],
    scope_match: Optional[_ScopeMatchSpec], expected_repo: Optional[str],
    uuid_session_re: re.Pattern[str], resolve_raw_reply_fn: Callable[..., Tuple[Optional[str], str]],
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Tuple[Optional[_VerdictRecord], bool]:
    from scripts.ci._owner_approval_hmac import verify_owner_approval_attestation
    rowid, op, raw_sid, _status, raw_args, raw_res, ts_raw = row
    parsed_payload = _parse_chatgpt_job_payload(op, raw_args, raw_res)
    if parsed_payload is None:
        return None, False
    prompt_text, res_obj = parsed_payload
    matched_sha = _match_prompt_for_reuse(
        prompt_text, oid=oid, release_sha=release_sha, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
        expected_approval_tag=expected_approval_tag,
    )
    if matched_sha is None:
        return None, False
    sid = str(raw_sid or "").strip()
    r_sha = str(res_obj.get("reply_sha256") or res_obj.get("archive_sha256") or "").strip()
    if not uuid_session_re.match(sid) or res_obj.get("reply_state") != "captured" or not res_obj.get("receipt_durable") or not r_sha:
        return None, False
    reply_text, _ = resolve_raw_reply_fn(db_path=session_db, role="owner", sid=sid, expected_sha256=r_sha, res_obj=res_obj, evidence={})
    if reply_text is None:
        return None, True
    parsed, _ = parse_owner_approval(
        reply_text, expected_owner=oid, expected_sha=matched_sha, expected_session_id=sid,
        require_expected_session_id=True, require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        expected_approval_tag=expected_approval_tag,
    )
    if parsed is None:
        return None, False
    if parsed.verdict == "APPROVE" and not (
        verify_fn(
            session_db, sid, matched_sha, expected_owner=oid, expected_approval=parsed,
            comment_body=reply_text, expected_prompt_sha256=None,
        )[0]
        and verify_owner_approval_attestation(
            session_db, session_id=sid, approval_tag=expected_approval_tag,
            owner=oid, release_sha=matched_sha,
            prompt_sha256=hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
            reply_sha256=r_sha,
        )[0]
    ):
        return None, False
    return ("chatgpt", parsed, _parse_utc_timestamp(ts_raw), int(rowid)), False


def _scan_chatgpt_jobs_canonical(
    session_db: Path, *, release_sha: str, oid: str, canon_sha: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    scope_match: Optional[_ScopeMatchSpec] = None, expected_repo: Optional[str] = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Tuple[List[_VerdictRecord], bool]:
    from scripts.ci.release_train_evidence import (
        UUID_SESSION_RE,
        _resolve_verified_raw_reply,
        verify_owner_session_in_sqlite,
    )

    if not session_db.is_file() or session_db.stat().st_size == 0:
        return [], False
    verify_fn = verify_owner_session_fn or verify_owner_session_in_sqlite
    needle = scope_match[1] if scope_match is not None else release_sha
    if not needle:
        return [], False
    records: List[_VerdictRecord] = []
    try:
        con = sqlite3.connect(f"file:{session_db}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only = ON")
            con.execute("PRAGMA busy_timeout = 5000")
            if not con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chatgpt_jobs'").fetchone():
                return [], False
            cols = {str(r[1]) for r in con.execute("PRAGMA table_info(chatgpt_jobs)").fetchall()}
            ts_parts = [f"NULLIF({c}, '')" for c in ("completed_at", "updated_at", "created_at") if c in cols]
            ts_expr = f"COALESCE({', '.join(ts_parts)}, NULL)" if ts_parts else "NULL"
            rows = con.execute(
                f"SELECT rowid,operation,conversation_id,status,arguments_json,result_json,{ts_expr} "
                "FROM chatgpt_jobs WHERE operation IN ('session.send','session.create') "
                "AND status = 'succeeded' AND instr(arguments_json, ?) > 0 ORDER BY rowid DESC", (needle,),
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return [], True
    for row in rows:
        rec, blocked = _evaluate_chatgpt_job_row(
            row, session_db=session_db, release_sha=release_sha, oid=oid, canon_sha=canon_sha,
            owner_prompt_matcher=owner_prompt_matcher, verify_fn=verify_fn, scope_match=scope_match,
            expected_repo=expected_repo, uuid_session_re=UUID_SESSION_RE, resolve_raw_reply_fn=_resolve_verified_raw_reply,
            expected_approval_tag=expected_approval_tag,
        )
        if blocked:
            return [], True
        if rec is not None:
            records.append(rec)
    return records, False


def _select_unblocked_approve(
    all_records: Sequence[_VerdictRecord], forbidden: set[str], *,
    max_age_seconds: Optional[float] = None, now_ts: Optional[float] = None,
) -> Tuple[Optional[_VerdictRecord], bool]:
    rejects = [rec for rec in all_records if rec[1].verdict == "REJECT"]
    if max_age_seconds is not None and not (math.isfinite(max_age_seconds) and max_age_seconds >= 0.0):
        return None, bool(rejects)
    eff_now = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(eff_now):
        return None, bool(rejects)
    approves = [
        rec for rec in all_records
        if rec[1].verdict == "APPROVE" and rec[1].session_id.lower() not in forbidden
        and (max_age_seconds is None or (rec[2] is not None and math.isfinite(rec[2]) and 0.0 <= (eff_now - rec[2]) <= max_age_seconds))
    ]
    if not approves:
        return None, bool(rejects)
    approves.sort(key=lambda r: (r[2] is not None, r[2] if r[2] is not None else -1.0, r[3]), reverse=True)
    best = approves[0]
    if any(_is_reject_blocking_approve(rej, best) for rej in rejects):
        return None, True
    return best, bool(rejects)


def _scan_dual_db(
    session_db: Path, *, r_sha: str, oid: str, canon_sha: str, owner_prompt_matcher: Callable[[str, str], bool],
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]],
    scope_match: Optional[_ScopeMatchSpec], expected_repo: Optional[str],
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Optional[List[_VerdictRecord]]:
    gem_recs, gem_blocked = _scan_gemini_receipts_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, scope_match=scope_match, expected_repo=expected_repo,
        expected_approval_tag=expected_approval_tag,
    )
    if gem_blocked:
        return None
    gpt_recs, gpt_blocked = _scan_chatgpt_jobs_canonical(
        session_db, release_sha=r_sha, oid=oid, canon_sha=canon_sha,
        owner_prompt_matcher=owner_prompt_matcher, verify_owner_session_fn=verify_owner_session_fn,
        scope_match=scope_match, expected_repo=expected_repo,
        expected_approval_tag=expected_approval_tag,
    )
    return None if gpt_blocked else [*gem_recs, *gpt_recs]


def _find_domain_scope_approval(
    session_db: Path, *, oid: str, r_sha: str, b_sha: str, fp: str, canon_sha: str,
    expected_prompt: str, owner_prompt_matcher: Callable[[str, str], bool],
    forbidden: set[str], verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]],
    max_age_seconds: Optional[float], now_ts: Optional[float], expected_repo: Optional[str] = None,
    require_prompt_fp_match: bool = True,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> Tuple[Optional[Tuple[OwnerApproval, str]], bool]:
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX64_RE.fullmatch(fp)):
        return None, False
    core_sha = prompt_core_spec_sha256(expected_prompt, release_sha=r_sha)
    binding = _extract_domain_scope_binding(expected_prompt)
    if core_sha is None or binding is None or binding[0] != b_sha or binding[1] != r_sha or (require_prompt_fp_match and binding[2] != fp):
        return None, False
    scope_match: _ScopeMatchSpec = (b_sha, fp, core_sha, prompt_requires_eleven_questions(expected_prompt))
    all_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=scope_match, expected_repo=expected_repo,
        expected_approval_tag=expected_approval_tag,
    )
    if all_recs is None:
        return None, True
    best_scope, had_reject = _select_unblocked_approve(all_recs, forbidden, max_age_seconds=max_age_seconds, now_ts=now_ts)
    if best_scope is None:
        return None, had_reject
    orig = best_scope[1]
    rebound = OwnerApproval(
        owner=orig.owner, release_sha=r_sha, session_id=orig.session_id,
        verdict=orig.verdict, rejected_prs=orig.rejected_prs, batch_block=orig.batch_block,
        summary=f"[reused domain_scope_fingerprint={fp[:12]} from {orig.release_sha[:12]}] {orig.summary}",
        approval_tag=getattr(orig, "approval_tag", expected_approval_tag),
    )
    return (rebound, f"domain_scope_fingerprint:{fp[:12]}:from:{orig.release_sha[:12]}"), had_reject


def _resolve_reuse_expected_tag(
    expected_prompt: str, expected_approval_tag: Optional[str],
) -> Optional[str]:
    try:
        return resolve_expected_approval_tag(expected_approval_tag=expected_approval_tag, prompt=expected_prompt)
    except ValueError:
        return None


def _validate_reuse_lookup_inputs(
    session_db: Path, *, expected_owner: str, release_sha: str, expected_prompt: str, repo: Optional[str],
    expected_approval_tag: Optional[str] = None,
) -> Optional[Tuple[str, str, Optional[str], str]]:
    oid, r_sha = (expected_owner or "").strip().upper(), (release_sha or "").strip().lower()
    if not (_OWNER_ID_RE.fullmatch(oid) and _HEX40_RE.fullmatch(r_sha) and session_db and session_db.exists()):
        return None
    norm_repo = normalize_repo_id(repo) if repo is not None else None
    if repo is not None and norm_repo is None:
        return None
    prompt_repo, prompt_repo_ok = _extract_target_repo(expected_prompt)
    if not prompt_repo_ok or (norm_repo is not None and prompt_repo != norm_repo):
        return None
    resolved_tag = _resolve_reuse_expected_tag(expected_prompt, expected_approval_tag)
    if resolved_tag is None:
        return None
    return oid, r_sha, (norm_repo if norm_repo is not None else prompt_repo), resolved_tag


def find_reusable_owner_approval_in_receipts(
    session_db: Path, *, release_sha: str, expected_owner: str, expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None, domain_scope_fingerprint: Optional[str] = None, chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None, repo: Optional[str] = None,
    expected_approval_tag: Optional[str] = None,
) -> Optional[Tuple[OwnerApproval, str]]:
    """Fail-Closed unified dual-DB lookup of exact-SHA or Stage 1 domain-scope Owner APPROVE."""
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo,
        expected_approval_tag=expected_approval_tag,
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo, resolved_tag = validated
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
        expected_approval_tag=resolved_tag,
    )
    if exact_recs is None:
        return None
    best_exact, had_exact_reject = _select_unblocked_approve(exact_recs, forbidden)
    if best_exact is not None:
        return best_exact[1], "canonical_exact_sha"
    if had_exact_reject or not domain_scope_fingerprint or not base_sha or oid == (chief_owner or "A").strip().upper():
        return None
    return _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=base_sha.strip().lower(), fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
        expected_approval_tag=resolved_tag,
    )[0]


def _collect_approval_session_ids(approval: Any) -> List[str]:
    raw_sids = (getattr(approval, "session_id", ""), *(getattr(approval, "reused_session_ids", ()) or ()))
    return list(dict.fromkeys(str(s).strip() for s in raw_sids if s and str(s).strip()))


def find_per_pr_owner_scope_approval_in_receipts(
    session_db: Path, *, release_sha: str, expected_owner: str, expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool], forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None, domain_scope_fingerprint: Optional[str] = None, chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None, repo: Optional[str] = None,
    repo_root: Optional[Path] = None, owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None, expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
    expected_approval_tag: Optional[str] = None,
) -> Optional[Tuple[OwnerApproval, str]]:
    """Fail-Closed conjunctive per-PR Stage 1 Owner reuse after whole-domain fingerprint miss."""
    if not (base_sha and domain_scope_fingerprint and pr_head_shas and repo_root is not None and owners_cfg is not None):
        return None
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo,
        expected_approval_tag=expected_approval_tag,
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo, resolved_tag = validated
    if oid == (chief_owner or "A").strip().upper():
        return None
    b_sha = base_sha.strip().lower()
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
        expected_approval_tag=resolved_tag,
    )
    if exact_recs is None or _select_unblocked_approve(exact_recs, forbidden)[1]:
        return None
    _dom_hit, had_dom_reject = _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
        expected_approval_tag=resolved_tag,
    )
    if had_dom_reject:
        return None
    impacted = collect_disjoint_pr_owner_scopes(
        Path(repo_root), owner_id=oid, owners_cfg=owners_cfg, base_sha=b_sha, release_sha=r_sha,
        pr_head_shas=pr_head_shas, expected_pr_numbers=expected_pr_numbers, repo=effective_repo,
        batch_raw_diff_entries=batch_raw_diff_entries, pr_raw_diff_cache=pr_raw_diff_cache,
    )
    if impacted is None:
        return None
    used_sessions = set(forbidden)
    matched: List[Tuple[int, str, OwnerApproval]] = []
    for pr_num, _h_sha, pr_fp in impacted:
        pr_hit, _ = _find_domain_scope_approval(
            session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=pr_fp, canon_sha=canon_sha,
            expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
            forbidden=used_sessions, verify_owner_session_fn=verify_owner_session_fn,
            max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
            require_prompt_fp_match=False,
            expected_approval_tag=resolved_tag,
        )
        if pr_hit is None:
            return None
        ap = pr_hit[0]
        used_sessions.add(ap.session_id.lower())
        matched.append((pr_num, pr_fp, ap))
    pr_tags = ",".join(f"#{n}@{fp[:12]}({ap.session_id})" for n, fp, ap in matched)
    primary = matched[0][2]
    rebound = OwnerApproval(
        owner=primary.owner, release_sha=r_sha, session_id=primary.session_id,
        verdict=primary.verdict, rejected_prs=primary.rejected_prs, batch_block=primary.batch_block,
        summary=f"[reused per_pr_owner_scope_fingerprint:{pr_tags}] {primary.summary}",
        reused_session_ids=tuple(ap.session_id for _, _, ap in matched),
        approval_tag=getattr(primary, "approval_tag", resolved_tag),
    )
    return rebound, f"per_pr_owner_scope_fingerprint:{pr_tags}"
