#!/usr/bin/env python3
"""Fail-Closed immutable Gemini PR review receipt recorder and read-only verifier."""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_gemini_receipts import (
    PR_REVIEW_RECEIPTS_TABLE,
    _check_receipts_trust_boundary,
    _init_receipts_db,
    _now_iso,
    _read_verified_archive,
    receipts_db_path_for,
)

_PR_REVIEW_SLOTS = frozenset({"reviewer_1", "reviewer_2"})
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _validate_repo_slug(repo: Optional[str]) -> Optional[str]:
    cleaned = str(repo or "").strip()
    if not _REPO_NAME_RE.fullmatch(cleaned):
        return None
    owner, name = cleaned.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        return None
    return cleaned


def record_gemini_pr_review_receipt(
    *,
    session_db: Path,
    review_id: str,
    repo: str,
    pr_number: int,
    head_sha: str,
    reviewer_slot: str,
    prompt: str,
    reply: str,
    strict_verdict_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
) -> Dict[str, Any]:
    """Persist an immutable Gemini independent PR review receipt into aimba-gemini-receipts/receipts.sqlite3."""
    from release_train_evidence_schema import (
        GEMINI_REVIEWER_RE,
        HEX40_RE,
        UUID_SESSION_RE,
        sha256_text,
        validate_reviewer_prompt_bindings,
    )

    rid = str(review_id or "").strip().lower()
    if not rid or "`" in rid or not (UUID_SESSION_RE.fullmatch(rid) or GEMINI_REVIEWER_RE.fullmatch(rid)):
        raise ValueError(f"invalid gemini review_id {review_id!r}")
    clean_repo = _validate_repo_slug(repo)
    if not clean_repo:
        raise ValueError(f"invalid repository {repo!r} (expected owner/name)")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"pr_number must be a positive integer, got {pr_number!r}")
    clean_head = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_head):
        raise ValueError(f"head_sha must be a 40-char hex SHA, got {head_sha!r}")
    slot = str(reviewer_slot or "").strip()
    if slot not in _PR_REVIEW_SLOTS:
        raise ValueError(f"reviewer_slot must be reviewer_1 or reviewer_2, got {reviewer_slot!r}")
    if not isinstance(prompt, str) or not prompt.strip():
        raise ValueError("prompt must be a non-empty string")
    if not isinstance(reply, str) or not reply.strip():
        raise ValueError("reply must be a non-empty string")
    if clean_head not in prompt.lower():
        raise ValueError(f"{slot} {rid} prompt is not bound to head {clean_head[:12]}")
    ok_bind, bind_err = validate_reviewer_prompt_bindings(
        prompt, role=slot, sid=rid, pr_number=pr_number, repo=clean_repo,
    )
    if not ok_bind:
        raise ValueError(bind_err)
    if strict_verdict_fn is None:
        from release_train_evidence import parse_strict_final_verdict as strict_verdict_fn
    ok_v, v_err = strict_verdict_fn(reply)
    if not ok_v:
        raise ValueError(f"{slot} {rid} strict verdict check failed: {v_err}")

    session_db = Path(session_db)
    if not session_db.is_file():
        raise ValueError(f"session provenance DB missing at {session_db}")

    prompt_sha = sha256_text(prompt)
    reply_sha = sha256_text(reply)
    created_at = _now_iso()
    r_db = receipts_db_path_for(session_db)
    con = _init_receipts_db(r_db)
    try:
        con.execute(
            """INSERT INTO gemini_pr_review_receipts
               (review_id, repo, pr_number, head_sha, reviewer_slot, prompt, prompt_sha256, reply, reply_sha256, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (rid, clean_repo, pr_number, clean_head, slot, prompt, prompt_sha, reply, reply_sha, created_at),
        )
        con.commit()
    finally:
        con.close()
    return {
        "review_id": rid,
        "repo": clean_repo,
        "pr_number": pr_number,
        "head_sha": clean_head,
        "reviewer_slot": slot,
        "prompt_sha256": prompt_sha,
        "reply_sha256": reply_sha,
        "created_at": created_at,
        "receipts_db": str(r_db),
    }


def verify_gemini_pr_review_receipt(
    *,
    db_path: Path,
    role: str,
    sid: str,
    head_sha: str,
    pr_number: Optional[int],
    repo: Optional[str],
    expected_prompt_sha256: str,
    expected_reply_sha256: str,
    inline_reply: str,
    strict_verdict_fn: Callable[[str], Tuple[bool, str]],
) -> Tuple[Optional[Dict[str, str]], str]:
    """Fail-Closed read-only verification of a Gemini reviewer against trusted immutable SQLite receipts."""
    from release_train_evidence_schema import (
        HEX40_RE,
        SHA256_HEX_RE,
        UUID_SESSION_RE,
        sha256_text,
        validate_reviewer_prompt_bindings,
    )

    norm_sid = str(sid or "").strip().lower()
    if not norm_sid:
        return None, f"{role} {sid!r} missing review_id for gemini receipt binding"
    clean_head = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_head):
        return None, f"{role} {norm_sid} requires full 40-char hex head_sha, got {head_sha!r}"
    clean_repo = _validate_repo_slug(repo)
    if not clean_repo:
        return None, f"{role} {norm_sid} missing or invalid target repo for gemini receipt binding"
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        return None, f"{role} {norm_sid} missing or invalid target pr_number for gemini receipt binding"
    exp_p = str(expected_prompt_sha256 or "").strip().lower()
    if not SHA256_HEX_RE.fullmatch(exp_p):
        return None, f"{role} {norm_sid} invalid 64-char hex prompt/reply digest"
    if not isinstance(inline_reply, str) or not inline_reply.strip():
        return None, f"{role} {norm_sid} missing non-empty reply text for gemini review evidence"
    raw_exp_r = str(expected_reply_sha256 or "").strip().lower()
    if raw_exp_r:
        if not SHA256_HEX_RE.fullmatch(raw_exp_r):
            return None, f"{role} {norm_sid} invalid 64-char hex prompt/reply digest"
        if sha256_text(inline_reply) != raw_exp_r:
            return None, f"{role} {norm_sid} reply_sha256 mismatch against inline reply text"
        exp_r = raw_exp_r
    else:
        exp_r = sha256_text(inline_reply)
    ok_v, v_err = strict_verdict_fn(inline_reply)
    if not ok_v:
        return None, f"{role} {norm_sid} strict verdict check failed: {v_err}"
    if not db_path or not db_path.is_file():
        return None, f"session provenance DB missing at {db_path}"
    r_db = receipts_db_path_for(db_path)
    ok_tb, tb_reason = _check_receipts_trust_boundary(db_path, r_db)
    if not ok_tb:
        return None, f"{role} {norm_sid} {tb_reason}"

    try:
        con = sqlite3.connect(f"file:{r_db}?mode=ro", uri=True, timeout=5.0)
        try:
            tables = {
                r[0]
                for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name IN ('gemini_pr_review_receipts', 'gemini_owner_receipts')"
                ).fetchall()
            }
            if not tables:
                return None, f"{role} {norm_sid} gemini receipts table missing in {r_db}"
            if PR_REVIEW_RECEIPTS_TABLE in tables:
                row = con.execute(
                    "SELECT repo, pr_number, head_sha, reviewer_slot, prompt, prompt_sha256, reply, reply_sha256 "
                    "FROM gemini_pr_review_receipts WHERE review_id = ?",
                    (norm_sid,),
                ).fetchone()
                if row is not None:
                    r_repo, r_pr, r_head, r_slot, r_prompt, r_psha, r_reply, r_rsha = row
                    if str(r_repo or "").strip().lower() != clean_repo.lower():
                        return None, f"{role} {norm_sid} gemini receipt repo {r_repo!r} does not match {clean_repo!r}"
                    if r_pr != pr_number:
                        return None, f"{role} {norm_sid} gemini receipt pr_number {r_pr!r} does not match {pr_number}"
                    if str(r_head or "").strip().lower() != clean_head:
                        return None, f"{role} {norm_sid} gemini receipt head_sha {str(r_head)[:12]} does not match {clean_head[:12]}"
                    if str(r_slot or "").strip() != role:
                        return None, f"{role} {norm_sid} gemini receipt slot {r_slot!r} does not match {role!r}"
                    prompt_str = str(r_prompt or "")
                    reply_str = str(r_reply or "")
                    if clean_head not in prompt_str.lower():
                        return None, f"{role} {norm_sid} gemini receipt prompt not bound to head {clean_head[:12]}"
                    ok_p, p_err = validate_reviewer_prompt_bindings(
                        prompt_str, role=role, sid=norm_sid, pr_number=pr_number, repo=clean_repo,
                    )
                    if not ok_p:
                        return None, p_err
                    if sha256_text(prompt_str) != str(r_psha or "").strip().lower() or str(r_psha or "").strip().lower() != exp_p:
                        return None, f"{role} {norm_sid} gemini receipt prompt_sha256 mismatch"
                    if sha256_text(reply_str) != str(r_rsha or "").strip().lower() or str(r_rsha or "").strip().lower() != exp_r:
                        return None, f"{role} {norm_sid} gemini receipt reply_sha256 mismatch"
                    ok_rv, rv_err = strict_verdict_fn(reply_str)
                    if not ok_rv:
                        return None, f"{role} {norm_sid} gemini receipt strict verdict failed: {rv_err}"
                    return {"session_id": norm_sid, "prompt_sha256": exp_p, "reply_sha256": exp_r, "reply": reply_str}, "ok"
            if UUID_SESSION_RE.fullmatch(norm_sid) and "gemini_owner_receipts" in tables:
                orow = con.execute(
                    "SELECT prompt_text, prompt_sha256, reply_sha256, archive_path, archive_sha256 "
                    "FROM gemini_owner_receipts WHERE session_id = ?",
                    (norm_sid,),
                ).fetchone()
                if orow is not None:
                    p_txt, p_sha, db_r_sha, arch_path, arch_sha = orow
                    prompt_str = str(p_txt or "")
                    if clean_head not in prompt_str.lower():
                        return None, f"{role} {norm_sid} gemini receipt prompt not bound to head {clean_head[:12]}"
                    ok_p, p_err = validate_reviewer_prompt_bindings(
                        prompt_str, role=role, sid=norm_sid, pr_number=pr_number, repo=clean_repo,
                    )
                    if not ok_p:
                        return None, p_err
                    if sha256_text(prompt_str) != str(p_sha or "").strip().lower() or str(p_sha or "").strip().lower() != exp_p:
                        return None, f"{role} {norm_sid} gemini receipt prompt_sha256 mismatch"
                    if str(db_r_sha or "").strip().lower() != str(arch_sha or "").strip().lower() or str(db_r_sha or "").strip().lower() != exp_r:
                        return None, f"{role} {norm_sid} gemini receipt reply_sha256 mismatch"
                    arch_text, arch_err = _read_verified_archive(r_db, str(arch_path or ""), exp_r, db_path.stat().st_uid)
                    if arch_text is None:
                        return None, f"{role} {norm_sid} {arch_err}"
                    ok_av, av_err = strict_verdict_fn(arch_text)
                    if not ok_av:
                        return None, f"{role} {norm_sid} gemini archive strict verdict failed: {av_err}"
                    return {"session_id": norm_sid, "prompt_sha256": exp_p, "reply_sha256": exp_r, "reply": arch_text}, "ok"
        finally:
            con.close()
    except sqlite3.Error as exc:
        return None, f"{role} {norm_sid} gemini receipts DB read error: {exc}"
    return None, f"{role} {norm_sid} not found in trusted gemini receipts DB"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Trusted immutable Gemini PR review receipt ledger CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    rec = sub.add_parser("record-pr-review", help="Record an immutable Gemini PR review receipt.")
    rec.add_argument("--session-db", required=True, help="Path to so-mcp work-items.sqlite3 (anchors trust boundary)")
    rec.add_argument("--review-id", required=True, help="Gemini reviewer ID (gemini-* or UUID)")
    rec.add_argument("--repo", required=True, help="Target repository (owner/name)")
    rec.add_argument("--pr", type=int, required=True, dest="pr_number", help="Target PR number")
    rec.add_argument("--head-sha", required=True, help="40-char PR head SHA")
    rec.add_argument("--reviewer-slot", required=True, choices=("reviewer_1", "reviewer_2"))
    rec.add_argument("--prompt-file", required=True, help="Path to reviewer prompt text")
    rec.add_argument("--reply-file", required=True, help="Path to reviewer reply text")
    args = parser.parse_args(argv)
    try:
        prompt_text = Path(args.prompt_file).read_text(encoding="utf-8")
        reply_text = Path(args.reply_file).read_text(encoding="utf-8")
        res = record_gemini_pr_review_receipt(
            session_db=Path(args.session_db),
            review_id=args.review_id,
            repo=args.repo,
            pr_number=args.pr_number,
            head_sha=args.head_sha,
            reviewer_slot=args.reviewer_slot,
            prompt=prompt_text,
            reply=reply_text,
        )
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
