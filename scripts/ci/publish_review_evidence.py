#!/usr/bin/env python3
"""Canonical AIMBA_REVIEW_EVIDENCE publisher (Producer == Verifier single source of truth).

Reads durable worker/reviewer receipts directly from read-only so-mcp SQLite,
reuses the exact normalizer, hasher, repository/PR/supersedes bindings, and
strict APPROVE verdict parser from ``release_train_evidence.py``, renders the
canonical 11-field single-line ``AIMBA_REVIEW_EVIDENCE`` PR comment (never
wrapping ChatGPT session IDs in backticks), performs a mandatory local
``verify_review_evidence`` V2 self-check, and only then posts to the target PR.
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_evidence import (
    DEFAULT_SESSION_DB,
    HEX40_RE,
    LATEST_EVIDENCE_SCHEMA_VERSION,
    UUID_SESSION_RE,
    extract_reviewer_receipt_from_sqlite,
    is_gemini_review_provider,
    make_sqlite_session_verifier,
    normalize_review_provider,
    parse_strict_final_verdict,
    render_review_evidence_marker,
    resolve_reviewer_providers,
    sha256_text,
    validate_reviewer_prompt_bindings,
    validate_session_ids,
    verify_review_evidence,
)

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_EVIDENCE_MARKER_PREFIX = "<!-- AIMBA_REVIEW_EVIDENCE:"


class PublishEvidenceError(RuntimeError):
    """Fail-Closed error raised before any GitHub comment is posted."""


def resolve_head_sha(head_sha: Optional[str], repo_dir: str = ".") -> str:
    """Resolve and strictly validate a 40-char lowercase git HEAD SHA."""
    if head_sha is not None and head_sha.strip():
        candidate = head_sha.strip().lower()
    else:
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise PublishEvidenceError(f"failed to resolve git HEAD in {repo_dir!r}: {detail}")
        candidate = proc.stdout.strip().lower()
    if not HEX40_RE.fullmatch(candidate):
        raise PublishEvidenceError(f"head_sha must be a 40-char hex SHA, got {candidate!r}")
    return candidate


def validate_repo_name(repo: str) -> str:
    """Validate owner/name repository format (Fail-Closed)."""
    cleaned = str(repo or "").strip()
    if not _REPO_RE.fullmatch(cleaned):
        raise PublishEvidenceError(f"invalid repository {repo!r} (expected owner/name)")
    owner, name = cleaned.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise PublishEvidenceError(f"invalid repository {repo!r}")
    return cleaned


def render_evidence_comment(
    payload: Dict[str, Any],
    *,
    repo: str,
    pr_number: int,
) -> str:
    """Render human-readable PR review summary + canonical single-line AIMBA_REVIEW_EVIDENCE marker.

    ChatGPT session IDs are NEVER wrapped in backticks.
    """
    marker = render_review_evidence_marker(payload)
    lines = [
        f"### Independent 2/2 Review Evidence ({repo} PR #{pr_number})",
        "",
        f"- Head SHA: {payload['head_sha']}",
        f"- Verdict: {payload['verdict']}",
    ]
    if payload.get("review_provider"):
        lines.append(f"- Review provider: {payload['review_provider']}")
    if payload.get("reviewer_1_provider"):
        lines.append(f"- Reviewer 1 provider: {payload['reviewer_1_provider']}")
    if payload.get("reviewer_2_provider"):
        lines.append(f"- Reviewer 2 provider: {payload['reviewer_2_provider']}")
    lines.extend([
        f"- Worker session: {payload['worker_session']}",
        f"- Reviewer 1: {payload['reviewer_1']}",
        f"- Reviewer 2: {payload['reviewer_2']}",
        f"- Reviewer 1 prompt SHA256: {payload['reviewer_1_prompt_sha256']}",
        f"- Reviewer 1 reply SHA256: {payload['reviewer_1_reply_sha256']}",
        f"- Reviewer 2 prompt SHA256: {payload['reviewer_2_prompt_sha256']}",
        f"- Reviewer 2 reply SHA256: {payload['reviewer_2_reply_sha256']}",
    ])
    sup = payload.get("supersedes_commits")
    if isinstance(sup, list) and sup:
        lines.append("- Supersedes commits: " + ", ".join(sup))
    lines.extend(["", marker])
    rendered = "\n".join(lines) + "\n"
    _assert_no_backticked_session_ids(rendered, payload)
    return rendered


def _assert_no_backticked_session_ids(comment_body: str, payload: Dict[str, Any]) -> None:
    """Fail-Closed guard ensuring ChatGPT session IDs are never wrapped in backticks in the summary."""
    summary_section = comment_body.rsplit(_EVIDENCE_MARKER_PREFIX, 1)[0].lower()
    for key in ("worker_session", "reviewer_1", "reviewer_2"):
        sid = str(payload.get(key) or "").strip()
        if not sid:
            continue
        if (key in ("reviewer_1", "reviewer_2") or UUID_SESSION_RE.fullmatch(sid)) and f"`{sid.lower()}`" in summary_section:
            raise PublishEvidenceError(f"rendered comment must not wrap ChatGPT {key} in backticks")


def _read_receipts_from_sqlite(
    con: sqlite3.Connection,
    db_path: Path,
    *,
    worker: str,
    worker_is_uuid: bool,
    rev1: str,
    rev2: str,
    clean_sha: str,
    pr_number: Optional[int],
    repo: Optional[str],
    sup_list: Tuple[str, ...],
    integration_commit_sha: Optional[str],
) -> Tuple[Optional[Dict[str, Dict[str, str]]], str]:
    """Read worker execution check and both reviewer receipts from an open read-only SQLite connection."""
    if worker_is_uuid and not con.execute(
        "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
        (worker,),
    ).fetchone():
        return None, f"worker_session {worker} has no succeeded execution record in so-mcp"
    receipts: Dict[str, Dict[str, str]] = {}
    for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
        receipt, reason = extract_reviewer_receipt_from_sqlite(
            con, db_path, role=role, sid=sid, head_sha=clean_sha,
            pr_number=pr_number, repo=repo,
            supersedes_commits=sup_list,
            integration_commit_sha=integration_commit_sha,
        )
        if receipt is None:
            return None, reason
        receipts[role] = receipt
    if receipts["reviewer_1"]["reply_sha256"] == receipts["reviewer_2"]["reply_sha256"]:
        return None, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    return receipts, "ok"


def collect_canonical_review_evidence(
    db_path: Path,
    *,
    head_sha: str,
    worker_session: str,
    reviewer_1: str,
    reviewer_2: str,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
    supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Build the canonical 11-field AIMBA_REVIEW_EVIDENCE payload using release_train_evidence primitives."""
    clean_sha = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_sha):
        return None, f"head_sha {head_sha!r} must be a 40-char hex SHA"
    worker = str(worker_session or "")
    rev1 = str(reviewer_1 or "")
    rev2 = str(reviewer_2 or "")
    ok_ids, id_reason, worker_is_uuid = validate_session_ids(worker, rev1, rev2)
    if not ok_ids:
        return None, id_reason
    sup_list = tuple(str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip())
    if not db_path.is_file():
        return None, f"session provenance DB missing at {db_path}"
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            receipts, read_reason = _read_receipts_from_sqlite(
                con,
                db_path,
                worker=worker,
                worker_is_uuid=worker_is_uuid,
                rev1=rev1,
                rev2=rev2,
                clean_sha=clean_sha,
                pr_number=pr_number,
                repo=repo,
                sup_list=sup_list or (),
                integration_commit_sha=integration_commit_sha,
            )
        finally:
            con.close()
    except sqlite3.Error as exc:
        return None, f"session provenance DB read error: {exc}"
    if receipts is None:
        return None, read_reason

    payload: Dict[str, Any] = {
        "head_sha": clean_sha,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "verdict": "APPROVE_2X",
        "reviewer_1_prompt_sha256": receipts["reviewer_1"]["prompt_sha256"],
        "reviewer_2_prompt_sha256": receipts["reviewer_2"]["prompt_sha256"],
        "reviewer_1_reply_sha256": receipts["reviewer_1"]["reply_sha256"],
        "reviewer_2_reply_sha256": receipts["reviewer_2"]["reply_sha256"],
        "reviewer_1_reply": receipts["reviewer_1"]["reply"],
        "reviewer_2_reply": receipts["reviewer_2"]["reply"],
    }
    if sup_list:
        payload["supersedes_commits"] = list(sup_list)
    return payload, "ok"


def _validate_gemini_slot_inputs(
    *,
    role: str,
    sid: str,
    prompt_text: Optional[str],
    reply_text: Optional[str],
    clean_sha: str,
    pr_number: int,
    repo: str,
) -> Tuple[Optional[Dict[str, str]], str]:
    """Validate and hash a single Gemini reviewer slot's prompt and reply (Fail-Closed)."""
    if not isinstance(prompt_text, str) or not prompt_text.strip():
        return None, f"{role}_prompt must be a non-empty string"
    if not isinstance(reply_text, str) or not reply_text.strip():
        return None, f"{role}_reply must be a non-empty string"
    if clean_sha not in prompt_text.lower():
        return None, f"{role} {sid} prompt is not bound to head {clean_sha[:12]}"
    ok_bind, bind_err = validate_reviewer_prompt_bindings(
        prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo,
    )
    if not ok_bind:
        return None, bind_err
    ok_v, v_reason = parse_strict_final_verdict(reply_text)
    if not ok_v:
        return None, f"{role} strict verdict check failed: {v_reason}"
    return {
        "prompt_sha256": sha256_text(prompt_text),
        "reply_sha256": sha256_text(reply_text),
        "reply": reply_text,
    }, "ok"


def collect_gemini_review_evidence(
    *,
    head_sha: str,
    worker_session: str,
    reviewer_1: str,
    reviewer_2: str,
    reviewer_1_prompt: str,
    reviewer_1_reply: str,
    reviewer_2_prompt: str,
    reviewer_2_reply: str,
    repo: str,
    pr_number: int,
    review_provider: str = "gemini",
    supersedes_commits: Sequence[str] = (),
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Build canonical V2 AIMBA_REVIEW_EVIDENCE payload for independent Gemini dual-review."""
    norm_provider, prov_err = normalize_review_provider(review_provider)
    if norm_provider is None or not is_gemini_review_provider(norm_provider):
        return None, prov_err if norm_provider is None else f"review_provider must be gemini or gemini-subagent, got {review_provider!r}"
    clean_sha = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_sha):
        return None, f"head_sha {head_sha!r} must be a 40-char hex SHA"
    try:
        clean_repo = validate_repo_name(repo)
    except PublishEvidenceError as exc:
        return None, str(exc)
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        return None, f"pr_number must be positive, got {pr_number!r}"
    worker, rev1, rev2 = str(worker_session or ""), str(reviewer_1 or ""), str(reviewer_2 or "")
    ok_ids, id_reason, _ = validate_session_ids(worker, rev1, rev2, review_provider=norm_provider)
    if not ok_ids:
        return None, id_reason
    receipts: Dict[str, Dict[str, str]] = {}
    for role, sid, prompt_text, reply_text in (
        ("reviewer_1", rev1, reviewer_1_prompt, reviewer_1_reply),
        ("reviewer_2", rev2, reviewer_2_prompt, reviewer_2_reply),
    ):
        rec, rec_err = _validate_gemini_slot_inputs(
            role=role, sid=sid, prompt_text=prompt_text, reply_text=reply_text,
            clean_sha=clean_sha, pr_number=pr_number, repo=clean_repo,
        )
        if rec is None:
            return None, rec_err
        receipts[role] = rec
    if receipts["reviewer_1"]["reply_sha256"] == receipts["reviewer_2"]["reply_sha256"]:
        return None, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    payload: Dict[str, Any] = {
        "head_sha": clean_sha,
        "review_provider": norm_provider,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "verdict": "APPROVE_2X",
        "reviewer_1_prompt_sha256": receipts["reviewer_1"]["prompt_sha256"],
        "reviewer_2_prompt_sha256": receipts["reviewer_2"]["prompt_sha256"],
        "reviewer_1_reply_sha256": receipts["reviewer_1"]["reply_sha256"],
        "reviewer_2_reply_sha256": receipts["reviewer_2"]["reply_sha256"],
        "reviewer_1_reply": receipts["reviewer_1"]["reply"],
        "reviewer_2_reply": receipts["reviewer_2"]["reply"],
    }
    sup_list = [str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip()]
    if sup_list:
        payload["supersedes_commits"] = sup_list
    return payload, "ok"


def _collect_mixed_review_evidence(
    db_path: Path,
    *,
    head_sha: str,
    repo: str,
    pr_number: int,
    worker_session: str,
    reviewer_1: str,
    reviewer_2: str,
    review_provider: Optional[str],
    reviewer_1_provider: str,
    reviewer_2_provider: str,
    reviewer_1_prompt: Optional[str],
    reviewer_1_reply: Optional[str],
    reviewer_2_prompt: Optional[str],
    reviewer_2_reply: Optional[str],
    supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Build canonical V2 AIMBA_REVIEW_EVIDENCE payload for mixed ChatGPT + Gemini dual-review."""
    clean_sha = str(head_sha or "").strip().lower()
    worker, rev1, rev2 = str(worker_session or ""), str(reviewer_1 or ""), str(reviewer_2 or "")
    ok_ids, id_reason, worker_is_uuid = validate_session_ids(
        worker, rev1, rev2,
        review_provider=review_provider,
        reviewer_1_provider=reviewer_1_provider,
        reviewer_2_provider=reviewer_2_provider,
    )
    if not ok_ids:
        return None, id_reason
    if not db_path.is_file():
        return None, f"session provenance DB missing at {db_path}"
    sup_list = tuple(str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip())
    receipts: Dict[str, Dict[str, str]] = {}
    prompts_in = {"reviewer_1": reviewer_1_prompt or "", "reviewer_2": reviewer_2_prompt or ""}
    replies_in = {"reviewer_1": reviewer_1_reply or "", "reviewer_2": reviewer_2_reply or ""}
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            if worker_is_uuid and not con.execute(
                "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                (worker,),
            ).fetchone():
                return None, f"worker_session {worker} has no succeeded execution record in so-mcp"
            for role, sid, prov in (("reviewer_1", rev1, reviewer_1_provider), ("reviewer_2", rev2, reviewer_2_provider)):
                if is_gemini_review_provider(prov):
                    rec, reason = _validate_gemini_slot_inputs(
                        role=role, sid=sid, prompt_text=prompts_in[role], reply_text=replies_in[role],
                        clean_sha=clean_sha, pr_number=pr_number, repo=repo,
                    )
                    if rec is None:
                        return None, reason
                    receipts[role] = rec
                else:
                    rec, reason = extract_reviewer_receipt_from_sqlite(
                        con, db_path, role=role, sid=sid, head_sha=clean_sha,
                        pr_number=pr_number, repo=repo,
                        supersedes_commits=sup_list, integration_commit_sha=integration_commit_sha,
                    )
                    if rec is None:
                        return None, reason
                    receipts[role] = rec
        finally:
            con.close()
    except sqlite3.Error as exc:
        return None, f"session provenance DB read error: {exc}"
    if receipts["reviewer_1"]["reply_sha256"] == receipts["reviewer_2"]["reply_sha256"]:
        return None, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    payload: Dict[str, Any] = {
        "head_sha": clean_sha,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "verdict": "APPROVE_2X",
        "reviewer_1_provider": reviewer_1_provider,
        "reviewer_2_provider": reviewer_2_provider,
        "reviewer_1_prompt_sha256": receipts["reviewer_1"]["prompt_sha256"],
        "reviewer_2_prompt_sha256": receipts["reviewer_2"]["prompt_sha256"],
        "reviewer_1_reply_sha256": receipts["reviewer_1"]["reply_sha256"],
        "reviewer_2_reply_sha256": receipts["reviewer_2"]["reply_sha256"],
        "reviewer_1_reply": receipts["reviewer_1"]["reply"],
        "reviewer_2_reply": receipts["reviewer_2"]["reply"],
    }
    if review_provider is not None:
        payload["review_provider"] = review_provider
    if sup_list:
        payload["supersedes_commits"] = list(sup_list)
    return payload, "ok"


def build_and_verify_evidence_comment(
    *,
    db_path: Path,
    repo: str,
    pr_number: int,
    head_sha: str,
    worker_session: str,
    reviewer_1: str,
    reviewer_2: str,
    supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None,
    review_provider: Optional[str] = None,
    reviewer_1_provider: Optional[str] = None,
    reviewer_2_provider: Optional[str] = None,
    reviewer_1_prompt: Optional[str] = None,
    reviewer_1_reply: Optional[str] = None,
    reviewer_2_prompt: Optional[str] = None,
    reviewer_2_reply: Optional[str] = None,
) -> Tuple[Dict[str, Any], str]:
    """Collect canonical 11-field evidence from SQLite, render comment, and self-verify with V2 gate."""
    clean_repo = validate_repo_name(repo)
    if pr_number <= 0:
        raise PublishEvidenceError(f"pr_number must be positive, got {pr_number!r}")
    clean_sha = resolve_head_sha(head_sha)
    clean_integration_sha: Optional[str] = None
    if integration_commit_sha is not None and integration_commit_sha.strip():
        clean_integration_sha = resolve_head_sha(integration_commit_sha)

    norm_provider, prov1, prov2, prov_err = resolve_reviewer_providers(
        review_provider, reviewer_1_provider, reviewer_2_provider,
    )
    if norm_provider is None:
        raise PublishEvidenceError(f"invalid review_provider: {prov_err}")

    g1, g2 = is_gemini_review_provider(prov1), is_gemini_review_provider(prov2)
    if g1 and g2:
        payload, reason = collect_gemini_review_evidence(
            head_sha=clean_sha,
            worker_session=worker_session,
            reviewer_1=reviewer_1,
            reviewer_2=reviewer_2,
            reviewer_1_prompt=reviewer_1_prompt or "",
            reviewer_1_reply=reviewer_1_reply or "",
            reviewer_2_prompt=reviewer_2_prompt or "",
            reviewer_2_reply=reviewer_2_reply or "",
            repo=clean_repo,
            pr_number=pr_number,
            review_provider=norm_provider if is_gemini_review_provider(norm_provider) else prov1,
            supersedes_commits=supersedes_commits,
        )
        if payload is not None:
            if reviewer_1_provider is not None:
                payload["reviewer_1_provider"] = prov1
            if reviewer_2_provider is not None:
                payload["reviewer_2_provider"] = prov2
    elif g1 or g2:
        payload, reason = _collect_mixed_review_evidence(
            db_path,
            head_sha=clean_sha,
            repo=clean_repo,
            pr_number=pr_number,
            worker_session=worker_session,
            reviewer_1=reviewer_1,
            reviewer_2=reviewer_2,
            review_provider=norm_provider if review_provider is not None else None,
            reviewer_1_provider=prov1,
            reviewer_2_provider=prov2,
            reviewer_1_prompt=reviewer_1_prompt,
            reviewer_1_reply=reviewer_1_reply,
            reviewer_2_prompt=reviewer_2_prompt,
            reviewer_2_reply=reviewer_2_reply,
            supersedes_commits=supersedes_commits,
            integration_commit_sha=clean_integration_sha,
        )
    else:
        payload, reason = collect_canonical_review_evidence(
            db_path,
            head_sha=clean_sha,
            worker_session=worker_session,
            reviewer_1=reviewer_1,
            reviewer_2=reviewer_2,
            pr_number=pr_number,
            repo=clean_repo,
            supersedes_commits=supersedes_commits,
            integration_commit_sha=clean_integration_sha,
        )
    if payload is None:
        raise PublishEvidenceError(f"evidence collection failed: {reason}")

    comment_body = render_evidence_comment(payload, repo=clean_repo, pr_number=pr_number)
    _assert_no_backticked_session_ids(comment_body, payload)

    verifier = make_sqlite_session_verifier(db_path, repo=clean_repo)
    ok, verify_reason = verify_review_evidence(
        [comment_body],
        clean_sha,
        session_verifier=verifier,
        pr_number=pr_number,
        repo=clean_repo,
        integration_commit_sha=clean_integration_sha,
        min_schema_version=LATEST_EVIDENCE_SCHEMA_VERSION,
    )
    if not ok:
        raise PublishEvidenceError(f"local self-check verify_review_evidence failed: {verify_reason}")

    return payload, comment_body


def post_pr_comment(repo: str, pr_number: int, comment_body: str) -> str:
    """Publish verified comment to GitHub PR via gh CLI (body piped via stdin)."""
    proc = subprocess.run(
        ["gh", "pr", "comment", str(pr_number), "-R", repo, "--body-file", "-"],
        input=comment_body,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise PublishEvidenceError(f"gh pr comment failed (rc={proc.returncode}): {detail}")
    return proc.stdout.strip()


def publish_review_evidence(
    *,
    db_path: Path,
    repo: str,
    pr_number: int,
    head_sha: Optional[str],
    repo_dir: str = ".",
    worker_session: str,
    reviewer_1: str,
    reviewer_2: str,
    supersedes_commits: Sequence[str] = (),
    integration_commit_sha: Optional[str] = None,
    dry_run: bool = False,
    post_comment_fn: Callable[[str, int, str], str] = post_pr_comment,
    review_provider: Optional[str] = None,
    reviewer_1_provider: Optional[str] = None,
    reviewer_2_provider: Optional[str] = None,
    reviewer_1_prompt: Optional[str] = None,
    reviewer_1_reply: Optional[str] = None,
    reviewer_2_prompt: Optional[str] = None,
    reviewer_2_reply: Optional[str] = None,
) -> Dict[str, Any]:
    """End-to-end canonical evidence publication (Fail-Closed self-check before posting)."""
    resolved_sha = resolve_head_sha(head_sha, repo_dir=repo_dir)
    clean_repo = validate_repo_name(repo)
    payload, comment_body = build_and_verify_evidence_comment(
        db_path=db_path,
        repo=clean_repo,
        pr_number=pr_number,
        head_sha=resolved_sha,
        worker_session=worker_session,
        reviewer_1=reviewer_1,
        reviewer_2=reviewer_2,
        supersedes_commits=supersedes_commits,
        integration_commit_sha=integration_commit_sha,
        review_provider=review_provider,
        reviewer_1_provider=reviewer_1_provider,
        reviewer_2_provider=reviewer_2_provider,
        reviewer_1_prompt=reviewer_1_prompt,
        reviewer_1_reply=reviewer_1_reply,
        reviewer_2_prompt=reviewer_2_prompt,
        reviewer_2_reply=reviewer_2_reply,
    )
    comment_url = ""
    if not dry_run:
        comment_url = post_comment_fn(clean_repo, pr_number, comment_body)
    return {
        "ok": True,
        "dry_run": dry_run,
        "repo": clean_repo,
        "pr_number": pr_number,
        "head_sha": resolved_sha,
        "schema_version": LATEST_EVIDENCE_SCHEMA_VERSION,
        "published": not dry_run,
        "comment_url": comment_url,
        "payload": payload,
        "comment_body": comment_body,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate, locally self-verify, and publish canonical 11-field AIMBA_REVIEW_EVIDENCE.",
    )
    parser.add_argument("--repo", required=True, help="Target GitHub repository (owner/name)")
    parser.add_argument("--pr", type=int, required=True, dest="pr_number", help="Target Pull Request number")
    parser.add_argument("--head-sha", default=None, help="40-char PR head SHA (defaults to git rev-parse HEAD)")
    parser.add_argument("--repo-dir", default=".", help="Local git repo directory for resolving HEAD when --head-sha is omitted")
    parser.add_argument("--worker-session", required=True, help="Worker session ID (UUID or gemini-/opencode- ID)")
    parser.add_argument("--reviewer-1", required=True, help="Reviewer 1 cold-start ChatGPT session UUID")
    parser.add_argument("--reviewer-2", required=True, help="Reviewer 2 cold-start ChatGPT session UUID")
    parser.add_argument("--review-provider", default=None, help="Optional review provider (chatgpt, so-mcp, gemini, gemini-subagent)")
    parser.add_argument("--reviewer-1-provider", default=None, help="Optional per-reviewer provider for reviewer_1")
    parser.add_argument("--reviewer-2-provider", default=None, help="Optional per-reviewer provider for reviewer_2")
    parser.add_argument("--reviewer-1-prompt-file", default=None, help="Path to reviewer 1 prompt text (for gemini review_provider)")
    parser.add_argument("--reviewer-1-reply-file", default=None, help="Path to reviewer 1 reply text (for gemini review_provider)")
    parser.add_argument("--reviewer-2-prompt-file", default=None, help="Path to reviewer 2 prompt text (for gemini review_provider)")
    parser.add_argument("--reviewer-2-reply-file", default=None, help="Path to reviewer 2 reply text (for gemini review_provider)")
    parser.add_argument("--session-db", default=DEFAULT_SESSION_DB, help=f"Path to so-mcp SQLite DB (default: {DEFAULT_SESSION_DB})")
    parser.add_argument(
        "--supersedes-commit",
        action="append",
        default=[],
        dest="supersedes_commits",
        help="Optional 40-char SHA superseded by this forward-fix commit (repeatable)",
    )
    parser.add_argument("--integration-commit-sha", default=None, help="Optional 40-char integration commit SHA for forward-fix binding")
    parser.add_argument("--dry-run", action="store_true", help="Self-verify and render comment without posting to GitHub")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON summary to stdout")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    def _read_opt(path_str: Optional[str]) -> Optional[str]:
        if not path_str:
            return None
        try:
            return Path(path_str).read_text(encoding="utf-8")
        except OSError as exc:
            raise PublishEvidenceError(f"failed to read {path_str!r}: {exc}") from exc

    try:
        result = publish_review_evidence(
            db_path=Path(args.session_db),
            repo=args.repo,
            pr_number=args.pr_number,
            head_sha=args.head_sha,
            repo_dir=args.repo_dir,
            worker_session=args.worker_session,
            reviewer_1=args.reviewer_1,
            reviewer_2=args.reviewer_2,
            supersedes_commits=args.supersedes_commits,
            integration_commit_sha=args.integration_commit_sha,
            dry_run=args.dry_run,
            review_provider=args.review_provider,
            reviewer_1_provider=args.reviewer_1_provider,
            reviewer_2_provider=args.reviewer_2_provider,
            reviewer_1_prompt=_read_opt(args.reviewer_1_prompt_file),
            reviewer_1_reply=_read_opt(args.reviewer_1_reply_file),
            reviewer_2_prompt=_read_opt(args.reviewer_2_prompt_file),
            reviewer_2_reply=_read_opt(args.reviewer_2_reply_file),
        )
    except PublishEvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif args.dry_run:
        print(result["comment_body"], end="")
    else:
        url = result["comment_url"]
        print(f"Published verified AIMBA_REVIEW_EVIDENCE for {result['repo']} PR #{result['pr_number']} ({result['head_sha'][:12]}){': ' + url if url else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
