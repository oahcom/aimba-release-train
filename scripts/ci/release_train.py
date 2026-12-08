#!/usr/bin/env python3
"""Daily 22:00 CST Release Train for oahcom/AiMemoryBrainArchitecture.

Closes #2691 (vYYYY.MM.DD Tag + GitHub Release notes + main lock),
#2697 (machine-verifiable 2/2 independent review evidence), and
#2698 (batch speculative merge + automatic bisect on batch failure).
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import inspect
import json
import os
import re
import subprocess
import tempfile
import time
import shlex
import sqlite3
import sys
import urllib.parse
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gh_transient_retry import enrich_pr_via_rest, enrich_pr_with_rest_fallback, is_not_found_error, resolve_pr_number_by_commit_sha, run_git_clone_with_retry, run_with_transient_retry
import release_approval as ra
import release_train_status
from release_train_integration import (
    audit_integrated_commits,
    diagnose_nonstandard_pr_bases,
    diagnose_superseded_integrations,
    build_integration_protection_payload,
    fetch_release_branch,
    eject_replay_failures,
    initialize_staging_branch,
    retarget_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)
from release_train_phase2 import run_phase2_promotion
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

REQUIRED_CHECKS: Tuple[str, ...] = (
    "BMCP conformance suite (hard gate)",
    "GOV-DOC-001 structural checks",
    "Test reachability",
    "rust-workspace-test",
    "rt-gates",
    "crate-layering",
)

READY_LABEL = "ready-for-release"
EJECTED_LABEL = "release-ejected"
BLOCKING_LABELS = (EJECTED_LABEL, "release-train-ejected", "do-not-merge", "needs-owner-triage")
REQUIRED_CHECKS_APP_ID = 15368
MAX_LOCK_HOLD_SECONDS = 5400


def load_required_checks(repo_root: Optional[Path] = None) -> Tuple[str, ...]:
    """Load authoritative required check contexts from main-required-contexts.json (Fail-Closed on corrupt file)."""
    candidates: List[Path] = []
    if repo_root is not None:
        candidates.append(repo_root / "scripts" / "ci" / "config" / "main-required-contexts.json")
    candidates.append(Path(__file__).resolve().parent / "config" / "main-required-contexts.json")
    for cfg_path in candidates:
        if cfg_path.is_file():
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            invs = data.get("inventories") or []
            active = [inv for inv in invs if inv.get("effective_until") is None]
            chosen = active[-1] if active else (invs[-1] if invs else None)
            if not (chosen and isinstance(chosen.get("contexts"), list) and chosen["contexts"]):
                raise RuntimeError(f"Invalid main-required-contexts.json at {cfg_path}: missing contexts")
            return tuple(str(c) for c in chosen["contexts"])
    return REQUIRED_CHECKS


def _tx_checkpoint_path(lock_path: Path) -> Path:
    return lock_path.with_suffix(lock_path.suffix + ".tx.json")


def _write_tx_checkpoint(lock_path: Path, payload: Dict[str, Any]) -> Path:
    cp = _tx_checkpoint_path(lock_path)
    cp.parent.mkdir(parents=True, exist_ok=True)
    tmp = cp.with_suffix(".tmp")
    data = json.dumps(payload, ensure_ascii=False, indent=2)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, cp)
    dir_fd = os.open(str(cp.parent), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return cp


def _load_tx_checkpoint(lock_path: Path) -> Optional[Dict[str, Any]]:
    cp = _tx_checkpoint_path(lock_path)
    if not cp.is_file():
        return None
    data = json.loads(cp.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("target_sha"):
        raise RuntimeError(f"Corrupt Phase 2 checkpoint at {cp}")
    return data


def _clear_tx_checkpoint(lock_path: Path) -> None:
    try:
        _tx_checkpoint_path(lock_path).unlink(missing_ok=True)
    except OSError as exc:
        print(
            f"WARNING: failed to clear Phase 2 checkpoint for {lock_path}: {exc}",
            file=sys.stderr,
        )

def _open_lock_file(lock_path: Path) -> int:
    """Open lock file with O_CREAT|O_RDWR so contention never truncates or resets mtime."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    return os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)


def _write_lock_metadata(fd: int, acquired_at: Optional[float] = None) -> None:
    payload = json.dumps({"pid": os.getpid(), "acquired_at": acquired_at if acquired_at is not None else time.time()})
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, payload.encode("utf-8"))
    os.fsync(fd)


def _read_lock_hold_age(lock_path: Path, now: Optional[float] = None) -> float:
    cur = now if now is not None else time.time()
    try:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if raw:
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("acquired_at"), (int, float)):
                return max(0.0, cur - float(obj["acquired_at"]))
    except Exception:
        pass
    try:
        return max(0.0, cur - lock_path.stat().st_mtime)
    except OSError:
        return 0.0

CST = timezone(timedelta(hours=8))

# Machine-verifiable 2/2 independent review evidence marker in PR comments:
# <!-- AIMBA_REVIEW_EVIDENCE: {"head_sha":"...","worker_session":"...","reviewer_1":"...","reviewer_2":"...","verdict":"APPROVE_2X"} -->
REVIEW_EVIDENCE_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->")


def parse_release_date(value: str) -> date:
    """Parse an exact YYYY-MM-DD date for deterministic cross-midnight recovery."""
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").date()
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("release date must be a valid YYYY-MM-DD date") from exc
    if parsed.isoformat() != value:
        raise argparse.ArgumentTypeError("release date must use exact YYYY-MM-DD format")
    return parsed


def daily_release_branches(
    now: Optional[datetime] = None, release_date: Optional[date] = None
) -> Tuple[str, str]:
    """Return release branches for an explicit date or the current CST date."""
    target = release_date or (now or datetime.now(CST)).astimezone(CST).date()
    return f"release/{target.isoformat()}", f"release/{target + timedelta(days=1)}"


def daily_release_tag(now: Optional[datetime] = None, release_date: Optional[date] = None) -> str:
    target = release_date or (now or datetime.now(CST)).astimezone(CST).date()
    return f"v{target.strftime('%Y.%m.%d')}"


def earlier_unpromoted_release_branches(
    gh: Any, cwd: str, main_sha: str, target_date: date
) -> List[str]:
    """Find earlier date-named remote release branches with commits absent from main."""
    refs = gh._git_remote(
        ["ls-remote", "--heads", "origin", "refs/heads/release/*"], cwd=cwd
    )
    blocked: List[str] = []
    for line in refs.splitlines():
        fields = line.split()
        if len(fields) != 2:
            continue
        branch = fields[1].removeprefix("refs/heads/")
        match = re.fullmatch(r"release/(\d{4}-\d{2}-\d{2})", branch)
        if not match:
            continue
        branch_date = date.fromisoformat(match.group(1))
        if branch_date >= target_date:
            continue
        expected_sha = fields[0]
        remote_ref = f"refs/remotes/origin/{branch}"
        gh._git_remote(
            ["fetch", "origin", f"+refs/heads/{branch}:{remote_ref}"], cwd=cwd
        )
        fetched_sha = gh._run(["git", "rev-parse", remote_ref], cwd=cwd).strip()
        if fetched_sha != expected_sha:
            raise RuntimeError(
                f"Remote branch moved during rotation check: {branch} "
                f"(ls-remote={expected_sha}, fetched={fetched_sha})"
            )
        ahead = int(gh._run(
            ["git", "rev-list", "--count", f"{main_sha}..{remote_ref}"], cwd=cwd
        ).strip())
        if ahead > 0:
            blocked.append(f"{branch} (ahead={ahead})")
    return sorted(blocked)


def release_rotation_blockers(
    gh: Any, cwd: str, main_sha: str, today_branch: str, today_branch_exists: bool
) -> List[str]:
    """Return fail-closed reasons why creating T+1 would skip an unpromoted day."""
    target_date = date.fromisoformat(today_branch.removeprefix("release/"))
    reasons = [] if today_branch_exists else [f"today branch missing: {today_branch}"]
    earlier = earlier_unpromoted_release_branches(gh, cwd, main_sha, target_date)
    if earlier:
        reasons.append("earlier unpromoted branches: " + ", ".join(earlier))
    return reasons


@dataclass
class CandidatePR:
    number: int
    title: str
    head_sha: str
    created_at: str
    is_draft: bool
    labels: List[str]
    checks: Dict[str, str] = field(default_factory=dict)
    comments: List[str] = field(default_factory=list)
    base_branch: str = "main"




UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.IGNORECASE)
DEFAULT_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
DEFAULT_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"
_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_markdown_code(text: str) -> str:
    """Strip blockquotes, fenced code blocks, HTML comments, HTML pre/code, and inline backticks in scan order."""
    return ra._strip_non_authoritative_text(text)

_VERDICT_KV_LINE_RE = re.compile(
    r"^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|最终裁决|裁决)[*_\s]*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_NARRATIVE_SUMMARY_KV_LINE_RE = re.compile(
    r"^\s*(?:[#>*_\-\s]*)(?:decision|status|conclusion|结论)[*_\s]*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_LEADING_VERDICT_TOKEN_RE = re.compile(
    r"^(?:(?:APPROVE|REJECT|REJECTED|REQUEST_CHANGES|CHANGES_REQUESTED|ACCEPT_WITH_CHANGES|NEEDS_CHANGES|NOT_APPROVE|NO_APPROVE|BLOCK|BLOCKED|DENY|DENIED|HOLD|DISAPPROVED|FAIL|FAILED)(?=$|[\s*:：,，;；.。!！()（）【】/—–]|_+(?=$|[\s*:：,，;；.。!！()（）【】/—–]))|(?:REJECTED|BLOCKED|FAILED|DENY|DENIED|HOLD|REQUEST_CHANGES|CHANGES_REQUESTED|NOT_APPROVE|NO_APPROVE|DISAPPROVED)-|APPROVE-(?:with|but|if|pending|conditional)\b)",
    re.IGNORECASE,
)
_NARRATIVE_CONFLICT_RE = re.compile(
    r"(?:(?<![A-Za-z])(?:request(?:ing)?[\s_-]+changes|changes[\s_-]+requested|accept[\s_-]+with[\s_-]+changes|needs[\s_-]+changes|not[\s_-]+approve(?:d)?|no[\s_-]+approve|disapprov(?:e|es|ed|ing|al)|conditional(?:ly)?[\s_-]+approv\w*|reject(?:s|ed|ing)?|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because)|(?:do\s+not|don't|cannot|can't)\s+merge|cannot\s+proceed|prohibited)(?=$|[^A-Za-z])|驳回|打回|退回修改|需修改|需要修改|不通过|拒绝|有条件通过|有条件批准|暂不合入|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻)",
    re.IGNORECASE,
)
_VERDICT_JSON_RE = re.compile(r'"(?:final[\s_-]+)?verdict"\s*:\s*"([^"]+)"', re.IGNORECASE)
_GLOBAL_CONFLICT_RE = re.compile(
    r"(?:\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|(?:do\s+not|don't|cannot|can't)\s+merge|accept_with_changes|changes_requested|approval\s+(?:(?:is|was|remains|has\s+been)\s+)?(?:conditional|contingent|subject\s+to|revoked|withdrawn|rescinded)|(?:conditional|revoked|withdrawn|rescinded)\s+approval|conditionally\s+approved|not\s+an\s+unconditional\s+approval|(?:do\s+not|don't|cannot|can't|would\s+not|wouldn't|unable\s+to|not)\s+recommend(?:ing)?\s+approv\w*|recommend\s+against\s+approv\w*|approval\s+is\s+not\s+recommended|oppose\s+approv\w*)\b|不予批准|不能批准|不予通过|拒绝合入|驳回发布|有条件批准|有条件通过|暂不合入)",
    re.IGNORECASE,
)
_STANDALONE_VERDICT_TOKENS = frozenset({
    "APPROVE",
    "REJECT",
    "REJECTED",
    "REQUEST_CHANGES",
    "ACCEPT_WITH_CHANGES",
    "CHANGES_REQUESTED",
    "BLOCK",
    "BLOCKED",
    "FAIL",
    "FAILED",
    "DENY",
    "DENIED",
    "HOLD",
    "DISAPPROVED",
    "NOT_APPROVE",
    "NO_APPROVE",
    "NEEDS_CHANGES",
})


def _normalize_verdict_value(raw: str) -> str:
    cleaned = _HTML_TAG_RE.sub("", raw or "").strip()
    cleaned = cleaned.strip("*_`#\"'[]()（）【】 	")
    cleaned = cleaned.rstrip(".。!！;；,，")
    return cleaned.strip()


def parse_strict_final_verdict(reply_text: str) -> Tuple[bool, str]:
    """Fail-Closed parser: accepts ONLY an explicit, unambiguous final APPROVE verdict with zero global conflicts."""
    if not reply_text or not reply_text.strip():
        return False, "empty review reply"

    stripped_code = _strip_markdown_code(reply_text)
    if _GLOBAL_CONFLICT_RE.search(stripped_code):
        return False, "global negative or conditional verdict phrase detected"

    declarations: List[str] = []
    for m in _VERDICT_JSON_RE.finditer(stripped_code):
        declarations.append(_normalize_verdict_value(m.group(1)))

    for raw_line in stripped_code.splitlines():
        plain_line = _HTML_TAG_RE.sub("", raw_line).strip()
        if not plain_line:
            continue
        kv_match = _VERDICT_KV_LINE_RE.match(plain_line)
        if kv_match:
            declarations.append(_normalize_verdict_value(kv_match.group(1)))
            continue
        summary_match = _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain_line)
        if summary_match:
            norm_summary = _normalize_verdict_value(summary_match.group(1))
            if (
                norm_summary.upper() in _STANDALONE_VERDICT_TOKENS
                or _LEADING_VERDICT_TOKEN_RE.match(norm_summary)
                or _NARRATIVE_CONFLICT_RE.search(norm_summary)
            ):
                declarations.append(norm_summary)
            continue
        norm_line = _normalize_verdict_value(plain_line)
        if norm_line.upper() in _STANDALONE_VERDICT_TOKENS:
            declarations.append(norm_line.upper())

    if not declarations:
        return False, "no explicit final verdict declaration found"

    for val in declarations:
        if val.upper() != "APPROVE":
            return False, f"non-APPROVE or ambiguous verdict declaration {val!r}"

    return True, "ok"


def _resolve_verified_raw_reply(
    *,
    db_path: Path,
    role: str,
    sid: str,
    expected_sha256: str,
    res_obj: Dict[str, Any],
    evidence: Dict[str, str],
) -> Tuple[Optional[str], str]:
    """Resolve raw reply text from a verifiable source and require exact SHA256 match (Fail-Closed)."""
    archive_path = str(res_obj.get("archive_path") or "").strip()
    if archive_path:
        ap = Path(archive_path)
        if not ap.is_file():
            return None, f"{role} {sid} archive_path missing: {archive_path}"
        try:
            reply_bytes = ap.read_bytes()
        except OSError as exc:
            return None, f"{role} {sid} archive read error: {exc}"
        if hashlib.sha256(reply_bytes).hexdigest() != expected_sha256:
            return None, f"{role} {sid} archive SHA256 tampered"
        return reply_bytes.decode("utf-8", errors="replace"), "archive_path"

    conv_log = db_path.parent / "chatgpt-session-ops" / "logs" / "conversations" / f"{sid}.jsonl"
    if conv_log.is_file():
        try:
            for line in conv_log.read_text(encoding="utf-8", errors="replace").splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                if not isinstance(entry, dict):
                    continue
                candidate = entry.get("reply")
                if isinstance(candidate, str) and candidate:
                    if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == expected_sha256:
                        print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_jsonl (sha256={expected_sha256[:12]})", file=sys.stderr)
                        return candidate, "conversation_jsonl"
        except (OSError, json.JSONDecodeError):
            pass

    if db_path.is_file():
        try:
            snap_con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
            try:
                snap_row = snap_con.execute(
                    "SELECT messages_json FROM chatgpt_conversation_snapshots WHERE conversation_id = ? LIMIT 1",
                    (sid,),
                ).fetchone()
            finally:
                snap_con.close()
            if snap_row and snap_row[0]:
                msgs = json.loads(snap_row[0])
                if isinstance(msgs, list):
                    for msg in reversed(msgs):
                        if not isinstance(msg, dict):
                            continue
                        if str(msg.get("role") or "").lower() != "assistant":
                            continue
                        candidate = msg.get("content")
                        if isinstance(candidate, str) and candidate:
                            if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == expected_sha256:
                                print(f"WARNING: {role} {sid} raw reply resolved via fallback=conversation_snapshot (sha256={expected_sha256[:12]})", file=sys.stderr)
                                return candidate, "conversation_snapshot"
        except (sqlite3.Error, json.JSONDecodeError):
            pass

    inline_reply = evidence.get(f"{role}_reply")
    if isinstance(inline_reply, str) and inline_reply:
        if hashlib.sha256(inline_reply.encode("utf-8")).hexdigest() != expected_sha256:
            return None, f"{role} {sid} inline reply SHA256 mismatch against so-mcp receipt"
        print(f"WARNING: {role} {sid} raw reply resolved via fallback=inline_evidence (sha256={expected_sha256[:12]})", file=sys.stderr)
        return inline_reply, "inline_evidence"

    return None, f"{role} {sid} missing verifiable raw reply text for reply_sha256 {expected_sha256[:12]}"


_PROMPT_EXPLICIT_OWNER_RE = re.compile(
    r"(?:^\s*[-*#]*\s*Role\s*:\s*Owner\s+([A-I])\b|^\s*owner\s*:\s*([A-I])\b)",
    re.IGNORECASE | re.MULTILINE,
)


def _owner_prompt_matches(prompt_text: str, expected_owner: str) -> bool:
    """Verify that the so-mcp review prompt is bound to expected_owner (Fail-Closed against cross-owner reuse)."""
    oid = (expected_owner or "").strip().upper()
    if not oid:
        return False
    explicit_targets = {
        (m.group(1) or m.group(2)).upper()
        for m in _PROMPT_EXPLICIT_OWNER_RE.finditer(prompt_text or "")
    }
    if explicit_targets:
        return explicit_targets == {oid}
    return bool(re.search(rf"\bOwner\s+{re.escape(oid)}\b", prompt_text or "", re.IGNORECASE))


def verify_owner_session_in_sqlite(
    db_path: Path,
    session_id: str,
    release_sha: str,
    *,
    expected_owner: str,
    expected_approval: ra.OwnerApproval,
    comment_body: str = "",
    expected_prompt_sha256: Optional[str] = None,
) -> Tuple[bool, str]:
    """Read-only end-to-end verification that an Owner approval session in so-mcp matches owner, SHA, reply_sha256, and real approval block."""
    if not UUID_SESSION_RE.match(session_id or ""):
        return False, f"owner session_id {session_id!r} is not a valid UUID"
    if not db_path.is_file():
        return False, f"session provenance DB missing at {db_path}"
    uri = f"file:{db_path}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            cs = con.execute(
                "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1",
                (session_id,),
            ).fetchone()
            if not cs:
                return False, f"owner session {session_id} lacks cold-start session.create in so-mcp"
            total_sends_row = con.execute(
                "SELECT COUNT(*) FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send'",
                (session_id,),
            ).fetchone()
            total_sends = int(total_sends_row[0]) if total_sends_row else 0
            if total_sends != 1:
                return False, f"owner session {session_id} must have exactly 1 cold-start session.send turn (found {total_sends})"
            rows = con.execute(
                "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC",
                (session_id,),
            ).fetchall()
            if len(rows) != 1:
                return False, f"owner session {session_id} must have exactly 1 succeeded session.send turn (found {len(rows)})"
            min_sha = release_sha[:12] if len(release_sha) >= 12 else release_sha
            latest_prompt: Optional[str] = None
            latest_res_obj: Optional[Dict[str, Any]] = None
            for raw_args, raw_res in rows:
                try:
                    args_obj = json.loads(raw_args or "{}")
                    res_obj = json.loads(raw_res or "{}")
                except json.JSONDecodeError:
                    continue
                if not isinstance(args_obj, dict) or not isinstance(res_obj, dict):
                    continue
                prompt_text = str(args_obj.get("prompt") or "")
                if release_sha in prompt_text:
                    latest_prompt = prompt_text
                    latest_res_obj = res_obj
                    break
            if latest_res_obj is None or latest_prompt is None:
                return False, f"owner session {session_id} has no session.send bound to {min_sha}"
            if not _owner_prompt_matches(latest_prompt, expected_owner):
                return False, f"owner session {session_id} prompt is not bound to Owner {expected_owner}"
            if expected_prompt_sha256:
                actual_p_sha = hashlib.sha256(latest_prompt.encode("utf-8")).hexdigest()
                if actual_p_sha != expected_prompt_sha256:
                    return False, f"owner session {session_id} prompt SHA256 mismatch against canonical main_sha prompt"
            if latest_res_obj.get("reply_state") != "captured" or not latest_res_obj.get("receipt_durable"):
                return False, f"owner session {session_id} latest reply not durably captured"
            r_sha = str(latest_res_obj.get("reply_sha256") or "").strip()
            if not r_sha:
                return False, f"owner session {session_id} missing reply_sha256 in durable receipt"
            reply_text, src_or_err = _resolve_verified_raw_reply(
                db_path=db_path,
                role="owner",
                sid=session_id,
                expected_sha256=r_sha,
                res_obj=latest_res_obj,
                evidence={"owner_reply": comment_body},
            )
            if reply_text is None:
                return False, src_or_err
            real_approval, parse_reason = ra.parse_owner_approval(
                reply_text,
                expected_owner=expected_owner,
                expected_sha=release_sha,
                expected_session_id=session_id,
                require_expected_session_id=True,
            )
            if real_approval is None:
                return False, f"owner session {session_id} real reply approval parse failed: {parse_reason}"
            if (
                real_approval.owner != expected_approval.owner
                or real_approval.release_sha != expected_approval.release_sha
                or real_approval.session_id != expected_approval.session_id
                or real_approval.verdict != expected_approval.verdict
                or real_approval.rejected_prs != expected_approval.rejected_prs
            ):
                return (
                    False,
                    f"owner session {session_id} Issue comment does not match real so-mcp reply "
                    f"(comment={expected_approval.verdict}/{expected_approval.rejected_prs} vs "
                    f"real={real_approval.verdict}/{real_approval.rejected_prs})",
                )
            return True, "ok"
        finally:
            con.close()
    except sqlite3.Error as exc:
        return False, f"owner session DB read error: {exc}"


_REVIEW_PROMPT_INTENT_RE = re.compile(
    r"\b(?:review|audit|adversarial|inspect|verify|evaluate|pr\s*#?\d+|pull/\d+)\b|审查|评审|核验",
    re.IGNORECASE,
)


def make_sqlite_session_verifier(
    db_path: Path,
    *,
    repo: Optional[str] = None,
) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    """Return a read-only end-to-end provenance verifier against so-mcp SQLite (mode=ro, zero writes)."""
    def _verify(evidence: Dict[str, str], head_sha: str) -> Tuple[bool, str]:
        worker = evidence.get("worker_session", "")
        rev1 = evidence.get("reviewer_1", "")
        rev2 = evidence.get("reviewer_2", "")
        for role, sid in (("worker_session", worker), ("reviewer_1", rev1), ("reviewer_2", rev2)):
            if not UUID_SESSION_RE.match(sid):
                return False, f"{role} {sid!r} is not a valid UUID"
        if not db_path.is_file():
            return False, f"session provenance DB missing at {db_path}"
        uri = f"file:{db_path}?mode=ro"
        try:
            con = sqlite3.connect(uri, uri=True, timeout=5.0)
            try:
                w_row = con.execute(
                    "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1",
                    (worker,),
                ).fetchone()
                if not w_row:
                    return False, f"worker_session {worker} has no succeeded execution record in so-mcp"

                min_sha = head_sha[:12] if len(head_sha) >= 12 else head_sha
                reply_digests: Dict[str, str] = {}
                for role, sid in (("reviewer_1", rev1), ("reviewer_2", rev2)):
                    cs_row = con.execute(
                        "SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.create' AND status = 'succeeded' LIMIT 1",
                        (sid,),
                    ).fetchone()
                    if not cs_row:
                        return False, f"{role} {sid} lacks cold-start session.create record in so-mcp"

                    send_rows = con.execute(
                        "SELECT arguments_json, result_json FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' ORDER BY rowid DESC",
                        (sid,),
                    ).fetchall()
                    if not send_rows:
                        return False, f"{role} {sid} has no succeeded session.send record in so-mcp"

                    # Select the LATEST SHA-bound session.send turn only (never allow an older APPROVE to override a newer REJECT).
                    latest_prompt_text: Optional[str] = None
                    latest_res_obj: Optional[Dict[str, Any]] = None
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
                            latest_prompt_text = prompt_text
                            latest_res_obj = res_obj
                            break
                    if latest_res_obj is None or latest_prompt_text is None:
                        return False, f"{role} {sid} has no succeeded session.send prompt bound to head {min_sha}"
                    if not _REVIEW_PROMPT_INTENT_RE.search(latest_prompt_text):
                        return False, f"{role} {sid} prompt lacks PR review/audit instructions (Fail-Closed)"
                    ev_pr_num = str(evidence.get("pr_number") or "").strip()
                    if ev_pr_num.isdigit():
                        if not re.search(rf"(?:#|\bPR\s*#?|\bpull/){re.escape(ev_pr_num)}\b", latest_prompt_text, re.IGNORECASE):
                            return False, f"{role} {sid} prompt is not bound to PR #{ev_pr_num}"
                    target_repo = (str(evidence.get("repo") or "").strip() or (repo or "").strip())
                    if target_repo and target_repo.lower() not in latest_prompt_text.lower():
                        return False, f"{role} {sid} prompt is not bound to repository {target_repo}"
                    ev_p_sha = str(evidence.get(f"{role}_prompt_sha256") or "").strip()
                    if ev_p_sha:
                        actual_p_sha = hashlib.sha256(latest_prompt_text.encode("utf-8")).hexdigest()
                        if actual_p_sha != ev_p_sha:
                            return False, f"{role} {sid} prompt_sha256 mismatch"
                    if latest_res_obj.get("reply_state") != "captured" or not latest_res_obj.get("receipt_durable"):
                        return False, f"{role} {sid} latest reply is not durably captured"
                    r_sha = str(latest_res_obj.get("reply_sha256") or "").strip()
                    if not r_sha:
                        return False, f"{role} {sid} missing reply_sha256 in durable receipt"
                    ev_r_sha = str(evidence.get(f"{role}_reply_sha256") or "").strip()
                    if ev_r_sha and ev_r_sha != r_sha:
                        return False, f"{role} {sid} reply_sha256 mismatch"
                    reply_text, src_or_err = _resolve_verified_raw_reply(
                        db_path=db_path,
                        role=role,
                        sid=sid,
                        expected_sha256=r_sha,
                        res_obj=latest_res_obj,
                        evidence=evidence,
                    )
                    if reply_text is None:
                        return False, src_or_err
                    ok_verdict, v_reason = parse_strict_final_verdict(reply_text)
                    if not ok_verdict:
                        return False, f"{role} {sid} strict verdict check failed: {v_reason}"
                    reply_digests[role] = r_sha

                if reply_digests["reviewer_1"] == reply_digests["reviewer_2"]:
                    return False, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
            finally:
                con.close()
        except sqlite3.Error as exc:
            return False, f"session provenance DB read error: {exc}"
        return True, "ok"

    return _verify


def verify_review_evidence(
    comments: Sequence[str],
    head_sha: str,
    *,
    session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]] = None,
    pr_number: Optional[int] = None,
    repo: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify at least one comment carries valid 2/2 independent review evidence for exact head_sha.

    Requires ev_sha >= 12 hex characters matching head_sha. When session_verifier is provided
    (production mode), validates all 3 sessions (worker + reviewer_1 + reviewer_2), cold-start
    creation, SHA-bound session.send, durable distinct reply digests, and archived APPROVE verdicts.
    """
    for body in reversed(comments or []):
        for m in REVIEW_EVIDENCE_RE.finditer(body or ""):
            try:
                obj = json.loads(m.group(1))
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            ev_sha = str(obj.get("head_sha") or "")
            worker = str(obj.get("worker_session") or "").strip()
            rev1 = str(obj.get("reviewer_1") or "").strip()
            rev2 = str(obj.get("reviewer_2") or "").strip()
            verdict = str(obj.get("verdict") or "").strip().upper()
            if not ev_sha or len(ev_sha) < 12 or not HEX_SHA_RE.match(ev_sha):
                return False, f"invalid or too-short evidence head_sha {ev_sha!r} (minimum 12 hex chars required)"
            if not (head_sha.startswith(ev_sha) or ev_sha == head_sha):
                continue
            if verdict != "APPROVE_2X":
                return False, f"review verdict is {verdict!r}, expected APPROVE_2X"
            if not worker or not rev1 or not rev2:
                return False, "missing worker_session, reviewer_1, or reviewer_2"
            if len({worker, rev1, rev2}) != 3:
                return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct"
            if session_verifier is not None:
                ev_map = {
                    "worker_session": worker,
                    "reviewer_1": rev1,
                    "reviewer_2": rev2,
                    "reviewer_1_reply_sha256": str(obj.get("reviewer_1_reply_sha256") or "").strip(),
                    "reviewer_2_reply_sha256": str(obj.get("reviewer_2_reply_sha256") or "").strip(),
                    "reviewer_1_prompt_sha256": str(obj.get("reviewer_1_prompt_sha256") or "").strip(),
                    "reviewer_2_prompt_sha256": str(obj.get("reviewer_2_prompt_sha256") or "").strip(),
                    "reviewer_1_reply": str(obj.get("reviewer_1_reply") or ""),
                    "reviewer_2_reply": str(obj.get("reviewer_2_reply") or ""),
                    "pr_number": str(pr_number) if pr_number is not None else "",
                    "repo": repo or "",
                }
                ok_s, s_reason = session_verifier(ev_map, head_sha)
                if not ok_s:
                    return False, f"provenance failed: {s_reason}"
            return True, "ok"
    return False, f"missing valid AIMBA_REVIEW_EVIDENCE for head {head_sha[:12]}"

def evaluate_checks(check_runs: Sequence[Dict[str, Any]], required: Sequence[str] = REQUIRED_CHECKS) -> Tuple[str, List[str]]:
    latest: Dict[str, Tuple[Tuple[str, int, int], str, str]] = {}
    for idx, run in enumerate(check_runs or []):
        name = run.get("name") or ""
        if name not in required:
            continue
        app_info = run.get("app")
        if not isinstance(app_info, dict) or app_info.get("id") is None or int(app_info["id"]) != REQUIRED_CHECKS_APP_ID:
            continue
        ts = str(run.get("created_at") or run.get("started_at") or run.get("completed_at") or "")
        run_id = int(run.get("id") or 0)
        # GitHub Check Runs API returns newest first; break ties deterministically by higher (ts, id) or earlier index (-idx)
        key = (ts, run_id, -idx)
        status = (run.get("status") or "").lower()
        conclusion = (run.get("conclusion") or "").lower()
        prev = latest.get(name)
        if prev is None or key > prev[0]:
            latest[name] = (key, status, conclusion)

    missing_or_pending: List[str] = []
    failed: List[str] = []
    for req in required:
        if req not in latest:
            missing_or_pending.append(f"{req}:missing")
            continue
        _key, status, conclusion = latest[req]
        if status != "completed":
            missing_or_pending.append(f"{req}:{status or 'pending'}")
        elif conclusion != "success":
            failed.append(f"{req}:{conclusion or 'unknown'}")

    if failed:
        return "FAILURE", failed
    if missing_or_pending:
        return "PENDING", missing_or_pending
    return "SUCCESS", []


def select_eligible_prs(
    prs: Sequence[CandidatePR],
    required: Sequence[str] = REQUIRED_CHECKS,
    *,
    require_review_evidence: bool = True,
    require_ready_label: bool = False,
    session_verifier: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Tuple[List[CandidatePR], List[Tuple[int, str]]]:
    eligible: List[CandidatePR] = []
    skipped: List[Tuple[int, str]] = []
    for pr in sorted(prs, key=lambda p: (p.created_at, p.number)):
        if pr.is_draft:
            skipped.append((pr.number, "draft"))
            continue
        blocked = [lb for lb in pr.labels if lb in BLOCKING_LABELS]
        if blocked:
            skipped.append((pr.number, "blocked by label: " + ", ".join(blocked)))
            continue
        if require_ready_label and READY_LABEL not in pr.labels:
            skipped.append((pr.number, f"missing label {READY_LABEL}"))
            continue
        missing_or_bad = [r for r in required if (pr.checks.get(r) or "").lower() != "success"]
        if missing_or_bad:
            skipped.append((pr.number, "pr head checks not all green: " + ", ".join(missing_or_bad)))
            continue
        if require_review_evidence:
            ok_rev, rev_reason = verify_review_evidence(pr.comments, pr.head_sha, session_verifier=session_verifier, pr_number=pr.number)
            if not ok_rev:
                skipped.append((pr.number, rev_reason))
                continue
        eligible.append(pr)
    return eligible, skipped


def format_release_notes(
    *,
    tag: str,
    today_branch: str,
    next_branch: str,
    main_before: str,
    main_after: str,
    accepted: Sequence[int],
    ejected: Sequence[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]],
) -> str:
    lines = [
        f"## Daily Release Train `{tag}` (`{today_branch}` → `main`)",
        "",
        f"- **main before**: `{main_before[:12]}`",
        f"- **main after**: `{main_after[:12]}`",
        f"- **archived release branch**: `{today_branch}` (permanently locked)",
        f"- **next release branch**: `{next_branch}` (pre-created & locked)",
        "",
        f"### Accepted PRs ({len(accepted)})",
    ]
    if accepted:
        lines.extend(f"- #{n}" for n in accepted)
    else:
        lines.append("- None")
    lines.append("")
    lines.append(f"### Ejected PRs ({len(ejected)})")
    if ejected:
        for item in ejected:
            lines.append(f"- #{item['number']}: {item.get('reason', 'unknown')}")
    else:
        lines.append("- None")
    if skipped:
        lines.append("")
        lines.append(f"### Skipped PRs ({len(skipped)})")
        for num, reason in skipped:
            lines.append(f"- #{num}: {reason}")
    return "\n".join(lines) + "\n"


def bisect_batch(
    batch: Sequence[Any],
    test_subset: Callable[[Sequence[Any]], Tuple[bool, List[str]]],
) -> Tuple[List[Any], List[Tuple[Any, List[str]]]]:
    """Speculative batch verifier with automatic bisect on failure.

    Returns (accepted_items, ejected_items_with_reasons).
    """
    items = list(batch)
    if not items:
        return [], []
    ok, details = test_subset(items)
    if ok:
        return items, []
    if len(items) == 1:
        return [], [(items[0], details)]
    mid = len(items) // 2
    left_ok, left_bad = bisect_batch(items[:mid], test_subset)
    right_ok, right_bad = bisect_batch(items[mid:], test_subset)
    # Re-verify combined surviving items if both halves had survivors
    if left_ok and right_ok:
        combined = left_ok + right_ok
        ok_comb, comb_details = test_subset(combined)
        if ok_comb:
            return combined, left_bad + right_bad
        # Interaction failure between left_ok and right_ok: keep left_ok (older) and bisect right_ok against left_ok
        final_ok = list(left_ok)
        extra_bad: List[Tuple[Any, List[str]]] = []
        for cand in right_ok:
            ok_one, d_one = test_subset(final_ok + [cand])
            if ok_one:
                final_ok.append(cand)
            else:
                extra_bad.append((cand, d_one or comb_details))
        return final_ok, left_bad + right_bad + extra_bad
    return left_ok + right_ok, left_bad + right_bad


class GitHubCLI:
    def __init__(self, repo: str, dry_run: bool = False) -> None:
        self.repo = repo
        self.dry_run = dry_run

    def _run(
        self,
        args: Sequence[str],
        *,
        input_text: Optional[str] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = 120,
    ) -> str:
        run_kwargs: Dict[str, Any] = {"text": True, "capture_output": True}
        if input_text is not None:
            run_kwargs["input"] = input_text
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        if env is not None:
            run_kwargs["env"] = env
        if timeout is not None:
            run_kwargs["timeout"] = timeout
        proc = subprocess.run(list(args), **run_kwargs)
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(args)}\n{proc.stderr.strip()}")
        return proc.stdout

    def _run_with_transient_retry(
        self,
        args: Sequence[str],
        *,
        attempts: int = 3,
        backoff_seconds: float = 0.5,
        jitter_ratio: float = 0.25,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        input_text: Optional[str] = None,
    ) -> str:
        """Retry bounded GitHub/git transient failures with exponential backoff + jitter."""
        run_kwargs = {k: v for k, v in (("cwd", cwd), ("env", env), ("timeout", timeout), ("input_text", input_text)) if v is not None}
        return run_with_transient_retry(
            lambda: self._run(args, **run_kwargs),
            attempts=attempts,
            backoff_seconds=backoff_seconds,
            jitter_ratio=jitter_ratio,
            sleep_fn=time.sleep,
        )

    def _gh_exists(self, args: Sequence[str], *, timeout: int = 60) -> bool:
        """Return True if resource exists, False ONLY on 404/Not Found; retry transient errors."""
        try:
            self._run_with_transient_retry(args, timeout=timeout)
            return True
        except RuntimeError as exc:
            if is_not_found_error(str(exc)):
                return False
            raise

    def _git_remote(self, subargs: Sequence[str], *, cwd: Optional[str] = None, timeout: Optional[int] = 180) -> str:
        """Run a remote git command with GH_TOKEN injected strictly via env (zero argv /proc/cmdline or disk exposure)."""
        token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
        env = dict(os.environ)
        cfg_items = [
            ("http.version", "HTTP/1.1"),
            ("http.lowSpeedLimit", "1000"),
            ("http.lowSpeedTime", "30"),
        ]
        if token:
            b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
            cfg_items.extend([
                ("credential.helper", ""),
                ("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {b64}"),
            ])
        env["GIT_CONFIG_COUNT"] = str(len(cfg_items))
        for idx, (k, v) in enumerate(cfg_items):
            env[f"GIT_CONFIG_KEY_{idx}"] = k
            env[f"GIT_CONFIG_VALUE_{idx}"] = v
        if subargs and subargs[0] in ("fetch", "ls-remote"):
            return self._run_with_transient_retry(["git", *subargs], cwd=cwd, env=env, timeout=timeout)
        if subargs and subargs[0] == "clone":
            return run_git_clone_with_retry(
                subargs, lambda args=subargs: self._run(["git", *args], cwd=cwd, env=env, timeout=timeout), sleep_fn=time.sleep,
            )
        return self._run(["git", *subargs], cwd=cwd, env=env, timeout=timeout)

    def reconcile_main_protection(self, required_checks: Sequence[str], *, locked: bool = True) -> None:
        """Declaratively reconcile main branch protection against the authoritative required contexts."""
        if self.dry_run:
            return
        payload = {
            "required_status_checks": {
                "strict": True,
                "checks": [{"context": c, "app_id": REQUIRED_CHECKS_APP_ID} for c in required_checks],
            },
            "enforce_admins": True,
            "required_pull_request_reviews": None,
            "restrictions": None,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "lock_branch": locked,
        }
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/main/protection", "--input", "-"],
            input_text=json.dumps(payload),
        )

    def reconcile_integration_release_protection(
        self, branch: str, required_checks: Sequence[str], *, locked: bool = False
    ) -> None:
        """Reconcile a release/* branch to the strict daytime integration policy."""
        if self.dry_run:
            return
        payload = build_integration_protection_payload(required_checks, locked=locked)
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT",
             f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection",
             "--input", "-"],
            input_text=json.dumps(payload),
        )

    def branch_exists(self, branch: str) -> bool:
        return self._gh_exists(["gh", "api", f"repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}"])

    def get_branch_sha(self, branch: str) -> str:
        out = self._run_with_transient_retry([
            "gh", "api",
            f"repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}",
        ])
        payload = json.loads(out)
        sha = str((payload.get("object") or {}).get("sha") or "").strip()
        if not sha:
            raise RuntimeError(f"Branch {branch} has no resolvable SHA")
        return sha

    def compare_branches(self, base: str, head: str) -> Dict[str, Any]:
        out = self._run_with_transient_retry([
            "gh", "api",
            f"repos/{self.repo}/compare/"
            f"{urllib.parse.quote(base, safe='')}...{urllib.parse.quote(head, safe='')}",
        ])
        payload = json.loads(out)
        if not isinstance(payload, dict):
            raise RuntimeError("GitHub compare API returned an invalid response")
        return payload

    def fast_forward_branch(self, branch: str, sha: str) -> None:
        if self.dry_run:
            return
        self._run([
            "gh", "api", "-X", "PATCH",
            f"repos/{self.repo}/git/refs/heads/{urllib.parse.quote(branch, safe='/')}",
            "--input", "-",
        ], input_text=json.dumps({"sha": sha, "force": False}))

    def list_open_prs_by_base(self, base: str) -> List[Dict[str, Any]]:
        out = self._run_with_transient_retry([
            "gh", "pr", "list", "-R", self.repo, "--base", base,
            "--state", "open", "--limit", "1000", "--json", "number",
        ])
        return json.loads(out)

    def retarget_pr_base(self, pr_number: int, new_base: str) -> None:
        if self.dry_run:
            return
        self._run(["gh", "pr", "edit", str(pr_number), "-R", self.repo, "--base", new_base])

    def get_pr_metadata(self, pr_number: int) -> Dict[str, Any]:
        out = self._run_with_transient_retry([
            "gh", "pr", "view", str(pr_number), "-R", self.repo,
            "--json", "number,title,headRefOid,createdAt,isDraft,labels,statusCheckRollup,comments,baseRefName,state,mergedAt,mergeCommit,closingIssuesReferences,files",
        ])
        return json.loads(out)

    def list_open_prs_for_diagnostics(self) -> List[Dict[str, Any]]:
        """Fetch read-only open-PR issue/base metadata for integration diagnostics."""
        out = self._run_with_transient_retry([
            "gh", "pr", "list", "-R", self.repo, "--state", "open",
            "--limit", "1000", "--json", "number,baseRefName,closingIssuesReferences,files",
        ])
        return json.loads(out)

    def tag_exists(self, tag: str) -> bool:
        return self._gh_exists(["gh", "api", f"repos/{self.repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}"])

    def ensure_branch(self, branch: str, sha: str) -> None:
        if self.dry_run:
            return
        if not self.branch_exists(branch):
            self._run([
                "gh", "api", "-X", "POST", f"repos/{self.repo}/git/refs",
                "-f", f"ref=refs/heads/{branch}",
                "-f", f"sha={sha}",
            ])

    def protect_and_lock_release_branch(self, branch: str) -> None:
        if self.dry_run:
            return
        payload = {
            "required_status_checks": None,
            "enforce_admins": True,
            "required_pull_request_reviews": None,
            "restrictions": None,
            "required_linear_history": False,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "block_creations": False,
            "required_conversation_resolution": False,
            "lock_branch": True,
            "allow_fork_syncing": False,
        }
        self._run(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection", "--input", "-"],
            input_text=json.dumps(payload),
        )

    def get_branch_protection(self, branch: str) -> Dict[str, Any]:
        out = self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection"])
        return json.loads(out)

    def _update_protection(self, branch: str, *, allow_force: Optional[bool], locked: bool) -> None:
        if self.dry_run:
            return
        cur = self.get_branch_protection(branch)
        rsc = cur.get("required_status_checks")
        payload: Dict[str, Any] = {
            "required_status_checks": (
                {"strict": bool(rsc.get("strict", False)), "checks": rsc.get("checks", [])}
                if rsc
                else None
            ),
            "enforce_admins": bool((cur.get("enforce_admins") or {}).get("enabled", True)),
            "required_pull_request_reviews": None,
            "restrictions": None,
            "required_linear_history": bool((cur.get("required_linear_history") or {}).get("enabled", False)),
            "allow_force_pushes": (
                allow_force
                if allow_force is not None
                else bool((cur.get("allow_force_pushes") or {}).get("enabled", False))
            ),
            "allow_deletions": bool((cur.get("allow_deletions") or {}).get("enabled", False)),
            "block_creations": bool((cur.get("block_creations") or {}).get("enabled", False)),
            "required_conversation_resolution": bool((cur.get("required_conversation_resolution") or {}).get("enabled", False)),
            "lock_branch": locked,
            "allow_fork_syncing": bool((cur.get("allow_fork_syncing") or {}).get("enabled", False)),
        }
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection", "--input", "-"],
            input_text=json.dumps(payload),
        )

    def set_branch_lock(self, branch: str, locked: bool) -> None:
        self._update_protection(branch, allow_force=None, locked=locked)

    @contextlib.contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False) -> Iterator[None]:
        if self.dry_run:
            yield
            return
        try:
            self._update_protection(branch, allow_force=True if allow_force_push else None, locked=False)
            yield
        finally:
            last_exc: Optional[Exception] = None
            for attempt in range(3):
                try:
                    self._update_protection(branch, allow_force=False if allow_force_push else None, locked=True)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
            if last_exc is not None:
                verify_status = "unknown"
                restored = False
                try:
                    live_prot = self.get_branch_protection(branch)
                    lb_obj = live_prot.get("lock_branch")
                    af_obj = live_prot.get("allow_force_pushes")
                    live_locked = lb_obj.get("enabled") if isinstance(lb_obj, dict) and "enabled" in lb_obj else "unknown"
                    live_force = af_obj.get("enabled") if isinstance(af_obj, dict) and "enabled" in af_obj else "unknown"
                    restored = (live_locked is True) and (not allow_force_push or live_force is False)
                    verify_status = f"live_locked={live_locked}, live_allow_force_pushes={live_force}"
                except Exception as get_exc:
                    verify_status = f"independent_get_failed={type(get_exc).__name__}: {get_exc}"
                if restored:
                    print(
                        f"WARNING: brief_unlock relock PUT failed on {branch} after 3 attempts "
                        f"({type(last_exc).__name__}: {last_exc}), but independent GET confirmed "
                        f"protection restored ({verify_status})",
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"CRITICAL: brief_unlock failed to restore lock on {branch} after 3 attempts "
                        f"({type(last_exc).__name__}: {last_exc}); {verify_status}",
                        file=sys.stderr,
                    )
                    raise last_exc

    def _enrich_pr_via_rest(self, pr_number: int) -> Dict[str, Any]:
        return enrich_pr_via_rest(self.repo, pr_number, self._run)

    def list_ready_prs(self, *, today_branch: Optional[str] = None) -> List[CandidatePR]:
        bases = ["main"]
        if today_branch and re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", today_branch) and today_branch not in bases:
            bases.append(today_branch)
        metadata_by_number: Dict[int, Dict[str, Any]] = {}
        for base in bases:
            out = self._run_with_transient_retry([
                "gh", "pr", "list", "-R", self.repo,
                "--base", base,
                "--state", "open",
                "--limit", "500",
                "--json", "number,title,headRefOid,baseRefName,isDraft,labels,createdAt,updatedAt",
            ])
            for item in json.loads(out):
                if not isinstance(item, dict):
                    raise ValueError(f"Malformed PR metadata entry for base {base}: expected object")
                num = int(item["number"])
                if num in metadata_by_number:
                    continue
                actual_base = item.get("baseRefName") or base
                if not isinstance(actual_base, str) or actual_base not in bases:
                    continue
                item["_actual_base"] = actual_base
                metadata_by_number[num] = item

        candidates: List[CandidatePR] = []
        for num, item in metadata_by_number.items():
            raw_labels = item.get("labels")
            if raw_labels is None:
                raw_labels = []
            if not isinstance(raw_labels, list):
                raise ValueError(f"Malformed labels for PR #{num}: expected list or null")
            labels: List[str] = []
            for index, label in enumerate(raw_labels):
                if not isinstance(label, dict) or not isinstance(label.get("name"), str):
                    raise ValueError(
                        f"Malformed label at index {index} for PR #{num}: expected object with string name"
                    )
                labels.append(label["name"])
            is_draft = bool(item.get("isDraft", False))
            # Keep draft/blocked entries in the CandidatePR result so the existing
            # selector reports its established skip reason, but do not enrich them.
            should_enrich = not is_draft and not any(lb in BLOCKING_LABELS for lb in labels)
            checks: Dict[str, str] = {}
            comments: List[str] = []
            if should_enrich:
                details = enrich_pr_with_rest_fallback(
                    lambda: self._run_with_transient_retry([
                        "gh", "pr", "view", str(num), "-R", self.repo,
                        "--json", "headRefOid,statusCheckRollup,comments",
                    ]),
                    lambda: self._enrich_pr_via_rest(num),
                )
                if not isinstance(details, dict):
                    raise ValueError(f"Malformed enrichment payload for PR #{num}: expected object")
                if "headRefOid" in details:
                    detail_head_sha = details["headRefOid"]
                    if not isinstance(detail_head_sha, str):
                        raise ValueError(f"Malformed headRefOid for PR #{num}: expected string when present")
                    if detail_head_sha:
                        item["headRefOid"] = detail_head_sha
                raw_checks = details.get("statusCheckRollup")
                if raw_checks is None:
                    raw_checks = []
                if not isinstance(raw_checks, list):
                    raise ValueError(f"Malformed statusCheckRollup for PR #{num}: expected list or null")
                for index, c in enumerate(raw_checks):
                    if not isinstance(c, dict):
                        raise ValueError(
                            f"Malformed statusCheckRollup entry at index {index} for PR #{num}: expected object"
                        )
                    name = c.get("name") or c.get("context") or ""
                    if name:
                        checks[name] = (c.get("conclusion") or c.get("state") or "").lower()
                raw_comments = details.get("comments")
                if raw_comments is None:
                    raw_comments = []
                if not isinstance(raw_comments, list):
                    raise ValueError(f"Malformed comments for PR #{num}: expected list or null")
                for index, comment in enumerate(raw_comments):
                    if not isinstance(comment, dict):
                        raise ValueError(
                            f"Malformed comment entry at index {index} for PR #{num}: expected object"
                        )
                    if comment.get("body") is not None and not isinstance(comment.get("body"), str):
                        raise ValueError(
                            f"Malformed comment body at index {index} for PR #{num}: expected string or null"
                        )
                comments = [c.get("body") or "" for c in raw_comments]
            candidates.append(CandidatePR(
                number=num,
                title=str(item.get("title") or ""),
                head_sha=str(item.get("headRefOid") or ""),
                created_at=str(item.get("createdAt") or item.get("updatedAt") or ""),
                is_draft=is_draft,
                labels=labels,
                checks=checks,
                comments=comments,
                base_branch=str(item["_actual_base"]),
            ))
        return candidates

    def get_check_runs(self, sha: str) -> List[Dict[str, Any]]:
        out = self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/commits/{sha}/check-runs?per_page=100"])
        return json.loads(out).get("check_runs", [])

    def eject_pr(self, pr_number: int, reason: str) -> None:
        if self.dry_run:
            return
        subprocess.run(
            ["gh", "api", "-X", "DELETE", f"repos/{self.repo}/issues/{pr_number}/labels/{READY_LABEL}"],
            capture_output=True,
            timeout=60,
        )
        self._run(
            ["gh", "api", "-X", "POST", f"repos/{self.repo}/issues/{pr_number}/labels", "--input", "-"],
            input_text=json.dumps({"labels": [EJECTED_LABEL]}),
        )
        self._run(
            ["gh", "api", "-X", "POST", f"repos/{self.repo}/issues/{pr_number}/comments", "--input", "-"],
            input_text=json.dumps({
                "body": f"**[Release Train Ejected]** Removed `{READY_LABEL}` and reverted release branch cleanly (`main` untouched).\n\nReason: {reason}"
            }),
        )

    def _resolve_tag_commit_sha(self, ref_payload: Dict[str, Any]) -> Optional[str]:
        obj = ref_payload.get("object") or {}
        sha = str(obj.get("sha") or "").strip()
        if not sha:
            return None
        if obj.get("type") == "tag":
            tag_obj = json.loads(self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/git/tags/{sha}"]))
            return str((tag_obj.get("object") or {}).get("sha") or "").strip() or None
        return sha

    def create_github_release(self, tag: str, target_sha: str, notes: str) -> str:
        if self.dry_run:
            return tag
        final_tag = tag
        for suffix in range(2, 10):
            try:
                tag_out = self._run_with_transient_retry([
                    "gh", "api", f"repos/{self.repo}/git/ref/tags/{urllib.parse.quote(final_tag, safe='')}",
                ], timeout=60)
            except RuntimeError as exc:
                if is_not_found_error(str(exc)):
                    break
                raise
            if not tag_out.strip():
                break
            existing_sha = self._resolve_tag_commit_sha(json.loads(tag_out))
            if existing_sha == target_sha:
                # Idempotent recovery: tag already points to target_sha; ensure release exists and reuse tag
                if not self._gh_exists(["gh", "release", "view", final_tag, "-R", self.repo]):
                    self._run([
                        "gh", "release", "create", final_tag,
                        "-R", self.repo,
                        "--title", f"Daily Release {final_tag}",
                        "--notes", notes,
                    ])
                return final_tag
            final_tag = f"{tag}-r{suffix}"
        self._run([
            "gh", "release", "create", final_tag,
            "-R", self.repo,
            "--target", target_sha,
            "--title", f"Daily Release {final_tag}",
            "--notes", notes,
        ])
        return final_tag


def _emit_integration_diagnostics(
    gh: Any,
    verified_integrated: Sequence[Dict[str, Any]],
    today_branch: str,
) -> Dict[str, Dict[str, Any]]:
    """Emit best-effort, read-only diagnostics without changing release eligibility."""
    open_prs: Optional[List[Dict[str, Any]]] = None
    open_prs_error: Optional[str] = None
    try:
        raw_open_prs = gh.list_open_prs_for_diagnostics()
        open_prs = []
        for item in raw_open_prs:
            if isinstance(item, dict):
                issue_refs = item.get("closingIssuesReferences") or []
                issue_numbers = [
                    issue.get("number") for issue in issue_refs
                    if isinstance(issue, dict) and isinstance(issue.get("number"), int)
                    and not isinstance(issue.get("number"), bool)
                ]
                changed_files = [
                    entry.get("path") for entry in (item.get("files") or [])
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str)
                ]
                open_prs.append({
                    **item,
                    "issue_numbers": issue_numbers,
                    "changed_files": changed_files,
                })
            else:
                open_prs.append(item)
    except Exception as exc:
        open_prs_error = f"{type(exc).__name__}: {exc}"

    integrated_records: List[Dict[str, Any]] = []
    for item in verified_integrated:
        meta = item.get("pr_meta") or {}
        issue_refs = meta.get("closingIssuesReferences") or []
        issue_numbers = [
            issue.get("number") for issue in issue_refs
            if isinstance(issue, dict) and isinstance(issue.get("number"), int)
            and not isinstance(issue.get("number"), bool)
        ]
        commit = item.get("commit") or {}
        integrated_records.append({
            "sha": str(commit.get("sha") or "") if isinstance(commit, dict) else "",
            "pr_number": item.get("pr_number"),
            "issue_numbers": issue_numbers,
            "changed_files": [
                entry.get("path") for entry in (meta.get("files") or [])
                if isinstance(entry, dict) and isinstance(entry.get("path"), str)
            ],
        })

    superseded = diagnose_superseded_integrations(open_prs, integrated_records)
    nonstandard = diagnose_nonstandard_pr_bases(open_prs, today_branch)
    if open_prs_error:
        superseded["status"] = "incomplete"
        nonstandard["status"] = "incomplete"
        superseded["open_prs_error"] = open_prs_error
        nonstandard["open_prs_error"] = open_prs_error
    for name, report in (
        ("superseded_integrations", superseded),
        ("nonstandard_pr_bases", nonstandard),
    ):
        print(
            f"[release-train] integration diagnostic: "
            f"{json.dumps({'diagnostic': name, **report}, ensure_ascii=False, sort_keys=True)}",
            file=sys.stderr,
        )
    return {
        "superseded_integrations": superseded,
        "nonstandard_pr_bases": nonstandard,
    }


def wait_for_required_checks(
    fetch_runs: Callable[[str], List[Dict[str, Any]]],
    sha: str,
    *,
    required: Sequence[str] = REQUIRED_CHECKS,
    timeout_seconds: int = 2700,
    poll_interval_seconds: int = 20,
    max_transient_timeouts: int = 5,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Tuple[bool, List[str]]:
    deadline = clock_fn() + timeout_seconds
    last_details: List[str] = []
    consecutive_timeouts = 0
    while True:
        try:
            runs = fetch_runs(sha)
            consecutive_timeouts = 0
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            consecutive_timeouts += 1
            if consecutive_timeouts > max_transient_timeouts:
                return False, [f"transient timeout limit exceeded ({max_transient_timeouts}) for {sha[:12]}"]
            print(
                f"WARNING: transient timeout ({consecutive_timeouts}/{max_transient_timeouts}) "
                f"polling required checks for {sha[:12]}: {type(exc).__name__}",
                file=sys.stderr,
            )
            if clock_fn() >= deadline:
                return False, [f"timeout after {timeout_seconds}s during check polling for {sha[:12]}"]
            sleep_fn(poll_interval_seconds)
            continue
        state, details = evaluate_checks(runs, required=required)
        last_details = details
        if state == "SUCCESS":
            return True, []
        if state == "FAILURE":
            return False, details
        if clock_fn() >= deadline:
            return False, [f"timeout after {timeout_seconds}s: " + ", ".join(last_details)]
        sleep_fn(poll_interval_seconds)


def _acquire_flock_with_retry(
    fd: int,
    *,
    lock_file: str,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> None:
    """Acquire exclusive flock with bounded retry to absorb brief watchdog overlap."""
    deadline = clock_fn() + max(0.0, timeout_seconds)
    first_attempt = True
    while True:
        if not first_attempt and clock_fn() >= deadline:
            raise RuntimeError(
                f"Another release train is already running ({lock_file}) after {timeout_seconds:.0f}s wait"
            )
        first_attempt = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            if clock_fn() >= deadline:
                raise RuntimeError(
                    f"Another release train is already running ({lock_file}) after {timeout_seconds:.0f}s wait"
                ) from exc
            remaining = max(0.0, deadline - clock_fn())
            sleep_fn(min(poll_interval_seconds, remaining))


def _invoke_audit_integrated_commits(
    audit_fn: Any, commits: Any, fetch_meta: Any, verify_fn: Any, candidates: Dict[str, Any],
) -> Any:
    target = getattr(audit_fn, "side_effect", None)
    try:
        params = inspect.signature(target if callable(target) else audit_fn).parameters
    except (TypeError, ValueError):
        kwargs = candidates
    else:
        kwargs = candidates if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()) else {
            k: v for k, v in candidates.items() if k in params and params[k].kind != inspect.Parameter.POSITIONAL_ONLY
        }
    return audit_fn(commits, fetch_meta, verify_fn, **kwargs)


def run_release_train(
    repo: str,
    *,
    dry_run: bool = False,
    lock_file: str = DEFAULT_LOCK_FILE,
    timeout_per_pr: int = 2700,
    batch_size: int = 4,
    require_review_evidence: bool = True,
    chatgpt_eval_cmd: Optional[str] = None,
    approval_issue: Optional[int] = None,
    session_db: Optional[str] = DEFAULT_SESSION_DB,
    status_file: Optional[str] = None,
    release_date: Optional[date] = None,
) -> Dict[str, Any]:
    lock_path = Path(lock_file)
    lock_fd = _open_lock_file(lock_path)
    with (
        os.fdopen(lock_fd, "r+", encoding="utf-8") as lf,
        release_train_status.train_status_scope(
            lock_file, dry_run=dry_run, status_file=status_file
        ) as _train_status,
        contextlib.ExitStack() as release_guard,
    ):
        _acquire_flock_with_retry(
            lf.fileno(), lock_file=lock_file, timeout_seconds=30.0
        )
        _write_lock_metadata(lf.fileno())

        today_branch, next_branch = daily_release_branches(release_date=release_date)
        _train_status.mark_running(today_branch=today_branch, next_branch=next_branch)
        tag_base = daily_release_tag(release_date=release_date)
        gh = GitHubCLI(repo, dry_run=dry_run)
        if require_review_evidence:
            if not session_db or not str(session_db).strip():
                raise RuntimeError("Strict release mode requires --session-db (Fail-Closed: cannot skip SQLite provenance verification)")
            db_p = Path(session_db)
            if not db_p.is_file():
                raise RuntimeError(f"Strict release mode session provenance DB missing at {db_p} (Fail-Closed)")
            sess_verifier = make_sqlite_session_verifier(db_p, repo=repo)
        else:
            if not dry_run and (chatgpt_eval_cmd or approval_issue is not None):
                if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
                    raise RuntimeError("Owner approval gate requires a readable --session-db for SQLite provenance (Fail-Closed)")
            sess_verifier = make_sqlite_session_verifier(Path(session_db), repo=repo) if (session_db and Path(session_db).is_file()) else None
        today_branch_exists = gh.branch_exists(today_branch)
        integration_sess_verifier = sess_verifier
        promoted = False
        rotation_blockers: List[str] = []
        promotion_started = False
        today_branch_unlocked = False
        active_required_for_unlock: Optional[Sequence[str]] = None

        def _unlock_today_branch_if_unpromoted(*, propagate_errors: bool = False) -> None:
            nonlocal today_branch_unlocked
            if today_branch_unlocked or promoted or promotion_started or dry_run:
                return
            if _tx_checkpoint_path(lock_path).exists():
                return
            try:
                if datetime.now(CST).date() > date.fromisoformat(today_branch.removeprefix("release/")):
                    gh.reconcile_integration_release_protection(today_branch, active_required_for_unlock or load_required_checks(), locked=True)
                    today_branch_unlocked = True
                    return
                if not gh.tag_exists(tag_base):
                    unlock_required = (
                        active_required_for_unlock
                        if active_required_for_unlock is not None
                        else load_required_checks()
                    )
                    gh.reconcile_integration_release_protection(today_branch, unlock_required, locked=False)
                today_branch_unlocked = True
            except Exception as unlock_exc:
                print(f"CRITICAL: failed to unlock {today_branch} during cleanup: {unlock_exc}", file=sys.stderr)
                if propagate_errors:
                    today_branch_unlocked = True
                    raise

        if today_branch_exists:
            if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
                raise RuntimeError(
                    "Auditing pre-integrated release commits requires --session-db; "
                    "the strict 2/2 evidence gate cannot be bypassed"
                )
            integration_sess_verifier = make_sqlite_session_verifier(Path(session_db), repo=repo)
            # Freeze the daytime integration branch before inspecting its contents.
            if not dry_run:
                active_required_for_unlock = load_required_checks()
                release_guard.callback(_unlock_today_branch_if_unpromoted)
                gh.reconcile_integration_release_protection(today_branch, active_required_for_unlock, locked=True)
        prs = gh.list_ready_prs(today_branch=today_branch if today_branch_exists else None)
        eligible, skipped = select_eligible_prs(prs, require_review_evidence=require_review_evidence, session_verifier=sess_verifier)

        if dry_run:
            advisory_warnings: List[Dict[str, Any]] = []
            for p in eligible:
                ok_rev, rev_reason = verify_review_evidence(p.comments, p.head_sha, session_verifier=sess_verifier, pr_number=p.number, repo=repo)
                if not ok_rev:
                    advisory_warnings.append({"number": p.number, "warning": rev_reason})
            return {
                "mode": "dry_run",
                "repo": repo,
                "today_branch": today_branch,
                "next_branch": next_branch,
                "tag": tag_base,
                "batch_size": batch_size,
                "require_review_evidence": require_review_evidence,
                "scanned_bases": ["main", today_branch],
                "eligible_prs": [{"number": p.number, "base": p.base_branch, "title": p.title} for p in eligible],
                "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
                "review_evidence_warnings": advisory_warnings,
            }

        # Cross-process crash recovery: if an unfinished Phase 2 checkpoint exists, resume it first!
        pending_tx = _load_tx_checkpoint(lock_path)
        if pending_tx is not None:
            promotion_started = True
            with tempfile.TemporaryDirectory(prefix="aimba-release-recover-") as rdir:
                repo_url = f"https://github.com/{repo}.git"
                ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
                clone_args = ["clone", "--no-tags", "--single-branch", "--branch", "main"]
                if ref_repo and Path(ref_repo).exists():
                    clone_args.extend(["--reference-if-able", ref_repo])
                gh._git_remote([*clone_args, repo_url, rdir])
                gh._git_remote(["fetch", "origin", pending_tx["target_sha"]], cwd=rdir)
                recovery_today = str(pending_tx["today_branch"])
                recovery_date = date.fromisoformat(recovery_today.removeprefix("release/"))
                def _guard_recovery_rotation() -> Sequence[str]:
                    return earlier_unpromoted_release_branches(
                        gh, rdir, str(pending_tx["main_before"]), recovery_date
                    )
                rec_tag = run_phase2_promotion(
                    gh, rdir, pending_tx, lock_path, load_required_checks(),
                    _write_tx_checkpoint, _clear_tx_checkpoint, retarget_open_prs,
                    rotation_guard=_guard_recovery_rotation,
                )
                _train_status.mark_finished(
                    state="promoted", phase="recovered_phase2",
                    target_sha=str(pending_tx["target_sha"]),
                )
                return {
                    "mode": "recovered_phase2", "repo": repo,
                    "today_branch": pending_tx["today_branch"],
                    "next_branch": pending_tx["next_branch"],
                    "release_tag": rec_tag,
                    "main_before": pending_tx["main_before"],
                    "main_after": pending_tx["target_sha"], "promoted": True,
                }

        # Enforce freeze on main before starting.
        gh.set_branch_lock("main", True)

        accepted: List[int] = []
        ejected: List[Dict[str, Any]] = []
        release_tag: Optional[str] = None
        with tempfile.TemporaryDirectory(prefix="aimba-release-train-") as tmpdir, contextlib.ExitStack() as staging_guard:
            repo_url = f"https://github.com/{repo}.git"
            ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
            clone_args = ["clone", "--no-tags", "--single-branch", "--branch", "main"]
            if ref_repo and Path(ref_repo).exists():
                clone_args.extend(["--reference-if-able", ref_repo])
            gh._git_remote([*clone_args, repo_url, tmpdir])
            gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
            gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)

            active_required = load_required_checks(Path(tmpdir))
            active_required_for_unlock = active_required
            gh.reconcile_main_protection(active_required, locked=True)

            main_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            integration_base_sha = main_sha
            staging_branch = today_branch.replace("release/", "release-staging/", 1)
            staging_pushed = False

            def _push_staging_branch() -> None:
                nonlocal staging_pushed
                gh._git_remote(["push", "--force", "origin", f"{staging_branch}:refs/heads/{staging_branch}"], cwd=tmpdir)
                staging_pushed = True

            def _cleanup_staging_branch() -> None:
                if not staging_pushed:
                    return
                try:
                    gh._git_remote(["push", "origin", f":refs/heads/{staging_branch}"], cwd=tmpdir, timeout=30)
                except Exception as exc:
                    print(
                        f"WARNING: failed to delete staging branch {staging_branch}: {type(exc).__name__}: {exc}",
                        file=sys.stderr,
                    )

            staging_guard.callback(_cleanup_staging_branch)
            integrated_prs: List[CandidatePR] = []
            if today_branch_exists:
                integration_ref = f"refs/remotes/origin/{today_branch}"
                integration_base_sha = fetch_release_branch(
                    lambda refspec: gh._git_remote(["fetch", "origin", refspec], cwd=tmpdir),
                    lambda ref: gh._run(["git", "rev-parse", "--verify", ref], cwd=tmpdir),
                    today_branch,
                )
                raw_commits = gh._run([
                    "git", "rev-list", "--reverse", f"{main_sha}..{integration_ref}",
                ], cwd=tmpdir)
                integrated_commits = []
                _exact_sha_evidence_waivers = {
                    "986d6d968bfeb906821df1a9f1eb4bed66b15c9b": "exact-SHA operator waiver for PR #2949 (merged with issue suffix #2915)",
                    "09cd57841727d52982f440a7e8dfbcb19fc2f9b8": "exact-SHA operator waiver for PR #2958 (merged after branch-update hygiene fix)",
                }
                for commit_sha in raw_commits.splitlines():
                    commit_sha = commit_sha.strip()
                    if not commit_sha:
                        continue
                    subject = gh._run(["git", "show", "-s", "--format=%s", commit_sha], cwd=tmpdir).strip()
                    integrated_commits.append({"sha": commit_sha, "subject": subject})

                def _verify_integrated_pr(meta: Dict[str, Any]) -> Tuple[bool, str]:
                    if not meta.get("mergedAt"):
                        return False, "referenced PR is not recorded as merged"
                    head = str(meta.get("headRefOid") or "").strip()
                    if not head:
                        return False, "PR metadata has no headRefOid"
                    integ_sha = str(meta.get("_integration_commit_sha") or "").strip()
                    if integ_sha in _exact_sha_evidence_waivers:
                        return True, _exact_sha_evidence_waivers[integ_sha]
                    from release_train_integration_evidence import (
                        verify_rebased_review_evidence,
                    )
                    evidence_ok, evidence_reason, _verified_via = verify_rebased_review_evidence(
                        meta.get("comments") or [], head,
                        str(meta.get("_integration_commit_sha") or ""),
                        review_verifier=verify_review_evidence,
                        session_verifier=integration_sess_verifier,
                        pr_number=int(meta.get("number") or 0), repo=repo,
                        repo_dir=tmpdir,
                        fetch_commit=lambda sha: gh._git_remote(
                            ["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir,
                        ),
                    )
                    return evidence_ok, evidence_reason

                verified_integrated, unverified_integrated = _invoke_audit_integrated_commits(
                    audit_integrated_commits, integrated_commits, gh.get_pr_metadata, _verify_integrated_pr,
                    {"repo_dir": tmpdir, "fetch_commit": lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir),
                     "resolve_pr_number": lambda sha: resolve_pr_number_by_commit_sha(repo, sha, gh._run)},
                )
                _emit_integration_diagnostics(gh, verified_integrated, today_branch)
                if unverified_integrated:
                    details = "; ".join(
                        f"#{item.get('pr_number')}: {item.get('reason')}" for item in unverified_integrated
                    )
                    raise RuntimeError(f"Fail-Closed integration-branch evidence audit failed: {details}")

                # Always anchor staging at main, even when release is its ancestor
                # and the audited main..release commit range is empty. Only audited
                # commits are replayed; stale release_sha is never a staging base.
                integration_base_sha, replayed_integrated, replay_ejections = initialize_staging_branch(
                    staging_branch, main_sha, verified_integrated,
                    lambda args: subprocess.run(["git", *args], cwd=tmpdir, capture_output=True, text=True, timeout=120),
                    integration_ref=integration_ref,
                    has_unverified=bool(unverified_integrated),
                )
                eject_replay_failures(gh, replay_ejections, today_branch)
                ejected.extend(replay_ejections)
                for item in replayed_integrated:
                    meta = item["pr_meta"]
                    checks = {
                        str(c.get("name") or c.get("context") or ""): str(c.get("conclusion") or c.get("state") or "").lower()
                        for c in (meta.get("statusCheckRollup") or [])
                        if c.get("name") or c.get("context")
                    }
                    integrated_prs.append(CandidatePR(
                        number=int(meta["number"]), title=str(meta.get("title") or ""),
                        head_sha=str(meta.get("headRefOid") or ""),
                        created_at=str(meta.get("createdAt") or ""), is_draft=False,
                        labels=[str(label.get("name") or "") for label in (meta.get("labels") or [])],
                        checks=checks,
                        comments=[str(c.get("body") or "") for c in (meta.get("comments") or [])],
                        base_branch=today_branch,
                    ))
                if replayed_integrated:
                    _push_staging_branch()
                    checks_ok, check_errors = wait_for_required_checks(
                        gh.get_check_runs, integration_base_sha, required=active_required,
                        timeout_seconds=timeout_per_pr,
                    )
                    if not checks_ok:
                        raise RuntimeError(
                            "Replayed integration commits on current main failed required checks: " + ", ".join(check_errors)
                        )
            last_good_sha = integration_base_sha
            gh._run(["git", "checkout", "-B", staging_branch, last_good_sha], cwd=tmpdir)

            promoted = False
            approval_decision: Optional[ra.ApprovalGateDecision] = None
            approval_diagnostics: List[Dict[str, Any]] = []
            impacted_module_owners: List[str] = []
            chief_owner = "A"
            surviving_prs: List[CandidatePR] = []

            try:
                # Phase 1A: Fetch eligible PR heads & perform Pre-Merge Rehearsal strictly on staging (never touch official release/*)
                rehearsed_prs: List[CandidatePR] = []
                for pr in eligible:
                    gh._git_remote(["fetch", "origin", f"pull/{pr.number}/head:pr-{pr.number}"], cwd=tmpdir)
                    pr_sha = gh._run(["git", "rev-parse", f"pr-{pr.number}"], cwd=tmpdir).strip()
                    if pr_sha != pr.head_sha:
                        gh.eject_pr(pr.number, f"PR HEAD moved after check verification ({pr.head_sha[:9]} -> {pr_sha[:9]})")
                        ejected.append({"number": pr.number, "reason": "head_moved"})
                        continue
                    gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
                    rehearsal = subprocess.run(
                        ["git", "merge", "--no-commit", "--no-ff", f"pr-{pr.number}"],
                        cwd=tmpdir,
                        text=True,
                        capture_output=True,
                        timeout=120,
                    )
                    subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
                    gh._run(["git", "reset", "--hard", last_good_sha], cwd=tmpdir)
                    if rehearsal.returncode != 0:
                        gh.eject_pr(pr.number, f"Failed pre-merge rehearsal against {today_branch} (merge conflict)")
                        ejected.append({"number": pr.number, "reason": "pre_merge_rehearsal_conflict"})
                        continue
                    rehearsed_prs.append(pr)

                # Phase 1B: Speculative batch integration + fallback bisect on temporary staging branch
                step = max(1, batch_size)
                for idx in range(0, len(rehearsed_prs), step):
                    chunk = rehearsed_prs[idx : idx + step]
                    batch_base = last_good_sha
                    verified_subset_sha: Dict[Tuple[int, ...], str] = {}
                    last_pushed_sha = ""

                    def test_subset(subset: Sequence[CandidatePR]) -> Tuple[bool, List[str]]:
                        nonlocal last_pushed_sha
                        gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                        for item in subset:
                            mproc = subprocess.run(
                                ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
                                cwd=tmpdir,
                                text=True,
                                capture_output=True,
                                timeout=120,
                            )
                            if mproc.returncode != 0:
                                subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
                                gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                                return False, [f"merge conflict on PR #{item.number}"]
                        cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
                        _push_staging_branch()
                        last_pushed_sha = cand_sha
                        ok, failed = wait_for_required_checks(gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_per_pr)
                        if ok:
                            verified_subset_sha[tuple(p.number for p in subset)] = cand_sha
                        return ok, failed

                    ok_items, bad_items = bisect_batch(chunk, test_subset)
                    for bad_pr, reasons in bad_items:
                        reason_str = "; ".join(reasons) or "failed release checks"
                        gh.eject_pr(bad_pr.number, reason_str)
                        ejected.append({"number": bad_pr.number, "reason": reason_str})

                    if ok_items:
                        ok_key = tuple(p.number for p in ok_items)
                        cached_sha = verified_subset_sha.get(ok_key)
                        if cached_sha:
                            gh._run(["git", "reset", "--hard", cached_sha], cwd=tmpdir)
                            last_good_sha = cached_sha
                            if last_pushed_sha != cached_sha:
                                _push_staging_branch()
                                last_pushed_sha = cached_sha
                            surviving_prs.extend(ok_items)
                        else:
                            gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                            for item in ok_items:
                                gh._run(
                                    ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
                                    cwd=tmpdir,
                                )
                            combined_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
                            _push_staging_branch()
                            last_pushed_sha = combined_sha
                            comb_ok, comb_bad = wait_for_required_checks(
                                gh.get_check_runs, combined_sha, required=active_required, timeout_seconds=timeout_per_pr
                            )
                            if comb_ok:
                                last_good_sha = combined_sha
                                surviving_prs.extend(ok_items)
                            else:
                                gh._run(["git", "reset", "--hard", batch_base], cwd=tmpdir)
                                reason_str = "; ".join(comb_bad) or "failed combined staging checks"
                                for item in ok_items:
                                    gh.eject_pr(item.number, reason_str)
                                    ejected.append({"number": item.number, "reason": reason_str})

                # Phase 1C: Canonical A-I Approval Gate on staging (with reject -> eject -> rebuild -> re-verify loop)
                owners_cfg = ra.load_release_owners_from_git(Path(tmpdir), main_sha)
                max_approval_rounds = max(1, len(surviving_prs) + 1)
                for _round in range(max_approval_rounds):
                    if not (integrated_prs or surviving_prs) or last_good_sha == main_sha:
                        break
                    approval_prs = [*integrated_prs, *surviving_prs]
                    accepted = [p.number for p in approval_prs]
                    raw_changed = gh._run(
                        ["git", "-c", "core.quotePath=false", "diff", "--name-only", "-z", f"{main_sha}..{last_good_sha}"],
                        cwd=tmpdir,
                    )
                    changed_files = [p for p in raw_changed.split("\x00") if p]
                    diff_summary = gh._run(
                        ["git", "-c", "core.quotePath=false", "diff", "--stat", f"{main_sha}..{last_good_sha}"],
                        cwd=tmpdir,
                    )
                    impacted_module_owners, chief_owner = ra.resolve_impacted_owners(changed_files, owners_cfg)

                    collected: List[ra.OwnerApproval] = []
                    if chatgpt_eval_cmd:
                        if not session_db or not str(session_db).strip() or not Path(session_db).is_file():
                            raise RuntimeError("--chatgpt-eval-cmd requires a readable --session-db for Owner session provenance (Fail-Closed)")
                        os.environ["AIMBA_EXPECTED_MAIN_SHA"] = main_sha
                        eval_argv = shlex.split(chatgpt_eval_cmd)
                        stage1_ok = True
                        for oid in impacted_module_owners:
                            prompt = ra.build_owner_review_prompt(
                                Path(tmpdir),
                                oid,
                                owners_cfg,
                                release_branch=staging_branch,
                                release_sha=last_good_sha,
                                pr_numbers=accepted,
                                changed_files=changed_files,
                                diff_summary=diff_summary,
                                trusted_ref=main_sha,
                            )
                            raw_reply, dispatched_sid = ra.dispatch_chatgpt_owner_eval_with_session(
                                eval_argv, prompt, require_session_id=True
                            )
                            parsed, parse_reason = ra.parse_owner_approval(
                                raw_reply,
                                expected_owner=oid,
                                expected_sha=last_good_sha,
                                expected_session_id=dispatched_sid,
                                require_expected_session_id=True,
                            )
                            if parsed is not None:
                                ok_os, verify_reason = verify_owner_session_in_sqlite(
                                    Path(session_db),
                                    dispatched_sid,
                                    last_good_sha,
                                    expected_owner=oid,
                                    expected_approval=parsed,
                                    comment_body=raw_reply,
                                    expected_prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                                )
                                if not ok_os:
                                    diag = {
                                        "round": _round + 1,
                                        "source": "chatgpt_eval_cmd",
                                        "stage": "module",
                                        "owner": oid,
                                        "session_id": dispatched_sid,
                                        "phase": "sqlite_verify",
                                        "reason": verify_reason,
                                    }
                                    approval_diagnostics.append(diag)
                                    print(
                                        f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                        file=sys.stderr,
                                    )
                                    parsed = None
                            else:
                                diag = {
                                    "round": _round + 1,
                                    "source": "chatgpt_eval_cmd",
                                    "stage": "module",
                                    "owner": oid,
                                    "session_id": dispatched_sid,
                                    "phase": "parse",
                                    "reason": parse_reason,
                                }
                                approval_diagnostics.append(diag)
                                print(
                                    f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                    file=sys.stderr,
                                )
                            if parsed is not None:
                                collected.append(parsed)
                            if parsed is None or parsed.verdict != "APPROVE":
                                stage1_ok = False
                        if stage1_ok:
                            chief_prompt = ra.build_owner_review_prompt(
                                Path(tmpdir),
                                chief_owner,
                                owners_cfg,
                                release_branch=staging_branch,
                                release_sha=last_good_sha,
                                pr_numbers=accepted,
                                changed_files=changed_files,
                                diff_summary=diff_summary,
                                prior_module_approvals=collected,
                                trusted_ref=main_sha,
                            )
                            raw_chief, chief_sid = ra.dispatch_chatgpt_owner_eval_with_session(
                                eval_argv, chief_prompt, require_session_id=True
                            )
                            parsed_chief, parse_reason = ra.parse_owner_approval(
                                raw_chief,
                                expected_owner=chief_owner,
                                expected_sha=last_good_sha,
                                expected_session_id=chief_sid,
                                require_expected_session_id=True,
                            )
                            if parsed_chief is not None:
                                ok_cs, verify_reason = verify_owner_session_in_sqlite(
                                    Path(session_db),
                                    chief_sid,
                                    last_good_sha,
                                    expected_owner=chief_owner,
                                    expected_approval=parsed_chief,
                                    comment_body=raw_chief,
                                    expected_prompt_sha256=hashlib.sha256(chief_prompt.encode("utf-8")).hexdigest(),
                                )
                                if not ok_cs:
                                    diag = {
                                        "round": _round + 1,
                                        "source": "chatgpt_eval_cmd",
                                        "stage": "chief",
                                        "owner": chief_owner,
                                        "session_id": chief_sid,
                                        "phase": "sqlite_verify",
                                        "reason": verify_reason,
                                    }
                                    approval_diagnostics.append(diag)
                                    print(
                                        f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                        file=sys.stderr,
                                    )
                                    parsed_chief = None
                            else:
                                diag = {
                                    "round": _round + 1,
                                    "source": "chatgpt_eval_cmd",
                                    "stage": "chief",
                                    "owner": chief_owner,
                                    "session_id": chief_sid,
                                    "phase": "parse",
                                    "reason": parse_reason,
                                }
                                approval_diagnostics.append(diag)
                                print(
                                    f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                    file=sys.stderr,
                                )
                            if parsed_chief is not None:
                                collected.append(parsed_chief)

                    if approval_issue is not None:
                        if not session_db or not Path(session_db).is_file():
                            raise RuntimeError("--approval-issue requires a readable --session-db for Owner session provenance (Fail-Closed)")
                        raw_payload = json.loads(gh._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{approval_issue}/comments?per_page=100"]))
                        raw_comments = [
                            c
                            for item in (raw_payload if isinstance(raw_payload, list) else [])
                            for c in (item if isinstance(item, list) else [item])
                            if isinstance(c, dict)
                        ]
                        stage1_backup_collected: List[ra.OwnerApproval] = []
                        stage1_backup_ok = True
                        for oid in impacted_module_owners:
                            expected_p = ra.build_owner_review_prompt(
                                Path(tmpdir),
                                oid,
                                owners_cfg,
                                release_branch=staging_branch,
                                release_sha=last_good_sha,
                                pr_numbers=accepted,
                                changed_files=changed_files,
                                diff_summary=diff_summary,
                                trusted_ref=main_sha,
                            )
                            expected_p_sha = hashlib.sha256(expected_p.encode("utf-8")).hexdigest()
                            oid_approvals: List[ra.OwnerApproval] = []
                            for c in raw_comments:
                                body = str(c.get("body") or "")
                                parsed, parse_reason = ra.parse_owner_approval(body, expected_owner=oid, expected_sha=last_good_sha)
                                if parsed is not None:
                                    ok_os, verify_reason = verify_owner_session_in_sqlite(
                                        Path(session_db),
                                        parsed.session_id,
                                        last_good_sha,
                                        expected_owner=oid,
                                        expected_approval=parsed,
                                        comment_body=body,
                                        expected_prompt_sha256=expected_p_sha,
                                    )
                                    if ok_os:
                                        collected.append(parsed)
                                        oid_approvals.append(parsed)
                                    else:
                                        diag = {
                                            "round": _round + 1,
                                            "source": "approval_issue",
                                            "stage": "module",
                                            "owner": oid,
                                            "session_id": parsed.session_id,
                                            "phase": "sqlite_verify",
                                            "reason": verify_reason,
                                        }
                                        approval_diagnostics.append(diag)
                                        print(
                                            f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                            file=sys.stderr,
                                        )
                            if not oid_approvals or any(ap.verdict != "APPROVE" for ap in oid_approvals):
                                stage1_backup_ok = False
                            else:
                                seen_sids: set[str] = set()
                                for ap in oid_approvals:
                                    if ap.session_id not in seen_sids:
                                        seen_sids.add(ap.session_id)
                                        stage1_backup_collected.append(ap)
                        if stage1_backup_ok:
                            expected_chief_p = ra.build_owner_review_prompt(
                                Path(tmpdir),
                                chief_owner,
                                owners_cfg,
                                release_branch=staging_branch,
                                release_sha=last_good_sha,
                                pr_numbers=accepted,
                                changed_files=changed_files,
                                diff_summary=diff_summary,
                                prior_module_approvals=stage1_backup_collected,
                                trusted_ref=main_sha,
                            )
                            expected_chief_sha = hashlib.sha256(expected_chief_p.encode("utf-8")).hexdigest()
                            for c in raw_comments:
                                body = str(c.get("body") or "")
                                parsed_c, parse_reason = ra.parse_owner_approval(
                                    body, expected_owner=chief_owner, expected_sha=last_good_sha
                                )
                                if parsed_c is not None:
                                    ok_cs, verify_reason = verify_owner_session_in_sqlite(
                                        Path(session_db),
                                        parsed_c.session_id,
                                        last_good_sha,
                                        expected_owner=chief_owner,
                                        expected_approval=parsed_c,
                                        comment_body=body,
                                        expected_prompt_sha256=expected_chief_sha,
                                    )
                                    if ok_cs:
                                        collected.append(parsed_c)
                                    else:
                                        diag = {
                                            "round": _round + 1,
                                            "source": "approval_issue",
                                            "stage": "chief",
                                            "owner": chief_owner,
                                            "session_id": parsed_c.session_id,
                                            "phase": "sqlite_verify",
                                            "reason": verify_reason,
                                        }
                                        approval_diagnostics.append(diag)
                                        print(
                                            f"[release-train] approval diagnostic: {json.dumps(diag, ensure_ascii=False)}",
                                            file=sys.stderr,
                                        )

                    pr_worker_sessions: List[str] = []
                    for p in approval_prs:
                        for cbody in p.comments or []:
                            for m_ev in REVIEW_EVIDENCE_RE.finditer(cbody or ""):
                                try:
                                    ev_obj = json.loads(m_ev.group(1))
                                    if not isinstance(ev_obj, dict):
                                        continue
                                    ws = str(ev_obj.get("worker_session") or "").strip()
                                    if ws:
                                        pr_worker_sessions.append(ws)
                                except json.JSONDecodeError:
                                    continue

                    approval_decision = ra.verify_all_owner_approvals(
                        impacted_module_owners,
                        chief_owner,
                        collected,
                        expected_sha=last_good_sha,
                        forbidden_sessions=pr_worker_sessions,
                    )
                    if approval_decision.approved:
                        break
                    surviving_nums = {p.number for p in surviving_prs}
                    integrated_nums = {p.number for p in integrated_prs}
                    rejected_integrated = set(approval_decision.rejected_prs) & integrated_nums
                    if rejected_integrated:
                        raise RuntimeError(
                            "Owner approval rejected already-integrated PR(s) "
                            + ", ".join(f"#{n}" for n in sorted(rejected_integrated))
                            + "; refusing promotion rather than silently rewriting the integration branch"
                        )
                    rejected_set = set(approval_decision.rejected_prs) & surviving_nums
                    if not rejected_set:
                        break
                    for bad_pr_num in sorted(rejected_set):
                        gh.eject_pr(bad_pr_num, f"Rejected by A-I Release Approval Gate: {approval_decision.reason}")
                        ejected.append({"number": bad_pr_num, "reason": approval_decision.reason})
                    surviving_prs = [p for p in surviving_prs if p.number not in rejected_set]
                    accepted = [p.number for p in integrated_prs + surviving_prs]
                    if not surviving_prs:
                        last_good_sha = integration_base_sha
                        continue
                    # Rebuild staging from clean main_sha with surviving PRs and re-verify CI before next approval round
                    gh._run(["git", "reset", "--hard", integration_base_sha], cwd=tmpdir)
                    rebuild_ok = True
                    for item in surviving_prs:
                        mproc = subprocess.run(
                            ["git", "merge", "--no-ff", "-m", f"Release train ({today_branch}): merge PR #{item.number}", f"pr-{item.number}"],
                            cwd=tmpdir,
                            text=True,
                            capture_output=True,
                            timeout=120,
                        )
                        if mproc.returncode != 0:
                            subprocess.run(["git", "merge", "--abort"], cwd=tmpdir, capture_output=True, timeout=30)
                            rebuild_ok = False
                            break
                    if not rebuild_ok:
                        last_good_sha = integration_base_sha
                        break
                    last_good_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
                    _push_staging_branch()
                    ci_ok, _ci_bad = wait_for_required_checks(gh.get_check_runs, last_good_sha, required=active_required, timeout_seconds=timeout_per_pr)
                    if not ci_ok:
                        last_good_sha = integration_base_sha
                        break

                # Phase 2: Atomic Commit to Official Branches ONLY after both CI & A-I Approval succeed
                if approval_decision is not None and approval_decision.approved and last_good_sha != main_sha:
                    notes = format_release_notes(
                        tag=tag_base,
                        today_branch=today_branch,
                        next_branch=next_branch,
                        main_before=main_sha,
                        main_after=last_good_sha,
                        accepted=accepted,
                        ejected=ejected,
                        skipped=skipped,
                    )
                    approval_lines = ["", "## Canonical Owner Approvals (B-I -> A)", ""]
                    for ap in approval_decision.approvals:
                        approval_lines.append(
                            f"- Owner `{ap.owner}`: `{ap.verdict}` (session `{ap.session_id}`) — {ap.summary}"
                        )
                    full_notes = notes + "\n".join(approval_lines) + "\n"
                    # TOCTOU guard: verify origin/main has not moved during approval
                    gh._git_remote(["fetch", "origin", "main"], cwd=tmpdir)
                    live_main_sha = gh._run(["git", "rev-parse", "origin/main"], cwd=tmpdir).strip()
                    if live_main_sha not in (main_sha, last_good_sha):
                        raise RuntimeError(
                            f"TOCTOU abort: main moved during approval ({main_sha[:12]} -> {live_main_sha[:12]}); official branches untouched"
                        )
                    phase2_tx = {
                        "repo": repo, "today_branch": today_branch, "next_branch": next_branch,
                        "tag_base": tag_base, "main_before": main_sha,
                        "target_sha": last_good_sha, "accepted": accepted,
                        "release_notes": full_notes, "completed_stages": [],
                    }
                    phase2_target_date = date.fromisoformat(today_branch.removeprefix("release/"))
                    def _guard_phase2_rotation() -> Sequence[str]:
                        return earlier_unpromoted_release_branches(
                            gh, tmpdir, main_sha, phase2_target_date
                        )
                    phase2_blockers = list(_guard_phase2_rotation())
                    if phase2_blockers:
                        raise RuntimeError(
                            "Phase 2 blocked: earlier unpromoted release branches remain "
                            "ahead of main: " + ", ".join(phase2_blockers)
                        )
                    _write_tx_checkpoint(lock_path, phase2_tx)
                    promotion_started = True
                    release_tag = run_phase2_promotion(
                        gh, tmpdir, phase2_tx, lock_path, active_required,
                        _write_tx_checkpoint, _clear_tx_checkpoint, retarget_open_prs,
                        rotation_guard=_guard_phase2_rotation,
                    )
                    promoted = True
            finally:
                staging_guard.close()

            if not promoted:
                rotation_blockers = release_rotation_blockers(
                    gh, tmpdir, main_sha, today_branch, today_branch_exists
                )
                if rotation_blockers:
                    diagnostic = {
                        "event": "release_branch_rotation_blocked",
                        "today_branch": today_branch,
                        "next_branch": next_branch,
                        "reasons": rotation_blockers,
                        "recovery": f"verify the pending release and rerun with --release-date {today_branch.removeprefix('release/')}",
                    }
                    print(json.dumps(diagnostic, ensure_ascii=False, sort_keys=True), file=sys.stderr)
                else:
                    gh.ensure_branch(next_branch, main_sha)
                    gh.reconcile_integration_release_protection(next_branch, active_required, locked=False)
            if not promoted and today_branch_exists:
                # Normal unpromoted exit: propagate unlock failure loudly; exception unwind uses release_guard.
                _unlock_today_branch_if_unpromoted(propagate_errors=True)

        result = {
            "mode": "execute",
            "repo": repo,
            "today_branch": today_branch,
            "next_branch": next_branch,
            "release_tag": release_tag,
            "main_before": main_sha,
            "main_after": last_good_sha if promoted else main_sha,
            "candidate_release_sha": last_good_sha,
            "promoted": promoted,
            "rotation_blocked": bool(rotation_blockers),
            "rotation_blockers": rotation_blockers,
            "impacted_module_owners": impacted_module_owners,
            "chief_owner": chief_owner,
            "approval_status": approval_decision.reason if approval_decision else "no_changes",
            "approval_diagnostics": approval_diagnostics,
            "accepted_prs": accepted,
            "ejected_prs": ejected,
            "skipped_prs": [{"number": n, "reason": r} for n, r in skipped],
        }
        _train_status.mark_finished(
            state="blocked" if rotation_blockers else ("promoted" if promoted else "idle"),
            phase="rotation_blocked" if rotation_blockers else "completed",
            target_sha=last_good_sha if promoted else main_sha,
            accepted_prs=accepted,
            ejected_prs=ejected,
            rotation_blocked=bool(rotation_blockers),
            rotation_blockers=rotation_blockers,
        )
        return result


def ensure_branch_locks(
    repo: str,
    *,
    now: Optional[datetime] = None,
    lock_file: Optional[str] = DEFAULT_LOCK_FILE,
    sync_active_branches: bool = True,
    release_date: Optional[date] = None,
) -> Dict[str, Any]:
    """Declarative reconciler with shared flock mutex and Fail-Loud error reporting."""
    if not lock_file:
        raise ValueError("ensure_branch_locks requires lock_file to protect historical branches under the release-train flock")
    lf = None
    lock_acquired = False
    try:
        lp = Path(lock_file)
        lock_fd = _open_lock_file(lp)
        lf = os.fdopen(lock_fd, "r+", encoding="utf-8")
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            hold_age = _read_lock_hold_age(lp)
            if hold_age > MAX_LOCK_HOLD_SECONDS:
                raise RuntimeError(
                    f"Watchdog alert: release train lock {lp} held for {int(hold_age)}s (> {MAX_LOCK_HOLD_SECONDS}s)"
                )
            return {
                "mode": "ensure_locks",
                "repo": repo,
                "status": "skipped_train_active",
                "lock_hold_seconds": int(hold_age),
                "locked_branches": [],
            }
        lock_acquired = True

        gh = GitHubCLI(repo, dry_run=False)
        required_checks = load_required_checks()
        today_branch, next_branch = daily_release_branches(now, release_date)
        promoted_today = gh.tag_exists(daily_release_tag(now, release_date))
        # Historical means earlier than the real CST calendar day, never an
        # operator-selected --release-date used to replay another train day.
        real_today_date = (now or datetime.now(CST)).astimezone(CST).date()
        locked: List[str] = []
        errors: List[str] = []
        sync_results: List[Dict[str, Any]] = []
        warnings: List[str] = []
        active_tx_branches: set[str] = set()
        if lock_acquired:
            checkpoint = _load_tx_checkpoint(Path(lock_file))
            if checkpoint:
                for key, value in checkpoint.items():
                    if key.endswith("_branch") and isinstance(value, str) and re.fullmatch(
                        r"release/\d{4}-\d{2}-\d{2}", value
                    ):
                        active_tx_branches.add(value)
        try:
            gh.reconcile_main_protection(required_checks, locked=True)
            locked.append("main")
        except Exception as exc:
            errors.append(f"main: {exc}")
        for br in (today_branch, next_branch):
            try:
                branch_day = date.fromisoformat(br.removeprefix("release/"))
                if branch_day < real_today_date:
                    continue  # Historical protection pass below owns this branch.
                if br in active_tx_branches:
                    continue  # Phase 2 recovery owns this branch; watchdog must not alter it.
                if not gh.branch_exists(br):
                    continue  # branch not created yet
                branch_locked = should_keep_release_branch_locked(
                    br, today_branch=today_branch, next_branch=next_branch,
                    promoted_today=promoted_today,
                )
                gh.reconcile_integration_release_protection(br, required_checks, locked=branch_locked)
                if branch_locked:
                    locked.append(br)
                elif sync_active_branches and callable(
                    getattr(type(gh), "compare_branches", None)
                ):
                    sync_result = sync_release_branch_to_main(
                        gh, br, locked=branch_locked
                    )
                    sync_results.append(sync_result)
                    warning = sync_result.get("warning")
                    if warning:
                        warnings.append(str(warning))
                        print(str(warning), file=sys.stderr)
            except Exception as exc:
                errors.append(f"{br}: {exc}")
        # Historical date branches are no longer active integration branches.
        # A pending Phase 2 checkpoint is the sole exception: recovery owns it.
        if lock_acquired:
            try:
                refs = gh._git_remote(
                    ["ls-remote", "--heads", "origin", "refs/heads/release/*"]
                )
                historical = set()
                for line in refs.splitlines():
                    if not line.strip():
                        continue
                    fields = line.split()
                    if (
                        len(fields) != 2
                        or not re.fullmatch(r"[0-9a-fA-F]{40}", fields[0])
                        or not fields[1].startswith("refs/heads/release/")
                    ):
                        raise RuntimeError(f"malformed ls-remote release ref row: {line!r}")
                    branch = fields[1].removeprefix("refs/heads/")
                    match = re.fullmatch(r"release/(\d{4}-\d{2}-\d{2})", branch)
                    if match:
                        try:
                            branch_date = date.fromisoformat(match.group(1))
                        except ValueError as exc:
                            raise RuntimeError(f"invalid date-named release branch: {branch}") from exc
                        if branch_date < real_today_date:
                            historical.add(branch)
                for br in sorted(historical - active_tx_branches):
                    try:
                        gh.reconcile_integration_release_protection(
                            br, required_checks, locked=True
                        )
                        locked.append(br)
                    except Exception as exc:
                        errors.append(f"{br}: {exc}")
            except Exception as exc:
                errors.append(f"historical release branches: {exc}")
        if errors:
            raise RuntimeError("Watchdog reconciliation failed: " + "; ".join(errors))
        return {
            "mode": "ensure_locks",
            "repo": repo,
            "status": "reconciled",
            "locked_branches": locked,
            "reconciled_main_checks": list(required_checks),
            "branch_sync": sync_results,
            "warnings": warnings,
        }
    finally:
        if lf is not None:
            try:
                lf.close()
            except OSError:
                pass



def emergency_revert_tag(
    repo: str,
    tag: str,
    *,
    lock_file: str = DEFAULT_LOCK_FILE,
    timeout_seconds: int = 2700,
) -> Dict[str, Any]:
    """Forward-revert a released tag without rewriting main history."""
    lock_path = Path(lock_file)
    lock_fd = _open_lock_file(lock_path)
    with os.fdopen(lock_fd, "r+", encoding="utf-8") as lf:
        _acquire_flock_with_retry(lf.fileno(), lock_file=lock_file, timeout_seconds=30.0)
        _write_lock_metadata(lf.fileno())
        gh = GitHubCLI(repo, dry_run=False)
        staging = f"release-staging/revert-{tag}"
        revert_tag = f"{tag}-revert.1"
        with tempfile.TemporaryDirectory(prefix="aimba-revert-") as tmpdir:
            repo_url = f"https://github.com/{repo}.git"
            gh._git_remote(["clone", "--branch", "main", repo_url, tmpdir])
            gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
            gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
            active_required = load_required_checks(Path(tmpdir))
            gh._git_remote(["fetch", "origin", "tag", tag], cwd=tmpdir)
            main_before = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            target_sha = gh._run(["git", "rev-parse", f"{tag}^{{commit}}"], cwd=tmpdir).strip()
            parent_sha = gh._run(["git", "rev-parse", f"{target_sha}^1"], cwd=tmpdir).strip()

            gh._run(["git", "checkout", "-B", staging, main_before], cwd=tmpdir)
            gh._run(["git", "revert", "--no-edit", "-m", "1", f"{parent_sha}..{target_sha}"], cwd=tmpdir)
            cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            gh._git_remote(["push", "--force", "origin", f"{staging}:refs/heads/{staging}"], cwd=tmpdir)

            try:
                ok, failed = wait_for_required_checks(
                    gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_seconds
                )
            finally:
                try:
                    gh._git_remote(["push", "origin", f":refs/heads/{staging}"], cwd=tmpdir, timeout=30)
                except Exception:
                    pass
            if not ok:
                raise RuntimeError(f"Emergency revert checks failed for {tag}: {failed}")

            with gh.brief_unlock("main", allow_force_push=False):
                gh._git_remote(["push", "origin", f"{cand_sha}:refs/heads/main"], cwd=tmpdir)
            notes = f"## Emergency Forward Revert `{revert_tag}`\n\n- Reverted release tag: `{tag}` (`{target_sha[:12]}`)\n- Main: `{main_before[:12]}` -> `{cand_sha[:12]}`\n"
            created_tag = gh.create_github_release(revert_tag, cand_sha, notes)

        return {
            "mode": "emergency_revert",
            "repo": repo,
            "reverted_tag": tag,
            "revert_tag": created_tag,
            "main_before": main_before,
            "main_after": cand_sha,
        }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run daily AIMBA release train (release/YYYY-MM-DD -> main)")
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--preflight", action="store_true", help="Read-only release train and PR boarding preflight")
    parser.add_argument("--pr", type=int, default=None, help="PR number to inspect during preflight")
    parser.add_argument("--status-file", default=None, help="Optional public release train status JSON")
    parser.add_argument("--release-date", type=parse_release_date, default=None, help="Target release date (YYYY-MM-DD); defaults to current CST date")
    parser.add_argument("--ensure-locks", action="store_true", help="Watchdog mode: enforce lock_branch=true on main and release/*")
    parser.add_argument("--revert-tag", default=None, help="Emergency forward-revert a released tag (e.g. v2026.12.04) without rewriting main")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--timeout-per-pr", type=int, default=2700)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--allow-missing-review-evidence", action="store_true", help="Diagnostic/emergency opt-out from 2/2 AIMBA_REVIEW_EVIDENCE hard gate")
    parser.add_argument("--require-review-evidence", action="store_true", default=True, help="Enforce strict 3-session AIMBA_REVIEW_EVIDENCE hard gate (default: enabled)")
    parser.add_argument("--chatgpt-eval-cmd", default=None, help="Stateless command reading Owner prompt on stdin and printing ChatGPT response on stdout")
    parser.add_argument("--approval-issue", type=int, default=None, help="GitHub Issue number containing AIMBA_RELEASE_APPROVAL comments")
    parser.add_argument("--session-db", default=DEFAULT_SESSION_DB, help="Read-only path to so-mcp work-items.sqlite3 (mandatory in strict mode)")
    args = parser.parse_args(argv)
    if args.preflight:
        try:
            result = release_train_status.run_preflight(
                args.repo, pr_number=args.pr,
                lock_file=args.lock_file, status_file=args.status_file,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return int(args.pr is not None and not result.get("eligible", False))
        except Exception as exc:
            print(json.dumps(
                {"error": release_train_status._safe_error(str(exc))},
                ensure_ascii=False,
                indent=2,
            ))
            return 1
    if args.ensure_locks:
        print(json.dumps(ensure_branch_locks(args.repo, lock_file=args.lock_file, release_date=args.release_date), ensure_ascii=False, indent=2))
        return 0
    if args.revert_tag:
        print(json.dumps(emergency_revert_tag(args.repo, args.revert_tag, lock_file=args.lock_file, timeout_seconds=args.timeout_per_pr), ensure_ascii=False, indent=2))
        return 0
    summary = run_release_train(
        args.repo,
        dry_run=args.dry_run,
        lock_file=args.lock_file,
        timeout_per_pr=args.timeout_per_pr,
        batch_size=args.batch_size,
        require_review_evidence=not bool(args.allow_missing_review_evidence),
        chatgpt_eval_cmd=args.chatgpt_eval_cmd,
        approval_issue=args.approval_issue,
        session_db=args.session_db,
        status_file=args.status_file,
        release_date=args.release_date,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 1 if summary.get("rotation_blocked") else 0


if __name__ == "__main__":
    raise SystemExit(main())
