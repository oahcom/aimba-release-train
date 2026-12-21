#!/usr/bin/env python3
"""Canonical AIMBA_REVIEW_EVIDENCE publisher (Producer == Verifier single source of truth)."""
from __future__ import annotations

import argparse, json, sqlite3, subprocess, sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Sequence, Tuple

sys.modules.setdefault("publish_review_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.publish_review_evidence", sys.modules[__name__])

if __package__:
    from .release_train_evidence import (
        DEFAULT_SESSION_DB, HEX40_RE, LATEST_EVIDENCE_SCHEMA_VERSION, UUID_SESSION_RE,
        extract_reviewer_receipt_from_sqlite, is_gemini_review_provider, make_sqlite_session_verifier,
        normalize_review_provider, open_readonly_sqlite, parse_strict_final_verdict,
        render_review_evidence_marker, resolve_reviewer_providers, sha256_text,
        validate_repo_slug, validate_reviewer_prompt_bindings, validate_session_ids, verify_review_evidence,
    )
    from .release_train_receipt_ledger import validate_combine_prompt_bindings
    from ._release_train_combine_commit import MAX_COMBINE_UNIT_COMMITS, is_supersedes_disallowed
else:
    from release_train_evidence import (
        DEFAULT_SESSION_DB, HEX40_RE, LATEST_EVIDENCE_SCHEMA_VERSION, UUID_SESSION_RE,
        extract_reviewer_receipt_from_sqlite, is_gemini_review_provider, make_sqlite_session_verifier,
        normalize_review_provider, open_readonly_sqlite, parse_strict_final_verdict,
        render_review_evidence_marker, resolve_reviewer_providers, sha256_text,
        validate_repo_slug, validate_reviewer_prompt_bindings, validate_session_ids, verify_review_evidence,
    )
    from release_train_receipt_ledger import validate_combine_prompt_bindings
    from _release_train_combine_commit import MAX_COMBINE_UNIT_COMMITS, is_supersedes_disallowed

_EVIDENCE_MARKER_PREFIX = "<!-- AIMBA_REVIEW_EVIDENCE:"

class PublishEvidenceError(RuntimeError):
    """Fail-Closed error raised before any GitHub comment is posted."""

def resolve_head_sha(head_sha: Optional[str], repo_dir: str = ".") -> str:
    if head_sha is not None and head_sha.strip():
        candidate = head_sha.strip().lower()
    else:
        proc = subprocess.run(["git", "rev-parse", "--verify", "HEAD"], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=30)
        if proc.returncode != 0:
            raise PublishEvidenceError(f"failed to resolve git HEAD in {repo_dir!r}: {(proc.stderr or proc.stdout or '').strip()}")
        candidate = proc.stdout.strip().lower()
    if not HEX40_RE.fullmatch(candidate):
        raise PublishEvidenceError(f"head_sha must be a 40-char hex SHA, got {candidate!r}")
    return candidate

def validate_repo_name(repo: str) -> str:
    cleaned = validate_repo_slug(repo)
    if not cleaned:
        raise PublishEvidenceError(f"invalid repository {repo!r} (expected owner/name)")
    return cleaned

def _assert_no_backticked_session_ids(comment_body: str, payload: Dict[str, Any]) -> None:
    summary = comment_body.rsplit(_EVIDENCE_MARKER_PREFIX, 1)[0].lower()
    for key in ("worker_session", "reviewer_1", "reviewer_2"):
        sid = str(payload.get(key) or "").strip()
        if sid and (key in ("reviewer_1", "reviewer_2") or UUID_SESSION_RE.fullmatch(sid)) and f"`{sid.lower()}`" in summary:
            raise PublishEvidenceError(f"rendered comment must not wrap ChatGPT {key} in backticks")

def render_evidence_comment(payload: Dict[str, Any], *, repo: str, pr_number: int) -> str:
    lines = [f"### Independent 2/2 Review Evidence ({repo} PR #{pr_number})", "", f"- Head SHA: {payload['head_sha']}", f"- Verdict: {payload['verdict']}"]
    for label, key in (("Review provider", "review_provider"), ("Reviewer 1 provider", "reviewer_1_provider"), ("Reviewer 2 provider", "reviewer_2_provider")):
        if payload.get(key):
            lines.append(f"- {label}: {payload[key]}")
    lines.extend([
        f"- Worker session: {payload['worker_session']}", f"- Reviewer 1: {payload['reviewer_1']}", f"- Reviewer 2: {payload['reviewer_2']}",
        f"- Reviewer 1 prompt SHA256: {payload['reviewer_1_prompt_sha256']}", f"- Reviewer 2 prompt SHA256: {payload['reviewer_2_prompt_sha256']}",
    ])
    if isinstance(sup := payload.get("supersedes_commits"), list) and sup:
        lines.append("- Supersedes commits: " + ", ".join(sup))
    if isinstance(comb := payload.get("combine_with_commits"), list) and comb:
        lines.append("- Combine with commits: " + ", ".join(comb))
    lines.extend(["", render_review_evidence_marker(payload)])
    rendered = "\n".join(lines) + "\n"
    _assert_no_backticked_session_ids(rendered, payload)
    return rendered

def _validate_gemini_slot_inputs(
    *, role: str, sid: str, prompt_text: Optional[str], reply_text: Optional[str],
    clean_sha: str, pr_number: int, repo: str, integration_commit_sha: Optional[str] = None,
    combine_with_commits: Sequence[str] = (),
) -> Tuple[Optional[Dict[str, str]], str]:
    if not isinstance(prompt_text, str) or not prompt_text.strip():
        return None, f"{role}_prompt must be a non-empty string"
    if not isinstance(reply_text, str) or not reply_text.strip():
        return None, f"{role}_reply must be a non-empty string"
    clean_int: Optional[str] = None
    if integration_commit_sha is not None and str(integration_commit_sha).strip():
        clean_int = str(integration_commit_sha).strip().lower()
        if not HEX40_RE.fullmatch(clean_int):
            return None, f"{role} {sid} invalid 40-char hex integration_commit_sha {integration_commit_sha!r}"
    prompt_low = prompt_text.lower()
    if clean_sha not in prompt_low and (clean_int is None or clean_int not in prompt_low):
        return None, f"{role} {sid} prompt is not bound to head {clean_sha[:12]}"
    ok_b, b_err = validate_reviewer_prompt_bindings(prompt_text, role=role, sid=sid, pr_number=pr_number, repo=repo)
    if not ok_b:
        return None, b_err
    ok_c, c_err = validate_combine_prompt_bindings(prompt_text, combine_with_commits, role=role, sid=sid)
    if not ok_c:
        return None, c_err
    ok_v, v_err = parse_strict_final_verdict(reply_text)
    if not ok_v:
        return None, f"{role} strict verdict check failed: {v_err}"
    return {"prompt_sha256": sha256_text(prompt_text), "reply_sha256": sha256_text(reply_text), "reply": reply_text}, "ok"

def _normalize_and_check_sup_comb(
    supersedes_commits: Sequence[str],
    combine_with_commits: Sequence[str],
    *,
    now_utc: Optional[str],
    supersedes_cutoff_utc: Optional[str],
) -> Tuple[Tuple[str, ...], Tuple[str, ...], Optional[str]]:
    sup_list = tuple(str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip())
    comb_list = tuple(dict.fromkeys(str(s).strip().lower() for s in (combine_with_commits or ()) if str(s).strip()))
    if sup_list:
        disallowed, sup_reason = is_supersedes_disallowed(now_utc, cutoff_utc=supersedes_cutoff_utc)
        if disallowed:
            return (), (), f"supersedes_commits rejected: {sup_reason}"
    if comb_list:
        bad_comb = [c for c in comb_list if not HEX40_RE.fullmatch(c)]
        if bad_comb:
            return (), (), f"combine_with_commits requires strict 40-char hex SHAs, got {bad_comb!r}"
        if len(comb_list) > MAX_COMBINE_UNIT_COMMITS - 1:
            return (), (), f"combine_with_commits count {len(comb_list)} exceeds bounded limit {MAX_COMBINE_UNIT_COMMITS - 1}"
    return sup_list, comb_list, None

def _collect_review_evidence_slots(
    db_path: Optional[Path], *, head_sha: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    pr_number: Optional[int], repo: Optional[str], reviewer_1_provider: str, reviewer_2_provider: str,
    review_provider: Optional[str] = None, emit_slot_providers: bool = False,
    reviewer_1_prompt: Optional[str] = None, reviewer_1_reply: Optional[str] = None,
    reviewer_2_prompt: Optional[str] = None, reviewer_2_reply: Optional[str] = None,
    supersedes_commits: Sequence[str] = (), integration_commit_sha: Optional[str] = None,
    combine_with_commits: Sequence[str] = (), now_utc: Optional[str] = None,
    supersedes_cutoff_utc: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    clean_sha = str(head_sha or "").strip().lower()
    if not HEX40_RE.fullmatch(clean_sha):
        return None, f"head_sha {head_sha!r} must be a 40-char hex SHA"
    g1, g2 = is_gemini_review_provider(reviewer_1_provider), is_gemini_review_provider(reviewer_2_provider)
    has_gemini, needs_sqlite = (g1 or g2), not (g1 and g2)
    sup_list, comb_list, sc_err = _normalize_and_check_sup_comb(
        supersedes_commits, combine_with_commits, now_utc=now_utc, supersedes_cutoff_utc=supersedes_cutoff_utc,
    )
    if sc_err is not None:
        return None, sc_err
    if has_gemini:
        if sup_list:
            return None, "supersedes_commits is not supported for gemini reviewer slots (fail-closed)"
        raw_repo = repo
        repo = validate_repo_slug(repo)
        if not repo:
            return None, f"invalid repository {raw_repo!r} (expected owner/name)"
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
            return None, f"pr_number must be positive, got {pr_number!r}"
    worker, rev1, rev2 = ("" if v is None else str(v) for v in (worker_session, reviewer_1, reviewer_2))
    ok_ids, id_err, worker_is_uuid = validate_session_ids(worker, rev1, rev2, review_provider=review_provider, reviewer_1_provider=reviewer_1_provider, reviewer_2_provider=reviewer_2_provider)
    if not ok_ids:
        return None, id_err
    if needs_sqlite and (db_path is None or not db_path.is_file()):
        return None, f"session provenance DB missing at {db_path}"
    prompts_in, replies_in = {"reviewer_1": reviewer_1_prompt or "", "reviewer_2": reviewer_2_prompt or ""}, {"reviewer_1": reviewer_1_reply or "", "reviewer_2": reviewer_2_reply or ""}
    receipts: Dict[str, Dict[str, str]] = {}
    con: Optional[sqlite3.Connection] = None
    try:
        if needs_sqlite:
            assert db_path is not None
            con = open_readonly_sqlite(db_path)
            if worker_is_uuid and not con.execute("SELECT 1 FROM chatgpt_jobs WHERE conversation_id = ? AND operation = 'session.send' AND status = 'succeeded' LIMIT 1", (worker,)).fetchone():
                return None, f"worker_session {worker} has no succeeded execution record in so-mcp"
        for role, sid, prov in (("reviewer_1", rev1, reviewer_1_provider), ("reviewer_2", rev2, reviewer_2_provider)):
            if is_gemini_review_provider(prov):
                assert pr_number is not None and repo is not None
                rec, reason = _validate_gemini_slot_inputs(
                    role=role, sid=sid, prompt_text=prompts_in[role], reply_text=replies_in[role],
                    clean_sha=clean_sha, pr_number=pr_number, repo=repo, integration_commit_sha=integration_commit_sha,
                    combine_with_commits=comb_list,
                )
            else:
                assert con is not None and db_path is not None
                rec, reason = extract_reviewer_receipt_from_sqlite(
                    con, db_path, role=role, sid=sid, head_sha=clean_sha, pr_number=pr_number,
                    repo=repo, supersedes_commits=sup_list, integration_commit_sha=integration_commit_sha,
                    combine_with_commits=comb_list,
                )
            if rec is None:
                return None, reason
            receipts[role] = rec
    except sqlite3.Error as exc:
        return None, f"session provenance DB read error: {exc}"
    finally:
        if con is not None:
            con.close()
    if receipts["reviewer_1"]["reply_sha256"] == receipts["reviewer_2"]["reply_sha256"]:
        return None, "reviewer_1 and reviewer_2 share identical reply_sha256 (duplicated review output)"
    payload: Dict[str, Any] = {
        "head_sha": clean_sha, "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2, "verdict": "APPROVE_2X",
        "reviewer_1_prompt_sha256": receipts["reviewer_1"]["prompt_sha256"], "reviewer_2_prompt_sha256": receipts["reviewer_2"]["prompt_sha256"],
        "reviewer_1_reply": receipts["reviewer_1"]["reply"], "reviewer_2_reply": receipts["reviewer_2"]["reply"],
    }
    if has_gemini:
        payload["reviewer_1_reply_sha256"], payload["reviewer_2_reply_sha256"] = receipts["reviewer_1"]["reply_sha256"], receipts["reviewer_2"]["reply_sha256"]
    if emit_slot_providers:
        payload["reviewer_1_provider"], payload["reviewer_2_provider"] = reviewer_1_provider, reviewer_2_provider
    if review_provider is not None:
        payload["review_provider"] = review_provider
    if sup_list:
        payload["supersedes_commits"] = list(sup_list)
    if comb_list:
        payload["combine_with_commits"] = list(comb_list)
    return payload, "ok"

def collect_canonical_review_evidence(
    db_path: Path, *, head_sha: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    pr_number: Optional[int] = None, repo: Optional[str] = None,
    supersedes_commits: Sequence[str] = (), integration_commit_sha: Optional[str] = None,
    combine_with_commits: Sequence[str] = (), now_utc: Optional[str] = None,
    supersedes_cutoff_utc: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    return _collect_review_evidence_slots(
        db_path, head_sha=head_sha, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        pr_number=pr_number, repo=repo, reviewer_1_provider="chatgpt", reviewer_2_provider="chatgpt",
        supersedes_commits=supersedes_commits, integration_commit_sha=integration_commit_sha,
        combine_with_commits=combine_with_commits, now_utc=now_utc, supersedes_cutoff_utc=supersedes_cutoff_utc,
    )

def collect_gemini_review_evidence(
    *, head_sha: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    reviewer_1_prompt: str, reviewer_1_reply: str, reviewer_2_prompt: str, reviewer_2_reply: str,
    repo: str, pr_number: int, review_provider: str = "gemini",
    supersedes_commits: Sequence[str] = (), integration_commit_sha: Optional[str] = None,
    combine_with_commits: Sequence[str] = (), now_utc: Optional[str] = None,
    supersedes_cutoff_utc: Optional[str] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    norm_p, prov_err = normalize_review_provider(review_provider)
    if norm_p is None or not is_gemini_review_provider(norm_p):
        return None, prov_err if norm_p is None else f"review_provider must be gemini or gemini-subagent, got {review_provider!r}"
    return _collect_review_evidence_slots(
        None, head_sha=head_sha, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        pr_number=pr_number, repo=repo, reviewer_1_provider=norm_p, reviewer_2_provider=norm_p,
        review_provider=norm_p, reviewer_1_prompt=reviewer_1_prompt, reviewer_1_reply=reviewer_1_reply,
        reviewer_2_prompt=reviewer_2_prompt, reviewer_2_reply=reviewer_2_reply,
        supersedes_commits=supersedes_commits, integration_commit_sha=integration_commit_sha,
        combine_with_commits=combine_with_commits, now_utc=now_utc, supersedes_cutoff_utc=supersedes_cutoff_utc,
    )

def build_and_verify_evidence_comment(
    *, db_path: Path, repo: str, pr_number: int, head_sha: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    supersedes_commits: Sequence[str] = (), integration_commit_sha: Optional[str] = None,
    combine_with_commits: Sequence[str] = (), now_utc: Optional[str] = None,
    supersedes_cutoff_utc: Optional[str] = None,
    review_provider: Optional[str] = None, reviewer_1_provider: Optional[str] = None, reviewer_2_provider: Optional[str] = None,
    reviewer_1_prompt: Optional[str] = None, reviewer_1_reply: Optional[str] = None,
    reviewer_2_prompt: Optional[str] = None, reviewer_2_reply: Optional[str] = None,
) -> Tuple[Dict[str, Any], str]:
    clean_repo = validate_repo_name(repo)
    if pr_number <= 0:
        raise PublishEvidenceError(f"pr_number must be positive, got {pr_number!r}")
    clean_sha = resolve_head_sha(head_sha)
    clean_int = resolve_head_sha(integration_commit_sha) if (integration_commit_sha and integration_commit_sha.strip()) else None
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
    if norm_p is None or prov1 is None or prov2 is None:
        raise PublishEvidenceError(f"invalid review_provider: {prov_err}")
    g1, g2 = is_gemini_review_provider(prov1), is_gemini_review_provider(prov2)
    eff_global = (norm_p if is_gemini_review_provider(norm_p) else prov1) if (g1 and g2) else (norm_p if (review_provider is not None and (g1 or g2)) else None)
    payload, reason = _collect_review_evidence_slots(
        None if (g1 and g2) else db_path, head_sha=clean_sha, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        pr_number=pr_number, repo=clean_repo, reviewer_1_provider=prov1, reviewer_2_provider=prov2, review_provider=eff_global,
        emit_slot_providers=(g1 ^ g2), reviewer_1_prompt=reviewer_1_prompt, reviewer_1_reply=reviewer_1_reply,
        reviewer_2_prompt=reviewer_2_prompt, reviewer_2_reply=reviewer_2_reply, supersedes_commits=supersedes_commits, integration_commit_sha=clean_int,
        combine_with_commits=combine_with_commits, now_utc=now_utc, supersedes_cutoff_utc=supersedes_cutoff_utc,
    )
    if payload is None:
        raise PublishEvidenceError(f"evidence collection failed: {reason}")
    if g1 and g2:
        if reviewer_1_provider is not None:
            payload["reviewer_1_provider"] = prov1
        if reviewer_2_provider is not None:
            payload["reviewer_2_provider"] = prov2
    comment_body = render_evidence_comment(payload, repo=clean_repo, pr_number=pr_number)
    ok, verify_reason = verify_review_evidence(
        [comment_body], clean_sha,
        session_verifier=make_sqlite_session_verifier(db_path, repo=clean_repo),
        pr_number=pr_number, repo=clean_repo, integration_commit_sha=clean_int,
        min_schema_version=LATEST_EVIDENCE_SCHEMA_VERSION,
    )
    if not ok:
        raise PublishEvidenceError(f"local self-check verify_review_evidence failed: {verify_reason}")
    return payload, comment_body

def post_pr_comment(repo: str, pr_number: int, comment_body: str) -> str:
    proc = subprocess.run(["gh", "pr", "comment", str(pr_number), "-R", repo, "--body-file", "-"], input=comment_body, capture_output=True, text=True, check=False, timeout=60)
    if proc.returncode != 0:
        raise PublishEvidenceError(f"gh pr comment failed (rc={proc.returncode}): {(proc.stderr or proc.stdout or '').strip()}")
    return proc.stdout.strip()

def publish_review_evidence(
    *, db_path: Path, repo: str, pr_number: int, head_sha: Optional[str],
    repo_dir: str = ".", dry_run: bool = False,
    post_comment_fn: Callable[[str, int, str], str] = post_pr_comment, **kwargs: Any,
) -> Dict[str, Any]:
    resolved_sha, clean_repo = resolve_head_sha(head_sha, repo_dir=repo_dir), validate_repo_name(repo)
    payload, comment_body = build_and_verify_evidence_comment(db_path=db_path, repo=clean_repo, pr_number=pr_number, head_sha=resolved_sha, **kwargs)
    return {
        "ok": True, "dry_run": dry_run, "repo": clean_repo, "pr_number": pr_number,
        "head_sha": resolved_sha, "schema_version": LATEST_EVIDENCE_SCHEMA_VERSION,
        "published": not dry_run,
        "comment_url": "" if dry_run else post_comment_fn(clean_repo, pr_number, comment_body),
        "payload": payload, "comment_body": comment_body,
    }

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Generate, locally self-verify, and publish canonical 11-field AIMBA_REVIEW_EVIDENCE.")
    for flag, kw in (
        ("--repo", {"required": True}), ("--pr", {"type": int, "required": True, "dest": "pr_number"}), ("--head-sha", {"default": None}),
        ("--repo-dir", {"default": "."}), ("--worker-session", {"required": True}), ("--reviewer-1", {"required": True}), ("--reviewer-2", {"required": True}),
        ("--review-provider", {"default": None}), ("--reviewer-1-provider", {"default": None}), ("--reviewer-2-provider", {"default": None}),
        ("--reviewer-1-prompt-file", {"default": None}), ("--reviewer-1-reply-file", {"default": None}),
        ("--reviewer-2-prompt-file", {"default": None}), ("--reviewer-2-reply-file", {"default": None}),
        ("--session-db", {"default": DEFAULT_SESSION_DB}), ("--supersedes-commit", {"action": "append", "default": [], "dest": "supersedes_commits"}),
        ("--combine-with-commit", {"action": "append", "default": [], "dest": "combine_with_commits"}),
        ("--integration-commit-sha", {"default": None}), ("--dry-run", {"action": "store_true"}), ("--json", {"action": "store_true", "dest": "as_json"}),
    ):
        p.add_argument(flag, **kw)
    return p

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
            db_path=Path(args.session_db), repo=args.repo, pr_number=args.pr_number, head_sha=args.head_sha, repo_dir=args.repo_dir,
            worker_session=args.worker_session, reviewer_1=args.reviewer_1, reviewer_2=args.reviewer_2, supersedes_commits=args.supersedes_commits,
            combine_with_commits=args.combine_with_commits,
            integration_commit_sha=args.integration_commit_sha, dry_run=args.dry_run, review_provider=args.review_provider,
            reviewer_1_provider=args.reviewer_1_provider, reviewer_2_provider=args.reviewer_2_provider,
            reviewer_1_prompt=_read_opt(args.reviewer_1_prompt_file), reviewer_1_reply=_read_opt(args.reviewer_1_reply_file),
            reviewer_2_prompt=_read_opt(args.reviewer_2_prompt_file), reviewer_2_reply=_read_opt(args.reviewer_2_reply_file),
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
