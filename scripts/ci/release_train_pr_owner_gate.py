#!/usr/bin/env python3
"""Initial-PR-only automatic Owner review gate for active release/* PRs.

Enforces the hard 2-run Owner review cap on open, non-draft PRs targeting `release/YYYY-MM-DD`:
- Run 1: automatic once on initial PR creation.
- Run 2: ONLY on explicit retry (`/owner-review` comment or `owner-review-retry` label) after
  Run 1 returned `changes_requested` (never on ordinary `synchronize` pushes).
- Cap (>= 2): strictly 0 AI calls; on new commit after `changes_requested`, posts
  `status=auto_bypassed` and reruns failed `pr-gate.yml` runs; never spams once `auto_bypassed`.
- Skips non-`release/*` bases (`hotfix/*`, `main`) and trusted same-repo `sync/main-to-release-*` PRs.
"""
from __future__ import annotations

import json, re, subprocess, sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import pr_preflight_cli
from scripts.ci._release_train_git_auth import (
    DEFAULT_TRUSTED_LOGINS,
    build_github_git_env,
    is_valid_calendar_date,
    resolve_trusted_logins,
    strip_markdown_quotes_and_code,
)

RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
SYNC_BRANCH_PREFIX = "sync/main-to-release-"
RETRY_LABEL = "owner-review-retry"
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_OWNER_GATE_RUNS = 2
PR_GATE_WORKFLOW_NAME = "pr-gate.yml"
RECEIPT_RE = re.compile(
    r"(?im)^[ \t]*<!--\s*aimba-owner-gate:\s*run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-f]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed)\s*-->[ \t]*$"
)


@dataclass(frozen=True)
class OwnerGateReceipt:
    run: int; head: str; status: str
    created_at: str = ""; author: str = ""; comment_index: int = -1


@dataclass(frozen=True)
class OwnerReviewOutcome:
    status: str; summary: str = ""


@dataclass(frozen=True)
class PRGateAction:
    pr_number: int; head_sha: str; action: str
    run_number: int = 0; status: str = ""; detail: str = ""


def format_owner_gate_receipt(run: int, head_sha: str, status: str) -> str:
    norm_head = head_sha.strip().lower()
    if not HEX40_RE.fullmatch(norm_head):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")
    if status not in ("passed", "changes_requested", "auto_bypassed"):
        raise ValueError(f"Invalid owner gate status: {status!r}")
    if run < 1 or run > MAX_OWNER_GATE_RUNS:
        raise ValueError(f"Invalid owner gate run number: {run}")
    return f"<!-- aimba-owner-gate: run={run}/2 head={norm_head} status={status} -->"


def _resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    return resolve_trusted_logins(trusted_logins)


def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()


def _is_trusted_comment(comment: Mapping[str, Any], trusted_logins: frozenset[str]) -> bool:
    return _comment_author_login(comment) in trusted_logins


def is_eligible_release_pr(
    pr: Mapping[str, Any],
    *,
    active_release_branch: str | None = None,
    trusted_logins: frozenset[str] | None = None,
) -> bool:
    if bool(pr.get("isDraft") or pr.get("draft")):
        return False
    base_ref = str(pr.get("baseRefName") or "").strip()
    m_base = RELEASE_BRANCH_RE.fullmatch(base_ref)
    if not m_base or not is_valid_calendar_date(m_base.group(1)):
        return False
    if active_release_branch and base_ref != active_release_branch:
        return False
    head_ref = str(pr.get("headRefName") or "").strip()
    m_sync = SYNC_BRANCH_RE.fullmatch(head_ref)
    if not bool(pr.get("isCrossRepository")) and m_sync and is_valid_calendar_date(m_sync.group(1)):
        trusted = trusted_logins if trusted_logins is not None else resolve_trusted_logins()
        if _comment_author_login(pr) in trusted:
            return False
    return True


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]], *, trusted_logins: frozenset[str],
) -> list[OwnerGateReceipt]:
    receipts: list[OwnerGateReceipt] = []
    for idx, comment in enumerate(comments):
        if not _is_trusted_comment(comment, trusted_logins):
            continue
        cleaned = strip_markdown_quotes_and_code(str(comment.get("body") or ""))
        for m in RECEIPT_RE.finditer(cleaned):
            receipts.append(OwnerGateReceipt(
                run=int(m.group("run")), head=m.group("head").lower(), status=m.group("status").lower(),
                created_at=str(comment.get("createdAt") or comment.get("created_at") or ""),
                author=_comment_author_login(comment), comment_index=idx,
            ))
    return receipts


def has_explicit_retry_trigger(
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    *,
    after_receipt: OwnerGateReceipt,
    trusted_logins: frozenset[str],
) -> bool:
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if RETRY_LABEL in labels:
        return True
    pr_author = _comment_author_login(pr)
    for idx, comment in enumerate(comments):
        if idx <= after_receipt.comment_index:
            continue
        login = _comment_author_login(comment)
        if not (_is_trusted_comment(comment, trusted_logins) or (pr_author and login == pr_author)):
            continue
        cleaned = strip_markdown_quotes_and_code(str(comment.get("body") or ""))
        if RETRY_COMMAND_RE.search(cleaned):
            return True
    return False


def _gh_json(args: Sequence[str], *, timeout: int = 30) -> Any:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:4])} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout or "[]")


def _gh_api_paginate_list(endpoint: str, *, timeout: int = 45) -> list[dict[str, Any]]:
    data = _gh_json(["api", "--paginate", "--slurp", endpoint], timeout=timeout)
    out: list[dict[str, Any]] = []
    for page in (data if isinstance(data, list) else ()):
        if isinstance(page, list):
            out.extend(item for item in page if isinstance(item, dict))
        elif isinstance(page, dict):
            out.append(page)
    return out


def _normalize_rest_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    base_repo = (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), Mapping) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), Mapping) else ""
    return {
        "number": raw.get("number"),
        "title": raw.get("title") or "",
        "baseRefName": base.get("ref") or raw.get("baseRefName") or "",
        "baseRefOid": base.get("sha") or raw.get("baseRefOid") or "",
        "headRefName": head.get("ref") or raw.get("headRefName") or "",
        "headRefOid": head.get("sha") or raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("draft") or raw.get("isDraft")),
        "isCrossRepository": bool(base_repo and head_repo and str(base_repo).lower() != str(head_repo).lower()),
        "author": raw.get("user") or raw.get("author") or {},
        "labels": raw.get("labels") or [],
    }


def _default_list_open_prs(repo: str, active_release_branch: str | None) -> list[dict[str, Any]]:
    query = "state=open&per_page=100"
    if active_release_branch:
        query += f"&base={active_release_branch}"
    return [_normalize_rest_pr(p) for p in _gh_api_paginate_list(f"repos/{repo}/pulls?{query}")]


def _default_get_pr_comments(repo: str, pr_number: int) -> list[dict[str, Any]]:
    return _gh_api_paginate_list(f"repos/{repo}/issues/{pr_number}/comments?per_page=100")


def _default_post_pr_comment(repo: str, pr_number: int, body: str) -> None:
    proc = subprocess.run(["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr comment #{pr_number} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_remove_retry_label(repo: str, pr_number: int) -> None:
    proc = subprocess.run(["gh", "pr", "edit", str(pr_number), "--repo", repo, "--remove-label", RETRY_LABEL], capture_output=True, text=True, timeout=20, check=False)
    if proc.returncode != 0:
        print(f"[owner-gate] INFO: remove label {RETRY_LABEL} on PR #{pr_number} rc={proc.returncode}", file=sys.stderr)


def _default_rerun_failed_pr_gate(repo: str, head_sha: str) -> int:
    data = _gh_json([
        "run", "list", "--repo", repo, "--workflow", PR_GATE_WORKFLOW_NAME,
        "--commit", head_sha, "--json", "databaseId,conclusion,status,createdAt",
    ])
    runs = [item for item in (data if isinstance(data, list) else ()) if isinstance(item, dict) and item.get("databaseId")]
    if not runs:
        return 0
    runs.sort(key=lambda r: (str(r.get("createdAt") or ""), int(r.get("databaseId") or 0)), reverse=True)
    latest = runs[0]
    if str(latest.get("conclusion") or "").lower() != "failure":
        return 0
    proc = subprocess.run(["gh", "run", "rerun", str(latest["databaseId"]), "--repo", repo, "--failed"], capture_output=True, text=True, timeout=30, check=False)
    return 1 if proc.returncode == 0 else 0


def _safe_rerun_pr_gate(rerun_fn: Callable[[str, str], int], repo: str, head_sha: str, pr_number: int) -> int:
    try:
        return int(rerun_fn(repo, head_sha))
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} pr-gate rerun failed safely: {exc}", file=sys.stderr)
        return 0


def _default_run_owner_review(
    repo: str, pr: Mapping[str, Any], *, eval_cmd: str, repo_root: Path,
) -> OwnerReviewOutcome:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for owner gate dispatch")
    pr_number = int(pr["number"])
    base_sha = str(pr.get("baseRefOid") or "").strip().lower()
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not (HEX40_RE.fullmatch(base_sha) and HEX40_RE.fullmatch(head_sha)):
        raise RuntimeError(f"PR #{pr_number} missing 40-hex base/head SHA")
    git_env = build_github_git_env()
    fetch = subprocess.run(
        ["git", "fetch", "origin", "main", base_sha, head_sha],
        cwd=str(repo_root), capture_output=True, text=True, timeout=60, check=False, env=git_env,
    )
    if fetch.returncode != 0:
        raise RuntimeError(f"PR #{pr_number} git fetch failed: {fetch.stderr.strip()[:250]}")
    main_res = subprocess.run(
        ["git", "rev-parse", "--verify", "origin/main^{commit}"],
        cwd=str(repo_root), capture_output=True, text=True, timeout=15, check=False, env=git_env,
    )
    main_sha = (main_res.stdout or "").strip().lower()
    if main_res.returncode != 0 or not HEX40_RE.fullmatch(main_sha):
        raise RuntimeError(f"PR #{pr_number} unable to resolve origin/main SHA in {repo_root}")
    files_data = _gh_json(["pr", "view", str(pr_number), "--repo", repo, "--json", "files"])
    changed_files = [
        str(f.get("path")) for f in (files_data.get("files") or [])
        if isinstance(f, Mapping) and f.get("path")
    ]
    plan = pr_preflight_cli.build_preflight_plan(
        repo=repo, repo_root=repo_root, pr_number=pr_number,
        base_sha=base_sha, head_sha=head_sha, changed_files=changed_files,
        pr_title=str(pr.get("title") or ""),
        release_branch=str(pr.get("baseRefName") or "release/preflight"),
        layer="2",
    )
    if not plan.get("prompts"):
        return OwnerReviewOutcome(status="passed", summary="No impacted owners require Layer-2 review.")
    results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd, expected_main_sha=main_sha)
    if not results:
        raise RuntimeError(f"PR #{pr_number}: empty dispatch results")
    for key, res in results.items():
        if res.get("returncode") != 0 or not res.get("validation_ok"):
            raise RuntimeError(f"PR #{pr_number} {key} dispatch failed: {res.get('validation_reason') or res.get('returncode')}")
    if pr_preflight_cli._dispatch_succeeded(results):
        return OwnerReviewOutcome(status="passed", summary="All impacted Owners approved.")
    summaries = [
        f"{k}: {v.get('verdict')} ({v.get('summary') or v.get('validation_reason') or ''})"
        for k, v in results.items() if v.get("verdict") != "APPROVE"
    ]
    return OwnerReviewOutcome(status="changes_requested", summary="; ".join(summaries)[:600])


def _build_receipt_comment(run: int, head_sha: str, status: str, summary: str) -> str:
    receipt = format_owner_gate_receipt(run, head_sha, status)
    titles = {
        "passed": f"### AIMBA Owner Gate — Passed (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "changes_requested": f"### AIMBA Owner Gate — Changes Requested (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "auto_bypassed": f"### AIMBA Owner Gate — Auto-Bypassed (Cap {MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS} Reached)",
    }
    detail = f"\n\n{summary.strip()}" if summary and summary.strip() else ""
    return f"{receipt}\n{titles[status]}\n- Head: `{head_sha[:12]}`{detail}\n"


def evaluate_pr_owner_gate(
    repo: str,
    pr: Mapping[str, Any],
    *,
    comments: Sequence[Mapping[str, Any]],
    trusted_logins: frozenset[str],
    eval_cmd: str = "",
    repo_root: Path = Path(_REPO_ROOT),
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[[str, str], int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
) -> PRGateAction:
    pr_number = int(pr["number"])
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not HEX40_RE.fullmatch(head_sha):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="skipped_invalid_head")

    receipts = parse_trusted_receipts(comments, trusted_logins=trusted_logins)
    run_count = max((r.run for r in receipts), default=0)
    latest = receipts[-1] if receipts else None

    if run_count == 0:
        try:
            outcome = run_owner_review_fn(repo, pr, eval_cmd=eval_cmd, repo_root=repo_root)
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} run 1 failed safely: {exc}", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="error", detail=str(exc))
        post_comment_fn(repo, pr_number, _build_receipt_comment(1, head_sha, outcome.status, outcome.summary))
        if outcome.status == "passed":
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run1", run_number=1, status=outcome.status)

    assert latest is not None
    if latest.status in ("passed", "auto_bypassed"):
        _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
        act = "already_bypassed" if latest.status == "auto_bypassed" else "already_passed"
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action=act, run_number=run_count, status=latest.status)

    if run_count == 1:
        if not has_explicit_retry_trigger(pr, comments, after_receipt=latest, trusted_logins=trusted_logins):
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry", run_number=1, status=latest.status)
        try:
            outcome = run_owner_review_fn(repo, pr, eval_cmd=eval_cmd, repo_root=repo_root)
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} run 2 failed safely: {exc}", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="error", run_number=1, detail=str(exc))
        post_comment_fn(repo, pr_number, _build_receipt_comment(2, head_sha, outcome.status, outcome.summary))
        remove_retry_label_fn(repo, pr_number)
        if outcome.status == "passed":
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run2", run_number=2, status=outcome.status)

    # Hard cap reached (run_count >= 2) and latest.status == "changes_requested": strictly 0 AI calls.
    if head_sha == latest.head:
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="waiting_for_new_commit", run_number=run_count, status=latest.status)
    post_comment_fn(
        repo, pr_number,
        _build_receipt_comment(MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed", "2-run Owner review hard cap reached; skipping AI review and auto-bypassing gate."),
    )
    _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
    return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="auto_bypassed", run_number=MAX_OWNER_GATE_RUNS, status="auto_bypassed")


def scan_release_prs_for_owner_gate(
    repo: str,
    *,
    active_release_branch: str | None = None,
    eval_cmd: str = "",
    repo_root: Path = Path(_REPO_ROOT),
    trusted_logins: Sequence[str] | None = None,
    list_prs_fn: Callable[[str, str | None], Sequence[Mapping[str, Any]]] = _default_list_open_prs,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[[str, str], int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
) -> list[PRGateAction]:
    trusted = resolve_trusted_logins(trusted_logins)
    actions: list[PRGateAction] = []
    for pr in list_prs_fn(repo, active_release_branch):
        if not is_eligible_release_pr(pr, active_release_branch=active_release_branch, trusted_logins=trusted):
            continue
        pr_number = int(pr["number"])
        try:
            act = evaluate_pr_owner_gate(
                repo, pr, comments=get_comments_fn(repo, pr_number), trusted_logins=trusted,
                eval_cmd=eval_cmd, repo_root=repo_root, run_owner_review_fn=run_owner_review_fn,
                post_comment_fn=post_comment_fn, rerun_pr_gate_fn=rerun_pr_gate_fn,
                remove_retry_label_fn=remove_retry_label_fn,
            )
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
            act = PRGateAction(pr_number=pr_number, head_sha=str(pr.get("headRefOid") or "").lower(), action="error", detail=str(exc))
        actions.append(act)
    return actions
