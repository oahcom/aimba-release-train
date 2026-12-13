#!/usr/bin/env python3
"""Initial-PR-only automatic Owner review gate for active release/* PRs.

Enforces the hard 2-run Owner review cap on open, non-draft PRs targeting `release/YYYY-MM-DD`:
- Run 1: automatic once on initial PR creation.
- Run 2: ONLY on explicit retry (`/owner-review` comment or `owner-review-retry` label) after
  Run 1 returned `changes_requested` (never on ordinary `synchronize` pushes).
- Cap (>= 2): strictly 0 AI calls; on new commit or retry after `changes_requested`, posts
  `status=auto_bypassed` idempotently per head SHA and reruns failed `PR Gate` runs.
- Skips non-`release/*` bases (e.g. `hotfix/*`, `main`) and same-repo `sync/main-to-release-*` PRs.
"""
from __future__ import annotations

import json, os, re, subprocess, sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import pr_preflight_cli

RELEASE_BRANCH_RE = re.compile(r"^release/\d{4}-\d{2}-\d{2}$")
SYNC_BRANCH_PREFIX = "sync/main-to-release-"
RETRY_LABEL = "owner-review-retry"
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_OWNER_GATE_RUNS = 2
PR_GATE_WORKFLOW_NAME = "PR Gate"
TRUSTED_AUTHOR_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
RECEIPT_RE = re.compile(
    r"<!--\s*aimba-owner-gate:\s*run=(?P<run>[1-9]\d*)/2\s+"
    r"head=(?P<head>[0-9a-f]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed)\s*-->",
    re.IGNORECASE,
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
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra


def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()


def _is_trusted_comment(comment: Mapping[str, Any], trusted_logins: frozenset[str]) -> bool:
    assoc = str(comment.get("authorAssociation") or comment.get("author_association") or "").strip().upper()
    return assoc in TRUSTED_AUTHOR_ASSOCIATIONS or _comment_author_login(comment) in trusted_logins


def is_eligible_release_pr(pr: Mapping[str, Any], *, active_release_branch: str | None = None) -> bool:
    if bool(pr.get("isDraft") or pr.get("draft")):
        return False
    base_ref = str(pr.get("baseRefName") or "").strip()
    if not RELEASE_BRANCH_RE.fullmatch(base_ref):
        return False
    if active_release_branch and base_ref != active_release_branch:
        return False
    head_ref = str(pr.get("headRefName") or "").strip()
    if not bool(pr.get("isCrossRepository")) and head_ref.startswith(SYNC_BRANCH_PREFIX):
        return False
    return True


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]], *, trusted_logins: frozenset[str],
) -> list[OwnerGateReceipt]:
    receipts: list[OwnerGateReceipt] = []
    for idx, comment in enumerate(comments):
        if not _is_trusted_comment(comment, trusted_logins):
            continue
        for m in RECEIPT_RE.finditer(str(comment.get("body") or "")):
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
        if RETRY_COMMAND_RE.search(str(comment.get("body") or "")):
            return True
    return False


def _gh_json(args: Sequence[str], *, timeout: int = 30) -> Any:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:4])} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout or "[]")


def _default_list_open_prs(repo: str, active_release_branch: str | None) -> list[dict[str, Any]]:
    args = [
        "pr", "list", "--repo", repo, "--state", "open", "--limit", "100",
        "--json", "number,title,baseRefName,baseRefOid,headRefName,headRefOid,isDraft,isCrossRepository,author,labels",
    ]
    if active_release_branch:
        args.extend(["--base", active_release_branch])
    data = _gh_json(args)
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def _default_get_pr_comments(repo: str, pr_number: int) -> list[dict[str, Any]]:
    data = _gh_json(["pr", "view", str(pr_number), "--repo", repo, "--json", "comments"])
    comments = data.get("comments") if isinstance(data, dict) else []
    return [c for c in comments if isinstance(c, dict)] if isinstance(comments, list) else []


def _default_post_pr_comment(repo: str, pr_number: int, body: str) -> None:
    proc = subprocess.run(["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr comment #{pr_number} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_remove_retry_label(repo: str, pr_number: int) -> None:
    subprocess.run(["gh", "pr", "edit", str(pr_number), "--repo", repo, "--remove-label", RETRY_LABEL], capture_output=True, text=True, timeout=20, check=False)


def _default_rerun_failed_pr_gate(repo: str, head_sha: str) -> int:
    data = _gh_json([
        "run", "list", "--repo", repo, "--workflow", PR_GATE_WORKFLOW_NAME,
        "--commit", head_sha, "--json", "databaseId,conclusion,status",
    ])
    rerun_count = 0
    for item in (data if isinstance(data, list) else ()):
        if not isinstance(item, dict) or str(item.get("conclusion") or "").lower() != "failure":
            continue
        run_id = item.get("databaseId")
        if not run_id:
            continue
        proc = subprocess.run(["gh", "run", "rerun", str(run_id), "--repo", repo, "--failed"], capture_output=True, text=True, timeout=30, check=False)
        if proc.returncode == 0:
            rerun_count += 1
    return rerun_count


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
    results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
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
            rerun_pr_gate_fn(repo, head_sha)
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run1", run_number=1, status=outcome.status)

    assert latest is not None
    if run_count == 1:
        if latest.status in ("passed", "auto_bypassed"):
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="already_passed", run_number=1, status=latest.status)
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
            rerun_pr_gate_fn(repo, head_sha)
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run2", run_number=2, status=outcome.status)

    # Hard cap reached (run_count >= 2): strictly 0 AI calls allowed.
    if latest.status == "passed":
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="already_passed", run_number=run_count, status="passed")
    if latest.status == "auto_bypassed" and latest.head == head_sha:
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="already_bypassed", run_number=run_count, status="auto_bypassed")
    if latest.head == head_sha and not has_explicit_retry_trigger(pr, comments, after_receipt=latest, trusted_logins=trusted_logins):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="cap_reached_awaiting_update", run_number=run_count, status=latest.status)
    post_comment_fn(
        repo, pr_number,
        _build_receipt_comment(MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed", "2-run Owner review hard cap reached; skipping AI review and auto-bypassing gate."),
    )
    remove_retry_label_fn(repo, pr_number)
    rerun_pr_gate_fn(repo, head_sha)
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
    trusted = _resolve_trusted_logins(trusted_logins)
    actions: list[PRGateAction] = []
    for pr in list_prs_fn(repo, active_release_branch):
        if not is_eligible_release_pr(pr, active_release_branch=active_release_branch):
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
