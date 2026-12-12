"""Best-effort idempotent GitHub Issue auto-close and bounce-back helpers."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_issue_close", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_issue_close", sys.modules[__name__])

from gh_transient_retry import is_not_found_error
from release_train_issue_binding import (
    _PERMANENT_NEGATIVE_ISSUE_REASONS,
    _extract_enrichment_issue_fields,
    _extract_repo_full_name,
    _invoke_issue_verifier_strict,
    _is_permanent_missing_issue_error,
    _parse_closing_issue_refs,
    _parse_text_issue_refs,
    _strip_markdown_non_prose,
    _url_matches_target_repo,
    extract_issue_numbers_from_text,
    extract_linked_issue_numbers,
    make_github_issue_verifier,
    verify_pr_issue_binding,
)

__all__ = [
    "ISSUE_BOUNCE_BACK_LABEL",
    "_PERMANENT_NEGATIVE_ISSUE_REASONS",
    "_bounce_back_marker",
    "_close_linked_issues_after_main_push",
    "_extract_enrichment_issue_fields",
    "_extract_repo_full_name",
    "_invoke_issue_verifier_strict",
    "_is_permanent_missing_issue_error",
    "_parse_closing_issue_refs",
    "_parse_text_issue_refs",
    "_strip_markdown_non_prose",
    "_url_matches_target_repo",
    "bounce_back_issue",
    "bounce_back_linked_issues",
    "close_issue_if_open",
    "extract_issue_numbers_from_text",
    "extract_linked_issue_numbers",
    "fetch_pr_closing_issues",
    "fetch_pr_linked_issues",
    "make_github_issue_verifier",
    "verify_pr_issue_binding",
]

ISSUE_BOUNCE_BACK_LABEL = "release-ejected"


def fetch_pr_closing_issues(gh: Any, pr_number: int) -> Optional[List[int]]:
    """Query same-repo closing issue numbers for a PR via GitHubCLI with transient retry.

    Note: ``gh pr view --json closingIssuesReferences`` uses GitHub's GraphQL connection
    with a per-PR upper bound of 100 linked closing issues.
    """
    repo_name = str(getattr(gh, "repo", "") or "")
    closing_fn = getattr(gh, "get_pr_closing_issues", None)
    if callable(closing_fn):
        nums = closing_fn(pr_number)
        if isinstance(nums, list):
            return [n for n in nums if isinstance(n, int) and not isinstance(n, bool) and n > 0]
        return []
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences",
        ])
        payload = json.loads(out)
        refs = payload.get("closingIssuesReferences") if isinstance(payload, dict) else None
        return _parse_closing_issue_refs(refs, repo_name)
    meta_fn = getattr(gh, "get_pr_metadata", None)
    if not callable(meta_fn):
        return None
    meta = meta_fn(pr_number)
    if not isinstance(meta, dict):
        return []
    return _parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name)


def close_issue_if_open(gh: Any, issue_number: int, *, comment: str) -> Optional[str]:
    """Idempotently close an open issue, then post the release-train audit comment.

    Close-before-comment ordering (``PATCH state=closed`` before ``POST /comments``)
    prevents duplicate comment spam if a crash occurs mid-operation and Phase 2 recovery
    re-runs: once closed, subsequent runs observe ``state != "open"`` and return
    ``"already_closed"`` without posting another comment.
    """
    if getattr(gh, "dry_run", False):
        return "dry_run"
    custom_close = getattr(gh, "close_issue_if_open", None)
    if callable(custom_close):
        return str(custom_close(issue_number, comment=comment))
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "")
    if not callable(retry_fn) or not repo_name:
        return None
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return "not_found"
        raise
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return "not_found"
    if str(payload.get("state") or "").strip().lower() != "open":
        return "already_closed"
    retry_fn(
        ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
        input_text=json.dumps({"state": "closed", "state_reason": "completed"}),
    )
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": comment}),
    )
    return "closed"


def _collect_issue_to_prs(
    gh: Any,
    accepted_prs: Sequence[Any],
    summary: Dict[str, Any],
) -> Optional[Dict[int, List[int]]]:
    issue_to_prs: Dict[int, List[int]] = {}
    for raw_pr in accepted_prs:
        if isinstance(raw_pr, bool) or not isinstance(raw_pr, int) or raw_pr <= 0:
            continue
        try:
            linked = fetch_pr_closing_issues(gh, raw_pr)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(f"WARNING: failed to query closingIssuesReferences for PR #{raw_pr}: {err}", file=sys.stderr)
            summary["failed"].append({"pr_number": raw_pr, "error": err})
            continue
        if linked is None:
            return None
        for issue_num in linked:
            prs_for_issue = issue_to_prs.setdefault(issue_num, [])
            if raw_pr not in prs_for_issue:
                prs_for_issue.append(raw_pr)
    return issue_to_prs


def _close_linked_issues_after_main_push(
    gh: Any,
    accepted_prs: Sequence[Any],
    target_sha: str,
    release_tag: str,
) -> Dict[str, Any]:
    """Best-effort idempotent close of open closingIssuesReferences after main push succeeds."""
    summary: Dict[str, Any] = {"closed": [], "already_closed": [], "skipped": [], "failed": []}
    can_close = callable(getattr(gh, "close_issue_if_open", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not accepted_prs or not can_close:
        return summary
    issue_to_prs = _collect_issue_to_prs(gh, accepted_prs, summary)
    if issue_to_prs is None:
        return summary
    for issue_num, pr_nums in issue_to_prs.items():
        pr_refs = ", ".join(f"#{n}" for n in pr_nums)
        comment = (
            f"Automatically closed by release train after promotion to `main`.\n\n"
            f"- Promoted PR(s): {pr_refs}\n"
            f"- `main` commit: `{target_sha}`\n"
            f"- Release tag: `{release_tag}`"
        )
        try:
            status = close_issue_if_open(gh, issue_num, comment=comment)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(f"WARNING: failed to close linked issue #{issue_num} (PR {pr_refs}): {err}", file=sys.stderr)
            summary["failed"].append({"issue": issue_num, "prs": pr_nums, "error": err})
            continue
        if status == "closed":
            summary["closed"].append(issue_num)
        elif status == "already_closed":
            summary["already_closed"].append(issue_num)
        elif status is not None:
            summary["skipped"].append({"issue": issue_num, "status": str(status)})
    return summary


def _extract_linked_issues_from_pr_payload(payload: Any, repo_name: str, pr_number: int) -> List[int]:
    if not isinstance(payload, dict):
        return []
    return extract_linked_issue_numbers(
        str(payload.get("title") or ""),
        str(payload.get("body") or ""),
        repo_name=repo_name,
        closing_issue_refs=payload.get("closingIssuesReferences"),
        pr_number=pr_number,
    )


def fetch_pr_linked_issues(gh: Any, pr_number: int) -> List[int]:
    """Resolve all same-repo original Issue numbers linked to ``pr_number``."""
    custom_fn = getattr(gh, "get_pr_linked_issues", None)
    if callable(custom_fn):
        nums = custom_fn(pr_number)
        if isinstance(nums, list):
            return [n for n in nums if isinstance(n, int) and not isinstance(n, bool) and n > 0 and n != pr_number]
        return []
    repo_name = str(getattr(gh, "repo", "") or "")
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences,title,body",
        ])
        if isinstance(out, str) and out.strip():
            return _extract_linked_issues_from_pr_payload(json.loads(out), repo_name, pr_number)
        return []
    meta_fn = getattr(gh, "get_pr_metadata", None)
    if callable(meta_fn):
        return _extract_linked_issues_from_pr_payload(meta_fn(pr_number), repo_name, pr_number)
    return []


def _bounce_back_marker(pr_number: int, reason: str) -> str:
    digest = hashlib.sha256(str(reason or "").strip().encode("utf-8")).hexdigest()[:12]
    return f"<!-- aimba-release-bounce-back:pr={pr_number}:reason={digest} -->"


def _fetch_issue_payload(retry_fn: Any, repo_name: str, issue_number: int) -> Optional[Dict[str, Any]]:
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return None
        raise
    if not isinstance(out, str) or not out.strip():
        return None
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return None
    return payload


def _reopen_and_label_issue(
    retry_fn: Any,
    repo_name: str,
    issue_number: int,
    payload: Dict[str, Any],
    label: str,
) -> bool:
    reopened = False
    if str(payload.get("state") or "").strip().lower() != "open":
        retry_fn(
            ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
            input_text=json.dumps({"state": "open", "state_reason": "reopened"}),
        )
        reopened = True
    existing_labels = {
        str(lbl.get("name") or "").strip()
        for lbl in (payload.get("labels") or [])
        if isinstance(lbl, dict)
    }
    if label and label not in existing_labels:
        retry_fn(
            ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/labels", "--input", "-"],
            input_text=json.dumps({"labels": [label]}),
        )
    return reopened


def _has_bounce_back_comment(retry_fn: Any, repo_name: str, issue_number: int, marker: str) -> bool:
    comments_out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}/comments?per_page=100"])
    if not isinstance(comments_out, str) or not comments_out.strip():
        return False
    comments = json.loads(comments_out)
    return isinstance(comments, list) and any(
        isinstance(c, dict) and marker in str(c.get("body") or "") for c in comments
    )


def bounce_back_issue(
    gh: Any,
    issue_number: int,
    *,
    pr_number: int,
    reason: str,
    label: str = ISSUE_BOUNCE_BACK_LABEL,
) -> Optional[str]:
    """Mark a linked original Issue as bounced-back from the release train (idempotent)."""
    if getattr(gh, "dry_run", False):
        return "dry_run"
    custom_bounce = getattr(gh, "bounce_back_issue", None)
    if callable(custom_bounce):
        return str(custom_bounce(issue_number, pr_number=pr_number, reason=reason, label=label))
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "")
    if not callable(retry_fn) or not repo_name:
        return None
    payload = _fetch_issue_payload(retry_fn, repo_name, issue_number)
    if payload is None:
        return "not_found"
    reopened = _reopen_and_label_issue(retry_fn, repo_name, issue_number, payload, label)
    marker = _bounce_back_marker(pr_number, reason)
    if _has_bounce_back_comment(retry_fn, repo_name, issue_number, marker):
        return "reopened_already_bounced" if reopened else "already_bounced"
    body = (
        f"**[Release Train Bounce-Back / 发布列车打回]** "
        f"Linked PR #{pr_number} failed to promote to `main` and has been marked `{label}`.\n\n"
        f"- Rejected PR: #{pr_number}\n"
        f"- Reason: {reason}\n"
        f"- Required Action: Fix the blocking defect or conflict on a clean PR linked to this issue so the release train can promote it to `main`.\n\n"
        f"{marker}"
    )
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": body}),
    )
    return "reopened_and_bounced" if reopened else "bounced"


def _record_bounce_status(summary: Dict[str, Any], issue_num: int, status: Optional[str]) -> None:
    if status == "reopened_and_bounced":
        summary["reopened"].append(issue_num)
        summary["bounced"].append(issue_num)
    elif status == "bounced":
        summary["bounced"].append(issue_num)
    elif status in ("already_bounced", "reopened_already_bounced"):
        if status == "reopened_already_bounced":
            summary["reopened"].append(issue_num)
        summary["already_bounced"].append(issue_num)
    elif status is not None:
        summary["skipped"].append({"issue": issue_num, "status": str(status)})


def bounce_back_linked_issues(
    gh: Any,
    pr_number: int,
    reason: str,
    *,
    label: str = ISSUE_BOUNCE_BACK_LABEL,
) -> Dict[str, Any]:
    """Best-effort bounce-back on every original Issue linked to a failed/ejected PR."""
    summary: Dict[str, Any] = {
        "bounced": [],
        "reopened": [],
        "already_bounced": [],
        "skipped": [],
        "failed": [],
    }
    if getattr(gh, "dry_run", False):
        return summary
    can_bounce = callable(getattr(gh, "bounce_back_issue", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not can_bounce:
        return summary
    try:
        linked_issues = fetch_pr_linked_issues(gh, pr_number)
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        print(f"WARNING: failed to resolve linked issues for bounced-back PR #{pr_number}: {err}", file=sys.stderr)
        summary["failed"].append({"pr_number": pr_number, "error": err})
        return summary
    for issue_num in linked_issues:
        try:
            status = bounce_back_issue(gh, issue_num, pr_number=pr_number, reason=reason, label=label)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(f"WARNING: failed to bounce back linked issue #{issue_num} for PR #{pr_number}: {err}", file=sys.stderr)
            summary["failed"].append({"issue": issue_num, "pr_number": pr_number, "error": err})
            continue
        _record_bounce_status(summary, issue_num, status)
    return summary
