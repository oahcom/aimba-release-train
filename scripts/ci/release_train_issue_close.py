"""Best-effort idempotent GitHub Issue auto-close and bounce-back helpers."""
from __future__ import annotations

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
from release_train_issue_bounce_back import (
    ISSUE_BOUNCE_BACK_LABEL,
    _bounce_back_marker,
    bounce_back_issue,
    bounce_back_linked_issues,
    fetch_pr_linked_issues,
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


def fetch_pr_closing_issues(gh: Any, pr_number: int) -> Optional[List[int]]:
    """Query same-repo closing issue numbers for a PR via GitHubCLI with transient retry."""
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
    return _parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name) if isinstance(meta, dict) else []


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


def _collect_issue_to_prs_for_close(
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


def _record_close_status(summary: Dict[str, Any], issue_num: int, status: Optional[str]) -> None:
    if status == "closed":
        summary["closed"].append(issue_num)
    elif status == "already_closed":
        summary["already_closed"].append(issue_num)
    elif status is not None:
        summary["skipped"].append({"issue": issue_num, "status": str(status)})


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
    issue_to_prs = _collect_issue_to_prs_for_close(gh, accepted_prs, summary)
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
        _record_close_status(summary, issue_num, status)
    return summary
