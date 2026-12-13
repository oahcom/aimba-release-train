"""Best-effort idempotent GitHub Issue bounce-back helpers on release-train ejection."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_issue_bounce_back", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_issue_bounce_back", sys.modules[__name__])

from gh_transient_retry import is_not_found_error
from release_train_issue_binding import (
    extract_issue_numbers_from_text,
    extract_linked_issue_numbers,
)

ISSUE_BOUNCE_BACK_LABEL = "release-ejected"

def _is_valid_issue_number(num: Any, *, exclude_pr: Optional[int] = None) -> bool:
    return isinstance(num, int) and not isinstance(num, bool) and num > 0 and num != exclude_pr


def _append_unique_issue_numbers(
    target: List[int],
    nums: Sequence[Any],
    *,
    exclude_pr: Optional[int] = None,
) -> None:
    for num in nums:
        if _is_valid_issue_number(num, exclude_pr=exclude_pr) and num not in target:
            target.append(num)


def _extract_issues_from_pr_payload(payload: Any, *, repo_name: str, pr_number: int) -> List[int]:
    if not isinstance(payload, dict):
        return []
    return extract_linked_issue_numbers(
        str(payload.get("title") or ""),
        str(payload.get("body") or ""),
        repo_name=repo_name,
        closing_issue_refs=payload.get("closingIssuesReferences"),
        pr_number=pr_number,
    )


def _fetch_pr_payload_for_bounce_back(gh: Any, pr_number: int, repo_name: str) -> Any:
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences,title,body",
        ])
        return json.loads(out) if isinstance(out, str) and out.strip() else None
    meta_fn = getattr(gh, "get_pr_metadata", None)
    return meta_fn(pr_number) if callable(meta_fn) else None


def fetch_pr_linked_issues(gh: Any, pr_number: int) -> List[int]:
    """Resolve all same-repo original Issue numbers linked to ``pr_number``.

    Combines GraphQL ``closingIssuesReferences`` with explicit issue links in
    PR title/body (essential for ``release/*`` PRs using ``Refs #N``).
    """
    custom_fn = getattr(gh, "get_pr_linked_issues", None)
    if callable(custom_fn):
        nums = custom_fn(pr_number)
        if not isinstance(nums, list):
            return []
        result: List[int] = []
        _append_unique_issue_numbers(result, nums, exclude_pr=pr_number)
        return result

    repo_name = str(getattr(gh, "repo", "") or "")
    payload = _fetch_pr_payload_for_bounce_back(gh, pr_number, repo_name)
    return _extract_issues_from_pr_payload(payload, repo_name=repo_name, pr_number=pr_number)


def _bounce_back_marker(pr_number: int, reason: str) -> str:
    digest = hashlib.sha256(str(reason or "").strip().encode("utf-8")).hexdigest()[:12]
    return f"<!-- aimba-release-bounce-back:pr={pr_number}:reason={digest} -->"


def _flatten_comment_dicts(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    comments: List[Dict[str, Any]] = []
    for item in payload:
        entries = item if isinstance(item, list) else [item]
        comments.extend(c for c in entries if isinstance(c, dict))
    return comments


def _parse_paginated_comments(raw_output: Any) -> List[Dict[str, Any]]:
    """Parse single-array, ``--slurp`` 2D array, or concatenated JSON comment pages."""
    if not isinstance(raw_output, str) or not raw_output.strip():
        return []
    decoder = json.JSONDecoder()
    comments: List[Dict[str, Any]] = []
    idx = 0
    length = len(raw_output)
    while idx < length:
        while idx < length and raw_output[idx].isspace():
            idx += 1
        if idx >= length:
            break
        parsed, idx = decoder.raw_decode(raw_output, idx)
        comments.extend(_flatten_comment_dicts(parsed))
    return comments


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


def _reopen_issue_if_closed(retry_fn: Any, repo_name: str, issue_number: int, payload: Dict[str, Any]) -> bool:
    state = str(payload.get("state") or "").strip().lower()
    if state == "open":
        return False
    retry_fn(
        ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
        input_text=json.dumps({"state": "open", "state_reason": "reopened"}),
    )
    return True


def _ensure_issue_label(
    retry_fn: Any,
    repo_name: str,
    issue_number: int,
    payload: Dict[str, Any],
    label: str,
) -> None:
    if not label:
        return
    existing_labels = {
        str(lbl.get("name") or "").strip()
        for lbl in (payload.get("labels") or [])
        if isinstance(lbl, dict)
    }
    if label not in existing_labels:
        retry_fn(
            ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/labels", "--input", "-"],
            input_text=json.dumps({"labels": [label]}),
        )


def _issue_has_bounce_back_marker(retry_fn: Any, repo_name: str, issue_number: int, marker: str) -> bool:
    comments_out = retry_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo_name}/issues/{issue_number}/comments?per_page=100",
    ])
    comments = _parse_paginated_comments(comments_out)
    return any(marker in str(c.get("body") or "") for c in comments)


def _build_bounce_back_comment(pr_number: int, reason: str, label: str, marker: str) -> str:
    return (
        f"**[Release Train Bounce-Back / 发布列车打回]** "
        f"Linked PR #{pr_number} failed to promote to `main` and has been marked `{label}`.\n\n"
        f"- Rejected PR: #{pr_number}\n"
        f"- Reason: {reason}\n"
        f"- Required Action: Fix the blocking defect or conflict on a clean PR linked to this issue "
        f"so the release train can promote it to `main`.\n\n"
        f"{marker}"
    )


def bounce_back_issue(
    gh: Any,
    issue_number: int,
    *,
    pr_number: int,
    reason: str,
    label: str = ISSUE_BOUNCE_BACK_LABEL,
) -> Optional[str]:
    """Mark a linked original Issue as bounced-back from the release train (idempotent).

    - Skips pull requests (verifies ``"pull_request" not in payload``).
    - Reopens the issue if it was closed.
    - Applies ``label`` (default ``release-ejected``) if not already present.
    - Posts a structured bounce-back comment once per ``(pr_number, reason)``.
    """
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

    reopened = _reopen_issue_if_closed(retry_fn, repo_name, issue_number, payload)
    _ensure_issue_label(retry_fn, repo_name, issue_number, payload, label)

    marker = _bounce_back_marker(pr_number, reason)
    if _issue_has_bounce_back_marker(retry_fn, repo_name, issue_number, marker):
        return "reopened_already_bounced" if reopened else "already_bounced"

    body = _build_bounce_back_comment(pr_number, reason, label, marker)
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": body}),
    )
    return "reopened_and_bounced" if reopened else "bounced"


def _record_bounce_back_status(summary: Dict[str, Any], issue_num: int, status: Optional[str]) -> None:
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
        print(
            f"WARNING: failed to resolve linked issues for bounced-back PR #{pr_number}: {err}",
            file=sys.stderr,
        )
        summary["failed"].append({"pr_number": pr_number, "error": err})
        return summary

    for issue_num in linked_issues:
        try:
            status = bounce_back_issue(gh, issue_num, pr_number=pr_number, reason=reason, label=label)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to bounce back linked issue #{issue_num} for PR #{pr_number}: {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"issue": issue_num, "pr_number": pr_number, "error": err})
            continue
        _record_bounce_back_status(summary, issue_num, status)
    return summary
