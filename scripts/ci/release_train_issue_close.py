"""Best-effort idempotent GitHub Issue auto-close helpers after Phase 2 main push."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_issue_close", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_issue_close", sys.modules[__name__])

from gh_transient_retry import is_not_found_error


def _extract_repo_full_name(repo_info: Any) -> str:
    """Resolve lowercase ``owner/name`` from a GraphQL repository object, or ``""``."""
    if not isinstance(repo_info, dict):
        return ""
    name_with_owner = repo_info.get("nameWithOwner")
    if isinstance(name_with_owner, str):
        parts = [p.strip() for p in name_with_owner.strip().split("/")]
        if len(parts) == 2 and parts[0] and parts[1]:
            return f"{parts[0]}/{parts[1]}".lower()
        return ""
    owner_info = repo_info.get("owner")
    owner_login = owner_info.get("login") if isinstance(owner_info, dict) else None
    rname = repo_info.get("name")
    if isinstance(owner_login, str) and owner_login.strip() and isinstance(rname, str) and rname.strip():
        return f"{owner_login.strip()}/{rname.strip()}".lower()
    return ""


def _url_matches_target_repo(raw_url: Any, target_repo: str) -> bool:
    """Return True iff ``raw_url`` is an http(s) URL whose ``/owner/repo/...`` prefix matches ``target_repo``."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return False
    parts = [p for p in parsed.path.split("/") if p]
    return len(parts) >= 2 and f"{parts[0]}/{parts[1]}".lower() == target_repo


def _parse_closing_issue_refs(refs: Any, repo_name: str) -> List[int]:
    """Parse same-repo closing issue numbers from GraphQL ``closingIssuesReferences`` (Fail-Closed).

    When ``ref`` includes ``repository``, it must resolve to a complete ``owner/name``
    (via ``nameWithOwner`` or ``owner.login`` + ``name``) matching ``repo_name``
    case-insensitively; missing or malformed repository fields are skipped Fail-Closed.
    When ``ref`` includes ``url``, its ``/{owner}/{repo}/...`` path prefix must also
    match ``repo_name`` case-insensitively.
    """
    if not isinstance(refs, list):
        return []
    target_repo = str(repo_name or "").strip().lower()
    result: List[int] = []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if target_repo:
            if "repository" in ref:
                full_repo = _extract_repo_full_name(ref.get("repository"))
                if not full_repo or full_repo != target_repo:
                    continue
            if "url" in ref:
                if not _url_matches_target_repo(ref.get("url"), target_repo):
                    continue
        num = ref.get("number")
        if isinstance(num, int) and not isinstance(num, bool) and num > 0 and num not in result:
            result.append(num)
    return result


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

    Best-effort contract: callers handle per-issue exceptions without retrying individual
    issue failures or blocking promotion completion.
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
    state = str(payload.get("state") or "").strip().lower()
    if state != "open":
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


def _close_linked_issues_after_main_push(
    gh: Any,
    accepted_prs: Sequence[Any],
    target_sha: str,
    release_tag: str,
) -> Dict[str, Any]:
    """Best-effort idempotent close of open closingIssuesReferences after main push succeeds.

    Contract:
    - Subject to GitHub GraphQL's 100-item ``closingIssuesReferences`` limit per PR.
    - Single-issue failure does not retry (beyond transient transport retry inside ``gh``)
      and never blocks Phase 2 completion; failures are logged to stderr and recorded in
      ``summary["failed"]``.
    """
    summary: Dict[str, Any] = {"closed": [], "already_closed": [], "skipped": [], "failed": []}
    can_close = callable(getattr(gh, "close_issue_if_open", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not accepted_prs or not can_close:
        return summary
    issue_to_prs: Dict[int, List[int]] = {}
    for raw_pr in accepted_prs:
        if isinstance(raw_pr, bool) or not isinstance(raw_pr, int) or raw_pr <= 0:
            continue
        try:
            linked = fetch_pr_closing_issues(gh, raw_pr)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to query closingIssuesReferences for PR #{raw_pr}: {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"pr_number": raw_pr, "error": err})
            continue
        if linked is None:
            return summary
        for issue_num in linked:
            prs_for_issue = issue_to_prs.setdefault(issue_num, [])
            if raw_pr not in prs_for_issue:
                prs_for_issue.append(raw_pr)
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
            print(
                f"WARNING: failed to close linked issue #{issue_num} (PR {pr_refs}): {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"issue": issue_num, "prs": pr_nums, "error": err})
            continue
        if status == "closed":
            summary["closed"].append(issue_num)
        elif status == "already_closed":
            summary["already_closed"].append(issue_num)
        elif status is not None:
            summary["skipped"].append({"issue": issue_num, "status": str(status)})
    return summary


ISSUE_BOUNCE_BACK_LABEL = "release-ejected"

_ISSUE_KEYWORD_RE = re.compile(
    r"(?i)\b(?:refs?|closes?|closed|fixes?|fixed|resolves?|resolved)\s*[:#]?\s*(#[0-9]+(?:\s*[,/&]\s*#[0-9]+)*)"
)
_RELATED_ISSUE_LINE_RE = re.compile(
    r"(?im)^\s*[-*]?\s*related\s+issue(?:\(s\))?\s*:\s*(.+)$"
)
_PER_ISSUE_TABLE_ROW_RE = re.compile(r"(?m)^\s*\|\s*#([0-9]+)\s*\|")
_HASH_NUM_RE = re.compile(r"#([0-9]+)")


def extract_issue_numbers_from_text(text: str, *, exclude_pr: Optional[int] = None) -> List[int]:
    """Extract explicitly referenced same-repo issue numbers from PR title/body text.

    Captures ``Refs/Closes/Fixes/Resolves #N``, ``Related issue(s): #N``, and
    Per-Issue evidence table rows ``| #N | ... |`` while avoiding unrelated PR
    cross-references like ``Related PR(s): #N`` or ``supersedes #N``.
    """
    if not isinstance(text, str) or not text.strip():
        return []
    found: List[int] = []

    def _add(raw_num: str) -> None:
        num = int(raw_num)
        if num > 0 and num != exclude_pr and num not in found:
            found.append(num)

    for match in _ISSUE_KEYWORD_RE.finditer(text):
        for num_match in _HASH_NUM_RE.finditer(match.group(1)):
            _add(num_match.group(1))
    for match in _RELATED_ISSUE_LINE_RE.finditer(text):
        for num_match in _HASH_NUM_RE.finditer(match.group(1)):
            _add(num_match.group(1))
    for match in _PER_ISSUE_TABLE_ROW_RE.finditer(text):
        _add(match.group(1))
    return found


def fetch_pr_linked_issues(gh: Any, pr_number: int) -> List[int]:
    """Resolve all same-repo original Issue numbers linked to ``pr_number``.

    Combines GraphQL ``closingIssuesReferences`` with explicit issue links in
    PR title/body (essential for ``release/*`` PRs using ``Refs #N``).
    """
    custom_fn = getattr(gh, "get_pr_linked_issues", None)
    if callable(custom_fn):
        nums = custom_fn(pr_number)
        if isinstance(nums, list):
            return [
                n for n in nums
                if isinstance(n, int) and not isinstance(n, bool) and n > 0 and n != pr_number
            ]
        return []

    repo_name = str(getattr(gh, "repo", "") or "")
    result: List[int] = []

    def _extend(nums: Sequence[int]) -> None:
        for num in nums:
            if isinstance(num, int) and not isinstance(num, bool) and num > 0 and num != pr_number and num not in result:
                result.append(num)

    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences,title,body",
        ])
        if isinstance(out, str) and out.strip():
            payload = json.loads(out)
            if isinstance(payload, dict):
                _extend(_parse_closing_issue_refs(payload.get("closingIssuesReferences"), repo_name))
                title = str(payload.get("title") or "")
                body = str(payload.get("body") or "")
                _extend(extract_issue_numbers_from_text(f"{title}\n{body}", exclude_pr=pr_number))
        return result

    meta_fn = getattr(gh, "get_pr_metadata", None)
    if callable(meta_fn):
        meta = meta_fn(pr_number)
        if isinstance(meta, dict):
            _extend(_parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name))
            title = str(meta.get("title") or "")
            body = str(meta.get("body") or "")
            _extend(extract_issue_numbers_from_text(f"{title}\n{body}", exclude_pr=pr_number))
    return result


def _bounce_back_marker(pr_number: int, reason: str) -> str:
    digest = hashlib.sha256(str(reason or "").strip().encode("utf-8")).hexdigest()[:12]
    return f"<!-- aimba-release-bounce-back:pr={pr_number}:reason={digest} -->"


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
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return "not_found"
        raise
    if not isinstance(out, str) or not out.strip():
        return "not_found"
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return "not_found"

    reopened = False
    state = str(payload.get("state") or "").strip().lower()
    if state != "open":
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

    marker = _bounce_back_marker(pr_number, reason)
    comments_out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}/comments?per_page=100"])
    if isinstance(comments_out, str) and comments_out.strip():
        comments = json.loads(comments_out)
        if isinstance(comments, list) and any(
            isinstance(c, dict) and marker in str(c.get("body") or "")
            for c in comments
        ):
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
    return summary
