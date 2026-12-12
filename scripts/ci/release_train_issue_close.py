"""Best-effort idempotent GitHub Issue auto-close helpers after Phase 2 main push."""
from __future__ import annotations

import json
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
