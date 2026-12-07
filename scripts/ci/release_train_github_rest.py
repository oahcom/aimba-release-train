#!/usr/bin/env python3
"""Fail-closed GitHub REST helpers for release-train integration auditing."""
from __future__ import annotations

import json
import re
from typing import Any, Callable, Dict, List, Optional, Sequence


class PullRequestNotFoundError(RuntimeError):
    """The requested number does not identify an accessible pull request."""


def _decode_json(raw: str, context: str) -> Any:
    if not isinstance(raw, str):
        raise RuntimeError(f"{context}: API response must be text")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError(f"{context}: malformed JSON: {exc}") from exc


def _run_json(
    run_gh_api: Callable[[Sequence[str]], str],
    endpoint: str,
    *,
    paginate: bool = False,
) -> Any:
    args = ["gh", "api"]
    if paginate:
        args.extend(["--paginate", "--slurp"])
    args.append(endpoint)

    try:
        raw = run_gh_api(args)
    except RuntimeError as exc:
        message = str(exc)
        if (
            not paginate
            and (
                re.search(r"\b404\b", message)
                or "not found" in message.lower()
            )
        ):
            raise PullRequestNotFoundError(message) from exc
        raise

    return _decode_json(raw, endpoint)


def _require_dict(value: Any, context: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise RuntimeError(f"{context}: expected JSON object")
    return value


def _require_string(value: Any, context: str) -> str:
    if not isinstance(value, str):
        raise RuntimeError(f"{context}: expected string")
    return value


def _require_optional_string(value: Any, context: str) -> Optional[str]:
    if value is not None and not isinstance(value, str):
        raise RuntimeError(f"{context}: expected string or null")
    return value


def _require_list(value: Any, context: str) -> List[Any]:
    if not isinstance(value, list):
        raise RuntimeError(f"{context}: expected JSON array")
    return value


def _flatten_list_pages(payload: Any, context: str) -> List[Any]:
    pages = _require_list(payload, context)
    result: List[Any] = []
    for index, page in enumerate(pages):
        if not isinstance(page, list):
            raise RuntimeError(
                f"{context}: page {index} must be a JSON array"
            )
        result.extend(page)
    return result


def _parse_comments(payload: Any) -> List[Dict[str, str]]:
    result = []
    for index, item in enumerate(
        _flatten_list_pages(payload, "PR comments")
    ):
        item = _require_dict(item, f"PR comments[{index}]")
        body = _require_optional_string(
            item.get("body"), f"PR comments[{index}].body"
        )
        result.append({
            "body": body or "",
            "createdAt": _require_string(
                item.get("created_at"),
                f"PR comments[{index}].created_at",
            ),
        })
    return result


def _parse_files(payload: Any) -> List[Dict[str, str]]:
    result = []
    for index, item in enumerate(
        _flatten_list_pages(payload, "PR files")
    ):
        item = _require_dict(item, f"PR files[{index}]")
        result.append({
            "path": _require_string(
                item.get("filename"), f"PR files[{index}].filename"
            )
        })
    return result


def _parse_check_runs(payload: Any) -> List[Dict[str, Any]]:
    pages = _require_list(payload, "check-runs pages")
    result: List[Dict[str, Any]] = []

    # gh api --paginate --slurp returns a list of OBJECT pages here,
    # unlike comments/files, which return a list of ARRAY pages.
    for page_index, page in enumerate(pages):
        page = _require_dict(page, f"check-runs page {page_index}")
        runs = _require_list(
            page.get("check_runs"),
            f"check-runs page {page_index}.check_runs",
        )

        for run_index, item in enumerate(runs):
            item = _require_dict(
                item, f"check-runs[{page_index}][{run_index}]"
            )
            result.append({
                "name": _require_string(
                    item.get("name"), "check-run.name"
                ),
                "conclusion": _require_optional_string(
                    item.get("conclusion"), "check-run.conclusion"
                ),
                "status": _require_string(
                    item.get("status"), "check-run.status"
                ),
            })

    return result


def _parse_labels(payload: Any) -> List[Dict[str, str]]:
    labels = _require_list(payload, "PR labels")
    result = []
    for index, item in enumerate(labels):
        item = _require_dict(item, f"PR labels[{index}]")
        result.append({
            "name": _require_string(
                item.get("name"), f"PR labels[{index}].name"
            )
        })
    return result


def _parse_closing_issues(body: Any) -> List[Dict[str, int]]:
    if body is None:
        body = ""
    body = _require_string(body, "PR body")

    pattern = re.compile(
        r"\b(?:close[sd]?|fix(?:es|ed)?|resolve[sd]?)"
        r"\s+#([1-9][0-9]*)\b",
        re.IGNORECASE,
    )

    numbers = []
    seen = set()
    for match in pattern.finditer(body):
        number = int(match.group(1))
        if number not in seen:
            seen.add(number)
            numbers.append({"number": number})
    return numbers


def fetch_pr_metadata_rest(
    run_gh_api: Callable[[Sequence[str]], str],
    repo: str,
    pr_number: int,
) -> Dict[str, Any]:
    """Fetch and normalize PR metadata exclusively through GitHub REST."""

    if (
        not isinstance(repo, str)
        or not repo.strip()
        or "/" not in repo
    ):
        raise ValueError("repo must be owner/name")

    if (
        not isinstance(pr_number, int)
        or isinstance(pr_number, bool)
        or pr_number <= 0
    ):
        raise ValueError("pr_number must be a positive integer")

    prefix = f"repos/{repo}/pulls/{pr_number}"

    pr = _require_dict(
        _run_json(run_gh_api, prefix),
        "PR metadata",
    )

    number = pr.get("number")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number != pr_number
    ):
        raise RuntimeError("PR metadata has an invalid number")

    title = _require_string(pr.get("title"), "PR title")
    created_at = _require_string(
        pr.get("created_at"), "PR created_at"
    )
    draft = pr.get("draft")
    if not isinstance(draft, bool):
        raise RuntimeError("PR draft must be boolean")

    state = _require_string(pr.get("state"), "PR state")
    merged_at = _require_optional_string(
        pr.get("merged_at"), "PR merged_at"
    )
    merge_sha = _require_optional_string(
        pr.get("merge_commit_sha"), "PR merge_commit_sha"
    )
    body = pr.get("body")

    head = _require_dict(pr.get("head"), "PR head")
    head_sha = _require_string(
        head.get("sha"), "PR head.sha"
    )

    base = _require_dict(pr.get("base"), "PR base")
    base_name = _require_string(
        base.get("ref"), "PR base.ref"
    )

    labels = _parse_labels(pr.get("labels"))
    comments = _parse_comments(
        _run_json(
            run_gh_api,
            f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
            paginate=True,
        )
    )
    files = _parse_files(
        _run_json(
            run_gh_api,
            f"repos/{repo}/pulls/{pr_number}/files?per_page=100",
            paginate=True,
        )
    )
    checks = _parse_check_runs(
        _run_json(
            run_gh_api,
            f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100",
            paginate=True,
        )
    )

    return {
        "number": number,
        "title": title,
        "headRefOid": head_sha,
        "createdAt": created_at,
        "isDraft": draft,
        "labels": labels,
        "statusCheckRollup": checks,
        "comments": comments,
        "baseRefName": base_name,
        "state": "MERGED" if merged_at else state.upper(),
        "mergedAt": merged_at,
        "mergeCommit": {"oid": merge_sha} if merge_sha else None,
        "closingIssuesReferences": _parse_closing_issues(body),
        "files": files,
    }


def resolve_merged_pr_for_commit_rest(
    run_gh_api: Callable[[Sequence[str]], str],
    repo: str,
    commit_sha: str,
) -> Optional[int]:
    """Resolve exactly one merged PR whose merge commit is this commit."""

    if (
        not isinstance(commit_sha, str)
        or re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha) is None
    ):
        raise ValueError("commit_sha must be exactly 40 hexadecimal characters")

    if (
        not isinstance(repo, str)
        or not repo.strip()
        or "/" not in repo
    ):
        raise ValueError("repo must be owner/name")

    payload = _run_json(
        run_gh_api,
        f"repos/{repo}/commits/{commit_sha}/pulls?per_page=100",
        paginate=True,
    )

    prs = _flatten_list_pages(payload, "commit-associated PRs")
    matches = []

    for index, item in enumerate(prs):
        if not isinstance(item, dict):
            raise RuntimeError(
                f"commit-associated PR[{index}] must be an object"
            )

        merged_at = item.get("merged_at")
        number = item.get("number")
        merge_sha = item.get("merge_commit_sha")

        if not merged_at:
            continue

        if (
            not isinstance(number, int)
            or isinstance(number, bool)
            or number <= 0
        ):
            continue

        if (
            isinstance(merge_sha, str)
            and merge_sha.strip().lower() == commit_sha.lower()
        ):
            matches.append(number)

    unique_matches = sorted(set(matches))
    if len(unique_matches) > 1:
        raise RuntimeError(
            "Ambiguous merged PR provenance for commit "
            f"{commit_sha}: {unique_matches}"
        )

    return unique_matches[0] if unique_matches else None
