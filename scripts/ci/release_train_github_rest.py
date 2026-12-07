#!/usr/bin/env python3
"""Fail-closed GitHub REST helpers for release-train integration auditing."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, List, Optional, Sequence


class PullRequestNotFoundError(RuntimeError):
    """The requested number does not identify an accessible pull request."""


_REPO_RE = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*"
)
_SHA_RE = re.compile(r"[0-9a-fA-F]{40}")


def _validate_repo(repo: str) -> str:
    """Validate a GitHub owner/name pair before using it in an API path."""
    if not isinstance(repo, str) or _REPO_RE.fullmatch(repo) is None:
        raise ValueError("repo must be a valid owner/name")
    owner, name = repo.split("/", 1)
    if ".." in owner or ".." in name:
        raise ValueError("repo path segments must not contain '..'")
    return repo


def _is_pr_metadata_endpoint(endpoint: str) -> bool:
    """True only for GET repos/{owner}/{repo}/pulls/{number}."""
    return re.fullmatch(
        r"repos/[^/]+/[^/]+/pulls/[1-9][0-9]*", endpoint
    ) is not None


def _explicit_http_statuses(message: str) -> List[int]:
    statuses = [
        int(value)
        for value in re.findall(
            r"\bHTTP\s+([1-5][0-9]{2})\b", message, re.IGNORECASE
        )
    ]
    statuses.extend(
        int(value)
        for value in re.findall(
            r'"status"\s*:\s*"?([1-5][0-9]{2})"?',
            message,
            re.IGNORECASE,
        )
    )
    return statuses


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
        statuses = _explicit_http_statuses(message)
        is_explicit_404 = (
            bool(statuses)
            and 404 in statuses
            and all(status == 404 for status in statuses)
        )
        if (
            not paginate
            and _is_pr_metadata_endpoint(endpoint)
            and is_explicit_404
        ):
            raise PullRequestNotFoundError(message) from exc
        raise

    if not isinstance(raw, str):
        raise RuntimeError(f"{endpoint}: API response must be text")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError(f"{endpoint}: malformed JSON: {exc}") from exc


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


def _validate_iso_timestamp(value: str, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuntimeError(f"{context} must be a non-empty UTC ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError as exc:
        raise RuntimeError(f"{context} must be a valid UTC ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise RuntimeError(f"{context} must be a UTC ISO-8601 timestamp")
    return value


def _flatten_list_pages(payload: Any, context: str) -> List[Any]:
    pages = _require_list(payload, context)
    result: List[Any] = []
    for index, page in enumerate(pages):
        if not isinstance(page, list):
            raise RuntimeError(f"{context}: page {index} must be a JSON array")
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
    for index, item in enumerate(_flatten_list_pages(payload, "PR files")):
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

    # gh api --paginate --slurp returns a list of OBJECT pages for check-runs.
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
                "name": _require_string(item.get("name"), "check-run.name"),
                "conclusion": _require_optional_string(
                    item.get("conclusion"), "check-run.conclusion"
                ),
                "status": _require_string(item.get("status"), "check-run.status"),
            })
    return result


def _parse_commit_statuses(payload: Any) -> List[Dict[str, str]]:
    payload = _require_dict(payload, "commit statuses")
    statuses = _require_list(payload.get("statuses"), "commit statuses.statuses")

    result = []
    for index, item in enumerate(statuses):
        item = _require_dict(item, f"commit statuses[{index}]")
        result.append({
            "context": _require_string(
                item.get("context"), f"commit statuses[{index}].context"
            ),
            "state": _require_string(
                item.get("state"), f"commit statuses[{index}].state"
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
    _validate_repo(repo)

    if (
        not isinstance(pr_number, int)
        or isinstance(pr_number, bool)
        or pr_number <= 0
    ):
        raise ValueError("pr_number must be a positive integer")

    prefix = f"repos/{repo}/pulls/{pr_number}"
    pr = _require_dict(_run_json(run_gh_api, prefix), "PR metadata")

    number = pr.get("number")
    if (
        not isinstance(number, int)
        or isinstance(number, bool)
        or number != pr_number
    ):
        raise RuntimeError("PR metadata has an invalid number")

    title = _require_string(pr.get("title"), "PR title")
    created_at = _require_string(pr.get("created_at"), "PR created_at")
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
    head_sha = _require_string(head.get("sha"), "PR head.sha")
    if _SHA_RE.fullmatch(head_sha) is None:
        raise RuntimeError("PR head.sha must be 40 hexadecimal characters")

    base = _require_dict(pr.get("base"), "PR base")
    base_name = _require_string(base.get("ref"), "PR base.ref")

    labels = _parse_labels(pr.get("labels"))
    comments = _parse_comments(_run_json(
        run_gh_api,
        f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
        paginate=True,
    ))
    files = _parse_files(_run_json(
        run_gh_api,
        f"repos/{repo}/pulls/{pr_number}/files?per_page=100",
        paginate=True,
    ))
    checks = _parse_check_runs(_run_json(
        run_gh_api,
        f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100",
        paginate=True,
    ))
    legacy_statuses = _parse_commit_statuses(_run_json(
        run_gh_api,
        f"repos/{repo}/commits/{head_sha}/status",
    ))

    return {
        "number": number,
        "title": title,
        "headRefOid": head_sha,
        "createdAt": created_at,
        "isDraft": draft,
        "labels": labels,
        "statusCheckRollup": checks + legacy_statuses,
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
    *,
    integration_branch: Optional[str] = None,
) -> Optional[int]:
    """Resolve one strictly validated merged PR for an integration commit."""
    _validate_repo(repo)

    if (
        not isinstance(commit_sha, str)
        or _SHA_RE.fullmatch(commit_sha) is None
    ):
        raise ValueError("commit_sha must be exactly 40 hexadecimal characters")

    if integration_branch is not None and (
        not isinstance(integration_branch, str)
        or not integration_branch.strip()
    ):
        raise ValueError("integration_branch must be a non-empty string")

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

        number = item.get("number")
        if (
            not isinstance(number, int)
            or isinstance(number, bool)
            or number <= 0
        ):
            raise RuntimeError(
                f"commit-associated PR[{index}].number must be a positive integer"
            )

        state = item.get("state")
        if not isinstance(state, str):
            raise RuntimeError(
                f"commit-associated PR[{index}].state must be a string"
            )
        if state.lower() not in {"open", "closed"}:
            raise RuntimeError(f"Invalid pull request state: {state!r}")

        merged_at = item.get("merged_at")
        if merged_at is not None and not isinstance(merged_at, str):
            raise RuntimeError(
                f"commit-associated PR[{index}].merged_at must be a string or null"
            )
        if merged_at is not None:
            _validate_iso_timestamp(
                merged_at, f"commit-associated PR[{index}].merged_at"
            )

        merge_sha = item.get("merge_commit_sha")
        if merge_sha is not None and not isinstance(merge_sha, str):
            raise RuntimeError(
                f"commit-associated PR[{index}].merge_commit_sha must be a string or null"
            )

        if isinstance(merged_at, str) and merged_at.strip():
            if (
                not isinstance(merge_sha, str)
                or _SHA_RE.fullmatch(merge_sha.strip()) is None
            ):
                raise RuntimeError(
                    f"commit-associated PR[{index}].merge_commit_sha "
                    "must be a valid 40-character SHA for a merged PR"
                )

            base = item.get("base")
            if not isinstance(base, dict) or not isinstance(base.get("ref"), str):
                raise RuntimeError(
                    f"commit-associated PR[{index}].base.ref must be a string "
                    "for a merged PR"
                )
        else:
            base = item.get("base")

        if (
            state.lower() == "closed"
            and isinstance(merged_at, str)
            and bool(merged_at.strip())
            and isinstance(merge_sha, str)
            and merge_sha.strip().lower() == commit_sha.lower()
            and (
                integration_branch is None
                or base["ref"] == integration_branch
            )
        ):
            matches.append(number)

    unique_matches = sorted(set(matches))
    if len(unique_matches) > 1:
        raise RuntimeError(
            "Ambiguous merged PR provenance for commit "
            f"{commit_sha}: {unique_matches}"
        )
    return unique_matches[0] if unique_matches else None
