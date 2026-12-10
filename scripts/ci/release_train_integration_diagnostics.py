"""Read-only integration diagnostics: superseded PR detection and nonstandard base checks."""
from __future__ import annotations

from datetime import date, datetime
import json
import posixpath
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_mod = sys.modules.setdefault("release_train_integration_diagnostics", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_integration_diagnostics") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_integration_diagnostics"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_integration_diagnostics"):
        _scripts_ci_pkg.release_train_integration_diagnostics = sys.modules["scripts.ci.release_train_integration_diagnostics"]

_HEX40_RE = re.compile(r"[0-9a-fA-F]{40}")
_RELEASE_BRANCH_DATE_RE = re.compile(r"release/([0-9]{4}-[0-9]{2}-[0-9]{2})")


def _parse_release_branch_date(branch: Any) -> Optional[date]:
    """Parse a strict release/YYYY-MM-DD branch name into a real calendar date."""
    if not isinstance(branch, str):
        return None
    match = _RELEASE_BRANCH_DATE_RE.fullmatch(branch)
    if match is None:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def _is_allowed_integration_base(base_ref: Any, integration_branch: str) -> Tuple[bool, bool]:
    """Return (allowed, is_historical_carryover) for a PR baseRefName."""
    if not isinstance(base_ref, str) or not base_ref or not integration_branch:
        return False, False
    if base_ref == integration_branch:
        return True, False
    base_date = _parse_release_branch_date(base_ref)
    target_date = _parse_release_branch_date(integration_branch)
    if base_date is not None and target_date is not None and base_date < target_date:
        return True, True
    return False, False


def _rest_pull_as_pr_meta(candidate: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize one REST commit-to-PR association into PR metadata shape."""
    base = candidate.get("base")
    return {
        "state": candidate.get("state"),
        "mergedAt": candidate.get("merged_at"),
        "baseRefName": base.get("ref") if isinstance(base, Mapping) else None,
        "mergeCommit": {"oid": candidate.get("merge_commit_sha")},
    }


def _integration_contract_violation(
    meta: Any,
    commit_sha: str,
    integration_branch: str,
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Optional[str]:
    """Return the first violated provenance condition, else ``None``."""
    if not isinstance(meta, Mapping):
        return "PR metadata is unavailable"
    if meta.get("state") not in ("closed", "MERGED"):
        return f"PR state {meta.get('state')!r} is not merged"
    merged_at = meta.get("mergedAt")
    if not isinstance(merged_at, str) or not merged_at:
        return "PR metadata has no merge timestamp"
    if not integration_branch:
        return "the audited integration branch is required for PR provenance"
    base_ref = meta.get("baseRefName")
    allowed_base, is_historical_carryover = _is_allowed_integration_base(base_ref, integration_branch)
    if not allowed_base:
        return (
            f"PR base {base_ref!r} is not "
            f"the audited integration branch {integration_branch!r}"
        )
    merge_obj = meta.get("mergeCommit")
    merge_sha = str(merge_obj.get("oid") or "") if isinstance(merge_obj, Mapping) else ""
    if _HEX40_RE.fullmatch(merge_sha) is None:
        return "PR metadata is missing or has an invalid squash merge commit SHA"
    if merge_sha != commit_sha:
        return "integrated commit SHA does not match the PR squash merge commit"
    if is_historical_carryover:
        if verify_ancestor_release_base is None:
            return (
                f"PR base {base_ref!r} is a historical carry-over for "
                f"{integration_branch!r} but no ancestor verifier is configured"
            )
        ancestry_ok, ancestry_reason = verify_ancestor_release_base(base_ref, commit_sha)
        if not ancestry_ok:
            detail = f": {ancestry_reason}" if ancestry_reason else ""
            return (
                f"historical carry-over PR base {base_ref!r} ancestry proof failed"
                f" for {commit_sha[:12]}{detail}"
            )
    return None


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def _valid_issue_numbers(value: Any) -> bool:
    return _valid_sequence(value) and all(_is_strict_int(number) and number > 0 for number in value)


def _normalize_changed_files(value: Any) -> Tuple[Optional[List[str]], str]:
    if not _valid_sequence(value):
        return None, "changed_files must be a sequence"
    normalized: List[str] = []
    for raw_path in value:
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None, "changed_files must contain non-empty paths"
        path = posixpath.normpath(raw_path.strip().replace("\\", "/"))
        if path in ("", ".") or path.startswith("/") or path == ".." or path.startswith("../"):
            return None, f"invalid repository-relative changed file path: {raw_path!r}"
        normalized.append(path)
    return sorted(set(normalized)), ""


def _parse_integrated_commit_entry(item: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    if not isinstance(item, Mapping):
        return None, "integrated commit must be a mapping"
    sha = item.get("sha")
    pr_number = item.get("pr_number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not isinstance(sha, str) or not sha.strip():
        reason = "missing or invalid commit SHA"
    elif not _is_strict_int(pr_number) or pr_number <= 0:
        reason = "missing or invalid integrated PR number"
    elif not _valid_issue_numbers(issue_numbers):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = _normalize_changed_files(item.get("changed_files"))
        if not reason and files_error:
            reason = files_error
    if reason:
        return None, reason
    return {
        "sha": sha.strip(),
        "pr_number": pr_number,
        "issue_numbers": sorted(set(issue_numbers)),
        "changed_files": changed_files,
    }, ""


def _parse_open_pr_entry(item: Any) -> Tuple[Optional[Dict[str, Any]], str]:
    if not isinstance(item, Mapping):
        return None, "open PR must be a mapping"
    pr_number = item.get("number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not _is_strict_int(pr_number) or pr_number <= 0:
        reason = "missing or invalid PR number"
    elif not _valid_issue_numbers(issue_numbers):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = _normalize_changed_files(item.get("changed_files"))
        if not reason and files_error:
            reason = files_error
    if reason:
        return None, reason
    return {
        "pr_number": pr_number,
        "issue_set": set(issue_numbers),
        "open_file_set": set(changed_files or []),
    }, ""


def _match_open_pr_against_integrations(
    parsed_pr: Dict[str, Any],
    integrations: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    issue_set = parsed_pr["issue_set"]
    open_file_set = parsed_pr["open_file_set"]
    issue_matches = [it for it in integrations if issue_set.intersection(it["issue_numbers"])]
    file_matches = [
        it for it in integrations
        if open_file_set and it["changed_files"] is not None and open_file_set.intersection(it["changed_files"])
    ]
    matched_by_key: Dict[Tuple[str, int], Dict[str, Any]] = {
        (it["sha"], it["pr_number"]): it for it in (*issue_matches, *file_matches)
    }
    if not matched_by_key:
        return None
    matched_integrations = [matched_by_key[key] for key in sorted(matched_by_key)]
    overlapping_files = sorted({
        path for it in file_matches for path in open_file_set.intersection(it["changed_files"] or [])
    })
    covered_issues = sorted({
        issue for it in issue_matches for issue in issue_set.intersection(it["issue_numbers"])
    })
    return {
        "status": "superseded-by-integration",
        "pr_number": parsed_pr["pr_number"],
        "issue_numbers": covered_issues,
        "overlapping_files": overlapping_files,
        "integrated_commits": [{"sha": it["sha"], "pr_number": it["pr_number"]} for it in matched_integrations],
    }


def diagnose_superseded_integrations(
    open_prs: Sequence[Mapping[str, Any]],
    integrated_commits: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Diagnose open PRs superseded by integrated Issues or overlapping files."""
    report: Dict[str, Any] = {
        "status": "complete",
        "matches": [],
        "invalid_open_prs": [],
        "invalid_integrated_commits": [],
    }
    if not _valid_sequence(open_prs):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({"index": None, "reason": "open_prs must be a sequence"})
        return report
    if not _valid_sequence(integrated_commits):
        report["status"] = "incomplete"
        report["invalid_integrated_commits"].append({"index": None, "reason": "integrated_commits must be a sequence"})
        return report

    integrations: List[Dict[str, Any]] = []
    for index, item in enumerate(integrated_commits):
        parsed, reason = _parse_integrated_commit_entry(item)
        if parsed is None:
            report["invalid_integrated_commits"].append({"index": index, "reason": reason})
        else:
            integrations.append(parsed)

    for index, item in enumerate(open_prs):
        parsed_pr, reason = _parse_open_pr_entry(item)
        if parsed_pr is None:
            report["invalid_open_prs"].append({"index": index, "reason": reason})
            continue
        match = _match_open_pr_against_integrations(parsed_pr, integrations)
        if match is not None:
            report["matches"].append(match)

    if report["invalid_open_prs"] or report["invalid_integrated_commits"]:
        report["status"] = "incomplete"
    return report


def _is_valid_release_branch_date(branch: str) -> bool:
    """Return whether a release branch suffix is a real YYYY-MM-DD calendar date."""
    try:
        datetime.strptime(branch.removeprefix("release/"), "%Y-%m-%d")
    except ValueError:
        return False
    return True

def diagnose_nonstandard_pr_bases(
    open_prs: Sequence[Mapping[str, Any]],
    today_branch: str,
) -> Dict[str, Any]:
    """Diagnose open PRs targeting neither main nor today's release branch.

    The function is pure and accepts only already-fetched PR metadata.
    Missing or malformed baseRefName values are reported as incomplete,
    never silently treated as an allowed base.
    """

    report: Dict[str, Any] = {
        "status": "complete",
        "diagnostics": [],
        "invalid_open_prs": [],
    }

    if (
        not isinstance(today_branch, str)
        or re.fullmatch(
            r"release/[0-9]{4}-[0-9]{2}-[0-9]{2}",
            today_branch,
        ) is None
        or _is_valid_release_branch_date(today_branch) is False
    ):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({
            "index": None,
            "reason": "today_branch must match release/YYYY-MM-DD",
        })
        return report

    if (
        not isinstance(open_prs, Sequence)
        or isinstance(open_prs, (str, bytes, bytearray))
    ):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({
            "index": None,
            "reason": "open_prs must be a sequence",
        })
        return report

    expected_bases = ["main", today_branch]

    for index, item in enumerate(open_prs):
        if not isinstance(item, Mapping):
            report["invalid_open_prs"].append({
                "index": index,
                "reason": "open PR must be a mapping",
            })
            continue

        pr_number = item.get("number")
        base_ref = item.get("baseRefName")

        if not _is_strict_int(pr_number) or pr_number <= 0:
            reason = "missing or invalid PR number"
        elif not isinstance(base_ref, str) or not base_ref.strip():
            reason = "missing or invalid baseRefName"
        else:
            reason = ""

        if reason:
            report["invalid_open_prs"].append({
                "index": index,
                "reason": reason,
            })
            continue

        base_ref = base_ref.strip()

        if base_ref in expected_bases:
            continue

        report["diagnostics"].append({
            "status": "nonstandard-base",
            "pr_number": pr_number,
            "baseRefName": base_ref,
            "expected_bases": expected_bases,
        })

    if report["invalid_open_prs"]:
        report["status"] = "incomplete"

    return report


def _extract_issue_numbers(issue_refs: Sequence[Any]) -> List[int]:
    return [
        issue["number"]
        for issue in (issue_refs or [])
        if isinstance(issue, dict) and isinstance(issue.get("number"), int) and not isinstance(issue.get("number"), bool)
    ]


def _extract_changed_files(entries: Sequence[Any]) -> List[str]:
    return [
        entry["path"]
        for entry in (entries or [])
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    ]


def _normalize_open_pr_item(item: Any) -> Any:
    if not isinstance(item, dict):
        return item
    return {
        **item,
        "issue_numbers": _extract_issue_numbers(item.get("closingIssuesReferences") or []),
        "changed_files": _extract_changed_files(item.get("files") or []),
    }


def _build_integrated_diag_record(item: Dict[str, Any]) -> Dict[str, Any]:
    meta = item.get("pr_meta") or {}
    commit = item.get("commit") or {}
    return {
        "sha": str(commit.get("sha") or "") if isinstance(commit, dict) else "",
        "pr_number": item.get("pr_number"),
        "issue_numbers": _extract_issue_numbers(meta.get("closingIssuesReferences") or []),
        "changed_files": _extract_changed_files(meta.get("files") or []),
    }


def _emit_integration_diagnostics_impl(
    gh: Any,
    verified_integrated: Sequence[Dict[str, Any]],
    today_branch: str,
    *,
    diagnose_superseded_fn: Callable[..., Dict[str, Any]],
    diagnose_nonstandard_fn: Callable[..., Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Emit best-effort, read-only diagnostics without changing release eligibility."""
    open_prs: Optional[List[Any]] = None
    open_prs_error: Optional[str] = None
    try:
        open_prs = [_normalize_open_pr_item(item) for item in gh.list_open_prs_for_diagnostics()]
    except Exception as exc:
        open_prs_error = f"{type(exc).__name__}: {exc}"

    integrated_records = [_build_integrated_diag_record(item) for item in verified_integrated]
    superseded = diagnose_superseded_fn(open_prs, integrated_records)
    nonstandard = diagnose_nonstandard_fn(open_prs, today_branch)
    if open_prs_error:
        for report in (superseded, nonstandard):
            report["status"] = "incomplete"
            report["open_prs_error"] = open_prs_error
    for name, report in (("superseded_integrations", superseded), ("nonstandard_pr_bases", nonstandard)):
        print(
            f"[release-train] integration diagnostic: "
            f"{json.dumps({'diagnostic': name, **report}, ensure_ascii=False, sort_keys=True)}",
            file=sys.stderr,
        )
    return {"superseded_integrations": superseded, "nonstandard_pr_bases": nonstandard}


def parse_pr_labels(raw_labels: Any, num: int) -> List[str]:
    if raw_labels is None:
        return []
    if not isinstance(raw_labels, list):
        raise ValueError(f"Malformed labels for PR #{num}: expected list or null")
    labels: List[str] = []
    for index, label in enumerate(raw_labels):
        if not isinstance(label, dict) or not isinstance(label.get("name"), str):
            raise ValueError(f"Malformed label at index {index} for PR #{num}: expected object with string name")
        labels.append(label["name"])
    return labels


def _parse_pr_check_runs(raw_checks: Any, num: int) -> Dict[str, str]:
    items = [] if raw_checks is None else raw_checks
    if not isinstance(items, list):
        raise ValueError(f"Malformed statusCheckRollup for PR #{num}: expected list or null")
    checks: Dict[str, str] = {}
    for index, c in enumerate(items):
        if not isinstance(c, dict):
            raise ValueError(f"Malformed statusCheckRollup entry at index {index} for PR #{num}: expected object")
        name = c.get("name") or c.get("context") or ""
        if name:
            checks[name] = (c.get("conclusion") or c.get("state") or "").lower()
    return checks


def _parse_pr_comments(raw_comments: Any, num: int) -> List[str]:
    items = [] if raw_comments is None else raw_comments
    if not isinstance(items, list):
        raise ValueError(f"Malformed comments for PR #{num}: expected list or null")
    for index, comment in enumerate(items):
        if not isinstance(comment, dict):
            raise ValueError(f"Malformed comment entry at index {index} for PR #{num}: expected object")
        if comment.get("body") is not None and not isinstance(comment.get("body"), str):
            raise ValueError(f"Malformed comment body at index {index} for PR #{num}: expected string or null")
    return [c.get("body") or "" for c in items]


def parse_pr_enrichment_details(num: int, item: Dict[str, Any], details: Any) -> Tuple[Dict[str, str], List[str]]:
    if not isinstance(details, dict):
        raise ValueError(f"Malformed enrichment payload for PR #{num}: expected object")
    if "headRefOid" in details:
        detail_head_sha = details["headRefOid"]
        if not isinstance(detail_head_sha, str):
            raise ValueError(f"Malformed headRefOid for PR #{num}: expected string when present")
        if detail_head_sha:
            item["headRefOid"] = detail_head_sha
    return (
        _parse_pr_check_runs(details.get("statusCheckRollup"), num),
        _parse_pr_comments(details.get("comments"), num),
    )
