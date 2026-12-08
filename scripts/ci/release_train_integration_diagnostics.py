"""Read-only integration diagnostics: superseded PR detection and nonstandard base checks."""
from __future__ import annotations

from datetime import datetime
import posixpath
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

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
