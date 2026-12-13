"""Private stdlib-only helpers for release_train_integration audit and PR diagnostics."""
from __future__ import annotations

from datetime import date, datetime
import posixpath
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_integration_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_integration_helpers", sys.modules[__name__])

_RELEASE_BRANCH_DATE_RE = re.compile(r"release/([0-9]{4}-[0-9]{2}-[0-9]{2})")


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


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


def _is_valid_release_branch_date(branch: str) -> bool:
    """Return whether a release branch suffix is a real YYYY-MM-DD calendar date."""
    try:
        datetime.strptime(branch.removeprefix("release/"), "%Y-%m-%d")
    except ValueError:
        return False
    return True


def find_zero_diff_release_parents(
    fields: Sequence[str],
    cur_tree: str,
    main_sha: str,
    run_fn: Callable[..., Any],
) -> List[str]:
    rel_parents: List[str] = []
    for main_cand, rel in ((fields[1], fields[2]), (fields[2], fields[1])):
        if run_fn("merge-base", "--is-ancestor", main_cand, main_sha).returncode != 0:
            continue
        rt = run_fn("rev-parse", "--verify", f"{rel}^{{tree}}")
        if rt.returncode == 0 and rt.stdout.strip() == cur_tree:
            rel_parents.append(rel)
    return rel_parents


def resolve_pr_via_authoritative_callback(
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Callable[[str], Optional[int]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    contract_violation_fn: Callable[..., Optional[str]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[int], Any, str]:
    resolved = resolve_pr_number(commit_sha)
    if resolved is None:
        return None, None, "no merged PR associated with commit SHA"
    if not is_strict_int_fn(resolved) or resolved <= 0:
        return None, None, f"invalid resolved PR number: {resolved!r}"
    meta = fetch_pr_meta(resolved)
    if not isinstance(meta, Mapping) or meta.get("number") != resolved:
        return (
            None,
            None,
            "reverse-resolved PR metadata is unavailable or does not carry the associated PR number",
        )
    reverse_violation = contract_violation_fn(
        meta, commit_sha, integration_branch,
        verify_ancestor_release_base=verify_ancestor_release_base,
    )
    if reverse_violation is not None:
        return None, None, "reverse-resolved PR metadata rejected: " + reverse_violation
    return resolved, meta, ""


def resolve_audit_pr_fallback(
    commit_sha: str,
    suffix_number: Optional[int],
    violation: str,
    integration_branch: str,
    record: Dict[str, Any],
    *,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Optional[Callable[[str], Optional[int]]],
    fetch_prs_for_commit: Optional[Callable[[str], Any]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    contract_violation_fn: Callable[..., Optional[str]],
    reverse_lookup_fn: Callable[..., Tuple[Optional[int], Any, str]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[int], Any, str]:
    if resolve_pr_number is not None:
        record["pr_number"] = None
        number, meta, lookup_reason = resolve_pr_via_authoritative_callback(
            commit_sha, integration_branch, fetch_pr_meta, resolve_pr_number,
            verify_ancestor_release_base, contract_violation_fn, is_strict_int_fn,
        )
    elif fetch_prs_for_commit is not None:
        number, meta, lookup_reason = reverse_lookup_fn(
            fetch_prs_for_commit(commit_sha), commit_sha,
            str(integration_branch or ""), fetch_pr_meta,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
    else:
        number, meta, lookup_reason = None, None, "no authoritative commit-to-PR resolver is configured"
    if number is not None:
        record["pr_number"] = number
        return number, meta, ""
    reason = (
        f"commit subject has no (#PR) reference; reverse lookup: {lookup_reason}"
        if suffix_number is None
        else f"{violation}; reverse lookup: {lookup_reason}"
    )
    return None, None, reason


def evaluate_evidence_outcome(outcome: Any) -> Tuple[bool, str]:
    if isinstance(outcome, tuple):
        ok = bool(outcome[0]) if outcome else False
        reason = str(outcome[1]) if len(outcome) > 1 else "evidence rejected"
        return ok, reason
    return False, "evidence verifier returned no decision tuple"


def is_valid_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def is_valid_issue_numbers(value: Any, is_strict_int_fn: Callable[[Any], bool]) -> bool:
    return is_valid_sequence(value) and all(is_strict_int_fn(n) and n > 0 for n in value)


def normalize_changed_files(value: Any) -> Tuple[Optional[List[str]], str]:
    if not is_valid_sequence(value):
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


def _validate_integrated_commit(
    item: Any,
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[Dict[str, Any]], str]:
    if not isinstance(item, Mapping):
        return None, "integrated commit must be a mapping"
    sha = item.get("sha")
    pr_number = item.get("pr_number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not isinstance(sha, str) or not sha.strip():
        reason = "missing or invalid commit SHA"
    elif not is_strict_int_fn(pr_number) or pr_number <= 0:
        reason = "missing or invalid integrated PR number"
    elif not is_valid_issue_numbers(issue_numbers, is_strict_int_fn):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = normalize_changed_files(item.get("changed_files"))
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


def collect_valid_integrations(
    integrated_commits: Sequence[Mapping[str, Any]],
    invalid_out: List[Dict[str, Any]],
    is_strict_int_fn: Callable[[Any], bool],
) -> List[Dict[str, Any]]:
    integrations: List[Dict[str, Any]] = []
    for index, item in enumerate(integrated_commits):
        entry, reason = _validate_integrated_commit(item, is_strict_int_fn)
        if entry is None:
            invalid_out.append({"index": index, "reason": reason})
        else:
            integrations.append(entry)
    return integrations


def _validate_open_pr_item(
    item: Any,
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[Tuple[int, Sequence[int], Optional[List[str]]]], str]:
    if not isinstance(item, Mapping):
        return None, "open PR must be a mapping"
    pr_number = item.get("number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not is_strict_int_fn(pr_number) or pr_number <= 0:
        reason = "missing or invalid PR number"
    elif not is_valid_issue_numbers(issue_numbers, is_strict_int_fn):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = normalize_changed_files(item.get("changed_files"))
        if not reason and files_error:
            reason = files_error
    if reason:
        return None, reason
    return (pr_number, issue_numbers, changed_files), ""


def match_open_pr_against_integrations(
    index: int,
    item: Any,
    integrations: Sequence[Dict[str, Any]],
    invalid_out: List[Dict[str, Any]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Optional[Dict[str, Any]]:
    parsed, reason = _validate_open_pr_item(item, is_strict_int_fn)
    if parsed is None:
        invalid_out.append({"index": index, "reason": reason})
        return None
    pr_number, issue_numbers, changed_files = parsed
    issue_set = set(issue_numbers)
    open_file_set = set(changed_files or [])
    issue_matches = [it for it in integrations if issue_set.intersection(it["issue_numbers"])]
    file_matches = [
        it for it in integrations
        if open_file_set and it["changed_files"] is not None and open_file_set.intersection(it["changed_files"])
    ]
    matched_by_key = {(it["sha"], it["pr_number"]): it for it in issue_matches + file_matches}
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
        "pr_number": pr_number,
        "issue_numbers": covered_issues,
        "overlapping_files": overlapping_files,
        "integrated_commits": [
            {"sha": it["sha"], "pr_number": it["pr_number"]} for it in matched_integrations
        ],
    }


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
