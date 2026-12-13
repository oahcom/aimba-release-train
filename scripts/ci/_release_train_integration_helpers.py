"""Private stdlib-only helpers for release_train_integration audit and PR diagnostics."""
from __future__ import annotations

from datetime import date, datetime
import json
import posixpath
import re
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_RELEASE_BRANCH_DATE_RE = re.compile(r"release/([0-9]{4}-[0-9]{2}-[0-9]{2})")
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_RETROACTIVE_ATTESTATION_MARKER_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:",
    re.IGNORECASE,
)
_RETROACTIVE_ATTESTATION_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\s*:\s*(\{.*?\})\s*-->",
    re.DOTALL,
)
_ALLOWED_ATTESTATION_KEYS = frozenset({"version", "attested_commits", "reason"})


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


def parse_retroactive_attestation_commits(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex commit SHAs from immutable commit-message attestation blocks.

    Fail-Closed: scans all ``aimba-retroactive-attestation`` declarations (including
    non-JSON, non-``{...}``, or truncated blocks) and returns an empty frozenset if
    any declaration in ``carrier`` is malformed, has unsupported keys/version, or
    contains a non-40-lowercase-hex SHA.
    """
    if not isinstance(carrier, str) or "aimba-retroactive-attestation" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    marker_matches = _RETROACTIVE_ATTESTATION_MARKER_RE.findall(cleaned)
    if not marker_matches:
        return frozenset()
    matches = _RETROACTIVE_ATTESTATION_RE.findall(cleaned)
    if len(matches) != len(marker_matches):
        return frozenset()
    attested: set[str] = set()
    for raw_json in matches:
        try:
            data = json.loads(raw_json)
        except (ValueError, TypeError):
            return frozenset()
        if not isinstance(data, dict):
            return frozenset()
        keys = set(data.keys())
        if not ({"version", "attested_commits"} <= keys <= _ALLOWED_ATTESTATION_KEYS):
            return frozenset()
        if not _is_strict_int(data.get("version")) or data.get("version") != 1:
            return frozenset()
        if "reason" in data and (not isinstance(data["reason"], str) or not data["reason"].strip()):
            return frozenset()
        commits = data.get("attested_commits")
        if not isinstance(commits, list) or not commits:
            return frozenset()
        for sha in commits:
            if not isinstance(sha, str) or _LOWER_HEX40_RE.fullmatch(sha) is None:
                return frozenset()
            attested.add(sha)
    return frozenset(attested)


def _is_strict_git_ancestor(repo_dir: str, ancestor_sha: str, descendant_sha: str) -> bool:
    if ancestor_sha == descendant_sha:
        return False
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor_sha, descendant_sha],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0


def _read_git_commit_message(repo_dir: str, commit_sha: str) -> Optional[str]:
    try:
        proc = subprocess.run(
            ["git", "show", "-s", "--format=%B", commit_sha],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout


def _is_retroactively_promoted(item: Mapping[str, Any]) -> bool:
    if item.get("attested_by_pr") is not None:
        return True
    verified_via = str(item.get("verified_via") or "")
    methods = {part.strip().lower() for part in verified_via.split("+") if part.strip()}
    return "retroactive_pr_attestation" in methods


def _collect_verified_attestors(
    verified: Sequence[Mapping[str, Any]],
    *,
    repo_dir: Optional[str] = None,
) -> List[Tuple[int, str, frozenset[str]]]:
    attestors: List[Tuple[int, str, frozenset[str]]] = []
    for item in verified:
        if _is_retroactively_promoted(item):
            continue
        pr_num = item.get("pr_number")
        meta = item.get("pr_meta")
        commit = item.get("commit")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not (_is_strict_int(pr_num) and pr_num > 0 and isinstance(meta, Mapping) and _LOWER_HEX40_RE.fullmatch(v_sha)):
            continue
        merge_obj = meta.get("mergeCommit")
        merge_sha = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
        if str(meta.get("state") or "").upper() != "MERGED" or not meta.get("mergedAt") or merge_sha != v_sha:
            continue
        raw_message = commit.get("message") if isinstance(commit, Mapping) else None
        if isinstance(raw_message, str) and raw_message.strip():
            commit_message: Optional[str] = raw_message
        elif repo_dir:
            commit_message = _read_git_commit_message(repo_dir, v_sha)
        else:
            commit_message = None
        attested = parse_retroactive_attestation_commits(commit_message)
        if attested:
            attestors.append((pr_num, v_sha, attested))
    return attestors


def apply_retroactive_pr_attestations(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    commit_order: Mapping[str, int],
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified historical commits covered by a later verified merged PR attestation."""
    if not (unverified and verified and repo_dir):
        return list(verified), list(unverified)
    attestors = _collect_verified_attestors(verified, repo_dir=repo_dir)
    if not attestors:
        return list(verified), list(unverified)
    promoted: List[Dict[str, Any]] = []
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        matched_pr: Optional[int] = None
        if _LOWER_HEX40_RE.fullmatch(u_sha):
            for pr_num, attest_sha, attested_set in attestors:
                if u_sha in attested_set and _is_strict_git_ancestor(repo_dir, u_sha, attest_sha):
                    matched_pr = pr_num
                    break
        if matched_pr is None:
            remaining.append(rec)
            continue
        upgraded = dict(rec)
        upgraded.pop("reason", None)
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    if not promoted:
        return list(verified), remaining
    combined = list(verified) + promoted
    combined.sort(key=lambda item: commit_order.get(
        str((item.get("commit") or {}).get("sha") or "").strip().lower()
        if isinstance(item.get("commit"), Mapping) else "",
        len(commit_order),
    ))
    return combined, remaining
