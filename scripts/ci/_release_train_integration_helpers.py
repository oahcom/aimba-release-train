"""Private stdlib-only helpers for release_train_integration audit and PR diagnostics."""
from __future__ import annotations

from datetime import date, datetime
import json
import math
import os
import posixpath
import re
import subprocess
import sys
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
from release_train_convergence import HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS
from release_train_common import extract_pr_metadata_entries
_OWNER_REJECT_ISOLATION_MARKER = "aimba-owner-reject-isolation"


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


def _extract_pr_label_names(meta: Any) -> Optional[List[str]]:
    """Return validated REST/GraphQL label names, or None for malformed metadata."""
    if not isinstance(meta, Mapping):
        return None
    labels = extract_pr_metadata_entries(meta, "labels")
    if labels is None:
        return None
    names: List[str] = []
    for entry in labels:
        name = entry.get("name") if isinstance(entry, Mapping) else entry
        if not isinstance(name, str):
            return None
        names.append(name.strip().lower())
    return names


def _owner_reject_isolation_comment_state(meta: Any) -> Optional[bool]:
    """Return marker presence; None means the comment container is malformed."""
    if not isinstance(meta, Mapping):
        return None
    comments = extract_pr_metadata_entries(meta, "comments", missing_ok=True)
    if comments is None:
        return None
    found = False
    for comment in comments:
        body = comment.get("body") if isinstance(comment, Mapping) else comment
        if not isinstance(body, str):
            return None
        found = found or _OWNER_REJECT_ISOLATION_MARKER in body.lower()
    return found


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


def _has_hard_non_convergeable_label(rec: Mapping[str, Any]) -> bool:
    meta = rec.get("pr_meta")
    label_names = _extract_pr_label_names(meta)
    if label_names is None:
        return True
    if any(name in _HARD_NON_CONVERGEABLE_LABELS for name in label_names):
        return True
    comment_state = _owner_reject_isolation_comment_state(meta)
    return comment_state is None or comment_state


def _match_verified_attestor(
    target_sha: str,
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    repo_dir: str,
) -> Optional[int]:
    if not _LOWER_HEX40_RE.fullmatch(target_sha):
        return None
    for pr_num, attest_sha, attested_set in attestors:
        if target_sha in attested_set and _is_strict_git_ancestor(repo_dir, target_sha, attest_sha):
            return pr_num
    return None


def _promote_attested_blocked_records(
    blocked_attestors: Sequence[Dict[str, Any]],
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    *,
    repo_dir: str,
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
) -> List[Dict[str, Any]]:
    """Promote blocked/ejected commits explicitly converged by a later verified PR attestation."""
    if not (blocked_attestors and attestors):
        return []
    promoted: List[Dict[str, Any]] = []
    for rec in blocked_attestors:
        if _has_hard_non_convergeable_label(rec):
            continue
        commit = rec.get("commit")
        b_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        matched_pr = _match_verified_attestor(b_sha, attestors, repo_dir)
        if matched_pr is None:
            continue
        upgraded = dict(rec)
        upgraded.pop("reason", None)
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    return promoted


def apply_retroactive_pr_attestations(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    commit_order: Mapping[str, int],
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
    blocked_attestors: Sequence[Dict[str, Any]] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified historical commits covered by a later verified merged PR attestation."""
    if not (repo_dir and ((unverified and (verified or blocked_attestors)) or (blocked_attestors and verified))):
        return list(verified), list(unverified)
    ejected_attestors = _collect_verified_attestors(blocked_attestors, repo_dir=repo_dir) if blocked_attestors else []
    attestors = _collect_verified_attestors(verified, repo_dir=repo_dir) if verified else []
    if not attestors and not ejected_attestors:
        return list(verified), list(unverified)
    promoted: List[Dict[str, Any]] = _promote_attested_blocked_records(
        blocked_attestors,
        attestors,
        repo_dir=repo_dir,
        append_verified_via_fn=append_verified_via_fn,
    )
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        if rec.get("metadata_validation_error"):
            remaining.append(rec)
            continue
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        is_bare_commit = rec.get("pr_number") is None
        ejected_by: Optional[int] = None
        if is_bare_commit and ejected_attestors and _LOWER_HEX40_RE.fullmatch(u_sha):
            ejected_by = _match_verified_attestor(u_sha, ejected_attestors, repo_dir)
        if ejected_by is not None:
            print(
                f"INFO: skipping bare commit {u_sha[:12]} retroactively attested by blocked/ejected PR #{ejected_by}",
                file=sys.stderr,
            )
            continue
        matched_pr = _match_verified_attestor(u_sha, attestors, repo_dir)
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


MERGE_AUDIT_TIMEOUT_ENV = "AIMBA_MERGE_AUDIT_TIMEOUT_SECONDS"
DEFAULT_MERGE_AUDIT_TIMEOUT_SECONDS = 60.0
MAX_MERGE_AUDIT_TIMEOUT_SECONDS = 300.0
_HEX40_ASCII_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX40_BYTES_RE = re.compile(rb"^[0-9a-fA-F]{40}$")
_ALLOWED_DIFF_TREE_STATUSES = frozenset({b"A", b"M", b"D", b"T"})


def resolve_merge_audit_timeout(
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve bounded subprocess timeout for merge-convergence audit (fail-closed)."""
    source = os.environ if env is None else env
    raw = str(source.get(MERGE_AUDIT_TIMEOUT_ENV, "")).strip()
    if not raw:
        return DEFAULT_MERGE_AUDIT_TIMEOUT_SECONDS
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"invalid {MERGE_AUDIT_TIMEOUT_ENV}: {raw!r}") from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_MERGE_AUDIT_TIMEOUT_SECONDS:
        raise ValueError(
            f"{MERGE_AUDIT_TIMEOUT_ENV} out of bounds (0, {MAX_MERGE_AUDIT_TIMEOUT_SECONDS}]: {raw!r}"
        )
    return val


def _run_git_bytes(
    repo_dir: str,
    args: Sequence[bytes | str],
    *,
    timeout: float,
) -> subprocess.CompletedProcess[bytes]:
    cmd: List[bytes] = [b"git"]
    for arg in args:
        cmd.append(arg if isinstance(arg, bytes) else arg.encode("utf-8"))
    return subprocess.run(
        cmd,
        cwd=repo_dir,
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def _parse_merge_tree_output(
    stdout: bytes,
    returncode: int,
) -> Optional[Tuple[str, set[bytes]]]:
    """Parse `git merge-tree --write-tree -z --name-only` output fail-closed."""
    parts = stdout.split(b"\x00")
    if not parts or not _HEX40_BYTES_RE.fullmatch(parts[0]):
        return None
    merged_tree = parts[0].decode("ascii").lower()
    if returncode == 0:
        return merged_tree, set()
    if returncode != 1:
        return None
    try:
        sep_idx = parts.index(b"", 1)
    except ValueError:
        return None
    conflicts = {p for p in parts[1:sep_idx] if p}
    if not conflicts:
        return None
    return merged_tree, conflicts


def _diff_tree_paths_within(
    repo_dir: str,
    merged_tree: str,
    cur_tree: str,
    allowed_paths: set[bytes],
    *,
    timeout: float,
) -> bool:
    """Return True iff every path differing between merged_tree and cur_tree is in allowed_paths."""
    diff = _run_git_bytes(
        repo_dir,
        ["diff-tree", "-r", "-z", "--no-renames", "--raw", merged_tree, cur_tree],
        timeout=timeout,
    )
    if diff.returncode != 0:
        return False
    raw = diff.stdout
    if not raw:
        return True
    if not raw.endswith(b"\x00"):
        return False
    tokens = raw[:-1].split(b"\x00")
    if len(tokens) % 2 != 0:
        return False
    for idx in range(0, len(tokens), 2):
        header, path = tokens[idx], tokens[idx + 1]
        if not header.startswith(b":") or not path:
            return False
        status = header.rsplit(b" ", 1)[-1]
        if status not in _ALLOWED_DIFF_TREE_STATUSES:
            return False
        if path not in allowed_paths:
            return False
    return True


def _tree_entry_state(
    repo_dir: str,
    rev: str,
    path: bytes,
    *,
    timeout: float,
) -> Optional[Tuple[bytes, bytes, bytes]]:
    """Return exact (mode, obj_type, sha_lower) for literal path at rev, or None if absent."""
    res = _run_git_bytes(
        repo_dir,
        [b"ls-tree", b"-z", rev.encode("ascii"), b"--", b":(literal)" + path],
        timeout=timeout,
    )
    if res.returncode != 0:
        raise ValueError(f"git ls-tree failed for {rev}")
    raw = res.stdout
    if not raw:
        return None
    if not raw.endswith(b"\x00"):
        raise ValueError("unterminated git ls-tree -z output")
    entries = raw[:-1].split(b"\x00")
    if len(entries) != 1 or b"	" not in entries[0]:
        raise ValueError("unexpected git ls-tree entry count or format")
    meta, found_path = entries[0].split(b"	", 1)
    if found_path != path:
        raise ValueError("git ls-tree returned non-exact path")
    cols = meta.split(b" ")
    if len(cols) != 3 or not _HEX40_BYTES_RE.fullmatch(cols[2]):
        raise ValueError("malformed git ls-tree metadata")
    return cols[0], cols[1], cols[2].lower()


def is_clean_main_convergence_merge(
    commit_sha: str,
    *,
    repo_dir: str | None,
    main_sha: str | None,
) -> bool:
    """Return True iff commit_sha is a fail-closed verified 2-parent merge from main into release."""
    if not (
        repo_dir
        and commit_sha
        and main_sha
        and _HEX40_ASCII_RE.fullmatch(commit_sha)
        and _HEX40_ASCII_RE.fullmatch(main_sha)
    ):
        return False
    try:
        timeout = resolve_merge_audit_timeout()
        parents = _run_git_bytes(
            repo_dir,
            ["rev-list", "--parents", "-n", "1", commit_sha],
            timeout=timeout,
        )
        if parents.returncode != 0:
            return False
        fields = [tok.decode("ascii") for tok in parents.stdout.split()]
        if (
            len(fields) != 3
            or not all(_HEX40_ASCII_RE.fullmatch(f) for f in fields)
            or fields[0].lower() != commit_sha.lower()
            or fields[1].lower() == fields[2].lower()
        ):
            return False
        p1, p2 = fields[1].lower(), fields[2].lower()
        anc = _run_git_bytes(
            repo_dir,
            ["merge-base", "--is-ancestor", p2, main_sha],
            timeout=timeout,
        )
        if anc.returncode != 0:
            return False
        tree_res = _run_git_bytes(
            repo_dir,
            ["rev-parse", "--verify", f"{commit_sha}^{{tree}}"],
            timeout=timeout,
        )
        if tree_res.returncode != 0:
            return False
        cur_tree = tree_res.stdout.strip().decode("ascii").lower()
        if not _HEX40_ASCII_RE.fullmatch(cur_tree):
            return False
        mt = _run_git_bytes(
            repo_dir,
            ["merge-tree", "--write-tree", "-z", "--name-only", p1, p2],
            timeout=timeout,
        )
        parsed = _parse_merge_tree_output(mt.stdout, mt.returncode)
        if parsed is None:
            return False
        merged_tree, conflict_paths = parsed
        if mt.returncode == 0:
            return merged_tree == cur_tree
        if not _diff_tree_paths_within(
            repo_dir, merged_tree, cur_tree, conflict_paths, timeout=timeout
        ):
            return False
        for path in conflict_paths:
            cur_state = _tree_entry_state(repo_dir, cur_tree, path, timeout=timeout)
            p1_state = _tree_entry_state(repo_dir, p1, path, timeout=timeout)
            p2_state = _tree_entry_state(repo_dir, p2, path, timeout=timeout)
            if cur_state not in (p1_state, p2_state):
                return False
        return True
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError):
        return False
