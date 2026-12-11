#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

import posixpath
import inspect
import re
import subprocess
from datetime import date, datetime
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)


_PR_SUBJECT_RE = re.compile(
    r"\(#([1-9][0-9]*)\)[ \t.,;:!?]*\Z"
)


def _invoke_audit_integrated_commits(
    audit_fn: Any, commits: Any, fetch_meta: Any, verify_fn: Any, candidates: Dict[str, Any],
) -> Any:
    """Pass only supported optional audit kwargs while preserving mock side effects."""
    target = getattr(audit_fn, "side_effect", None)
    try:
        params = inspect.signature(target if callable(target) else audit_fn).parameters
    except (TypeError, ValueError):
        kwargs = candidates
    else:
        kwargs = candidates if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()) else {
            k: v for k, v in candidates.items() if k in params and params[k].kind != inspect.Parameter.POSITIONAL_ONLY
        }
    return audit_fn(commits, fetch_meta, verify_fn, **kwargs)


def _append_verified_via(record: Dict[str, Any], method: str) -> None:
    """Preserve every independent verification path without duplicates."""
    current = str(record.get("verified_via") or "")
    methods = current.split("+") if current else []
    if method not in methods:
        methods.append(method)
    record["verified_via"] = "+".join(methods)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def build_integration_protection_payload(
    required_checks: Sequence[str], *, locked: bool = False
) -> Dict[str, Any]:
    """Build the canonical protection payload for a release integration branch."""
    if not required_checks:
        raise ValueError("required_checks must not be empty")
    return {
        "required_status_checks": {
            "strict": True,
            "checks": [{"context": str(check), "app_id": 15368} for check in required_checks],
        },
        "enforce_admins": True,
        "required_pull_request_reviews": None,
        "restrictions": None,
        "required_linear_history": True,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "lock_branch": bool(locked),
    }


def extract_pr_numbers_from_commits(subjects: Sequence[str]) -> List[int]:
    """Extract at most one terminal squash-merge PR number per subject."""
    numbers: List[int] = []

    for subject in subjects:
        text = str(subject or "")
        match = _PR_SUBJECT_RE.search(text)

        if match is not None:
            numbers.append(int(match.group(1)))

    return numbers


def audit_failure_label(record: Mapping[str, Any]) -> str:
    """Render one unverified audit record with its commit and PR identity."""
    commit = record.get("commit")
    sha = str(commit.get("sha") or "") if isinstance(commit, Mapping) else ""
    number = record.get("pr_number")
    pr = f"#{number}" if _is_strict_int(number) and number > 0 else "(-)"
    return f"{sha[:9] or '(no-sha)'} {pr}: {record.get('reason')}"


class IntegrationAuditBlockedError(RuntimeError):
    """Fail-Closed error raised when integrated-commit audit blocks the release train."""

    train_state = "blocked"

    def __init__(self, unverified: Sequence[Mapping[str, Any]], *, message: Optional[str] = None) -> None:
        self.unverified_commits: List[Dict[str, Any]] = [
            {
                "commit_sha": str((rec.get("commit") or {}).get("sha") or "") if isinstance(rec.get("commit"), Mapping) else "",
                "pr_number": rec.get("pr_number"),
                "reason": str(rec.get("reason") or "evidence rejected"),
                "label": audit_failure_label(rec),
            }
            for rec in unverified
        ]
        details = "; ".join(item["label"] for item in self.unverified_commits)
        super().__init__(message or f"Fail-Closed integration-branch evidence audit failed: {details}")


def _commit_subject(commit: Any) -> str:
    if isinstance(commit, str):
        return commit.splitlines()[0] if commit else ""
    if isinstance(commit, Mapping):
        subject = commit.get("subject")
        if subject is not None:
            return str(subject)
        nested = commit.get("commit")
        if isinstance(nested, Mapping):
            return str(nested.get("message") or "").splitlines()[0]
    return ""


_HEX40_RE = re.compile(r"[0-9a-fA-F]{40}")
_RELEASE_BRANCH_DATE_RE = re.compile(r"release/([0-9]{4}-[0-9]{2}-[0-9]{2})")
_BLOCKING_INTEGRATED_LABELS = frozenset({
    "release-ejected",
    "release-train-ejected",
    "do-not-merge",
    "needs-owner-triage",
})


def _has_blocking_label(meta: Any) -> bool:
    """Return True if PR metadata carries an ejected or blocking label."""
    if not isinstance(meta, Mapping):
        return False
    labels = meta.get("labels")
    if not isinstance(labels, Sequence) or isinstance(labels, (str, bytes, bytearray)):
        return False
    for entry in labels:
        name = entry.get("name") if isinstance(entry, Mapping) else entry
        if isinstance(name, str) and name.strip() in _BLOCKING_INTEGRATED_LABELS:
            return True
    return False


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
    """Return the first violated provenance condition, else ``None``.

    The same four conditions gate both the terminal-suffix path and the
    commit-to-PR reverse-lookup path:
      1. the PR is merged (``state`` is ``closed`` or ``MERGED``, with a
         merge timestamp);
      2. the PR base is the audited integration branch (or a strictly earlier
         valid ``release/YYYY-MM-DD`` branch proven by git ancestry);
      3. the PR publishes a well-formed squash merge commit SHA (a
         rebase-merged PR carries none and therefore never matches);
      4. the PR merge commit SHA exactly equals the integrated commit SHA.
         No replay, patch-id, or operator-waiver fallback can relax this identity.
    """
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


def _reverse_lookup_pr_meta(
    candidates: Any,
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Tuple[Optional[int], Any, str]:
    """Resolve exactly one PR satisfying the same contract as the suffix path."""
    if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes, bytearray)):
        return None, None, "reverse PR lookup returned an invalid response"
    matches: List[int] = []
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            continue
        number = candidate.get("number")
        if not _is_strict_int(number) or number <= 0:
            continue
        if _integration_contract_violation(
            _rest_pull_as_pr_meta(candidate), commit_sha, integration_branch,
            verify_ancestor_release_base=verify_ancestor_release_base,
        ) is None:
            matches.append(number)
    if len(matches) != 1:
        return None, None, (
            "reverse PR lookup was ambiguous or empty "
            f"(strict matches={len(matches)})"
        )
    meta = fetch_pr_meta(matches[0])
    if not isinstance(meta, Mapping) or meta.get("number") != matches[0]:
        return None, None, (
            "reverse-resolved PR metadata is unavailable or "
            "does not carry the associated PR number"
        )
    violation = _integration_contract_violation(
        meta, commit_sha, integration_branch,
        verify_ancestor_release_base=verify_ancestor_release_base,
    )
    if violation is not None:
        return None, None, f"reverse-resolved PR metadata rejected: {violation}"
    return matches[0], meta, ""


def _zero_diff_bridge_release_parent(
    commit_sha: str, *, repo_dir: str | None, main_sha: str | None, integration_branch: str,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
) -> Optional[str]:
    """Return earlier release/* parent SHA iff commit_sha is a 2-parent zero-diff bridge merge."""
    target_date = _parse_release_branch_date(integration_branch)
    if not (repo_dir and main_sha and _HEX40_RE.fullmatch(main_sha) and target_date and verify_ancestor_release_base and list_earlier_release_bases):
        return None
    run = lambda *a: subprocess.run(["git", *a], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    parents = run("rev-list", "--parents", "-n", "1", commit_sha)
    fields = parents.stdout.split() if parents.returncode == 0 else []
    if len(fields) != 3 or fields[0].lower() != commit_sha.lower() or fields[1] == fields[2]:
        return None
    p = run("rev-parse", "--verify", f"{commit_sha}^{{tree}}")
    cur_tree = p.stdout.strip() if p.returncode == 0 else ""
    if _HEX40_RE.fullmatch(cur_tree) is None:
        return None
    rel_parents = [
        rel for main_cand, rel in ((fields[1], fields[2]), (fields[2], fields[1]))
        if run("merge-base", "--is-ancestor", main_cand, main_sha).returncode == 0
        and (rt := run("rev-parse", "--verify", f"{rel}^{{tree}}")).returncode == 0 and rt.stdout.strip() == cur_tree
    ]
    if not rel_parents:
        return None
    earlier = [b for b in list_earlier_release_bases() if (d := _parse_release_branch_date(b)) and d < target_date]
    return next((rel for rel in rel_parents if any(verify_ancestor_release_base(base, rel)[0] for base in earlier)), None)


def _is_clean_main_convergence_merge(
    commit_sha: str, *, repo_dir: str | None, main_sha: str | None,
) -> bool:
    """Return True iff commit_sha is a clean 2-parent merge of an ancestor of main into release."""
    if not (repo_dir and main_sha and _HEX40_RE.fullmatch(main_sha)):
        return False
    run = lambda *a: subprocess.run(["git", *a], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    parents = run("rev-list", "--parents", "-n", "1", commit_sha)
    fields = parents.stdout.split() if parents.returncode == 0 else []
    if len(fields) != 3 or fields[0].lower() != commit_sha.lower() or fields[1] == fields[2]:
        return False
    if run("merge-base", "--is-ancestor", fields[2], main_sha).returncode != 0:
        return False
    cc = run("show", "--cc", "--format=", commit_sha)
    return cc.returncode == 0 and not cc.stdout.strip()


def audit_integrated_commits(
    commits: Sequence[Any],
    fetch_pr_meta: Callable[[int], Any],
    verify_evidence: Callable[[Any], Any],
    *,
    repo_dir: str | None = None,
    fetch_commit: Callable[[str], Any] | None = None,
    fetch_prs_for_commit: Callable[[str], Any] | None = None,
    resolve_pr_number: Callable[[str], Optional[int]] | None = None,
    integration_branch: str,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    main_sha: str | None = None,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fail-closed audit of one squash PR per integrated commit.

    The PR number is extracted only from the terminal GitHub squash-merge
    suffix when it resolves to a merged PR for this commit. Otherwise, an
    optional commit-to-PR reverse lookup must identify exactly one merged PR
    on the audited integration branch. Both paths run the identical
    four-condition provenance contract before review evidence is consulted.
    """
    verified: List[Dict[str, Any]] = []
    unverified: List[Dict[str, Any]] = []

    for commit in commits:
        subject = _commit_subject(commit)
        numbers = extract_pr_numbers_from_commits([subject])

        # One squash commit represents one PR. A terminal (#N) is only a
        # candidate; if it is an Issue or otherwise does not bind to this
        # merge commit, use GitHub's authoritative reverse association.
        number = numbers[0] if numbers else None
        record: Dict[str, Any] = {
            "commit": commit,
            "pr_number": number,
        }

        try:
            commit_sha = (
                str(commit.get("sha") or "")
                if isinstance(commit, Mapping)
                else ""
            )

            if _HEX40_RE.fullmatch(commit_sha) is None:
                record["reason"] = "integrated commit SHA is missing or invalid"
                unverified.append(record)
                continue

            if _zero_diff_bridge_release_parent(
                commit_sha, repo_dir=repo_dir, main_sha=main_sha, integration_branch=integration_branch,
                list_earlier_release_bases=list_earlier_release_bases,
                verify_ancestor_release_base=verify_ancestor_release_base,
            ) is not None:
                continue

            if _is_clean_main_convergence_merge(
                commit_sha, repo_dir=repo_dir, main_sha=main_sha,
            ):
                continue

            meta = fetch_pr_meta(number) if number is not None else None
            if (
                number is not None
                and isinstance(meta, Mapping)
                and meta.get("number") != number
            ):
                violation = (
                    f"PR metadata returned for #{meta.get('number')} "
                    f"does not match requested #{number}"
                )
            else:
                violation = _integration_contract_violation(
                    meta, commit_sha, integration_branch,
                    verify_ancestor_release_base=verify_ancestor_release_base,
                )
            if violation is not None:
                suffix_number = number
                if resolve_pr_number is not None:
                    record["pr_number"] = None
                    resolved = resolve_pr_number(commit_sha)
                    if resolved is None:
                        number, meta, lookup_reason = None, None, (
                            "no merged PR associated with commit SHA"
                        )
                    elif not _is_strict_int(resolved) or resolved <= 0:
                        number, meta, lookup_reason = None, None, (
                            f"invalid resolved PR number: {resolved!r}"
                        )
                    else:
                        number = resolved
                        meta = fetch_pr_meta(number)
                        if not isinstance(meta, Mapping) or meta.get("number") != number:
                            number, meta, lookup_reason = None, None, (
                                "reverse-resolved PR metadata is unavailable or "
                                "does not carry the associated PR number"
                            )
                        else:
                            reverse_violation = _integration_contract_violation(
                                meta, commit_sha, integration_branch,
                                verify_ancestor_release_base=verify_ancestor_release_base,
                            )
                            if reverse_violation is not None:
                                number, meta, lookup_reason = None, None, (
                                    "reverse-resolved PR metadata rejected: "
                                    + reverse_violation
                                )
                            else:
                                lookup_reason = ""
                elif fetch_prs_for_commit is not None:
                    number, meta, lookup_reason = _reverse_lookup_pr_meta(
                        fetch_prs_for_commit(commit_sha), commit_sha,
                        str(integration_branch or ""), fetch_pr_meta,
                        verify_ancestor_release_base=verify_ancestor_release_base,
                    )
                else:
                    number, meta, lookup_reason = None, None, (
                        "no authoritative commit-to-PR resolver is configured"
                    )
                if number is None:
                    record["pr_number"] = None
                    record["reason"] = (
                        "commit subject has no (#PR) reference; "
                        f"reverse lookup: {lookup_reason}"
                        if suffix_number is None
                        else f"{violation}; reverse lookup: {lookup_reason}"
                    )
                    unverified.append(record)
                    continue
                record["pr_number"] = number

            merge_obj = meta.get("mergeCommit")
            merge_sha = str(merge_obj.get("oid") or "")
            record["pr_meta"] = meta

            if _has_blocking_label(meta):
                continue

            verify_meta = dict(meta) if isinstance(meta, Mapping) else meta
            if isinstance(verify_meta, dict):
                verify_meta["_integration_commit_sha"] = commit_sha
            outcome = verify_evidence(verify_meta)

            if isinstance(outcome, tuple):
                ok = bool(outcome[0]) if outcome else False
                reason = (
                    str(outcome[1])
                    if len(outcome) > 1
                    else "evidence rejected"
                )
            else:
                ok = False
                reason = "evidence verifier returned no decision tuple"

            if ok:
                if "verified_via=rebase_tree_equivalence" in reason:
                    _append_verified_via(record, "rebase_tree_equivalence")
                verified.append(record)
            else:
                record["reason"] = reason
                unverified.append(record)

        except Exception as exc:
            if type(exc).__name__ == "UnsupportedGitVersionError":
                raise
            # Any metadata, identity, or evidence error remains fail-closed.
            record["reason"] = f"audit error: {exc}"
            unverified.append(record)

    return verified, unverified



def diagnose_superseded_integrations(
    open_prs: Sequence[Mapping[str, Any]],
    integrated_commits: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Diagnose open PRs superseded by integrated Issues or overlapping files.

    changed_files is optional for backward compatibility. When supplied, it
    must be a sequence of repository-relative file paths; paths are normalized
    before intersection. The function performs no I/O.
    """
    report: Dict[str, Any] = {
        "status": "complete",
        "matches": [],
        "invalid_open_prs": [],
        "invalid_integrated_commits": [],
    }

    def valid_sequence(value: Any) -> bool:
        return isinstance(value, Sequence) and not isinstance(
            value, (str, bytes, bytearray)
        )

    def valid_issue_numbers(value: Any) -> bool:
        return valid_sequence(value) and all(
            _is_strict_int(number) and number > 0 for number in value
        )

    def normalize_changed_files(value: Any) -> Tuple[Optional[List[str]], str]:
        if not valid_sequence(value):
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

    if not valid_sequence(open_prs):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({
            "index": None, "reason": "open_prs must be a sequence",
        })
        return report
    if not valid_sequence(integrated_commits):
        report["status"] = "incomplete"
        report["invalid_integrated_commits"].append({
            "index": None, "reason": "integrated_commits must be a sequence",
        })
        return report

    integrations: List[Dict[str, Any]] = []
    for index, item in enumerate(integrated_commits):
        if not isinstance(item, Mapping):
            report["invalid_integrated_commits"].append({
                "index": index, "reason": "integrated commit must be a mapping",
            })
            continue
        sha = item.get("sha")
        pr_number = item.get("pr_number")
        issue_numbers = item.get("issue_numbers")
        if not isinstance(sha, str) or not sha.strip():
            reason = "missing or invalid commit SHA"
        elif not _is_strict_int(pr_number) or pr_number <= 0:
            reason = "missing or invalid integrated PR number"
        elif not valid_issue_numbers(issue_numbers):
            reason = "missing or invalid issue_numbers"
        else:
            reason = ""
        changed_files: Optional[List[str]] = None
        if "changed_files" in item:
            changed_files, files_error = normalize_changed_files(item.get("changed_files"))
            if not reason and files_error:
                reason = files_error
        if reason:
            report["invalid_integrated_commits"].append({
                "index": index, "reason": reason,
            })
            continue
        integrations.append({
            "sha": sha.strip(),
            "pr_number": pr_number,
            "issue_numbers": sorted(set(issue_numbers)),
            "changed_files": changed_files,
        })

    for index, item in enumerate(open_prs):
        if not isinstance(item, Mapping):
            report["invalid_open_prs"].append({
                "index": index, "reason": "open PR must be a mapping",
            })
            continue
        pr_number = item.get("number")
        issue_numbers = item.get("issue_numbers")
        if not _is_strict_int(pr_number) or pr_number <= 0:
            reason = "missing or invalid PR number"
        elif not valid_issue_numbers(issue_numbers):
            reason = "missing or invalid issue_numbers"
        else:
            reason = ""
        changed_files: Optional[List[str]] = None
        if "changed_files" in item:
            changed_files, files_error = normalize_changed_files(item.get("changed_files"))
            if not reason and files_error:
                reason = files_error
        if reason:
            report["invalid_open_prs"].append({
                "index": index, "reason": reason,
            })
            continue

        issue_set = set(issue_numbers)
        open_file_set = set(changed_files or [])
        issue_matches = [
            integration for integration in integrations
            if issue_set.intersection(integration["issue_numbers"])
        ]
        file_matches = [
            integration for integration in integrations
            if open_file_set and integration["changed_files"] is not None
            and open_file_set.intersection(integration["changed_files"])
        ]
        matched_by_key: Dict[Tuple[str, int], Dict[str, Any]] = {}
        for integration in issue_matches + file_matches:
            matched_by_key[(integration["sha"], integration["pr_number"])] = integration
        if not matched_by_key:
            continue

        matched_integrations = [matched_by_key[key] for key in sorted(matched_by_key)]
        overlapping_files = sorted({
            path
            for integration in file_matches
            for path in open_file_set.intersection(integration["changed_files"] or [])
        })
        covered_issues = sorted({
            issue
            for integration in issue_matches
            for issue in issue_set.intersection(integration["issue_numbers"])
        })
        report["matches"].append({
            "status": "superseded-by-integration",
            "pr_number": pr_number,
            "issue_numbers": covered_issues,
            "overlapping_files": overlapping_files,
            "integrated_commits": [
                {"sha": integration["sha"], "pr_number": integration["pr_number"]}
                for integration in matched_integrations
            ],
        })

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


def fetch_release_branch(
    fetch_refspec: Callable[[str], Any],
    verify_ref: Callable[[str], str],
    branch: str,
) -> str:
    """Fetch a release branch into an explicit remote-tracking ref and verify it."""
    ref = f"refs/remotes/origin/{branch}"
    fetch_refspec(f"refs/heads/{branch}:{ref}")
    sha = str(verify_ref(ref) or "").strip()
    if not sha:
        raise RuntimeError(f"Fetched release branch ref is missing: {ref}")
    return sha


def _merge_tree_conflicts(
    convergence_ref: str,
    candidate_ref: str,
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[Optional[bool], List[str]]:
    """Return (has_conflict, conflict_files) via in-memory git merge-tree (None if unsupported)."""
    proc = run_git(["merge-tree", "--write-tree", "--name-only", convergence_ref, candidate_ref])
    rc = getattr(proc, "returncode", None)
    if rc == 0:
        return False, []
    if rc != 1:
        return None, []
    lines = str(getattr(proc, "stdout", "") or "").splitlines()
    files: List[str] = []
    for line in lines[1:]:
        if not line.strip():
            break
        files.append(line.strip())
    return True, files


def _replay_one_commit(
    item: Mapping[str, Any],
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[bool, Optional[Dict[str, Any]]]:
    commit = item.get("commit")
    sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
    number = item.get("pr_number")
    if not sha:
        return False, {"number": number, "reason": "verified commit has no SHA"}
    parents_proc = run_git(["rev-list", "--parents", "-n", "1", sha])
    is_merge = getattr(parents_proc, "returncode", 1) == 0 and len(str(getattr(parents_proc, "stdout", "") or "").split()) >= 3
    cp_args = ["cherry-pick", "--no-edit", "-x", *(["-m", "1"] if is_merge else []), sha]
    proc = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        *cp_args,
    ])
    if getattr(proc, "returncode", 1) == 0:
        return True, None
    run_git(["cherry-pick", "--abort"])
    return False, {
        "number": number,
        "commit": sha,
        "reason": "cherry_pick_conflict_after_main_hotfix",
    }


def replay_verified_commits(
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    convergence_ref: Optional[str] = None,
    max_replayed: int = 0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cherry-pick audited commits in order; isolate conflicts and keep later commits eligible."""
    replayed: List[Dict[str, Any]] = []
    ejected: List[Dict[str, Any]] = []
    check_convergence = False
    base_head = ""
    if convergence_ref:
        base_conflict, _ = _merge_tree_conflicts(convergence_ref, "HEAD", run_git)
        check_convergence = base_conflict is False
        if check_convergence:
            head_proc = run_git(["rev-parse", "HEAD"])
            base_head = str(getattr(head_proc, "stdout", "") or "").strip()
            if getattr(head_proc, "returncode", 1) != 0 or not base_head:
                check_convergence = False
    for item in verified:
        if max_replayed > 0 and len(replayed) >= max_replayed:
            break
        ok, err = _replay_one_commit(item, run_git)
        if ok:
            replayed.append(dict(item))
        elif err is not None:
            ejected.append(err)
    if check_convergence and convergence_ref and replayed:
        batch_conflict, _ = _merge_tree_conflicts(convergence_ref, "HEAD", run_git)
        if batch_conflict:
            run_git(["reset", "--hard", base_head])
            surviving: List[Dict[str, Any]] = []
            for item in replayed:
                ok, err = _replay_one_commit(item, run_git)
                if not ok:
                    if err is not None:
                        ejected.append(err)
                    continue
                has_conflict, conflict_files = _merge_tree_conflicts(convergence_ref, "HEAD", run_git)
                if has_conflict:
                    run_git(["reset", "--hard", "HEAD~1"])
                    commit = item.get("commit")
                    sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
                    detail = f": {', '.join(conflict_files[:5])}" if conflict_files else ""
                    ejected.append({
                        "number": item.get("pr_number"),
                        "commit": sha,
                        "reason": f"merge_back_conflict_with_release_branch{detail}",
                    })
                    continue
                surviving.append(item)
            replayed = surviving
    return replayed, ejected

def initialize_staging_branch(
    staging_branch: str,
    main_sha: str,
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    integration_ref: Optional[str] = None,
    has_unverified: bool = False,
    convergence_ref: Optional[str] = None,
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Preserve an already-integrated clean release DAG; otherwise replay on main."""
    if integration_ref and not has_unverified:
        ancestor = run_git(["merge-base", "--is-ancestor", main_sha, integration_ref])
        if getattr(ancestor, "returncode", 1) == 0:
            checkout = run_git(["checkout", "-B", staging_branch, integration_ref])
            if getattr(checkout, "returncode", 1) != 0:
                raise RuntimeError(f"Could not initialize {staging_branch} at {integration_ref}")
            head = run_git(["rev-parse", "HEAD"])
            if getattr(head, "returncode", 1) != 0:
                raise RuntimeError(f"Could not resolve staging HEAD for {staging_branch}")
            return str(head.stdout).strip(), [dict(item) for item in verified], []
        if getattr(ancestor, "returncode", 1) != 1:
            raise RuntimeError(
                "Could not verify integration ancestry "
                f"(returncode={ancestor.returncode}; stderr={(getattr(ancestor, 'stderr', None) or '').strip()})"
            )
    checkout = run_git(["checkout", "-B", staging_branch, main_sha])
    if getattr(checkout, "returncode", 1) != 0:
        raise RuntimeError(f"Could not initialize {staging_branch} at main {main_sha}")
    replayed, ejected = replay_verified_commits(verified, run_git, convergence_ref=convergence_ref)
    head = run_git(["rev-parse", "HEAD"])
    if getattr(head, "returncode", 1) != 0:
        raise RuntimeError(f"Could not resolve staging HEAD for {staging_branch}")
    return str(head.stdout).strip(), replayed, ejected


def should_keep_release_branch_locked(
    branch: str,
    *,
    today_branch: str,
    next_branch: str,
    promoted_today: bool = False,
) -> bool:
    """Keep today's and future release branches writable; only archive past branches.

    ``promoted_today`` is retained for caller compatibility under same-day multi-promotion.
    """
    branch_date = _parse_release_branch_date(branch)
    today_date = _parse_release_branch_date(today_branch)
    if branch_date is not None and today_date is not None:
        return branch_date < today_date
    if branch == today_branch or branch == next_branch:
        return False
    return False


def sync_release_branch_to_main(
    gh: Any,
    branch: str,
    *,
    locked: bool = False,
    base_branch: str = "main",
) -> Dict[str, Any]:
    """Safely fast-forward an unlocked release branch when it is behind main."""
    if locked:
        return {
            "branch": branch,
            "status": "skipped_locked",
            "fast_forwarded": False,
            "warning": None,
        }

    target_sha = str(gh.get_branch_sha(base_branch) or "").strip()
    if not target_sha:
        raise RuntimeError(f"Unable to resolve target SHA for {base_branch}")

    comparison = gh.compare_branches(branch, target_sha)
    if not isinstance(comparison, dict):
        raise RuntimeError(f"Invalid comparison response for branch {branch}")

    status = comparison.get("status")
    ahead_by = comparison.get("ahead_by")
    behind_by = comparison.get("behind_by")
    if not _is_strict_int(ahead_by) or not _is_strict_int(behind_by):
        raise RuntimeError(
            f"Invalid comparison counts for {branch} against {base_branch}: "
            f"ahead_by={ahead_by!r}, behind_by={behind_by!r}"
        )

    if status == "identical":
        return {
            "branch": branch,
            "status": "up_to_date",
            "fast_forwarded": False,
            "warning": None,
        }

    if status == "ahead" and behind_by == 0 and ahead_by > 0:
        gh.fast_forward_branch(branch, target_sha)
        return {
            "branch": branch,
            "status": "fast_forwarded",
            "fast_forwarded": True,
            "target_sha": target_sha,
            "warning": None,
        }

    if status == "behind" and ahead_by == 0 and behind_by > 0:
        return {
            "branch": branch,
            "status": "ahead_of_main",
            "fast_forwarded": False,
            "warning": None,
        }

    if status == "diverged" or (
        ahead_by > 0
        and behind_by > 0
    ):
        # compare_branches(branch, target_sha) compares branch...main.
        # GitHub's ahead_by counts main-ahead commits, opposite to
        # the branch-relative wording used in this warning.
        branch_ahead_by = behind_by
        branch_behind_by = ahead_by
        warning = (
            f"{branch} diverged from {base_branch} "
            f"(ahead_by={branch_ahead_by}, behind_by={branch_behind_by}); "
            "manual/train reconciliation is required; no force-push attempted"
        )
        return {
            "branch": branch,
            "status": "diverged_warning",
            "fast_forwarded": False,
            "warning": warning,
        }

    raise RuntimeError(
        f"Unexpected comparison state for {branch} against {base_branch}: "
        f"status={status!r}, ahead_by={ahead_by!r}, behind_by={behind_by!r}"
    )


def retarget_open_prs(gh: Any, old_base: str, new_base: str) -> List[int]:
    """Retarget every remaining open PR from one base branch to another."""
    if old_base == new_base:
        return []
    prs = gh.list_open_prs_by_base(old_base)
    retargeted: List[int] = []
    for pr in prs:
        number = int(pr["number"] if isinstance(pr, Mapping) else pr)
        gh.retarget_pr_base(number, new_base)
        retargeted.append(number)
    return retargeted


def eject_replay_failures(gh: Any, replay_ejections: Sequence[Mapping[str, Any]], today_branch: str) -> None:
    """Apply Phase 0 replay failures to GitHub PR state when a PR number exists."""
    for item in replay_ejections:
        if item.get("number") is not None:
            gh.eject_pr(
                int(item["number"]),
                f"Failed Phase 0 replay on {today_branch}: {item.get('reason') or 'replay_conflict'}",
            )
