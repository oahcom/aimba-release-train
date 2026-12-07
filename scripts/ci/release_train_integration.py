#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

import posixpath
import re
from datetime import datetime
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_PR_SUBJECT_RE = re.compile(
    r"\(#([1-9][0-9]*)\)[ \t.,;:!?]*\Z"
)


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


def audit_integrated_commits(
    commits: Sequence[Any],
    fetch_pr_meta: Callable[[int], Any],
    verify_evidence: Callable[[Any], Any],
    *,
    repo_dir: str | None = None,
    fetch_commit: Callable[[str], Any] | None = None,
    resolve_pr_number: Callable[[str], Optional[int]] | None = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fail-closed audit of one squash PR per integrated commit.

    When `resolve_pr_number` is provided, each integrated commit is resolved
    authoritatively by its 40-hex commit SHA first (eliminating commit-subject
    issue-number ambiguity). Subject parsing is used only for legacy callers
    without `resolve_pr_number`, or for replay-only fallback when `repo_dir`
    is supplied and the SHA lookup cleanly returns None (which still requires
    strict patch-id and review-evidence verification).
    """
    verified: List[Dict[str, Any]] = []
    unverified: List[Dict[str, Any]] = []

    for commit in commits:
        subject = _commit_subject(commit)
        commit_sha = (
            str(commit.get("sha") or "")
            if isinstance(commit, Mapping)
            else ""
        )
        number: Optional[int] = None

        if resolve_pr_number is not None:
            if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
                unverified.append({
                    "commit": commit,
                    "pr_number": None,
                    "reason": "integrated commit SHA is missing or invalid",
                })
                continue
            try:
                resolved = resolve_pr_number(commit_sha)
            except Exception as exc:
                unverified.append({
                    "commit": commit,
                    "pr_number": None,
                    "reason": f"audit error: {exc}",
                })
                continue
            if resolved is not None:
                if not _is_strict_int(resolved) or resolved <= 0:
                    unverified.append({
                        "commit": commit,
                        "pr_number": None,
                        "reason": f"invalid resolved PR number for commit SHA: {resolved!r}",
                    })
                    continue
                number = resolved
            else:
                if not repo_dir:
                    unverified.append({
                        "commit": commit,
                        "pr_number": None,
                        "reason": "no merged PR associated with commit SHA",
                    })
                    continue
                numbers = extract_pr_numbers_from_commits([subject])
                if not numbers:
                    unverified.append({
                        "commit": commit,
                        "pr_number": None,
                        "reason": (
                            "no merged PR associated with commit SHA and "
                            "commit subject has no (#PR) reference"
                        ),
                    })
                    continue
                number = numbers[0]
        else:
            numbers = extract_pr_numbers_from_commits([subject])
            if not numbers:
                unverified.append({
                    "commit": commit,
                    "pr_number": None,
                    "reason": "commit subject has no (#PR) reference",
                })
                continue
            # One squash commit represents one PR. Any earlier (#N) references
            # are part of the title/body and are deliberately not audited as PRs.
            number = numbers[0]

        record: Dict[str, Any] = {
            "commit": commit,
            "pr_number": number,
        }

        try:
            meta = fetch_pr_meta(number)
            record["pr_meta"] = meta

            merge_obj = (
                meta.get("mergeCommit")
                if isinstance(meta, Mapping)
                else None
            )

            merge_sha = (
                str(merge_obj.get("oid") or "")
                if isinstance(merge_obj, Mapping)
                else ""
            )

            if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
                record["reason"] = "integrated commit SHA is missing or invalid"
                unverified.append(record)
                continue

            if not re.fullmatch(r"[0-9a-fA-F]{40}", merge_sha):
                record["reason"] = (
                    "PR metadata is missing or has an invalid squash merge commit SHA"
                )
                unverified.append(record)
                continue

            if merge_sha.lower() != commit_sha.lower():
                if not repo_dir:
                    record["reason"] = (
                        "integrated commit SHA does not match "
                        "the PR squash merge commit"
                    )
                    unverified.append(record)
                    continue
                from release_train_integration_evidence import (
                    verify_replay_patch_id,
                )
                replay_ok, replay_reason = verify_replay_patch_id(
                    commit_sha, merge_sha,
                    str(meta.get("state") or "") if isinstance(meta, Mapping) else "",
                    repo_dir=repo_dir, fetch_commit=fetch_commit,
                )
                if not replay_ok:
                    record["reason"] = replay_reason
                    unverified.append(record)
                    continue
                _append_verified_via(record, "replay_patch_id")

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
                ok = bool(outcome)
                reason = "evidence rejected"

            if ok:
                if "verified_via=rebase_tree_equivalence" in reason:
                    _append_verified_via(record, "rebase_tree_equivalence")
                verified.append(record)
            else:
                record["reason"] = reason
                unverified.append(record)

        except Exception as exc:
            # Any metadata, identity, or evidence error remains fail-closed.
            record["reason"] = f"audit error: {exc}"
            unverified.append(record)

    return verified, unverified



def diagnose_superseded_integrations(
    open_prs: Sequence[Mapping[str, Any]],
    integrated_commits: Sequence[Mapping[str, Any]],
    *,
    verify_superseded: Optional[
        Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], Tuple[bool, str, str] | Tuple[bool, str]]
    ] = None,
    repo_dir: Optional[str] = None,
    target_ref: Optional[str] = None,
    fetch_commit: Optional[Callable[[str], Any]] = None,
    run_git: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Diagnose open PRs genuinely superseded by integrated commits (fail-closed).

    Overlapping issue_numbers or changed_files ONLY identify overlap candidates;
    a PR is NEVER marked ``superseded-by-integration`` unless real git net-diff /
    commit-containment / patch-equivalence verification (or an explicit
    ``verify_superseded`` verifier) proves its net changes are subsumed in the
    target branch. Unverified or non-subsumed overlaps are emitted under
    ``overlap_candidates`` with ``status="overlap-not-superseded"``.

    changed_files is optional for backward compatibility. When supplied, it
    must be a sequence of repository-relative file paths; paths are normalized
    before intersection.
    """
    report: Dict[str, Any] = {
        "status": "complete",
        "matches": [],
        "overlap_candidates": [],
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
        integrated_refs = [
            {"sha": integration["sha"], "pr_number": integration["pr_number"]}
            for integration in matched_integrations
        ]
        is_superseded = False
        verified_via = ""
        verification_reason = "git net-diff verification context unavailable (fail-closed)"

        if verify_superseded is not None:
            try:
                outcome = verify_superseded(item, matched_integrations)
                if isinstance(outcome, tuple) and len(outcome) >= 3:
                    is_superseded = bool(outcome[0])
                    verified_via = str(outcome[1] or "")
                    verification_reason = str(outcome[2] or "")
                elif isinstance(outcome, tuple) and len(outcome) == 2:
                    is_superseded = bool(outcome[0])
                    verification_reason = str(outcome[1] or "")
                    verified_via = "custom_verifier" if is_superseded else ""
                else:
                    is_superseded = False
                    verification_reason = "verifier returned malformed result (fail-closed)"
            except Exception as exc:
                is_superseded = False
                verified_via = ""
                verification_reason = f"verification error (fail-closed): {exc}"
        elif repo_dir and target_ref:
            head_sha = str(item.get("headRefOid") or item.get("head_sha") or "").strip()
            if not head_sha:
                is_superseded = False
                verification_reason = "PR headRefOid/head_sha missing for git verification (fail-closed)"
            else:
                try:
                    from .release_train_superseded import verify_pr_superseded_in_git
                except ImportError:
                    from release_train_superseded import verify_pr_superseded_in_git
                is_superseded, verified_via, verification_reason = verify_pr_superseded_in_git(
                    head_sha,
                    target_ref,
                    repo_dir=repo_dir,
                    integrated_shas=[integration["sha"] for integration in matched_integrations],
                    fetch_commit=fetch_commit,
                    run_git=run_git,
                )

        if is_superseded:
            report["matches"].append({
                "status": "superseded-by-integration",
                "pr_number": pr_number,
                "issue_numbers": covered_issues,
                "overlapping_files": overlapping_files,
                "integrated_commits": integrated_refs,
                "verified_via": verified_via or "git_verified",
                "verification_reason": verification_reason,
            })
        else:
            report["overlap_candidates"].append({
                "status": "overlap-not-superseded",
                "pr_number": pr_number,
                "issue_numbers": covered_issues,
                "overlapping_files": overlapping_files,
                "integrated_commits": integrated_refs,
                "verification_reason": verification_reason,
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


def replay_verified_commits(
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Cherry-pick audited commits in order; isolate conflicts and keep later commits eligible."""
    replayed: List[Dict[str, Any]] = []
    ejected: List[Dict[str, Any]] = []
    for item in verified:
        commit = item.get("commit")
        sha = str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""
        number = item.get("pr_number")
        if not sha:
            ejected.append({"number": number, "reason": "verified commit has no SHA"})
            continue
        proc = run_git([
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "cherry-pick", "--no-edit", sha,
        ])
        if getattr(proc, "returncode", 1) == 0:
            replayed.append(dict(item))
            continue
        run_git(["cherry-pick", "--abort"])
        ejected.append({
            "number": number,
            "commit": sha,
            "reason": "cherry_pick_conflict_after_main_hotfix",
        })
    return replayed, ejected

def initialize_staging_branch(
    staging_branch: str,
    main_sha: str,
    verified: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    integration_ref: Optional[str] = None,
    has_unverified: bool = False,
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
    replayed, ejected = replay_verified_commits(verified, run_git)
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
    """Archive today's branch only after promotion; keep tomorrow's branch writable."""
    if branch == next_branch:
        return False
    if branch == today_branch:
        return bool(promoted_today)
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
