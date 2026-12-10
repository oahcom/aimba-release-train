#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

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

from release_train_integration_audit import (_append_verified_via, _commit_subject, _is_strict_int,
    audit_integrated_commits_impl, diagnose_superseded_integrations)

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
    if not all((repo_dir, main_sha, target_date, verify_ancestor_release_base, list_earlier_release_bases)) or _HEX40_RE.fullmatch(str(main_sha)) is None:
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
    """Fail-closed audit of one squash PR per integrated commit."""
    return audit_integrated_commits_impl(
        helpers=(extract_pr_numbers_from_commits, _integration_contract_violation, _reverse_lookup_pr_meta, _zero_diff_bridge_release_parent), **locals())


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
        parents_proc = run_git(["rev-list", "--parents", "-n", "1", sha])
        is_merge = getattr(parents_proc, "returncode", 1) == 0 and len(str(getattr(parents_proc, "stdout", "") or "").split()) >= 3
        cp_args = ["cherry-pick", "--no-edit", "-x", *(["-m", "1"] if is_merge else []), sha]
        proc = run_git([
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            *cp_args,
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
