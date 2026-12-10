#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

import posixpath
import inspect
import re
import subprocess
import sys
from datetime import date, datetime
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_integration", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_integration") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_integration"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_integration"):
        _scripts_ci_pkg.release_train_integration = sys.modules["scripts.ci.release_train_integration"]

from release_train_forward_fix import resolve_forward_fix_superseding_audit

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


try:
    from scripts.ci.release_train_integration_diagnostics import (
        _HEX40_RE,
        _RELEASE_BRANCH_DATE_RE,
        _integration_contract_violation,
        _is_allowed_integration_base,
        _is_valid_release_branch_date,
        _parse_release_branch_date,
        _rest_pull_as_pr_meta,
        diagnose_nonstandard_pr_bases,
        diagnose_superseded_integrations,
    )
except ImportError:
    from release_train_integration_diagnostics import (  # type: ignore[no-redef]
        _HEX40_RE,
        _RELEASE_BRANCH_DATE_RE,
        _integration_contract_violation,
        _is_allowed_integration_base,
        _is_valid_release_branch_date,
        _parse_release_branch_date,
        _rest_pull_as_pr_meta,
        diagnose_nonstandard_pr_bases,
        diagnose_superseded_integrations,
    )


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


def _resolve_via_commit_resolver(
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Callable[[str], Optional[int]],
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Tuple[Optional[int], Any, str]:
    resolved = resolve_pr_number(commit_sha)
    if resolved is None:
        return None, None, "no merged PR associated with commit SHA"
    if not _is_strict_int(resolved) or resolved <= 0:
        return None, None, f"invalid resolved PR number: {resolved!r}"
    meta = fetch_pr_meta(resolved)
    if not isinstance(meta, Mapping) or meta.get("number") != resolved:
        return None, None, "reverse-resolved PR metadata is unavailable or does not carry the associated PR number"
    reverse_violation = _integration_contract_violation(
        meta, commit_sha, integration_branch,
        verify_ancestor_release_base=verify_ancestor_release_base,
    )
    if reverse_violation is not None:
        return None, None, "reverse-resolved PR metadata rejected: " + reverse_violation
    return resolved, meta, ""


def _resolve_commit_pr_meta(
    record: Dict[str, Any],
    number: Optional[int],
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Callable[[str], Optional[int]] | None,
    fetch_prs_for_commit: Callable[[str], Any] | None,
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Tuple[Optional[int], Any, str]:
    meta = fetch_pr_meta(number) if number is not None else None
    if number is not None and isinstance(meta, Mapping) and meta.get("number") != number:
        violation: Optional[str] = f"PR metadata returned for #{meta.get('number')} does not match requested #{number}"
    else:
        violation = _integration_contract_violation(
            meta, commit_sha, integration_branch,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
    if violation is None:
        return number, meta, ""

    if resolve_pr_number is not None:
        record["pr_number"] = None
        res_num, res_meta, lookup_reason = _resolve_via_commit_resolver(
            commit_sha, integration_branch, fetch_pr_meta, resolve_pr_number,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
    elif fetch_prs_for_commit is not None:
        res_num, res_meta, lookup_reason = _reverse_lookup_pr_meta(
            fetch_prs_for_commit(commit_sha), commit_sha, str(integration_branch or ""), fetch_pr_meta,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
    else:
        res_num, res_meta, lookup_reason = None, None, "no authoritative commit-to-PR resolver is configured"

    if res_num is None:
        prefix = "commit subject has no (#PR) reference" if number is None else violation
        return None, None, f"{prefix}; reverse lookup: {lookup_reason}"
    return res_num, res_meta, ""


def _audit_single_commit(
    commit: Any,
    fetch_pr_meta: Callable[[int], Any],
    verify_evidence: Callable[[Any], Any],
    *,
    integration_branch: str,
    resolve_pr_number: Callable[[str], Optional[int]] | None,
    fetch_prs_for_commit: Callable[[str], Any] | None,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    repo_dir: str | None = None,
    main_sha: str | None = None,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]] = None,
) -> Tuple[Optional[bool], Optional[Dict[str, Any]]]:
    numbers = extract_pr_numbers_from_commits([_commit_subject(commit)])
    number = numbers[0] if numbers else None
    record: Dict[str, Any] = {"commit": commit, "pr_number": number}
    try:
        commit_sha = str(commit.get("sha") or "") if isinstance(commit, Mapping) else ""
        if _HEX40_RE.fullmatch(commit_sha) is None:
            record["reason"] = "integrated commit SHA is missing or invalid"
            return False, record

        if _zero_diff_bridge_release_parent(
            commit_sha, repo_dir=repo_dir, main_sha=main_sha, integration_branch=integration_branch,
            list_earlier_release_bases=list_earlier_release_bases,
            verify_ancestor_release_base=verify_ancestor_release_base,
        ) is not None:
            return None, None

        res_num, meta, fail_reason = _resolve_commit_pr_meta(
            record, number, commit_sha, integration_branch, fetch_pr_meta, resolve_pr_number, fetch_prs_for_commit,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
        if res_num is None:
            record["pr_number"] = None
            record["reason"] = fail_reason
            return False, record

        record["pr_number"] = res_num
        record["pr_meta"] = meta

        verify_meta = dict(meta) if isinstance(meta, Mapping) else meta
        if isinstance(verify_meta, dict):
            verify_meta["_integration_commit_sha"] = commit_sha
        outcome = verify_evidence(verify_meta)
        if isinstance(outcome, tuple):
            ok = bool(outcome[0]) if outcome else False
            reason = str(outcome[1]) if len(outcome) > 1 else "evidence rejected"
        else:
            ok, reason = False, "evidence verifier returned no decision tuple"
        if ok:
            if "verified_via=rebase_tree_equivalence" in reason:
                _append_verified_via(record, "rebase_tree_equivalence")
            return True, record
        record["reason"] = reason
        return False, record
    except Exception as exc:
        if type(exc).__name__ == "UnsupportedGitVersionError":
            raise
        record["reason"] = f"audit error: {exc}"
        return False, record


def _matching_zero_diff_release_parents(
    run: Callable[..., subprocess.CompletedProcess[str]],
    fields: Sequence[str],
    main_sha: str,
    cur_tree: str,
) -> List[str]:
    return [
        rel for main_cand, rel in ((fields[1], fields[2]), (fields[2], fields[1]))
        if run("merge-base", "--is-ancestor", main_cand, main_sha).returncode == 0
        and (rt := run("rev-parse", "--verify", f"{rel}^{{tree}}")).returncode == 0 and rt.stdout.strip() == cur_tree
    ]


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
    rel_parents = _matching_zero_diff_release_parents(run, fields, main_sha, cur_tree)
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
    verified: List[Dict[str, Any]] = []
    unverified: List[Dict[str, Any]] = []
    for commit in commits:
        ok, record = _audit_single_commit(
            commit, fetch_pr_meta, verify_evidence,
            integration_branch=integration_branch,
            resolve_pr_number=resolve_pr_number,
            fetch_prs_for_commit=fetch_prs_for_commit,
            verify_ancestor_release_base=verify_ancestor_release_base,
            repo_dir=repo_dir,
            main_sha=main_sha,
            list_earlier_release_bases=list_earlier_release_bases,
        )
        if ok is None or record is None:
            continue
        (verified if ok else unverified).append(record)
    verified, unverified = resolve_forward_fix_superseding_audit(
        commits,
        verified,
        unverified,
        verify_evidence,
        repo_dir=repo_dir,
        append_verified_via=_append_verified_via,
    )
    return verified, unverified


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
        return {"branch": branch, "status": "skipped_locked", "fast_forwarded": False, "warning": None}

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
        return {"branch": branch, "status": "up_to_date", "fast_forwarded": False, "warning": None}

    if status == "ahead" and behind_by == 0 and ahead_by > 0:
        gh.fast_forward_branch(branch, target_sha)
        return {"branch": branch, "status": "fast_forwarded", "fast_forwarded": True, "target_sha": target_sha, "warning": None}

    if status == "behind" and ahead_by == 0 and behind_by > 0:
        return {"branch": branch, "status": "ahead_of_main", "fast_forwarded": False, "warning": None}

    if status == "diverged" or (ahead_by > 0 and behind_by > 0):
        # compare_branches(branch, target_sha) compares branch...main.
        # GitHub's ahead_by counts main-ahead commits, opposite to
        # the branch-relative wording used in this warning.
        warning = (
            f"{branch} diverged from {base_branch} (ahead_by={behind_by}, behind_by={ahead_by}); "
            "manual/train reconciliation is required; no force-push attempted"
        )
        return {"branch": branch, "status": "diverged_warning", "fast_forwarded": False, "warning": warning}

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
