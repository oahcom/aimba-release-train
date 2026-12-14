"""Private release-branch sync, staging, and PR lifecycle helpers for release_train_integration."""
from __future__ import annotations

from datetime import timedelta
import inspect
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

try:
    from scripts.ci import _release_train_integration_helpers as _int_helpers
    from scripts.ci._release_train_integrated_conflict_guard import (
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )
except ImportError:  # pragma: no cover
    import _release_train_integration_helpers as _int_helpers  # type: ignore[no-redef]
    from _release_train_integrated_conflict_guard import (  # type: ignore[no-redef]
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )

from release_train_git_utils import replay_verified_commits
from release_train_signal_guard import RunCancelledError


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
    branch_date = _int_helpers._parse_release_branch_date(branch)
    today_date = _int_helpers._parse_release_branch_date(today_branch)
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
    if not _int_helpers._is_strict_int(ahead_by) or not _int_helpers._is_strict_int(behind_by):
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


def retarget_open_prs(
    gh: Any,
    old_base: str,
    new_base: str,
    *,
    failures: Optional[List[Dict[str, Any]]] = None,
) -> List[int]:
    """Retarget every remaining open PR from one base branch to another."""
    if old_base == new_base:
        return []
    prs = gh.list_open_prs_by_base(old_base)
    retargeted: List[int] = []
    for pr in prs:
        number = int(pr["number"] if isinstance(pr, Mapping) else pr)
        if failures is None:
            gh.retarget_pr_base(number, new_base)
            retargeted.append(number)
        else:
            try:
                gh.retarget_pr_base(number, new_base)
                retargeted.append(number)
            except RunCancelledError:
                raise
            except Exception as exc:
                failures.append({"number": number, "error": f"{type(exc).__name__}: {exc}"})
    return retargeted


def retarget_rollover_open_prs(
    gh: Any,
    today_branch: str,
    *,
    dry_run: bool = False,
    retarget_fn: Optional[Callable[..., List[int]]] = None,
) -> Dict[str, Any]:
    """Fail-closed midnight rollover retargeting from yesterday's release branch to today_branch.

    Only retargets open PRs when yesterday's branch exists AND is an ancestor of (or identical
    to) ``today_branch`` (``ahead_by == 0`` and status in ``{"identical", "behind", ""}``).
    Never retargets if yesterday's branch has unmerged commits not in ``today_branch``.
    """
    today_date = _int_helpers._parse_release_branch_date(today_branch)
    if today_date is None:
        return {"status": "skipped_invalid_branch", "old_base": None, "new_base": today_branch, "retargeted": [], "failed": []}
    yesterday_branch = f"release/{(today_date - timedelta(days=1)).isoformat()}"
    if not callable(getattr(gh, "branch_exists", None)) or not callable(getattr(gh, "compare_branches", None)):
        return {
            "status": "skipped_unsupported_client",
            "old_base": yesterday_branch,
            "new_base": today_branch,
            "retargeted": [],
            "failed": [],
        }
    if not gh.branch_exists(today_branch):
        return {"status": "skipped_today_missing", "old_base": yesterday_branch, "new_base": today_branch, "retargeted": [], "failed": []}
    if not gh.branch_exists(yesterday_branch):
        return {"status": "skipped_yesterday_missing", "old_base": yesterday_branch, "new_base": today_branch, "retargeted": [], "failed": []}
    cmp = gh.compare_branches(today_branch, yesterday_branch)
    ahead_by = cmp.get("ahead_by") if isinstance(cmp, Mapping) else None
    cmp_status = str(cmp.get("status") or "").strip().lower() if isinstance(cmp, Mapping) else ""
    if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
        raise RuntimeError(
            f"Fail-Closed: compare_branches({today_branch!r}, {yesterday_branch!r}) returned invalid ahead_by={ahead_by!r}"
        )
    if ahead_by > 0 or (cmp_status and cmp_status not in ("identical", "behind")):
        print(
            f"[release-train] rollover_retarget_refused old_base={yesterday_branch} new_base={today_branch} "
            f"compare_status={cmp_status or 'unknown'} ahead_by={ahead_by}",
            file=sys.stderr,
        )
        return {
            "status": "refused_not_ancestor",
            "old_base": yesterday_branch,
            "new_base": today_branch,
            "ahead_by": ahead_by,
            "compare_status": cmp_status or "unknown",
            "retargeted": [],
            "failed": [],
        }
    if dry_run or bool(getattr(gh, "dry_run", False)):
        return {
            "status": "dry_run",
            "old_base": yesterday_branch,
            "new_base": today_branch,
            "ahead_by": 0,
            "compare_status": cmp_status or "ancestor",
            "retargeted": [],
            "failed": [],
        }
    failures: List[Dict[str, Any]] = []
    fn = retarget_open_prs if retarget_fn is None else retarget_fn
    params = inspect.signature(fn).parameters
    if "failures" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
        retargeted = list(fn(gh, yesterday_branch, today_branch, failures=failures))
    else:
        retargeted = list(fn(gh, yesterday_branch, today_branch))
    status = "partial_failure" if failures else ("retargeted" if retargeted else "no_open_prs")
    if retargeted or failures:
        print(
            f"[release-train] rollover_retarget status={status} old_base={yesterday_branch} "
            f"new_base={today_branch} retargeted_count={len(retargeted)} failed_count={len(failures)}"
            + (f" failures={failures!r}" if failures else ""),
            file=sys.stderr,
        )
    return {
        "status": status,
        "old_base": yesterday_branch,
        "new_base": today_branch,
        "ahead_by": 0,
        "compare_status": cmp_status or "ancestor",
        "retargeted": retargeted,
        "failed": failures,
    }


def eject_replay_failures(
    gh: Any,
    replay_ejections: Sequence[Mapping[str, Any]],
    today_branch: str,
    *,
    main_sha: str = "",
    conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
) -> None:
    """Apply Phase 0 replay failures to GitHub PR state when a PR number exists."""
    escalation_threshold = _resolve_integrated_conflict_escalation_threshold()
    for item in replay_ejections:
        pr_num = item.get("number")
        raw_reason = str(item.get("reason") or "replay_conflict")
        if pr_num is None:
            attested_pr = item.get("attested_by_pr")
            has_attested_pr = (
                isinstance(attested_pr, int)
                and not isinstance(attested_pr, bool)
                and attested_pr > 0
            )
            commit_sha = str(item.get("commit") or "").strip()
            if has_attested_pr and raw_reason == "cherry_pick_conflict_after_main_hotfix":
                sha_suffix = f" (attested commit {commit_sha[:12]})" if commit_sha else ""
                phase0_reason = f"Phase 0 replay on {today_branch}: {raw_reason}{sha_suffix}"
                _eject_integrated_pr(
                    gh,
                    attested_pr,
                    today_branch,
                    raw_reason,
                    phase0_reason,
                    stage="phase0_replay",
                    main_sha=main_sha,
                    conflict_state_path=conflict_state_path,
                    lock_file=lock_file,
                    eject_message=f"Failed Phase 0 replay on {today_branch}: {raw_reason}{sha_suffix}",
                    escalation_threshold=escalation_threshold,
                )
                continue
            if item.get("transient"):
                commit_label = commit_sha[:12] if commit_sha else "unknown"
                print(
                    f"WARNING: deferring unassociated commit {commit_label} on {today_branch} "
                    f"without permanent ejection label: {raw_reason}",
                    file=sys.stderr,
                )
            continue
        pr_int = int(pr_num)
        phase0_reason = f"Phase 0 replay on {today_branch}: {raw_reason}"
        if "merge_back_conflict_with_release_branch" in raw_reason:
            _eject_integrated_pr(
                gh,
                pr_int,
                today_branch,
                raw_reason,
                phase0_reason,
                stage="phase0_replay",
                main_sha=main_sha,
                conflict_state_path=conflict_state_path,
                lock_file=lock_file,
                escalation_threshold=escalation_threshold,
            )
            continue
        if item.get("transient"):
            print(
                f"WARNING: deferring PR #{pr_int} on {today_branch} "
                f"without permanent ejection label: {raw_reason}",
                file=sys.stderr,
            )
            continue
        _eject_integrated_pr(
            gh,
            pr_int,
            today_branch,
            raw_reason,
            phase0_reason,
            stage="phase0_replay",
            main_sha=main_sha,
            conflict_state_path=conflict_state_path,
            lock_file=lock_file,
            eject_message=f"Failed Phase 0 replay on {today_branch}: {raw_reason}",
            escalation_threshold=escalation_threshold,
        )
