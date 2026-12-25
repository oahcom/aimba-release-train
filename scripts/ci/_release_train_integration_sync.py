"""Private release-branch sync, staging, and PR lifecycle helpers for release_train_integration."""
from __future__ import annotations

from datetime import timedelta
import inspect
import os
from pathlib import Path
import re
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
    landed_shas_out: Optional[set[str]] = None,
    max_replayed: int = 0,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    cap_deferred_out: Optional[List[str]] = None,
    commit_order: Optional[Mapping[str, int]] = None,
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
            if landed_shas_out is not None:
                landed_shas_out.clear()
                for item in verified:
                    c = item.get("commit")
                    sha = str(c.get("sha") or "").strip().lower() if isinstance(c, Mapping) else ""
                    if sha:
                        landed_shas_out.add(sha)
            return str(head.stdout).strip(), [dict(item) for item in verified], []
        if getattr(ancestor, "returncode", 1) != 1:
            raise RuntimeError(
                "Could not verify integration ancestry "
                f"(returncode={ancestor.returncode}; stderr={(getattr(ancestor, 'stderr', None) or '').strip()})"
            )
    checkout = run_git(["checkout", "-B", staging_branch, main_sha])
    if getattr(checkout, "returncode", 1) != 0:
        raise RuntimeError(f"Could not initialize {staging_branch} at main {main_sha}")
    replayed, ejected = replay_verified_commits(
        verified,
        run_git,
        convergence_ref=convergence_ref,
        max_replayed=max_replayed,
        landed_shas_out=landed_shas_out,
        external_later_items_fn=external_later_items_fn,
        cap_deferred_out=cap_deferred_out,
        commit_order=commit_order,
    )
    head = run_git(["rev-parse", "HEAD"])
    if getattr(head, "returncode", 1) != 0:
        raise RuntimeError(f"Could not resolve staging HEAD for {staging_branch}")
    return str(head.stdout).strip(), replayed, ejected


def _resolve_partial_batch_convergence_ref(
    run_git: Callable[[Sequence[str]], Any], integration_ref: str, *,
    partial_batch: bool, cut_sha: Optional[str],
    verified_items: Sequence[Mapping[str, Any]] = (), prefix_shas: Sequence[str] = (),
) -> Tuple[str, Optional[str]]:
    """Align partial-batch convergence_ref to cut_sha (Fail-Closed on tail-pulled/invalid/non-ancestor)."""
    norm_cut = str(cut_sha or "").strip().lower()
    if prefix_shas and verified_items:
        pfx = {str(s or "").strip().lower() for s in prefix_shas if str(s or "").strip()}
        if any(str(((it.get("commit") or {}).get("sha") if isinstance(it.get("commit"), Mapping) else it.get("sha")) or "").strip().lower() not in pfx for it in verified_items if isinstance(it, Mapping)):
            return integration_ref, None
    if not partial_batch or not re.fullmatch(r"[0-9a-f]{40}", norm_cut) or getattr(run_git(["merge-base", "--is-ancestor", norm_cut, integration_ref]), "returncode", 1) != 0:
        return integration_ref, None
    return norm_cut, norm_cut


def bind_staging_init_kwargs(
    initialize_staging_branch_fn: Callable[..., Any],
    init_kwargs: Dict[str, Any],
    *,
    effective_convergence_ref: str,
    landed_shas: set[str],
    effective_max: int,
    tail_supersedes_provider: Callable[[str], Sequence[Mapping[str, Any]]],
    replay_cap_deferred: List[str],
    raw_commit_shas: Sequence[str],
) -> None:
    """Populate optional replay kwargs supported by ``initialize_staging_branch_fn``."""
    try:
        init_params = inspect.signature(initialize_staging_branch_fn).parameters
        if "convergence_ref" in init_params:
            init_kwargs["convergence_ref"] = effective_convergence_ref
        if "landed_shas_out" in init_params:
            init_kwargs["landed_shas_out"] = landed_shas
        if "max_replayed" in init_params and effective_max > 0:
            init_kwargs["max_replayed"] = effective_max
        if "external_later_items_fn" in init_params:
            init_kwargs["external_later_items_fn"] = tail_supersedes_provider
        if "cap_deferred_out" in init_params:
            init_kwargs["cap_deferred_out"] = replay_cap_deferred
        if "commit_order" in init_params:
            init_kwargs["commit_order"] = {sha.strip().lower(): i for i, sha in enumerate(raw_commit_shas) if sha}
    except (TypeError, ValueError):
        pass


def merge_replay_cap_deferred(
    cap_deferred: List[str],
    replay_cap_deferred: Sequence[str],
    replayed_integrated: Sequence[Mapping[str, Any]],
    batch_state: Optional[Dict[str, Any]],
) -> bool:
    """Merge replay-time cap deferrals into ``cap_deferred`` and update ``batch_state``."""
    if not replay_cap_deferred:
        return False
    seen_deferred = {sha.strip().lower() for sha in cap_deferred if sha}
    for sha in replay_cap_deferred:
        norm = sha.strip().lower()
        if norm and norm not in seen_deferred:
            cap_deferred.append(sha)
            seen_deferred.add(norm)
    if batch_state is not None:
        batch_state.update(
            partial_batch=True,
            prefix_truncated=True,
            full_branch_fast_forward=False,
            selected_commits=len(replayed_integrated),
            cap_deferred_commits=list(cap_deferred),
        )
    return True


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
            except Exception as exc:
                failures.append({"number": number, "error": f"{type(exc).__name__}: {exc}"})
    return retargeted


def _rollover_audit_log(
    status: str,
    *,
    old_base: Optional[str],
    new_base: str,
    retargeted: Sequence[int] = (),
    failed: Sequence[Mapping[str, Any]] = (),
    checked_bases: Sequence[str] = (),
    refused_bases: Sequence[Mapping[str, Any]] = (),
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "event": "rollover_retarget",
        "status": status,
        "old_base": old_base,
        "new_base": new_base,
        "checked_bases": list(checked_bases),
        "retargeted_count": len(retargeted),
        "failed_count": len(failed),
        "refused_count": len(refused_bases),
        "reason": reason or status,
    }
    print(
        f"[release-train] rollover_retarget status={status} old_base={old_base} "
        f"new_base={new_base} checked_bases={len(checked_bases)} "
        f"retargeted_count={len(retargeted)} failed_count={len(failed)} "
        f"refused_count={len(refused_bases)} reason={record['reason']}"
        + (f" failures={list(failed)!r}" if failed else ""),
        file=sys.stderr,
    )
    return record


def _discover_older_release_bases(gh: Any, today_date: Any, yesterday_branch: str) -> List[str]:
    candidates: Dict[Any, str] = {today_date - timedelta(days=1): yesterday_branch}
    list_diag = getattr(gh, "list_open_prs_for_diagnostics", None)
    if callable(list_diag):
        for pr in list_diag() or ():
            if not isinstance(pr, Mapping):
                continue
            base = str(pr.get("baseRefName") or "").strip()
            parsed = _int_helpers._parse_release_branch_date(base)
            if parsed is not None and parsed < today_date:
                candidates[parsed] = base
    list_branches = getattr(gh, "list_release_branches", None)
    if callable(list_branches):
        for branch in list_branches() or ():
            base = str(branch or "").strip()
            parsed = _int_helpers._parse_release_branch_date(base)
            if parsed is not None and parsed < today_date:
                candidates[parsed] = base
    return [candidates[d] for d in sorted(candidates)]


def retarget_rollover_open_prs(
    gh: Any,
    today_branch: str,
    *,
    dry_run: bool = False,
    retarget_fn: Optional[Callable[..., List[int]]] = None,
) -> Dict[str, Any]:
    """Fail-closed midnight rollover retargeting from older release branches to today_branch.

    Scans yesterday's branch plus any older ``release/YYYY-MM-DD`` branches with open PRs
    (cross-CST-day carryover retry loop) when each candidate exists AND is an ancestor of (or identical
    to) ``today_branch`` (``ahead_by == 0`` and status in ``{"identical", "behind", ""}``).
    Never retargets from a branch that has unmerged commits not in ``today_branch``.
    """
    today_date = _int_helpers._parse_release_branch_date(today_branch)
    if today_date is None:
        audit = _rollover_audit_log("skipped_invalid_branch", old_base=None, new_base=today_branch, reason="invalid_today_branch")
        return {"status": "skipped_invalid_branch", "old_base": None, "new_base": today_branch, "checked_bases": [], "retargeted": [], "failed": [], "audit": audit}
    yesterday_branch = f"release/{(today_date - timedelta(days=1)).isoformat()}"
    if not callable(getattr(gh, "branch_exists", None)) or not callable(getattr(gh, "compare_branches", None)):
        audit = _rollover_audit_log("skipped_unsupported_client", old_base=yesterday_branch, new_base=today_branch, reason="unsupported_client")
        return {
            "status": "skipped_unsupported_client",
            "old_base": yesterday_branch,
            "new_base": today_branch,
            "checked_bases": [],
            "retargeted": [],
            "failed": [],
            "audit": audit,
        }
    if not gh.branch_exists(today_branch):
        audit = _rollover_audit_log("skipped_today_missing", old_base=yesterday_branch, new_base=today_branch, reason="today_branch_missing")
        return {"status": "skipped_today_missing", "old_base": yesterday_branch, "new_base": today_branch, "checked_bases": [], "retargeted": [], "failed": [], "audit": audit}
    candidate_bases = _discover_older_release_bases(gh, today_date, yesterday_branch)
    existing_bases = [base for base in candidate_bases if gh.branch_exists(base)]
    if not existing_bases:
        audit = _rollover_audit_log("skipped_yesterday_missing", old_base=yesterday_branch, new_base=today_branch, reason="yesterday_branch_missing")
        return {"status": "skipped_yesterday_missing", "old_base": yesterday_branch, "new_base": today_branch, "checked_bases": [], "retargeted": [], "failed": [], "audit": audit}
    eligible_bases: List[Tuple[str, str]] = []
    refused_bases: List[Dict[str, Any]] = []
    for old_base in existing_bases:
        cmp = gh.compare_branches(today_branch, old_base)
        ahead_by = cmp.get("ahead_by") if isinstance(cmp, Mapping) else None
        cmp_status = str(cmp.get("status") or "").strip().lower() if isinstance(cmp, Mapping) else ""
        if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
            raise RuntimeError(
                f"Fail-Closed: compare_branches({today_branch!r}, {old_base!r}) returned invalid ahead_by={ahead_by!r}"
            )
        if ahead_by > 0 or (cmp_status and cmp_status not in ("identical", "behind")):
            print(
                f"[release-train] rollover_retarget_refused old_base={old_base} new_base={today_branch} "
                f"compare_status={cmp_status or 'unknown'} ahead_by={ahead_by}",
                file=sys.stderr,
            )
            refused_bases.append({"old_base": old_base, "ahead_by": ahead_by, "compare_status": cmp_status or "unknown"})
            continue
        eligible_bases.append((old_base, cmp_status or "ancestor"))
    primary_old_base = yesterday_branch if yesterday_branch in existing_bases else existing_bases[0]
    if not eligible_bases:
        first_refused = refused_bases[0]
        audit = _rollover_audit_log(
            "refused_not_ancestor",
            old_base=first_refused["old_base"],
            new_base=today_branch,
            checked_bases=existing_bases,
            refused_bases=refused_bases,
            reason=f"not_ancestor:{first_refused['compare_status']}",
        )
        return {
            "status": "refused_not_ancestor",
            "old_base": first_refused["old_base"],
            "new_base": today_branch,
            "ahead_by": first_refused["ahead_by"],
            "compare_status": first_refused["compare_status"],
            "checked_bases": existing_bases,
            "refused_bases": refused_bases,
            "retargeted": [],
            "failed": [],
            "audit": audit,
        }
    if dry_run or bool(getattr(gh, "dry_run", False)):
        audit = _rollover_audit_log("dry_run", old_base=primary_old_base, new_base=today_branch, checked_bases=existing_bases, refused_bases=refused_bases, reason="dry_run")
        return {
            "status": "dry_run",
            "old_base": primary_old_base,
            "new_base": today_branch,
            "ahead_by": 0,
            "compare_status": eligible_bases[0][1],
            "checked_bases": existing_bases,
            "refused_bases": refused_bases,
            "retargeted": [],
            "failed": [],
            "audit": audit,
        }
    retargeted: List[int] = []
    seen_retargeted: set[int] = set()
    failures: List[Dict[str, Any]] = []
    fn = retarget_open_prs if retarget_fn is None else retarget_fn
    params = inspect.signature(fn).parameters
    accepts_failures = "failures" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    for old_base, _cmp_status in eligible_bases:
        base_failures: List[Dict[str, Any]] = []
        base_retargeted = list(fn(gh, old_base, today_branch, failures=base_failures)) if accepts_failures else list(fn(gh, old_base, today_branch))
        for num in base_retargeted:
            if num not in seen_retargeted:
                seen_retargeted.add(num)
                retargeted.append(num)
        for item in base_failures:
            entry = dict(item)
            entry.setdefault("old_base", old_base)
            failures.append(entry)
    status = "partial_failure" if failures else ("retargeted" if retargeted else ("refused_not_ancestor" if refused_bases else "no_open_prs"))
    audit = _rollover_audit_log(
        status,
        old_base=primary_old_base,
        new_base=today_branch,
        retargeted=retargeted,
        failed=failures,
        checked_bases=existing_bases,
        refused_bases=refused_bases,
        reason=status,
    )
    return {
        "status": status,
        "old_base": primary_old_base,
        "new_base": today_branch,
        "ahead_by": 0,
        "compare_status": eligible_bases[0][1],
        "checked_bases": existing_bases,
        "refused_bases": refused_bases,
        "retargeted": retargeted,
        "failed": failures,
        "audit": audit,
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


MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR = "AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS"
DEFAULT_MAX_CAP_DEFERRED_REFILL_ROUNDS = 8
MAX_CAP_DEFERRED_REFILL_ROUNDS_LIMIT = 64


def resolve_max_cap_deferred_refill_rounds() -> int:
    """Resolve bounded cap-deferred window refill rounds from env (fail-closed on invalid values)."""
    raw = (os.environ.get(MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR) or "").strip()
    if not raw:
        return DEFAULT_MAX_CAP_DEFERRED_REFILL_ROUNDS
    if not raw.isascii() or not raw.isdigit():
        raise ValueError(
            f"{MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR} must be a non-negative integer, got {raw!r}"
        )
    parsed = int(raw)
    if parsed > MAX_CAP_DEFERRED_REFILL_ROUNDS_LIMIT:
        raise ValueError(
            f"{MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR} must be in "
            f"[0, {MAX_CAP_DEFERRED_REFILL_ROUNDS_LIMIT}], got {parsed}"
        )
    return parsed


def _raw_item_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit") if isinstance(item, Mapping) else None
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _extend_ejections_unique(dst: List[Dict[str, Any]], new_items: Sequence[Dict[str, Any]]) -> None:
    seen = {
        str(e.get("commit") or "").strip().lower()
        for e in dst
        if isinstance(e, Mapping) and str(e.get("commit") or "").strip()
    }
    for entry in new_items:
        sha = str(entry.get("commit") or "").strip().lower() if isinstance(entry, Mapping) else ""
        if sha and sha in seen:
            continue
        if sha:
            seen.add(sha)
        dst.append(entry)


def select_next_cap_deferred_window(
    remaining_items: Sequence[Dict[str, Any]],
    already_replayed: Sequence[Dict[str, Any]],
    *,
    effective_max: int,
    hard_cap: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Pack the next whole atomic units from remaining cap-deferred items without exceeding batch caps."""
    from _release_train_batch_floor import bill_unit_issue_quota, group_atomic_issue_unit_indices

    items = list(remaining_items)
    if effective_max <= 0 or not items or len(already_replayed) >= hard_cap:
        return [], items
    seen_issue_ids: set[str] = set()
    used_quota = sum(
        bill_unit_issue_quota([already_replayed[i] for i in grp], seen_issue_ids)
        for grp in group_atomic_issue_unit_indices(already_replayed)
    )
    if used_quota >= effective_max:
        return [], items
    used_commits = len(already_replayed)
    kept_indices: set[int] = set()
    for unit in group_atomic_issue_unit_indices(items):
        if used_commits + len(kept_indices) + len(unit) > hard_cap:
            break
        probe_issue_ids = set(seen_issue_ids)
        unit_cost = bill_unit_issue_quota([items[idx] for idx in unit], probe_issue_ids)
        if unit_cost > 0 and used_quota + unit_cost > effective_max:
            if used_commits > 0 or kept_indices or not probe_issue_ids:
                break
        kept_indices.update(unit)
        seen_issue_ids = probe_issue_ids
        used_quota += unit_cost
    next_window = [items[i] for i in range(len(items)) if i in kept_indices]
    still_deferred = [items[i] for i in range(len(items)) if i not in kept_indices]
    return next_window, still_deferred


def _replay_cap_deferred_wave(
    staging_branch: str,
    main_sha: str,
    integration_base_sha: str,
    next_window: Sequence[Dict[str, Any]],
    replayed_integrated: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    landed_shas: set[str],
    *,
    wave_replay_max: int,
    effective_convergence_ref: str,
    initialize_staging_branch_fn: Callable[..., Any],
    run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any],
    tail_supersedes_provider: Callable[[str], Sequence[Mapping[str, Any]]],
) -> Tuple[str, List[Dict[str, Any]], List[str]]:
    """Replay one cap-deferred refill wave onto staging_branch."""
    wave_landed: set[str] = set()
    wave_cap_deferred: List[str] = []
    if not replayed_integrated:
        wave_kwargs: Dict[str, Any] = {**init_kwargs, "integration_ref": None, "has_unverified": True}
        if "max_replayed" in wave_kwargs:
            wave_kwargs["max_replayed"] = wave_replay_max
        if "landed_shas_out" in wave_kwargs:
            wave_kwargs["landed_shas_out"] = wave_landed
        if "cap_deferred_out" in wave_kwargs:
            wave_kwargs["cap_deferred_out"] = wave_cap_deferred
        wave_base, wave_replayed, wave_ejections = initialize_staging_branch_fn(
            staging_branch, main_sha, next_window, run_git, **wave_kwargs,
        )
        landed_shas.update(wave_landed)
        _extend_ejections_unique(replay_ejections, wave_ejections)
        return wave_base, list(wave_replayed), wave_cap_deferred
    wave_replayed, wave_ejections = replay_verified_commits(
        next_window,
        run_git,
        convergence_ref=effective_convergence_ref,
        max_replayed=wave_replay_max,
        landed_shas_out=wave_landed,
        external_later_items_fn=tail_supersedes_provider,
        cap_deferred_out=wave_cap_deferred,
        commit_order=init_kwargs.get("commit_order"),
    )
    landed_shas.update(wave_landed)
    _extend_ejections_unique(replay_ejections, wave_ejections)
    if wave_replayed:
        replayed_integrated.extend(wave_replayed)
        head = run_git(["rev-parse", "HEAD"])
        if getattr(head, "returncode", 1) != 0:
            raise RuntimeError("Could not resolve staging HEAD after cap-deferred window refill")
        integration_base_sha = str(head.stdout).strip()
    return integration_base_sha, replayed_integrated, wave_cap_deferred


def _handled_replay_shas(
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    landed_shas: set[str],
) -> set[str]:
    return {
        _raw_item_sha(it).lower() for it in replayed_integrated if _raw_item_sha(it)
    } | {
        str(e.get("commit") or "").strip().lower() for e in replay_ejections if isinstance(e, Mapping) and e.get("commit")
    } | {
        str(s).strip().lower() for s in landed_shas if s
    }


def _filter_unhandled_deferred(
    remaining_items: Sequence[Dict[str, Any]],
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    landed_shas: set[str],
) -> List[Dict[str, Any]]:
    handled = _handled_replay_shas(replayed_integrated, replay_ejections, landed_shas)
    return [it for it in remaining_items if _raw_item_sha(it).lower() not in handled]


def _merge_wave_cap_deferred(replay_cap_deferred: List[str], wave_cap_deferred: Sequence[str]) -> bool:
    if wave_cap_deferred:
        seen_rcd = {s.strip().lower() for s in replay_cap_deferred if s}
        replay_cap_deferred.extend(s for s in wave_cap_deferred if s and s.strip().lower() not in seen_rcd)
    return bool(wave_cap_deferred or replay_cap_deferred)


def _reinsert_orphaned_window_items(
    next_window: Sequence[Dict[str, Any]],
    remaining_items: List[Dict[str, Any]],
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    landed_shas: set[str],
    replay_cap_deferred: Sequence[str],
) -> List[Dict[str, Any]]:
    handled = _handled_replay_shas(replayed_integrated, replay_ejections, landed_shas)
    deferred_now = {s.strip().lower() for s in replay_cap_deferred if s}
    orphaned = [
        it for it in next_window
        if (sha := _raw_item_sha(it).lower()) and sha not in handled and sha not in deferred_now
    ]
    return [*orphaned, *remaining_items] if orphaned else remaining_items


def _finalize_cap_deferred_refill(
    remaining_items: Sequence[Dict[str, Any]],
    cap_deferred: List[str],
    attempt_verified: Sequence[Dict[str, Any]],
    replayed_integrated: Sequence[Dict[str, Any]],
    replay_ejections: Sequence[Dict[str, Any]],
    batch_state: Optional[Dict[str, Any]],
    *,
    landed_shas: set[str],
    replay_cap_deferred: List[str],
    had_unscanned_prefix: bool,
    all_pending_scanned: bool,
    rounds_run: int,
    max_rounds: int,
) -> None:
    handled = _handled_replay_shas(replayed_integrated, replay_ejections, landed_shas)
    replay_cap_deferred[:] = [sha for sha in replay_cap_deferred if sha and sha.strip().lower() not in handled]
    filtered = [it for it in remaining_items if _raw_item_sha(it).lower() not in handled]
    cap_deferred[:] = [sha for it in filtered if (sha := _raw_item_sha(it))]
    if batch_state is not None:
        batch_state["selected_commits"] = len(attempt_verified)
        batch_state["cap_deferred_commits"] = list(cap_deferred)
        batch_state["cap_deferred_refill_rounds"] = rounds_run
        if not cap_deferred and not replay_cap_deferred and not had_unscanned_prefix and all_pending_scanned:
            batch_state["prefix_truncated"] = False
            has_other_partial = bool(
                replay_ejections
                or batch_state.get("has_isolated_commits")
                or batch_state.get("deferred_issue_bundle_commits")
                or batch_state.get("deferred_attested_commits")
                or batch_state.get("deferred_unverified_commits")
            )
            if not has_other_partial:
                batch_state["partial_batch"] = False
    print(
        f"[release-train] event=cap_deferred_window_refill rounds={rounds_run} max_rounds={max_rounds} "
        f"replayed={len(replayed_integrated)} remaining_cap_deferred={len(cap_deferred)} "
        f"replay_ejections={len(replay_ejections)}",
        file=sys.stderr,
        flush=True,
    )


def refill_cap_deferred_window(
    staging_branch: str,
    main_sha: str,
    integration_base_sha: str,
    verified_integrated: List[Dict[str, Any]],
    cap_deferred_items: Sequence[Dict[str, Any]],
    cap_deferred: List[str],
    replayed_integrated: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    replay_cap_deferred: List[str],
    landed_shas: set[str],
    expected_units: Dict[str, frozenset[str]],
    *,
    effective_max: int,
    effective_convergence_ref: str,
    initialize_staging_branch_fn: Callable[..., Any],
    run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any],
    tail_supersedes_provider: Callable[[str], Sequence[Mapping[str, Any]]],
    batch_state: Optional[Dict[str, Any]],
    had_unscanned_prefix: bool = False,
    all_pending_scanned: bool = False,
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Advance and refill from verified cap_deferred units in bounded waves when replay frees slots."""
    from _release_train_attested_replay import (
        _resolve_hard_max_commits,
        resolve_replay_max,
        rollback_unpaired_replayed_commits,
    )
    from _release_train_batch_floor import count_net_effective_issues
    from _release_train_issue_bundle import collect_expected_atomic_units

    max_rounds = resolve_max_cap_deferred_refill_rounds()
    if not cap_deferred_items:
        return integration_base_sha, replayed_integrated, replay_ejections, verified_integrated
    remaining_items: List[Dict[str, Any]] = _filter_unhandled_deferred(
        cap_deferred_items, replayed_integrated, replay_ejections, landed_shas,
    )
    should_refill = not (
        effective_max <= 0
        or max_rounds <= 0
        or (batch_state or {}).get("cap_starved")
        or replay_cap_deferred
        or (not replay_ejections and len(replayed_integrated) >= len(verified_integrated))
    )
    hard_cap = _resolve_hard_max_commits(effective_max) if should_refill else 0
    attempt_verified: List[Dict[str, Any]] = list(verified_integrated)
    rounds_run = 0
    for _ in range(max_rounds if should_refill else 0):
        remaining_items = _filter_unhandled_deferred(remaining_items, replayed_integrated, replay_ejections, landed_shas)
        next_window, remaining_items = select_next_cap_deferred_window(
            remaining_items, replayed_integrated, effective_max=effective_max, hard_cap=hard_cap,
        )
        if not next_window:
            break
        remaining_quota = max(0, effective_max - count_net_effective_issues(replayed_integrated))
        wave_replay_max = min(
            resolve_replay_max(next_window, remaining_quota),
            max(0, hard_cap - len(replayed_integrated)),
        )
        if wave_replay_max <= 0:
            remaining_items = [*next_window, *remaining_items]
            break
        rounds_run += 1
        seen_attempt = {_raw_item_sha(it).lower() for it in attempt_verified if _raw_item_sha(it)}
        attempt_verified.extend(it for it in next_window if _raw_item_sha(it).lower() not in seen_attempt)
        for uid, shas in collect_expected_atomic_units(next_window).items():
            expected_units[uid] = frozenset((*expected_units.get(uid, ()), *shas))
        integration_base_sha, replayed_integrated, wave_cap_deferred = _replay_cap_deferred_wave(
            staging_branch, main_sha, integration_base_sha, next_window, replayed_integrated, replay_ejections, landed_shas,
            wave_replay_max=wave_replay_max, effective_convergence_ref=effective_convergence_ref,
            initialize_staging_branch_fn=initialize_staging_branch_fn, run_git=run_git,
            init_kwargs=init_kwargs, tail_supersedes_provider=tail_supersedes_provider,
        )
        _merge_wave_cap_deferred(replay_cap_deferred, wave_cap_deferred)
        if replayed_integrated:
            rb_kwargs: Dict[str, Any] = {**init_kwargs, "integration_ref": None, "has_unverified": True}
            if "max_replayed" in rb_kwargs:
                rb_kwargs["max_replayed"] = min(max(effective_max, len(attempt_verified)), hard_cap)
            integration_base_sha, replayed_integrated, replay_ejections = rollback_unpaired_replayed_commits(
                staging_branch, main_sha, integration_base_sha, replayed_integrated, replay_ejections,
                initialize_staging_branch_fn, run_git, rb_kwargs,
                expected_units=expected_units, landed_shas=landed_shas if "landed_shas_out" in init_kwargs else None,
                original_verified=attempt_verified,
            )
        remaining_items = _reinsert_orphaned_window_items(
            next_window, remaining_items, replayed_integrated, replay_ejections, landed_shas, replay_cap_deferred,
        )
        if replay_cap_deferred or not remaining_items:
            break
    if rounds_run > 0 or len(remaining_items) < len(cap_deferred_items):
        _finalize_cap_deferred_refill(
            remaining_items, cap_deferred, attempt_verified, replayed_integrated, replay_ejections, batch_state,
            landed_shas=landed_shas, replay_cap_deferred=replay_cap_deferred,
            had_unscanned_prefix=had_unscanned_prefix, all_pending_scanned=all_pending_scanned,
            rounds_run=rounds_run, max_rounds=max_rounds,
        )
    return integration_base_sha, replayed_integrated, replay_ejections, attempt_verified


def _update_top_up_batch_state(
    batch_state: Optional[Dict[str, Any]],
    *,
    replayed_count: int,
    has_remaining: bool,
    has_isolated: bool,
) -> None:
    if batch_state is None:
        return
    batch_state["selected_commits"] = replayed_count
    if has_remaining or has_isolated:
        batch_state["partial_batch"] = True
    if has_isolated:
        batch_state["has_isolated_commits"] = True
    if not has_remaining and not batch_state.get("cap_deferred_commits"):
        batch_state["prefix_truncated"] = False


def _extract_rollup_checks(status_rollup: Sequence[Dict[str, Any]]) -> Dict[str, str]:
    """Extract lowercase check-conclusion mapping from statusCheckRollup entries."""
    checks: Dict[str, str] = {}
    for entry in status_rollup:
        check_name = str(entry.get("name") or entry.get("context") or "")
        if check_name:
            checks[check_name] = str(entry.get("conclusion") or entry.get("state") or "").lower()
    return checks


def _build_replayed_candidate_prs(
    replayed_integrated: Sequence[Dict[str, Any]],
    today_branch: str,
    integrated_commit_shas_out: Optional[Dict[int, str]],
    candidate_cls: Any,
    *,
    repo_name: str = "",
) -> List[Any]:
    """Convert replayed integration records to CandidatePRs and populate commit SHA mapping."""
    from release_train_common import extract_pr_comment_bodies, is_positive_int
    from release_train_issue_close import _parse_closing_issue_refs

    integrated_prs: List[Any] = []
    for item in replayed_integrated:
        meta = item.get("pr_meta")
        if not isinstance(meta, dict) or not meta.get("number"):
            continue
        pr_num = int(meta["number"])
        commit_sha = str(item.get("replayed_sha") or (item.get("commit") or {}).get("sha") or "").strip()
        if commit_sha and integrated_commit_shas_out is not None:
            integrated_commit_shas_out[pr_num] = commit_sha
        cand = candidate_cls(
            number=pr_num,
            title=str(meta.get("title") or ""),
            head_sha=str(meta.get("headRefOid") or ""),
            created_at=str(meta.get("createdAt") or ""),
            is_draft=False,
            labels=[str(label.get("name") or "") for label in (meta.get("labels") or [])],
            checks=_extract_rollup_checks(meta.get("statusCheckRollup") or []),
            comments=extract_pr_comment_bodies(meta),
            base_branch=today_branch,
            body=str(meta.get("body") or ""),
            closing_issues=_parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name),
        )
        if is_positive_int(item.get("attested_by_pr")):
            cand.attested_by_pr = int(item["attested_by_pr"])
        if (uid := str(item.get("atomic_unit_id") or "").strip()):
            cand.atomic_unit_id = uid
        integrated_prs.append(cand)
    return integrated_prs
