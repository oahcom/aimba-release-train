"""Private release-branch sync, staging, and PR lifecycle helpers for release_train_integration."""
from __future__ import annotations

from datetime import timedelta
from dataclasses import dataclass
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
    from scripts.ci import _release_train_batch_floor as _bf
    from scripts.ci import _release_train_integration_helpers as _int_helpers
    from scripts.ci._release_train_attestation_helpers import (
        resolve_cycle_memo_enabled,
        resolve_cycle_memo_max_entries,
    )
    from scripts.ci._release_train_integrated_conflict_guard import (
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )
    from scripts.ci.release_train_signal_guard import RunCancelledError
    from scripts.ci._release_train_turbo_runtime import UnreapedChildProcessError
except ImportError:  # pragma: no cover
    import _release_train_batch_floor as _bf  # type: ignore[no-redef]
    import _release_train_integration_helpers as _int_helpers  # type: ignore[no-redef]
    from _release_train_attestation_helpers import (  # type: ignore[no-redef]
        resolve_cycle_memo_enabled,
        resolve_cycle_memo_max_entries,
    )
    from _release_train_integrated_conflict_guard import (  # type: ignore[no-redef]
        _eject_integrated_pr,
        _resolve_integrated_conflict_escalation_threshold,
    )
    from release_train_signal_guard import RunCancelledError  # type: ignore[no-redef]
    from _release_train_turbo_runtime import UnreapedChildProcessError  # type: ignore[no-redef]

from release_train_git_utils import replay_verified_commits

_stream_item_sha = _bf.stream_item_sha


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
    baseline_cache: Optional[Dict[Tuple[str, str], Tuple[bool, frozenset[str]]]] = None,
    baseline_cache_max_entries: Optional[int] = None,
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
        baseline_cache=baseline_cache,
        baseline_cache_max_entries=baseline_cache_max_entries,
    )
    head = run_git(["rev-parse", "HEAD"])
    if getattr(head, "returncode", 1) != 0:
        raise RuntimeError(f"Could not resolve staging HEAD for {staging_branch}")
    return str(head.stdout).strip(), replayed, ejected


def _resolve_partial_batch_convergence_ref(
    run_git: Callable[[Sequence[str]], Any],
    integration_ref: str,
    *,
    partial_batch: bool,
    cut_sha: Optional[str],
) -> Tuple[str, Optional[str]]:
    """Align partial-batch convergence_ref to cut_sha (Fail-Closed on non-partial/invalid/non-ancestor)."""
    norm_cut = str(cut_sha or "").strip().lower()
    if (
        not partial_batch
        or not re.fullmatch(r"[0-9a-f]{40}", norm_cut)
        or getattr(run_git(["merge-base", "--is-ancestor", norm_cut, integration_ref]), "returncode", 1) != 0
    ):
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
        memo_on = resolve_cycle_memo_enabled()
        if "baseline_cache" in init_params:
            init_kwargs["baseline_cache"] = {} if memo_on else None
        if "baseline_cache_max_entries" in init_params:
            init_kwargs["baseline_cache_max_entries"] = resolve_cycle_memo_max_entries() if memo_on else None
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
    max_prs: Optional[int] = None,
    truncated_out: Optional[List[int]] = None,
    comment_enabled: bool = False,
    compare_status: str = "ancestor",
    comment_failures: Optional[List[Dict[str, Any]]] = None,
) -> List[int]:
    """Retarget every remaining open PR from one base branch to another."""
    if old_base == new_base:
        return []
    prs = list(gh.list_open_prs_by_base(old_base) or ())
    if max_prs is not None:
        selected = prs[:max_prs]
        overflow = len(prs) - len(selected)
        if truncated_out is not None and overflow > 0:
            truncated_out.append(overflow)
    else:
        selected = prs
    retargeted: List[int] = []
    for pr in selected:
        number = int(pr["number"] if isinstance(pr, Mapping) else pr)
        try:
            gh.retarget_pr_base(number, new_base)
        except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
            raise
        except Exception as exc:
            if failures is None:
                raise
            failures.append({"number": number, "error": f"{type(exc).__name__}: {exc}"})
            continue
        retargeted.append(number)
        if comment_enabled:
            _int_helpers.post_rollover_audit_comment(
                gh, number, old_base, new_base,
                compare_status=compare_status, comment_failures=comment_failures,
            )
    return retargeted


def _rollover_audit_log(
    status: str, *, old_base: Optional[str], new_base: str, retargeted: Sequence[int] = (),
    failed: Sequence[Mapping[str, Any]] = (), checked_bases: Sequence[str] = (),
    refused_bases: Sequence[Mapping[str, Any]] = (), reason: Optional[str] = None,
    max_prs: Optional[int] = None, truncated_count: int = 0, comment_failed: int = 0,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "event": "rollover_retarget", "status": status, "old_base": old_base, "new_base": new_base,
        "checked_bases": list(checked_bases), "retargeted_count": len(retargeted),
        "failed_count": len(failed), "refused_count": len(refused_bases),
        "max_prs": max_prs, "truncated_count": truncated_count,
        "comment_failed": comment_failed, "reason": reason or status,
    }
    print(
        f"[release-train] rollover_retarget status={status} old_base={old_base} "
        f"new_base={new_base} checked_bases={len(checked_bases)} "
        f"retargeted_count={len(retargeted)} failed_count={len(failed)} "
        f"refused_count={len(refused_bases)} max_prs={max_prs} "
        f"truncated_count={truncated_count} comment_failed={comment_failed} reason={record['reason']}"
        + (f" failures={list(failed)!r}" if failed else ""),
        file=sys.stderr,
    )
    return record


def _rollover_outcome(
    status: str, *, old_base: Optional[str], new_base: str, reason: Optional[str] = None,
    checked_bases: Sequence[str] = (), refused_bases: Optional[Sequence[Mapping[str, Any]]] = None,
    retargeted: Sequence[int] = (), failed: Sequence[Mapping[str, Any]] = (), **extra: Any,
) -> Dict[str, Any]:
    max_prs = extra.get("max_prs")
    truncated_count = int(extra.get("truncated_count") or 0)
    comment_failed = int(extra.get("comment_failed") or 0)
    audit = _rollover_audit_log(
        status, old_base=old_base, new_base=new_base, retargeted=retargeted,
        failed=failed, checked_bases=checked_bases, refused_bases=refused_bases or (), reason=reason,
        max_prs=max_prs, truncated_count=truncated_count, comment_failed=comment_failed,
    )
    out: Dict[str, Any] = {
        "status": status, "old_base": old_base, "new_base": new_base, **extra,
        "checked_bases": list(checked_bases), "retargeted": list(retargeted),
        "failed": list(failed), "audit": audit,
    }
    if refused_bases is not None:
        out["refused_bases"] = list(refused_bases)
    return out


def retarget_rollover_open_prs(
    gh: Any,
    today_branch: str,
    *,
    dry_run: bool = False,
    retarget_fn: Optional[Callable[..., List[int]]] = None,
) -> Dict[str, Any]:
    """Fail-closed midnight rollover retargeting from older release branches to today_branch.

    Scans only older ``release/YYYY-MM-DD`` branches that have open PRs (falling back to yesterday's
    branch when diagnostics listing is unavailable) when each candidate exists AND is an ancestor of
    (or identical to) ``today_branch`` (``ahead_by == 0`` and status in ``{"identical", "behind", ""}``).
    """
    today_date = _int_helpers._parse_release_branch_date(today_branch)
    if today_date is None:
        return _rollover_outcome("skipped_invalid_branch", old_base=None, new_base=today_branch, reason="invalid_today_branch")
    yesterday_branch = f"release/{(today_date - timedelta(days=1)).isoformat()}"
    if not _int_helpers.parse_rollover_bool_env(_int_helpers.ROLLOVER_RETARGET_ENABLED_ENV, default=True):
        return _rollover_outcome("disabled_by_env", old_base=yesterday_branch, new_base=today_branch, reason="disabled_by_env")
    max_prs = _int_helpers.resolve_rollover_retarget_max_prs()
    comment_enabled = _int_helpers.parse_rollover_bool_env(_int_helpers.ROLLOVER_RETARGET_COMMENT_ENABLED_ENV, default=True)
    if not callable(getattr(gh, "branch_exists", None)) or not callable(getattr(gh, "compare_branches", None)):
        return _rollover_outcome("skipped_unsupported_client", old_base=yesterday_branch, new_base=today_branch, reason="unsupported_client", max_prs=max_prs)
    if not gh.branch_exists(today_branch):
        return _rollover_outcome("skipped_today_missing", old_base=yesterday_branch, new_base=today_branch, reason="today_branch_missing", max_prs=max_prs)
    candidate_bases, prs_by_base, used_diag = _int_helpers.discover_older_release_bases_with_prs(gh, today_date, yesterday_branch)
    if used_diag and not candidate_bases:
        if not gh.branch_exists(yesterday_branch):
            return _rollover_outcome("skipped_yesterday_missing", old_base=yesterday_branch, new_base=today_branch, reason="yesterday_branch_missing", max_prs=max_prs)
        return _rollover_outcome("no_open_prs", old_base=yesterday_branch, new_base=today_branch, reason="no_open_prs", checked_bases=(), max_prs=max_prs)
    existing_bases = [base for base in candidate_bases if gh.branch_exists(base)]
    if not existing_bases:
        return _rollover_outcome("skipped_yesterday_missing", old_base=yesterday_branch, new_base=today_branch, reason="yesterday_branch_missing", max_prs=max_prs)
    eligible_bases, refused_bases = _int_helpers.verify_rollover_bases(gh, existing_bases, today_branch, prs_by_base)
    primary_old_base = yesterday_branch if yesterday_branch in existing_bases else existing_bases[0]
    if not eligible_bases:
        first_refused = refused_bases[0]
        return _rollover_outcome(
            "refused_not_ancestor", old_base=first_refused["old_base"], new_base=today_branch,
            reason=f"not_ancestor:{first_refused['compare_status']}", checked_bases=existing_bases,
            refused_bases=refused_bases, ahead_by=first_refused["ahead_by"],
            compare_status=first_refused["compare_status"], max_prs=max_prs,
        )
    if dry_run or bool(getattr(gh, "dry_run", False)):
        return _rollover_outcome(
            "dry_run", old_base=primary_old_base, new_base=today_branch, reason="dry_run",
            checked_bases=existing_bases, refused_bases=refused_bases,
            ahead_by=0, compare_status=eligible_bases[0][1], max_prs=max_prs,
        )
    retargeted, failures, comment_failures, truncated_count = _int_helpers.execute_rollover_retargets(
        gh, eligible_bases, today_branch, prs_by_base,
        max_prs=max_prs, comment_enabled=comment_enabled,
        retarget_fn=retarget_open_prs if retarget_fn is None else retarget_fn,
    )
    status = "partial_failure" if failures else ("retargeted" if retargeted else ("refused_not_ancestor" if refused_bases else "no_open_prs"))
    return _rollover_outcome(
        status, old_base=primary_old_base, new_base=today_branch, reason=status,
        checked_bases=existing_bases, refused_bases=refused_bases,
        retargeted=retargeted, failed=failures, ahead_by=0, compare_status=eligible_bases[0][1],
        max_prs=max_prs, truncated_count=truncated_count,
        comment_failed=len(comment_failures), comment_failures=comment_failures,
    )


def eject_replay_failures(
    gh: Any, replay_ejections: Sequence[Mapping[str, Any]], today_branch: str, *,
    main_sha: str = "", conflict_state_path: Optional[Path] = None, lock_file: Optional[Union[str, Path]] = None,
) -> None:
    """Apply Phase 0 replay failures to GitHub PR state when a PR number exists."""
    eject_kw: Dict[str, Any] = {
        "stage": "phase0_replay", "main_sha": main_sha, "conflict_state_path": conflict_state_path,
        "lock_file": lock_file, "escalation_threshold": _resolve_integrated_conflict_escalation_threshold(),
    }
    for item in replay_ejections:
        pr_num = item.get("number")
        raw_reason = str(item.get("reason") or "replay_conflict")
        if pr_num is None:
            attested_pr = item.get("attested_by_pr")
            has_attested_pr = isinstance(attested_pr, int) and not isinstance(attested_pr, bool) and attested_pr > 0
            commit_sha = str(item.get("commit") or "").strip()
            if has_attested_pr and raw_reason == "cherry_pick_conflict_after_main_hotfix":
                sha_suffix = f" (attested commit {commit_sha[:12]})" if commit_sha else ""
                _eject_integrated_pr(
                    gh, attested_pr, today_branch, raw_reason,
                    f"Phase 0 replay on {today_branch}: {raw_reason}{sha_suffix}",
                    eject_message=f"Failed Phase 0 replay on {today_branch}: {raw_reason}{sha_suffix}",
                    **eject_kw,
                )
                continue
            if item.get("transient"):
                print(f"WARNING: deferring unassociated commit {commit_sha[:12] or 'unknown'} on {today_branch} without permanent ejection label: {raw_reason}", file=sys.stderr)
            continue
        pr_int = int(pr_num)
        phase0_reason = f"Phase 0 replay on {today_branch}: {raw_reason}"
        if "merge_back_conflict_with_release_branch" in raw_reason:
            _eject_integrated_pr(gh, pr_int, today_branch, raw_reason, phase0_reason, **eject_kw)
            continue
        if item.get("transient"):
            print(f"WARNING: deferring PR #{pr_int} on {today_branch} without permanent ejection label: {raw_reason}", file=sys.stderr)
            continue
        _eject_integrated_pr(
            gh, pr_int, today_branch, raw_reason, phase0_reason,
            eject_message=f"Failed Phase 0 replay on {today_branch}: {raw_reason}", **eject_kw,
        )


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
            number=pr_num, title=str(meta.get("title") or ""),
            head_sha=str(meta.get("headRefOid") or ""), created_at=str(meta.get("createdAt") or ""), is_draft=False,
            labels=[str(label.get("name") or "") for label in (meta.get("labels") or [])],
            checks=_extract_rollup_checks(meta.get("statusCheckRollup") or []), comments=extract_pr_comment_bodies(meta),
            base_branch=today_branch, body=str(meta.get("body") or ""),
            closing_issues=_parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name),
        )
        if is_positive_int(item.get("attested_by_pr")):
            cand.attested_by_pr = int(item["attested_by_pr"])
        if item.get("attested_by_promoted_main_pr") is True:
            cand.attested_by_promoted_main_pr = True
        if (m_sha := str(item.get("attested_by_promoted_main_sha") or "").strip()):
            cand.attested_by_promoted_main_sha = m_sha
        if (uid := str(item.get("atomic_unit_id") or "").strip()):
            cand.atomic_unit_id = uid
        integrated_prs.append(cand)
    return integrated_prs


@dataclass(frozen=True)
class _StreamWaveContext:
    """Typed immutable context shared across streaming wave top-up helpers."""

    staging_branch: str
    main_sha: str
    convergence_ref: str
    effective_max: int
    hard_cap: int
    already_replayed_shas: set[str]
    isolate_unverified: bool
    run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]
    init_fn: Callable[..., Any]
    run_git: Callable[[Sequence[str]], Any]
    init_kwargs: Mapping[str, Any]
    batch_state: Optional[Dict[str, Any]]
    tmpdir: str
    repo_name: str
    get_pr_meta: Optional[Callable[[int], Any]]
    resolve_pr_num: Optional[Callable[[str], Optional[int]]]
    wave0_supersedes_shas: frozenset[str] = frozenset()
    rollback_unpaired_out: Optional[List[int]] = None


@dataclass
class _StreamWaveState:
    """Mutable cross-wave state threaded through streaming wave top-up helpers."""

    carry_over: List[Dict[str, Any]]
    blocking_pool: List[Any]
    attempt_verified: List[Dict[str, Any]]
    replayed: List[Dict[str, Any]]
    replay_ejections: List[Dict[str, Any]]
    ejected: List[Dict[str, Any]]
    replay_cap_deferred: List[str]
    landed_shas: set[str]
    expected_units: Dict[str, frozenset[str]]


def _handled_stream_shas(st: _StreamWaveState) -> set[str]:
    return (
        {_stream_item_sha(it).lower() for it in st.replayed if _stream_item_sha(it)}
        | {sha for e in (*st.replay_ejections, *st.ejected) if (sha := _stream_item_sha(e).lower())}
        | {str(s).strip().lower() for s in st.landed_shas if s}
    )


def _record_stream_unverified(
    more_unverified: Sequence[Dict[str, Any]], *, isolate_unverified: bool,
    replay_ejections: List[Dict[str, Any]], ejected: List[Dict[str, Any]], blocking_pool: List[Any],
) -> bool:
    """Split and record unverified items discovered during incremental streaming waves."""
    from _release_train_attested_replay import split_blocked_attestor_ledger, split_structural_skips
    from gh_transient_retry import is_transient_audit_record
    from release_train_common import is_positive_int
    from release_train_integration import IntegrationAuditBlockedError, TransientAuditError

    filtered, blocked_attestors = split_blocked_attestor_ledger(more_unverified)
    _bf.extend_unique_blocking_pool(blocking_pool, blocked_attestors)
    filtered, _ = split_structural_skips(filtered)
    filtered = [
        u for u in filtered
        if not (isinstance(u, dict) and (u.get("structural_skip") or u.get("blocked_attestor")))
    ]
    if not filtered:
        return False
    if transient := [u for u in filtered if is_transient_audit_record(u)]:
        raise TransientAuditError(transient)
    if not isolate_unverified:
        raise IntegrationAuditBlockedError(filtered)
    _bf.extend_unique_blocking_pool(blocking_pool, filtered)
    for uitem in filtered:
        raw_csha = _stream_item_sha(uitem)
        pr_num = uitem.get("pr_number")
        valid_pr = is_positive_int(pr_num)
        entry: Dict[str, Any] = {
            "number": pr_num if valid_pr else 0,
            "commit": raw_csha,
            "reason": f"evidence: {uitem.get('reason') or 'evidence verification failed'}",
        }
        for flag in ("deferred", "transient"):
            if uitem.get(flag) is True:
                entry[flag] = True
        if is_positive_int(uitem.get("attested_by_pr")):
            entry["attested_by_pr"] = int(uitem["attested_by_pr"])
        _bf.extend_unique_ejections(
            replay_ejections if valid_pr else ejected, (entry,),
            extra_seen=ejected if valid_pr else replay_ejections,
        )
    return True


def _merge_wave_deferred_state(batch_state: Optional[Dict[str, Any]], wave_state: Mapping[str, Any]) -> bool:
    deferred_hit = bool(wave_state.get("deferred_attested_commits") or wave_state.get("deferred_issue_bundle_commits"))
    if batch_state is not None:
        for key in ("deferred_attested_commits", "deferred_issue_bundle_commits"):
            vals = wave_state.get(key) or []
            if vals:
                existing = list(batch_state.get(key) or ())
                seen_v = {str(s).strip().lower() for s in existing}
                batch_state[key] = [*existing, *(s for s in vals if str(s).strip().lower() not in seen_v)]
    return deferred_hit


def _pull_next_stream_wave(
    ctx: _StreamWaveContext, st: _StreamWaveState, pending: Sequence[str], cursor: int,
    handled_shas: set[str], need: int, rem_commits: int,
) -> Tuple[List[Dict[str, Any]], int, bool, bool, bool]:
    """Pull next atomic wave from carry_over or pending[cursor:] via canonical prepare_staging_attested_batch."""
    from _release_train_attested_replay import _invoke_run_audit_with_tail, prepare_staging_attested_batch
    from _release_train_issue_bundle import normalize_prior_ejection_nodes

    if st.carry_over:
        next_window, st.carry_over[:] = _bf.pack_stream_atomic_units(
            st.carry_over, st.replayed, effective_max=ctx.effective_max, hard_cap=ctx.hard_cap,
        )
        return next_window, cursor, False, False, not bool(next_window)
    if cursor >= len(pending):
        return [], cursor, False, False, True
    next_end = min(len(pending), cursor + min(need, rem_commits))
    chunk = [sha for sha in pending[cursor:next_end] if sha.lower() not in handled_shas]
    cursor = next_end
    if not chunk:
        return [], cursor, False, False, False
    more_verified, more_unverified = _invoke_run_audit_with_tail(ctx.run_audit_fn, chunk, pending[cursor:])
    isolated_hit = _record_stream_unverified(
        more_unverified, isolate_unverified=ctx.isolate_unverified,
        replay_ejections=st.replay_ejections, ejected=st.ejected, blocking_pool=st.blocking_pool,
    )
    if not more_verified:
        return [], cursor, isolated_hit, False, False
    pool_shas = {_stream_item_sha(it).lower() for it in st.blocking_pool if isinstance(it, Mapping)} - {""}
    prior_ej = normalize_prior_ejection_nodes(
        (*st.replay_ejections, *st.ejected), ctx.resolve_pr_num, exclude_shas=pool_shas,
    )
    wave_state: Dict[str, Any] = {}
    wave_ejected: List[Dict[str, Any]] = []
    wave_tail_scan: Dict[str, Any] = {}
    batch_state = ctx.batch_state
    prepared = prepare_staging_attested_batch(
        more_verified, pending, set(ctx.already_replayed_shas) | handled_shas,
        ctx.run_audit_fn, wave_ejected, wave_state,
        isolated_unverified=(), repo_dir=ctx.tmpdir,
        blocked_attestor_ledger=(batch_state or {}).get("blocked_attestor_ledger") or (),
        repo_name=ctx.repo_name, get_pr_meta=ctx.get_pr_meta, resolve_pr_num=ctx.resolve_pr_num,
        remaining_unverified=[*st.blocking_pool, *prior_ej], tail_scan_state=wave_tail_scan,
    )
    _bf.extend_unique_blocking_pool(st.blocking_pool, wave_tail_scan.get("extra_unverified") or ())
    _bf.extend_unique_ejections(st.ejected, wave_ejected, extra_seen=st.replay_ejections)
    deferred_hit = _merge_wave_deferred_state(batch_state, wave_state)
    indeterminate_stop = any(e.get("reason") == "atomic_unit_blocked_by_indeterminate_blocker" for e in wave_ejected)
    next_window, overflow = _bf.pack_stream_atomic_units(
        prepared, st.replayed, effective_max=ctx.effective_max, hard_cap=ctx.hard_cap,
    )
    st.carry_over.extend(overflow)
    return next_window, cursor, isolated_hit, deferred_hit, indeterminate_stop


def _build_wave_init_kwargs(
    init_kwargs: Mapping[str, Any], convergence_ref: str, ext_later: Any, **overrides: Any,
) -> Dict[str, Any]:
    kw: Dict[str, Any] = {**init_kwargs, "integration_ref": None, "has_unverified": True}
    for k, v in (("convergence_ref", convergence_ref), ("external_later_items_fn", ext_later), *overrides.items()):
        if k in kw:
            kw[k] = v
    return kw


def _make_wave0_scoped_supersedes(
    base_ext_later: Optional[Callable[[str], Sequence[Mapping[str, Any]]]], allowed_shas: frozenset[str],
) -> Optional[Callable[[str], Sequence[Mapping[str, Any]]]]:
    """Restrict Wave 0 frozen supersedes provider strictly to Wave 0/carry_over SHAs during full rebuild."""
    if base_ext_later is None or not allowed_shas:
        return None

    def _scoped(target_sha: str) -> Sequence[Mapping[str, Any]]:
        if str(target_sha or "").strip().lower() not in allowed_shas:
            return ()
        return base_ext_later(target_sha)

    full_conv = getattr(base_ext_later, "full_convergence_ref", None)
    if full_conv:
        setattr(_scoped, "full_convergence_ref", full_conv)
    return _scoped


def _merge_wave_cap_deferred(replay_cap_deferred: List[str], wave_cap_deferred: Sequence[str]) -> None:
    if not wave_cap_deferred:
        return
    seen_rcd = {s.strip().lower() for s in replay_cap_deferred if s}
    replay_cap_deferred.extend(s for s in wave_cap_deferred if s and s.strip().lower() not in seen_rcd)


def _replay_stream_wave(
    ctx: _StreamWaveContext, st: _StreamWaveState, integration_base_sha: str,
    next_window: Sequence[Dict[str, Any]],
) -> Tuple[str, bool]:
    """Replay one streaming wave with isolated wave_landed state and post-wave atomic rollback."""
    from _release_train_attested_replay import resolve_replay_max, rollback_unpaired_replayed_commits
    from _release_train_issue_bundle import collect_expected_atomic_units

    remaining_quota = max(0, ctx.effective_max - _bf.count_net_effective_issues(st.replayed))
    wave_replay_max = min(resolve_replay_max(next_window, remaining_quota), max(0, ctx.hard_cap - len(st.replayed)))
    if wave_replay_max <= 0:
        return integration_base_sha, False
    before_replayed_shas = {_stream_item_sha(it).lower() for it in st.replayed if _stream_item_sha(it)}
    seen_attempt = {_stream_item_sha(it).lower() for it in st.attempt_verified if _stream_item_sha(it)}
    st.attempt_verified.extend(it for it in next_window if _stream_item_sha(it).lower() not in seen_attempt)
    for uid, shas in collect_expected_atomic_units(next_window).items():
        st.expected_units[uid] = frozenset((*st.expected_units.get(uid, ()), *shas))
    wave_landed: set[str] = set()
    wave_cap_deferred: List[str] = []
    base_ext_later = ctx.init_kwargs.get("external_later_items_fn")
    scoped_ext_later = _make_wave0_scoped_supersedes(base_ext_later, ctx.wave0_supersedes_shas)
    if not st.replayed:
        wkw = _build_wave_init_kwargs(
            ctx.init_kwargs, ctx.convergence_ref, scoped_ext_later,
            max_replayed=wave_replay_max, landed_shas_out=wave_landed, cap_deferred_out=wave_cap_deferred,
        )
        wave_base, wave_replayed, wave_ej = ctx.init_fn(
            ctx.staging_branch, ctx.main_sha, next_window, ctx.run_git, **wkw,
        )
        if wave_replayed:
            st.replayed[:] = list(wave_replayed)
            integration_base_sha = wave_base
    else:
        wave_replayed, wave_ej = replay_verified_commits(
            next_window, ctx.run_git, convergence_ref=ctx.convergence_ref, max_replayed=wave_replay_max,
            landed_shas_out=wave_landed, external_later_items_fn=scoped_ext_later,
            cap_deferred_out=wave_cap_deferred, commit_order=ctx.init_kwargs.get("commit_order"),
            baseline_cache=ctx.init_kwargs.get("baseline_cache"),
            baseline_cache_max_entries=ctx.init_kwargs.get("baseline_cache_max_entries"),
        )
        if wave_replayed:
            st.replayed.extend(wave_replayed)
    st.landed_shas.update(wave_landed)
    _bf.extend_unique_ejections(st.replay_ejections, wave_ej, extra_seen=st.ejected)
    _merge_wave_cap_deferred(st.replay_cap_deferred, wave_cap_deferred)
    if st.replayed:
        pre_rb_len = len(st.replayed)
        rb_kw = _build_wave_init_kwargs(
            ctx.init_kwargs, ctx.convergence_ref, scoped_ext_later,
            max_replayed=min(max(ctx.effective_max, len(st.attempt_verified)), ctx.hard_cap),
        )
        rb_base, rb_rep, rb_ej = rollback_unpaired_replayed_commits(
            ctx.staging_branch, ctx.main_sha, integration_base_sha, st.replayed, st.replay_ejections,
            ctx.init_fn, ctx.run_git, rb_kw, expected_units=st.expected_units,
            landed_shas=st.landed_shas if "landed_shas_out" in ctx.init_kwargs else None,
            original_verified=st.attempt_verified,
        )
        st.replayed[:] = rb_rep
        st.replay_ejections[:] = rb_ej
        if ctx.rollback_unpaired_out is not None and pre_rb_len > len(st.replayed):
            ctx.rollback_unpaired_out.append(pre_rb_len - len(st.replayed))
        if rb_base:
            integration_base_sha = rb_base
    after_replayed_shas = {_stream_item_sha(it).lower() for it in st.replayed if _stream_item_sha(it)}
    added_any = bool(after_replayed_shas - before_replayed_shas)
    if added_any:
        head = ctx.run_git(["rev-parse", "HEAD"])
        if getattr(head, "returncode", 1) != 0:
            raise RuntimeError("Could not resolve staging HEAD after streaming wave replay")
        integration_base_sha = str(head.stdout).strip()
    return integration_base_sha, added_any


def _requeue_wave_orphans(st: _StreamWaveState, next_window: Sequence[Dict[str, Any]]) -> None:
    handled_after = _handled_stream_shas(st)
    rcd_set = {s.strip().lower() for s in st.replay_cap_deferred if s}
    orphaned = [
        it for it in next_window
        if (s := _stream_item_sha(it).lower()) and s not in handled_after and s not in rcd_set
    ]
    if orphaned:
        st.carry_over[:] = [*orphaned, *st.carry_over]


def _finalize_stream_batch_state(
    st: _StreamWaveState, cap_deferred: List[str], batch_state: Optional[Dict[str, Any]],
    *, has_unscanned: bool, isolated_any: bool, deferred_any: bool,
) -> None:
    handled = _handled_stream_shas(st)
    st.replay_cap_deferred[:] = [s for s in st.replay_cap_deferred if s and s.strip().lower() not in handled]
    st.carry_over[:] = [it for it in st.carry_over if _stream_item_sha(it).lower() not in handled]
    cap_deferred[:] = [s for it in st.carry_over if (s := _stream_item_sha(it))]
    if batch_state is None:
        return
    has_cap_deferred = bool(cap_deferred or st.replay_cap_deferred)
    has_deferred = bool(
        deferred_any
        or batch_state.get("deferred_issue_bundle_commits")
        or batch_state.get("deferred_attested_commits")
    )
    has_isolated = bool(st.replay_ejections or isolated_any or batch_state.get("has_isolated_commits"))
    batch_state["selected_commits"] = len(st.replayed)
    batch_state["cap_deferred_commits"] = list(cap_deferred)
    batch_state["prefix_truncated"] = bool(has_unscanned or has_cap_deferred)
    batch_state["partial_batch"] = bool(has_unscanned or has_cap_deferred or has_deferred or has_isolated)
    if has_isolated:
        batch_state["has_isolated_commits"] = True


def _stream_wave_budget(
    st: _StreamWaveState, pending_len: int, cursor: int, effective_max: int, hard_cap: int,
) -> Tuple[int, int, set[str]]:
    handled = _handled_stream_shas(st)
    st.carry_over[:] = [it for it in st.carry_over if _stream_item_sha(it).lower() not in handled]
    need = max(0, effective_max - _bf.count_net_effective_issues(st.replayed))
    rem_commits = max(0, hard_cap - len(st.replayed))
    if not st.carry_over and cursor >= pending_len:
        return 0, 0, handled
    return need, rem_commits, handled


def _stream_top_up_waves(
    staging_branch: str, main_sha: str, integration_base_sha: str, raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str], initial_cursor: int, verified_integrated: List[Dict[str, Any]],
    cap_deferred_items: Sequence[Dict[str, Any]], cap_deferred: List[str], replayed: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]], replay_cap_deferred: List[str], landed_shas: set[str],
    expected_units: Dict[str, frozenset[str]], *, effective_max: int, convergence_ref: str,
    isolate_unverified: bool, ejected: List[Dict[str, Any]], prior_blocking_pool: Sequence[Any],
    run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    initialize_staging_branch_fn: Callable[..., Any], run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any], batch_state: Optional[Dict[str, Any]],
    is_bridge: Optional[Callable[[str], bool]], tmpdir: str, repo_name: str,
    get_pr_meta: Optional[Callable[[int], Any]], resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    rollback_unpaired_out: Optional[List[int]] = None,
) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Unified streaming wave top-up: drain carry_over then scan pending until quota or exhaustion."""
    if os.environ.get("AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS"):
        print("WARNING: AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS is removed (Issue #477) and ignored", file=sys.stderr)
    max_waves = _bf.resolve_max_stream_waves()
    if effective_max <= 0 or (batch_state or {}).get("cap_starved") or replay_cap_deferred:
        return integration_base_sha, verified_integrated, False
    pending = [
        sha for sha in raw_commit_shas
        if sha not in already_replayed_shas and not (is_bridge is not None and is_bridge(sha))
    ]
    hard_cap = _bf.resolve_quota_hard_cap(effective_max)
    wave0_supersedes_shas = frozenset(
        sha for it in (*verified_integrated, *replayed, *cap_deferred_items)
        if (sha := _stream_item_sha(it).lower())
    )
    ctx = _StreamWaveContext(
        staging_branch=staging_branch, main_sha=main_sha, convergence_ref=convergence_ref,
        effective_max=effective_max, hard_cap=hard_cap, already_replayed_shas=already_replayed_shas,
        isolate_unverified=isolate_unverified, run_audit_fn=run_audit_fn,
        init_fn=initialize_staging_branch_fn, run_git=run_git, init_kwargs=init_kwargs,
        batch_state=batch_state, tmpdir=tmpdir, repo_name=repo_name,
        get_pr_meta=get_pr_meta, resolve_pr_num=resolve_pr_num,
        wave0_supersedes_shas=wave0_supersedes_shas, rollback_unpaired_out=rollback_unpaired_out,
    )
    st = _StreamWaveState(
        carry_over=list(cap_deferred_items), blocking_pool=list(prior_blocking_pool),
        attempt_verified=list(verified_integrated), replayed=replayed,
        replay_ejections=replay_ejections, ejected=ejected,
        replay_cap_deferred=replay_cap_deferred, landed_shas=landed_shas, expected_units=expected_units,
    )
    cursor, streamed_any, isolated_any, deferred_any, ran_wave, waves_run = (
        initial_cursor, False, False, False, False, 0,
    )
    while True:
        need, rem_commits, handled = _stream_wave_budget(st, len(pending), cursor, effective_max, hard_cap)
        if need <= 0 or rem_commits <= 0:
            break
        if waves_run >= max_waves:
            print(
                f"[release-train] event=stream_wave_cap_reached waves={waves_run} max_waves={max_waves} "
                f"cursor={cursor}/{len(pending)} replayed={len(st.replayed)} carry_over={len(st.carry_over)}",
                file=sys.stderr, flush=True,
            )
            break
        waves_run += 1
        ran_wave = True
        progress_before = (
            cursor, len(st.replayed), len(st.replay_ejections),
            len(st.landed_shas), len(ejected), len(st.carry_over),
        )
        next_window, cursor, iso_hit, def_hit, stop_now = _pull_next_stream_wave(
            ctx, st, pending, cursor, handled, need, rem_commits,
        )
        isolated_any = isolated_any or iso_hit
        deferred_any = deferred_any or def_hit
        if next_window:
            integration_base_sha, added = _replay_stream_wave(
                ctx, st, integration_base_sha, next_window,
            )
            streamed_any = streamed_any or added
            _requeue_wave_orphans(st, next_window)
        progress_after = (
            cursor, len(st.replayed), len(st.replay_ejections),
            len(st.landed_shas), len(ejected), len(st.carry_over),
        )
        if stop_now or st.replay_cap_deferred or progress_after == progress_before:
            break
    if ran_wave or len(st.carry_over) < len(cap_deferred_items):
        _finalize_stream_batch_state(
            st, cap_deferred, batch_state,
            has_unscanned=(cursor < len(pending)), isolated_any=isolated_any, deferred_any=deferred_any,
        )
    return integration_base_sha, st.attempt_verified, streamed_any
