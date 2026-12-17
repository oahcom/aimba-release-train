"""Atomic (A, B) attested batch preparation and bounded rollback helpers (Issue #324)."""
from __future__ import annotations

import inspect
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_attested_replay", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_attested_replay", sys.modules[__name__])

try:
    from scripts.ci._release_train_attestation_helpers import (
        _collect_verified_attestors,
        _match_verified_attestor,
        _promote_attested_blocked_records,
    )
    from scripts.ci.release_train_common import is_hex40, is_positive_int
    from scripts.ci.release_train_convergence import (
        bundle_attested_convergence_pairs,
        enforce_replayed_pair_atomicity,
    )
except ImportError:  # pragma: no cover
    from _release_train_attestation_helpers import (  # type: ignore[no-redef]
        _collect_verified_attestors,
        _match_verified_attestor,
        _promote_attested_blocked_records,
    )
    from release_train_common import is_hex40, is_positive_int  # type: ignore[no-redef]
    from release_train_convergence import (  # type: ignore[no-redef]
        bundle_attested_convergence_pairs,
        enforce_replayed_pair_atomicity,
    )


def _commit_sha_of(item: Any) -> str:
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    if isinstance(commit, Mapping):
        return str(commit.get("sha") or "")
    return ""


def resolve_effective_commit_shas(
    commit_shas: Optional[Sequence[str]],
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    commit_shas_count: int,
) -> List[str]:
    """Return audited commit SHAs, falling back to the audited batch size for legacy callers.

    Production always passes the audited ``commit_shas``; the fallback keeps pre-#365 call sites
    (which only know the batch size) working. The bridge resolver itself stays fail-closed on
    ``commit_shas is None``.
    """
    if commit_shas is not None:
        return list(commit_shas)
    return [str(s) for s in raw_commit_shas if s not in already_replayed_shas][:max(commit_shas_count, 0)]


def _record_identity(item: Any) -> Tuple[str, Any]:
    """(commit SHA, PR number) identity of a replay/isolated record.

    A SHA alone is not an identity: the same commit promoted for one PR must not drop an isolated
    record belonging to a different PR (that would hide the other PR's audit failure).
    """
    sha = _commit_sha_of(item).strip().lower()
    pr_number = item.get("pr_number") if isinstance(item, Mapping) else None
    return (sha, int(pr_number) if is_positive_int(pr_number) else pr_number)

def filter_remaining_isolated(
    isolated_unverified: Sequence[Any],
    prepared_verified: Sequence[Dict[str, Any]],
) -> List[Any]:
    """Return isolated items whose (commit SHA, PR number) identity was not promoted."""
    prepared_ids = {_record_identity(item) for item in prepared_verified if _commit_sha_of(item)}
    return [
        item for item in isolated_unverified
        if not (_commit_sha_of(item) and _record_identity(item) in prepared_ids)
    ]


def _append_verified_via(record: Dict[str, Any], method: str) -> None:
    """Preserve every independent verification path without duplicates."""
    raw = record.get("verified_via")
    parts = [str(p).strip() for p in raw] if isinstance(raw, (list, tuple)) else str(raw or "").split("+")
    methods = [p for p in parts if p]
    if method not in methods:
        methods.append(method)
    record["verified_via"] = "+".join(methods)


def _scan_tail_verified(
    verified_integrated: Sequence[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]],
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
) -> List[Dict[str, Any]]:
    in_batch_prs = {
        int(item["pr_number"])
        for item in verified_integrated
        if is_positive_int(item.get("pr_number"))
    }
    needed_tail = any(
        is_positive_int(item.get("attested_by_pr")) and item["attested_by_pr"] not in in_batch_prs
        for item in verified_integrated
    )
    if not (needed_tail or isolated_unverified):
        return []
    seen_shas = (
        {_commit_sha_of(item) for item in verified_integrated}
        | {_commit_sha_of(item) for item in isolated_unverified}
        | set(already_replayed_shas)
    )
    tail_shas = [sha for sha in raw_commit_shas if sha not in seen_shas]
    if not tail_shas:
        return []
    extra_verified, _ = run_audit_fn(tail_shas)
    return extra_verified


def _is_bare_isolated_record(item: Any) -> bool:
    """PR-less isolated record positively confirmed as bare by authoritative reverse lookup."""
    if not isinstance(item, Mapping):
        return False
    return (
        item.get("confirmed_bare_commit") is True
        and item.get("pr_number") is None
        and item.get("pr_meta") is None
        and not item.get("metadata_validation_error")
    )


def _promote_bare_attested_ancestors(
    bare_records: Sequence[Dict[str, Any]],
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    *,
    repo_dir: str,
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
) -> List[Dict[str, Any]]:
    """Promote bare isolated commits only when a verified merged attestor strictly descends from them.

    Bare records carry no PR metadata, so the PR hard-label gate never applies to them (and is not
    called here). Non-bare records keep going through ``_promote_attested_blocked_records`` unchanged.
    """
    if not (bare_records and attestors):
        return []
    promoted: List[Dict[str, Any]] = []
    for rec in bare_records:
        if not _is_bare_isolated_record(rec):
            continue
        commit = rec.get("commit")
        b_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not is_hex40(b_sha):
            continue
        matched_pr = _match_verified_attestor(b_sha, attestors, repo_dir)
        if matched_pr is None:
            continue
        upgraded = dict(rec)
        upgraded.pop("reason", None)
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    return promoted


def _promote_isolated_attested_ancestors(
    verified_integrated: Sequence[Dict[str, Any]],
    extra_verified: Sequence[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]],
    raw_commit_shas: Sequence[str],
    ejected: List[Dict[str, Any]],
    repo_dir: Optional[str],
) -> List[Dict[str, Any]]:
    if not (isolated_unverified and (verified_integrated or extra_verified) and repo_dir):
        return list(verified_integrated)
    attestors = _collect_verified_attestors([*verified_integrated, *extra_verified], repo_dir=repo_dir)
    isolated = [dict(item) for item in isolated_unverified]
    bare = [item for item in isolated if _is_bare_isolated_record(item)]
    pr_backed = [item for item in isolated if not _is_bare_isolated_record(item)]
    promoted_a = [
        *_promote_bare_attested_ancestors(
            bare, attestors, repo_dir=repo_dir, append_verified_via_fn=_append_verified_via,
        ),
        *_promote_attested_blocked_records(
            pr_backed, attestors, repo_dir=repo_dir, append_verified_via_fn=_append_verified_via,
        ),
    ]
    if not promoted_a:
        return list(verified_integrated)
    promoted_shas = {_commit_sha_of(item).strip().lower() for item in promoted_a}
    ejected[:] = [e for e in ejected if str(e.get("commit") or "").strip().lower() not in promoted_shas]
    sha_order = {str(s).strip().lower(): idx for idx, s in enumerate(raw_commit_shas)}
    merged = [*verified_integrated, *promoted_a]
    merged.sort(key=lambda item: sha_order.get(_commit_sha_of(item).strip().lower(), len(sha_order)))
    return merged


def prepare_staging_attested_batch(
    verified_integrated: Sequence[Dict[str, Any]],
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    ejected: List[Dict[str, Any]],
    batch_state: Optional[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]] = (),
    repo_dir: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Bundle (A, B) attested pairs (scanning tail commits if needed) and prevent 0s spin-loops."""
    extra_verified = _scan_tail_verified(
        verified_integrated, isolated_unverified, raw_commit_shas, already_replayed_shas, run_audit_fn,
    )
    promoted_verified = _promote_isolated_attested_ancestors(
        verified_integrated, extra_verified, isolated_unverified, raw_commit_shas, ejected, repo_dir,
    )
    bundled, deferred = bundle_attested_convergence_pairs(promoted_verified, extra_verified=extra_verified)
    if bundled and raw_commit_shas:
        # Case-normalized keys: an upper-case commit SHA in a promoted record must keep its batch slot.
        sha_order = {str(s).strip().lower(): idx for idx, s in enumerate(raw_commit_shas)}
        fallback_idx = len(sha_order)
        bundled.sort(key=lambda item: sha_order.get(_commit_sha_of(item).strip().lower(), fallback_idx))
    if not deferred:
        return bundled
    for item in deferred:
        ejected.append({
            "number": item.get("pr_number"),
            "commit": _commit_sha_of(item),
            "reason": "deferred_orphan_attested_commit",
            "transient": True,
        })
    if batch_state is not None:
        batch_state["partial_batch"] = bool(bundled)
        batch_state["deferred_attested_commits"] = [_commit_sha_of(item) for item in deferred if isinstance(item, dict)]
    return bundled


def _reset_staging_to_main(
    staging_branch: str, main_sha: str, run_git: Callable[[Sequence[str]], Any], *, context: str,
) -> None:
    reset = run_git(["checkout", "-B", staging_branch, main_sha])
    if getattr(reset, "returncode", 0) != 0:
        raise RuntimeError(f"Fail-Closed: could not reset {staging_branch} to {main_sha[:12]} after {context}")


def rollback_unpaired_replayed_commits(
    staging_branch: str,
    main_sha: str,
    integration_base_sha: str,
    replayed_integrated: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    initialize_staging_branch_fn: Callable[..., Any],
    run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any],
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """If attestor B was ejected during replay, re-initialize staging without A (atomic (A, B))."""
    cur_base = integration_base_sha
    cur_replayed = list(replayed_integrated)
    cur_new_ejections = list(replay_ejections)
    max_passes = len(cur_replayed) + 2
    for _ in range(max_passes):
        safe_replayed, extra_ejections, rollback_needed = enforce_replayed_pair_atomicity(
            cur_replayed, cur_new_ejections,
        )
        if not rollback_needed:
            return cur_base, cur_replayed, replay_ejections
        replay_ejections.extend(extra_ejections)
        if not safe_replayed:
            _reset_staging_to_main(staging_branch, main_sha, run_git, context="atomic rollback")
            return main_sha, [], replay_ejections
        replay_kwargs = {**init_kwargs, "integration_ref": None, "has_unverified": True}
        cur_base, cur_replayed, cur_new_ejections = initialize_staging_branch_fn(
            staging_branch, main_sha, safe_replayed, run_git, **replay_kwargs,
        )
        replay_ejections.extend(cur_new_ejections)
        cur_new_ejections = list(replay_ejections)
    _reset_staging_to_main(staging_branch, main_sha, run_git, context="bounded rollback")
    return main_sha, [], replay_ejections


def _can_bridge_already_replayed_commits(
    run_git: Callable[[Sequence[str]], Any],
    main_sha: str,
    target_ref: Optional[str],
    *,
    already_replayed_shas: set[str],
    verified_count: int,
    commit_shas_count: int,
    isolated_unverified: Sequence[Any],
    unverified_integrated: Sequence[Any],
    batch_rewritten: bool = False,
) -> bool:
    """Allow fast-forward staging bridge when main_sha is an ancestor of target_ref and all pending commits verified."""
    if (
        batch_rewritten
        or not already_replayed_shas
        or not target_ref
        or verified_count <= 0
        or commit_shas_count <= 0
        or verified_count != commit_shas_count
        or isolated_unverified
        or unverified_integrated
    ):
        return False
    try:
        ancestor = run_git(["merge-base", "--is-ancestor", main_sha, str(target_ref)])
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(ancestor, "returncode", 1) == 0


def resolve_staging_integration_ref(
    run_git: Callable[[Sequence[str]], Any],
    main_sha: str,
    target_ref: Optional[str],
    *,
    prepared_verified: Sequence[Dict[str, Any]],
    commit_shas: Optional[Sequence[str]] = None,
    commit_shas_count: Optional[int] = None,
    already_replayed_shas: set[str],
    isolated_unverified: Sequence[Any],
    unverified_integrated: Sequence[Any],
    bridge_state: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Return target_ref for fast-forward staging init only when prepared SHA sequence matches audited commit_shas.

    Fail-Closed: without the audited ``commit_shas`` there is no bridge (never a fallback to
    pre-promotion evidence), so an unaudited batch cannot fast-forward staging onto the release DAG.

    Single filtering point: callers hand in ``isolated_unverified``/``unverified_integrated`` already
    reduced by ``filter_remaining_isolated`` against ``prepared_verified``. This function deliberately
    does not filter a second time, so the bridge decision and the caller's ``has_unverified`` staging
    flag are derived from that one filtering step and cannot disagree.
    """
    if commit_shas is None:
        if bridge_state is not None:
            bridge_state["skipped_bridge"] = True
        return None
    expected_shas = [str(sha or "").strip() for sha in commit_shas]
    prepared_shas = [_commit_sha_of(item) for item in prepared_verified]
    effective_count = len(expected_shas) if commit_shas_count is None else commit_shas_count
    batch_rewritten = (
        prepared_shas != expected_shas
        or len(prepared_shas) != effective_count
        or any(not sha for sha in prepared_shas)
    )
    can_bridge_replayed = _can_bridge_already_replayed_commits(
        run_git,
        main_sha,
        target_ref,
        already_replayed_shas=already_replayed_shas,
        verified_count=len(prepared_verified),
        commit_shas_count=effective_count,
        isolated_unverified=isolated_unverified,
        unverified_integrated=unverified_integrated,
        batch_rewritten=batch_rewritten,
    )
    skipped_bridge = batch_rewritten or (bool(already_replayed_shas) and not can_bridge_replayed)
    if bridge_state is not None:
        bridge_state["skipped_bridge"] = skipped_bridge
    return None if (skipped_bridge or bool(isolated_unverified) or bool(unverified_integrated)) else target_ref


def _eject_isolated_unverified_prs(gh: Any, isolated_unverified: Sequence[Dict[str, Any]], today_branch: str) -> None:
    """Label isolated unverified integrated PRs when the GitHub client exposes eject_pr."""
    eject_fn = getattr(gh, "eject_pr", None)
    if not isolated_unverified or not callable(eject_fn):
        return
    supports_integrated = "is_integrated" in inspect.signature(eject_fn).parameters
    for uitem in isolated_unverified:
        pr_num = uitem.get("pr_number")
        if pr_num is None:
            continue
        try:
            reason = f"Failed Phase 0 evidence audit on {today_branch}: {uitem.get('reason') or 'evidence verification failed'}"
            if supports_integrated:
                eject_fn(int(pr_num), reason, is_integrated=True)
            else:
                eject_fn(int(pr_num), reason)
        except Exception as exc:
            print(f"WARNING: failed to label isolated PR #{pr_num}: {type(exc).__name__}: {exc}", file=sys.stderr)