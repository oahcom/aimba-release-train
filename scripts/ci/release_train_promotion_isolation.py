"""Staging isolation, shared bisect probe cache, and chunk verification helpers for promotion split.

Extracted from `release_train_promotion_split.py` to keep production modules under 1,000 lines,
degrade cyclomatic complexity, and share `SubsetProbeCache` / `run_bisect_probe` with
`release_train_owner_gate.py` with zero behavioral change.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_forward_fix import (
    expand_rejected_prs_for_atomic_bundles,
    group_atomic_candidate_units,
)
from release_train_git_utils import _HEX40_RE, _require_hex40, _run_git, merge_tree_conflicts
from release_train_integration import replay_verified_commits
from release_train_integration_evidence import _patch_id
from release_train_owner_rejection import (
    extract_owner_rejection_metadata,
    isolate_and_replay_remaining_prs,
    isolate_and_replay_with_cascade_recovery,
    prescreen_manifest_base_pointers,
    validate_rejection_decision,
)
from release_train_selection import bisect_batch


class CIQueueTimeoutError(RuntimeError):
    """Raised Fail-Closed when required CI checks remain queued/pending past timeout.

    Distinct from code/test failures so bisection never splits a healthy batch or
    multiplies GitHub Actions queue congestion during runner starvation.
    """


def _is_ci_queue_timeout(reasons: Sequence[str]) -> bool:
    cleaned = [str(r or "").strip() for r in (reasons or ()) if str(r or "").strip()]
    if not cleaned:
        return False
    return all(
        r.startswith("timeout after ") or r.lower().endswith(":cancelled")
        for r in cleaned
    )


def _is_empty_commit(repo_dir: str, sha: str) -> bool:
    """Return True only when a single-parent commit has the exact same tree as its parent."""
    parents = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha])
    if parents.returncode != 0:
        return False
    fields = parents.stdout.split()
    if len(fields) != 2:
        return False
    cur_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[0]}^{{tree}}"])
    par_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[1]}^{{tree}}"])
    return (
        cur_tree.returncode == 0
        and par_tree.returncode == 0
        and cur_tree.stdout.strip() == par_tree.stdout.strip()
    )


def _can_fast_forward_prefix(
    repo_dir: str,
    base_sha: str,
    commit_shas: Sequence[str],
) -> Optional[str]:
    """Return tip SHA if commit_shas is an exact contiguous first-parent prefix on base_sha."""
    if not commit_shas:
        return None
    normalized = [str(s or "").strip().lower() for s in commit_shas]
    if any(not _HEX40_RE.fullmatch(s) for s in normalized):
        return None
    tip_sha = normalized[-1]
    anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip_sha])
    if anc.returncode != 0:
        return None
    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip_sha}"])
    if rev.returncode != 0:
        return None
    actual = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
    return tip_sha if actual == normalized else None


def _find_patch_equivalent_staging_tip(
    repo_dir: str,
    base_sha: str,
    subset_shas: Sequence[str],
    reusable_staging_shas: Sequence[str],
    *,
    patch_id_fn: Callable[[str, str], Optional[str]] = _patch_id,
) -> Optional[str]:
    """Return an existing remote staging tip SHA if base_sha..tip has the exact ordered patch-ids of subset_shas."""
    if not subset_shas or not reusable_staging_shas:
        return None
    expected_pids = [patch_id_fn(s, repo_dir) for s in subset_shas]
    if any(p is None for p in expected_pids):
        return None
    for raw_tip in reusable_staging_shas:
        tip = str(raw_tip or "").strip().lower()
        if not _HEX40_RE.fullmatch(tip):
            continue
        if _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip]).returncode != 0:
            continue
        merges = _run_git(repo_dir, ["rev-list", "--merges", f"{base_sha}..{tip}"])
        if merges.returncode != 0 or merges.stdout.strip():
            continue
        rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip}"])
        if rev.returncode != 0:
            continue
        actual_shas = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
        if len(actual_shas) != len(expected_pids):
            continue
        actual_pids = [patch_id_fn(s, repo_dir) for s in actual_shas]
        if actual_pids == expected_pids:
            return tip
    return None


def _checkout_reset_staging(repo_dir: str, staging_branch: str, target_sha: str) -> None:
    co = _run_git(repo_dir, ["checkout", "-B", staging_branch, target_sha])
    if co.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot checkout {staging_branch} at {target_sha[:12]}: {co.stderr.strip()}"
        )
    rst = _run_git(repo_dir, ["reset", "--hard", target_sha])
    if rst.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot reset {staging_branch} to {target_sha[:12]}: {rst.stderr.strip()}"
        )


class SubsetProbeCache:
    """Tracks verified subset -> commit SHA mappings across bisection probes."""

    def __init__(self) -> None:
        self._verified: Dict[Tuple[Any, ...], str] = {}

    def record(self, key: Tuple[Any, ...], sha: str) -> None:
        self._verified[key] = sha

    def get(self, key: Tuple[Any, ...]) -> Optional[str]:
        return self._verified.get(key)

    def __getitem__(self, key: Tuple[Any, ...]) -> str:
        return self._verified[key]

    def __contains__(self, key: Tuple[Any, ...]) -> bool:
        return key in self._verified


def run_bisect_probe(
    items: Sequence[Any],
    *,
    probe_subset: Callable[[Sequence[Any]], Tuple[bool, List[str], Optional[str]]],
    subset_key: Callable[[Sequence[Any]], Tuple[Any, ...]],
    bisect_fn: Callable[..., Tuple[List[Any], List[Tuple[Any, List[str]]]]] = bisect_batch,
    cache: Optional[SubsetProbeCache] = None,
) -> Tuple[List[Any], List[Tuple[Any, List[str]]], SubsetProbeCache]:
    """Run bisect_fn over items with unified subset-result caching."""
    probe_cache = cache if cache is not None else SubsetProbeCache()

    def _test_subset(subset: Sequence[Any]) -> Tuple[bool, List[str]]:
        ok, reasons, verified_sha = probe_subset(subset)
        if ok and verified_sha:
            probe_cache.record(subset_key(subset), verified_sha)
        return bool(ok), list(reasons or [])

    ok_items, bad_items = bisect_fn(items, _test_subset)
    return ok_items, bad_items, probe_cache


def _validate_and_snapshot_staging_state(
    repo_dir: str,
    base_sha: str,
    staging_branch: str,
) -> Tuple[str, str, str, str]:
    """Validate base_sha and staging branch absence; snapshot original checkout state."""
    clean_base = _require_hex40(base_sha, "base_sha")
    branch_ref = f"refs/heads/{staging_branch}"
    existing_branch = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if existing_branch.returncode == 0:
        raise RuntimeError(f"Fail-Closed: temporary staging branch already exists: {staging_branch}")
    if existing_branch.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    original_branch = _run_git(repo_dir, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    original_ref = original_branch.stdout.strip() if original_branch.returncode == 0 else ""
    original_sha_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if original_sha_proc.returncode != 0:
        raise RuntimeError("Fail-Closed: cannot preserve original checkout before staging")
    return clean_base, branch_ref, original_ref, original_sha_proc.stdout.strip()


def _filter_playable_candidate_commits(
    repo_dir: str,
    cand: Any,
    shas: List[str],
    skip_pids: Set[str],
    patch_id_fn: Callable[[str, str], Optional[str]],
) -> List[str]:
    """Filter already-promoted and empty commits for open PR candidates."""
    if not cand.is_open_pr:
        return shas
    filtered: List[str] = []
    for csha in shas:
        pid = patch_id_fn(csha, repo_dir)
        if pid is not None and pid in skip_pids:
            continue
        if pid is None and _is_empty_commit(repo_dir, csha):
            continue
        filtered.append(csha)
    return filtered


def _resolve_playable_atomic_units(
    candidates: Sequence[Any],
    *,
    repo_dir: str,
    clean_base: str,
    exclude_refs: Sequence[str],
    promoted_patch_ids: Optional[Set[str]],
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
    patch_id_fn: Callable[[str, str], Optional[str]] = _patch_id,
) -> Tuple[List[Tuple[Any, ...]], Dict[Tuple[int, str], List[str]], List[Any]]:
    """Group candidates into atomic units and resolve playable commit SHAs per candidate."""
    candidate_commits: Dict[Tuple[int, str], List[str]] = {}
    atomic_units: List[Tuple[Any, ...]] = []
    ejected: List[Any] = []
    skip_pids = set(promoted_patch_ids or ())

    for unit in group_atomic_candidate_units(candidates, repo_dir=repo_dir):
        unit_shas: Dict[Tuple[int, str], List[str]] = {}
        unit_errors: Dict[Tuple[int, str], str] = {}
        empty_members: List[Any] = []
        for cand in unit:
            shas, err = resolve_candidate_commits_fn(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
            if err is not None:
                unit_errors[(cand.pr_number, cand.sha.lower())] = err
                continue
            shas = _filter_playable_candidate_commits(repo_dir, cand, shas, skip_pids, patch_id_fn)
            if not shas:
                empty_members.append(cand)
                continue
            unit_shas[(cand.pr_number, cand.sha.lower())] = shas

        if unit_errors:
            bundle_reason = "; ".join(f"#{pr}: {r}" for (pr, _), r in unit_errors.items())
            for cand in unit:
                reason = unit_errors.get((cand.pr_number, cand.sha.lower())) or f"atomic_bundle_aborted: {bundle_reason}"
                ejected.append(isolated_failure_cls(pr_number=cand.pr_number, sha=cand.sha, stage="replay", reason=reason))
            continue

        if empty_members:
            if unit_shas:
                missing_prs = ", ".join(f"#{c.pr_number}" for c in empty_members)
                for cand in unit:
                    ejected.append(isolated_failure_cls(pr_number=cand.pr_number, sha=cand.sha, stage="replay", reason=f"atomic_bundle_aborted: member(s) {missing_prs} resolved to zero playable commits"))
            continue

        candidate_commits.update(unit_shas)
        atomic_units.append(unit)

    return atomic_units, candidate_commits, ejected


def _probe_promotion_subset(
    subset: Sequence[Any],
    *,
    repo_dir: str,
    staging_branch: str,
    chunk_base: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    reusable_staging_shas: Sequence[str],
    verify_candidate_ci: Callable[[str, Sequence[Any]], Tuple[bool, List[str]]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
    convergence_ref: Optional[str] = None,
    patch_id_fn: Callable[[str, str], Optional[str]] = _patch_id,
) -> Tuple[bool, List[str], Optional[str]]:
    """Replay or fast-forward a candidate subset on staging_branch and run CI verification."""
    _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
    subset_shas = [
        csha
        for c in subset
        for csha in candidate_commits[(c.pr_number, c.sha.lower())]
    ]
    ff_tip = _can_fast_forward_prefix(repo_dir, chunk_base, subset_shas)
    if ff_tip is None and reusable_staging_shas:
        ff_tip = _find_patch_equivalent_staging_tip(
            repo_dir, chunk_base, subset_shas, reusable_staging_shas, patch_id_fn=patch_id_fn
        )

    def run_git_for_replay(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return _run_git(repo_dir, args)

    if ff_tip is not None:
        _checkout_reset_staging(repo_dir, staging_branch, ff_tip)
        replay_bad: List[Dict[str, Any]] = []
        if convergence_ref:
            base_conflict, _ = merge_tree_conflicts(convergence_ref, chunk_base, run_git_for_replay)
            if base_conflict is False:
                has_conflict, conflict_files = merge_tree_conflicts(convergence_ref, ff_tip, run_git_for_replay)
                if has_conflict:
                    detail = f": {', '.join(conflict_files[:5])}" if conflict_files else ""
                    replay_bad = [
                        {
                            "number": c.pr_number,
                            "commit": c.sha,
                            "reason": f"merge_back_conflict_with_release_branch{detail}",
                        }
                        for c in subset
                    ]
    else:
        payload = [
            {"commit": {"sha": csha}, "pr_number": c.pr_number}
            for c in subset
            for csha in candidate_commits[(c.pr_number, c.sha.lower())]
        ]

        _replayed, replay_bad = replay_verified_commits(
            payload,
            run_git_for_replay,
            convergence_ref=convergence_ref,
        )

    if replay_bad:
        reasons: List[str] = []
        for item in replay_bad:
            bad_sha = str(item.get("commit") or "").strip().lower()
            if bad_sha:
                conflict_shas.add(bad_sha)
            bad_num = item.get("number")
            if bad_num is not None:
                conflict_prs.add(int(bad_num))
            reasons.append(f"replay conflict on PR #{item.get('number')}: {item.get('reason')}")
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return False, reasons, None

    head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if head_proc.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot resolve staging HEAD: {head_proc.stderr.strip()}")
    cand_sha = _require_hex40(head_proc.stdout, "staging HEAD")
    ok, ci_reasons = verify_candidate_ci(cand_sha, subset)
    if not ok and _is_ci_queue_timeout(ci_reasons or ()):
        raise CIQueueTimeoutError(
            f"Fail-Closed CI queue/pending timeout for {cand_sha[:12]} (skipping bisection): "
            + "; ".join(str(r) for r in (ci_reasons or ()))
        )
    return bool(ok), list(ci_reasons or []), (cand_sha if ok else None)


def _run_chunk_bisect_and_verify(
    *,
    chunk_units: Sequence[Tuple[Any, ...]],
    chunk_base: str,
    repo_dir: str,
    staging_branch: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    orig_order: Dict[Tuple[int, str], int],
    total_candidates: int,
    reusable_staging_shas: Sequence[str],
    verify_candidate_ci: Callable[[str, Sequence[Any]], Tuple[bool, List[str]]],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
    patch_id_fn: Callable[[str, str], Optional[str]] = _patch_id,
) -> Tuple[str, List[Any], List[Any]]:
    """Bisect one chunk of atomic units and return (next_base, accepted_items, ejected_failures)."""
    conflict_shas: Set[str] = set()
    conflict_prs: Set[int] = set()

    def _flatten_units(unit_subset: Sequence[Tuple[Any, ...]]) -> List[Any]:
        return sorted(
            (c for unit in unit_subset for c in unit),
            key=lambda c: orig_order.get((c.pr_number, c.sha.lower()), total_candidates),
        )

    def _probe_units(unit_subset: Sequence[Tuple[Any, ...]]) -> Tuple[bool, List[str], Optional[str]]:
        return _probe_promotion_subset(
            _flatten_units(unit_subset),
            repo_dir=repo_dir,
            staging_branch=staging_branch,
            chunk_base=chunk_base,
            candidate_commits=candidate_commits,
            reusable_staging_shas=reusable_staging_shas,
            verify_candidate_ci=verify_candidate_ci,
            conflict_shas=conflict_shas,
            conflict_prs=conflict_prs,
            convergence_ref=convergence_ref,
            patch_id_fn=patch_id_fn,
        )

    ok_units, bad_units, probe_cache = run_bisect_probe(
        chunk_units,
        probe_subset=_probe_units,
        subset_key=lambda unit_subset: tuple(c.sha.lower() for c in _flatten_units(unit_subset)),
    )
    ok_items = _flatten_units(ok_units)
    ejected: List[Any] = []
    for bad_unit, reasons in bad_units:
        for bad_cand in bad_unit:
            stage = (
                "replay"
                if (bad_cand.pr_number in conflict_prs or bad_cand.sha.lower() in conflict_shas)
                else "ci"
            )
            ejected.append(
                isolated_failure_cls(
                    pr_number=bad_cand.pr_number,
                    sha=bad_cand.sha,
                    stage=stage,
                    reason="; ".join(reasons) or f"{stage} verification failed",
                )
            )

    if not ok_items:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return chunk_base, [], ejected

    subset_key = tuple(c.sha.lower() for c in ok_items)
    cached_sha = probe_cache.get(subset_key)
    if cached_sha:
        _checkout_reset_staging(repo_dir, staging_branch, cached_sha)
        return cached_sha, ok_items, ejected

    # Deterministic fallback verification when bisect combined without cache hit
    comb_ok, comb_reasons, comb_sha = _probe_promotion_subset(
        ok_items,
        repo_dir=repo_dir,
        staging_branch=staging_branch,
        chunk_base=chunk_base,
        candidate_commits=candidate_commits,
        reusable_staging_shas=reusable_staging_shas,
        verify_candidate_ci=verify_candidate_ci,
        conflict_shas=conflict_shas,
        conflict_prs=conflict_prs,
        convergence_ref=convergence_ref,
        patch_id_fn=patch_id_fn,
    )
    if not comb_ok or not comb_sha:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        raise RuntimeError(
            "Fail-Closed: surviving bisected subset failed deterministic re-verification: "
            + ("; ".join(comb_reasons) or "unknown error")
        )
    return comb_sha, ok_items, ejected


def _rollback_staging_on_error(
    repo_dir: str,
    staging_branch: str,
    branch_ref: str,
    clean_base: str,
) -> None:
    """Reset temporary staging branch back to clean_base if it exists during exception unwinding."""
    branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if branch_state.returncode == 0:
        _checkout_reset_staging(repo_dir, staging_branch, clean_base)
    elif branch_state.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")


def _restore_checkout_and_delete_staging(
    repo_dir: str,
    staging_branch: str,
    branch_ref: str,
    original_ref: str,
    original_sha: str,
) -> None:
    """Restore original git checkout and delete the temporary staging branch."""
    restore = _run_git(
        repo_dir,
        ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha],
    )
    if restore.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot restore checkout after staging: {restore.stderr.strip()}"
        )
    branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if branch_state.returncode == 0:
        deleted = _run_git(repo_dir, ["branch", "-D", staging_branch])
        if deleted.returncode != 0:
            raise RuntimeError(
                f"Fail-Closed: cannot clean temporary staging branch {staging_branch}: {deleted.stderr.strip()}"
            )
    elif branch_state.returncode != 1:
        raise RuntimeError(
            f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}: {branch_state.stderr.strip()}"
        )


def _apply_manifest_prescreen(
    verified: List[Any],
    *,
    main_before: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    all_ejected: List[Any],
    diagnostics: List[str],
    isolated_failure_cls: type,
) -> List[Any]:
    """Run local manifest base-pointer prescreen and record any isolated PRs."""
    surviving, hygiene_isolated = prescreen_manifest_base_pointers(
        verified,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        resolve_candidate_commits=resolve_candidate_commits_fn,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
    )
    if hygiene_isolated:
        for h_item in hygiene_isolated:
            all_ejected.append(
                isolated_failure_cls(
                    pr_number=int(h_item["pr_number"]),
                    sha=str(h_item.get("sha") or ""),
                    stage=str(h_item.get("stage") or "hygiene"),
                    reason=str(h_item.get("reason") or "manifest_base_pointer_policy"),
                )
            )
        diagnostics.append(
            "manifest_base_pointer_prescreen_isolated="
            + ",".join(f"#{int(it['pr_number'])}" for it in hygiene_isolated)
        )
        print(
            "INFO: local manifest base-pointer prescreen isolated PR(s): "
            + ", ".join(f"#{int(it['pr_number'])}" for it in hygiene_isolated),
            file=sys.stderr,
        )
    return surviving


def _record_owner_rejections(
    actionable_rejected: Sequence[int],
    approval_decision: Any,
    rejected_owners: Sequence[Any],
    accepted_candidates: Sequence[Any],
    target_sha: str,
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    all_ejected: List[Any],
    isolated_failure_cls: type,
) -> None:
    """Record structured metadata and IsolatedFailure entries for owner-rejected PRs."""
    round_meta = extract_owner_rejection_metadata(approval_decision)
    reason_text = str(getattr(approval_decision, "reason", "") or "Rejected by Owner release approval gate")
    for pr_num in actionable_rejected:
        if pr_num in round_meta:
            owner_rejection_metadata[pr_num] = round_meta[pr_num]
        else:
            owner_rejection_metadata.setdefault(
                pr_num,
                {
                    "owner_id": ",".join(str(o) for o in rejected_owners) or "UNKNOWN",
                    "session_id": "unknown",
                    "summary": reason_text,
                    "release_sha": target_sha,
                },
            )
        cand_obj = next((c for c in accepted_candidates if c.pr_number == pr_num), None)
        all_ejected.append(
            isolated_failure_cls(
                pr_number=pr_num,
                sha=cand_obj.sha if cand_obj is not None else target_sha,
                stage="owner_reject",
                reason=owner_rejection_metadata[pr_num].get("summary") or reason_text,
            )
        )


def _replay_after_owner_reject(
    accepted_candidates: Sequence[Any],
    *,
    actionable_rejected: Sequence[int],
    main_before: str,
    staging_branch: str,
    repo_dir: str,
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    isolate_owner_replay_conflicts: bool,
    review_round: int,
    all_ejected: List[Any],
    diagnostics: List[str],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
) -> Tuple[str, List[Any]]:
    """Rebuild staging head after removing owner-rejected PRs (with optional cascade recovery)."""
    if isolate_owner_replay_conflicts:
        target_sha, remaining, cascade_isolated = isolate_and_replay_with_cascade_recovery(
            accepted_candidates,
            rejected_prs=actionable_rejected,
            base_sha=main_before,
            staging_branch=staging_branch,
            repo_dir=repo_dir,
            resolve_candidate_commits=resolve_candidate_commits_fn,
            exclude_refs=exclude_refs,
            promoted_patch_ids=promoted_patch_ids,
        )
        for c_item in cascade_isolated:
            all_ejected.append(
                isolated_failure_cls(
                    pr_number=int(c_item["pr_number"]),
                    sha=str(c_item.get("sha") or ""),
                    stage=str(c_item.get("stage") or "replay"),
                    reason=str(c_item.get("reason") or "replay_conflict_cascade"),
                )
            )
        if cascade_isolated:
            diagnostics.append(
                f"owner_reject_round_{review_round}_cascade="
                + ",".join(f"#{int(it['pr_number'])}" for it in cascade_isolated)
            )
        return target_sha, remaining

    return isolate_and_replay_remaining_prs(
        accepted_candidates,
        rejected_prs=actionable_rejected,
        base_sha=main_before,
        staging_branch=staging_branch,
        repo_dir=repo_dir,
        resolve_candidate_commits=resolve_candidate_commits_fn,
        exclude_refs=exclude_refs,
        promoted_patch_ids=promoted_patch_ids,
        convergence_ref=convergence_ref,
    )


def _run_owner_approval_isolation_loop(
    gh: Any,
    *,
    repo_dir: str,
    main_before: str,
    today_branch: str,
    staging_branch: str,
    target_sha: str,
    accepted_candidates: List[Any],
    skipped_idempotent: Sequence[Any],
    all_ejected: List[Any],
    diagnostics: List[str],
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    verify_candidate_ci: Callable[[str, Sequence[Any]], Tuple[bool, List[str]]],
    owner_approval_callback: Callable[..., Tuple[str, Any, Sequence[int]]],
    sync_staging_ref: Optional[Callable[[str], Any]],
    partial_batch: bool,
    isolated_integrated: bool,
    max_owner_reject_rounds: int,
    isolate_owner_replay_conflicts: bool,
    resolve_candidate_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    invoke_owner_approval_fn: Callable[..., Tuple[str, Any, Sequence[int]]],
    guard_main_unchanged_fn: Callable[..., None],
    unpromoted_result_fn: Callable[..., Any],
    isolated_failure_cls: type,
    convergence_ref: Optional[str] = None,
) -> Tuple[Optional[Any], str, List[Any], List[int], Dict[int, Dict[str, str]], bool]:
    """Run Owner A-I approval rounds with PR-level REJECT isolation and CI/drift verification."""
    accepted_prs = [c.pr_number for c in accepted_candidates]
    max_rounds = max(1, int(max_owner_reject_rounds))
    owner_rejection_metadata: Dict[int, Dict[str, str]] = {}
    owner_isolated_any = False

    for review_round in range(1, max_rounds + 1):
        if sync_staging_ref is not None:
            sync_staging_ref(target_sha)
        effective_partial_batch = bool(partial_batch) or isolated_integrated or owner_isolated_any
        approved_sha, approval_decision, approved_prs = invoke_owner_approval_fn(
            owner_approval_callback,
            target_sha,
            accepted_prs,
            staging_branch,
            partial_batch=effective_partial_batch,
        )
        if approved_sha != target_sha:
            raise RuntimeError(
                f"Fail-Closed: Owner approval SHA mismatch (approved={str(approved_sha)[:12]}, target={target_sha[:12]})"
            )
        if getattr(approval_decision, "approved", None) is True:
            if list(approved_prs) != accepted_prs:
                raise RuntimeError("Fail-Closed: Owner approval PR set does not exactly match prepared accepted PRs")
            return None, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        rejected_owners = getattr(approval_decision, "rejected_owners", ()) or ()
        raw_rejected_prs = getattr(approval_decision, "rejected_prs", ()) or ()
        is_explicit_batch_block = bool(getattr(approval_decision, "batch_block", False))
        if not rejected_owners and not raw_rejected_prs and not is_explicit_batch_block:
            early = unpromoted_result_fn(
                main_before=main_before,
                today_branch=today_branch,
                skipped_idempotent=skipped_idempotent,
                all_ejected=all_ejected,
                diagnostics=[*diagnostics, "owner_approval_denied"],
                owner_rejection_metadata=owner_rejection_metadata,
            )
            return early, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        actionable_rejected, batch_block = validate_rejection_decision(
            approval_decision,
            active_pr_numbers=accepted_prs,
        )
        if not batch_block:
            actionable_rejected = expand_rejected_prs_for_atomic_bundles(
                actionable_rejected,
                accepted_candidates,
                repo_dir=repo_dir,
            )
        if batch_block:
            diagnostics.append("owner_batch_block")
            early = unpromoted_result_fn(
                main_before=main_before,
                today_branch=today_branch,
                skipped_idempotent=skipped_idempotent,
                all_ejected=all_ejected,
                diagnostics=[*diagnostics, "owner_approval_denied"],
                owner_rejection_metadata=owner_rejection_metadata,
            )
            return early, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        _record_owner_rejections(
            actionable_rejected,
            approval_decision,
            rejected_owners,
            accepted_candidates,
            target_sha,
            owner_rejection_metadata,
            all_ejected,
            isolated_failure_cls,
        )
        owner_isolated_any = True
        diagnostics.append(
            f"owner_reject_round_{review_round}=" + ",".join(f"#{n}" for n in actionable_rejected)
        )

        if review_round >= max_rounds:
            raise RuntimeError(
                f"Fail-Closed: exceeded max_owner_reject_rounds ({max_rounds}) during Owner PR-level REJECT isolation"
            )

        target_sha, accepted_candidates = _replay_after_owner_reject(
            accepted_candidates,
            actionable_rejected=actionable_rejected,
            main_before=main_before,
            staging_branch=staging_branch,
            repo_dir=repo_dir,
            resolve_candidate_commits_fn=resolve_candidate_commits_fn,
            exclude_refs=exclude_refs,
            promoted_patch_ids=promoted_patch_ids,
            convergence_ref=convergence_ref,
            isolate_owner_replay_conflicts=isolate_owner_replay_conflicts,
            review_round=review_round,
            all_ejected=all_ejected,
            diagnostics=diagnostics,
            isolated_failure_cls=isolated_failure_cls,
        )
        accepted_prs = [c.pr_number for c in accepted_candidates]
        if not accepted_candidates or target_sha == main_before:
            early = unpromoted_result_fn(
                main_before=main_before,
                today_branch=today_branch,
                skipped_idempotent=skipped_idempotent,
                all_ejected=all_ejected,
                diagnostics=[*diagnostics, "owner_reject_all_isolated"],
                owner_rejection_metadata=owner_rejection_metadata,
            )
            return early, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any

        ci_ok, ci_reasons = verify_candidate_ci(target_sha, accepted_candidates)
        if not ci_ok:
            raise RuntimeError(
                "Fail-Closed: isolated replay target failed Required CI before Owner re-review: "
                + ("; ".join(ci_reasons) or "unknown CI failure")
            )

        guard_main_unchanged_fn(
            gh,
            repo_dir,
            main_before,
            "Baseline drift during Owner REJECT isolation",
            "aborted Fail-Closed without modifying official branches",
        )

    return None, target_sha, accepted_candidates, accepted_prs, owner_rejection_metadata, owner_isolated_any
