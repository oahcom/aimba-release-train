"""Cohesive integration-branch replay helpers for release_train_selection.py."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_selection_replay", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_selection_replay", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import is_positive_int
    from scripts.ci._release_train_attested_replay import (
        _can_bridge_already_replayed_commits, _invoke_run_audit_with_tail, _resolve_hard_max_commits,
        build_tail_supersedes_provider, filter_remaining_isolated, log_staging_batch_summary as _log_staging_batch_summary,
        prepare_staging_attested_batch, resolve_replay_max, resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits, split_blocked_attestor_ledger, split_structural_skips, truncate_prepared_batch,
    )
except ImportError:  # pragma: no cover
    from release_train_common import is_positive_int  # type: ignore[no-redef]
    from _release_train_attested_replay import (  # type: ignore[no-redef]
        _can_bridge_already_replayed_commits, _invoke_run_audit_with_tail, _resolve_hard_max_commits,
        build_tail_supersedes_provider, filter_remaining_isolated, log_staging_batch_summary as _log_staging_batch_summary,
        prepare_staging_attested_batch, resolve_replay_max, resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits, split_blocked_attestor_ledger, split_structural_skips, truncate_prepared_batch,
    )

try:
    from scripts.ci._release_train_integrated_conflict_guard import invoke_eject_replay_failures
    from scripts.ci._release_train_batch_floor import (
        bill_unit_issue_quota, count_net_effective_issues, eval_isolation_scan_start,
        group_atomic_issue_unit_indices, resolve_quota_hard_cap,
    )
    from scripts.ci._release_train_integration_sync import _build_replayed_candidate_prs, _extract_rollup_checks, _resolve_partial_batch_convergence_ref, bind_staging_init_kwargs, merge_replay_cap_deferred
    from scripts.ci._release_train_git_probes import run_replay_git
    from scripts.ci._release_train_tree_prefix_skip import _compute_verbatim_patch_id, _find_tree_equivalent_squash_prefix_shas
except ImportError:  # pragma: no cover
    from _release_train_integrated_conflict_guard import invoke_eject_replay_failures  # type: ignore[no-redef]
    from _release_train_batch_floor import (  # type: ignore[no-redef]
        bill_unit_issue_quota, count_net_effective_issues, eval_isolation_scan_start,
        group_atomic_issue_unit_indices, resolve_quota_hard_cap,
    )
    from _release_train_integration_sync import _build_replayed_candidate_prs, _extract_rollup_checks, _resolve_partial_batch_convergence_ref, bind_staging_init_kwargs, merge_replay_cap_deferred  # type: ignore[no-redef]
    from _release_train_git_probes import run_replay_git  # type: ignore[no-redef]
    from _release_train_tree_prefix_skip import _compute_verbatim_patch_id, _find_tree_equivalent_squash_prefix_shas  # type: ignore[no-redef]
try:
    from scripts.ci._release_train_issue_bundle import collect_expected_atomic_units, normalize_prior_ejection_nodes
except ImportError:  # pragma: no cover
    from _release_train_issue_bundle import collect_expected_atomic_units, normalize_prior_ejection_nodes  # type: ignore[no-redef]

from release_train_common import IntegrationLookupCache, extract_pr_comment_bodies
from release_train_evidence import normalize_timestamp_field
from release_train_issue_close import _parse_closing_issue_refs, make_github_issue_verifier, verify_pr_issue_binding
from release_train_integration import IntegrationAuditBlockedError, _parse_release_branch_date, _zero_diff_bridge_release_parent, extract_pr_numbers_from_commits

_CHERRY_PICK_FOOTER_RE = re.compile(r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$")


class _ReleaseBaseResolver:
    """Cached ancestor verification and earlier-branch enumeration for release branches."""

    def __init__(
        self,
        gh: Any,
        tmpdir: str,
        today_branch: str,
        fetch_release_branch_fn: Callable[..., str],
    ) -> None:
        self._gh = gh
        self._tmpdir = tmpdir
        self._today_branch = today_branch
        self._fetch_release_branch_fn = fetch_release_branch_fn
        self._fetched_ancestor_bases: Dict[str, Optional[str]] = {}
        self._earlier_bases_cache: Optional[List[str]] = None

    def verify_ancestor_release_base(self, base_branch: str, commit_sha: str) -> Tuple[bool, str]:
        if base_branch not in self._fetched_ancestor_bases:
            try:
                self._fetch_release_branch_fn(
                    lambda refspec: self._gh._git_remote(["fetch", "origin", refspec], cwd=self._tmpdir),
                    lambda ref: self._gh._run(["git", "rev-parse", "--verify", ref], cwd=self._tmpdir),
                    base_branch,
                )
                self._fetched_ancestor_bases[base_branch] = None
            except Exception as exc:
                self._fetched_ancestor_bases[base_branch] = f"could not fetch {base_branch}: {exc}"
        fetch_err = self._fetched_ancestor_bases[base_branch]
        if fetch_err is not None:
            return False, fetch_err
        try:
            ancestry = run_replay_git(
                self._tmpdir,
                ["merge-base", "--is-ancestor", commit_sha, f"refs/remotes/origin/{base_branch}"],
                default_timeout=60.0,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"git merge-base error: {exc}"
        if ancestry.returncode == 0:
            return True, ""
        if ancestry.returncode == 1:
            return False, f"commit {commit_sha[:12]} is not an ancestor of {base_branch}"
        detail = (ancestry.stderr or ancestry.stdout or "").strip()
        return False, f"git merge-base --is-ancestor failed (rc={ancestry.returncode}): {detail}"

    def list_earlier_release_bases(self) -> List[str]:
        if self._earlier_bases_cache is not None:
            return self._earlier_bases_cache
        td = _parse_release_branch_date(self._today_branch)
        if not td:
            self._earlier_bases_cache = []
            return self._earlier_bases_cache
        out = self._gh._git_remote(["ls-remote", "--heads", "origin", "refs/heads/release/*"], cwd=self._tmpdir)
        parsed: List[Tuple[date, str]] = []
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) < 2 or not parts[1].startswith("refs/heads/"):
                continue
            branch = parts[1].removeprefix("refs/heads/")
            branch_date = _parse_release_branch_date(branch)
            if branch_date and branch_date < td:
                parsed.append((branch_date, branch))
        self._earlier_bases_cache = [b for _, b in sorted(parsed, reverse=True)]
        return self._earlier_bases_cache


def _collect_raw_integration_commits(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    today_branch: str,
    integration_ref: str,
    lookup_cache: IntegrationLookupCache,
    base_resolver: _ReleaseBaseResolver,
) -> Tuple[List[str], bool]:
    """Collect first-parent commits on integration_ref since main_sha, expanding zero-diff bridges.

    Nested zero-diff bridges are expanded recursively: a bridge carries an earlier release branch's
    first-parent history, and that history can itself contain a bridge. Skipping only one level would
    leave the inner bridge's carried commits out of the audited list while the inner bridge itself is
    later classified as a structural skip, so unaudited history could ride the DAG bridge into main.
    """
    raw_commits = gh._run(
        ["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{integration_ref}"],
        cwd=tmpdir,
    )
    raw_commit_shas: List[str] = []
    seen: set[str] = set()
    bridge_expanded = False

    def _expand(sha: str) -> None:
        nonlocal bridge_expanded
        if sha in seen:
            return
        rel_p = _zero_diff_bridge_release_parent(
            sha,
            repo_dir=tmpdir,
            main_sha=main_sha,
            integration_branch=today_branch,
            list_earlier_release_bases=base_resolver.list_earlier_release_bases,
            verify_ancestor_release_base=base_resolver.verify_ancestor_release_base,
        )
        lookup_cache.record_zero_diff_bridge(sha, rel_p is not None)
        if rel_p:
            carry_out = gh._run(
                ["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{rel_p}"],
                cwd=tmpdir,
            )
            carry = [s for ln in carry_out.splitlines() if (s := ln.strip())]
            new_carry = [s for s in carry if s not in seen]
            if new_carry:
                bridge_expanded = True
                for carried in new_carry:
                    _expand(carried)
        if sha not in seen:
            seen.add(sha)
            raw_commit_shas.append(sha)

    for line in raw_commits.splitlines():
        sha = line.strip()
        if sha:
            _expand(sha)
    return raw_commit_shas, bridge_expanded


def _find_already_replayed_shas(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    mb_target: str,
    *,
    candidate_shas: Optional[set[str]] = None,
    raw_commit_shas: Optional[Sequence[str]] = None,
) -> set[str]:
    """Identify original commit SHAs already replayed verbatim or squash-covered onto main_sha."""
    already_replayed_shas: set[str] = set()
    if raw_commit_shas:
        tree_prefix_shas = _find_tree_equivalent_squash_prefix_shas(
            tmpdir, main_sha, raw_commit_shas,
        )
        if candidate_shas is not None:
            already_replayed_shas.update(sha for sha in tree_prefix_shas if sha in candidate_shas)
        else:
            already_replayed_shas.update(tree_prefix_shas)
    merge_base = gh._run(["git", "merge-base", main_sha, mb_target], cwd=tmpdir).strip()
    if merge_base == main_sha:
        return already_replayed_shas
    main_replay_shas = gh._run(
        ["git", "rev-list", "--first-parent", f"{merge_base}..{main_sha}"],
        cwd=tmpdir,
    ).splitlines()
    patch_ids: Dict[str, str] = {}
    for replayed_sha in main_replay_shas:
        message = gh._run(["git", "show", "-s", "--format=%B", replayed_sha], cwd=tmpdir)
        for original_sha in _CHERRY_PICK_FOOTER_RE.findall(message):
            if candidate_shas is not None and original_sha not in candidate_shas:
                continue
            if original_sha in already_replayed_shas:
                continue
            replayed_patch = _compute_verbatim_patch_id(gh, tmpdir, replayed_sha, patch_ids)
            if replayed_patch and replayed_patch == _compute_verbatim_patch_id(gh, tmpdir, original_sha, patch_ids):
                already_replayed_shas.add(original_sha)
    return already_replayed_shas


def _verify_partial_batch_boundary(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    cut_sha: str,
    raw_commit_shas: Sequence[str],
    commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    is_bridge: Optional[Callable[[str], bool]] = None,
) -> None:
    """Fail-Closed check that first-parent commit count up to cut_sha matches audited + replayed + structural prefix."""
    first_parent_count = gh._run(
        ["git", "rev-list", "--first-parent", "--count", f"{main_sha}..{cut_sha}"],
        cwd=tmpdir,
    ).strip()
    cut_index = raw_commit_shas.index(cut_sha)
    replayed_prefix_count = sum(sha in already_replayed_shas for sha in raw_commit_shas[:cut_index + 1])
    # Zero-diff bridge parents are structural skips: they are not audited commit-by-commit, but
    # they still occupy a first-parent slot, so the boundary arithmetic must count them.
    structural_prefix_count = sum(
        1 for sha in raw_commit_shas[:cut_index + 1]
        if sha not in already_replayed_shas and (is_bridge is not None and is_bridge(sha))
    )
    expected_prefix_count = len(commit_shas) + replayed_prefix_count + structural_prefix_count
    if not first_parent_count.isdigit() or int(first_parent_count) != expected_prefix_count:
        raise RuntimeError(
            "Fail-Closed integration batch boundary mismatch: "
            f"first-parent count={first_parent_count!r}, audited commits={len(commit_shas)}, "
            f"already replayed prefix commits={replayed_prefix_count}, "
            f"structural skip prefix commits={structural_prefix_count}, "
            f"cut_sha={cut_sha}"
        )


def _git_is_ancestor(repo_dir: str, ancestor: str, descendant: str) -> bool:
    """Fail-closed ancestry check: True/False for rc 0/1, raise on git error."""
    proc = run_replay_git(repo_dir, ["merge-base", "--is-ancestor", ancestor, descendant], default_timeout=60.0)
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    detail = (proc.stderr or proc.stdout or "").strip()
    raise RuntimeError(
        f"Fail-Closed: cannot verify ancestry {ancestor[:12]}..{descendant[:12]} "
        f"(returncode={proc.returncode}): {detail}"
    )


def _structural_skips_in_scope(
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    is_bridge: Callable[[str], bool],
    cut_sha: Optional[str],
) -> List[str]:
    """Pending structural skips that belong to this batch: up to and including the cut, or all."""
    if cut_sha is None:
        scope = list(raw_commit_shas)
    else:
        try:
            end = list(raw_commit_shas).index(cut_sha)
        except ValueError as exc:
            # Fail-Closed: an out-of-scope cut would silently widen the ledger to the whole branch.
            raise ValueError(
                f"Fail-Closed: structural-skip scope cut {cut_sha!r} is not an audited commit"
            ) from exc
        scope = list(raw_commit_shas[:end + 1])
    return [sha for sha in scope if sha not in already_replayed_shas and is_bridge(sha)]


def _record_structural_scope(batch_state: Optional[Dict[str, Any]], structural_shas: Sequence[str]) -> None:
    """Record this batch's structural-skip scope; an empty scope is recorded, never popped.

    ``structural_skip_shas`` is the single source of truth for the DAG-safe scope decision.
    Dropping the key on an empty scope made ``_initialize_and_top_up_staging_branch`` fall back to
    a re-derived scope, so bridges belonging to a later batch could be admitted into this one.
    """
    if batch_state is None:
        return
    batch_state["structural_skip_commits"] = len(structural_shas)
    batch_state["structural_skip_shas"] = list(structural_shas)


def _slice_and_verify_batch_prefix(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    *,
    effective_max: int,
    bridge_expanded: bool,
    get_subject: Callable[[str], str],
    get_pr_meta: Callable[[int], Any],
    resolve_pr_num: Callable[[str], Optional[int]],
    is_bridge: Callable[[str], bool],
    batch_state: Optional[Dict[str, Any]],
    integration_ref: Optional[str] = None,
) -> Tuple[List[str], bool, Optional[str]]:
    """Filter out already-replayed commits, cap the auditable prefix, and record batch_state.

    Structural skips (zero-diff bridge parents) are separated *before* the max_commits cap: they
    never consume a slot, never enter the audited denominator (verified_count == commit_shas_count)
    and can therefore never become ``cut_sha``. Capping the raw list first would leave a cut that
    points at a filtered bridge or mark a fully-audited branch as partial.
    """
    pending_shas = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    structural_set = {sha for sha in pending_shas if is_bridge(sha)}
    auditable_shas = [sha for sha in pending_shas if sha not in structural_set]
    total_pending = len(pending_shas)
    partial_batch = effective_max > 0 and len(auditable_shas) > effective_max
    commit_shas = list(auditable_shas[:effective_max]) if partial_batch else list(auditable_shas)
    cut_sha = commit_shas[-1] if partial_batch else None
    if (
        partial_batch
        and cut_sha
        and integration_ref
        and not _git_is_ancestor(tmpdir, main_sha, cut_sha)
        and _git_is_ancestor(tmpdir, main_sha, integration_ref)
    ):
        # A cut before the branch's merge-from-main point is not a DAG-valid promotion unit.
        # Expanding to the whole descendant branch is impossible under the cap here: partial_batch
        # already means len(auditable_shas) > effective_max. Fail-Closed: keep the cap-limited
        # prefix and never bridge; the resolver's ancestry guard replays it linearly instead.
        if batch_state is not None:
            batch_state["full_branch_fast_forward"] = False
    # Structural skips are recorded only inside this batch's selected scope so a partial batch never
    # claims bridges that belong to a later batch.
    scope_structural = _structural_skips_in_scope(
        raw_commit_shas, already_replayed_shas, is_bridge, cut_sha,
    )
    if cut_sha and not bridge_expanded:
        _verify_partial_batch_boundary(
            gh, tmpdir, main_sha, cut_sha, raw_commit_shas, commit_shas, already_replayed_shas,
            is_bridge,
        )
    if batch_state is not None:
        batch_state["partial_batch"] = partial_batch
        batch_state["total_pending_commits"] = total_pending
        batch_state["selected_commits"] = len(commit_shas)
        _record_structural_scope(batch_state, scope_structural)
    return commit_shas, partial_batch, cut_sha


def _verify_integrated_pr_evidence(
    meta: Dict[str, Any],
    *,
    gh: Any,
    repo: str,
    tmpdir: str,
    verify_review_evidence_fn: Callable[..., Tuple[bool, str]],
    integration_sess_verifier: Any,
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
) -> Tuple[bool, str]:
    """Validate mergedAt, headRefOid, and rebased review evidence for one integrated PR."""
    merged_at = normalize_timestamp_field(meta.get("mergedAt"))
    if not merged_at:
        return False, "referenced PR is not recorded as merged"
    head = str(meta.get("headRefOid") or "").strip()
    if not head:
        return False, "PR metadata has no headRefOid"
    issue_ok, issue_reason = verify_pr_issue_binding(
        pr_number=int(meta.get("number") or 0),
        title=str(meta.get("title") or ""),
        body=str(meta.get("body") or ""),
        closing_issue_refs=meta.get("closingIssuesReferences"),
        labels=meta.get("labels"),
        repo_name=repo,
        issue_verifier=issue_verifier if issue_verifier is not None else make_github_issue_verifier(gh),
    )
    if not issue_ok:
        return False, issue_reason
    from release_train_evidence import verify_rebased_review_evidence

    verified_marker_out: Dict[str, Any] = {}
    evidence_ok, evidence_reason, _verified_via = verify_rebased_review_evidence(
        meta.get("comments") or [],
        head,
        str(meta.get("_integration_commit_sha") or ""),
        review_verifier=verify_review_evidence_fn,
        session_verifier=integration_sess_verifier,
        pr_number=int(meta.get("number") or 0),
        repo=repo,
        repo_dir=tmpdir,
        fetch_commit=lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir),
        commit_timestamp=merged_at,
        verified_marker_out=verified_marker_out,
    )
    if evidence_ok and isinstance(meta, dict):
        meta["_verified_review_marker"] = dict(verified_marker_out)
    return evidence_ok, evidence_reason


def _resolve_unverified_isolation(
    verified_integrated: Sequence[Dict[str, Any]],
    unverified_integrated: Sequence[Dict[str, Any]],
    *,
    isolate_unverified: bool,
    get_pr_meta: Callable[[int], Any],
    ejected: List[Dict[str, Any]],
    partial_batch: bool,
    batch_state: Optional[Dict[str, Any]],
    has_candidate_prs: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """Fail-Closed on unverified commits unless isolation is enabled and verified survivors or candidates remain."""
    if not unverified_integrated:
        return list(verified_integrated), [], partial_batch
    if not isolate_unverified or (not verified_integrated and not has_candidate_prs):
        raise IntegrationAuditBlockedError(unverified_integrated)
    from release_train_common import isolate_unverified_with_atomic_bundles

    kept_verified, isolated_unverified = isolate_unverified_with_atomic_bundles(
        verified_integrated, unverified_integrated, get_pr_meta=get_pr_meta, ejected=ejected,
        allow_empty_verified=has_candidate_prs,
    )
    if not kept_verified and not has_candidate_prs:
        raise IntegrationAuditBlockedError(unverified_integrated)
    is_partial = bool(kept_verified)
    if batch_state is not None:
        if not kept_verified:
            batch_state["prefix_truncated"] = False
            batch_state["partial_batch"] = False
            batch_state["deferred_unverified_commits"] = list(unverified_integrated)
        else:
            batch_state.setdefault("prefix_truncated", bool(batch_state.get("partial_batch")))
            batch_state["partial_batch"] = True
        batch_state["has_isolated_commits"] = True
    return kept_verified, isolated_unverified, is_partial


def _audit_with_isolation_slot_budget(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    *,
    effective_max: int,
    bridge_expanded: bool,
    isolate_unverified: bool,
    get_subject: Callable[[str], str],
    get_pr_meta: Callable[[int], Any],
    resolve_pr_num: Callable[[str], Optional[int]],
    is_bridge: Callable[[str], bool],
    batch_state: Optional[Dict[str, Any]],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    integration_ref: Optional[str] = None,
) -> Tuple[List[str], bool, Optional[str], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extend prefix scan past isolated unverified commits so head-of-line bad commits never starve max_commits."""
    commit_shas, partial_batch, cut_sha = _slice_and_verify_batch_prefix(
        gh, tmpdir, main_sha, raw_commit_shas, already_replayed_shas,
        effective_max=effective_max, bridge_expanded=bridge_expanded,
        get_subject=get_subject, get_pr_meta=get_pr_meta,
        resolve_pr_num=resolve_pr_num, is_bridge=is_bridge, batch_state=batch_state,
        integration_ref=integration_ref,
    )
    pending = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    # Structural skips (zero-diff bridge parents) are excluded from the audited commit list; the
    # tail/top-up scan must walk the same auditable sequence or the index arithmetic drifts.
    pending_auditable = [sha for sha in pending if not is_bridge(sha)]
    structural_pending = [sha for sha in pending if is_bridge(sha)]
    verified, unverified = _invoke_run_audit_with_tail(
        run_audit_fn, commit_shas, pending_auditable[len(commit_shas):] if partial_batch else (),
    )
    verified_quota, hard_cap, do_scan = eval_isolation_scan_start(
        verified, unverified, commit_shas,
        partial_batch=partial_batch, effective_max=effective_max, isolate_unverified=isolate_unverified,
    )
    if do_scan:
        cursor = len(commit_shas)
        default_scan_cap = max(effective_max * 20, 600)
        raw_scan_cap = os.environ.get("RELEASE_TRAIN_MAX_ISOLATION_SCAN", "").strip()
        parsed_cap = int(raw_scan_cap) if re.fullmatch(r"[0-9]+", raw_scan_cap) and int(raw_scan_cap) > 0 else default_scan_cap
        scan_cap = max(effective_max, min(5000, parsed_cap))
        max_scan = min(len(pending_auditable), scan_cap)
        while cursor < max_scan and verified_quota < effective_max and len(verified) < hard_cap:
            need = min(effective_max - verified_quota, hard_cap - len(verified))
            next_end = min(max_scan, cursor + need)
            expanded = pending_auditable[:next_end]
            if len(expanded) <= cursor:
                break
            commit_shas = list(expanded)
            verified, unverified = _invoke_run_audit_with_tail(
                run_audit_fn, commit_shas, pending_auditable[len(commit_shas):],
            )
            cursor = len(commit_shas)
            verified_quota = count_net_effective_issues(verified)
            if not isolate_unverified and not all(isinstance(u, dict) and (u.get("structural_skip") or u.get("blocked_attestor")) for u in unverified):
                break

        partial_batch = len(commit_shas) < len(pending_auditable)
        cut_sha = commit_shas[-1] if partial_batch else None
        if cut_sha and not _git_is_ancestor(tmpdir, main_sha, cut_sha):
            # P1-F: every non-empty cut must be a main descendant before it can reach the staging
            # bridge, regardless of bridge_expanded. Expanding to the whole auditable remainder is
            # always over cap after this scan (the initial partial_batch already implied
            # len(pending_auditable) > effective_max), so the only fail-closed outcome is to drop
            # the cut: partial_batch=True => no bridge, and the audited prefix replays linearly.
            cut_sha = None
            partial_batch = True
            if batch_state is not None:
                batch_state["full_branch_fast_forward"] = False
        if cut_sha and not bridge_expanded:
            _verify_partial_batch_boundary(
                gh, tmpdir, main_sha, cut_sha, raw_commit_shas, commit_shas, already_replayed_shas,
                is_bridge,
            )
    if (
        not partial_batch
        and cut_sha is None
        and structural_pending
        and effective_max > 0
        and len(pending) > effective_max >= len(commit_shas)
    ):
        # Structural skips brought the whole auditable branch under the batch cap: the batch is a
        # full-branch fast-forward even though the raw pending commit count exceeds max_commits.
        # Policy (P1-1, deliberate): the DAG bridge is tied to a positive cap that actually forced
        # a DAG-safe full-branch batch; effective_max == 0 (whole-branch audit callers such as the
        # Fix4 bridge and retroactive-attestation paths) keeps the linear-replay contract.
        if batch_state is not None:
            batch_state["full_branch_fast_forward"] = True
    # Refresh the structural-skip ledger to this batch's final selected scope (the scan can grow it).
    # When the DAG-safe expansion exceeded the cap and dropped the cut, the batch still ends at
    # commit_shas[-1]; using that truncation point keeps later bridges out of this batch's ledger.
    scope_cut = cut_sha if cut_sha is not None else (
        commit_shas[-1] if partial_batch and commit_shas else None
    )
    scope_structural = _structural_skips_in_scope(
        raw_commit_shas, already_replayed_shas, is_bridge, scope_cut,
    )
    if batch_state is not None:
        batch_state["partial_batch"] = partial_batch
        batch_state["selected_commits"] = len(commit_shas)
        _record_structural_scope(batch_state, scope_structural)
    return commit_shas, partial_batch, cut_sha, verified, unverified


def _stream_item_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit") if isinstance(item, Mapping) else None
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _handled_stream_shas(replayed: Sequence[Mapping[str, Any]], replay_ejections: Sequence[Mapping[str, Any]], landed_shas: set[str]) -> set[str]:
    return (
        {_stream_item_sha(it).lower() for it in replayed if _stream_item_sha(it)}
        | {str(e.get("commit") or "").strip().lower() for e in replay_ejections if isinstance(e, Mapping) and e.get("commit")}
        | {str(s).strip().lower() for s in landed_shas if s}
    )


def _extend_stream_ejections(dst: List[Dict[str, Any]], new_items: Sequence[Dict[str, Any]]) -> None:
    seen = {str(e.get("commit") or "").strip().lower() for e in dst if isinstance(e, Mapping) and e.get("commit")}
    for entry in new_items:
        sha = str(entry.get("commit") or "").strip().lower() if isinstance(entry, Mapping) else ""
        if not sha or sha not in seen:
            if sha:
                seen.add(sha)
            dst.append(entry)


def _pack_stream_atomic_units(
    candidates: Sequence[Dict[str, Any]], replayed: Sequence[Dict[str, Any]], *, effective_max: int, hard_cap: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Pack whole atomic units from candidates into remaining batch quota without splitting units."""
    items = list(candidates)
    if effective_max <= 0 or not items or len(replayed) >= hard_cap:
        return [], items
    seen_issues: set[str] = set()
    used_quota = sum(bill_unit_issue_quota([replayed[i] for i in grp], seen_issues) for grp in group_atomic_issue_unit_indices(replayed))
    if used_quota >= effective_max:
        return [], items
    used_commits, kept = len(replayed), set()
    for unit in group_atomic_issue_unit_indices(items):
        if used_commits + len(kept) + len(unit) > hard_cap:
            break
        probe = set(seen_issues)
        cost = bill_unit_issue_quota([items[i] for i in unit], probe)
        if cost > 0 and used_quota + cost > effective_max and (used_commits > 0 or kept or not probe):
            break
        kept.update(unit); seen_issues = probe; used_quota += cost
    return [items[i] for i in range(len(items)) if i in kept], [items[i] for i in range(len(items)) if i not in kept]


def _record_stream_unverified(
    more_unverified: Sequence[Dict[str, Any]], *, isolate_unverified: bool,
    replay_ejections: List[Dict[str, Any]], ejected: List[Dict[str, Any]], blocking_pool: List[Any],
) -> bool:
    """Split and record unverified items discovered during incremental streaming waves."""
    filtered, blocked_attestors = split_blocked_attestor_ledger(more_unverified)
    blocking_pool.extend(blocked_attestors)
    filtered, _ = split_structural_skips(filtered)
    filtered = [u for u in filtered if not (isinstance(u, dict) and (u.get("structural_skip") or u.get("blocked_attestor")))]
    if not filtered:
        return False
    if not isolate_unverified:
        raise IntegrationAuditBlockedError(filtered)
    blocking_pool.extend(filtered)
    for uitem in filtered:
        cobj = uitem.get("commit")
        raw_csha = uitem.get("commit_sha") or uitem.get("sha") or (cobj.get("sha") if isinstance(cobj, dict) else cobj) or ""
        pr_num = uitem.get("pr_number"); valid_pr = is_positive_int(pr_num)
        entry: Dict[str, Any] = {"number": pr_num if valid_pr else 0, "commit": str(raw_csha), "reason": f"evidence: {uitem.get('reason') or 'evidence verification failed'}"}
        for flag in ("deferred", "transient"):
            if uitem.get(flag) is True:
                entry[flag] = True
        if is_positive_int(uitem.get("attested_by_pr")):
            entry["attested_by_pr"] = int(uitem["attested_by_pr"])
        (replay_ejections if valid_pr else ejected).append(entry)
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
    ctx: Mapping[str, Any], pending: Sequence[str], cursor: int, carry_over: List[Dict[str, Any]],
    replayed: Sequence[Dict[str, Any]], replay_ejections: List[Dict[str, Any]], blocking_pool: List[Any],
    handled_shas: set[str], need: int, rem_commits: int,
) -> Tuple[List[Dict[str, Any]], int, bool, bool, bool, bool]:
    """Pull next atomic wave from carry_over or pending[cursor:] via canonical prepare_staging_attested_batch."""
    effective_max, hard_cap = ctx["effective_max"], ctx["hard_cap"]
    if carry_over:
        next_window, carry_over[:] = _pack_stream_atomic_units(carry_over, replayed, effective_max=effective_max, hard_cap=hard_cap)
        return next_window, cursor, False, False, not bool(next_window), True
    if cursor >= len(pending):
        return [], cursor, False, False, True, False
    next_end = min(len(pending), cursor + min(need, rem_commits))
    chunk = [sha for sha in pending[cursor:next_end] if sha.lower() not in handled_shas]
    cursor = next_end
    if not chunk:
        return [], cursor, False, False, False, False
    more_verified, more_unverified = _invoke_run_audit_with_tail(ctx["run_audit_fn"], chunk, pending[cursor:])
    isolated_hit = _record_stream_unverified(more_unverified, isolate_unverified=ctx["isolate_unverified"], replay_ejections=replay_ejections, ejected=ctx["ejected"], blocking_pool=blocking_pool)
    if not more_verified:
        return [], cursor, isolated_hit, False, False, False
    pool_shas = {_stream_item_sha(it).lower() for it in blocking_pool if isinstance(it, Mapping)} - {""}
    prior_ej = normalize_prior_ejection_nodes((*replay_ejections, *ctx["ejected"]), ctx["resolve_pr_num"], exclude_shas=pool_shas)
    wave_state: Dict[str, Any] = {}; wave_ejected: List[Dict[str, Any]] = []; batch_state = ctx["batch_state"]
    prepared = prepare_staging_attested_batch(
        more_verified, pending, set(ctx["already_replayed_shas"]) | handled_shas, ctx["run_audit_fn"], wave_ejected, wave_state,
        isolated_unverified=(), repo_dir=ctx["tmpdir"], blocked_attestor_ledger=(batch_state or {}).get("blocked_attestor_ledger") or (),
        repo_name=ctx["repo_name"], get_pr_meta=ctx["get_pr_meta"], resolve_pr_num=ctx["resolve_pr_num"], remaining_unverified=[*blocking_pool, *prior_ej],
    )
    ctx["ejected"].extend(wave_ejected)
    deferred_hit = _merge_wave_deferred_state(batch_state, wave_state)
    indeterminate_stop = any(e.get("reason") == "atomic_unit_blocked_by_indeterminate_blocker" for e in wave_ejected)
    next_window, overflow = _pack_stream_atomic_units(prepared, replayed, effective_max=effective_max, hard_cap=hard_cap)
    carry_over.extend(overflow)
    return next_window, cursor, isolated_hit, deferred_hit, indeterminate_stop, False


def _build_wave_init_kwargs(init_kwargs: Mapping[str, Any], convergence_ref: str, ext_later: Any, **overrides: Any) -> Dict[str, Any]:
    kw: Dict[str, Any] = {**init_kwargs, "integration_ref": None, "has_unverified": True}
    for k, v in (("convergence_ref", convergence_ref), ("external_later_items_fn", ext_later), *overrides.items()):
        if k in kw:
            kw[k] = v
    return kw


def _merge_wave_cap_deferred(replay_cap_deferred: List[str], wave_cap_deferred: Sequence[str]) -> None:
    if not wave_cap_deferred:
        return
    seen_rcd = {s.strip().lower() for s in replay_cap_deferred if s}
    replay_cap_deferred.extend(s for s in wave_cap_deferred if s and s.strip().lower() not in seen_rcd)


def _replay_stream_wave(
    ctx: Mapping[str, Any], integration_base_sha: str, next_window: Sequence[Dict[str, Any]],
    replayed: List[Dict[str, Any]], replay_ejections: List[Dict[str, Any]], replay_cap_deferred: List[str],
    landed_shas: set[str], expected_units: Dict[str, frozenset[str]], attempt_verified: List[Dict[str, Any]],
    *, allow_tail_supersedes: bool,
) -> Tuple[str, bool]:
    """Replay one streaming wave with isolated wave_landed state and post-wave atomic rollback."""
    from release_train_integration import replay_verified_commits

    effective_max, hard_cap, init_kwargs = ctx["effective_max"], ctx["hard_cap"], ctx["init_kwargs"]
    remaining_quota = max(0, effective_max - count_net_effective_issues(replayed))
    wave_replay_max = min(resolve_replay_max(next_window, remaining_quota), max(0, hard_cap - len(replayed)))
    if wave_replay_max <= 0:
        return integration_base_sha, False
    seen_attempt = {_stream_item_sha(it).lower() for it in attempt_verified if _stream_item_sha(it)}
    attempt_verified.extend(it for it in next_window if _stream_item_sha(it).lower() not in seen_attempt)
    for uid, shas in collect_expected_atomic_units(next_window).items():
        expected_units[uid] = frozenset((*expected_units.get(uid, ()), *shas))
    wave_landed: set[str] = set(); wave_cap_deferred: List[str] = []; added_any = False
    ext_later = init_kwargs.get("external_later_items_fn") if allow_tail_supersedes else None
    run_git, conv_ref = ctx["run_git"], ctx["convergence_ref"]
    if not replayed:
        wkw = _build_wave_init_kwargs(init_kwargs, conv_ref, ext_later, max_replayed=wave_replay_max, landed_shas_out=wave_landed, cap_deferred_out=wave_cap_deferred)
        wave_base, wave_replayed, wave_ej = ctx["init_fn"](ctx["staging_branch"], ctx["main_sha"], next_window, run_git, **wkw)
        if wave_replayed:
            replayed[:] = list(wave_replayed); integration_base_sha, added_any = wave_base, True
    else:
        wave_replayed, wave_ej = replay_verified_commits(
            next_window, run_git, convergence_ref=conv_ref, max_replayed=wave_replay_max,
            landed_shas_out=wave_landed, external_later_items_fn=ext_later,
            cap_deferred_out=wave_cap_deferred, commit_order=init_kwargs.get("commit_order"),
        )
        if wave_replayed:
            replayed.extend(wave_replayed); added_any = True
    landed_shas.update(wave_landed)
    _extend_stream_ejections(replay_ejections, wave_ej)
    _merge_wave_cap_deferred(replay_cap_deferred, wave_cap_deferred)
    if replayed:
        rb_kw = _build_wave_init_kwargs(init_kwargs, conv_ref, ext_later, max_replayed=min(max(effective_max, len(attempt_verified)), hard_cap))
        rb_base, rb_rep, rb_ej = rollback_unpaired_replayed_commits(
            ctx["staging_branch"], ctx["main_sha"], integration_base_sha, replayed, replay_ejections,
            ctx["init_fn"], run_git, rb_kw, expected_units=expected_units,
            landed_shas=landed_shas if "landed_shas_out" in init_kwargs else None, original_verified=attempt_verified,
        )
        replayed[:] = rb_rep; replay_ejections[:] = rb_ej
        if rb_base:
            integration_base_sha = rb_base
    if added_any:
        head = run_git(["rev-parse", "HEAD"])
        if getattr(head, "returncode", 1) != 0:
            raise RuntimeError("Could not resolve staging HEAD after streaming wave replay")
        integration_base_sha = str(head.stdout).strip()
    return integration_base_sha, added_any


def _requeue_wave_orphans(
    next_window: Sequence[Dict[str, Any]], carry_over: List[Dict[str, Any]], replayed: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]], landed_shas: set[str], replay_cap_deferred: Sequence[str],
) -> None:
    handled_after = _handled_stream_shas(replayed, replay_ejections, landed_shas)
    rcd_set = {s.strip().lower() for s in replay_cap_deferred if s}
    orphaned = [it for it in next_window if (s := _stream_item_sha(it).lower()) and s not in handled_after and s not in rcd_set]
    if orphaned:
        carry_over[:] = [*orphaned, *carry_over]


def _finalize_stream_batch_state(
    carry_over: List[Dict[str, Any]], cap_deferred: List[str], replay_cap_deferred: List[str],
    replayed: Sequence[Mapping[str, Any]], replay_ejections: Sequence[Mapping[str, Any]], landed_shas: set[str],
    attempt_verified: Sequence[Mapping[str, Any]], batch_state: Optional[Dict[str, Any]],
    *, has_unscanned: bool, streamed_any: bool, isolated_any: bool, deferred_any: bool,
) -> None:
    handled = _handled_stream_shas(replayed, replay_ejections, landed_shas)
    replay_cap_deferred[:] = [s for s in replay_cap_deferred if s and s.strip().lower() not in handled]
    carry_over[:] = [it for it in carry_over if _stream_item_sha(it).lower() not in handled]
    cap_deferred[:] = [s for it in carry_over if (s := _stream_item_sha(it))]
    if batch_state is None:
        return
    has_cap_deferred = bool(cap_deferred or replay_cap_deferred)
    has_deferred = bool(deferred_any or batch_state.get("deferred_issue_bundle_commits") or batch_state.get("deferred_attested_commits"))
    has_isolated = bool(replay_ejections or isolated_any or batch_state.get("has_isolated_commits"))
    batch_state["selected_commits"] = len(replayed)
    batch_state["cap_deferred_commits"] = list(cap_deferred)
    batch_state["prefix_truncated"] = bool(has_unscanned or has_cap_deferred)
    batch_state["partial_batch"] = bool(has_unscanned or has_cap_deferred or has_deferred or has_isolated)
    if has_isolated:
        batch_state["has_isolated_commits"] = True


def _stream_wave_budget(
    carry_over: List[Dict[str, Any]], pending_len: int, cursor: int, replayed: Sequence[Dict[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]], landed_shas: set[str], effective_max: int, hard_cap: int,
) -> Tuple[int, int, set[str]]:
    handled = _handled_stream_shas(replayed, replay_ejections, landed_shas)
    carry_over[:] = [it for it in carry_over if _stream_item_sha(it).lower() not in handled]
    need = max(0, effective_max - count_net_effective_issues(replayed))
    rem_commits = max(0, hard_cap - len(replayed))
    if not carry_over and cursor >= pending_len:
        return 0, 0, handled
    return need, rem_commits, handled


def _stream_top_up_waves(
    staging_branch: str, main_sha: str, integration_base_sha: str, raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str], initial_cursor: int, verified_integrated: List[Dict[str, Any]],
    cap_deferred_items: Sequence[Dict[str, Any]], cap_deferred: List[str], replayed: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]], replay_cap_deferred: List[str], landed_shas: set[str],
    expected_units: Dict[str, frozenset[str]], *, effective_max: int, convergence_ref: str,
    isolate_unverified: bool, ejected: List[Dict[str, Any]], prior_blocking_pool: Sequence[Any],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    initialize_staging_branch_fn: Callable[..., Any], run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any], batch_state: Optional[Dict[str, Any]],
    is_bridge: Optional[Callable[[str], bool]], tmpdir: str, repo_name: str,
    get_pr_meta: Optional[Callable[[int], Any]], resolve_pr_num: Optional[Callable[[str], Optional[int]]],
) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Unified streaming wave top-up: drain carry_over then scan pending until quota or exhaustion."""
    if os.environ.get("AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS"):
        print("WARNING: AIMBA_MAX_CAP_DEFERRED_REFILL_ROUNDS is removed (Issue #477) and ignored", file=sys.stderr)
    if effective_max <= 0 or (batch_state or {}).get("cap_starved") or replay_cap_deferred:
        return integration_base_sha, verified_integrated, False
    pending = [sha for sha in raw_commit_shas if sha not in already_replayed_shas and not (is_bridge is not None and is_bridge(sha))]
    hard_cap = resolve_quota_hard_cap(effective_max)
    ctx = {
        "staging_branch": staging_branch, "main_sha": main_sha, "convergence_ref": convergence_ref,
        "effective_max": effective_max, "hard_cap": hard_cap, "already_replayed_shas": already_replayed_shas,
        "isolate_unverified": isolate_unverified, "ejected": ejected, "run_audit_fn": run_audit_fn,
        "init_fn": initialize_staging_branch_fn, "run_git": run_git, "init_kwargs": init_kwargs,
        "batch_state": batch_state, "tmpdir": tmpdir, "repo_name": repo_name, "get_pr_meta": get_pr_meta, "resolve_pr_num": resolve_pr_num,
    }
    carry_over, blocking_pool, attempt_verified = list(cap_deferred_items), list(prior_blocking_pool), list(verified_integrated)
    cursor, streamed_any, isolated_any, deferred_any, ran_wave = initial_cursor, False, False, False, False
    while True:
        need, rem_commits, handled = _stream_wave_budget(carry_over, len(pending), cursor, replayed, replay_ejections, landed_shas, effective_max, hard_cap)
        if need <= 0 or rem_commits <= 0:
            break
        ran_wave = True
        progress_before = (cursor, len(replayed), len(replay_ejections), len(landed_shas), len(ejected), len(carry_over))
        next_window, cursor, iso_hit, def_hit, stop_now, from_carry = _pull_next_stream_wave(ctx, pending, cursor, carry_over, replayed, replay_ejections, blocking_pool, handled, need, rem_commits)
        isolated_any, deferred_any = isolated_any or iso_hit, deferred_any or def_hit
        if next_window:
            integration_base_sha, added = _replay_stream_wave(ctx, integration_base_sha, next_window, replayed, replay_ejections, replay_cap_deferred, landed_shas, expected_units, attempt_verified, allow_tail_supersedes=from_carry)
            streamed_any = streamed_any or added
            _requeue_wave_orphans(next_window, carry_over, replayed, replay_ejections, landed_shas, replay_cap_deferred)
        progress_after = (cursor, len(replayed), len(replay_ejections), len(landed_shas), len(ejected), len(carry_over))
        if stop_now or replay_cap_deferred or progress_after == progress_before:
            break
    if ran_wave or len(carry_over) < len(cap_deferred_items):
        _finalize_stream_batch_state(carry_over, cap_deferred, replay_cap_deferred, replayed, replay_ejections, landed_shas, attempt_verified, batch_state, has_unscanned=(cursor < len(pending)), streamed_any=streamed_any, isolated_any=isolated_any, deferred_any=deferred_any)
    return integration_base_sha, attempt_verified, streamed_any


def _initialize_and_top_up_staging_branch(
    gh: Any, tmpdir: str, main_sha: str, today_branch: str, staging_branch: str, integration_ref: str,
    *, cut_sha: Optional[str], partial_batch: bool, raw_commit_shas: Sequence[str], already_replayed_shas: set[str],
    commit_shas: Optional[Sequence[str]] = None, commit_shas_count: int,
    verified_integrated: List[Dict[str, Any]], unverified_integrated: Sequence[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]], effective_max: int, isolate_unverified: bool,
    ejected: List[Dict[str, Any]], batch_state: Optional[Dict[str, Any]], run_audit_fn: Callable[[Sequence[str]], Any],
    initialize_staging_branch_fn: Callable[..., Any], eject_replay_failures_fn: Callable[..., Any],
    lock_file: Any = None, remaining_isolated_out: Optional[List[Dict[str, Any]]] = None,
    bridge_state: Optional[Dict[str, Any]] = None,
    is_bridge: Optional[Callable[[str], bool]] = None,
    repo_name: str = "",
    get_pr_meta: Optional[Callable[[int], Any]] = None,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None, convergence_ref_out: Optional[List[str]] = None,
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Initialize staging from verified commits, top up slots on replay ejections, then eject failures."""
    tail_scan_state: Dict[str, Any] = {}
    prepared_before_truncation = prepare_staging_attested_batch(
        verified_integrated, raw_commit_shas, already_replayed_shas, run_audit_fn, ejected, batch_state,
        isolated_unverified=isolated_unverified, repo_dir=tmpdir,
        blocked_attestor_ledger=(batch_state or {}).get("blocked_attestor_ledger") or (),
        repo_name=repo_name, get_pr_meta=get_pr_meta, resolve_pr_num=resolve_pr_num,
        remaining_unverified=unverified_integrated,
        tail_scan_state=tail_scan_state,
    )
    remaining_isolated = filter_remaining_isolated(isolated_unverified, prepared_before_truncation)
    remaining_unverified = filter_remaining_isolated(unverified_integrated, prepared_before_truncation)
    # Truncate atomic units before replay (distinct-Issue quota; single-slot attested pairs).
    had_unscanned_prefix = bool(
        batch_state["prefix_truncated"]
        if (batch_state is not None and "prefix_truncated" in batch_state)
        else partial_batch
    )
    verified_integrated, cap_deferred = truncate_prepared_batch(prepared_before_truncation, effective_max)
    cap_deferred_sha_set = {sha.strip().lower() for sha in cap_deferred if sha}
    cap_deferred_items = [it for it in prepared_before_truncation if str(((it.get("commit") or {}).get("sha")) or "").strip().lower() in cap_deferred_sha_set]
    if cap_deferred:
        partial_batch = True
        cut_sha = None
        if batch_state is not None:
            batch_state.update(partial_batch=True, prefix_truncated=True, full_branch_fast_forward=False, selected_commits=len(verified_integrated), cap_deferred_commits=list(cap_deferred))
            if not verified_integrated:
                batch_state["cap_starved"] = True
    run_git = lambda args: run_replay_git(tmpdir, args)
    # Fail-Closed (#365): a partial batch without an audited cut must not bridge.
    target_ref = cut_sha if partial_batch else integration_ref
    if remaining_isolated_out is not None:
        remaining_isolated_out[:] = remaining_isolated
    bridge_state = {} if bridge_state is None else bridge_state
    # The audited tip snapshot: the cut for a partial batch, else the last first-parent commit seen.
    expected_target_sha = cut_sha if partial_batch else (raw_commit_shas[-1] if raw_commit_shas else None)
    if batch_state is not None and "structural_skip_shas" in batch_state:
        structural_skip_shas = tuple(batch_state.get("structural_skip_shas") or ())
    elif is_bridge is not None:
        # Callers may audit without a batch_state dict; the DAG probe is then the only record of
        # structural skips, so derive this batch's scope with the same cut the audit used.
        scope_cut = cut_sha if cut_sha is not None else (
            commit_shas[-1] if partial_batch and commit_shas else None
        )
        structural_skip_shas = tuple(
            _structural_skips_in_scope(raw_commit_shas, already_replayed_shas, is_bridge, scope_cut)
        )
    else:
        structural_skip_shas = ()
    full_branch_fast_forward = bool((batch_state or {}).get("full_branch_fast_forward"))
    # Structural skips (zero-diff bridge parents) mean the release tip carries merge commits.
    # Bridging onto it is only sound for the DAG-safe full-branch case, where the audited batch
    # covers every carried commit; a bridge-only branch replays linearly instead.
    structural_linear_replay = bool(
        structural_skip_shas or (batch_state or {}).get("structural_skips")
    ) and not full_branch_fast_forward
    staging_integration_ref = resolve_staging_integration_ref(
        run_git, main_sha, target_ref, prepared_verified=verified_integrated,
        commit_shas=commit_shas, commit_shas_count=commit_shas_count, already_replayed_shas=already_replayed_shas,
        isolated_unverified=remaining_isolated, unverified_integrated=remaining_unverified,
        bridge_state=bridge_state, expected_target_sha=expected_target_sha,
        structural_skip_shas=structural_skip_shas,
        full_branch_fast_forward=full_branch_fast_forward)
    init_kwargs: Dict[str, Any] = {
        "integration_ref": staging_integration_ref,
        # Structural skips are ledger-only rows, but they are still history that a staging
        # fast-forward would copy verbatim (bridge merges). Keep has_unverified True whenever such
        # a batch may not bridge, so staging is rebuilt by linear replay over main instead of
        # inheriting merge commits from the release branch.
        "has_unverified": bool(
            remaining_unverified or remaining_isolated
            or structural_linear_replay or cap_deferred
            or (batch_state or {}).get("deferred_issue_bundle_commits")
        ),
    }
    expected_units = collect_expected_atomic_units(verified_integrated)
    landed_shas: set[str] = set()
    audited_set = {s.strip().lower() for s in (commit_shas or ()) if s}
    has_tail_pull = bool(
        audited_set
        and any(_stream_item_sha(it).lower() not in audited_set for it in verified_integrated if _stream_item_sha(it))
    )
    cut_for_conv = (
        None
        if (cap_deferred or has_tail_pull)
        else (cut_sha or (commit_shas[-1] if commit_shas else None))
    )
    effective_convergence_ref, aligned_cut_ref = _resolve_partial_batch_convergence_ref(
        run_git, integration_ref, partial_batch=partial_batch, cut_sha=cut_for_conv,
    )
    tail_supersedes_provider = build_tail_supersedes_provider(
        raw_commit_shas, already_replayed_shas, verified_integrated, run_audit_fn,
        cap_deferred_items=cap_deferred_items, tail_scan_state=tail_scan_state,
        isolated_unverified=remaining_isolated,
        blocked_attestor_ledger=(batch_state or {}).get("blocked_attestor_ledger") or (),
        structural_skip_shas=structural_skip_shas, full_convergence_ref=integration_ref,
        supersedes_prefilter_fn=getattr(resolve_pr_num, "prefilter_supersedes", None),
    )
    replay_cap_deferred: List[str] = []
    replay_max = resolve_replay_max(verified_integrated, effective_max)
    bind_staging_init_kwargs(
        initialize_staging_branch_fn, init_kwargs, effective_convergence_ref=effective_convergence_ref,
        landed_shas=landed_shas, effective_max=replay_max, tail_supersedes_provider=tail_supersedes_provider,
        replay_cap_deferred=replay_cap_deferred, raw_commit_shas=raw_commit_shas,
    )
    integration_base_sha, replayed_integrated, replay_ejections = initialize_staging_branch_fn(
        staging_branch, main_sha, verified_integrated, run_git, **init_kwargs,
    )
    replayed_before_rb = len(replayed_integrated)
    integration_base_sha, replayed_integrated, replay_ejections = rollback_unpaired_replayed_commits(
        staging_branch, main_sha, integration_base_sha, replayed_integrated, replay_ejections,
        initialize_staging_branch_fn, run_git, init_kwargs,
        expected_units=expected_units, landed_shas=landed_shas if "landed_shas_out" in init_kwargs else None,
        original_verified=verified_integrated,
    )
    integration_base_sha, verified_integrated, topped_up = _stream_top_up_waves(
        staging_branch, main_sha, integration_base_sha, raw_commit_shas, already_replayed_shas,
        commit_shas_count, verified_integrated, cap_deferred_items, cap_deferred,
        replayed_integrated, replay_ejections, replay_cap_deferred, landed_shas, expected_units,
        effective_max=effective_max, convergence_ref=integration_ref,
        isolate_unverified=isolate_unverified, ejected=ejected,
        prior_blocking_pool=(*remaining_isolated, *remaining_unverified, *((batch_state or {}).get("blocked_attestor_ledger") or ())),
        run_audit_fn=run_audit_fn, initialize_staging_branch_fn=initialize_staging_branch_fn,
        run_git=run_git, init_kwargs=init_kwargs, batch_state=batch_state, is_bridge=is_bridge,
        tmpdir=tmpdir, repo_name=repo_name, get_pr_meta=get_pr_meta, resolve_pr_num=resolve_pr_num,
    )
    _log_staging_batch_summary(batch_state, prepared_before_truncation, verified_integrated, cap_deferred, replayed_before_rb, replayed_integrated, replay_ejections, landed_shas, configured_max=effective_max, replay_max=replay_max)
    if merge_replay_cap_deferred(cap_deferred, replay_cap_deferred, replayed_integrated, batch_state):
        partial_batch, aligned_cut_ref = True, None
    elif replay_ejections and batch_state is not None:
        batch_state["partial_batch"] = True
        batch_state["has_isolated_commits"] = True
    if convergence_ref_out is not None:
        convergence_ref_out[:] = [aligned_cut_ref] if (aligned_cut_ref and not topped_up) else []
    invoke_eject_replay_failures(
        eject_replay_failures_fn, gh, replay_ejections, today_branch,
        main_sha=main_sha, lock_file=lock_file,
    )
    ejected.extend(replay_ejections)
    return integration_base_sha, replayed_integrated, replay_ejections
