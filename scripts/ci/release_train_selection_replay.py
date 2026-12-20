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
        _can_bridge_already_replayed_commits,
        _invoke_run_audit_with_tail,
        build_tail_supersedes_provider,
        filter_remaining_isolated,
        prepare_staging_attested_batch,
        resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits,
        split_blocked_attestor_ledger,
        split_structural_skips,
        truncate_prepared_batch,
    )
except ImportError:  # pragma: no cover
    from release_train_common import is_positive_int  # type: ignore[no-redef]
    from _release_train_attested_replay import (  # type: ignore[no-redef]
        _can_bridge_already_replayed_commits,
        _invoke_run_audit_with_tail,
        build_tail_supersedes_provider,
        filter_remaining_isolated,
        prepare_staging_attested_batch,
        resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits,
        split_blocked_attestor_ledger,
        split_structural_skips,
        truncate_prepared_batch,
    )

try:
    from scripts.ci._release_train_integrated_conflict_guard import invoke_eject_replay_failures
    from scripts.ci._release_train_integration_sync import _resolve_partial_batch_convergence_ref, bind_staging_init_kwargs, merge_replay_cap_deferred
    from scripts.ci._release_train_tree_prefix_skip import _compute_verbatim_patch_id, _find_tree_equivalent_squash_prefix_shas
except ImportError:  # pragma: no cover
    from _release_train_integrated_conflict_guard import invoke_eject_replay_failures  # type: ignore[no-redef]
    from _release_train_integration_sync import _resolve_partial_batch_convergence_ref, bind_staging_init_kwargs, merge_replay_cap_deferred  # type: ignore[no-redef]
    from _release_train_tree_prefix_skip import _compute_verbatim_patch_id, _find_tree_equivalent_squash_prefix_shas  # type: ignore[no-redef]
try:
    from scripts.ci._release_train_issue_bundle import check_top_up_atomic_units, collect_expected_atomic_units, normalize_prior_ejection_nodes, partition_top_up_atomic_units
except ImportError:  # pragma: no cover
    from _release_train_issue_bundle import check_top_up_atomic_units, collect_expected_atomic_units, normalize_prior_ejection_nodes, partition_top_up_atomic_units  # type: ignore[no-redef]

from release_train_common import IntegrationLookupCache, extract_pr_comment_bodies
from release_train_evidence import normalize_timestamp_field
from release_train_issue_close import (
    _parse_closing_issue_refs,
    make_github_issue_verifier,
    verify_pr_issue_binding,
)
from release_train_integration import (
    IntegrationAuditBlockedError,
    _parse_release_branch_date,
    _zero_diff_bridge_release_parent,
    extract_pr_numbers_from_commits,
)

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
            ancestry = subprocess.run(
                ["git", "merge-base", "--is-ancestor", commit_sha, f"refs/remotes/origin/{base_branch}"],
                cwd=self._tmpdir,
                capture_output=True,
                text=True,
                timeout=60,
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
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor, descendant],
        cwd=repo_dir, capture_output=True, text=True, timeout=60,
    )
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
    integrated_prs: List[Any] = []
    for item in replayed_integrated:
        meta = item.get("pr_meta")
        if not isinstance(meta, dict) or not meta.get("number"):
            continue
        pr_num = int(meta["number"])
        commit_sha = str(item.get("replayed_sha") or (item.get("commit") or {}).get("sha") or "").strip()
        if commit_sha and integrated_commit_shas_out is not None:
            integrated_commit_shas_out[pr_num] = commit_sha
        integrated_prs.append(candidate_cls(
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
        ))
    return integrated_prs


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
    skipped_in_audit = len(verified) + len(unverified) < len(commit_shas)
    only_excluded = bool(unverified) and all(isinstance(u, dict) and (u.get("structural_skip") or u.get("blocked_attestor")) for u in unverified)
    do_scan = partial_batch and effective_max > 0 and len(verified) < effective_max and ((isolate_unverified and unverified) or skipped_in_audit or only_excluded)
    if do_scan:
        cursor = len(commit_shas)
        default_scan_cap = max(effective_max * 20, 600)
        raw_scan_cap = os.environ.get("RELEASE_TRAIN_MAX_ISOLATION_SCAN", "").strip()
        parsed_cap = int(raw_scan_cap) if re.fullmatch(r"[0-9]+", raw_scan_cap) and int(raw_scan_cap) > 0 else default_scan_cap
        scan_cap = max(effective_max, min(5000, parsed_cap))
        max_scan = min(len(pending_auditable), scan_cap)
        while cursor < max_scan and len(verified) < effective_max:
            need = effective_max - len(verified)
            next_end = min(max_scan, cursor + need)
            expanded = pending_auditable[:next_end]
            if len(expanded) <= cursor:
                break
            commit_shas = list(expanded)
            verified, unverified = _invoke_run_audit_with_tail(
                run_audit_fn, commit_shas, pending_auditable[len(commit_shas):],
            )
            cursor = len(commit_shas)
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


def _build_top_up_ejection_entry(uitem: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    commit_obj = uitem.get("commit")
    raw_csha = uitem.get("commit_sha") or uitem.get("sha") or (
        commit_obj.get("sha") if isinstance(commit_obj, dict) else commit_obj
    ) or ""
    pr_num = uitem.get("pr_number")
    valid_pr_num = is_positive_int(pr_num)
    entry = {
        "number": pr_num if valid_pr_num else 0,
        "commit": str(raw_csha),
        "reason": f"evidence: {uitem.get('reason') or 'evidence verification failed'}",
    }
    if uitem.get("deferred") is True:
        entry["deferred"] = True
    if uitem.get("transient") is True:
        entry["transient"] = True
    if is_positive_int(uitem.get("attested_by_pr")):
        entry["attested_by_pr"] = int(uitem["attested_by_pr"])
    return entry, valid_pr_num


def _record_top_up_unverified(
    more_unverified: Sequence[Dict[str, Any]],
    *,
    isolate_unverified: bool,
    replay_ejections: List[Dict[str, Any]],
    ejected: Optional[List[Dict[str, Any]]],
) -> bool:
    # Structural skips are accounting rows, not evidence failures: ejecting them would turn a
    # zero-diff bridge parent into a false PR ejection (or block the batch when isolation is off).
    # Blocked-attestor rows are equally decided upstream (split_blocked_attestor_ledger contract):
    # ejecting them would mint a bogus ``evidence: blocked_attestor:<label>`` ejection for a PR
    # that is already blocked by its own label.
    more_unverified = [
        uitem for uitem in more_unverified
        if not (
            isinstance(uitem, dict)
            and (uitem.get("structural_skip") or uitem.get("blocked_attestor"))
        )
    ]
    if not more_unverified:
        return False
    if not isolate_unverified:
        raise IntegrationAuditBlockedError(more_unverified)
    for uitem in more_unverified:
        entry, valid_pr_num = _build_top_up_ejection_entry(uitem)
        if valid_pr_num:
            replay_ejections.append(entry)
        elif ejected is not None:
            ejected.append(entry)
    return True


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


def _top_up_replayed_slots(
    gh: Any,
    tmpdir: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    initial_cursor: int,
    replayed: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    *,
    effective_max: int,
    convergence_ref: str,
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    run_git: Callable[[Sequence[str]], Any],
    batch_state: Optional[Dict[str, Any]],
    isolate_unverified: bool = False,
    ejected: Optional[List[Dict[str, Any]]] = None,
    staging_branch: Optional[str] = None,
    main_sha: Optional[str] = None,
    initialize_staging_branch_fn: Optional[Callable[..., Any]] = None,
    init_kwargs: Optional[Mapping[str, Any]] = None,
    is_bridge: Optional[Callable[[str], bool]] = None,
    repo_name: str = "",
    get_pr_meta: Optional[Callable[[int], Any]] = None,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None,
    expected_units: Optional[Dict[str, frozenset[str]]] = None,
    landed_shas: Optional[set[str]] = None,
    prior_blocking_pool: Sequence[Any] = (),
    original_verified: Optional[Sequence[Dict[str, Any]]] = None,
) -> Optional[str]:
    """Keep scanning past replay/merge-tree failures so failed cherry-picks never consume max_commits slots."""
    from release_train_integration import replay_verified_commits

    # The cursor is an *auditable* index (commit_shas_count excludes structural skips), so the scan
    # sequence must exclude them too or every ejection shifts the window onto the wrong commits.
    pending = [
        sha for sha in raw_commit_shas
        if sha not in already_replayed_shas and not (is_bridge is not None and is_bridge(sha))
    ]
    handled_shas = {
        str((it.get("commit") or {}).get("sha") or "")
        for it in replayed
        if isinstance(it, dict)
    } | {
        str(ej.get("commit") or "")
        for ej in replay_ejections
        if isinstance(ej, dict)
    } | {
        str(s) for s in (landed_shas or ())
    }
    handled_shas.discard("")
    blocking_pool: List[Any] = list(prior_blocking_pool or ())
    batch_verified: Optional[List[Dict[str, Any]]] = list(original_verified) if original_verified is not None else None
    cursor = initial_cursor
    added_any, isolated_any = False, False
    deferred_any = bool((batch_state or {}).get("deferred_issue_bundle_commits") or (batch_state or {}).get("deferred_attested_commits"))
    while cursor < len(pending) and len(replayed) < effective_max:
        need = effective_max - len(replayed)
        next_end = min(len(pending), cursor + need)
        raw_chunk = pending[cursor:next_end]
        if not raw_chunk:
            break
        cursor = next_end
        chunk = [sha for sha in raw_chunk if sha not in handled_shas]
        if not chunk:
            continue
        more_verified, more_unverified = _invoke_run_audit_with_tail(
            run_audit_fn, chunk, pending[cursor:],
        )
        if more_verified:
            known_prs = {
                int(it["pr_number"])
                for it in (*replayed, *more_verified)
                if isinstance(it, dict) and is_positive_int(it.get("pr_number"))
            }
            if any(
                is_positive_int(it.get("attested_by_pr")) and int(it["attested_by_pr"]) not in known_prs
                for it in more_verified
                if isinstance(it, dict)
            ):
                cursor -= len(raw_chunk)
                break
            pool_shas = {str((it.get("commit") or {}).get("sha") or "").strip().lower() for it in blocking_pool if isinstance(it, Mapping)}
            prior_ej = normalize_prior_ejection_nodes((*replay_ejections, *(ejected or ())), resolve_pr_num, exclude_shas=pool_shas)
            kept_more, deferred_more = partition_top_up_atomic_units(
                more_verified, [*more_unverified, *blocking_pool, *prior_ej], pending[cursor:],
                need=need, repo_name=repo_name, resolve_pr_num=resolve_pr_num, get_pr_meta=get_pr_meta,
            )
            if deferred_more:
                deferred_any = True
                blocking_pool.extend(deferred_more)
            more_verified = kept_more
            if batch_verified is not None:
                batch_verified.extend(more_verified)
            if expected_units is not None:
                for uid, shas in collect_expected_atomic_units(more_verified).items():
                    expected_units[uid] = frozenset((*expected_units.get(uid, ()), *shas))
        more_unverified, _more_blocked_attestors = split_blocked_attestor_ledger(more_unverified)
        if _more_blocked_attestors:
            blocking_pool.extend(_more_blocked_attestors)
        more_unverified, _more_structural_skips = split_structural_skips(more_unverified)
        if _record_top_up_unverified(
            more_unverified,
            isolate_unverified=isolate_unverified,
            replay_ejections=replay_ejections,
            ejected=ejected,
        ):
            isolated_any = True
        if more_verified:
            chunk_landed: set[str] = set()
            more_replayed, more_ejected = replay_verified_commits(
                more_verified, run_git, convergence_ref=convergence_ref, max_replayed=need,
                landed_shas_out=chunk_landed,
            )
            if landed_shas is not None:
                landed_shas.update(chunk_landed)
        else:
            more_replayed, more_ejected = [], []
        if more_replayed:
            replayed.extend(more_replayed)
            added_any = True
        if more_ejected:
            replay_ejections.extend(more_ejected)
        if (
            replayed
            and staging_branch
            and main_sha
            and initialize_staging_branch_fn is not None
        ):
            rolled_base, rolled_replayed, _ = rollback_unpaired_replayed_commits(
                staging_branch, main_sha, "", replayed, replay_ejections,
                initialize_staging_branch_fn, run_git, init_kwargs or {},
                expected_units=expected_units, landed_shas=landed_shas,
                original_verified=batch_verified,
            )
            if rolled_base:
                replayed[:] = rolled_replayed
                added_any = True
    _update_top_up_batch_state(
        batch_state,
        replayed_count=len(replayed),
        has_remaining=cursor < len(pending) or deferred_any,
        has_isolated=bool(replay_ejections or isolated_any),
    )
    if not added_any:
        return None
    head = run_git(["rev-parse", "HEAD"])
    if getattr(head, "returncode", 1) != 0:
        raise RuntimeError("Could not resolve staging HEAD after replay top-up")
    return str(head.stdout).strip()


def _log_staging_batch_summary(batch_state: Optional[Mapping[str, Any]], prepared: Sequence[Any], verified: Sequence[Any], cap_deferred: Sequence[Any], replayed_before_rb: int, replayed: Sequence[Any], replay_ejections: Sequence[Any], landed_shas: set[str]) -> None:
    print(f"[release-train] event=staging_batch_summary prepared={len(prepared)} verified={len(verified)} cap_deferred={len(cap_deferred)} cap_starved={bool(batch_state.get('cap_starved')) if batch_state is not None else False} replayed={len(replayed)} rollback_unpaired={max(0, replayed_before_rb - len(replayed))} replay_ejections={len(replay_ejections)} landed_shas={len(landed_shas)}", file=sys.stderr, flush=True)


def _resolve_replay_max(verified_integrated: Sequence[Dict[str, Any]], effective_max: int) -> int:
    if effective_max > 0 and any(
        str(it.get("atomic_unit_id") or "").strip().startswith("unit:issue:") for it in verified_integrated
    ):
        return max(effective_max, len(verified_integrated))
    return effective_max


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
    # The hard cap counts every commit that reaches staging, including tail attestors pulled in by
    # the atomic (A, B) bundle. Truncate to a prefix of atomic units
    # before any replay so a deferred unit can never be replayed out of order.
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
    run_git = lambda args: subprocess.run(["git", *args], cwd=tmpdir, capture_output=True, text=True, timeout=120)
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
    effective_convergence_ref, aligned_cut_ref = _resolve_partial_batch_convergence_ref(run_git, integration_ref, partial_batch=partial_batch, cut_sha=None if cap_deferred else (cut_sha or (commit_shas[-1] if commit_shas else None)))
    tail_supersedes_provider = build_tail_supersedes_provider(
        raw_commit_shas, already_replayed_shas, verified_integrated, run_audit_fn,
        cap_deferred_items=cap_deferred_items, tail_scan_state=tail_scan_state,
        isolated_unverified=remaining_isolated,
        blocked_attestor_ledger=(batch_state or {}).get("blocked_attestor_ledger") or (),
        structural_skip_shas=structural_skip_shas, full_convergence_ref=integration_ref,
    )
    replay_cap_deferred: List[str] = []
    replay_max = _resolve_replay_max(verified_integrated, effective_max)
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
    _log_staging_batch_summary(batch_state, prepared_before_truncation, verified_integrated, cap_deferred, replayed_before_rb, replayed_integrated, replay_ejections, landed_shas)
    topped_up = False
    if merge_replay_cap_deferred(cap_deferred, replay_cap_deferred, replayed_integrated, batch_state):
        partial_batch, aligned_cut_ref = True, None
    has_deferred_units = bool((batch_state or {}).get("deferred_issue_bundle_commits"))
    pending_cnt = sum(1 for s in raw_commit_shas if s not in already_replayed_shas and not (is_bridge is not None and is_bridge(s)))
    has_slot_shortfall = commit_shas_count < pending_cnt and (len(replayed_integrated) < len(verified_integrated) or (isolate_unverified and len(replayed_integrated) < effective_max))
    if effective_max > 0 and (replay_ejections or has_deferred_units or has_slot_shortfall) and len(replayed_integrated) < effective_max and not cap_deferred:
        if "convergence_ref" in init_kwargs:
            init_kwargs["convergence_ref"] = integration_ref
        new_head = _top_up_replayed_slots(
            gh, tmpdir, raw_commit_shas, already_replayed_shas, commit_shas_count,
            replayed_integrated, replay_ejections,
            effective_max=effective_max, convergence_ref=integration_ref,
            run_audit_fn=run_audit_fn, run_git=run_git, batch_state=batch_state,
            isolate_unverified=isolate_unverified, ejected=ejected,
            staging_branch=staging_branch, main_sha=main_sha,
            initialize_staging_branch_fn=initialize_staging_branch_fn, init_kwargs=init_kwargs,
            is_bridge=is_bridge, repo_name=repo_name, get_pr_meta=get_pr_meta,
            resolve_pr_num=resolve_pr_num, expected_units=expected_units, landed_shas=landed_shas,
            prior_blocking_pool=(*remaining_isolated, *remaining_unverified, *((batch_state or {}).get("blocked_attestor_ledger") or ())),
            original_verified=verified_integrated,
        )
        if new_head:
            integration_base_sha, topped_up = new_head, True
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
