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
    from scripts.ci._release_train_attested_replay import (
        _can_bridge_already_replayed_commits, _invoke_run_audit_with_tail, build_tail_supersedes_provider,
        filter_remaining_isolated, log_staging_batch_summary as _log_staging_batch_summary,
        prepare_staging_attested_batch, resolve_replay_max, resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits, split_blocked_attestor_ledger, split_structural_skips, truncate_prepared_batch,
    )
    from scripts.ci._release_train_integrated_conflict_guard import invoke_eject_replay_failures
    from scripts.ci._release_train_batch_floor import (
        count_net_effective_issues, eval_isolation_scan_start, extend_unique_ejections, should_stop_isolation_scan,
    )
    from scripts.ci._release_train_integration_sync import (
        _build_replayed_candidate_prs, _pull_next_stream_wave,
        _record_stream_unverified, _resolve_partial_batch_convergence_ref,
        _stream_item_sha, _stream_top_up_waves, bind_staging_init_kwargs,
        merge_replay_cap_deferred,
    )
    from scripts.ci._release_train_git_probes import is_git_ancestor_tri, run_replay_git
    from scripts.ci._release_train_tree_prefix_skip import (
        _compute_verbatim_patch_id,
        _find_patch_id_promoted_queue_shas,
        _find_tree_equivalent_squash_prefix_shas,
    )
    from scripts.ci._release_train_issue_bundle import collect_expected_atomic_units
except ImportError:  # pragma: no cover
    from _release_train_attested_replay import (  # type: ignore[no-redef]
        _can_bridge_already_replayed_commits, _invoke_run_audit_with_tail, build_tail_supersedes_provider,
        filter_remaining_isolated, log_staging_batch_summary as _log_staging_batch_summary,
        prepare_staging_attested_batch, resolve_replay_max, resolve_staging_integration_ref,
        rollback_unpaired_replayed_commits, split_blocked_attestor_ledger, split_structural_skips, truncate_prepared_batch,
    )
    from _release_train_integrated_conflict_guard import invoke_eject_replay_failures  # type: ignore[no-redef]
    from _release_train_batch_floor import (  # type: ignore[no-redef]
        count_net_effective_issues, eval_isolation_scan_start, extend_unique_ejections, should_stop_isolation_scan,
    )
    from _release_train_integration_sync import (  # type: ignore[no-redef]
        _build_replayed_candidate_prs, _pull_next_stream_wave,
        _record_stream_unverified, _resolve_partial_batch_convergence_ref,
        _stream_item_sha, _stream_top_up_waves, bind_staging_init_kwargs,
        merge_replay_cap_deferred,
    )
    from _release_train_git_probes import is_git_ancestor_tri, run_replay_git  # type: ignore[no-redef]
    from _release_train_tree_prefix_skip import (  # type: ignore[no-redef]
        _compute_verbatim_patch_id,
        _find_patch_id_promoted_queue_shas,
        _find_tree_equivalent_squash_prefix_shas,
    )
    from _release_train_issue_bundle import collect_expected_atomic_units  # type: ignore[no-redef]

from gh_transient_retry import is_transient_audit_record
from release_train_common import IntegrationLookupCache, extract_pr_comment_bodies
from release_train_evidence import normalize_timestamp_field
from release_train_issue_close import _parse_closing_issue_refs, make_github_issue_verifier, verify_pr_issue_binding
from release_train_integration import (
    IntegrationAuditBlockedError,
    TransientAuditError,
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
        already_replayed_shas.update(
            _find_patch_id_promoted_queue_shas(tmpdir, main_sha, raw_commit_shas, already_replayed_shas, candidate_shas=candidate_shas)
        )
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
            if (message.startswith("feat(combine): combine net diff (") and "Aimba-Combine-With-Commit:" in message) or (replayed_patch and replayed_patch == _compute_verbatim_patch_id(gh, tmpdir, original_sha, patch_ids)):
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
    captured: List[Any] = []
    res = is_git_ancestor_tri(
        repo_dir, ancestor, descendant,
        run_git=lambda a: (captured.append(p := run_replay_git(repo_dir, a, default_timeout=60.0)) or p),
    )
    if res is not None:
        return res
    proc = captured[-1]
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
    if transient := [u for u in unverified_integrated if is_transient_audit_record(u)]:
        raise TransientAuditError(transient)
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
            if should_stop_isolation_scan(unverified, isolate_unverified=isolate_unverified):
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


def _resolve_wave0_convergence_cut(
    verified_integrated: Sequence[Mapping[str, Any]],
    pre_prepare_shas: Sequence[str],
    commit_shas: Optional[Sequence[str]],
    bridge_state: Mapping[str, Any],
    *,
    cap_deferred: Sequence[str],
    cut_sha: Optional[str],
) -> Optional[str]:
    """Return cut_sha for partial-batch convergence alignment, or None if the batch was rewritten."""
    prepared_shas = [_stream_item_sha(it).lower() for it in verified_integrated if _stream_item_sha(it)]
    audited_set = {s.strip().lower() for s in (commit_shas or ()) if s}
    has_tail_pull = bool(
        prepared_shas and (not audited_set or any(sha not in audited_set for sha in prepared_shas))
    )
    batch_rewritten = (
        bridge_state.get("skip_reason") == "batch_rewritten"
        and (not audited_set or prepared_shas != list(pre_prepare_shas))
    )
    if cap_deferred or has_tail_pull or batch_rewritten:
        return None
    return cut_sha or (commit_shas[-1] if commit_shas else None)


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
    pre_prepare_shas = [_stream_item_sha(it).lower() for it in verified_integrated if _stream_item_sha(it)]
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
    verified_integrated, cap_deferred = truncate_prepared_batch(prepared_before_truncation, effective_max)
    cap_deferred_sha_set = {sha.strip().lower() for sha in cap_deferred if sha}
    cap_deferred_items = [
        it for it in prepared_before_truncation
        if str(((it.get("commit") or {}).get("sha")) or "").strip().lower() in cap_deferred_sha_set
    ]
    if cap_deferred:
        partial_batch = True
        cut_sha = None
        if batch_state is not None:
            batch_state.update(
                partial_batch=True,
                prefix_truncated=True,
                full_branch_fast_forward=False,
                selected_commits=len(verified_integrated),
                cap_deferred_commits=list(cap_deferred),
            )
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
    cut_for_conv = _resolve_wave0_convergence_cut(
        verified_integrated, pre_prepare_shas, commit_shas, bridge_state,
        cap_deferred=cap_deferred, cut_sha=cut_sha,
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
    wave0_rollback_unpaired = max(0, replayed_before_rb - len(replayed_integrated))
    stream_rollback_unpaired: List[int] = []
    integration_base_sha, verified_integrated, topped_up = _stream_top_up_waves(
        staging_branch, main_sha, integration_base_sha, raw_commit_shas, already_replayed_shas,
        commit_shas_count, verified_integrated, cap_deferred_items, cap_deferred,
        replayed_integrated, replay_ejections, replay_cap_deferred, landed_shas, expected_units,
        effective_max=effective_max, convergence_ref=integration_ref,
        isolate_unverified=isolate_unverified, ejected=ejected,
        prior_blocking_pool=(
            *remaining_isolated, *remaining_unverified,
            *(tail_scan_state.get("extra_unverified") or ()),
            *((batch_state or {}).get("blocked_attestor_ledger") or ()),
        ),
        run_audit_fn=run_audit_fn, initialize_staging_branch_fn=initialize_staging_branch_fn,
        run_git=run_git, init_kwargs=init_kwargs, batch_state=batch_state, is_bridge=is_bridge,
        tmpdir=tmpdir, repo_name=repo_name, get_pr_meta=get_pr_meta, resolve_pr_num=resolve_pr_num,
        rollback_unpaired_out=stream_rollback_unpaired,
    )
    _log_staging_batch_summary(
        batch_state, prepared_before_truncation, verified_integrated, cap_deferred,
        replayed_before_rb, replayed_integrated, replay_ejections, landed_shas,
        configured_max=effective_max, replay_max=replay_max,
        rollback_unpaired_count=wave0_rollback_unpaired + sum(stream_rollback_unpaired),
    )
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
    extend_unique_ejections(ejected, replay_ejections)
    return integration_base_sha, replayed_integrated, replay_ejections
