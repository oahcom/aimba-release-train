"""Cohesive integration-branch replay helpers for release_train_selection.py."""
from __future__ import annotations

import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_selection_replay", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_selection_replay", sys.modules[__name__])

from release_train_common import IntegrationLookupCache, extract_pr_comment_bodies
from release_train_evidence_schema import normalize_timestamp_field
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
    """Collect first-parent commits on integration_ref since main_sha, expanding zero-diff bridges."""
    raw_commits = gh._run(
        ["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{integration_ref}"],
        cwd=tmpdir,
    )
    raw_commit_shas: List[str] = []
    bridge_expanded = False
    for line in raw_commits.splitlines():
        sha = line.strip()
        if not sha:
            continue
        rel_p = _zero_diff_bridge_release_parent(
            sha,
            repo_dir=tmpdir,
            main_sha=main_sha,
            integration_branch=today_branch,
            list_earlier_release_bases=base_resolver.list_earlier_release_bases,
            verify_ancestor_release_base=base_resolver.verify_ancestor_release_base,
        )
        lookup_cache.record_zero_diff_bridge(sha, rel_p is not None)
        if rel_p and rel_p not in raw_commit_shas:
            carry_out = gh._run(
                ["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{rel_p}"],
                cwd=tmpdir,
            )
            carry = [s for ln in carry_out.splitlines() if (s := ln.strip()) and s not in raw_commit_shas]
            raw_commit_shas.extend(carry)
            if carry:
                bridge_expanded = True
        raw_commit_shas.append(sha)
    return raw_commit_shas, bridge_expanded


def _compute_verbatim_patch_id(gh: Any, tmpdir: str, sha: str, patch_ids: Dict[str, str]) -> str:
    """Compute and memoize git verbatim patch-id for a commit (Fail-Closed on git error)."""
    if sha in patch_ids:
        return patch_ids[sha]
    patch = gh._run(
        ["git", "show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary", sha],
        cwd=tmpdir,
    )
    result = subprocess.run(
        ["git", "patch-id", "--verbatim"],
        cwd=tmpdir,
        input=patch,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode:
        raise RuntimeError(f"Could not compute verbatim patch-id for {sha}: {result.stderr.strip()}")
    tokens = result.stdout.split()
    patch_ids[sha] = tokens[0] if tokens else ""
    return patch_ids[sha]


def _find_already_replayed_shas(
    gh: Any,
    tmpdir: str,
    main_sha: str,
    mb_target: str,
    *,
    candidate_shas: Optional[set[str]] = None,
) -> set[str]:
    """Identify original commit SHAs already cherry-picked verbatim onto main_sha."""
    already_replayed_shas: set[str] = set()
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
) -> None:
    """Fail-Closed check that first-parent commit count up to cut_sha matches audited + replayed prefix."""
    first_parent_count = gh._run(
        ["git", "rev-list", "--first-parent", "--count", f"{main_sha}..{cut_sha}"],
        cwd=tmpdir,
    ).strip()
    cut_index = raw_commit_shas.index(cut_sha)
    replayed_prefix_count = sum(sha in already_replayed_shas for sha in raw_commit_shas[:cut_index + 1])
    expected_prefix_count = len(commit_shas) + replayed_prefix_count
    if not first_parent_count.isdigit() or int(first_parent_count) != expected_prefix_count:
        raise RuntimeError(
            "Fail-Closed integration batch boundary mismatch: "
            f"first-parent count={first_parent_count!r}, audited commits={len(commit_shas)}, "
            f"already replayed prefix commits={replayed_prefix_count}, "
            f"cut_sha={cut_sha}"
        )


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
) -> Tuple[List[str], bool, Optional[str]]:
    """Filter out already-replayed commits, enforce max_commits prefix, and record batch_state."""
    commit_shas = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    total_pending = len(commit_shas)
    partial_batch = effective_max > 0 and total_pending > effective_max
    if partial_batch:
        commit_shas = commit_shas[:effective_max]
        partial_batch = len(commit_shas) < total_pending
    cut_sha = commit_shas[-1] if partial_batch else None
    if cut_sha and not bridge_expanded:
        _verify_partial_batch_boundary(
            gh, tmpdir, main_sha, cut_sha, raw_commit_shas, commit_shas, already_replayed_shas,
        )
    if batch_state is not None:
        batch_state["partial_batch"] = partial_batch
        batch_state["total_pending_commits"] = total_pending
        batch_state["selected_commits"] = len(commit_shas)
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
    from release_train_integration_evidence import verify_rebased_review_evidence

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
) -> Tuple[List[str], bool, Optional[str], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extend prefix scan past isolated unverified commits so head-of-line bad commits never starve max_commits."""
    commit_shas, partial_batch, cut_sha = _slice_and_verify_batch_prefix(
        gh, tmpdir, main_sha, raw_commit_shas, already_replayed_shas,
        effective_max=effective_max, bridge_expanded=bridge_expanded,
        get_subject=get_subject, get_pr_meta=get_pr_meta,
        resolve_pr_num=resolve_pr_num, is_bridge=is_bridge, batch_state=batch_state,
    )
    verified, unverified = run_audit_fn(commit_shas)
    skipped_in_audit = len(verified) + len(unverified) < len(commit_shas)
    if not (partial_batch and effective_max > 0 and len(verified) < effective_max and ((isolate_unverified and unverified) or skipped_in_audit)):
        return commit_shas, partial_batch, cut_sha, verified, unverified

    pending = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    cursor = len(commit_shas)
    max_scan = len(pending) if skipped_in_audit else min(len(pending), effective_max * 3)
    while cursor < max_scan and len(verified) < effective_max:
        need = effective_max - len(verified)
        next_end = min(max_scan, cursor + need)
        expanded = pending[:next_end]
        if len(expanded) <= cursor:
            break
        commit_shas = list(expanded)
        verified, unverified = run_audit_fn(commit_shas)
        if len(verified) + len(unverified) < len(commit_shas):
            max_scan = len(pending)
        cursor = len(commit_shas)

    partial_batch = len(commit_shas) < len(pending)
    cut_sha = commit_shas[-1] if partial_batch else None
    if cut_sha and not bridge_expanded:
        _verify_partial_batch_boundary(
            gh, tmpdir, main_sha, cut_sha, raw_commit_shas, commit_shas, already_replayed_shas,
        )
    if batch_state is not None:
        batch_state["partial_batch"] = partial_batch
        batch_state["selected_commits"] = len(commit_shas)
    return commit_shas, partial_batch, cut_sha, verified, unverified


def _build_top_up_ejection_entry(uitem: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    commit_obj = uitem.get("commit")
    raw_csha = uitem.get("commit_sha") or uitem.get("sha") or (
        commit_obj.get("sha") if isinstance(commit_obj, dict) else commit_obj
    ) or ""
    pr_num = uitem.get("pr_number")
    valid_pr_num = isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0
    entry = {
        "number": pr_num if valid_pr_num else 0,
        "commit": str(raw_csha),
        "reason": f"evidence: {uitem.get('reason') or 'evidence verification failed'}",
    }
    return entry, valid_pr_num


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
    from release_train_convergence import bundle_attested_convergence_pairs
    from _release_train_integration_helpers import _collect_verified_attestors, _promote_attested_blocked_records

    in_batch_prs = {
        int(item["pr_number"])
        for item in verified_integrated
        if isinstance(item.get("pr_number"), int) and not isinstance(item.get("pr_number"), bool) and item["pr_number"] > 0
    }
    needed_tail = any(
        isinstance(item.get("attested_by_pr"), int)
        and not isinstance(item.get("attested_by_pr"), bool)
        and item["attested_by_pr"] not in in_batch_prs
        for item in verified_integrated
    )
    extra_verified: List[Dict[str, Any]] = []
    if needed_tail or isolated_unverified:
        seen_shas = {
            str((item.get("commit") or {}).get("sha") or "")
            for item in verified_integrated
        } | {
            str((item.get("commit") or {}).get("sha") or "")
            for item in isolated_unverified
            if isinstance(item, dict)
        } | set(already_replayed_shas)
        tail_shas = [sha for sha in raw_commit_shas if sha not in seen_shas]
        if tail_shas:
            extra_verified, _ = run_audit_fn(tail_shas)
    if isolated_unverified and (verified_integrated or extra_verified) and repo_dir:
        attestors = _collect_verified_attestors([*verified_integrated, *extra_verified], repo_dir=repo_dir)
        promoted_a = _promote_attested_blocked_records(
            [dict(item) for item in isolated_unverified],
            attestors,
            repo_dir=repo_dir,
            append_verified_via_fn=lambda item, via: item.__setitem__(
                "verified_via",
                [*list(item.get("verified_via") or ()), via] if not isinstance(item.get("verified_via"), list) else [*item["verified_via"], via],
            ),
        )
        if promoted_a:
            promoted_shas = {
                str((item.get("commit") or {}).get("sha") or "")
                for item in promoted_a
            }
            ejected[:] = [
                e for e in ejected
                if str(e.get("commit") or "") not in promoted_shas
            ]
            sha_order = {s: idx for idx, s in enumerate(raw_commit_shas)}
            verified_integrated = [*verified_integrated, *promoted_a]
            verified_integrated.sort(
                key=lambda item: sha_order.get(str((item.get("commit") or {}).get("sha") or ""), len(sha_order))
            )
    bundled, deferred = bundle_attested_convergence_pairs(verified_integrated, extra_verified=extra_verified)
    if deferred:
        for item in deferred:
            csha = str((item.get("commit") or {}).get("sha") or "")
            ejected.append({
                "number": item.get("pr_number"),
                "commit": csha,
                "reason": "deferred_orphan_attested_commit",
                "transient": True,
            })
        if batch_state is not None:
            batch_state["partial_batch"] = bool(bundled)
            batch_state["deferred_attested_commits"] = [
                str((item.get("commit") or {}).get("sha") or "")
                for item in deferred
                if isinstance(item, dict)
            ]
    return bundled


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
    from release_train_convergence import enforce_replayed_pair_atomicity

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
            reset = run_git(["checkout", "-B", staging_branch, main_sha])
            if getattr(reset, "returncode", 0) != 0:
                raise RuntimeError(
                    f"Fail-Closed: could not reset {staging_branch} to {main_sha[:12]} after atomic rollback"
                )
            return main_sha, [], replay_ejections
        replay_kwargs = dict(init_kwargs)
        replay_kwargs["integration_ref"] = None
        replay_kwargs["has_unverified"] = True
        cur_base, cur_replayed, cur_new_ejections = initialize_staging_branch_fn(
            staging_branch, main_sha, safe_replayed, run_git, **replay_kwargs,
        )
        replay_ejections.extend(cur_new_ejections)
        # Carry both original and synthetic ejections into the next pass so
        # multi-A and transitive A -> B -> C dependencies reach a fixed point.
        cur_new_ejections = list(replay_ejections)
    reset = run_git(["checkout", "-B", staging_branch, main_sha])
    if getattr(reset, "returncode", 0) != 0:
        raise RuntimeError(
            f"Fail-Closed: could not reset {staging_branch} to {main_sha[:12]} after bounded rollback"
        )
    return main_sha, [], replay_ejections


def _record_top_up_unverified(
    more_unverified: Sequence[Dict[str, Any]],
    *,
    isolate_unverified: bool,
    replay_ejections: List[Dict[str, Any]],
    ejected: Optional[List[Dict[str, Any]]],
) -> bool:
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
) -> Optional[str]:
    """Keep scanning past replay/merge-tree failures so failed cherry-picks never consume max_commits slots."""
    from release_train_integration import replay_verified_commits

    pending = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    handled_shas = {
        str((it.get("commit") or {}).get("sha") or "")
        for it in replayed
        if isinstance(it, dict)
    } | {
        str(ej.get("commit") or "")
        for ej in replay_ejections
        if isinstance(ej, dict)
    }
    handled_shas.discard("")
    cursor = initial_cursor
    added_any = False
    isolated_any = False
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
        more_verified, more_unverified = run_audit_fn(chunk)
        if _record_top_up_unverified(
            more_unverified,
            isolate_unverified=isolate_unverified,
            replay_ejections=replay_ejections,
            ejected=ejected,
        ):
            isolated_any = True
        if not more_verified:
            continue
        more_replayed, more_ejected = replay_verified_commits(
            more_verified, run_git, convergence_ref=convergence_ref, max_replayed=need,
        )
        if more_replayed:
            replayed.extend(more_replayed)
            added_any = True
        if more_ejected:
            replay_ejections.extend(more_ejected)
    _update_top_up_batch_state(
        batch_state,
        replayed_count=len(replayed),
        has_remaining=cursor < len(pending),
        has_isolated=bool(replay_ejections or isolated_any),
    )
    if not added_any:
        return None
    head = run_git(["rev-parse", "HEAD"])
    if getattr(head, "returncode", 1) != 0:
        raise RuntimeError("Could not resolve staging HEAD after replay top-up")
    return str(head.stdout).strip()
