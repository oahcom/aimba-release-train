"""Cohesive integration-branch replay helpers for release_train_selection.py."""
from __future__ import annotations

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
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_TAIL_LOG_BATCH_SIZE = 200


def _find_tail_attestation_candidates(
    repo_dir: str,
    tail_shas: Sequence[str],
    target_unverified_shas: frozenset[str],
) -> List[str]:
    """Zero-network local pre-scan of tail commit messages for retroactive attestations matching unverified SHAs."""
    if not (repo_dir and tail_shas and target_unverified_shas):
        return []
    from release_train_integration import parse_retroactive_attestation_commits

    candidates: List[str] = []
    seen: set[str] = set()
    for start in range(0, len(tail_shas), _TAIL_LOG_BATCH_SIZE):
        chunk = [s for s in tail_shas[start:start + _TAIL_LOG_BATCH_SIZE] if s]
        if not chunk:
            continue
        try:
            proc = subprocess.run(
                ["git", "log", "--no-walk=unsorted", "-z", "--format=%H%n%B", *chunk],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        except (subprocess.TimeoutExpired, OSError):
            return []
        if proc.returncode != 0:
            return []
        for entry in proc.stdout.split("\x00"):
            if not entry:
                continue
            sha_line, _, message = entry.partition("\n")
            commit_sha = sha_line.strip().lower()
            if not _LOWER_HEX40_RE.fullmatch(commit_sha) or commit_sha in seen:
                continue
            attested = parse_retroactive_attestation_commits(message)
            if attested & target_unverified_shas:
                seen.add(commit_sha)
                candidates.append(commit_sha)
    return candidates


def _apply_tail_retroactive_attestation_lookahead(
    repo_dir: str,
    batch_shas: Sequence[str],
    raw_commit_shas: Sequence[str],
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fail-Closed on-demand tail pre-scan to unblock cross-batch retroactive PR attestations."""
    if not (unverified and batch_shas and raw_commit_shas and repo_dir):
        return list(verified), list(unverified)

    batch_set = {s.strip().lower() for s in batch_shas if s}
    last_batch_sha = batch_shas[-1].strip().lower()
    tail_start: Optional[int] = None
    for idx, raw_sha in enumerate(raw_commit_shas):
        if raw_sha.strip().lower() == last_batch_sha:
            tail_start = idx + 1
    if tail_start is None or tail_start >= len(raw_commit_shas):
        return list(verified), list(unverified)

    tail_shas = [
        s for s in raw_commit_shas[tail_start:]
        if s and s.strip().lower() not in batch_set
    ]
    if not tail_shas:
        return list(verified), list(unverified)

    target_shas = frozenset(
        sha
        for rec in unverified
        if isinstance(rec.get("commit"), Mapping)
        and _LOWER_HEX40_RE.fullmatch(
            sha := str(rec["commit"].get("sha") or "").strip().lower()
        )
    )
    if not target_shas:
        return list(verified), list(unverified)

    candidate_tail_shas = _find_tail_attestation_candidates(
        repo_dir, tail_shas, target_shas,
    )
    if not candidate_tail_shas:
        return list(verified), list(unverified)

    tail_verified, _tail_unverified = run_audit_fn(candidate_tail_shas)
    if not tail_verified:
        return list(verified), list(unverified)

    try:
        from scripts.ci._release_train_integration_helpers import apply_retroactive_pr_attestations
    except ImportError:  # pragma: no cover
        from _release_train_integration_helpers import apply_retroactive_pr_attestations  # type: ignore[no-redef]
    from release_train_integration import _append_verified_via

    commit_order = {sha.strip().lower(): idx for idx, sha in enumerate(batch_shas)}
    return apply_retroactive_pr_attestations(
        verified,
        unverified,
        repo_dir=repo_dir,
        commit_order=commit_order,
        append_verified_via_fn=_append_verified_via,
        extra_attestors=tail_verified,
    )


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
    verified, unverified = _apply_tail_retroactive_attestation_lookahead(
        tmpdir, commit_shas, raw_commit_shas, verified, unverified,
        run_audit_fn=run_audit_fn,
    )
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
        verified, unverified = _apply_tail_retroactive_attestation_lookahead(
            tmpdir, commit_shas, raw_commit_shas, verified, unverified,
            run_audit_fn=run_audit_fn,
        )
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
    cursor = initial_cursor
    added_any = False
    isolated_any = False
    while cursor < len(pending) and len(replayed) < effective_max:
        need = effective_max - len(replayed)
        next_end = min(len(pending), cursor + need)
        chunk = pending[cursor:next_end]
        if not chunk:
            break
        cursor = next_end
        more_verified, more_unverified = run_audit_fn(chunk)
        more_verified, more_unverified = _apply_tail_retroactive_attestation_lookahead(
            tmpdir, chunk, raw_commit_shas, more_verified, more_unverified,
            run_audit_fn=run_audit_fn,
        )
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
