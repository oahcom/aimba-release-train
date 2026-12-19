"""Conflict reconciliation helpers for Phase 0 release-train commit replay."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci._release_train_attestation_helpers import _is_retroactively_promoted
    from scripts.ci.release_train_common import is_hex40, is_positive_int
except ImportError:  # pragma: no cover
    from _release_train_attestation_helpers import _is_retroactively_promoted  # type: ignore[no-redef]
    from release_train_common import is_hex40, is_positive_int  # type: ignore[no-redef]


def emit_conflict_reconciliation_audit(event: str, **fields: Any) -> None:
    """Structured, append-only audit line for reconciliation decisions (stderr JSON)."""
    print(
        json.dumps({"event": event, **fields}, sort_keys=True, default=str),
        file=sys.stderr,
    )


def _item_commit_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _changed_files_for_commit(sha: str, run_git: Callable[[Sequence[str]], Any]) -> set[str]:
    proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", sha])
    if getattr(proc, "returncode", 1) != 0:
        return set()
    return {ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()}


def _path_exists_in_ref(ref: str, rel_path: str, run_git: Callable[[Sequence[str]], Any]) -> bool:
    proc = run_git(["cat-file", "-e", f"{ref}:{rel_path}"])
    return getattr(proc, "returncode", 1) == 0


def _restore_paths_from_ref(
    source_ref: str,
    paths: Sequence[str],
    run_git: Callable[[Sequence[str]], Any],
) -> bool:
    for rel_path in sorted(paths):
        if _path_exists_in_ref(source_ref, rel_path, run_git):
            step = run_git(["checkout", source_ref, "--", rel_path])
        else:
            step = run_git(["rm", "-f", "--", rel_path])
        if getattr(step, "returncode", 1) != 0:
            return False
    return True



def is_verified_for_sync_reconcile(item: Optional[Mapping[str, Any]]) -> bool:
    """Fail-Closed check: only verified/PR-attributed commits may use sync-merge reconciliation."""
    if not isinstance(item, Mapping) or item.get("unverified"):
        return False
    has_pr = is_positive_int(item.get("pr_number")) or is_positive_int(item.get("attested_by_pr"))
    if not has_pr:
        return False
    review_evidence = item.get("review_evidence")
    if isinstance(review_evidence, Mapping) and review_evidence.get("valid") is False:
        return False
    return True


def _is_git_ancestor(ancestor_ref: str, descendant_ref: str, run_git: Callable[[Sequence[str]], Any]) -> bool:
    proc = run_git(["merge-base", "--is-ancestor", ancestor_ref, descendant_ref])
    return getattr(proc, "returncode", 1) == 0


def _select_sync_merge_reconciliation(
    sha: str,
    unmerged_files: set[str],
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    *,
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    cut_still_conflicts: bool,
    item: Optional[Mapping[str, Any]],
    base_head: Optional[str],
    batch_allowed_shas: Optional[Collection[str]],
    sync_reconcile_out: Optional[Dict[str, Any]],
) -> Optional[str]:
    """Fail-Closed sync-merge conflict reconciliation when convergence_ref already merged base_head.

    Allows resolving a cherry-pick conflict from ``convergence_ref`` (never reaching past a
    partial-batch cut) only when:
    1. ``item`` itself is verified/PR-attributed and in ``batch_allowed_shas``;
    2. ``convergence_ref`` is a true descendant of both ``base_head`` (main) and ``sha``;
    3. ``merge-tree(convergence_ref, HEAD)`` has zero conflicts (and none on ``unmerged_files``);
    4. For every path in ``unmerged_files``, every non-merge commit in
       ``--full-history base_head..convergence_ref -- <path>`` belongs to ``batch_allowed_shas``
       (preventing unverified or out-of-batch changes from leaking).
    Any other in-batch commits touching ``unmerged_files`` are recorded in
    ``sync_reconcile_out["required_later_shas"]`` so the caller enforces they also land.
    """
    if cut_still_conflicts or not convergence_ref:
        return None
    norm_sha = str(sha or "").strip().lower()
    norm_base = str(base_head or "").strip().lower()
    if not (is_hex40(norm_sha) and is_hex40(norm_base) and unmerged_files):
        return None
    if not is_verified_for_sync_reconcile(item):
        return None
    if not batch_allowed_shas:
        return None
    allowed = {str(s).strip().lower() for s in batch_allowed_shas if is_hex40(str(s).strip().lower())}
    if norm_sha not in allowed:
        return None
    if not _is_git_ancestor(norm_base, convergence_ref, run_git):
        return None
    if not _is_git_ancestor(norm_sha, convergence_ref, run_git):
        return None
    mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
    if mt_conflict is not False or (unmerged_files & set(mt_files)):
        return None
    required_deps: set[str] = set()
    for rel_path in sorted(unmerged_files):
        rev = run_git(["rev-list", "--full-history", "--no-merges", f"{norm_base}..{convergence_ref}", "--", rel_path])
        if getattr(rev, "returncode", 1) != 0:
            return None
        touching = [ln.strip().lower() for ln in str(getattr(rev, "stdout", "") or "").splitlines() if ln.strip()]
        if not touching or any(not is_hex40(c) or c not in allowed for c in touching):
            return None
        for c in touching:
            if c != norm_sha:
                required_deps.add(c)
    if sync_reconcile_out is not None:
        sync_reconcile_out["sync_ref"] = convergence_ref
        sync_reconcile_out["required_later_shas"] = required_deps
    return "sync_ref"


def select_conflict_reconciliation_strategy(
    sha: str,
    unmerged_files: set[str],
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    *,
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    extract_superseded_refs_fn: Callable[..., Tuple[str, ...]],
    matches_commit_sha_fn: Callable[..., bool],
    supersedes_credit_out: Optional[Dict[str, str]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    item: Optional[Mapping[str, Any]] = None,
    base_head: Optional[str] = None,
    batch_allowed_shas: Optional[Collection[str]] = None,
    sync_reconcile_out: Optional[Dict[str, Any]] = None,
) -> Optional[str]:
    """Return ``"ours"`` only for a conflict covered by a verified supersedes claim.

    Every other conflict returns ``None`` so the caller ejects the commit. The blind whole-file
    ``"theirs"`` overwrite (``git checkout <later-sha> -- <path>`` on a non-ancestor commit) and the
    file-level ``later_changed`` heuristic are gone: neither proves that the dropped hunks survive
    somewhere else, and both silently overwrote main-side content while recording the commit as
    replayed. A verified supersedes claim is the only evidence that dropping the hunks is intended.

    ``supersedes_credit_out`` receives ``{dropped_sha: superseding_sha}`` so the caller can verify
    afterwards that the superseding commit was actually replayed.

    When no in-batch commit in ``later_items`` supersedes ``sha`` and ``external_later_items_fn``
    is provided, strictly-later verified commits from the full pending queue are searched; any
    matched external superseder is appended to ``pulled_superseder_out`` for atomic replay.
    """
    if not unmerged_files:
        return None
    # Every "ours" decision must pass the merge-tree gate; without a convergence ref the gate cannot
    # run, so fail closed before any supersedes text can short-circuit it.
    if not convergence_ref:
        return None
    mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
    if mt_conflict is None:
        return None
    cut_still_conflicts = bool(unmerged_files & set(mt_files))
    full_ref = getattr(external_later_items_fn, "full_convergence_ref", None)
    if cut_still_conflicts:
        if external_later_items_fn is None or not full_ref or full_ref == convergence_ref:
            return None
        full_mt_conflict, full_mt_files = merge_tree_conflicts_fn(full_ref, "HEAD", run_git)
        if full_mt_conflict is None or (unmerged_files & set(full_mt_files)):
            return None
    norm_sha = str(sha or "").strip().lower()
    known_shas = [
        s for s in (sha, convergence_ref or "", *(_item_commit_sha(later) or "" for later in later_items)) if s
    ]
    matching_later = None
    if not cut_still_conflicts:
        matching_later = next((
            later for later in later_items
            if matches_commit_sha_fn(
                sha,
                extract_superseded_refs_fn(later, run_git=run_git),
                run_git=run_git,
                known_shas=known_shas,
            )
        ), None)
    matched_external = False
    if matching_later is None and external_later_items_fn is not None:
        external_candidates = [
            cand for cand in (external_later_items_fn(sha) or ())
            if isinstance(cand, Mapping)
            and (csha := _item_commit_sha(cand).lower())
            and is_hex40(csha)
            and csha != norm_sha
        ]
        if external_candidates:
            ext_known_shas = [
                *known_shas,
                *(_item_commit_sha(cand) for cand in external_candidates if _item_commit_sha(cand)),
            ]
            matching_later = next((
                cand for cand in external_candidates
                if matches_commit_sha_fn(
                    sha,
                    extract_superseded_refs_fn(cand, run_git=run_git),
                    run_git=run_git,
                    known_shas=ext_known_shas,
                )
            ), None)
            if matching_later is not None:
                matched_external = True
    if matching_later is None:
        return _select_sync_merge_reconciliation(
            sha,
            unmerged_files,
            later_items,
            convergence_ref,
            run_git,
            merge_tree_conflicts_fn=merge_tree_conflicts_fn,
            cut_still_conflicts=cut_still_conflicts,
            item=item,
            base_head=base_head,
            batch_allowed_shas=batch_allowed_shas,
            sync_reconcile_out=sync_reconcile_out,
        )
    supersedes_sha = _item_commit_sha(matching_later)
    if not supersedes_sha:
        return None
    if cut_still_conflicts:
        ext_mt_conflict, ext_mt_files = merge_tree_conflicts_fn(supersedes_sha, "HEAD", run_git)
        if ext_mt_conflict is None or (unmerged_files & set(ext_mt_files)):
            return None
    if supersedes_credit_out is not None:
        supersedes_credit_out[sha] = supersedes_sha
    if matched_external and pulled_superseder_out is not None:
        pulled_superseder_out.append(matching_later)
    return "ours"


def append_pulled_superseders_ordered(
    items_to_replay: List[Mapping[str, Any]],
    idx: int,
    raw_sha: str,
    pulled_superseders: Sequence[Mapping[str, Any]],
    queued_shas: set[str],
    order_map: Optional[Mapping[str, int]],
) -> None:
    """Enqueue pulled external superseders and preserve raw_commit_shas topological order."""
    pulled_added = False
    for sup_item in pulled_superseders:
        sup_sha = _item_commit_sha(sup_item)
        sup_sha_l = sup_sha.lower()
        if sup_sha_l and sup_sha_l not in queued_shas:
            items_to_replay.append(sup_item)
            queued_shas.add(sup_sha_l)
            pulled_added = True
            emit_conflict_reconciliation_audit(
                "conflict_reconciliation_supersedes_pulled_tail",
                commit_sha=raw_sha,
                supersedes_commit=sup_sha,
                supersedes_pr=sup_item.get("pr_number"),
            )
    if pulled_added and order_map:
        fallback_pos = len(order_map)
        items_to_replay[idx + 1 :] = sorted(
            items_to_replay[idx + 1 :],
            key=lambda it: order_map.get(_item_commit_sha(it).lower(), fallback_pos),
        )


def apply_conflict_reconciliation(
    sha: str,
    unmerged_files: set[str],
    strategy: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    supersedes_sha: str = "",
    sync_ref: str = "",
) -> Optional[str]:
    """Apply an ``"ours"`` or ``"sync_ref"`` reconciliation with full audit logging.

    Every automatic reconciliation is audited. Any unreadable index read fails closed instead of
    silently replaying a partially reported commit.
    """
    if not unmerged_files:
        return None
    if strategy == "ours":
        source_ref = "HEAD"
        audit_event = "conflict_reconciliation_drop"
        audit_fields: Dict[str, Any] = {
            "commit_sha": sha,
            "strategy": "ours",
            "dropped_paths": sorted(unmerged_files),
            "supersedes_commit": supersedes_sha or None,
            "trigger": "verified_supersedes",
        }
    elif strategy == "sync_ref" and sync_ref:
        source_ref = sync_ref
        audit_event = "conflict_reconciliation_sync_merge"
        audit_fields = {
            "commit_sha": sha,
            "strategy": "sync_ref",
            "reconciled_paths": sorted(unmerged_files),
            "sync_ref": sync_ref,
            "trigger": "sync_merge_reconciliation",
        }
    else:
        return None
    if not _restore_paths_from_ref(source_ref, sorted(unmerged_files), run_git):
        return None
    rem = run_git(["diff", "--name-only", "--diff-filter=U"])
    if getattr(rem, "returncode", 1) != 0 or str(getattr(rem, "stdout", "") or "").strip():
        return None
    cached = run_git(["diff", "--cached", "--quiet"])
    if getattr(cached, "returncode", 1) == 0:
        skip = run_git(["cherry-pick", "--skip"])
        if getattr(skip, "returncode", 1) != 0:
            return None
        emit_conflict_reconciliation_audit(
            "replay_skipped_empty",
            reason="reconciliation_empty",
            **audit_fields,
        )
        return "skipped_empty"
    if getattr(cached, "returncode", 1) != 1:
        return None
    commit_proc = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        "commit", "--no-edit",
    ])
    if getattr(commit_proc, "returncode", 1) != 0:
        return None
    emit_conflict_reconciliation_audit(audit_event, **audit_fields)
    return "replayed"


def eject_unbacked_supersedes_replays(
    replayed: list[Dict[str, Any]],
    ejected: list[Dict[str, Any]],
    supersedes_credit: Mapping[str, str],
    landed_shas: Collection[str],
    *,
    items_by_sha: Optional[Mapping[str, Mapping[str, Any]]] = None,
    sync_reconcile_deps: Optional[Mapping[str, Collection[str]]] = None,
) -> set[str]:
    """Fail-Closed: a supersedes drop only stands when its superseding commit actually landed.

    ``supersedes_credit`` maps a dropped commit to the later commit whose verified supersedes claim
    justified dropping its conflicting hunks. A later commit that was ejected (or never replayed)
    cannot back that drop, so the dropped commit is removed from ``replayed`` and ejected as
    transient instead of being recorded as replayed with its hunks gone.

    Returns the victim SHAs (replayed or ``skipped_empty``) whose hunks were dropped without a
    landed superseder, so the caller can rebuild staging from ``base_head`` and keep issue-bundle
    membership atomic.
    """
    if not supersedes_credit and not sync_reconcile_deps:
        return set()
    credit = {
        str(sha).strip().lower(): str(superseder).strip().lower()
        for sha, superseder in supersedes_credit.items()
    }
    landed = {str(sha).strip().lower() for sha in landed_shas}
    replayed_shas = {_item_commit_sha(item).lower() for item in replayed}
    ejected_shas = {str(entry.get("commit") or "").strip().lower() for entry in ejected}
    unbacked: Dict[str, Tuple[str, str]] = {
        sha: (superseder, "supersedes_commit_not_replayed")
        for sha, superseder in credit.items()
        if superseder not in landed
    }
    if sync_reconcile_deps:
        for sha, deps in sync_reconcile_deps.items():
            norm_s = str(sha).strip().lower()
            missing = sorted(
                str(d).strip().lower() for d in deps
                if str(d).strip() and str(d).strip().lower() not in landed
            )
            if missing and norm_s not in unbacked:
                unbacked[norm_s] = (missing[0], "sync_reconcile_dep_not_replayed")
    if not unbacked:
        return set()
    kept: list[Dict[str, Any]] = []
    removed: set[str] = set()
    for item in replayed:
        sha = _item_commit_sha(item).lower()
        if sha not in unbacked:
            kept.append(item)
            continue
        removed.add(sha)
        missing_dep, eject_reason = unbacked[sha]
        err: Dict[str, Any] = {
            "number": item.get("pr_number"),
            "commit": _item_commit_sha(item),
            "reason": eject_reason,
            "transient": True,
        }
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
        ejected.append(err)
        emit_conflict_reconciliation_audit(
            "conflict_reconciliation_supersedes_unbacked",
            commit_sha=_item_commit_sha(item),
            supersedes_commit=missing_dep,
            reason=eject_reason,
        )
    replayed[:] = kept
    norm_items_by_sha: Dict[str, Mapping[str, Any]] = (
        {str(k).strip().lower(): v for k, v in items_by_sha.items() if str(k).strip()}
        if items_by_sha
        else {}
    )
    for sha, (missing_dep, eject_reason) in unbacked.items():
        if sha in replayed_shas or sha in ejected_shas:
            continue
        # The dropped commit ended as skipped_empty, so it never entered the replayed ledger, yet
        # its hunks are gone. Record the transient ejection and report it as removed so the caller
        # still resets staging and rolls back its issue bundle.
        removed.add(sha)
        orig_item = norm_items_by_sha.get(sha)
        orig_sha = _item_commit_sha(orig_item) if orig_item is not None else ""
        err: Dict[str, Any] = {
            "number": orig_item.get("pr_number") if orig_item is not None else None,
            "commit": orig_sha or sha,
            "reason": eject_reason,
            "transient": True,
        }
        attested_by_pr = orig_item.get("attested_by_pr") if orig_item is not None else None
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
        ejected.append(err)
        emit_conflict_reconciliation_audit(
            "conflict_reconciliation_supersedes_unbacked",
            commit_sha=orig_sha or sha,
            supersedes_commit=missing_dep,
            reason=eject_reason,
        )
    return removed


def clear_replay_transient_state(
    landed_shas: Optional[set[str]],
    supersedes_credit: Optional[Dict[str, str]],
    sync_reconcile_deps: Optional[Dict[str, set[str]]] = None,
) -> None:
    """Clear per-pass replay caches after resetting the staging branch."""
    if landed_shas is not None:
        landed_shas.clear()
    if supersedes_credit is not None:
        supersedes_credit.clear()
    if sync_reconcile_deps is not None:
        sync_reconcile_deps.clear()


def partition_convergence_conflicts(
    replayed: Sequence[Dict[str, Any]],
    conflict_set: set[str],
    run_git: Callable[[Sequence[str]], Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Partition replayed commits against incremental conflict paths (Fail-Closed)."""
    conflicting_items: List[Dict[str, Any]] = []
    keep_items: List[Dict[str, Any]] = []
    for item in replayed:
        sha = _item_commit_sha(item)
        item_conflicts = _changed_files_for_commit(sha, run_git) & conflict_set if conflict_set else set()
        if not conflict_set or item_conflicts:
            conflicting_items.append(item)
        else:
            keep_items.append(item)
    if not conflicting_items:
        conflicting_items, keep_items = list(replayed), []
    return conflicting_items, keep_items


_SUPERSEDES_COMMIT_MARKER_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->",
    re.IGNORECASE,
)
_AIMBA_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^Aimba-Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)
_UNPREFIXED_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)
_HEX_PREFIX_RE = re.compile(r"[0-9a-f]{7,40}")


def _evidence_matches_item(
    item: Mapping[str, Any],
    item_sha: str,
    *,
    require_pr_meta: bool = False,
) -> bool:
    """Verify that review_evidence binds to pr_meta.headRefOid and pr_meta binds to item_sha."""
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return False
    verified_head = str(review_evidence.get("verified_head_sha") or "").strip().lower()
    norm_item_sha = str(item_sha or "").strip().lower()
    if not (is_hex40(verified_head) and is_hex40(norm_item_sha)):
        return False
    verified_for_head = str(review_evidence.get("verified_for_head_ref_oid") or "").strip().lower()
    pr_meta = item.get("pr_meta")
    if not isinstance(pr_meta, Mapping):
        if require_pr_meta:
            return False
        return verified_head == norm_item_sha
    head_ref_oid = str(pr_meta.get("headRefOid") or "").strip().lower()
    if not is_hex40(head_ref_oid):
        return False
    head_matches = (verified_head == head_ref_oid) or (
        is_hex40(verified_for_head) and verified_for_head == head_ref_oid
    )
    if not head_matches:
        return False
    merge_commit = pr_meta.get("mergeCommit")
    if isinstance(merge_commit, Mapping) and merge_commit.get("oid") is not None:
        merge_oid = str(merge_commit.get("oid") or "").strip().lower()
        return is_hex40(merge_oid) and merge_oid == norm_item_sha
    return head_ref_oid == norm_item_sha


def _extract_verified_pr_body(item: Mapping[str, Any], item_sha: str) -> str:
    """Return PR body only when bound to an independent review_evidence digest and head SHA."""
    pr_meta = item.get("pr_meta")
    if not isinstance(pr_meta, Mapping):
        return ""
    body = str(pr_meta.get("body") or "")
    if not body:
        return ""
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return ""
    verified_digest = str(review_evidence.get("verified_pr_body_sha256") or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", verified_digest):
        return ""
    actual_digest = hashlib.sha256(body.encode("utf-8")).hexdigest().lower()
    if actual_digest != verified_digest:
        return ""
    if not _evidence_matches_item(item, item_sha, require_pr_meta=True):
        return ""
    return body


def _has_verifiable_non_retroactive_evidence(item: Mapping[str, Any], item_sha: str) -> bool:
    if item.get("attested_by_pr") is not None or _is_retroactively_promoted(item):
        return False
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return False
    if review_evidence.get("verified_via") in ("retroactive_attestation", "retroactive_pr_attestation"):
        return False
    return _evidence_matches_item(item, item_sha)


def _extract_superseded_commit_refs(
    item: Mapping[str, Any],
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> Tuple[str, ...]:
    """Return superseded commit refs from un-forgeable review_evidence/digest-bound PR body."""
    if item.get("attested_by_pr") is not None or _is_retroactively_promoted(item):
        return ()
    review_evidence = item.get("review_evidence")
    item_sha = (str(item["commit"].get("sha") or "").strip() if isinstance(item.get("commit"), Mapping) else "") or ""
    if isinstance(review_evidence, Mapping):
        if review_evidence.get("verified_via") in ("retroactive_attestation", "retroactive_pr_attestation"):
            return ()
        if not _evidence_matches_item(item, item_sha):
            return ()
    refs: List[str] = []
    raw_list = review_evidence.get("supersedes_commits") if isinstance(review_evidence, Mapping) else None
    if isinstance(raw_list, Sequence) and not isinstance(raw_list, (str, bytes, bytearray)):
        for entry in raw_list:
            token = str(entry or "").strip().lower()
            if _HEX_PREFIX_RE.fullmatch(token):
                refs.append(token)
    verified_body = _extract_verified_pr_body(item, item_sha)
    if verified_body:
        body_patterns: List[Any] = [_SUPERSEDES_COMMIT_MARKER_RE, _AIMBA_SUPERSEDES_COMMIT_TRAILER_RE]
        if _has_verifiable_non_retroactive_evidence(item, item_sha):
            body_patterns.append(_UNPREFIXED_SUPERSEDES_COMMIT_TRAILER_RE)
        for pattern in body_patterns:
            for match in pattern.findall(verified_body):
                for token in _HEX_PREFIX_RE.findall(match.lower()):
                    refs.append(token)
    return tuple(dict.fromkeys(refs))


def _matches_commit_sha(
    target_sha: str,
    refs: Sequence[str],
    *,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    known_shas: Sequence[str] = (),
) -> bool:
    norm = target_sha.strip().lower()
    if not is_hex40(norm):
        return False
    norm_known = [s.strip().lower() for s in known_shas if is_hex40(s.strip().lower())]
    for ref in refs:
        if not _HEX_PREFIX_RE.fullmatch(ref):
            continue
        if len(ref) == 40:
            if norm == ref:
                return True
            continue
        if not norm.startswith(ref):
            continue
        if norm_known and sum(1 for ks in norm_known if ks.startswith(ref)) > 1:
            continue
        if run_git is not None:
            rv = run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
            resolved = str(getattr(rv, "stdout", "") or "").strip().lower()
            if getattr(rv, "returncode", 1) != 0 or resolved != norm:
                continue
        return True
    return False
