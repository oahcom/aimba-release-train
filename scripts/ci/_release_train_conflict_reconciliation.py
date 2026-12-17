"""Conflict reconciliation helpers for Phase 0 release-train commit replay."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_train_common import is_hex40, is_positive_int
except ImportError:  # pragma: no cover
    from release_train_common import is_hex40, is_positive_int  # type: ignore[no-redef]


def emit_conflict_reconciliation_audit(event: str, **fields: Any) -> None:
    """Structured, append-only audit line for reconciliation decisions (stderr JSON)."""
    print(
        json.dumps({"event": event, **fields}, sort_keys=True, default=str),
        file=sys.stderr,
    )


def _parse_nul_paths(raw: Any) -> set[str]:
    return {token for token in str(raw or "").split("\0") if token}


def _item_commit_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip() if isinstance(commit, Mapping) else ""


def _changed_files_for_commit(sha: str, run_git: Callable[[Sequence[str]], Any]) -> set[str]:
    proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", sha])
    if getattr(proc, "returncode", 1) != 0:
        return set()
    return {ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()}


def _collect_later_changed_files(
    later_items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
) -> set[str]:
    later_changed: set[str] = set()
    for later in later_items:
        later_sha = _item_commit_sha(later)
        if later_sha:
            later_changed.update(_changed_files_for_commit(later_sha, run_git))
    return later_changed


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
) -> Optional[str]:
    """Return ``"ours"`` only for a conflict covered by a verified supersedes claim.

    Every other conflict returns ``None`` so the caller ejects the commit. The blind whole-file
    ``"theirs"`` overwrite (``git checkout <later-sha> -- <path>`` on a non-ancestor commit) and the
    file-level ``later_changed`` heuristic are gone: neither proves that the dropped hunks survive
    somewhere else, and both silently overwrote main-side content while recording the commit as
    replayed. A verified supersedes claim is the only evidence that dropping the hunks is intended.

    ``supersedes_credit_out`` receives ``{dropped_sha: superseding_sha}`` so the caller can verify
    afterwards that the superseding commit was actually replayed.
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
    if unmerged_files & set(mt_files):
        return None
    known_shas = [
        s for s in (sha, convergence_ref or "", *(_item_commit_sha(later) or "" for later in later_items)) if s
    ]
    matching_later = next((
        later for later in later_items
        if matches_commit_sha_fn(
            sha,
            extract_superseded_refs_fn(later, run_git=run_git),
            run_git=run_git,
            known_shas=known_shas,
        )
    ), None)
    if matching_later is None:
        return None
    supersedes_sha = _item_commit_sha(matching_later)
    if not supersedes_sha:
        return None
    if supersedes_credit_out is not None:
        supersedes_credit_out[sha] = supersedes_sha
    return "ours"


def apply_conflict_reconciliation(
    sha: str,
    unmerged_files: set[str],
    strategy: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    later_items: Sequence[Mapping[str, Any]] = (),
    convergence_ref: Optional[str] = None,
    strip_staged_paths: Optional[set[str]] = None,
    ours_staged_candidates_out: Optional[set[str]] = None,
    supersedes_sha: str = "",
) -> Optional[str]:
    """Apply an ``"ours"`` reconciliation: keep HEAD content, drop this commit's conflicting hunks.

    Every automatic drop is audited. Any unreadable index read fails closed instead of silently
    replaying a partially reported commit.
    """
    # "theirs" no longer exists: the incoming commit is never a trusted source for a whole file.
    if strategy != "ours" or not unmerged_files:
        return None
    if not _restore_paths_from_ref("HEAD", sorted(unmerged_files), run_git):
        return None
    rem = run_git(["diff", "--name-only", "--diff-filter=U"])
    if getattr(rem, "returncode", 1) != 0 or str(getattr(rem, "stdout", "") or "").strip():
        return None
    if strip_staged_paths:
        # Only paths the cherry-pick actually staged get reverted here.
        staged_proc = run_git(["-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z"])
        if getattr(staged_proc, "returncode", 1) != 0:
            # Fail-Closed: an unreadable staged set must not silently strip and under-report.
            return None
        truly_stripped = _parse_nul_paths(getattr(staged_proc, "stdout", "")) & set(strip_staged_paths)
        if truly_stripped:
            if not _restore_paths_from_ref("HEAD", sorted(truly_stripped), run_git):
                return None
            emit_conflict_reconciliation_audit(
                "conflict_reconciliation_strip",
                commit_sha=sha,
                strategy=strategy,
                stripped_paths=sorted(truly_stripped),
                trigger="release_merge_back_strip",
            )
    drop_fields: Dict[str, Any] = {
        "commit_sha": sha,
        "strategy": "ours",
        "dropped_paths": sorted(unmerged_files),
        "supersedes_commit": supersedes_sha or None,
        "trigger": "verified_supersedes",
    }
    cached = run_git(["diff", "--cached", "--quiet"])
    if getattr(cached, "returncode", 1) == 0:
        skip = run_git(["cherry-pick", "--skip"])
        if getattr(skip, "returncode", 1) != 0:
            return None
        emit_conflict_reconciliation_audit(
            "replay_skipped_empty",
            reason="reconciliation_empty",
            **drop_fields,
        )
        return "skipped_empty"
    if getattr(cached, "returncode", 1) != 1:
        return None
    if ours_staged_candidates_out is not None and convergence_ref and later_items:
        staged_proc = run_git(["-c", "core.quotepath=false", "diff", "--cached", "--name-only", "-z"])
        if getattr(staged_proc, "returncode", 1) != 0:
            # Fail-Closed: an unreadable staged set must not be replayed with an unreported candidate
            # set, or a later merge-back strip would silently drop reviewed hunks.
            return None
        staged_files = _parse_nul_paths(getattr(staged_proc, "stdout", ""))
        if staged_files:
            later_changed = _collect_later_changed_files(later_items, run_git)
            ours_staged_candidates_out.update(staged_files & later_changed)
    commit_proc = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        "commit", "--no-edit",
    ])
    if getattr(commit_proc, "returncode", 1) != 0:
        return None
    emit_conflict_reconciliation_audit("conflict_reconciliation_drop", **drop_fields)
    return "replayed"


def eject_unbacked_supersedes_replays(
    replayed: list[Dict[str, Any]],
    ejected: list[Dict[str, Any]],
    supersedes_credit: Mapping[str, str],
    landed_shas: Collection[str],
    *,
    items_by_sha: Optional[Mapping[str, Mapping[str, Any]]] = None,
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
    if not supersedes_credit:
        return set()
    credit = {
        str(sha).strip().lower(): str(superseder).strip().lower()
        for sha, superseder in supersedes_credit.items()
    }
    landed = {str(sha).strip().lower() for sha in landed_shas}
    replayed_shas = {_item_commit_sha(item).lower() for item in replayed}
    ejected_shas = {str(entry.get("commit") or "").strip().lower() for entry in ejected}
    unbacked = {sha: superseder for sha, superseder in credit.items() if superseder not in landed}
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
        err: Dict[str, Any] = {
            "number": item.get("pr_number"),
            "commit": _item_commit_sha(item),
            "reason": "supersedes_commit_not_replayed",
            "transient": True,
        }
        attested_by_pr = item.get("attested_by_pr")
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
        ejected.append(err)
        emit_conflict_reconciliation_audit(
            "conflict_reconciliation_supersedes_unbacked",
            commit_sha=_item_commit_sha(item),
            supersedes_commit=unbacked[sha],
            reason="superseding_commit_not_replayed",
        )
    replayed[:] = kept
    norm_items_by_sha: Dict[str, Mapping[str, Any]] = (
        {str(k).strip().lower(): v for k, v in items_by_sha.items() if str(k).strip()}
        if items_by_sha
        else {}
    )
    for sha, superseder in unbacked.items():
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
            "reason": "supersedes_commit_not_replayed",
            "transient": True,
        }
        attested_by_pr = orig_item.get("attested_by_pr") if orig_item is not None else None
        if is_positive_int(attested_by_pr):
            err["attested_by_pr"] = attested_by_pr
        ejected.append(err)
        emit_conflict_reconciliation_audit(
            "conflict_reconciliation_supersedes_unbacked",
            commit_sha=orig_sha or sha,
            supersedes_commit=superseder,
            reason="superseding_commit_not_replayed",
        )
    return removed


def clear_replay_transient_state(
    ours_staged_candidates: Optional[Dict[str, set[str]]],
    landed_shas: Optional[set[str]],
    supersedes_credit: Optional[Dict[str, str]],
) -> None:
    """Clear per-pass replay caches after resetting the staging branch."""
    if ours_staged_candidates is not None:
        ours_staged_candidates.clear()
    if landed_shas is not None:
        landed_shas.clear()
    if supersedes_credit is not None:
        supersedes_credit.clear()


def partition_convergence_conflicts(
    replayed: Sequence[Dict[str, Any]],
    conflict_set: set[str],
    run_git: Callable[[Sequence[str]], Any],
    ours_staged_candidates: Optional[Dict[str, set[str]]],
    verified: Sequence[Mapping[str, Any]],
    ejected: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, set[str]], set[str], List[Dict[str, Any]]]:
    """Partition replayed commits against incremental conflict paths and compute Pass-2 retries."""
    conflicting_items: List[Dict[str, Any]] = []
    keep_items: List[Dict[str, Any]] = []
    strip_paths_by_sha: Dict[str, set[str]] = {}
    for item in replayed:
        sha = _item_commit_sha(item)
        item_conflicts = _changed_files_for_commit(sha, run_git) & conflict_set if conflict_set else set()
        if not conflict_set:
            conflicting_items.append(item)
        elif item_conflicts:
            cand = ours_staged_candidates.get(sha) if ours_staged_candidates else None
            if cand and item_conflicts <= cand:
                strip_paths_by_sha[sha] = set(item_conflicts)
                keep_items.append(item)
            else:
                conflicting_items.append(item)
        else:
            keep_items.append(item)
    if not conflicting_items and not strip_paths_by_sha:
        conflicting_items, keep_items = list(replayed), []
    ejected_entries: List[Dict[str, Any]] = list(ejected)
    blocked_shas: set[str] = set()
    if strip_paths_by_sha:
        replayed_shas = {_item_commit_sha(item) for item in replayed}
        blocked_shas = {
            _item_commit_sha(item) for item in verified
            if _item_commit_sha(item) and _item_commit_sha(item) not in replayed_shas
        } & {
            str(entry.get("commit") or "").strip()
            for entry in ejected
            if entry.get("reason") == "cherry_pick_blocked_by_missing_ancestor"
        }
        if any(_item_commit_sha(item) in blocked_shas for item in verified):
            ejected_entries = [
                entry for entry in ejected_entries
                if not (
                    entry.get("reason") == "cherry_pick_blocked_by_missing_ancestor"
                    and str(entry.get("commit") or "").strip() in blocked_shas
                )
            ]
    return conflicting_items, keep_items, strip_paths_by_sha, blocked_shas, ejected_entries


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
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return False
    if review_evidence.get("verified_via") == "retroactive_attestation":
        return False
    return _evidence_matches_item(item, item_sha)


def _extract_superseded_commit_refs(
    item: Mapping[str, Any],
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> Tuple[str, ...]:
    """Return superseded commit refs from un-forgeable review_evidence/digest-bound PR body."""
    if item.get("attested_by_pr") is not None:
        return ()
    review_evidence = item.get("review_evidence")
    item_sha = (str(item["commit"].get("sha") or "").strip() if isinstance(item.get("commit"), Mapping) else "") or ""
    if isinstance(review_evidence, Mapping):
        if review_evidence.get("verified_via") == "retroactive_attestation":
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
