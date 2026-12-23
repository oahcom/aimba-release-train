"""Conflict reconciliation helpers for Phase 0 release-train commit replay."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci._release_train_attestation_helpers import _is_retroactively_promoted
    from scripts.ci._release_train_combine_commit import is_item_supersedes_disallowed
    from scripts.ci._release_train_issue_bundle import find_same_issue_bundle_reconciler
    from scripts.ci.release_train_common import is_hex40, is_positive_int
except ImportError:  # pragma: no cover
    from _release_train_attestation_helpers import _is_retroactively_promoted  # type: ignore[no-redef]
    from _release_train_combine_commit import is_item_supersedes_disallowed  # type: ignore[no-redef]
    from _release_train_issue_bundle import find_same_issue_bundle_reconciler  # type: ignore[no-redef]
    from release_train_common import is_hex40, is_positive_int  # type: ignore[no-redef]


def emit_conflict_reconciliation_audit(event: str, **fields: Any) -> None:
    """Structured, append-only audit line for reconciliation decisions (stderr JSON)."""
    print(
        json.dumps({"event": event, **fields}, sort_keys=True, default=str),
        file=sys.stderr,
    )

def _record_supersedes_credit(credit: Optional[Dict[str, Any]], victim_sha: str, superseder_sha: str) -> None:
    """Record superseder_sha under victim_sha without overwriting earlier credited superseders."""
    if credit is None or not victim_sha or not superseder_sha:
        return
    existing = credit.get(victim_sha)
    if existing is None:
        credit[victim_sha] = {superseder_sha}
    elif isinstance(existing, set):
        existing.add(superseder_sha)
    elif isinstance(existing, (list, tuple, frozenset)):
        credit[victim_sha] = set(existing) | {superseder_sha}
    else:
        credit[victim_sha] = {str(existing), superseder_sha}



def _snapshot_credit(credit: Optional[Mapping[str, Any]], sha: str) -> Any:
    raw = credit.get(sha) if credit is not None else None
    if isinstance(raw, set):
        return set(raw)
    if isinstance(raw, list):
        return list(raw)
    return raw


def _pick_superseder_sha(credit: Optional[Mapping[str, Any]], sha: str, prev_credit: Any) -> str:
    cur = _raw_credit_tokens_for(credit or {}, sha)
    prev_iter = prev_credit if isinstance(prev_credit, (set, list, tuple, frozenset)) else ([prev_credit] if prev_credit else [])
    prev = {str(x).strip() for x in prev_iter}
    return next(iter(sorted((cur - prev) or cur)), "")


def _normalize_credit_map(supersedes_credit: Mapping[str, Any]) -> Dict[str, set[str]]:
    out: Dict[str, set[str]] = {}
    for _sha, _sup in supersedes_credit.items():
        _nsha = str(_sha).strip().lower()
        if not _nsha:
            continue
        _vals = _sup if isinstance(_sup, (set, list, tuple, frozenset)) else [_sup]
        out.setdefault(_nsha, set()).update(str(v).strip().lower() for v in _vals if str(v or "").strip())
    return out

_MAIN_LANDED_CREDIT_PREFIX = "main:"


def _is_main_landed_credit_token(token: str) -> bool:
    low = str(token or "").strip().lower()
    return low.startswith(_MAIN_LANDED_CREDIT_PREFIX) and is_hex40(low[len(_MAIN_LANDED_CREDIT_PREFIX):])


def _strip_main_landed_prefix(token: str) -> Tuple[str, bool]:
    raw = str(token or "").strip()
    if _is_main_landed_credit_token(raw):
        return raw[len(_MAIN_LANDED_CREDIT_PREFIX):].lower(), True
    return raw, False


def _raw_credit_tokens_for(credit: Mapping[str, Any], victim_sha: str) -> set[str]:
    raw = credit.get(victim_sha)
    if not raw:
        return set()
    if isinstance(raw, (set, list, tuple, frozenset)):
        return {str(s).strip() for s in raw if str(s or "").strip()}
    s = str(raw).strip()
    return {s} if s else set()


def _credit_shas_for(credit: Mapping[str, Any], victim_sha: str) -> set[str]:
    return {tok for tok in _raw_credit_tokens_for(credit, victim_sha) if not _is_main_landed_credit_token(tok)}


def _missing_pending_superseders(sups: set[str], landed: set[str]) -> set[str]:
    return {s for s in sups if not _is_main_landed_credit_token(s)} - landed


def _is_ancestor_of_ref(commit_sha: str, target_ref: str, run_git: Callable[[Sequence[str]], Any]) -> bool:
    norm = str(commit_sha or "").strip().lower()
    ref = str(target_ref or "").strip()
    if not is_hex40(norm) or not ref:
        return False
    anc = run_git(["merge-base", "--is-ancestor", norm, ref])
    return getattr(anc, "returncode", 1) == 0


def _is_commit_already_landed_on_head(
    commit_sha: str,
    head_ref: str,
    run_git: Callable[[Sequence[str]], Any],
) -> bool:
    """Fail-Closed git proof that commit_sha is already landed on head_ref (ancestor, cherry-pick, or tree-equivalent)."""
    norm = str(commit_sha or "").strip().lower()
    ref = str(head_ref or "").strip()
    if not is_hex40(norm) or not ref:
        return False
    if _is_ancestor_of_ref(norm, ref, run_git):
        return True
    cp = run_git([
        "log", "--first-parent", "-n", "1", "--format=%H", "--extended-regexp",
        f"--grep=^\\(cherry picked from commit {norm}\\)$", ref,
    ])
    if getattr(cp, "returncode", 1) == 0 and is_hex40(str(getattr(cp, "stdout", "") or "").strip().lower()):
        return True
    if not _changed_files_for_commit(norm, run_git):
        return False
    mt = run_git([
        "merge-tree", "--write-tree", "--name-only", "--no-messages",
        f"--merge-base={norm}^1", ref, norm,
    ])
    if getattr(mt, "returncode", 1) != 0:
        return False
    mt_lines = [ln.strip().lower() for ln in str(getattr(mt, "stdout", "") or "").splitlines() if ln.strip()]
    if not mt_lines or not is_hex40(mt_lines[0]):
        return False
    ht = run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"])
    return getattr(ht, "returncode", 1) == 0 and mt_lines[0] == str(getattr(ht, "stdout", "") or "").strip().lower()


def _commit_supersedes_selection(
    sha: str,
    item: Mapping[str, Any],
    supersedes_sha: str,
    head_ref: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    matched_external: bool,
    supersedes_credit_out: Optional[Dict[str, Any]],
    pulled_superseder_out: Optional[List[Mapping[str, Any]]],
    landed_verified: Optional[bool] = None,
) -> Optional[str]:
    """Validate main-landed provenance, record supersedes credit, and enqueue pending external superseders."""
    landed_on_main = False
    if item.get("supersedes_already_landed_on_main"):
        verified = (
            landed_verified
            if landed_verified is not None
            else _is_commit_already_landed_on_head(supersedes_sha, head_ref, run_git)
        )
        if not verified:
            return None
        landed_on_main = True
    elif matched_external and _is_ancestor_of_ref(supersedes_sha, head_ref, run_git):
        landed_on_main = True
    credit_token = (
        f"{_MAIN_LANDED_CREDIT_PREFIX}{supersedes_sha.lower()}" if landed_on_main else supersedes_sha
    )
    _record_supersedes_credit(supersedes_credit_out, sha, credit_token)
    if matched_external and not landed_on_main and pulled_superseder_out is not None:
        pulled_superseder_out.append(item)
    return "ours"


def _collect_item_shas(items: Sequence[Any]) -> set[str]:
    out: set[str] = set()
    for it in items:
        if isinstance(it, Mapping):
            sha = _item_commit_sha(it).lower()
            if sha:
                out.add(sha)
    return out


def _collect_norm_shas(shas: Collection[str]) -> set[str]:
    return {n for s in shas if (n := str(s or "").strip().lower())}


def load_tail_supersedes_candidates(
    raw_commit_shas: Sequence[str],
    sha_order: Mapping[str, int],
    in_batch_shas: set[str],
    cap_deferred_items: Sequence[Dict[str, Any]],
    already_replayed_shas: Collection[str],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    *,
    tail_scan_state: Optional[Mapping[str, Any]] = None,
    isolated_unverified: Sequence[Any] = (),
    blocked_attestor_ledger: Sequence[Any] = (),
    structural_skip_shas: Sequence[str] = (),
) -> List[Dict[str, Any]]:
    """Audit and collect verified tail + already-replayed-on-main supersedes candidates."""
    norm_replayed = _collect_norm_shas(already_replayed_shas)
    excluded = (
        set(in_batch_shas)
        | _collect_item_shas(cap_deferred_items)
        | _collect_item_shas(isolated_unverified)
        | _collect_item_shas(blocked_attestor_ledger)
        | _collect_norm_shas(structural_skip_shas)
    )
    tail_verified: List[Dict[str, Any]] = []
    if tail_scan_state and tail_scan_state.get("scanned"):
        tail_verified = list(tail_scan_state.get("extra_verified") or ())
        scanned_shas = _collect_item_shas(tail_verified)
        audit_shas = [
            s for s in raw_commit_shas
            if (n := str(s or "").strip().lower()) in norm_replayed
            and n not in excluded
            and n not in scanned_shas
        ]
    else:
        audit_shas = [s for s in raw_commit_shas if str(s or "").strip().lower() not in excluded]
    if audit_shas:
        audited_verified, _ = run_audit_fn(audit_shas)
        tail_verified.extend(audited_verified)
    merged: Dict[str, Dict[str, Any]] = {}
    for item in (*cap_deferred_items, *tail_verified):
        csha = _item_commit_sha(item).lower() if isinstance(item, Mapping) else ""
        if not csha or csha in in_batch_shas or csha not in sha_order:
            continue
        entry = dict(item)
        if csha in norm_replayed:
            entry["supersedes_already_landed_on_main"] = True
        merged.setdefault(csha, entry)
    candidates = list(merged.values())
    candidates.sort(key=lambda it: sha_order.get(_item_commit_sha(it).lower(), len(sha_order)))
    return candidates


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


def _pick_valid_superseder_candidate(
    sha: str,
    unmerged_files: set[str],
    candidates: Sequence[Mapping[str, Any]],
    known_shas: Sequence[str],
    head_ref: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    cut_still_conflicts: bool,
    matched_external: bool,
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    extract_superseded_refs_fn: Callable[..., Tuple[str, ...]],
    matches_commit_sha_fn: Callable[..., bool],
    supersedes_credit_out: Optional[Dict[str, Any]],
    pulled_superseder_out: Optional[List[Mapping[str, Any]]],
) -> Optional[str]:
    for cand in candidates:
        if not matches_commit_sha_fn(
            sha, extract_superseded_refs_fn(cand, run_git=run_git), run_git=run_git, known_shas=known_shas,
        ):
            continue
        sup_disallowed, _sup_reason = is_item_supersedes_disallowed(cand)
        if sup_disallowed:
            continue
        supersedes_sha = _item_commit_sha(cand)
        if not supersedes_sha:
            continue
        already_landed = bool(cand.get("supersedes_already_landed_on_main")) and _is_commit_already_landed_on_head(
            supersedes_sha, head_ref, run_git,
        )
        if cut_still_conflicts and not already_landed:
            ext_mt_conflict, ext_mt_files = merge_tree_conflicts_fn(supersedes_sha, head_ref, run_git)
            if ext_mt_conflict is None or (unmerged_files & set(ext_mt_files)):
                continue
        selected = _commit_supersedes_selection(
            sha, cand, supersedes_sha, head_ref, run_git,
            matched_external=matched_external, supersedes_credit_out=supersedes_credit_out,
            pulled_superseder_out=pulled_superseder_out, landed_verified=already_landed,
        )
        if selected is not None:
            return selected
    return None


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
    supersedes_credit_out: Optional[Dict[str, Any]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    head_ref: str = "HEAD",
    current_item: Optional[Mapping[str, Any]] = None,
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
    mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, head_ref, run_git)
    if mt_conflict is None:
        return None
    cut_still_conflicts = bool(unmerged_files & set(mt_files))
    if cut_still_conflicts:
        full_ref = getattr(external_later_items_fn, "full_convergence_ref", None)
        if external_later_items_fn is None or not full_ref or full_ref == convergence_ref:
            return None
        full_mt_conflict, full_mt_files = merge_tree_conflicts_fn(full_ref, head_ref, run_git)
        if full_mt_conflict is None or (unmerged_files & set(full_mt_files)):
            return None
    norm_sha = str(sha or "").strip().lower()
    known_shas = [
        s for s in (sha, convergence_ref or "", *(_item_commit_sha(later) or "" for later in later_items)) if s
    ]
    if not cut_still_conflicts:
        # Issue #412 / #407: Case B same-Issue bundle conflicts are never dropped via "ours";
        # they are combined as a net-diff unit (A + B) via try_combine_same_issue_bundle_replay.
        _ = current_item
        selected = _pick_valid_superseder_candidate(
            sha, unmerged_files, later_items, known_shas, head_ref, run_git,
            cut_still_conflicts=False, matched_external=False,
            merge_tree_conflicts_fn=merge_tree_conflicts_fn,
            extract_superseded_refs_fn=extract_superseded_refs_fn,
            matches_commit_sha_fn=matches_commit_sha_fn,
            supersedes_credit_out=supersedes_credit_out,
            pulled_superseder_out=pulled_superseder_out,
        )
        if selected is not None:
            return selected
    if external_later_items_fn is not None:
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
            return _pick_valid_superseder_candidate(
                sha, unmerged_files, external_candidates, ext_known_shas, head_ref, run_git,
                cut_still_conflicts=cut_still_conflicts, matched_external=True,
                merge_tree_conflicts_fn=merge_tree_conflicts_fn,
                extract_superseded_refs_fn=extract_superseded_refs_fn,
                matches_commit_sha_fn=matches_commit_sha_fn,
                supersedes_credit_out=supersedes_credit_out,
                pulled_superseder_out=pulled_superseder_out,
            )
    return None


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
    clean_sup_sha, sup_landed_on_main = _strip_main_landed_prefix(supersedes_sha)
    drop_fields: Dict[str, Any] = {
        "commit_sha": sha,
        "strategy": "ours",
        "dropped_paths": sorted(unmerged_files),
        "supersedes_commit": clean_sup_sha or None,
        "trigger": "verified_supersedes",
    }
    if sup_landed_on_main:
        drop_fields["supersedes_landed_on_main"] = True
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
    commit_proc = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        "commit", "--no-edit",
    ])
    if getattr(commit_proc, "returncode", 1) != 0:
        return None
    emit_conflict_reconciliation_audit("conflict_reconciliation_drop", **drop_fields)
    return "replayed"



def _cherry_pick_conflicts_on(
    supersedes_sha: str,
    target_ref: str,
    run_git: Callable[[Sequence[str]], Any],
) -> Optional[set[str]]:
    probe = run_git([
        "merge-tree", "--write-tree", "--name-only", "--no-messages",
        f"--merge-base={supersedes_sha}^1", target_ref, supersedes_sha,
    ])
    rc = getattr(probe, "returncode", 1)
    if rc == 0:
        return set()
    if rc != 1:
        return None
    lines = [ln.strip() for ln in str(getattr(probe, "stdout", "") or "").splitlines() if ln.strip()]
    return set(lines[1:]) if len(lines) > 1 else set()


def _should_defer_merge_back_to_superseder(
    supersedes_sha: str,
    sup_landed_on_main: bool,
    cur_head: str,
    prev_head: str,
    target_paths: set[str],
    run_git: Callable[[Sequence[str]], Any],
) -> bool:
    if sup_landed_on_main:
        return False
    cur_cp_conflicts = _cherry_pick_conflicts_on(supersedes_sha, cur_head, run_git)
    prev_cp_conflicts = _cherry_pick_conflicts_on(supersedes_sha, prev_head, run_git)
    return (
        cur_cp_conflicts is not None
        and prev_cp_conflicts is not None
        and not (target_paths & cur_cp_conflicts)
        and bool(target_paths & prev_cp_conflicts)
    )


def reconcile_post_replay_merge_back_conflict(
    sha: str,
    prev_head: str,
    cur_head: str,
    later_items: Sequence[Mapping[str, Any]],
    convergence_ref: Optional[str],
    run_git: Callable[[Sequence[str]], Any],
    *,
    merge_tree_conflicts_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
    extract_superseded_refs_fn: Optional[Callable[..., Tuple[str, ...]]] = None,
    matches_commit_sha_fn: Optional[Callable[..., bool]] = None,
    supersedes_credit_out: Optional[Dict[str, Any]] = None,
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]] = None,
    pulled_superseder_out: Optional[List[Mapping[str, Any]]] = None,
    base_conflict_set: Optional[Collection[str]] = None,
) -> str:
    """Reconcile incremental post-replay merge-back conflicts covered by verified supersedes."""
    if not convergence_ref or not prev_head or not cur_head or not sha:
        return "replayed"
    extract_fn = extract_superseded_refs_fn or _extract_superseded_commit_refs
    match_fn = matches_commit_sha_fn or _matches_commit_sha
    if external_later_items_fn is None:
        known = [s for s in (sha, convergence_ref, *(_item_commit_sha(x) or "" for x in later_items)) if s]
        if not any(match_fn(sha, extract_fn(x, run_git=run_git), run_git=run_git, known_shas=known) for x in later_items):
            return "replayed"
    mt_conflict, mt_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
    if mt_conflict is not True or not mt_files:
        return "replayed"
    prev_conflict, prev_files = merge_tree_conflicts_fn(convergence_ref, prev_head, run_git)
    if prev_conflict is None:
        return "replayed"
    base_set = set(base_conflict_set or ())
    prev_set = set(prev_files or ())
    new_conflict_files = {f for f in mt_files if f not in base_set and f not in prev_set}
    if not new_conflict_files:
        return "replayed"
    target_paths = new_conflict_files & _changed_files_for_commit("HEAD", run_git)
    if not target_paths:
        return "replayed"
    prev_credit = _snapshot_credit(supersedes_credit_out, sha)
    prev_pulled_len = len(pulled_superseder_out) if pulled_superseder_out is not None else 0
    strategy = select_conflict_reconciliation_strategy(
        sha,
        target_paths,
        later_items,
        convergence_ref,
        run_git,
        merge_tree_conflicts_fn=merge_tree_conflicts_fn,
        extract_superseded_refs_fn=extract_superseded_refs_fn or _extract_superseded_commit_refs,
        matches_commit_sha_fn=matches_commit_sha_fn or _matches_commit_sha,
        supersedes_credit_out=supersedes_credit_out,
        external_later_items_fn=external_later_items_fn,
        pulled_superseder_out=pulled_superseder_out,
        head_ref=prev_head,
        # Deliberately omit current_item: merge-back hunk drops stay scoped to explicit supersedes.
    )
    if strategy != "ours":
        return "replayed"

    def _rollback(*, reset_git: bool = True) -> str:
        if reset_git:
            run_git(["reset", "--hard", cur_head])
        if supersedes_credit_out is not None:
            if prev_credit is None:
                supersedes_credit_out.pop(sha, None)
            else:
                supersedes_credit_out[sha] = prev_credit
        if pulled_superseder_out is not None:
            del pulled_superseder_out[prev_pulled_len:]
        return "replayed"

    raw_sup_token = _pick_superseder_sha(supersedes_credit_out, sha, prev_credit)
    supersedes_sha, sup_landed_on_main = _strip_main_landed_prefix(raw_sup_token)
    sup_files = _changed_files_for_commit(supersedes_sha, run_git) if supersedes_sha else set()
    # P1-1: Fail closed unless the superseding commit actually covers every conflicted target path.
    if not supersedes_sha or not target_paths.issubset(sup_files):
        return _rollback(reset_git=False)

    if _should_defer_merge_back_to_superseder(
        supersedes_sha, sup_landed_on_main, cur_head, prev_head, target_paths, run_git
    ):
        emit_conflict_reconciliation_audit(
            "conflict_reconciliation_merge_back_defer_to_superseder",
            commit_sha=sha,
            strategy="keep_for_superseder",
            conflict_paths=sorted(target_paths),
            supersedes_commit=supersedes_sha,
            trigger="verified_supersedes_merge_back",
        )
        return "replayed"
    if not _restore_paths_from_ref(prev_head, sorted(target_paths), run_git):
        return _rollback()
    drop_fields: Dict[str, Any] = {
        "commit_sha": sha,
        "strategy": "ours",
        "dropped_paths": sorted(target_paths),
        "supersedes_commit": supersedes_sha or None,
        "trigger": "verified_supersedes_merge_back",
    }
    if sup_landed_on_main:
        drop_fields["supersedes_landed_on_main"] = True
    cached = run_git(["diff", "--cached", "--quiet", prev_head])
    if getattr(cached, "returncode", 1) == 0:
        rst = run_git(["reset", "--hard", prev_head])
        if getattr(rst, "returncode", 1) != 0:
            return _rollback()
        post_conflict, post_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
        if post_conflict is None or bool(target_paths & set(post_files)):
            return _rollback()
        emit_conflict_reconciliation_audit(
            "replay_skipped_empty",
            reason="merge_back_reconciliation_empty",
            **drop_fields,
        )
        return "skipped_empty"
    if getattr(cached, "returncode", 1) != 1:
        return _rollback()
    amend = run_git([
        "-c", "user.name=aimba-release-train",
        "-c", "user.email=release-train@aimba.local",
        "commit", "--amend", "--no-edit",
    ])
    if getattr(amend, "returncode", 1) != 0:
        return _rollback()
    post_conflict, post_files = merge_tree_conflicts_fn(convergence_ref, "HEAD", run_git)
    if post_conflict is None or bool(target_paths & set(post_files)):
        return _rollback()
    emit_conflict_reconciliation_audit("conflict_reconciliation_drop", **drop_fields)
    return "replayed"

def eject_unbacked_supersedes_replays(
    replayed: list[Dict[str, Any]],
    ejected: list[Dict[str, Any]],
    supersedes_credit: Mapping[str, Any],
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
    credit = _normalize_credit_map(supersedes_credit)
    landed = {str(sha).strip().lower() for sha in landed_shas}
    replayed_shas = {_item_commit_sha(item).lower() for item in replayed}
    ejected_shas = {str(entry.get("commit") or "").strip().lower() for entry in ejected}
    unbacked = {
        sha: sorted(missing)[0]
        for sha, sups in credit.items()
        if (missing := _missing_pending_superseders(sups, landed))
    }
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
    landed_shas: Optional[set[str]],
    supersedes_credit: Optional[Dict[str, Any]],
) -> None:
    """Clear per-pass replay caches after resetting the staging branch."""
    if landed_shas is not None:
        landed_shas.clear()
    if supersedes_credit is not None:
        supersedes_credit.clear()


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


def _fmt_conflict_detail(files: Sequence[str]) -> str:
    if not files:
        return ""
    extra = f" (+{len(files) - 5} more, total={len(files)})" if len(files) > 5 else ""
    return f": {', '.join(files[:5])}{extra}"
