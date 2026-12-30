"""Atomic (A, B) attested batch preparation and bounded rollback helpers (Issue #324)."""
from __future__ import annotations

import inspect
import os
import subprocess
import sys
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_attested_replay", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_attested_replay", sys.modules[__name__])

try:
    from scripts.ci._release_train_attestation_helpers import _collect_verified_attestors, _match_verified_attestor, _promote_attested_blocked_records, parse_retroactive_attestation_commits
    from scripts.ci._release_train_batch_floor import HARD_MAX_COMMITS_ENV_VAR, _resolve_hard_max_commits, bill_unit_issue_quota, extend_unique_ejections, extract_item_issue_keys, group_atomic_issue_unit_indices, log_staging_batch_summary, resolve_replay_max
    from scripts.ci._release_train_combine_commit import _commit_sha_of, _normalize_sha, _sha_order, build_tail_supersedes_provider, extract_combine_with_commit_refs, parse_combine_with_commit_refs
    from scripts.ci._release_train_conflict_reconciliation import _evidence_matches_item, _has_verifiable_non_retroactive_evidence
    from scripts.ci.release_train_common import is_hex40, is_positive_int, read_local_commit_messages
    from scripts.ci._release_train_issue_bundle import build_unified_atomic_units, extract_pr_issue_bundle_keys, find_tail_same_issue_shas, resolve_missing_tail_attestors
    from scripts.ci.release_train_convergence import bundle_attested_convergence_pairs, enforce_replayed_pair_atomicity
    from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from _release_train_attestation_helpers import _collect_verified_attestors, _match_verified_attestor, _promote_attested_blocked_records, parse_retroactive_attestation_commits  # type: ignore[no-redef]
    from _release_train_batch_floor import HARD_MAX_COMMITS_ENV_VAR, _resolve_hard_max_commits, bill_unit_issue_quota, extend_unique_ejections, extract_item_issue_keys, group_atomic_issue_unit_indices, log_staging_batch_summary, resolve_replay_max  # type: ignore[no-redef]
    from _release_train_combine_commit import _commit_sha_of, _normalize_sha, _sha_order, build_tail_supersedes_provider, extract_combine_with_commit_refs, parse_combine_with_commit_refs  # type: ignore[no-redef]
    from _release_train_conflict_reconciliation import _evidence_matches_item, _has_verifiable_non_retroactive_evidence  # type: ignore[no-redef]
    from release_train_common import is_hex40, is_positive_int, read_local_commit_messages  # type: ignore[no-redef]
    from _release_train_issue_bundle import build_unified_atomic_units, extract_pr_issue_bundle_keys, find_tail_same_issue_shas, resolve_missing_tail_attestors  # type: ignore[no-redef]
    from release_train_convergence import bundle_attested_convergence_pairs, enforce_replayed_pair_atomicity  # type: ignore[no-redef]
    from release_train_signal_guard import run_cancellable_subprocess  # type: ignore[no-redef]

_ORIG_SUBPROCESS_RUN = subprocess.run


def _run_git(argv: Sequence[str], *, cwd: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        return run_cancellable_subprocess(argv, cwd=cwd, timeout=timeout)
    return subprocess.run(list(argv), cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)


def _pr_identity(value: Any) -> Any:
    """Canonical hashable PR identity; positive ints/numeric strings normalize to int, malformed values keep a sentinel."""
    if value is None:
        return None
    if is_positive_int(value):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit() and int(text) > 0:
            return int(text)
    return ("malformed", repr(value))


def _record_identity(item: Any) -> Tuple[str, Any]:
    """(commit SHA, PR identity) identity of a replay/isolated record."""
    sha = _commit_sha_of(item)
    pr_number = item.get("pr_number") if isinstance(item, Mapping) else None
    return (sha, _pr_identity(pr_number))


def _ejected_identity(item: Any) -> Tuple[str, Any]:
    """Identity of an ejection entry, which stores its PR number under ``number``."""
    if not isinstance(item, Mapping):
        return ("", None)
    number = item.get("number")
    if isinstance(number, int) and not isinstance(number, bool) and number == 0:
        # The ejection ledger writes 0 for "no PR number" (PR numbers are strictly positive).
        number = None
    return (_normalize_sha(item.get("commit")), _pr_identity(number))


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


def split_blocked_attestor_ledger(unverified: Sequence[Any]) -> Tuple[List[Any], List[Any]]:
    """Split (actionable_unverified, blocked_attestor_ledger)."""
    ledger = [rec for rec in unverified if isinstance(rec, dict) and rec.get("blocked_attestor")]
    rest = [rec for rec in unverified if not (isinstance(rec, dict) and rec.get("blocked_attestor"))]
    return rest, ledger


def split_structural_skips(unverified: Sequence[Any]) -> Tuple[List[Any], List[Any]]:
    """Split (actionable_unverified, structural_skip_ledger)."""
    ledger = [rec for rec in unverified if isinstance(rec, dict) and rec.get("structural_skip")]
    rest = [rec for rec in unverified if not (isinstance(rec, dict) and rec.get("structural_skip"))]
    return rest, ledger


def _append_verified_via(record: Dict[str, Any], method: str) -> None:
    """Preserve every independent verification path without duplicates."""
    raw = record.get("verified_via")
    parts = [str(p).strip() for p in raw] if isinstance(raw, (list, tuple)) else str(raw or "").split("+")
    methods = [p for p in parts if p]
    if method not in methods:
        methods.append(method)
    record["verified_via"] = "+".join(methods)


def _invoke_run_audit_with_tail(
    run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    commit_shas: Sequence[str],
    tail_shas: Sequence[str],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if tail_shas:
        try:
            params = inspect.signature(run_audit_fn).parameters
        except (TypeError, ValueError):
            params = {}
        if "tail_shas" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return run_audit_fn(commit_shas, tail_shas=tail_shas)
    return run_audit_fn(commit_shas)


def _extract_tail_pr_body(entry: Any) -> Optional[str]:
    """Extract remote PR body string from either a PR meta dict or ``(pr_num, meta)`` tuple."""
    meta = entry[1] if isinstance(entry, tuple) and len(entry) >= 2 else entry
    if isinstance(meta, Mapping) and "body" in meta and meta.get("body") is not None:
        return str(meta.get("body"))
    return None


def _filter_tail_attestor_candidates(
    tail_shas: Sequence[str],
    isolated_unverified: Sequence[Dict[str, Any]],
    repo_dir: Optional[str],
    tail_pr_meta_by_sha: Optional[Mapping[str, Any]] = None,
) -> Tuple[List[str], bool]:
    """Filter tail_shas to commits whose local message or remote PR body attests an isolated SHA (Fail-Closed)."""
    if not (repo_dir and tail_shas) or tail_pr_meta_by_sha is None:
        return list(tail_shas), False
    meta_by_sha = {_normalize_sha(k): v for k, v in tail_pr_meta_by_sha.items() if _normalize_sha(k)}
    if not meta_by_sha:
        return list(tail_shas), False
    isolated_shas = {_commit_sha_of(item) for item in isolated_unverified if _commit_sha_of(item)}
    if not isolated_shas:
        return list(tail_shas), False
    msgs = read_local_commit_messages(repo_dir, tail_shas, subjects_only=False)
    if not msgs:
        return list(tail_shas), False
    candidates: List[str] = []
    for sha in tail_shas:
        norm = _normalize_sha(sha)
        if norm not in msgs or bool(parse_retroactive_attestation_commits(msgs[norm]) & isolated_shas):
            candidates.append(sha)
            continue
        pr_body = _extract_tail_pr_body(meta_by_sha.get(norm))
        if pr_body is None or bool(parse_retroactive_attestation_commits(pr_body) & isolated_shas):
            candidates.append(sha)
    return candidates, len(candidates) < len(tail_shas)


def _scan_tail_verified(
    verified_integrated: Sequence[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]],
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    blocked_attestor_ledger: Sequence[Any] = (),
    structural_skip_shas: Sequence[str] = (),
    tail_scan_state: Optional[Dict[str, Any]] = None,
    repo_dir: Optional[str] = None,
    tail_pr_meta_by_sha: Optional[Mapping[str, Any]] = None,
    tail_meta_prefetcher: Optional[Callable[[Sequence[str]], Mapping[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not isolated_unverified:
        return [], []
    seen_shas = (
        {_commit_sha_of(item) for item in verified_integrated}
        | {_commit_sha_of(item) for item in isolated_unverified}
        | {_normalize_sha(sha) for sha in already_replayed_shas}
        # Blocked-attestor rows were already audited and are accounted for in this batch's
        # ledger; re-feeding them as tail shas would only trigger a redundant re-audit.
        | {_commit_sha_of(item) for item in blocked_attestor_ledger}
        # Structural skips (zero-diff bridge parents) are decided by the DAG probe, never by
        # evidence; re-auditing them would only manufacture structural rows in the tail ledger.
        | {_normalize_sha(sha) for sha in structural_skip_shas}
    )
    tail_shas = [sha for sha in raw_commit_shas if _normalize_sha(sha) not in seen_shas]
    if not tail_shas:
        if tail_scan_state is not None:
            tail_scan_state["scanned"] = True
            tail_scan_state["extra_verified"] = []
        return [], []
    if tail_pr_meta_by_sha is None and callable(tail_meta_prefetcher):
        try:
            tail_pr_meta_by_sha = tail_meta_prefetcher(tail_shas)
        except Exception:
            tail_pr_meta_by_sha = None
    audit_shas, was_filtered = _filter_tail_attestor_candidates(
        tail_shas, isolated_unverified, repo_dir, tail_pr_meta_by_sha=tail_pr_meta_by_sha,
    )
    if not audit_shas:
        if tail_scan_state is not None and not was_filtered:
            tail_scan_state["scanned"] = True
            tail_scan_state["extra_verified"] = []
        return [], []
    extra_verified, extra_unverified = run_audit_fn(audit_shas)
    if tail_scan_state is not None:
        if was_filtered:
            tail_scan_state["partial_extra_verified"] = list(extra_verified)
        else:
            tail_scan_state["scanned"] = True
            tail_scan_state["extra_verified"] = list(extra_verified)
    return extra_verified, extra_unverified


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


def _promote_bare_attested_ancestors(bare_records: Sequence[Dict[str, Any]], attestors: Sequence[Tuple[int, str, frozenset[str]]], *, repo_dir: str, append_verified_via_fn: Callable[[Dict[str, Any], str], None]) -> List[Dict[str, Any]]:
    """Promote bare isolated commits only when a verified merged attestor strictly descends from them."""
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
        prior_reason = upgraded.pop("reason", None)
        if prior_reason is not None:
            upgraded["prior_reason"] = prior_reason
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
    promoted_ids = {_record_identity(item) for item in promoted_a if _commit_sha_of(item)}
    ejected[:] = [e for e in ejected if _ejected_identity(e) not in promoted_ids]
    sha_order = _sha_order(raw_commit_shas)
    merged = [*verified_integrated, *promoted_a]
    merged.sort(key=lambda item: sha_order.get(_commit_sha_of(item).strip().lower(), len(sha_order)))
    return merged



def _collect_tail_promo_pool(records: Sequence[Any], excluded: set[str]) -> List[Dict[str, Any]]:
    pool: List[Dict[str, Any]] = []
    seen = set(excluded)
    for rec in records:
        rsha = _commit_sha_of(rec) if isinstance(rec, Mapping) else ""
        if rsha and rsha not in seen:
            seen.add(rsha)
            pool.append(dict(rec))
    return pool


def _promote_tail_attested_records(
    bundled: List[Dict[str, Any]],
    bundled_shas: set[str],
    extra_verified: List[Dict[str, Any]],
    extra_unverified: List[Any],
    blocked_attestor_ledger: Sequence[Any],
    repo_dir: Optional[str],
    deferred_shas: set[str],
) -> bool:
    """Promote tail/blocked records attested by already-verified commits in bundled/extra_verified."""
    if not repo_dir:
        return False
    attestors = _collect_verified_attestors([*bundled, *extra_verified], repo_dir=repo_dir)
    pool = _collect_tail_promo_pool((*extra_unverified, *blocked_attestor_ledger), bundled_shas | deferred_shas) if attestors else []
    if not pool:
        return False
    bare = [it for it in pool if _is_bare_isolated_record(it)]
    pr_backed = [it for it in pool if not _is_bare_isolated_record(it)]
    promoted = [
        *_promote_bare_attested_ancestors(bare, attestors, repo_dir=repo_dir, append_verified_via_fn=_append_verified_via),
        *_promote_attested_blocked_records(pr_backed, attestors, repo_dir=repo_dir, append_verified_via_fn=_append_verified_via),
    ]
    if not promoted:
        return False
    promoted_shas = {_commit_sha_of(it) for it in promoted}
    for it in promoted:
        bundled.append(it)
        extra_verified.append(it)
    bundled_shas.update(promoted_shas)
    extra_unverified[:] = [it for it in extra_unverified if _commit_sha_of(it) not in promoted_shas]
    return True


def _read_tail_combine_messages(repo_dir: Optional[str], shas: Sequence[str], cache: Dict[str, str]) -> None:
    if not (repo_dir and shas):
        return
    missing = list(dict.fromkeys(ns for s in shas if is_hex40(ns := _normalize_sha(s)) and ns not in cache))
    if not missing:
        return
    try:
        proc = _run_git(["git", "log", "--no-walk", "--format=%H%x00%B%x00", *missing], cwd=repo_dir, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return
    if proc.returncode != 0:
        return
    parts = (proc.stdout or "").split("\x00")
    for idx in range(0, len(parts) - 1, 2):
        sha = _normalize_sha(parts[idx])
        if sha:
            cache[sha] = parts[idx + 1]
    for sha in missing:
        cache.setdefault(_normalize_sha(sha), "")


def _audit_combine_tail_hits(hits: Sequence[str], unseen_tail: Sequence[str], audited_tail_shas: set[str], run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]], extra_verified: List[Dict[str, Any]], extra_unverified: List[Any]) -> List[Dict[str, Any]]:
    hit_set = {_normalize_sha(s) for s in hits}
    audited_tail_shas.update(hit_set)
    tail_v, tail_u = _invoke_run_audit_with_tail(run_audit_fn, hits, [s for s in unseen_tail if _normalize_sha(s) not in hit_set])
    tail_u, _ = split_structural_skips(tail_u)
    extra_unverified.extend(tail_u)
    extra_verified.extend(tail_v)
    return tail_v


def _pull_combine_combiners(bundled: List[Dict[str, Any]], bundled_shas: set[str], extra_verified: List[Dict[str, Any]], extra_unverified: List[Any], deferred_shas: set[str], audited_tail_shas: set[str], compute_unseen_tail: Callable[[set[str]], List[str]], run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]], repo_dir: Optional[str], tail_msg_cache: Dict[str, str]) -> bool:
    changed = False
    for cand in extra_verified:
        csha = _commit_sha_of(cand)
        if csha and csha not in bundled_shas and csha not in deferred_shas and (set(extract_combine_with_commit_refs(cand, has_verified_evidence_fn=_has_verifiable_non_retroactive_evidence, evidence_matches_fn=_evidence_matches_item)) & bundled_shas):
            bundled.append(dict(cand))
            bundled_shas.add(csha)
            changed = True
    unseen_tail = compute_unseen_tail(bundled_shas)
    if not unseen_tail or not repo_dir:
        return changed
    _read_tail_combine_messages(repo_dir, unseen_tail, tail_msg_cache)
    hits = [s for s in unseen_tail if parse_combine_with_commit_refs(tail_msg_cache.get(_normalize_sha(s), "")) & bundled_shas]
    if not hits:
        return changed
    for tv in _audit_combine_tail_hits(hits, unseen_tail, audited_tail_shas, run_audit_fn, extra_verified, extra_unverified):
        tsha = _commit_sha_of(tv)
        if tsha and tsha not in bundled_shas and tsha not in deferred_shas and (set(extract_combine_with_commit_refs(tv, has_verified_evidence_fn=_has_verifiable_non_retroactive_evidence, evidence_matches_fn=_evidence_matches_item)) & bundled_shas):
            bundled.append(dict(tv))
            bundled_shas.add(tsha)
            changed = True
    return changed


def _pull_combine_targets(bundled: List[Dict[str, Any]], bundled_shas: set[str], extra_verified: List[Dict[str, Any]], extra_unverified: List[Any], deferred_shas: set[str], audited_tail_shas: set[str], compute_unseen_tail: Callable[[set[str]], List[str]], run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]]) -> bool:
    needed = {ref for it in bundled for ref in extract_combine_with_commit_refs(it, has_verified_evidence_fn=_has_verifiable_non_retroactive_evidence, evidence_matches_fn=_evidence_matches_item) if ref not in bundled_shas and ref not in deferred_shas}
    if not needed:
        return False
    changed = False
    for cand in extra_verified:
        csha = _commit_sha_of(cand)
        if csha in needed:
            bundled.append(dict(cand))
            bundled_shas.add(csha)
            needed.discard(csha)
            changed = True
    if not needed:
        return changed
    unseen_tail = compute_unseen_tail(bundled_shas)
    hits = [s for s in unseen_tail if _normalize_sha(s) in needed]
    if not hits:
        return changed
    for tv in _audit_combine_tail_hits(hits, unseen_tail, audited_tail_shas, run_audit_fn, extra_verified, extra_unverified):
        tsha = _commit_sha_of(tv)
        if tsha in needed:
            bundled.append(dict(tv))
            bundled_shas.add(tsha)
            needed.discard(tsha)
            changed = True
    return changed


def _pull_cross_wave_combine_commits(bundled: List[Dict[str, Any]], bundled_shas: set[str], extra_verified: List[Dict[str, Any]], extra_unverified: List[Any], deferred_shas: set[str], audited_tail_shas: set[str], compute_unseen_tail: Callable[[set[str]], List[str]], run_audit_fn: Callable[..., Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]], repo_dir: Optional[str], tail_msg_cache: Dict[str, str]) -> bool:
    if not bundled:
        return False
    c1 = _pull_combine_combiners(bundled, bundled_shas, extra_verified, extra_unverified, deferred_shas, audited_tail_shas, compute_unseen_tail, run_audit_fn, repo_dir, tail_msg_cache)
    c2 = _pull_combine_targets(bundled, bundled_shas, extra_verified, extra_unverified, deferred_shas, audited_tail_shas, compute_unseen_tail, run_audit_fn)
    return c1 or c2


def prepare_staging_attested_batch(
    verified_integrated: Sequence[Dict[str, Any]],
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    ejected: List[Dict[str, Any]],
    batch_state: Optional[Dict[str, Any]],
    isolated_unverified: Sequence[Dict[str, Any]] = (),
    repo_dir: Optional[str] = None,
    blocked_attestor_ledger: Sequence[Any] = (),
    *,
    repo_name: str = "",
    get_pr_meta: Optional[Callable[[int], Any]] = None,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None,
    remaining_unverified: Sequence[Any] = (),
    tail_scan_state: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Bundle (A, B) attested pairs and Tier-1 Issue Bundles in a single ordered pass."""
    structural_skip_shas = (batch_state or {}).get("structural_skip_shas") or ()
    extra_verified, extra_unverified = _scan_tail_verified(
        verified_integrated, isolated_unverified, raw_commit_shas, already_replayed_shas, run_audit_fn,
        blocked_attestor_ledger=blocked_attestor_ledger,
        structural_skip_shas=structural_skip_shas,
        tail_scan_state=tail_scan_state,
        repo_dir=repo_dir,
        tail_meta_prefetcher=getattr(resolve_pr_num, "prefetch_tail_light_meta", None),
    )
    extra_unverified, _ = split_structural_skips(extra_unverified)
    promoted_verified = _promote_isolated_attested_ancestors(
        verified_integrated, extra_verified, isolated_unverified, raw_commit_shas, ejected, repo_dir,
    )
    bundled: List[Dict[str, Any]] = list(promoted_verified)
    deferred: List[Dict[str, Any]] = []
    deferred_shas: set[str] = set()
    audited_tail_shas: set[str] = set()
    blocked_tail_issues: set[int] = set()
    tail_msg_cache: Dict[str, str] = {}
    target_repo = str(repo_name or "").strip()

    def _compute_unseen_tail(cur_bundled_shas: set[str]) -> List[str]:
        seen = (
            cur_bundled_shas
            | deferred_shas
            | audited_tail_shas
            | {_commit_sha_of(it) for it in isolated_unverified}
            | {_commit_sha_of(it) for it in remaining_unverified}
            | {_commit_sha_of(it) for it in extra_verified}
            | {_commit_sha_of(it) for it in extra_unverified}
            | {_normalize_sha(s) for s in already_replayed_shas}
            | {_commit_sha_of(it) for it in blocked_attestor_ledger}
            | {_normalize_sha(s) for s in structural_skip_shas}
        )
        return [s for s in raw_commit_shas if _normalize_sha(s) not in seen]

    max_iters = len(raw_commit_shas) + len(extra_verified) + len(bundled) + 4
    for _ in range(max_iters):
        changed = False
        bundled_shas = {_commit_sha_of(it) for it in bundled}
        if target_repo and bundled:
            active_issues: set[int] = set()
            for item in bundled:
                ks, _ = extract_pr_issue_bundle_keys(item, None, target_repo)
                active_issues.update(ks)
            if active_issues and extra_verified:
                for cand in extra_verified:
                    csha = _commit_sha_of(cand)
                    if not csha or csha in bundled_shas or csha in deferred_shas:
                        continue
                    ks, _ = extract_pr_issue_bundle_keys(cand, None, target_repo)
                    if set(ks) & active_issues:
                        bundled.append(dict(cand))
                        bundled_shas.add(csha)
                        active_issues.update(ks)
                        changed = True
            unseen_tail = _compute_unseen_tail(bundled_shas)
            if unseen_tail:
                tail_hits, step_blocked = find_tail_same_issue_shas(
                    bundled, unseen_tail, resolve_pr_num, get_pr_meta, target_repo,
                )
                blocked_tail_issues.update(step_blocked)
                if tail_hits:
                    hit_set = {_normalize_sha(s) for s in tail_hits}
                    rem_tail = [s for s in unseen_tail if _normalize_sha(s) not in hit_set]
                    audited_tail_shas.update(hit_set)
                    tail_v, tail_u = _invoke_run_audit_with_tail(run_audit_fn, tail_hits, rem_tail)
                    tail_u, _ = split_structural_skips(tail_u)
                    extra_unverified = [*extra_unverified, *tail_u]
                    if tail_v:
                        extra_verified = [*extra_verified, *tail_v]
                        for tv in tail_v:
                            tsha = _commit_sha_of(tv)
                            if tsha and tsha not in bundled_shas and tsha not in deferred_shas:
                                bundled.append(dict(tv))
                                bundled_shas.add(tsha)
                                changed = True
        changed |= _pull_cross_wave_combine_commits(bundled, bundled_shas, extra_verified, extra_unverified, deferred_shas, audited_tail_shas, _compute_unseen_tail, run_audit_fn, repo_dir, tail_msg_cache)
        audit_targets, rem_tail = resolve_missing_tail_attestors(
            bundled, extra_verified, _compute_unseen_tail(bundled_shas),
            repo_dir=repo_dir, resolve_pr_num=resolve_pr_num, get_pr_meta=get_pr_meta,
        )
        if audit_targets:
            audited_tail_shas.update(_normalize_sha(s) for s in audit_targets)
            att_v, att_u = _invoke_run_audit_with_tail(run_audit_fn, audit_targets, rem_tail)
            att_u, _ = split_structural_skips(att_u)
            extra_unverified = [*extra_unverified, *att_u]
            if att_v:
                extra_verified = [*extra_verified, *att_v]
                changed = True
        changed |= _promote_tail_attested_records(
            bundled, bundled_shas, extra_verified, extra_unverified, blocked_attestor_ledger, repo_dir, deferred_shas,
        )
        prev_shas = set(bundled_shas)
        prev_len = len(bundled)
        bundled, step_deferred = bundle_attested_convergence_pairs(
            bundled,
            extra_verified=[it for it in extra_verified if _commit_sha_of(it) not in deferred_shas],
        )
        if step_deferred:
            for d_item in step_deferred:
                dsha = _commit_sha_of(d_item)
                if dsha and dsha in deferred_shas:
                    continue
                if dsha:
                    deferred_shas.add(dsha)
                deferred.append(d_item)
            changed = True
        new_shas = {_commit_sha_of(it) for it in bundled}
        if len(bundled) != prev_len or new_shas != prev_shas:
            changed = True
        if not changed:
            break
    rem_isolated = filter_remaining_isolated(isolated_unverified, bundled)
    rem_unverified = filter_remaining_isolated(remaining_unverified, bundled)
    rem_extra_u = filter_remaining_isolated(extra_unverified, bundled)
    rem_blocked_att = filter_remaining_isolated(blocked_attestor_ledger, bundled)
    blocking_pool = [*rem_unverified, *rem_isolated, *rem_extra_u, *rem_blocked_att, *deferred]
    if tail_scan_state is not None:
        tail_scan_state["extra_unverified"] = list(extra_unverified)
    bundled, unit_deferred = build_unified_atomic_units(
        bundled, blocking_pool, repo_name, blocked_issues=blocked_tail_issues, get_pr_meta=get_pr_meta,
    )
    if bundled and raw_commit_shas:
        # Case-normalized keys: an upper-case commit SHA in a promoted record must keep its batch slot.
        sha_order = _sha_order(raw_commit_shas)
        fallback_idx = len(sha_order)
        bundled.sort(key=lambda item: sha_order.get(_commit_sha_of(item).strip().lower(), fallback_idx))
    extend_unique_ejections(ejected, [
        {"number": item.get("pr_number"), "commit": _commit_sha_of(item), "reason": "deferred_orphan_attested_commit", "transient": True}
        for item in deferred
    ])
    extend_unique_ejections(ejected, [
        {"number": item.get("pr_number"), "commit": _commit_sha_of(item), "reason": item.get("reason") or "atomic_unit_blocked_by_unverified_sibling", "deferred": True, "transient": True}
        for item in unit_deferred
    ])
    if batch_state is not None:
        if deferred:
            batch_state["partial_batch"] = bool(bundled)
            batch_state["deferred_attested_commits"] = [_commit_sha_of(item) for item in deferred if isinstance(item, dict)]
        if unit_deferred:
            batch_state["partial_batch"] = bool(bundled)
            batch_state["deferred_issue_bundle_commits"] = [_commit_sha_of(item) for item in unit_deferred if isinstance(item, dict)]
    return bundled


def _atomic_batch_units(items: Sequence[Dict[str, Any]]) -> List[List[int]]:
    """Group prepared items into unified atomic attested/issue-unit connected components."""
    return group_atomic_issue_unit_indices(items)


def truncate_prepared_batch(
    prepared: Sequence[Dict[str, Any]], effective_max: int,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Cap a prepared batch at ``effective_max`` without splitting an atomic unit.

    Contract (#471/#474): pack by union-find membership without transitive interval closure. Every
    atomic unit (including retroactive attested pairs) bills by distinct ``issue:<N>`` keys;
    atomic units with no issue metadata bill as 1 slot total (bounded by ``hard_max_commits``).
    Detection boundary: cherry-pick rollback catches text conflicts only; non-textual semantic
    dependencies rely on post-replay CI.
    """
    items = list(prepared)
    if effective_max <= 0 and (os.environ.get(HARD_MAX_COMMITS_ENV_VAR) or "").strip():
        _resolve_hard_max_commits(effective_max)
    if effective_max <= 0 or not items:
        return items, []
    units = _atomic_batch_units(items)
    hard_cap = _resolve_hard_max_commits(effective_max)
    kept_indices: set[int] = set()
    kept_issue_ids: set[str] = set()
    used_quota = 0
    for unit in units:
        if len(kept_indices) + len(unit) > hard_cap:
            if not kept_indices and len(unit) > hard_cap:
                print(
                    f"[release-train] WARNING: head atomic unit size={len(unit)} exceeds "
                    f"hard_max_commits={hard_cap}; refusing batch fail-closed",
                    file=sys.stderr,
                    flush=True,
                )
            break
        probe_issue_ids = set(kept_issue_ids)
        unit_cost = bill_unit_issue_quota([items[idx] for idx in unit], probe_issue_ids)
        if unit_cost > 0 and used_quota + unit_cost > effective_max:
            if kept_indices or not probe_issue_ids:
                break
        kept_indices.update(unit)
        kept_issue_ids = probe_issue_ids
        used_quota += unit_cost
    kept = [items[idx] for idx in range(len(items)) if idx in kept_indices]
    deferred = [
        _commit_sha_of(items[idx])
        for idx in range(len(items))
        if idx not in kept_indices
    ]
    return kept, [sha for sha in deferred if sha]


def _reset_staging_to_main(
    staging_branch: str, main_sha: str, run_git: Callable[[Sequence[str]], Any], *, context: str,
) -> None:
    reset = run_git(["checkout", "-B", staging_branch, main_sha])
    if getattr(reset, "returncode", 0) != 0:
        raise RuntimeError(f"Fail-Closed: could not reset {staging_branch} to {main_sha[:12]} after {context}")


def _sync_cap_deferred_out(
    cap_deferred_out: Any,
    preserved: Sequence[str],
    replayed: Sequence[Mapping[str, Any]],
    ejections: Sequence[Mapping[str, Any]],
) -> None:
    """Update cap_deferred_out with surviving un-replayed, un-ejected deferred SHAs."""
    if not isinstance(cap_deferred_out, list):
        return
    if not replayed:
        cap_deferred_out.clear()
        return
    excluded = {
        _commit_sha_of(item) for item in replayed if _commit_sha_of(item)
    } | {
        _normalize_sha(entry.get("commit")) for entry in ejections if entry.get("commit")
    }
    filtered: List[str] = []
    seen: set[str] = set()
    for sha in preserved:
        norm = _normalize_sha(sha)
        if norm and norm not in excluded and norm not in seen:
            filtered.append(sha)
            seen.add(norm)
    cap_deferred_out[:] = filtered


def rollback_unpaired_replayed_commits(
    staging_branch: str,
    main_sha: str,
    integration_base_sha: str,
    replayed_integrated: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    initialize_staging_branch_fn: Callable[..., Any],
    run_git: Callable[[Sequence[str]], Any],
    init_kwargs: Mapping[str, Any],
    *,
    expected_units: Optional[Mapping[str, Collection[str]]] = None,
    landed_shas: Optional[Collection[str]] = None,
    original_verified: Optional[Sequence[Dict[str, Any]]] = None,
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fixed-point rollback enforcing bidirectional (A, B) and unified atomic_unit_id atomicity."""
    cap_deferred_out = init_kwargs.get("cap_deferred_out")
    preserved_cap_deferred: List[str] = list(cap_deferred_out) if isinstance(cap_deferred_out, list) else []
    cur_base = integration_base_sha
    cur_replayed = list(replayed_integrated)
    cur_new_ejections = list(replay_ejections)
    cur_landed = set(landed_shas) if landed_shas is not None else None
    try:
        supports_landed_out = "landed_shas_out" in inspect.signature(initialize_staging_branch_fn).parameters
    except (TypeError, ValueError):
        supports_landed_out = False

    max_passes = len(original_verified if original_verified is not None else cur_replayed) + 2
    for _ in range(max_passes):
        rollback_needed = False
        safe_replayed = cur_replayed
        extra_ejections: List[Dict[str, Any]] = []
        while True:
            safe_replayed, step_ejections, step_needed = enforce_replayed_pair_atomicity(
                safe_replayed, cur_new_ejections,
                expected_units=expected_units, landed_shas=cur_landed,
            )
            if not step_needed:
                break
            rollback_needed = True
            extra_ejections.extend(step_ejections)
            cur_new_ejections = [*cur_new_ejections, *step_ejections]
        if not rollback_needed:
            if isinstance(landed_shas, set) and cur_landed is not None:
                landed_shas.clear()
                landed_shas.update(cur_landed)
            _sync_cap_deferred_out(cap_deferred_out, preserved_cap_deferred, cur_replayed, replay_ejections)
            return cur_base, cur_replayed, replay_ejections
        extend_unique_ejections(replay_ejections, extra_ejections)
        if original_verified is not None:
            ejected_shas = {
                _normalize_sha(e.get("commit"))
                for e in replay_ejections
                if isinstance(e, Mapping) and str(e.get("commit") or "").strip()
            }
            deferred_shas = {_normalize_sha(s) for s in preserved_cap_deferred if _normalize_sha(s)}
            safe_input = [
                it for it in original_verified
                if _commit_sha_of(it) not in ejected_shas and _commit_sha_of(it) not in deferred_shas
            ]
        else:
            safe_input = safe_replayed
        if not safe_input:
            _reset_staging_to_main(staging_branch, main_sha, run_git, context="atomic rollback")
            if isinstance(landed_shas, set):
                landed_shas.clear()
            _sync_cap_deferred_out(cap_deferred_out, preserved_cap_deferred, (), replay_ejections)
            return main_sha, [], replay_ejections
        replay_kwargs: Dict[str, Any] = {**init_kwargs, "integration_ref": None, "has_unverified": True}
        if supports_landed_out and cur_landed is not None:
            cur_landed.clear()
            replay_kwargs["landed_shas_out"] = cur_landed
        else:
            replay_kwargs.pop("landed_shas_out", None)
        pass_cap_deferred: Optional[List[str]] = [] if "cap_deferred_out" in replay_kwargs else None
        if pass_cap_deferred is not None:
            replay_kwargs["cap_deferred_out"] = pass_cap_deferred
        cur_base, cur_replayed, cur_new_ejections = initialize_staging_branch_fn(
            staging_branch, main_sha, safe_input, run_git, **replay_kwargs,
        )
        if pass_cap_deferred:
            preserved_cap_deferred.extend(pass_cap_deferred)
        extend_unique_ejections(replay_ejections, cur_new_ejections)
        if cur_landed is not None and not supports_landed_out:
            cur_landed = {_commit_sha_of(it) for it in cur_replayed if _commit_sha_of(it)}
        cur_new_ejections = list(replay_ejections)
    _reset_staging_to_main(staging_branch, main_sha, run_git, context="bounded rollback")
    if isinstance(landed_shas, set):
        landed_shas.clear()
    _sync_cap_deferred_out(cap_deferred_out, preserved_cap_deferred, (), replay_ejections)
    return main_sha, [], replay_ejections


def _can_bridge_already_replayed_commits(run_git: Callable[[Sequence[str]], Any], main_sha: str, target_ref: Optional[str], *, already_replayed_shas: set[str], verified_count: int, commit_shas_count: int, isolated_unverified: Sequence[Any], unverified_integrated: Sequence[Any], batch_rewritten: bool = False, ancestor_ok: Optional[bool] = None) -> bool:
    """Allow fast-forward staging bridge when main_sha is an ancestor of target_ref and all pending commits verified."""
    if batch_rewritten or not already_replayed_shas or not target_ref or verified_count <= 0 or commit_shas_count <= 0 or verified_count != commit_shas_count or isolated_unverified or unverified_integrated:
        return False
    if ancestor_ok is None:
        ancestor_ok = _main_is_ancestor_of_target(run_git, main_sha, target_ref)
    return ancestor_ok


def _main_is_ancestor_of_target(run_git: Callable[[Sequence[str]], Any], main_sha: str, target_ref: Optional[str]) -> bool:
    """Fail-closed ancestry probe used by every bridge approval (never short-circuited away)."""
    if not target_ref:
        return False
    try:
        ancestor = run_git(["merge-base", "--is-ancestor", main_sha, str(target_ref)])
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(ancestor, "returncode", 1) == 0


def _reachable_commits_accounted(run_git: Callable[[Sequence[str]], Any], main_sha: str, target_sha: str, accounted: set[str]) -> bool:
    """Fail-Closed: every reachable commit in ``main_sha..target_sha`` must be audited or structural."""
    if not target_sha:
        return False
    try:
        listing = run_git(["rev-list", f"{main_sha}..{target_sha}"])
    except (OSError, subprocess.SubprocessError):
        return False
    if getattr(listing, "returncode", 1) != 0:
        return False
    reachable = {_normalize_sha(line) for line in str(getattr(listing, "stdout", "") or "").split() if line.strip()}
    return reachable <= accounted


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
    expected_target_sha: Optional[str] = None,
    structural_skip_shas: Sequence[str] = (),
    full_branch_fast_forward: bool = False,
) -> Optional[str]:
    """Return immutable target_sha for fast-forward staging init only when prepared SHAs match audited commit_shas (Fail-Closed)."""
    if commit_shas is None:
        _record_bridge_decision(bridge_state, "missing_audited_commit_shas")
        return None
    expected_shas = [_normalize_sha(sha) for sha in commit_shas]
    prepared_shas = [_commit_sha_of(item) for item in prepared_verified]
    effective_count = len(expected_shas) if commit_shas_count is None else commit_shas_count
    structural_shas = {_normalize_sha(sha) for sha in structural_skip_shas}
    batch_rewritten = (
        prepared_shas != expected_shas
        or len(prepared_shas) != effective_count
        or any(not sha for sha in prepared_shas)
    )
    # The target ref is resolved once to an immutable commit SHA and must equal the audited tip.
    # A branch ref that moved after the audit resolves to a new, unaudited tip and is refused.
    target_sha = ""
    if target_ref:
        resolved = run_git(["rev-parse", "--verify", "--quiet", f"{target_ref}^{{commit}}"])
        if getattr(resolved, "returncode", 1) == 0:
            target_sha = _normalize_sha(getattr(resolved, "stdout", ""))
    if expected_target_sha is not None:
        expected_target = _normalize_sha(expected_target_sha)
        target_is_audited = bool(target_sha) and bool(expected_target) and target_sha == expected_target
    else:
        # Direct callers without an audited-tip snapshot: accept only commits this audit
        # accounted for (the batch itself or an already-replayed commit).
        accounted = set(expected_shas) | {_normalize_sha(sha) for sha in already_replayed_shas}
        target_is_audited = bool(target_sha) and target_sha in accounted
    ancestor_ok = _main_is_ancestor_of_target(run_git, main_sha, target_sha or None)
    can_bridge_replayed = _can_bridge_already_replayed_commits(
        run_git,
        main_sha,
        target_sha or None,
        already_replayed_shas=already_replayed_shas,
        verified_count=len(prepared_verified),
        commit_shas_count=effective_count,
        isolated_unverified=isolated_unverified,
        unverified_integrated=unverified_integrated,
        batch_rewritten=batch_rewritten,
        ancestor_ok=ancestor_ok,
    )
    if batch_rewritten:
        skip_reason = "batch_rewritten"
    elif not target_ref or len(prepared_verified) <= 0 or effective_count <= 0:
        skip_reason = "invalid_bridge_inputs"
    elif not target_sha:
        skip_reason = "target_ref_unresolvable"
    elif not target_is_audited:
        skip_reason = "target_ref_moved"
    elif isolated_unverified or unverified_integrated:
        skip_reason = "unverified_commits_present"
    elif structural_shas and not full_branch_fast_forward:
        skip_reason = "structural_skips_require_linear_replay"
    elif structural_shas and not _reachable_commits_accounted(
        run_git, main_sha, target_sha,
        set(expected_shas) | structural_shas
        | {_normalize_sha(sha) for sha in already_replayed_shas},
    ):
        skip_reason = "unaccounted_reachable_commits"
    elif not ancestor_ok:
        skip_reason = "main_not_ancestor_of_target_ref"
    elif already_replayed_shas and not can_bridge_replayed:
        skip_reason = "already_replayed_guard_failed"
    else:
        skip_reason = None
    _record_bridge_decision(bridge_state, skip_reason)
    return None if skip_reason else target_sha


def _record_bridge_decision(bridge_state: Optional[Dict[str, Any]], skip_reason: Optional[str]) -> None:
    """Record the real decision: a None return is always skipped=True with an explicit reason."""
    if bridge_state is not None:
        bridge_state["skipped_bridge"] = skip_reason is not None
        bridge_state["skip_reason"] = skip_reason


def _is_deferred_unverified(item: Any) -> bool:
    """A deferral waits for sibling evidence; it is not an evidence failure."""
    return isinstance(item, Mapping) and (
        item.get("deferred") is True or item.get("transient") is True
    )


def _eject_isolated_unverified_prs(gh: Any, isolated_unverified: Sequence[Dict[str, Any]], today_branch: str) -> None:
    """Label isolated unverified integrated PRs when the GitHub client exposes eject_pr.

    Coalescing-deferred rows stay isolated (fail-closed) but never get a permanent label.
    """
    eject_fn = getattr(gh, "eject_pr", None)
    if not isolated_unverified or not callable(eject_fn):
        return
    supports_integrated = "is_integrated" in inspect.signature(eject_fn).parameters
    for uitem in isolated_unverified:
        if _is_deferred_unverified(uitem):
            continue
        from gh_transient_retry import is_transient_audit_record
        if is_transient_audit_record(uitem) or uitem.get("metadata_validation_error"):
            print(f"WARNING: skipping permanent ejection label for PR #{uitem.get('pr_number')} ({uitem.get('reason') or uitem.get('metadata_validation_error')})", file=sys.stderr)
            continue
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
