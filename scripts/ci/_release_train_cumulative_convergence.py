"""Fail-closed Cumulative Verified-Range Convergence for reconciled main-hotfix conflicts."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_cumulative_convergence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_cumulative_convergence", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import (
        extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state,
    )
    from scripts.ci._release_train_issue_bundle import (
        build_unified_atomic_units,
        collect_expected_atomic_units,
        find_tail_same_issue_shas,
    )
    from scripts.ci.release_train_issue_binding import _extract_repo_full_name
except ImportError:  # pragma: no cover
    from release_train_common import (  # type: ignore[no-redef]
        extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state,
    )
    from _release_train_issue_bundle import (  # type: ignore[no-redef]
        build_unified_atomic_units,
        collect_expected_atomic_units,
        find_tail_same_issue_shas,
    )
    from release_train_issue_binding import _extract_repo_full_name  # type: ignore[no-redef]

CUMULATIVE_CONVERGENCE_ENV_VAR = "AIMBA_CUMULATIVE_CONVERGENCE_MAX_COMMITS"
CUMULATIVE_CONVERGENCE_MAX_CAP = 500
HARD_NON_CONVERGEABLE_LABELS = frozenset({
    "do-not-merge",
    "needs-owner-triage",
    "owner-reject",
    "owner-rejected",
})
SOFT_EJECTION_LABELS = frozenset({
    "release-ejected",
    "release-train-ejected",
})
_MAIN_HOTFIX_CONFLICT_REASON = "cherry_pick_conflict_after_main_hotfix"
_COVERED_CONVERGENCE_EJECTION_REASONS = frozenset({
    _MAIN_HOTFIX_CONFLICT_REASON,
    "cherry_pick_blocked_by_missing_ancestor",
})
_COVERED_CONVERGENCE_EJECTION_PREFIXES = (
    "attested_pair_ejected_atomic_rollback:",
    "attested_pair_a_ejected_atomic_rollback:",
    "atomic_unit_sibling_failed_rollback:",
)
_CANDIDATE_MAIN_REFS = ("refs/remotes/origin/main", "refs/heads/main")
_STRICT_UINT_RE = re.compile(r"^[0-9]+$")
_GITHUB_ISSUE_URL_REPO_RE = re.compile(r"^https?://github\.com/([^/\s]+/[^/\s]+)/issues/\d+", re.IGNORECASE)


def parse_cumulative_convergence_max_commits(env_value: Optional[str] = None) -> int:
    """Parse bounded AIMBA_CUMULATIVE_CONVERGENCE_MAX_COMMITS in [0, 500]; 0 disables."""
    raw = os.environ.get(CUMULATIVE_CONVERGENCE_ENV_VAR) if env_value is None else env_value
    if raw is None:
        return 0
    if not isinstance(raw, str):
        raise ValueError(f"{CUMULATIVE_CONVERGENCE_ENV_VAR} must be a string, got {type(raw).__name__}")
    text = raw.strip()
    if not text:
        return 0
    if _STRICT_UINT_RE.fullmatch(text) is None:
        raise ValueError(
            f"{CUMULATIVE_CONVERGENCE_ENV_VAR} must be an integer in [0, {CUMULATIVE_CONVERGENCE_MAX_CAP}], got {raw!r}"
        )
    value = int(text)
    if value > CUMULATIVE_CONVERGENCE_MAX_CAP:
        raise ValueError(
            f"{CUMULATIVE_CONVERGENCE_ENV_VAR} must be in [0, {CUMULATIVE_CONVERGENCE_MAX_CAP}], got {value}"
        )
    return value


def _norm_sha(value: Any) -> str:
    return str(value or "").strip().lower()


def _extract_item_sha(item: Any) -> str:
    if isinstance(item, str):
        return _norm_sha(item)
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    if isinstance(commit, Mapping):
        return _norm_sha(commit.get("sha"))
    return _norm_sha(item.get("commit_sha") or item.get("sha") or commit)


def _collect_shas_from_records(*sources: Sequence[Any]) -> set[str]:
    result: set[str] = set()
    for source in sources:
        for entry in source or ():
            sha = _extract_item_sha(entry)
            if sha:
                result.add(sha)
    return result


def _is_convergeable_pr_meta(meta: Mapping[str, Any], attested_by_pr: Any) -> bool:
    labels = extract_pr_label_names(meta, missing_ok=False)
    if labels is None or owner_reject_isolation_comment_state(meta) is not False:
        return False
    label_set = set(labels)
    if label_set & HARD_NON_CONVERGEABLE_LABELS:
        return False
    if (label_set & SOFT_EJECTION_LABELS) and not is_positive_int(attested_by_pr):
        return False
    return True


def _is_convergeable_verified_item(sha: str, item: Any) -> bool:
    if not is_hex40(sha) or not isinstance(item, Mapping) or item.get("metadata_validation_error"):
        return False
    item_sha = _extract_item_sha(item)
    if item_sha and item_sha != sha:
        return False
    meta = item.get("pr_meta")
    if isinstance(meta, Mapping):
        return _is_convergeable_pr_meta(meta, item.get("attested_by_pr"))
    return (
        item.get("pr_number") is None
        and item.get("confirmed_bare_commit") is True
        and is_positive_int(item.get("attested_by_pr"))
    )


def _build_closure_maps(
    verified_map: Mapping[str, Mapping[str, Any]],
    expected_units: Optional[Mapping[str, Collection[str]]],
) -> Tuple[Dict[str, set[str]], Dict[int, set[str]]]:
    unit_members: Dict[str, set[str]] = {}
    for uid, members in (expected_units or {}).items():
        clean_uid = str(uid or "").strip()
        if clean_uid:
            unit_members[clean_uid] = {_norm_sha(s) for s in members if _norm_sha(s)}
    attestor_targets: Dict[int, set[str]] = {}
    for sha, item in verified_map.items():
        uid = str(item.get("atomic_unit_id") or "").strip()
        if uid:
            unit_members.setdefault(uid, set()).add(sha)
        attestor = item.get("attested_by_pr")
        if is_positive_int(attestor):
            attestor_targets.setdefault(int(attestor), set()).add(sha)
    return unit_members, attestor_targets


def _find_first_unclosed_index(
    prefix: Sequence[Tuple[str, Mapping[str, Any]]],
    already_replayed: set[str],
    unit_members: Mapping[str, set[str]],
    attestor_targets: Mapping[int, set[str]],
) -> Optional[int]:
    covered_shas = already_replayed | {sha for sha, _ in prefix}
    prefix_prs = {
        int(it["pr_number"]) for _, it in prefix if is_positive_int(it.get("pr_number"))
    }
    for idx, (_, item) in enumerate(prefix):
        uid = str(item.get("atomic_unit_id") or "").strip()
        if uid and not unit_members.get(uid, set()).issubset(covered_shas):
            return idx
        attestor = item.get("attested_by_pr")
        if is_positive_int(attestor) and int(attestor) not in prefix_prs:
            return idx
        pr_num = item.get("pr_number")
        if is_positive_int(pr_num) and not attestor_targets.get(int(pr_num), set()).issubset(covered_shas):
            return idx
    return None


def _scan_verified_prefix_candidates(
    raw_commit_shas: Sequence[str],
    already_replayed: set[str],
    blocking: set[str],
    verified_map: Mapping[str, Mapping[str, Any]],
) -> List[Tuple[str, Mapping[str, Any]]]:
    candidates: List[Tuple[str, Mapping[str, Any]]] = []
    for raw_sha in raw_commit_shas:
        sha = _norm_sha(raw_sha)
        if not is_hex40(sha):
            break
        if sha in already_replayed:
            continue
        if sha in blocking or sha not in verified_map:
            break
        item = verified_map[sha]
        if not _is_convergeable_verified_item(sha, item):
            break
        candidates.append((sha, item))
    return candidates


def select_verified_convergence_prefix(
    raw_commit_shas: Sequence[str],
    already_replayed_shas: Collection[str],
    verified_by_sha: Mapping[str, Mapping[str, Any]],
    *,
    blocking_shas: Collection[str] = (),
    max_commits: int,
    expected_units: Optional[Mapping[str, Collection[str]]] = None,
) -> Optional[List[Dict[str, Any]]]:
    """Select the longest strictly verified, atomically closed prefix within max_commits."""
    if not is_positive_int(max_commits):
        return None
    already_replayed = {_norm_sha(s) for s in already_replayed_shas if _norm_sha(s)}
    blocking = {_norm_sha(s) for s in blocking_shas if _norm_sha(s)}
    verified_map = {
        _norm_sha(k): v
        for k, v in verified_by_sha.items()
        if is_hex40(_norm_sha(k)) and isinstance(v, Mapping)
    }
    candidates = _scan_verified_prefix_candidates(raw_commit_shas, already_replayed, blocking, verified_map)
    unit_members, attestor_targets = _build_closure_maps(verified_map, expected_units)
    while candidates:
        cut_idx = _find_first_unclosed_index(candidates, already_replayed, unit_members, attestor_targets)
        if cut_idx is None:
            break
        candidates = candidates[:cut_idx]
    if not candidates or len(candidates) > max_commits:
        return None
    return [dict(item) for _, item in candidates]


def _first_stdout_line(proc: Any) -> str:
    text = str(getattr(proc, "stdout", "") or "")
    for line in text.splitlines():
        stripped = line.strip().lower()
        if stripped:
            return stripped
    return ""


def _run_git_hex40(run_git: Callable[[Sequence[str]], Any], args: Sequence[str]) -> Optional[str]:
    try:
        proc = run_git(args)
    except (OSError, subprocess.SubprocessError, RuntimeError):
        return None
    if getattr(proc, "returncode", 1) != 0:
        return None
    sha = _first_stdout_line(proc)
    return sha if is_hex40(sha) else None


def _rev_parse_commit(run_git: Callable[[Sequence[str]], Any], ref: str) -> Optional[str]:
    return _run_git_hex40(run_git, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])


def resolve_live_main_ref(run_git: Callable[[Sequence[str]], Any]) -> Optional[str]:
    """Return the authoritative live main ref if present in the repo, else None."""
    for candidate in _CANDIDATE_MAIN_REFS:
        if _rev_parse_commit(run_git, candidate) is not None:
            return candidate
    return None


def _verify_main_unchanged(
    run_git: Callable[[Sequence[str]], Any],
    resolved_main: str,
    expected_main_sha: Optional[str],
    main_ref: Optional[str],
) -> bool:
    if expected_main_sha and _rev_parse_commit(run_git, expected_main_sha) != resolved_main:
        return False
    if main_ref and _rev_parse_commit(run_git, main_ref) != resolved_main:
        return False
    return True


def _build_convergence_commit_message(
    prefix_items: Sequence[Mapping[str, Any]],
    target_sha: str,
) -> Optional[str]:
    shas: List[str] = []
    for item in prefix_items:
        sha = _extract_item_sha(item)
        if not is_hex40(sha):
            return None
        shas.append(sha)
    header = f"chore(release-train): cumulative verified-range convergence ({len(shas)} commits up to {target_sha[:12]})"
    footers = "\n".join(f"(cherry picked from commit {sha})" for sha in shas)
    return f"{header}\n\n{footers}\n"


def _resolve_rollback_target(
    run_git: Callable[[Sequence[str]], Any],
    resolved_main: str,
    rollback_sha: Optional[str],
) -> Optional[str]:
    raw = str(rollback_sha or "").strip()
    if not raw:
        return resolved_main
    return _rev_parse_commit(run_git, raw)


def _checkout_and_verify_staging(
    run_git: Callable[[Sequence[str]], Any],
    staging_branch: str,
    new_commit: str,
    rollback_target: str,
) -> bool:
    try:
        co_proc = run_git(["checkout", "-B", staging_branch, new_commit])
        if getattr(co_proc, "returncode", 1) == 0 and _rev_parse_commit(run_git, "HEAD") == new_commit:
            return True
    except (OSError, subprocess.SubprocessError, RuntimeError):
        pass
    try:
        rb_proc = run_git(["checkout", "-B", staging_branch, rollback_target])
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        raise RuntimeError(
            f"Cumulative convergence rollback failed for {staging_branch} -> {rollback_target[:12]}: {exc}"
        ) from exc
    if (
        getattr(rb_proc, "returncode", 1) != 0
        or _rev_parse_commit(run_git, staging_branch) != rollback_target
        or _rev_parse_commit(run_git, "HEAD") != rollback_target
    ):
        raise RuntimeError(
            f"Cumulative convergence rollback verification failed for {staging_branch} -> {rollback_target[:12]}"
        )
    return False


def try_cumulative_verified_range_merge(
    staging_branch: str,
    main_sha: str,
    prefix_items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    expected_main_sha: Optional[str] = None,
    main_ref: Optional[str] = None,
    rollback_sha: Optional[str] = None,
) -> Optional[str]:
    """Build a single-parent convergence commit via merge-tree + commit-tree, fail-closed."""
    if not staging_branch or not prefix_items:
        return None
    resolved_main = _rev_parse_commit(run_git, main_sha)
    if not resolved_main or not _verify_main_unchanged(run_git, resolved_main, expected_main_sha, main_ref):
        return None
    rollback_target = _resolve_rollback_target(run_git, resolved_main, rollback_sha)
    if not rollback_target:
        return None
    target_sha = _extract_item_sha(prefix_items[-1])
    if not is_hex40(target_sha) or _rev_parse_commit(run_git, target_sha) != target_sha:
        return None
    msg = _build_convergence_commit_message(prefix_items, target_sha)
    if msg is None:
        return None
    tree_sha = _run_git_hex40(run_git, ["merge-tree", "--write-tree", "--no-messages", resolved_main, target_sha])
    if not tree_sha:
        return None
    new_commit = _run_git_hex40(
        run_git,
        [
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "commit-tree", tree_sha, "-p", resolved_main, "-m", msg,
        ],
    )
    if not new_commit or not _verify_main_unchanged(run_git, resolved_main, expected_main_sha, main_ref):
        return None
    if not _checkout_and_verify_staging(run_git, staging_branch, new_commit, rollback_target):
        return None
    print(
        f"[release-train] event=cumulative_verified_range_converged count={len(prefix_items)} "
        f"target_sha={target_sha[:12]} tree_sha={tree_sha[:12]} main_sha={resolved_main[:12]}",
        file=sys.stderr,
        flush=True,
    )
    return new_commit


def _repo_from_closing_ref(ref: Any) -> str:
    if not isinstance(ref, Mapping):
        return ""
    if "repository" in ref:
        repo = _extract_repo_full_name(ref.get("repository"))
        if repo:
            return repo
    raw_url = ref.get("url")
    if isinstance(raw_url, str):
        match = _GITHUB_ISSUE_URL_REPO_RE.match(raw_url.strip())
        if match:
            return match.group(1).lower()
    return ""


def _infer_repo_name_from_items(items: Sequence[Any]) -> str:
    for item in items:
        meta = item.get("pr_meta") if isinstance(item, Mapping) else None
        refs = meta.get("closingIssuesReferences") if isinstance(meta, Mapping) else None
        if not isinstance(refs, list):
            continue
        for ref in refs:
            repo = _repo_from_closing_ref(ref)
            if repo:
                return repo
    return ""


def _collect_beyond_cap_blockers(
    verified_items: Sequence[Mapping[str, Any]],
    beyond_cap_shas: Sequence[str],
    effective_repo: str,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    get_pr_meta: Optional[Callable[[int], Any]],
) -> Tuple[List[Dict[str, Any]], set[int]]:
    if not (effective_repo and beyond_cap_shas):
        return [], set()
    matched_shas, blocked_issues = find_tail_same_issue_shas(
        verified_items, beyond_cap_shas, resolve_pr_num, get_pr_meta, effective_repo,
    )
    extra_blockers: List[Dict[str, Any]] = []
    for sha in matched_shas:
        node: Dict[str, Any] = {"commit": {"sha": sha}}
        if resolve_pr_num is not None:
            try:
                pr_num = resolve_pr_num(sha)
            except Exception:
                pr_num = None
            if is_positive_int(pr_num):
                node["pr_number"] = int(pr_num)
        extra_blockers.append(node)
    return extra_blockers, blocked_issues


def _merge_expected_units(
    expected_units: Optional[Mapping[str, Collection[str]]],
    surviving: Sequence[Mapping[str, Any]],
) -> Dict[str, frozenset[str]]:
    merged: Dict[str, frozenset[str]] = {
        str(uid).strip(): frozenset(_norm_sha(s) for s in members if _norm_sha(s))
        for uid, members in (expected_units or {}).items()
        if str(uid or "").strip()
    }
    for uid, members in collect_expected_atomic_units(surviving).items():
        merged[uid] = frozenset((*merged.get(uid, ()), *members))
    return merged


def _rebuild_atomic_units_after_tail_extension(
    verified_by_sha: Dict[str, Mapping[str, Any]],
    blocking_pool: Sequence[Any],
    blocking_shas: set[str],
    expected_units: Optional[Mapping[str, Collection[str]]],
    beyond_cap_shas: Sequence[str],
    *,
    repo_name: str = "",
    get_pr_meta: Optional[Callable[[int], Any]] = None,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None,
) -> Dict[str, frozenset[str]]:
    prev_units = {sha: str(item.get("atomic_unit_id") or "").strip() for sha, item in verified_by_sha.items()}
    effective_repo = str(repo_name or "").strip() or _infer_repo_name_from_items((*verified_by_sha.values(), *blocking_pool))
    extra_blockers, blocked_issues = _collect_beyond_cap_blockers(
        list(verified_by_sha.values()), beyond_cap_shas, effective_repo, resolve_pr_num, get_pr_meta,
    )
    surviving, deferred = build_unified_atomic_units(
        list(verified_by_sha.values()), [*blocking_pool, *extra_blockers], effective_repo,
        blocked_issues=blocked_issues, get_pr_meta=get_pr_meta,
    )
    for item in deferred:
        sha = _extract_item_sha(item)
        if is_hex40(sha):
            verified_by_sha.pop(sha, None)
            blocking_shas.add(sha)
    for item in surviving:
        sha = _extract_item_sha(item)
        if not is_hex40(sha):
            continue
        prev_uid = prev_units.get(sha, "")
        if not effective_repo and prev_uid and not prev_uid.startswith("unit:solo:") and str(item.get("atomic_unit_id") or "").startswith("unit:solo:"):
            item["atomic_unit_id"] = prev_uid
        verified_by_sha[sha] = item
    return _merge_expected_units(expected_units, surviving)


def _partition_pending_tail_shas(
    raw_commit_shas: Sequence[str],
    already_replayed: set[str],
    verified_by_sha: Mapping[str, Mapping[str, Any]],
    blocking_shas: set[str],
    max_commits: int,
) -> Tuple[List[str], List[str]]:
    pending = [_norm_sha(s) for s in raw_commit_shas if _norm_sha(s) and _norm_sha(s) not in already_replayed]
    unaudited = [s for s in pending[:max_commits] if s not in verified_by_sha and s not in blocking_shas]
    beyond_cap = [s for s in pending[max_commits:] if is_hex40(s) and s not in verified_by_sha]
    return unaudited, beyond_cap


def _extend_verified_map_from_tail(
    raw_commit_shas: Sequence[str],
    already_replayed: set[str],
    verified_by_sha: Dict[str, Mapping[str, Any]],
    blocking_shas: set[str],
    max_commits: int,
    run_audit_fn: Optional[Callable[[Sequence[str]], Any]],
) -> Tuple[bool, List[Any], List[str]]:
    unaudited, beyond_cap_shas = _partition_pending_tail_shas(
        raw_commit_shas, already_replayed, verified_by_sha, blocking_shas, max_commits,
    )
    if run_audit_fn is None or not unaudited:
        return False, [], beyond_cap_shas
    try:
        more_verified, more_unverified = run_audit_fn(unaudited)
    except Exception:
        return False, [], beyond_cap_shas
    added_verified = False
    for item in more_verified or ():
        sha = _extract_item_sha(item)
        if is_hex40(sha):
            verified_by_sha[sha] = item
            added_verified = True
    tail_unverified = list(more_unverified or ())
    blocking_shas.update(_collect_shas_from_records(tail_unverified))
    return bool(added_verified or tail_unverified), tail_unverified, beyond_cap_shas


def _collect_hotfix_ejection_shas(replay_ejections: Sequence[Mapping[str, Any]]) -> set[str]:
    shas = {
        _extract_item_sha(ej)
        for ej in replay_ejections
        if isinstance(ej, Mapping) and ej.get("reason") == _MAIN_HOTFIX_CONFLICT_REASON
    }
    shas.discard("")
    return shas


def _index_verified_items(*sources: Sequence[Mapping[str, Any]]) -> Dict[str, Mapping[str, Any]]:
    indexed: Dict[str, Mapping[str, Any]] = {}
    for source in sources:
        for item in source:
            sha = _extract_item_sha(item)
            if is_hex40(sha):
                indexed[sha] = item
    return indexed


def _is_covered_convergence_ejection_reason(reason: Any) -> bool:
    if not isinstance(reason, str):
        return False
    return reason in _COVERED_CONVERGENCE_EJECTION_REASONS or reason.startswith(
        _COVERED_CONVERGENCE_EJECTION_PREFIXES
    )


def _filter_covered_hotfix_ejections(
    replay_ejections: Sequence[Dict[str, Any]],
    covered_shas: set[str],
) -> List[Dict[str, Any]]:
    return [
        ej for ej in replay_ejections
        if not (
            isinstance(ej, Mapping)
            and _is_covered_convergence_ejection_reason(ej.get("reason"))
            and _extract_item_sha(ej) in covered_shas
        )
    ]


def _finalize_convergence_success(
    new_commit: str,
    prefix_items: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Dict[str, Any]],
    covered_shas: set[str],
    batch_state: Optional[Dict[str, Any]],
    convergence_ref_out: Optional[List[str]],
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    converged_replayed = [{**it, "replayed_sha": new_commit} for it in prefix_items]
    remaining_ejections = _filter_covered_hotfix_ejections(replay_ejections, covered_shas)
    if batch_state is not None:
        batch_state["selected_commits"] = len(converged_replayed)
        batch_state["cumulative_verified_range_converged"] = True
    if convergence_ref_out is not None:
        convergence_ref_out[:] = []
    return new_commit, converged_replayed, remaining_ejections


def maybe_apply_cumulative_verified_range_convergence(
    staging_branch: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: Collection[str],
    integration_base_sha: str,
    replayed_integrated: List[Dict[str, Any]],
    replay_ejections: List[Dict[str, Any]],
    *,
    run_git: Callable[[Sequence[str]], Any],
    prepared_before_truncation: Sequence[Mapping[str, Any]],
    remaining_isolated: Sequence[Any],
    remaining_unverified: Sequence[Any],
    batch_state: Optional[Dict[str, Any]],
    expected_units: Optional[Mapping[str, Collection[str]]] = None,
    run_audit_fn: Optional[Callable[[Sequence[str]], Any]] = None,
    convergence_ref_out: Optional[List[str]] = None,
    main_ref: Optional[str] = None,
    repo_name: str = "",
    get_pr_meta: Optional[Callable[[int], Any]] = None,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None,
) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Wire-in helper for _initialize_and_top_up_staging_branch; fail-closed and zero-CC-impact."""
    max_commits = parse_cumulative_convergence_max_commits()
    hotfix_shas = _collect_hotfix_ejection_shas(replay_ejections)
    if max_commits <= 0 or not hotfix_shas:
        return integration_base_sha, replayed_integrated, replay_ejections
    already_replayed = {_norm_sha(s) for s in already_replayed_shas if _norm_sha(s)}
    verified_by_sha = _index_verified_items(prepared_before_truncation, replayed_integrated)
    blocked_ledger = (batch_state or {}).get("blocked_attestor_ledger") or ()
    blocking_shas = _collect_shas_from_records(remaining_isolated, remaining_unverified, blocked_ledger)
    tail_extended, tail_unverified, beyond_cap_shas = _extend_verified_map_from_tail(
        raw_commit_shas, already_replayed, verified_by_sha, blocking_shas, max_commits, run_audit_fn,
    )
    effective_expected_units = expected_units
    if tail_extended:
        effective_expected_units = _rebuild_atomic_units_after_tail_extension(
            verified_by_sha,
            [*remaining_isolated, *remaining_unverified, *blocked_ledger, *tail_unverified],
            blocking_shas, expected_units, beyond_cap_shas,
            repo_name=repo_name, get_pr_meta=get_pr_meta, resolve_pr_num=resolve_pr_num,
        )
    prefix_items = select_verified_convergence_prefix(
        raw_commit_shas, already_replayed, verified_by_sha,
        blocking_shas=blocking_shas, max_commits=max_commits, expected_units=effective_expected_units,
    )
    covered_shas = {_extract_item_sha(it) for it in (prefix_items or ())}
    if not prefix_items or not (covered_shas & hotfix_shas):
        return integration_base_sha, replayed_integrated, replay_ejections
    new_commit = try_cumulative_verified_range_merge(
        staging_branch, main_sha, prefix_items, run_git,
        expected_main_sha=main_sha, main_ref=main_ref, rollback_sha=integration_base_sha,
    )
    if new_commit is None:
        return integration_base_sha, replayed_integrated, replay_ejections
    return _finalize_convergence_success(
        new_commit, prefix_items, replay_ejections, covered_shas, batch_state, convergence_ref_out,
    )
