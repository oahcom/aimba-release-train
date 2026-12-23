"""Unified post-commit convergence planner and guardrails (Issue #324).

Treats both preservation attestation and revert cancellation as the same
`(prior commit A, subsequent compliant PR B)` convergence model via
`aimba-retroactive-attestation`. Pure-function kernel; I/O scanners live in
`release_train_convergence_evidence` and are re-exported here for compatibility.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_convergence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_convergence", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import is_hex40, is_positive_int
except ImportError:  # pragma: no cover
    from release_train_common import is_hex40, is_positive_int  # type: ignore[no-redef]

_CONVERGENCE_ACTIONS = frozenset({"attest", "revert", "escalate"})
_REVERT_SUBJECT_RE = re.compile(r"^(?:revert\b|chore\(revert\)|chore\(convergence\))", re.IGNORECASE)
DEFAULT_MAX_CONVERGENCE_ATTEMPTS = 2
HARD_NON_CONVERGEABLE_LABELS = frozenset({
    "do-not-merge",
    "owner-reject",
    "owner-rejected",
    "needs-owner-triage",
})
_BLOCKED_CONVERGENCE_LABELS = frozenset({
    "release-ejected",
    "release-train-ejected",
    "needs-owner-triage",
    "owner-reject",
    "owner-rejected",
})


@dataclass(frozen=True)
class BlockingAncestor:
    sha: str
    pr_number: Optional[int]
    subject: str
    downstream_prs: Tuple[int, ...]
    overlapping_files: Tuple[str, ...]
    labels: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ConvergenceDecision:
    action: str  # "attest" | "revert" | "escalate"
    target_sha: str
    target_pr: Optional[int]
    reason: str
    attested_commits: Tuple[str, ...] = ()


def build_convergence_attestation_block(
    attested_commits: Sequence[str],
    *,
    reason: str,
) -> str:
    """Build a strict Fail-Closed `aimba-retroactive-attestation` HTML comment block."""
    clean_reason = " ".join(str(reason or "").split()).strip()
    if not clean_reason:
        raise ValueError("convergence attestation reason must be non-empty")
    normalized: List[str] = []
    for raw in attested_commits:
        sha = str(raw or "").strip().lower()
        if not is_hex40(sha):
            raise ValueError(f"invalid 40-char lowercase hex commit SHA: {raw!r}")
        if sha not in normalized:
            normalized.append(sha)
    if not normalized:
        raise ValueError("attested_commits must not be empty")
    payload = {"version": 1, "attested_commits": normalized, "reason": clean_reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))} -->"


def _is_blocked_candidate(
    pr_number: Optional[int],
    labels: Collection[str],
    skip_shas: Collection[str],
    sha: str,
) -> bool:
    if sha in skip_shas:
        return False
    if pr_number is None:
        return True
    return any(lb in _BLOCKED_CONVERGENCE_LABELS for lb in labels)


def find_blocking_ancestors(
    commits: Sequence[Mapping[str, Any]],
    downstream_blocked_prs: Collection[int],
    *,
    labels_by_pr: Optional[Mapping[int, Sequence[str]]] = None,
    ignore_shas: Collection[str] = (),
) -> List[BlockingAncestor]:
    """Identify earlier blocked/bare commits overlapping files with `missing_ancestor` downstream PRs."""
    downstream_set = {int(n) for n in downstream_blocked_prs}
    if not (commits and downstream_set):
        return []
    skip_shas = {str(s).strip().lower() for s in ignore_shas if s}
    acc: Dict[str, Dict[str, Any]] = {}
    for idx, commit in enumerate(commits):
        pr_num = commit.get("pr_number")
        if pr_num not in downstream_set:
            continue
        cur_files = set(commit.get("files") or ())
        if not cur_files:
            continue
        for prev in commits[:idx]:
            prev_pr = prev.get("pr_number")
            if prev_pr in downstream_set:
                continue
            prev_sha = str(prev.get("sha") or "").strip().lower()
            prev_labels = tuple((labels_by_pr or {}).get(prev_pr, ())) if prev_pr is not None else ()
            if not _is_blocked_candidate(prev_pr, prev_labels, skip_shas, prev_sha):
                continue
            overlap = cur_files & set(prev.get("files") or ())
            if not overlap:
                continue
            entry = acc.setdefault(prev_sha, {
                "pr_number": prev_pr,
                "subject": str(prev.get("subject") or ""),
                "downstream": set(),
                "files": set(),
                "labels": prev_labels,
            })
            entry["downstream"].add(int(pr_num))
            entry["files"].update(overlap)
    results = [
        BlockingAncestor(
            sha=sha,
            pr_number=info["pr_number"],
            subject=info["subject"],
            downstream_prs=tuple(sorted(info["downstream"])),
            overlapping_files=tuple(sorted(info["files"])),
            labels=info["labels"],
        )
        for sha, info in acc.items()
    ]
    results.sort(key=lambda item: (-len(item.downstream_prs), item.pr_number or 0, item.sha))
    return results


def validate_convergence_decision(decision: ConvergenceDecision) -> Tuple[bool, str]:
    """Fail-Closed validation of an AI convergence decision (`attest` | `revert` | `escalate`)."""
    if decision.action not in _CONVERGENCE_ACTIONS:
        return False, f"unsupported convergence action: {decision.action!r}"
    sha = str(decision.target_sha or "").strip().lower()
    if not is_hex40(sha):
        return False, f"invalid target_sha: {decision.target_sha!r}"
    if not str(decision.reason or "").strip():
        return False, "convergence decision reason must be non-empty"
    if decision.action in ("attest", "revert"):
        attested = tuple(str(s).strip().lower() for s in decision.attested_commits)
        if sha not in attested:
            return False, f"{decision.action} decision must include target_sha {sha[:12]} in attested_commits"
        if any(not is_hex40(s) for s in attested):
            return False, "attested_commits contains invalid 40-char lowercase hex SHA"
    return True, "ok"


def check_convergence_guardrails(
    decision: ConvergenceDecision,
    *,
    target_subject: str = "",
    prior_attempts: int = 0,
    max_attempts: int = DEFAULT_MAX_CONVERGENCE_ATTEMPTS,
    has_inflight_pr: bool = False,
) -> Tuple[bool, str]:
    """Enforce idempotency, retry cap, and anti-ping-pong revert guardrails (Fail-Closed)."""
    ok, reason = validate_convergence_decision(decision)
    if not ok:
        return False, reason
    if decision.action == "escalate":
        return True, "escalate_allowed"
    if has_inflight_pr:
        return False, "inflight_convergence_pr_exists"
    if prior_attempts >= max(1, int(max_attempts)):
        return False, f"max_convergence_attempts_reached ({prior_attempts}/{max_attempts})"
    if decision.action == "revert" and _REVERT_SUBJECT_RE.search(str(target_subject or "").strip()):
        return False, "refusing_recursive_auto_revert_of_revert_commit"
    return True, "ok"


def _prune_orphaned_attested_items(
    active: List[Dict[str, Any]],
    extra_by_pr: Dict[int, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[int, Dict[str, Any]]]:
    """Iteratively defer items whose attestor PR is missing from both active and extra pools."""
    deferred: List[Dict[str, Any]] = []
    active_by_pr: Dict[int, Dict[str, Any]] = {}
    while True:
        active_by_pr = {
            int(item["pr_number"]): item for item in active if is_positive_int(item.get("pr_number"))
        }
        next_active: List[Dict[str, Any]] = []
        changed = False
        for item in active:
            attestor_pr = item.get("attested_by_pr")
            if not is_positive_int(attestor_pr) or attestor_pr in active_by_pr or attestor_pr in extra_by_pr:
                next_active.append(item)
            else:
                deferred.append(item)
                changed = True
        for pr_num in list(extra_by_pr):
            attestor_pr = extra_by_pr[pr_num].get("attested_by_pr")
            if is_positive_int(attestor_pr) and attestor_pr not in active_by_pr and attestor_pr not in extra_by_pr:
                extra_by_pr.pop(pr_num, None)
                changed = True
        active = next_active
        if not changed:
            break
    return active, deferred, active_by_pr


def bundle_attested_convergence_pairs(
    batch_verified: Sequence[Mapping[str, Any]],
    extra_verified: Sequence[Mapping[str, Any]] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Ensure every retroactively attested commit A is bundled atomically with its attestor B."""
    extra_by_pr = {
        int(item["pr_number"]): dict(item)
        for item in extra_verified
        if is_positive_int(item.get("pr_number"))
    }
    active, deferred, active_by_pr = _prune_orphaned_attested_items(
        [dict(item) for item in batch_verified], extra_by_pr,
    )
    kept: List[Dict[str, Any]] = list(active)
    pulled_prs: List[int] = []
    queue: List[Dict[str, Any]] = list(active)
    while queue:
        item = queue.pop(0)
        attestor_pr = item.get("attested_by_pr")
        if (
            is_positive_int(attestor_pr)
            and attestor_pr not in active_by_pr
            and attestor_pr in extra_by_pr
            and attestor_pr not in pulled_prs
        ):
            pulled_prs.append(attestor_pr)
            queue.append(extra_by_pr[attestor_pr])
    for pr_num in pulled_prs:
        kept.append(extra_by_pr[pr_num])
    return kept, deferred


def _rollback_entry(item: Mapping[str, Any], reason: str) -> Dict[str, Any]:
    commit_obj = item.get("commit")
    csha = str(commit_obj.get("sha") if isinstance(commit_obj, Mapping) else commit_obj or "")
    entry: Dict[str, Any] = {
        "number": item.get("pr_number"),
        "commit": csha,
        "reason": reason,
        "transient": True,
    }
    attestor = item.get("attested_by_pr")
    if is_positive_int(attestor):
        entry["attested_by_pr"] = attestor
    return entry


def _item_commit_sha(item: Mapping[str, Any]) -> str:
    commit_obj = item.get("commit")
    raw = commit_obj.get("sha") if isinstance(commit_obj, Mapping) else commit_obj
    return str(raw or "").strip().lower()


def _norm_sha_set(values: Optional[Collection[Any]]) -> set[str]:
    return {sha for v in (values or ()) if (sha := str(v or "").strip().lower())}


def resolve_landed_attestor_prs(
    original_verified: Optional[Sequence[Mapping[str, Any]]],
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    landed_shas: Optional[Collection[str]] = None,
) -> set[int]:
    """Return PR numbers whose every verified commit is landed and none is ejected."""
    if not original_verified or not landed_shas:
        return set()
    replayed_shas = {sha for item in replayed_integrated if (sha := _item_commit_sha(item))}
    effective_landed = replayed_shas | _norm_sha_set(landed_shas)
    ejected_shas = _norm_sha_set([e.get("commit") for e in replay_ejections])
    ejected_prs = {
        int(e["number"]) for e in replay_ejections if is_positive_int(e.get("number"))
    }
    replayed_prs = {int(it["pr_number"]) for it in replayed_integrated if is_positive_int(it.get("pr_number"))}
    commits_by_pr: Dict[int, set[str]] = {}
    attestor_deps: Dict[int, set[int]] = {}
    malformed_prs: set[int] = set()
    for item in original_verified:
        pr_num = item.get("pr_number")
        if not is_positive_int(pr_num):
            continue
        sha = _item_commit_sha(item)
        if not sha:
            malformed_prs.add(int(pr_num))
            continue
        commits_by_pr.setdefault(int(pr_num), set()).add(sha)
        att_pr = item.get("attested_by_pr")
        if is_positive_int(att_pr):
            attestor_deps.setdefault(int(pr_num), set()).add(int(att_pr))
    landed = {
        pr_num for pr_num, shas in commits_by_pr.items()
        if pr_num not in ejected_prs and pr_num not in malformed_prs and shas
        and all(s in effective_landed and s not in ejected_shas for s in shas)
    }
    return _prune_broken_landed_attestors(landed, replayed_prs, ejected_prs, attestor_deps)


def _prune_broken_landed_attestors(
    landed: set[int], replayed_prs: set[int], ejected_prs: set[int], attestor_deps: Mapping[int, set[int]],
) -> set[int]:
    while True:
        valid = replayed_prs | landed
        bad = {p for p in landed if any(d in ejected_prs or d not in valid for d in attestor_deps.get(p, ()))}
        if not bad:
            return landed
        landed -= bad


def enforce_replayed_pair_atomicity(
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    *,
    expected_units: Optional[Mapping[str, Collection[str]]] = None,
    landed_shas: Optional[Collection[str]] = None,
    landed_prs: Optional[Collection[int]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """Ensure atomic (A, B) and unified atomic_unit_id replay in a single fixed-point step."""
    replayed_prs = {
        int(item["pr_number"]) for item in replayed_integrated if is_positive_int(item.get("pr_number"))
    }
    if landed_prs:
        replayed_prs |= {int(pr) for pr in landed_prs if is_positive_int(pr)}
    ejected_prs = {
        int(item["number"]) for item in replay_ejections if is_positive_int(item.get("number"))
    }
    ejected_a_attestors = {
        int(item["attested_by_pr"]): item.get("number")
        for item in replay_ejections
        if is_positive_int(item.get("attested_by_pr"))
    }
    broken_units: set[str] = set()
    if expected_units:
        replayed_shas = {sha for item in replayed_integrated if (sha := _item_commit_sha(item))}
        effective_landed = replayed_shas | _norm_sha_set(landed_shas)
        ejected_shas = _norm_sha_set([e.get("commit") for e in replay_ejections])
        for unit_id, members in expected_units.items():
            norm_members = _norm_sha_set(members)
            if any(m in ejected_shas or m not in effective_landed for m in norm_members):
                broken_units.add(unit_id)
    safe: List[Dict[str, Any]] = []
    extra_ejections: List[Dict[str, Any]] = []
    for item in replayed_integrated:
        attestor_pr = item.get("attested_by_pr")
        item_pr = item.get("pr_number")
        unit_id = str(item.get("atomic_unit_id") or "").strip()
        if is_positive_int(attestor_pr) and (attestor_pr in ejected_prs or attestor_pr not in replayed_prs):
            extra_ejections.append(_rollback_entry(item, f"attested_pair_ejected_atomic_rollback:#{attestor_pr}"))
            continue
        if is_positive_int(item_pr) and item_pr in ejected_a_attestors:
            src_a = ejected_a_attestors[item_pr]
            extra_ejections.append(_rollback_entry(item, f"attested_pair_a_ejected_atomic_rollback:#{src_a or 'bare'}"))
            continue
        if unit_id and unit_id in broken_units:
            extra_ejections.append(_rollback_entry(item, f"atomic_unit_sibling_failed_rollback:{unit_id}"))
            continue
        safe.append(dict(item))
    return safe, extra_ejections, bool(extra_ejections)


try:
    from scripts.ci.release_train_convergence_evidence import (
        collect_blocking_ancestors_for_summary,
        safe_collect_blocking_ancestors_for_summary,
    )
except ImportError:  # pragma: no cover
    from release_train_convergence_evidence import (  # type: ignore[no-redef]
        collect_blocking_ancestors_for_summary,
        safe_collect_blocking_ancestors_for_summary,
    )
