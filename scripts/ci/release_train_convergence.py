"""Unified post-commit convergence planner and guardrails (Issue #324).

Treats both preservation attestation and revert cancellation as the same
`(prior commit A, subsequent compliant PR B)` convergence model via
`aimba-retroactive-attestation`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_CONVERGENCE_ACTIONS = frozenset({"attest", "revert", "escalate"})
_REVERT_SUBJECT_RE = re.compile(r'^(?:revert\b|chore\(revert\)|chore\(convergence\))', re.IGNORECASE)
DEFAULT_MAX_CONVERGENCE_ATTEMPTS = 2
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
        if not _LOWER_HEX40_RE.fullmatch(sha):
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
    labels_by_pr: Mapping[int, Sequence[str]] = (),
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
            prev_labels = tuple(labels_by_pr.get(prev_pr, ())) if prev_pr is not None else ()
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
    if not _LOWER_HEX40_RE.fullmatch(sha):
        return False, f"invalid target_sha: {decision.target_sha!r}"
    if not str(decision.reason or "").strip():
        return False, "convergence decision reason must be non-empty"
    if decision.action in ("attest", "revert"):
        attested = tuple(str(s).strip().lower() for s in decision.attested_commits)
        if sha not in attested:
            return False, f"{decision.action} decision must include target_sha {sha[:12]} in attested_commits"
        if any(not _LOWER_HEX40_RE.fullmatch(s) for s in attested):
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


def bundle_attested_convergence_pairs(
    batch_verified: Sequence[Mapping[str, Any]],
    extra_verified: Sequence[Mapping[str, Any]] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Ensure every retroactively attested commit A is bundled atomically with its attestor B.

    Returns (bundled_batch, deferred_orphans):
    - If A has `attested_by_pr == B` and B is already in `batch_verified`, keep both.
    - If B is in `extra_verified`, pull B into the same batch so (A, B) promote atomically.
    - If B is missing from both, defer A out of the batch (Fail-Closed).
    """
    batch_by_pr = {
        int(item["pr_number"]): dict(item)
        for item in batch_verified
        if isinstance(item.get("pr_number"), int) and item["pr_number"] > 0
    }
    extra_by_pr = {
        int(item["pr_number"]): dict(item)
        for item in extra_verified
        if isinstance(item.get("pr_number"), int) and item["pr_number"] > 0
    }
    kept: List[Dict[str, Any]] = []
    deferred: List[Dict[str, Any]] = []
    pulled_prs: List[int] = []
    for item in batch_verified:
        attestor_pr = item.get("attested_by_pr")
        if not isinstance(attestor_pr, int) or isinstance(attestor_pr, bool) or attestor_pr <= 0:
            kept.append(dict(item))
            continue
        if attestor_pr in batch_by_pr:
            kept.append(dict(item))
        elif attestor_pr in extra_by_pr:
            kept.append(dict(item))
            if attestor_pr not in pulled_prs:
                pulled_prs.append(attestor_pr)
        else:
            deferred.append(dict(item))
    for pr_num in pulled_prs:
        kept.append(extra_by_pr[pr_num])
    return kept, deferred


def enforce_replayed_pair_atomicity(
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """Ensure if attestor B was ejected during replay, attested A is rolled back too.

    Returns (safe_replayed, extra_ejections, rollback_needed).
    """
    ejected_prs = {
        int(item["number"])
        for item in replay_ejections
        if isinstance(item.get("number"), int) and not isinstance(item.get("number"), bool) and item["number"] > 0
    }
    if not ejected_prs:
        return [dict(item) for item in replayed_integrated], [], False
    safe: List[Dict[str, Any]] = []
    extra_ejections: List[Dict[str, Any]] = []
    for item in replayed_integrated:
        attestor_pr = item.get("attested_by_pr")
        if isinstance(attestor_pr, int) and not isinstance(attestor_pr, bool) and attestor_pr in ejected_prs:
            commit_obj = item.get("commit")
            csha = str(commit_obj.get("sha") if isinstance(commit_obj, Mapping) else commit_obj or "")
            extra_ejections.append({
                "number": item.get("pr_number"),
                "commit": csha,
                "reason": f"attested_pair_ejected_atomic_rollback:#{attestor_pr}",
                "transient": True,
            })
            continue
        safe.append(dict(item))
    return safe, extra_ejections, bool(extra_ejections)
