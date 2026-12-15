"""Unified post-commit convergence planner and guardrails (Issue #324).

Treats both preservation attestation and revert cancellation as the same
`(prior commit A, subsequent compliant PR B)` convergence model via
`aimba-retroactive-attestation`.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_train_common import extract_pr_metadata_entries
except ImportError:  # pragma: no cover
    from release_train_common import extract_pr_metadata_entries  # type: ignore[no-redef]

_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_CONVERGENCE_ACTIONS = frozenset({"attest", "revert", "escalate"})
_REVERT_SUBJECT_RE = re.compile(r'^(?:revert\b|chore\(revert\)|chore\(convergence\))', re.IGNORECASE)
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
    extra_by_pr = {
        int(item["pr_number"]): dict(item)
        for item in extra_verified
        if isinstance(item.get("pr_number"), int) and not isinstance(item.get("pr_number"), bool) and item["pr_number"] > 0
    }
    active: List[Dict[str, Any]] = [dict(item) for item in batch_verified]
    deferred: List[Dict[str, Any]] = []
    while True:
        active_by_pr = {
            int(item["pr_number"]): item
            for item in active
            if isinstance(item.get("pr_number"), int) and not isinstance(item.get("pr_number"), bool) and item["pr_number"] > 0
        }
        next_active: List[Dict[str, Any]] = []
        changed = False
        for item in active:
            attestor_pr = item.get("attested_by_pr")
            if not isinstance(attestor_pr, int) or isinstance(attestor_pr, bool) or attestor_pr <= 0:
                next_active.append(item)
                continue
            if attestor_pr in active_by_pr or attestor_pr in extra_by_pr:
                next_active.append(item)
            else:
                deferred.append(item)
                changed = True
        for pr_num in list(extra_by_pr):
            attestor_pr = extra_by_pr[pr_num].get("attested_by_pr")
            if isinstance(attestor_pr, int) and not isinstance(attestor_pr, bool) and attestor_pr > 0:
                if attestor_pr not in active_by_pr and attestor_pr not in extra_by_pr:
                    extra_by_pr.pop(pr_num, None)
                    changed = True
        active = next_active
        if not changed:
            break
    kept: List[Dict[str, Any]] = list(active)
    pulled_prs: List[int] = []
    queue: List[Dict[str, Any]] = list(active)
    while queue:
        item = queue.pop(0)
        attestor_pr = item.get("attested_by_pr")
        if not isinstance(attestor_pr, int) or isinstance(attestor_pr, bool) or attestor_pr <= 0:
            continue
        if attestor_pr not in active_by_pr and attestor_pr in extra_by_pr and attestor_pr not in pulled_prs:
            pulled_prs.append(attestor_pr)
            queue.append(extra_by_pr[attestor_pr])
    for pr_num in pulled_prs:
        kept.append(extra_by_pr[pr_num])
    return kept, deferred


def enforce_replayed_pair_atomicity(
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """Ensure atomic (A, B) replay: if B was ejected, rollback A; if A was ejected, rollback B.

    Returns (safe_replayed, extra_ejections, rollback_needed).
    """
    ejected_prs = {
        int(item["number"])
        for item in replay_ejections
        if isinstance(item.get("number"), int) and not isinstance(item.get("number"), bool) and item["number"] > 0
    }
    ejected_a_attestors = {
        int(item["attested_by_pr"]): item.get("number")
        for item in replay_ejections
        if isinstance(item.get("attested_by_pr"), int)
        and not isinstance(item.get("attested_by_pr"), bool)
        and item["attested_by_pr"] > 0
    }
    if not ejected_prs and not ejected_a_attestors:
        return [dict(item) for item in replayed_integrated], [], False
    safe: List[Dict[str, Any]] = []
    extra_ejections: List[Dict[str, Any]] = []

    def _rollback_entry(item: Mapping[str, Any], reason: str) -> Dict[str, Any]:
        commit_obj = item.get("commit")
        csha = str(commit_obj.get("sha") if isinstance(commit_obj, Mapping) else commit_obj or "")
        entry: Dict[str, Any] = {
            "number": item.get("pr_number"),
            "commit": csha,
            "reason": reason,
            "transient": True,
        }
        # Preserve the rolled-back item's own attestor edge so the caller's
        # bounded multi-pass rollback can propagate through A -> B -> C.
        attestor = item.get("attested_by_pr")
        if isinstance(attestor, int) and not isinstance(attestor, bool) and attestor > 0:
            entry["attested_by_pr"] = attestor
        return entry

    for item in replayed_integrated:
        attestor_pr = item.get("attested_by_pr")
        item_pr = item.get("pr_number")
        if isinstance(attestor_pr, int) and not isinstance(attestor_pr, bool) and attestor_pr in ejected_prs:
            extra_ejections.append(_rollback_entry(
                item, f"attested_pair_ejected_atomic_rollback:#{attestor_pr}",
            ))
            continue
        if isinstance(item_pr, int) and not isinstance(item_pr, bool) and item_pr in ejected_a_attestors:
            src_a = ejected_a_attestors[item_pr]
            extra_ejections.append(_rollback_entry(
                item, f"attested_pair_a_ejected_atomic_rollback:#{src_a or 'bare'}",
            ))
            continue
        safe.append(dict(item))
    return safe, extra_ejections, bool(extra_ejections)


def collect_blocking_ancestors_for_summary(
    gh: Any,
    repo: str,
    tmpdir: str,
    main_sha: str,
    today_branch: str,
    ejected: Sequence[Mapping[str, Any]],
    *,
    resolve_pr_number_fn: Optional[Callable[[str], Optional[int]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Collect blocking ancestors from intact release history before diverged branch cleanup."""
    downstream_prs = [
        int(item["number"])
        for item in ejected
        if isinstance(item.get("number"), int)
        and not isinstance(item.get("number"), bool)
        and item["number"] > 0
        and bool(item.get("transient"))
    ]
    reasons_by_sha = {
        str(item.get("commit") or "").strip().lower(): str(item.get("reason") or "")
        for item in ejected
        if str(item.get("commit") or "").strip() and str(item.get("reason") or "").strip()
    }
    if not downstream_prs:
        return [], reasons_by_sha
    log_proc = subprocess.run(
        ["git", "log", "--reverse", "--first-parent", "--no-merges", "--format=%H%x09%s", f"{main_sha}..origin/{today_branch}"],
        cwd=tmpdir, capture_output=True, text=True, check=False, timeout=60,
    )
    if log_proc.returncode != 0:
        detail = (log_proc.stderr or "git log failed").strip()[:500]
        print(f"WARNING: git log failed while collecting blocking ancestors (rc={log_proc.returncode}): {detail}", file=sys.stderr)
        reasons_by_sha["__git_log_error__"] = f"rc={log_proc.returncode}: {detail}"
        return [], reasons_by_sha
    commits: List[Dict[str, Any]] = []
    labels_by_pr: Dict[int, Tuple[str, ...]] = {}
    pr_cache: Dict[str, Optional[int]] = {}
    for line in log_proc.stdout.splitlines():
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        sha = sha.strip().lower()
        if not _LOWER_HEX40_RE.fullmatch(sha):
            continue
        files_proc = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha],
            cwd=tmpdir, capture_output=True, text=True, check=False, timeout=30,
        )
        if files_proc.returncode != 0:
            detail = (files_proc.stderr or "git diff-tree failed").strip()[:500]
            print(f"WARNING: git diff-tree failed for {sha} (rc={files_proc.returncode}): {detail}", file=sys.stderr)
            reasons_by_sha[f"__git_diff_tree_error__:{sha}"] = f"rc={files_proc.returncode}: {detail}"
            continue
        files = [ln.strip() for ln in files_proc.stdout.splitlines() if ln.strip()]
        pr_num: Optional[int] = None
        if resolve_pr_number_fn is not None:
            if sha in pr_cache:
                pr_num = pr_cache[sha]
            else:
                try:
                    pr_num = resolve_pr_number_fn(sha)
                    pr_cache[sha] = pr_num
                except Exception as exc:
                    detail = f"{type(exc).__name__}: {exc}"[:400]
                    print(f"WARNING: failed to resolve PR for {sha}: {detail}", file=sys.stderr)
                    reasons_by_sha[f"scan_incomplete:resolve_pr:{sha}"] = detail
                    continue
        if isinstance(pr_num, int) and not isinstance(pr_num, bool) and pr_num > 0 and pr_num not in labels_by_pr:
            get_meta = getattr(gh, "get_pr_metadata_for_integration_audit", None)
            if callable(get_meta):
                try:
                    meta = get_meta(pr_num)
                    raw_labels = extract_pr_metadata_entries(meta, "labels", missing_ok=True) if isinstance(meta, Mapping) else ()
                    lbls = [
                        str(lb.get("name") if isinstance(lb, Mapping) else lb).strip().lower()
                        for lb in (raw_labels or ())
                        if str(lb.get("name") if isinstance(lb, Mapping) else lb).strip()
                    ]
                    raw_comments = extract_pr_metadata_entries(meta, "comments", missing_ok=True) if isinstance(meta, Mapping) else ()
                    if any("aimba-owner-reject-isolation" in str(c.get("body") if isinstance(c, Mapping) else c).lower() for c in (raw_comments or ())):
                        if "owner-reject" not in lbls:
                            lbls.append("owner-reject")
                    labels_by_pr[pr_num] = tuple(lbls)
                except Exception as exc:
                    detail = f"{type(exc).__name__}: {exc}"[:400]
                    print(f"WARNING: failed to fetch PR #{pr_num} metadata: {detail}", file=sys.stderr)
                    reasons_by_sha[f"scan_incomplete:pr_metadata:{sha}"] = detail
        commits.append({"sha": sha, "subject": subject.strip(), "pr_number": pr_num, "files": files})
    ancestors = find_blocking_ancestors(commits, downstream_prs, labels_by_pr=labels_by_pr)
    payload = [
        {
            "sha": a.sha,
            "pr_number": a.pr_number,
            "subject": a.subject,
            "downstream_prs": list(a.downstream_prs),
            "overlapping_files": list(a.overlapping_files),
            "labels": list(a.labels),
        }
        for a in ancestors
    ]
    return payload, reasons_by_sha


def safe_collect_blocking_ancestors_for_summary(
    gh: Any, repo: str, tmpdir: str, main_sha: str, today_branch: str, ejected: Sequence[Mapping[str, Any]],
    resolve_pr_number_fn: Optional[Callable[[str], Optional[int]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    try:
        return collect_blocking_ancestors_for_summary(
            gh, repo, tmpdir, main_sha, today_branch, ejected, resolve_pr_number_fn=resolve_pr_number_fn,
        )
    except Exception as exc:
        print(f"WARNING: failed to collect blocking_ancestors: {type(exc).__name__}: {exc}", file=sys.stderr)
        return [], {"__scan_error__": f"scan_incomplete:exception:{type(exc).__name__}: {str(exc)[:400]}"}
