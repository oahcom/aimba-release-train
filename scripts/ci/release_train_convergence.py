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
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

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


def _norm_item_sha(item: Mapping[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""


def _collect_broken_units(
    expected_units: Optional[Mapping[str, Collection[str]]],
    replayed_integrated: Sequence[Mapping[str, Any]],
    landed_shas: Optional[Collection[str]],
    ejected_shas: set[str],
) -> set[str]:
    if not expected_units:
        return set()
    replayed_shas = {s for item in replayed_integrated if (s := _norm_item_sha(item))}
    effective_landed = replayed_shas | {str(s).strip().lower() for s in (landed_shas or ()) if str(s).strip()}
    broken: set[str] = set()
    for unit_id, members in expected_units.items():
        norm_members = {str(s).strip().lower() for s in members if str(s).strip()}
        if any(m in ejected_shas or m not in effective_landed for m in norm_members):
            broken.add(unit_id)
    return broken


def _resolve_satisfied_attestor_prs(
    replayed_prs: set[int],
    ejected_prs: set[int],
    ejected_shas: set[str],
    landed_shas: Optional[Collection[str]],
    original_verified: Optional[Sequence[Mapping[str, Any]]],
) -> set[int]:
    """Return PR numbers proven landed (replayed or skipped_empty via landed_shas) and not ejected."""
    satisfied = set(replayed_prs) - ejected_prs
    if not original_verified or not landed_shas:
        return satisfied
    norm_landed = {str(s).strip().lower() for s in landed_shas if str(s).strip()}
    if not norm_landed:
        return satisfied
    landed_attestor_deps: Dict[int, Optional[int]] = {}
    for item in original_verified:
        pr_num = item.get("pr_number")
        sha = _norm_item_sha(item)
        if not is_positive_int(pr_num) or not sha:
            continue
        pr_int = int(pr_num)
        if pr_int in ejected_prs or sha in ejected_shas or sha not in norm_landed:
            continue
        dep = item.get("attested_by_pr")
        landed_attestor_deps[pr_int] = int(dep) if is_positive_int(dep) else None
    satisfied.update(landed_attestor_deps)
    while True:
        removed = {
            pr_int for pr_int, dep in landed_attestor_deps.items()
            if pr_int in satisfied and dep is not None and dep not in satisfied
        }
        if not removed:
            break
        satisfied -= removed
    return satisfied


def enforce_replayed_pair_atomicity(
    replayed_integrated: Sequence[Mapping[str, Any]],
    replay_ejections: Sequence[Mapping[str, Any]],
    *,
    expected_units: Optional[Mapping[str, Collection[str]]] = None,
    landed_shas: Optional[Collection[str]] = None,
    original_verified: Optional[Sequence[Mapping[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], bool]:
    """Ensure atomic (A, B) and unified atomic_unit_id replay in a single fixed-point step."""
    replayed_prs = {
        int(item["pr_number"]) for item in replayed_integrated if is_positive_int(item.get("pr_number"))
    }
    ejected_prs = {
        int(item["number"]) for item in replay_ejections if is_positive_int(item.get("number"))
    }
    ejected_a_attestors = {
        int(item["attested_by_pr"]): item.get("number")
        for item in replay_ejections
        if is_positive_int(item.get("attested_by_pr"))
    }
    ejected_shas = {
        str(e.get("commit") or "").strip().lower()
        for e in replay_ejections
        if str(e.get("commit") or "").strip()
    }
    satisfied_prs = _resolve_satisfied_attestor_prs(
        replayed_prs, ejected_prs, ejected_shas, landed_shas, original_verified,
    )
    broken_units = _collect_broken_units(expected_units, replayed_integrated, landed_shas, ejected_shas)
    safe: List[Dict[str, Any]] = []
    extra_ejections: List[Dict[str, Any]] = []
    for item in replayed_integrated:
        attestor_pr = item.get("attested_by_pr")
        item_pr = item.get("pr_number")
        unit_id = str(item.get("atomic_unit_id") or "").strip()
        if is_positive_int(attestor_pr) and (attestor_pr in ejected_prs or attestor_pr not in satisfied_prs):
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


_CHERRY_PICK_FOOTER_RE = re.compile(r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$")
_MAIN_PR_OR_SUPERSEDES_RE = re.compile(r"(?:#[1-9][0-9]*|supersedes-commit)", re.IGNORECASE)
_MAX_MAIN_HISTORY_SCAN_COMMITS = 200
_MAX_MAIN_HISTORY_CANDIDATE_SHAS = 50


def _changed_files_for_commit_git(sha: str, run_git: Callable[[Sequence[str]], Any]) -> set[str]:
    proc = run_git(["diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--first-parent", sha])
    if getattr(proc, "returncode", 1) != 0:
        return set()
    return {ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()}


def _collect_main_log_shas(
    log_args: Sequence[str], run_git: Callable[[Sequence[str]], Any],
    seen: set[str], out: List[str], *, excluded: set[str], max_candidates: int,
) -> None:
    proc = run_git(log_args)
    if getattr(proc, "returncode", 1) != 0:
        return
    for record in str(getattr(proc, "stdout", "") or "").split("\x1e"):
        if len(out) >= max_candidates:
            return
        if not record.strip():
            continue
        sha_part, _, body = record.partition("\x00")
        m_sha = sha_part.strip().lower()
        extracted = [m.lower() for m in _CHERRY_PICK_FOOTER_RE.findall(body)]
        if not extracted and not _MAIN_PR_OR_SUPERSEDES_RE.search(body):
            continue
        for cand in (*extracted, m_sha):
            if len(out) >= max_candidates:
                return
            if is_hex40(cand) and cand not in excluded and cand not in seen:
                seen.add(cand)
                out.append(cand)


def discover_main_history_supersedes_shas(
    main_sha: str,
    target_sha: str,
    run_git: Callable[[Sequence[str]], Any],
    *,
    excluded_shas: Collection[str] = (),
    max_commits: int = _MAX_MAIN_HISTORY_SCAN_COMMITS,
    max_candidates: int = _MAX_MAIN_HISTORY_CANDIDATE_SHAS,
) -> List[str]:
    """Bounded discovery of main-history SHAs (and cherry-pick origins) that may supersede target_sha."""
    ref = str(main_sha or "").strip()
    norm_target = str(target_sha or "").strip().lower()
    if not ref or not is_hex40(norm_target) or max_commits <= 0 or max_candidates <= 0:
        return []
    excluded = {n for s in excluded_shas if (n := str(s or "").strip().lower())} | {norm_target}
    seen: set[str] = set()
    out: List[str] = []
    target_files = sorted(_changed_files_for_commit_git(norm_target, run_git))
    base_cmd = ["log", "--first-parent", "-n", str(max_commits), "--format=%H%x00%B%x1e"]
    if target_files:
        _collect_main_log_shas(
            [*base_cmd, ref, "--", *target_files],
            run_git, seen, out, excluded=excluded, max_candidates=max_candidates,
        )
    if len(out) < max_candidates:
        _collect_main_log_shas(
            [*base_cmd, "--extended-regexp", "--regexp-ignore-case", "--grep=supersedes-commit", ref],
            run_git, seen, out, excluded=excluded, max_candidates=max_candidates,
        )
    return out


def load_main_history_supersedes_candidates(
    main_sha: str,
    target_sha: str,
    run_git: Callable[[Sequence[str]], Any],
    run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    audit_cache: Dict[str, Optional[Dict[str, Any]]],
    *,
    excluded_shas: Collection[str] = (),
) -> List[Dict[str, Any]]:
    """Lazily discover and audit bounded main-history supersedes candidates with per-SHA caching."""
    discovered = discover_main_history_supersedes_shas(
        main_sha, target_sha, run_git, excluded_shas=excluded_shas,
    )
    uncached = [s for s in discovered if s not in audit_cache]
    if uncached:
        for s in uncached:
            audit_cache[s] = None
        verified, _ = run_audit_fn(uncached)
        for item in verified:
            csha = _norm_item_sha(item) if isinstance(item, Mapping) else ""
            if csha and csha in audit_cache:
                entry = dict(item)
                entry["supersedes_already_landed_on_main"] = True
                audit_cache[csha] = entry
    return [dict(item) for s in discovered if (item := audit_cache.get(s)) is not None]


def has_resolving_tail_candidate(
    raw_commit_shas: Sequence[str],
    target_pos: int,
    excluded_shas: set[str],
    unmerged_files: set[str],
    head_ref: str,
    run_git: Callable[[Sequence[str]], Any],
    merge_tree_fn: Callable[[str, str, Callable[[Sequence[str]], Any]], Tuple[Optional[bool], list[str]]],
) -> bool:
    """Return True iff any strictly-later tail SHA resolves unmerged_files against head_ref."""
    for s in raw_commit_shas[target_pos + 1 :]:
        norm = str(s or "").strip().lower()
        if not norm or norm in excluded_shas:
            continue
        mt_c, mt_f = merge_tree_fn(norm, head_ref, run_git)
        if mt_c is not None and not (unmerged_files & set(mt_f)):
            return True
    return False


def wrap_external_later_items_fn(
    external_later_items_fn: Optional[Callable[[str], Sequence[Mapping[str, Any]]]],
    queued_shas: set[str],
    excluded: set[str],
) -> Optional[Callable[[str], Sequence[Mapping[str, Any]]]]:
    """Filter external supersedes provider results while forwarding full/scoped/main-history hooks."""
    if external_later_items_fn is None:
        return None

    def _keep(items: Sequence[Any]) -> List[Mapping[str, Any]]:
        return [
            cand for cand in (items or ())
            if isinstance(cand, Mapping)
            and (csha := _norm_item_sha(cand))
            and csha not in queued_shas
            and csha not in excluded
        ]

    def _wrapped(target_sha: str) -> Sequence[Mapping[str, Any]]:
        return _keep(external_later_items_fn(target_sha) or ())

    full_ref = getattr(external_later_items_fn, "full_convergence_ref", None)
    if full_ref:
        setattr(_wrapped, "full_convergence_ref", full_ref)
    scoped_fn = getattr(external_later_items_fn, "scoped_items_fn", None)
    if callable(scoped_fn):
        setattr(_wrapped, "scoped_items_fn", lambda *a: _keep(scoped_fn(*a) or ()))
    main_hist_fn = getattr(external_later_items_fn, "main_history_items_fn", None)
    if callable(main_hist_fn):
        setattr(_wrapped, "main_history_items_fn", lambda t: _keep(main_hist_fn(t) or ()))
    return _wrapped


class TailSupersedesProvider:
    """Lazy, cached provider of verified tail & main-history supersedes candidates."""

    def __init__(
        self,
        *,
        raw_commit_shas: Sequence[str],
        sha_order: Mapping[str, int],
        in_batch_shas: set[str],
        load_tail_fn: Callable[[], List[Dict[str, Any]]],
        run_audit_fn: Callable[[Sequence[str]], Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
        has_preloaded_tail: bool,
        full_convergence_ref: Optional[str] = None,
        main_sha: Optional[str] = None,
        run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    ) -> None:
        self._raw_commit_shas = raw_commit_shas
        self._sha_order = sha_order
        self._in_batch_shas = in_batch_shas
        self._load_tail_fn = load_tail_fn
        self._run_audit_fn = run_audit_fn
        self._has_preloaded_tail = has_preloaded_tail
        self._main_sha = main_sha
        self._run_git = run_git
        self._loaded = False
        self._candidates: List[Dict[str, Any]] = []
        self._main_audit_cache: Dict[str, Optional[Dict[str, Any]]] = {}
        if full_convergence_ref:
            self.full_convergence_ref = full_convergence_ref
        if main_sha and run_git is not None:
            self.main_history_items_fn = self.main_history_items
        if run_git is not None:
            self.scoped_items_fn = self.scoped_items

    def _load_candidates(self) -> List[Dict[str, Any]]:
        if not self._loaded:
            self._loaded = True
            self._candidates = self._load_tail_fn()
        return self._candidates

    def main_history_items(self, target_sha: str) -> List[Dict[str, Any]]:
        norm_target = str(target_sha or "").strip().lower()
        if not self._main_sha or self._run_git is None or self._sha_order.get(norm_target) is None:
            return []
        loaded_shas = {_norm_item_sha(it) for it in self._candidates if _norm_item_sha(it)} if self._loaded else set()
        seen = self._in_batch_shas | set(self._sha_order) | loaded_shas
        return load_main_history_supersedes_candidates(
            self._main_sha, norm_target, self._run_git, self._run_audit_fn, self._main_audit_cache, excluded_shas=seen,
        )

    def __call__(self, target_sha: str) -> List[Dict[str, Any]]:
        norm_target = str(target_sha or "").strip().lower()
        target_pos = self._sha_order.get(norm_target)
        if target_pos is None:
            return []
        result = [
            item for item in self._load_candidates()
            if (csha := _norm_item_sha(item)) and (
                self._sha_order.get(csha, -1) > target_pos
                or (item.get("supersedes_already_landed_on_main") and csha not in self._sha_order and csha != norm_target)
            )
        ]
        if not result and self._main_sha and self._run_git is not None:
            result.extend(self.main_history_items(norm_target))
        return result

    def scoped_items(
        self, target_sha: str, unmerged_files: set[str], head_ref: str, merge_tree_fn: Any,
    ) -> List[Dict[str, Any]]:
        norm_target = str(target_sha or "").strip().lower()
        target_pos = self._sha_order.get(norm_target)
        if target_pos is None:
            return []
        if not self._loaded and not self._has_preloaded_tail and self._run_git is not None:
            if not has_resolving_tail_candidate(
                self._raw_commit_shas, target_pos, self._in_batch_shas, unmerged_files, head_ref, self._run_git, merge_tree_fn,
            ):
                return []
        return self(target_sha)
