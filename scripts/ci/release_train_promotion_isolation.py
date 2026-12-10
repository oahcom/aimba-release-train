"""Candidate validation, idempotency filtering, evidence checks, and bisect-based isolation for decoupled promotion."""
from __future__ import annotations

import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_promotion_isolation", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_promotion_isolation") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_promotion_isolation"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_train_promotion_isolation"):
        _scripts_ci_pkg.release_train_promotion_isolation = sys.modules["scripts.ci.release_train_promotion_isolation"]

from release_train_integration import replay_verified_commits
from release_train_forward_fix import (
    chunk_atomic_units,
    group_atomic_candidate_units,
    resolve_promotion_split_superseding,
)
from release_train_integration_evidence import _patch_id, verify_rebased_review_evidence
from release_train_selection import bisect_batch

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


class BaselineDriftError(RuntimeError):
    """Raised Fail-Closed when origin/main moves concurrently during promotion."""


@dataclass(frozen=True)
class PromotionCandidate:
    """Single audited candidate commit eligible for decoupled promotion."""

    sha: str
    pr_number: int
    head_sha: str
    comments: Sequence[Any] = ()
    subject: str = ""
    is_open_pr: bool = True


@dataclass(frozen=True)
class IsolatedFailure:
    """Structured diagnostic for a single commit isolated out of a batch."""

    pr_number: int
    sha: str
    stage: str  # "validation" | "evidence" | "replay" | "ci"
    reason: str


@dataclass(frozen=True)
class PromotionSplitResult:
    """Outcome of a decoupled promotion split run."""

    promoted: bool
    main_before: str
    promoted_main: str
    today_branch: str
    release_tag: Optional[str]
    accepted_prs: Tuple[int, ...]
    accepted_shas: Tuple[str, ...]
    skipped_idempotent_prs: Tuple[int, ...]
    ejected: Tuple[IsolatedFailure, ...]
    diagnostics: Tuple[str, ...]
    owner_rejection_metadata: Dict[int, Dict[str, str]] = field(default_factory=dict)


def _run_git(repo_dir: str, args: Sequence[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _call_patch_id(sha: str, repo_dir: str) -> Optional[str]:
    split_mod = sys.modules.get("release_train_promotion_split")
    fn = getattr(split_mod, "_patch_id", _patch_id) if split_mod is not None else _patch_id
    return fn(sha, repo_dir)


def _call_resolve_candidate_commit_shas(
    repo_dir: str, cand: PromotionCandidate, base_sha: str, *, exclude_refs: Sequence[str] = (),
) -> Tuple[List[str], Optional[str]]:
    split_mod = sys.modules.get("release_train_promotion_split")
    fn = getattr(split_mod, "_resolve_candidate_commit_shas", _resolve_candidate_commit_shas) if split_mod is not None else _resolve_candidate_commit_shas
    return fn(repo_dir, cand, base_sha, exclude_refs=exclude_refs)


def _require_hex40(sha: str, label: str) -> str:
    clean = str(sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean):
        raise RuntimeError(f"Fail-Closed: invalid {label} SHA {sha!r}")
    return clean


def _is_empty_commit(repo_dir: str, sha: str) -> bool:
    """Return True only when a single-parent commit has the exact same tree as its parent."""
    parents = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha])
    if parents.returncode != 0:
        return False
    fields = parents.stdout.split()
    if len(fields) != 2:
        return False
    cur_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[0]}^{{tree}}"])
    par_tree = _run_git(repo_dir, ["rev-parse", "--verify", f"{fields[1]}^{{tree}}"])
    return (
        cur_tree.returncode == 0
        and par_tree.returncode == 0
        and cur_tree.stdout.strip() == par_tree.stdout.strip()
    )


def _can_fast_forward_prefix(
    repo_dir: str,
    base_sha: str,
    commit_shas: Sequence[str],
) -> Optional[str]:
    """Return tip SHA if commit_shas is an exact contiguous first-parent prefix on base_sha."""
    if not commit_shas:
        return None
    normalized = [str(s or "").strip().lower() for s in commit_shas]
    if any(not _HEX40_RE.fullmatch(s) for s in normalized):
        return None
    tip_sha = normalized[-1]
    anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, tip_sha])
    if anc.returncode != 0:
        return None
    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", f"{base_sha}..{tip_sha}"])
    if rev.returncode != 0:
        return None
    actual = [line.strip().lower() for line in rev.stdout.splitlines() if line.strip()]
    return tip_sha if actual == normalized else None


def _checkout_reset_staging(repo_dir: str, staging_branch: str, target_sha: str) -> None:
    co = _run_git(repo_dir, ["checkout", "-B", staging_branch, target_sha])
    if co.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot checkout {staging_branch} at {target_sha[:12]}: {co.stderr.strip()}"
        )
    rst = _run_git(repo_dir, ["reset", "--hard", target_sha])
    if rst.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot reset {staging_branch} to {target_sha[:12]}: {rst.stderr.strip()}"
        )


def collect_promoted_patch_ids(
    repo_dir: str,
    promoted_ref: str = "origin/main",
    *,
    lookback: int = 200,
) -> Set[str]:
    """Collect stable git patch-ids already present on promoted_ref for cross-round idempotency."""
    if lookback < 1:
        raise ValueError("lookback must be >= 1")
    rev = _run_git(repo_dir, ["rev-list", "--no-merges", "-n", str(lookback), promoted_ref])
    if rev.returncode != 0:
        raise RuntimeError(
            f"Fail-Closed: cannot inspect {promoted_ref} history for patch-id idempotency: {rev.stderr.strip()}"
        )
    patch_ids: Set[str] = set()
    for line in rev.stdout.splitlines():
        sha = line.strip().lower()
        if not _HEX40_RE.fullmatch(sha):
            continue
        pid = _call_patch_id(sha, repo_dir)
        if pid:
            patch_ids.add(pid)
    return patch_ids


def _resolve_candidate_commit_shas(
    repo_dir: str,
    cand: PromotionCandidate,
    base_sha: str,
    *,
    exclude_refs: Sequence[str] = (),
) -> Tuple[List[str], Optional[str]]:
    """Return ordered commit SHAs to replay atomically for a candidate PR."""
    sha = str(cand.sha or "").strip().lower()
    if not cand.is_open_pr:
        return [sha], None
    mb = _run_git(repo_dir, ["merge-base", base_sha, sha])
    if mb.returncode != 0:
        return [], f"cannot determine merge-base for PR #{cand.pr_number}: {mb.stderr.strip() or sha[:12]}"
    rev_spec = [sha, f"^{base_sha}"]
    for ex_ref in exclude_refs:
        clean_ex = str(ex_ref or "").strip()
        if clean_ex:
            rev_spec.append(f"^{clean_ex}")
    merges = _run_git(repo_dir, ["rev-list", "--merges", *rev_spec])
    if merges.returncode != 0:
        return [], f"cannot inspect merge commits for PR #{cand.pr_number}: {merges.stderr.strip() or sha[:12]}"
    if merges.stdout.strip():
        return [], f"merge_commit_requires_linear_history: PR #{cand.pr_number} contains merge commit(s)"
    rev = _run_git(repo_dir, ["rev-list", "--reverse", *rev_spec])
    if rev.returncode != 0:
        return [], f"cannot enumerate commits for PR #{cand.pr_number}: {rev.stderr.strip() or sha[:12]}"
    commits = [line.strip().lower() for line in rev.stdout.splitlines() if _HEX40_RE.fullmatch(line.strip())]
    return commits, None


def _ensure_commit_object(
    repo_dir: str,
    sha: str,
    fetch_commit: Optional[Callable[[str], Any]],
) -> Optional[str]:
    resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    if resolved.returncode != 0 and fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            pass
        resolved = _run_git(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    if resolved.returncode != 0:
        return f"candidate commit object unavailable: {resolved.stderr.strip() or sha[:12]}"
    return None


def _classify_candidate_idempotency(
    cand: PromotionCandidate,
    sha: str,
    repo_dir: str,
    promoted_patch_ids: Set[str],
    seen_in_batch: Set[str],
    *,
    base_sha: Optional[str],
    exclude_refs: Sequence[str],
) -> Tuple[str, Optional[str]]:
    if base_sha is not None and cand.is_open_pr:
        commit_shas, err = _call_resolve_candidate_commit_shas(repo_dir, cand, base_sha, exclude_refs=exclude_refs)
        if err is not None:
            return "invalid", err
        raw_pids = [_call_patch_id(csha, repo_dir) for csha in commit_shas]
        if any(p is None for p in raw_pids):
            # Fail-Closed: cannot prove idempotency when patch-id is unavailable; retain candidate.
            seen_in_batch.update(p for p in raw_pids if p is not None)
        else:
            pids = [p for p in raw_pids if p is not None]
            if raw_pids and all(p in promoted_patch_ids or p in seen_in_batch for p in pids):
                return "skip", None
            seen_in_batch.update(pids)
        return "keep", None
    pid = _call_patch_id(sha, repo_dir)
    if pid is not None and (pid in promoted_patch_ids or pid in seen_in_batch):
        return "skip", None
    if pid is not None:
        seen_in_batch.add(pid)
    return "keep", None


def filter_idempotent_candidates(
    candidates: Sequence[PromotionCandidate],
    repo_dir: str,
    promoted_patch_ids: Set[str],
    *,
    fetch_commit: Optional[Callable[[str], Any]] = None,
    base_sha: Optional[str] = None,
    exclude_refs: Sequence[str] = (),
) -> Tuple[List[PromotionCandidate], List[PromotionCandidate], List[IsolatedFailure]]:
    """Skip candidates whose patch-id is already on promoted_main or duplicated in-batch."""
    remaining: List[PromotionCandidate] = []
    skipped_idempotent: List[PromotionCandidate] = []
    invalid: List[IsolatedFailure] = []
    seen_in_batch: Set[str] = set()

    for cand in candidates:
        sha = str(cand.sha or "").strip().lower()
        if not _HEX40_RE.fullmatch(sha):
            invalid.append(IsolatedFailure(
                pr_number=cand.pr_number, sha=str(cand.sha or ""),
                stage="validation", reason="candidate commit SHA is not a valid 40-char hex SHA",
            ))
            continue
        obj_err = _ensure_commit_object(repo_dir, sha, fetch_commit)
        if obj_err is not None:
            invalid.append(IsolatedFailure(pr_number=cand.pr_number, sha=sha, stage="validation", reason=obj_err))
            continue
        status, err = _classify_candidate_idempotency(
            cand, sha, repo_dir, promoted_patch_ids, seen_in_batch, base_sha=base_sha, exclude_refs=exclude_refs,
        )
        if status == "invalid":
            invalid.append(IsolatedFailure(pr_number=cand.pr_number, sha=sha, stage="validation", reason=err or ""))
        elif status == "skip":
            skipped_idempotent.append(cand)
        else:
            remaining.append(cand)

    return remaining, skipped_idempotent, invalid


def verify_candidate_evidence(
    candidates: Sequence[PromotionCandidate], *, repo: str, repo_dir: str,
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]] = None,
    fetch_commit: Optional[Callable[[str], Any]] = None,
) -> Tuple[List[PromotionCandidate], List[IsolatedFailure]]:
    """Verify each candidate's review evidence independently to avoid HOL blocking."""
    if not callable(review_verifier):
        raise ValueError("review_verifier must be callable")
    verified: List[PromotionCandidate] = []
    failures: List[IsolatedFailure] = []
    for cand in candidates:
        ok, reason, _verified_via = verify_rebased_review_evidence(
            cand.comments, cand.head_sha, cand.sha, review_verifier=review_verifier,
            session_verifier=session_verifier, pr_number=cand.pr_number, repo=repo,
            repo_dir=repo_dir, fetch_commit=fetch_commit,
        )
        if ok:
            verified.append(cand)
        else:
            failures.append(IsolatedFailure(pr_number=cand.pr_number, sha=cand.sha, stage="evidence", reason=reason or "review evidence verification failed"))
    return resolve_promotion_split_superseding(
        candidates, verified, failures, repo=repo, repo_dir=repo_dir, review_verifier=review_verifier,
        session_verifier=session_verifier, fetch_commit=fetch_commit, verify_rebased_fn=verify_rebased_review_evidence,
    )


def _filter_open_pr_commits(shas: Sequence[str], repo_dir: str, skip_pids: Set[str]) -> List[str]:
    filtered: List[str] = []
    for csha in shas:
        pid = _call_patch_id(csha, repo_dir)
        if pid is not None and pid in skip_pids:
            continue
        if pid is None and _is_empty_commit(repo_dir, csha):
            continue
        filtered.append(csha)
    return filtered


def _resolve_single_atomic_unit(
    unit: Tuple[PromotionCandidate, ...],
    repo_dir: str,
    clean_base: str,
    exclude_refs: Sequence[str],
    skip_pids: Set[str],
) -> Tuple[Dict[Tuple[int, str], List[str]], List[IsolatedFailure]]:
    unit_shas: Dict[Tuple[int, str], List[str]] = {}
    unit_errors: Dict[Tuple[int, str], str] = {}
    empty_members: List[PromotionCandidate] = []
    for cand in unit:
        shas, err = _call_resolve_candidate_commit_shas(repo_dir, cand, clean_base, exclude_refs=exclude_refs)
        if err is not None:
            unit_errors[(cand.pr_number, cand.sha.lower())] = err
            continue
        if cand.is_open_pr:
            shas = _filter_open_pr_commits(shas, repo_dir, skip_pids)
        if not shas:
            empty_members.append(cand)
            continue
        unit_shas[(cand.pr_number, cand.sha.lower())] = shas
    if unit_errors:
        bundle_reason = "; ".join(f"#{pr}: {r}" for (pr, _), r in unit_errors.items())
        return {}, [
            IsolatedFailure(pr_number=c.pr_number, sha=c.sha, stage="replay", reason=unit_errors.get((c.pr_number, c.sha.lower())) or f"atomic_bundle_aborted: {bundle_reason}")
            for c in unit
        ]
    if empty_members:
        if not unit_shas:
            return {}, []
        missing_prs = ", ".join(f"#{c.pr_number}" for c in empty_members)
        return {}, [
            IsolatedFailure(pr_number=c.pr_number, sha=c.sha, stage="replay", reason=f"atomic_bundle_aborted: member(s) {missing_prs} resolved to zero playable commits")
            for c in unit
        ]
    return unit_shas, []


def _prepare_playable_candidates(
    candidates: Sequence[PromotionCandidate],
    repo_dir: str,
    clean_base: str,
    exclude_refs: Sequence[str],
    skip_pids: Set[str],
) -> Tuple[List[Tuple[PromotionCandidate, ...]], Dict[Tuple[int, str], List[str]], List[IsolatedFailure]]:
    candidate_commits: Dict[Tuple[int, str], List[str]] = {}
    atomic_units: List[Tuple[PromotionCandidate, ...]] = []
    ejected: List[IsolatedFailure] = []
    for unit in group_atomic_candidate_units(candidates, repo_dir=repo_dir):
        unit_shas, unit_ejected = _resolve_single_atomic_unit(unit, repo_dir, clean_base, exclude_refs, skip_pids)
        ejected.extend(unit_ejected)
        if unit_shas:
            candidate_commits.update(unit_shas)
            atomic_units.append(unit)
    return atomic_units, candidate_commits, ejected


def _collect_replay_bad(
    replay_bad: Sequence[Dict[str, Any]],
    conflict_shas: Set[str],
    conflict_prs: Set[int],
) -> List[str]:
    reasons: List[str] = []
    for item in replay_bad:
        bad_sha = str(item.get("commit") or "").strip().lower()
        if bad_sha:
            conflict_shas.add(bad_sha)
        bad_num = item.get("number")
        if bad_num is not None:
            conflict_prs.add(int(bad_num))
        reasons.append(f"replay conflict on PR #{item.get('number')}: {item.get('reason')}")
    return reasons


def _record_bisect_unit_failures(
    bad_units: Sequence[Tuple[Tuple[PromotionCandidate, ...], List[str]]],
    conflict_prs: Set[int],
    conflict_shas: Set[str],
    ejected: List[IsolatedFailure],
) -> None:
    for bad_unit, reasons in bad_units:
        for bad_cand in bad_unit:
            stage = "replay" if (bad_cand.pr_number in conflict_prs or bad_cand.sha.lower() in conflict_shas) else "ci"
            ejected.append(IsolatedFailure(
                pr_number=bad_cand.pr_number, sha=bad_cand.sha, stage=stage,
                reason="; ".join(reasons) or f"{stage} verification failed",
            ))


def _run_bisect_chunk(
    chunk_units: Sequence[Tuple[PromotionCandidate, ...]],
    *,
    chunk_base: str,
    staging_branch: str,
    repo_dir: str,
    candidate_commits: Dict[Tuple[int, str], List[str]],
    verify_candidate_ci: Callable[[str, Sequence[PromotionCandidate]], Tuple[bool, List[str]]],
    ejected: List[IsolatedFailure],
) -> Tuple[str, List[PromotionCandidate]]:
    verified_subset_sha: Dict[Tuple[str, ...], str] = {}
    conflict_shas: Set[str] = set()
    conflict_prs: Set[int] = set()

    def test_subset(subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        subset_shas = [
            csha
            for c in subset
            for csha in candidate_commits[(c.pr_number, c.sha.lower())]
        ]
        ff_tip = _can_fast_forward_prefix(repo_dir, chunk_base, subset_shas)
        if ff_tip is not None:
            _checkout_reset_staging(repo_dir, staging_branch, ff_tip)
            replay_bad: List[Dict[str, Any]] = []
        else:
            payload = [
                {"commit": {"sha": csha}, "pr_number": c.pr_number}
                for c in subset
                for csha in candidate_commits[(c.pr_number, c.sha.lower())]
            ]
            _replayed, replay_bad = replay_verified_commits(payload, lambda args: _run_git(repo_dir, args))
        if replay_bad:
            reasons = _collect_replay_bad(replay_bad, conflict_shas, conflict_prs)
            _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
            return False, reasons
        head_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
        if head_proc.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot resolve staging HEAD: {head_proc.stderr.strip()}")
        cand_sha = _require_hex40(head_proc.stdout, "staging HEAD")
        ok, ci_reasons = verify_candidate_ci(cand_sha, subset)
        if ok:
            verified_subset_sha[tuple(c.sha.lower() for c in subset)] = cand_sha
        return bool(ok), list(ci_reasons or [])

    def test_unit_subset(unit_subset: Sequence[Tuple[PromotionCandidate, ...]]) -> Tuple[bool, List[str]]:
        return test_subset([c for unit in unit_subset for c in unit])

    ok_units, bad_units = bisect_batch(list(chunk_units), test_unit_subset)
    ok_items = [c for unit in ok_units for c in unit]
    _record_bisect_unit_failures(bad_units, conflict_prs, conflict_shas, ejected)
    if not ok_items:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        return chunk_base, []
    subset_key = tuple(c.sha.lower() for c in ok_items)
    cached_sha = verified_subset_sha.get(subset_key)
    if cached_sha:
        _checkout_reset_staging(repo_dir, staging_branch, cached_sha)
        return cached_sha, list(ok_items)
    comb_ok, comb_reasons = test_subset(ok_items)
    if not comb_ok:
        _checkout_reset_staging(repo_dir, staging_branch, chunk_base)
        raise RuntimeError(
            "Fail-Closed: surviving bisected subset failed deterministic re-verification: "
            + ("; ".join(comb_reasons) or "unknown error")
        )
    return verified_subset_sha[subset_key], list(ok_items)


def _cleanup_staging_checkout(
    repo_dir: str,
    original_ref: str,
    original_sha: str,
    staging_branch: str,
    branch_ref: str,
) -> None:
    restore = _run_git(repo_dir, ["checkout", original_ref] if original_ref else ["checkout", "--detach", original_sha])
    if restore.returncode != 0:
        raise RuntimeError(f"Fail-Closed: cannot restore checkout after staging: {restore.stderr.strip()}")
    branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if branch_state.returncode == 0:
        deleted = _run_git(repo_dir, ["branch", "-D", staging_branch])
        if deleted.returncode != 0:
            raise RuntimeError(f"Fail-Closed: cannot clean temporary staging branch {staging_branch}: {deleted.stderr.strip()}")
    elif branch_state.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}: {branch_state.stderr.strip()}")


def isolate_and_build_promotion_head(
    candidates: Sequence[PromotionCandidate],
    *,
    base_sha: str,
    staging_branch: str,
    repo_dir: str,
    verify_candidate_ci: Callable[[str, Sequence[PromotionCandidate]], Tuple[bool, List[str]]],
    batch_size: int = 4,
    exclude_refs: Sequence[str] = (),
    promoted_patch_ids: Optional[Set[str]] = None,
) -> Tuple[str, List[PromotionCandidate], List[IsolatedFailure]]:
    """Build a verified promotion head via chunked bisect_batch + replay_verified_commits.

    Rolls back staging_branch to base_sha on any unisolatable or infrastructure error.
    """
    if not callable(verify_candidate_ci):
        raise ValueError("verify_candidate_ci must be callable")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    clean_base = _require_hex40(base_sha, "base_sha")
    branch_ref = f"refs/heads/{staging_branch}"
    existing_branch = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
    if existing_branch.returncode == 0:
        raise RuntimeError(f"Fail-Closed: temporary staging branch already exists: {staging_branch}")
    if existing_branch.returncode != 1:
        raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
    original_branch = _run_git(repo_dir, ["symbolic-ref", "--quiet", "--short", "HEAD"])
    original_ref = original_branch.stdout.strip() if original_branch.returncode == 0 else ""
    original_sha_proc = _run_git(repo_dir, ["rev-parse", "HEAD"])
    if original_sha_proc.returncode != 0:
        raise RuntimeError("Fail-Closed: cannot preserve original checkout before staging")
    original_sha = original_sha_proc.stdout.strip()

    atomic_units, candidate_commits, ejected = _prepare_playable_candidates(
        candidates, repo_dir, clean_base, exclude_refs, set(promoted_patch_ids or ()),
    )
    current_base = clean_base
    accepted: List[PromotionCandidate] = []
    try:
        _checkout_reset_staging(repo_dir, staging_branch, clean_base)
        for chunk_units in chunk_atomic_units(atomic_units, batch_size):
            current_base, chunk_ok = _run_bisect_chunk(
                chunk_units,
                chunk_base=current_base,
                staging_branch=staging_branch,
                repo_dir=repo_dir,
                candidate_commits=candidate_commits,
                verify_candidate_ci=verify_candidate_ci,
                ejected=ejected,
            )
            accepted.extend(chunk_ok)
    except Exception:
        branch_state = _run_git(repo_dir, ["show-ref", "--verify", "--quiet", branch_ref])
        if branch_state.returncode == 0:
            _checkout_reset_staging(repo_dir, staging_branch, clean_base)
        elif branch_state.returncode != 1:
            raise RuntimeError(f"Fail-Closed: cannot inspect temporary staging branch {staging_branch}")
        raise
    finally:
        _cleanup_staging_checkout(repo_dir, original_ref, original_sha, staging_branch, branch_ref)

    return current_base, accepted, ejected
