#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

import copy
import inspect
import json
import re
import subprocess
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_integration", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_integration", sys.modules[__name__])

try:
    from scripts.ci import _release_train_integration_helpers as _int_helpers
    from scripts.ci import _release_train_integration_sync as _int_sync
    from scripts.ci._release_train_attestation_helpers import CycleAuditMemo, build_single_audit_memo_key, maybe_prefetch_tail_messages
except ImportError:  # pragma: no cover
    import _release_train_integration_helpers as _int_helpers  # type: ignore[no-redef]
    import _release_train_integration_sync as _int_sync  # type: ignore[no-redef]
    from _release_train_attestation_helpers import CycleAuditMemo, build_single_audit_memo_key, maybe_prefetch_tail_messages  # type: ignore[no-redef]

from release_train_git_utils import merge_tree_conflicts as _merge_tree_conflicts, replay_verified_commits
from release_train_common import is_positive_int, read_local_commit_messages
from gh_transient_retry import (
    RateLimitExceededError,
    is_rate_limit_error,
    is_transient_audit_record,
    is_transient_error,
)
from release_train_signal_guard import run_cancellable_subprocess
try:
    from scripts.ci.repo_profile import (
        SyncPrCompliance,
        matches_compliance_audit_paths,
        resolve_sync_pr_compliance,
    )
except ImportError:  # pragma: no cover
    from repo_profile import (  # type: ignore[no-redef]
        SyncPrCompliance,
        matches_compliance_audit_paths,
        resolve_sync_pr_compliance,
    )

_is_strict_int = _int_helpers._is_strict_int
_parse_release_branch_date = _int_helpers._parse_release_branch_date
_is_valid_release_branch_date = _int_helpers._is_valid_release_branch_date
_RELEASE_BRANCH_DATE_RE = _int_helpers._RELEASE_BRANCH_DATE_RE
diagnose_nonstandard_pr_bases = _int_helpers.diagnose_nonstandard_pr_bases
parse_retroactive_attestation_commits = _int_helpers.parse_retroactive_attestation_commits
fetch_release_branch = _int_sync.fetch_release_branch
initialize_staging_branch = _int_sync.initialize_staging_branch
should_keep_release_branch_locked = _int_sync.should_keep_release_branch_locked
sync_release_branch_to_main = _int_sync.sync_release_branch_to_main
retarget_open_prs = _int_sync.retarget_open_prs
retarget_rollover_open_prs = _int_sync.retarget_rollover_open_prs
eject_replay_failures = _int_sync.eject_replay_failures

_PR_SUBJECT_RE = re.compile(
    r"\(#([1-9][0-9]*)\)[ \t.,;:!?]*\Z"
)


def _invoke_audit_integrated_commits(
    audit_fn: Any, commits: Any, fetch_meta: Any, verify_fn: Any, candidates: Dict[str, Any],
) -> Any:
    """Pass only supported optional audit kwargs while preserving mock side effects."""
    target = getattr(audit_fn, "side_effect", None)
    try:
        params = inspect.signature(target if callable(target) else audit_fn).parameters
    except (TypeError, ValueError):
        kwargs = candidates
    else:
        kwargs = candidates if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()) else {
            k: v for k, v in candidates.items() if k in params and params[k].kind != inspect.Parameter.POSITIONAL_ONLY
        }
    return audit_fn(commits, fetch_meta, verify_fn, **kwargs)


def _append_verified_via(record: Dict[str, Any], method: str) -> None:
    """Preserve every independent verification path without duplicates."""
    current = str(record.get("verified_via") or "")
    methods = current.split("+") if current else []
    if method not in methods:
        methods.append(method)
    record["verified_via"] = "+".join(methods)


def build_integration_protection_payload(
    required_checks: Sequence[str], *, locked: bool = False
) -> Dict[str, Any]:
    """Build the canonical protection payload for a release/* daily integration branch (strict=False)."""
    if not required_checks:
        raise ValueError("required_checks must not be empty")
    return {
        "required_status_checks": {
            "strict": False,
            "checks": [{"context": str(check), "app_id": 15368} for check in required_checks],
        },
        "enforce_admins": True,
        "required_pull_request_reviews": None,
        "restrictions": None,
        "required_linear_history": True,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "lock_branch": bool(locked),
    }


def extract_pr_numbers_from_commits(subjects: Sequence[str]) -> List[int]:
    """Extract at most one terminal squash-merge PR number per subject."""
    numbers: List[int] = []

    for subject in subjects:
        text = str(subject or "")
        match = _PR_SUBJECT_RE.search(text)

        if match is not None:
            numbers.append(int(match.group(1)))

    return numbers


def audit_failure_label(record: Mapping[str, Any]) -> str:
    """Render one unverified audit record with its commit and PR identity."""
    commit = record.get("commit")
    sha = str(commit.get("sha") or "") if isinstance(commit, Mapping) else ""
    number = record.get("pr_number")
    pr = f"#{number}" if _is_strict_int(number) and number > 0 else "(-)"
    return f"{sha[:9] or '(no-sha)'} {pr}: {record.get('reason')}"


class IntegrationAuditBlockedError(RuntimeError):
    """Fail-Closed error raised when integrated-commit audit blocks the release train."""

    train_state = "blocked"

    def __init__(self, unverified: Sequence[Mapping[str, Any]], *, message: Optional[str] = None) -> None:
        self.unverified_commits: List[Dict[str, Any]] = [
            {
                "commit_sha": str((rec.get("commit") or {}).get("sha") or "") if isinstance(rec.get("commit"), Mapping) else "",
                "pr_number": rec.get("pr_number"),
                "reason": str(rec.get("reason") or "evidence rejected"),
                "label": audit_failure_label(rec),
            }
            for rec in unverified
        ]
        details = "; ".join(item["label"] for item in self.unverified_commits)
        super().__init__(message or f"Fail-Closed integration-branch evidence audit failed: {details}")


class TransientAuditError(IntegrationAuditBlockedError):
    """Fail-Closed Phase 0 error raised on transient network/API/proxy outages."""

    @classmethod
    def from_cause(cls, cause: BaseException) -> "TransientAuditError":
        detail = str(cause).strip() or type(cause).__name__
        return cls([{"commit": {"sha": ""}, "pr_number": None, "reason": f"audit error: {detail}", "transient": True}])


def _commit_subject(commit: Any) -> str:
    if isinstance(commit, str):
        return commit.splitlines()[0] if commit else ""
    if isinstance(commit, Mapping):
        subject = commit.get("subject")
        if subject is not None:
            return str(subject)
        nested = commit.get("commit")
        if isinstance(nested, Mapping):
            return str(nested.get("message") or "").splitlines()[0]
    return ""


_HEX40_RE = re.compile(r"[0-9a-fA-F]{40}")
_BLOCKING_INTEGRATED_LABELS = frozenset({
    "release-ejected",
    "release-train-ejected",
    "do-not-merge",
    "needs-owner-triage",
    "owner-reject",
    "owner-rejected",
})
def _has_blocking_label(meta: Any) -> Optional[bool]:
    """Return label-block state; None means the required label metadata is malformed."""
    label_names = _int_helpers._extract_pr_label_names(meta)
    if label_names is None:
        return None
    return any(name in _BLOCKING_INTEGRATED_LABELS for name in label_names)


def _has_owner_reject_isolation_comment(meta: Any) -> Optional[bool]:
    """Return marker state; None means the supplied comment container is malformed."""
    return _int_helpers._owner_reject_isolation_comment_state(meta)


def _blocked_attestor_reason(meta: Any, *, owner_reject_isolation: bool = False) -> str:
    """Machine-readable reason for a commit that was blocked before evidence verification."""
    label_names = _int_helpers._extract_pr_label_names(meta)
    reasons = sorted({
        str(name) for name in (label_names or ()) if name in _BLOCKING_INTEGRATED_LABELS
    })
    if owner_reject_isolation:
        reasons.append("owner-reject-isolation")
    return "blocked_attestor:" + ",".join(reasons or ["unknown"])


def _append_blocked_attestors_as_unverified(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    blocked_attestors: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Expose blocked-attestor drops in the unverified ledger without ever promoting them.

    Runs after retroactive-attestation processing, so these rows cannot enter the generic
    unverified promotion loop; their only promotion path stays the blocked-attestor helper,
    which enforces hard non-convergeable labels. Records already promoted there appear in
    ``verified`` and are not duplicated into the unverified ledger.

    Records are copied, never mutated in place, and every distinct blocked reason for one commit is
    merged into a single row so no PR number or reason is silently dropped.
    """
    verified_shas = {
        str(rec["commit"].get("sha") or "").strip().lower()
        for rec in verified
        if isinstance(rec.get("commit"), Mapping)
    }
    seen_shas = {
        str(rec["commit"].get("sha") or "").strip().lower()
        for rec in unverified
        if isinstance(rec.get("commit"), Mapping)
    }
    ledger = list(unverified)
    merged_by_sha: Dict[str, Dict[str, Any]] = {}
    for record in blocked_attestors:
        if not isinstance(record, Mapping):
            continue
        commit = record.get("commit")
        sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not sha or sha in verified_shas:
            continue
        reason = str(record.get("reason") or "blocked_attestor:unknown")
        merged = merged_by_sha.get(sha)
        if merged is None and sha in seen_shas:
            continue
        if merged is None:
            merged = dict(record)
            merged["blocked_attestor"] = True
            merged["reason"] = reason
            merged["blocked_attestor_reasons"] = [reason]
            merged["blocked_attestor_pr_numbers"] = []
            merged_by_sha[sha] = merged
            seen_shas.add(sha)
            ledger.append(merged)
        elif reason not in merged["blocked_attestor_reasons"]:
            merged["blocked_attestor_reasons"].append(reason)
            merged["reason"] = "; ".join(merged["blocked_attestor_reasons"])
        pr_number = record.get("pr_number")
        if is_positive_int(pr_number) and pr_number not in merged["blocked_attestor_pr_numbers"]:
            merged["blocked_attestor_pr_numbers"].append(pr_number)
    return ledger


def _is_allowed_integration_base(base_ref: Any, integration_branch: str) -> Tuple[bool, bool]:
    """Return (allowed, is_historical_carryover) for a PR baseRefName."""
    if not isinstance(base_ref, str) or not base_ref or not integration_branch:
        return False, False
    if base_ref == integration_branch:
        return True, False
    base_date = _parse_release_branch_date(base_ref)
    target_date = _parse_release_branch_date(integration_branch)
    if base_date is not None and target_date is not None and base_date < target_date:
        return True, True
    return False, False


def _rest_pull_as_pr_meta(candidate: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize one REST commit-to-PR association into PR metadata shape."""
    base = candidate.get("base")
    return {
        "state": candidate.get("state"),
        "mergedAt": candidate.get("merged_at"),
        "baseRefName": base.get("ref") if isinstance(base, Mapping) else None,
        "mergeCommit": {"oid": candidate.get("merge_commit_sha")},
    }


def _integration_contract_violation(
    meta: Any,
    commit_sha: str,
    integration_branch: str,
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Optional[str]:
    """Return the first violated provenance condition, else ``None``.

    The same four conditions gate both the terminal-suffix path and the
    commit-to-PR reverse-lookup path:
      1. the PR is merged (``state`` is ``closed`` or ``MERGED``, with a
         merge timestamp);
      2. the PR base is the audited integration branch (or a strictly earlier
         valid ``release/YYYY-MM-DD`` branch proven by git ancestry);
      3. the PR publishes a well-formed squash merge commit SHA (a
         rebase-merged PR carries none and therefore never matches);
      4. the PR merge commit SHA exactly equals the integrated commit SHA.
         No replay, patch-id, or operator-waiver fallback can relax this identity.
    """
    if not isinstance(meta, Mapping):
        return "PR metadata is unavailable"
    if meta.get("state") not in ("closed", "MERGED"):
        return f"PR state {meta.get('state')!r} is not merged"
    merged_at = meta.get("mergedAt")
    if not isinstance(merged_at, str) or not merged_at:
        return "PR metadata has no merge timestamp"
    if not integration_branch:
        return "the audited integration branch is required for PR provenance"
    base_ref = meta.get("baseRefName")
    allowed_base, is_historical_carryover = _is_allowed_integration_base(base_ref, integration_branch)
    if not allowed_base:
        return (
            f"PR base {base_ref!r} is not "
            f"the audited integration branch {integration_branch!r}"
        )
    merge_obj = meta.get("mergeCommit")
    merge_sha = str(merge_obj.get("oid") or "") if isinstance(merge_obj, Mapping) else ""
    if _HEX40_RE.fullmatch(merge_sha) is None:
        return "PR metadata is missing or has an invalid squash merge commit SHA"
    if merge_sha != commit_sha:
        return "integrated commit SHA does not match the PR squash merge commit"
    if is_historical_carryover:
        if verify_ancestor_release_base is None:
            return (
                f"PR base {base_ref!r} is a historical carry-over for "
                f"{integration_branch!r} but no ancestor verifier is configured"
            )
        ancestry_ok, ancestry_reason = verify_ancestor_release_base(base_ref, commit_sha)
        if not ancestry_ok:
            detail = f": {ancestry_reason}" if ancestry_reason else ""
            return (
                f"historical carry-over PR base {base_ref!r} ancestry proof failed"
                f" for {commit_sha[:12]}{detail}"
            )
    return None


def _reverse_lookup_pr_meta(
    candidates: Any,
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    *,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
) -> Tuple[Optional[int], Any, str]:
    """Resolve exactly one PR satisfying the same contract as the suffix path."""
    if not isinstance(candidates, Sequence) or isinstance(candidates, (str, bytes, bytearray)):
        return None, None, "reverse PR lookup returned an invalid response"
    matches: List[int] = []
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            continue
        number = candidate.get("number")
        if not _is_strict_int(number) or number <= 0:
            continue
        if _integration_contract_violation(
            _rest_pull_as_pr_meta(candidate), commit_sha, integration_branch,
            verify_ancestor_release_base=verify_ancestor_release_base,
        ) is None:
            matches.append(number)
    if len(matches) != 1:
        return None, None, (
            "reverse PR lookup was ambiguous or empty "
            f"(strict matches={len(matches)})"
        )
    meta = fetch_pr_meta(matches[0])
    if not isinstance(meta, Mapping) or meta.get("number") != matches[0]:
        return None, None, (
            "reverse-resolved PR metadata is unavailable or "
            "does not carry the associated PR number"
        )
    violation = _integration_contract_violation(
        meta, commit_sha, integration_branch,
        verify_ancestor_release_base=verify_ancestor_release_base,
    )
    if violation is not None:
        return None, None, f"reverse-resolved PR metadata rejected: {violation}"
    return matches[0], meta, ""


def _zero_diff_bridge_release_parent(
    commit_sha: str, *, repo_dir: str | None, main_sha: str | None, integration_branch: str,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
) -> Optional[str]:
    """Return earlier release/* parent SHA iff commit_sha is a 2-parent zero-diff bridge merge."""
    target_date = _parse_release_branch_date(integration_branch)
    if not (repo_dir and main_sha and _HEX40_RE.fullmatch(main_sha) and target_date and verify_ancestor_release_base and list_earlier_release_bases):
        return None
    run = lambda *a: subprocess.run(["git", *a], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
    parents = run("rev-list", "--parents", "-n", "1", commit_sha)
    fields = parents.stdout.split() if parents.returncode == 0 else []
    if len(fields) != 3 or fields[0].lower() != commit_sha.lower() or fields[1] == fields[2]:
        return None
    p = run("rev-parse", "--verify", f"{commit_sha}^{{tree}}")
    cur_tree = p.stdout.strip() if p.returncode == 0 else ""
    if _HEX40_RE.fullmatch(cur_tree) is None:
        return None
    rel_parents = _int_helpers.find_zero_diff_release_parents(
        fields, cur_tree, main_sha, run,
    )
    if not rel_parents:
        return None
    earlier = [b for b in list_earlier_release_bases() if (d := _parse_release_branch_date(b)) and d < target_date]
    return next((rel for rel in rel_parents if any(verify_ancestor_release_base(base, rel)[0] for base in earlier)), None)


def _is_clean_main_convergence_merge(
    commit_sha: str,
    *,
    repo_dir: str | None,
    main_sha: str | None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
    cycle_memo: Any = None,
) -> bool:
    """Return True iff commit_sha is a clean 2-parent merge of an ancestor of main into release."""
    return _int_helpers.is_clean_main_convergence_merge(
        commit_sha, repo_dir=repo_dir, main_sha=main_sha, verify_commit_trusted_fn=verify_commit_trusted_fn, cycle_memo=cycle_memo,
    )


def _resolve_audit_sync_compliance(repo: str | None, explicit: Any) -> SyncPrCompliance | None:
    if explicit is not None:
        return explicit if getattr(explicit, "enabled", False) else None
    if not repo or not repo.strip():
        return None
    return resolve_sync_pr_compliance(repo)


def _is_trusted_main_sync_commit(
    commit_sha: str,
    *,
    repo_dir: str | None,
    main_sha: str | None,
    verify_commit_trusted_fn: Callable[[str], bool] | None,
    compliance: SyncPrCompliance | None,
) -> bool:
    """Fail-Closed check for single-parent trusted Synced-Main-SHA commits touching only whitelisted audit paths."""
    if compliance is None or not compliance.enabled:
        return False
    if not (repo_dir and main_sha and _HEX40_RE.fullmatch(main_sha) and verify_commit_trusted_fn):
        return False
    run = lambda *a: run_cancellable_subprocess(["git", *a], cwd=repo_dir, timeout=60)
    parents = run("rev-list", "--parents", "-n", "1", commit_sha)
    pfields = parents.stdout.split() if parents.returncode == 0 else []
    if len(pfields) != 2 or pfields[0].lower() != commit_sha.lower() or _HEX40_RE.fullmatch(pfields[1]) is None:
        return False
    tr = run("show", "-s", "--format=%(trailers:key=Synced-Main-SHA,valueonly)", commit_sha)
    if tr.returncode != 0:
        return False
    vals = [ln.strip().lower() for ln in tr.stdout.splitlines() if ln.strip()]
    if not vals or any(_HEX40_RE.fullmatch(v) is None for v in vals) or len(set(vals)) != 1:
        return False
    if run("merge-base", "--is-ancestor", vals[0], main_sha).returncode != 0:
        return False
    diff = run("diff", "--no-renames", "--name-only", pfields[1], commit_sha)
    if diff.returncode != 0:
        return False
    changed = [ln.strip() for ln in diff.stdout.splitlines() if ln.strip()]
    if changed and not matches_compliance_audit_paths(changed, compliance):
        return False
    return bool(verify_commit_trusted_fn(commit_sha))


def _detect_structural_skip_reason(
    commit_sha: str,
    *,
    repo_dir: str | None,
    main_sha: str | None,
    integration_branch: str,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    verify_commit_trusted_fn: Callable[[str], bool] | None,
    sync_pr_compliance: SyncPrCompliance | None,
) -> Optional[str]:
    if _zero_diff_bridge_release_parent(
        commit_sha, repo_dir=repo_dir, main_sha=main_sha, integration_branch=integration_branch,
        list_earlier_release_bases=list_earlier_release_bases,
        verify_ancestor_release_base=verify_ancestor_release_base,
    ) is not None:
        return "zero_diff_bridge_parent:structural_skip"
    if _is_trusted_main_sync_commit(
        commit_sha, repo_dir=repo_dir, main_sha=main_sha,
        verify_commit_trusted_fn=verify_commit_trusted_fn,
        compliance=sync_pr_compliance,
    ):
        return "trusted_main_sync_commit:structural_skip"
    return None


def _record_audit_exception(
    exc: Exception,
    record: Dict[str, Any],
    unverified: List[Dict[str, Any]],
) -> None:
    if type(exc).__name__ == "UnsupportedGitVersionError" or isinstance(exc, RateLimitExceededError):
        raise exc
    record.pop("confirmed_bare_commit", None)
    detail = str(exc).strip()
    exc_text = (
        f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
    ) if (not detail or (is_transient_error(exc) and not is_transient_error(RuntimeError(detail)))) else detail
    record["reason"] = f"audit error: {exc_text}"
    record["metadata_validation_error"] = record["reason"]
    if is_transient_error(exc) or is_rate_limit_error(exc):
        record["transient"] = True
    unverified.append(record)


def _record_audit_outcome(
    ok: bool,
    reason: str,
    record: Dict[str, Any],
    verified: List[Dict[str, Any]],
    unverified: List[Dict[str, Any]],
) -> None:
    if ok:
        if "verified_via=rebase_tree_equivalence" in reason:
            _append_verified_via(record, "rebase_tree_equivalence")
        verified.append(record)
    else:
        record["reason"] = reason
        unverified.append(record)


def _build_verified_review_evidence(
    meta: Mapping[str, Any],
    commit_sha: str,
    *,
    verified_marker: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Extract trusted supersession/body-digest bindings from verified AIMBA_REVIEW_EVIDENCE."""
    head_ref_oid = str(meta.get("headRefOid") or "").strip().lower()
    norm_commit_sha = str(commit_sha or "").strip().lower()
    target_sha = head_ref_oid if re.fullmatch(r"[0-9a-f]{40}", head_ref_oid) else norm_commit_sha
    out: Dict[str, Any] = {}
    if re.fullmatch(r"[0-9a-f]{40}", target_sha):
        out["verified_head_sha"] = target_sha
    if verified_marker is not None:
        ev_sha = str(verified_marker.get("head_sha") or "").strip().lower()
        if re.fullmatch(r"[0-9a-f]{40}", ev_sha):
            out["verified_head_sha"] = ev_sha
            if re.fullmatch(r"[0-9a-f]{40}", head_ref_oid) and ev_sha != head_ref_oid:
                out["verified_for_head_ref_oid"] = head_ref_oid
        digest = str(
            verified_marker.get("verified_pr_body_sha256") or verified_marker.get("pr_body_sha256") or ""
        ).strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            out["verified_pr_body_sha256"] = digest
        sup_list = verified_marker.get("supersedes_commits")
        if isinstance(sup_list, Sequence) and not isinstance(sup_list, (str, bytes, bytearray)):
            out["supersedes_commits"] = [str(x).strip().lower() for x in sup_list if str(x or "").strip()]
        comb_list = verified_marker.get("combine_with_commits")
        if isinstance(comb_list, Sequence) and not isinstance(comb_list, (str, bytes, bytearray)):
            out["combine_with_commits"] = [str(x).strip().lower() for x in comb_list if str(x or "").strip()]
        return out
    return out


def _audit_single_integrated_commit(
    commit: Any,
    fetch_pr_meta: Callable[[int], Any],
    verify_evidence: Callable[[Any], Any],
    *,
    repo_dir: str | None,
    fetch_prs_for_commit: Callable[[str], Any] | None,
    resolve_pr_number: Callable[[str], Optional[int]] | None,
    integration_branch: str,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    main_sha: str | None,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]],
    verified: List[Dict[str, Any]],
    unverified: List[Dict[str, Any]],
    blocked_attestors: List[Dict[str, Any]],
    commit_order: Optional[Dict[str, int]] = None,
    idx: int = 0,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
    sync_pr_compliance: SyncPrCompliance | None = None,
    cycle_memo: Any = None,
) -> None:
    subject = _commit_subject(commit)
    numbers = extract_pr_numbers_from_commits([subject])

    # One squash commit represents one PR. A terminal (#N) is only a
    # candidate; if it is an Issue or otherwise does not bind to this
    # merge commit, use GitHub's authoritative reverse association.
    number = numbers[0] if numbers else None
    record: Dict[str, Any] = {
        "commit": commit,
        "pr_number": number,
    }

    try:
        commit_sha = (
            str(commit.get("sha") or "")
            if isinstance(commit, Mapping)
            else ""
        )

        if _HEX40_RE.fullmatch(commit_sha) is None:
            record["reason"] = "integrated commit SHA is missing or invalid"
            unverified.append(record)
            return
        if commit_order is not None:
            commit_order.setdefault(commit_sha.lower(), idx)

        if (skip_reason := _detect_structural_skip_reason(
            commit_sha, repo_dir=repo_dir, main_sha=main_sha, integration_branch=integration_branch,
            list_earlier_release_bases=list_earlier_release_bases,
            verify_ancestor_release_base=verify_ancestor_release_base,
            verify_commit_trusted_fn=verify_commit_trusted_fn,
            sync_pr_compliance=sync_pr_compliance,
        )) is not None:
            record["reason"] = skip_reason
            record["structural_skip"] = True
            unverified.append(record)
            return

        if _is_clean_main_convergence_merge(
            commit_sha, repo_dir=repo_dir, main_sha=main_sha, verify_commit_trusted_fn=verify_commit_trusted_fn, cycle_memo=cycle_memo,
        ):
            return

        meta = fetch_pr_meta(number) if number is not None else None
        if (
            number is not None
            and isinstance(meta, Mapping)
            and meta.get("number") != number
        ):
            violation = (
                f"PR metadata returned for #{meta.get('number')} "
                f"does not match requested #{number}"
            )
        else:
            violation = _integration_contract_violation(
                meta, commit_sha, integration_branch,
                verify_ancestor_release_base=verify_ancestor_release_base,
            )
        fail_reason = ""
        if violation is not None:
            number, meta, fail_reason = _int_helpers.resolve_audit_pr_fallback(
                commit_sha, number, violation, integration_branch, record,
                fetch_pr_meta=fetch_pr_meta, resolve_pr_number=resolve_pr_number,
                fetch_prs_for_commit=fetch_prs_for_commit,
                verify_ancestor_release_base=verify_ancestor_release_base,
                contract_violation_fn=_integration_contract_violation,
                reverse_lookup_fn=_reverse_lookup_pr_meta,
                is_strict_int_fn=_is_strict_int,
            )
        if fail_reason:
            record["pr_number"] = None
            record["reason"] = fail_reason
            unverified.append(record)
            return

        record["pr_meta"] = meta

        blocking_label = _has_blocking_label(meta)
        if blocking_label is None:
            record["reason"] = "PR labels metadata is missing or malformed"
            record["metadata_validation_error"] = record["reason"]
            unverified.append(record)
            return
        if blocking_label:
            record["reason"] = _blocked_attestor_reason(meta)
            record["blocked_attestor"] = True
            blocked_attestors.append(record)
            return

        owner_reject_isolation = _has_owner_reject_isolation_comment(meta)
        if owner_reject_isolation is None:
            record["reason"] = "PR comments metadata is malformed"
            record["metadata_validation_error"] = record["reason"]
            unverified.append(record)
            return
        if owner_reject_isolation:
            record["reason"] = _blocked_attestor_reason(meta, owner_reject_isolation=True)
            record["blocked_attestor"] = True
            blocked_attestors.append(record)
            return

        verify_meta = dict(meta) if isinstance(meta, Mapping) else meta
        if isinstance(verify_meta, dict):
            verify_meta["_integration_commit_sha"] = commit_sha
        outcome = verify_evidence(verify_meta)
        ok, reason = _int_helpers.evaluate_evidence_outcome(outcome)
        if ok and isinstance(meta, Mapping):
            verified_obj = None
            if isinstance(outcome, tuple) and len(outcome) >= 3 and isinstance(outcome[2], Mapping):
                verified_obj = outcome[2]
            elif isinstance(verify_meta, Mapping) and isinstance(verify_meta.get("_verified_review_marker"), Mapping):
                verified_obj = verify_meta["_verified_review_marker"]
            record["review_evidence"] = _build_verified_review_evidence(
                meta, commit_sha, verified_marker=verified_obj,
            )
        _record_audit_outcome(ok, reason, record, verified, unverified)

    except Exception as exc:
        _record_audit_exception(exc, record, unverified)


def _valid_record_shas(records: Sequence[Mapping[str, Any]], *, skip_hard_blocked: bool = False) -> set[str]:
    return {
        sha for rec in records if isinstance(rec.get("commit"), Mapping)
        and _HEX40_RE.fullmatch(sha := str(rec["commit"].get("sha") or "").strip().lower())
        and (not skip_hard_blocked or not _int_helpers._has_hard_non_convergeable_label(rec))
    }


def _invoke_single_audit_with_memo(
    cycle_memo: Any, memo_key: Optional[Tuple[str, ...]], cand: Any, raw_sha: str,
    run_single: Callable[[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]], None],
    v_out: List[Dict[str, Any]], u_out: List[Dict[str, Any]], ba_out: List[Dict[str, Any]],
    *, idx: int, order_map: Optional[Dict[str, int]],
) -> None:
    if memo_key is None:
        run_single(v_out, u_out, ba_out)
        return
    cached = cycle_memo.get_single_audit(memo_key)
    if cached is not None:
        if order_map is not None:
            order_map.setdefault(raw_sha, idx)
        for src, dst in zip(cached, (v_out, u_out, ba_out)):
            for rec in src:
                rec["commit"] = copy.deepcopy(cand)
                dst.append(rec)
        return
    v_tmp: List[Dict[str, Any]] = []
    u_tmp: List[Dict[str, Any]] = []
    ba_tmp: List[Dict[str, Any]] = []
    run_single(v_tmp, u_tmp, ba_tmp)
    if not any(is_transient_audit_record(u) or u.get("metadata_validation_error") for u in u_tmp):
        cycle_memo.put_single_audit(memo_key, v_tmp, u_tmp, ba_tmp)
    v_out.extend(v_tmp)
    u_out.extend(u_tmp)
    ba_out.extend(ba_tmp)


def audit_integrated_commits(
    commits: Sequence[Any],
    fetch_pr_meta: Callable[[int], Any],
    verify_evidence: Callable[[Any], Any],
    *,
    repo_dir: str | None = None,
    fetch_commit: Callable[[str], Any] | None = None,
    fetch_prs_for_commit: Callable[[str], Any] | None = None,
    resolve_pr_number: Callable[[str], Optional[int]] | None = None,
    integration_branch: str,
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    main_sha: str | None = None,
    list_earlier_release_bases: Optional[Callable[[], Sequence[str]]] = None,
    tail_commit_shas: Sequence[str] = (),
    tail_blocked_attestor_ledger: Optional[List[Dict[str, Any]]] = None,
    already_replayed_shas: Sequence[str] | set[str] = (),
    repo: str | None = None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
    sync_pr_compliance: Any = None,
    cycle_memo: Any = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fail-closed audit of one squash PR per integrated commit.

    The PR number is extracted only from the terminal GitHub squash-merge
    suffix when it resolves to a merged PR for this commit. Otherwise, an
    optional commit-to-PR reverse lookup must identify exactly one merged PR
    on the audited integration branch. Both paths run the identical
    four-condition provenance contract before review evidence is consulted.

    ``tail_blocked_attestor_ledger`` is an out-parameter for blocked-attestor rows found while
    scanning ``tail_commit_shas``. Tail commits are not part of this batch, so those rows are
    reported separately instead of inflating this batch's ``unverified`` ledger.
    """
    verified: List[Dict[str, Any]] = []
    unverified: List[Dict[str, Any]] = []
    blocked_attestors: List[Dict[str, Any]] = []
    commit_order: Dict[str, int] = {}
    eff_compliance = _resolve_audit_sync_compliance(repo, sync_pr_compliance)

    def _audit_one(
        cand: Any, v_out: List[Dict[str, Any]], u_out: List[Dict[str, Any]], ba_out: List[Dict[str, Any]],
        *, idx: int = 0, order_map: Optional[Dict[str, int]] = None,
    ) -> None:
        raw_sha = str(cand.get("sha") or "").strip().lower() if isinstance(cand, Mapping) else ""
        memo_key = build_single_audit_memo_key(
            repo_dir=repo_dir, repo=repo, integration_branch=integration_branch, main_sha=main_sha,
            commit_sha=raw_sha, subject=_commit_subject(cand),
            message=str(cand.get("message") or "") if isinstance(cand, Mapping) else "",
            sync_pr_compliance=eff_compliance,
            has_commit_trusted_fn=verify_commit_trusted_fn is not None,
            has_ancestor_base_fn=verify_ancestor_release_base is not None,
            has_earlier_bases_fn=list_earlier_release_bases is not None,
            has_prs_for_commit_fn=fetch_prs_for_commit is not None,
            has_resolve_pr_fn=resolve_pr_number is not None,
        ) if (cycle_memo is not None and _HEX40_RE.fullmatch(raw_sha)) else None
        def _run_s(vo: List[Dict[str, Any]], uo: List[Dict[str, Any]], bao: List[Dict[str, Any]]) -> None:
            _audit_single_integrated_commit(
                cand, fetch_pr_meta, verify_evidence, repo_dir=repo_dir,
                fetch_prs_for_commit=fetch_prs_for_commit, resolve_pr_number=resolve_pr_number,
                integration_branch=integration_branch, verify_ancestor_release_base=verify_ancestor_release_base,
                main_sha=main_sha, list_earlier_release_bases=list_earlier_release_bases,
                verified=vo, unverified=uo, blocked_attestors=bao,
                commit_order=order_map, idx=idx, verify_commit_trusted_fn=verify_commit_trusted_fn,
                sync_pr_compliance=eff_compliance, cycle_memo=cycle_memo,
            )
        _invoke_single_audit_with_memo(cycle_memo, memo_key, cand, raw_sha, _run_s, v_out, u_out, ba_out, idx=idx, order_map=order_map)

    for idx, commit in enumerate(commits):
        prev_u = len(unverified)
        _audit_one(commit, verified, unverified, blocked_attestors, idx=idx, order_map=commit_order)
        if any(is_transient_audit_record(u) for u in unverified[prev_u:]):
            return verified, unverified

    verified, unverified = _int_helpers.apply_retroactive_pr_attestations(
        verified, unverified, repo_dir=repo_dir, commit_order=commit_order,
        append_verified_via_fn=_append_verified_via, blocked_attestors=blocked_attestors,
        cycle_memo=cycle_memo,
    )
    tail_blocked: List[Dict[str, Any]] = []
    if (unverified or blocked_attestors) and tail_commit_shas and repo_dir:
        verified_shas = _valid_record_shas(verified)
        unverified_shas = _valid_record_shas(unverified) | (_valid_record_shas(blocked_attestors, skip_hard_blocked=True) - verified_shas)
        if unverified_shas:
            maybe_prefetch_tail_messages(cycle_memo, repo_dir, tail_commit_shas, read_local_commit_messages)
            tail_verified: List[Dict[str, Any]] = []
            tail_unverified: List[Dict[str, Any]] = []
            for raw_tail_sha in tail_commit_shas:
                tail_sha = str(raw_tail_sha or "").strip()
                if _HEX40_RE.fullmatch(tail_sha) is None or tail_sha.lower() in commit_order:
                    continue
                tail_msg = _int_helpers._read_git_commit_message(repo_dir, tail_sha, cycle_memo=cycle_memo)
                if not tail_msg or not (parse_retroactive_attestation_commits(tail_msg) & unverified_shas):
                    continue
                _audit_one({"sha": tail_sha, "subject": tail_msg.splitlines()[0], "message": tail_msg}, tail_verified, tail_unverified, tail_blocked)
            if tail_verified:
                verified, unverified = _int_helpers.apply_retroactive_pr_attestations(
                    verified, unverified, repo_dir=repo_dir, commit_order=commit_order,
                    append_verified_via_fn=_append_verified_via, blocked_attestors=blocked_attestors,
                    extra_attestor_verified=tail_verified,
                    cycle_memo=cycle_memo,
                )

    def _audit_promoted_main_source(cand: Dict[str, Any]) -> List[Dict[str, Any]]:
        pv: List[Dict[str, Any]] = []
        _audit_one(cand, pv, [], [])
        return pv

    if (unverified or blocked_attestors) and already_replayed_shas and repo_dir and main_sha and _HEX40_RE.fullmatch(str(main_sha).strip()):
        maybe_prefetch_tail_messages(cycle_memo, repo_dir, tuple(already_replayed_shas), read_local_commit_messages)

    unverified = _int_helpers.skip_bare_commits_superseded_on_main(
        unverified, repo_dir=repo_dir, main_sha=main_sha,
        already_replayed_shas=already_replayed_shas, audit_commit_fn=_audit_promoted_main_source,
        cycle_memo=cycle_memo,
    )
    verified, unverified = _int_helpers.promote_pr_records_attested_on_main(
        verified, unverified, repo_dir=repo_dir, main_sha=main_sha, already_replayed_shas=already_replayed_shas,
        audit_commit_fn=_audit_promoted_main_source, append_verified_via_fn=_append_verified_via, blocked_attestors=blocked_attestors, commit_order=commit_order,
        cycle_memo=cycle_memo)
    # Only the audited batch's own blocked attestors belong in this batch's ledger. Tail-scan rows
    # describe commits outside ``commits``; counting them here would make
    # len(verified) + len(unverified) exceed the audited commit count.
    unverified = _append_blocked_attestors_as_unverified(verified, unverified, blocked_attestors)
    if tail_blocked_attestor_ledger is not None:
        tail_blocked_attestor_ledger[:] = _append_blocked_attestors_as_unverified(
            verified, tail_blocked_attestor_ledger, tail_blocked,
        )
    return verified, unverified



def diagnose_superseded_integrations(
    open_prs: Sequence[Mapping[str, Any]],
    integrated_commits: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Diagnose open PRs superseded by integrated Issues or overlapping files."""
    report: Dict[str, Any] = {
        "status": "complete",
        "matches": [],
        "invalid_open_prs": [],
        "invalid_integrated_commits": [],
    }
    if not _int_helpers.is_valid_sequence(open_prs):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({"index": None, "reason": "open_prs must be a sequence"})
        return report
    if not _int_helpers.is_valid_sequence(integrated_commits):
        report["status"] = "incomplete"
        report["invalid_integrated_commits"].append({"index": None, "reason": "integrated_commits must be a sequence"})
        return report
    integrations = _int_helpers.collect_valid_integrations(
        integrated_commits, report["invalid_integrated_commits"], _is_strict_int,
    )
    for index, item in enumerate(open_prs):
        match = _int_helpers.match_open_pr_against_integrations(
            index, item, integrations, report["invalid_open_prs"], _is_strict_int,
        )
        if match is not None:
            report["matches"].append(match)
    if report["invalid_open_prs"] or report["invalid_integrated_commits"]:
        report["status"] = "incomplete"
    return report


def make_rest_commit_trust_verifier(
    gh: Any,
    repo: str,
    *,
    cycle_memo: Any = None,
) -> Callable[[str], bool]:
    """Build a Fail-Closed REST author/committer verifier that surfaces transient API errors."""
    try:
        from scripts.ci._release_train_locking_helpers import is_rest_commit_json_trusted, resolve_repo_trusted_logins
    except ImportError:  # pragma: no cover
        from _release_train_locking_helpers import is_rest_commit_json_trusted, resolve_repo_trusted_logins  # type: ignore[no-redef]
    trusted_set = resolve_repo_trusted_logins(repo)

    def _verify(commit_sha: str) -> bool:
        norm = (commit_sha or "").strip().lower()
        if not repo or not _HEX40_RE.fullmatch(norm):
            return False
        if cycle_memo is not None:
            hit, cached = cycle_memo.get_rest_commit_trust(repo, norm)
            if hit:
                return cached
        try:
            run_fn = getattr(gh, "_run_with_transient_retry", None)
            raw = (run_fn if callable(run_fn) else gh._run)(["gh", "api", f"repos/{repo}/commits/{norm}"])
        except Exception as exc:
            if is_transient_error(exc) or is_rate_limit_error(exc):
                raise
            return False
        trusted = is_rest_commit_json_trusted(raw, trusted_set)
        if cycle_memo is not None and isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except (ValueError, TypeError):
                parsed = None
            if (
                isinstance(parsed, dict)
                and str(parsed.get("sha") or "").strip().lower() == norm
                and isinstance(parsed.get("commit"), Mapping)
            ):
                cycle_memo.put_rest_commit_trust(repo, norm, trusted)
        return trusted

    return _verify


def merge_structural_skips_into_batch_state(batch_state: Optional[Dict[str, Any]], structural_skips: Sequence[Any]) -> None:
    if not structural_skips or batch_state is None:
        return
    batch_state["structural_skips"] = list(structural_skips)
    merged = list(batch_state.get("structural_skip_shas") or ())
    seen = {str(s).strip().lower() for s in merged}
    for rec in structural_skips:
        s = str(((rec.get("commit") or {}).get("sha")) or "").strip().lower() if isinstance(rec, dict) else ""
        if s and s not in seen:
            seen.add(s)
            merged.append(s)
    batch_state["structural_skip_shas"] = merged
    batch_state["structural_skip_commits"] = len(merged)
