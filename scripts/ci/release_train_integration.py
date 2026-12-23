#!/usr/bin/env python3
"""Pure helpers for the daytime release integration branch lifecycle."""
from __future__ import annotations

import inspect
import re
import subprocess
from pathlib import Path
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

try:
    from scripts.ci import _release_train_integration_helpers as _int_helpers
    from scripts.ci import _release_train_integration_sync as _int_sync
except ImportError:  # pragma: no cover
    import _release_train_integration_helpers as _int_helpers  # type: ignore[no-redef]
    import _release_train_integration_sync as _int_sync  # type: ignore[no-redef]

from release_train_git_utils import merge_tree_conflicts as _merge_tree_conflicts, replay_verified_commits
from release_train_common import is_positive_int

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
    commit_sha: str, *, repo_dir: str | None, main_sha: str | None,
) -> bool:
    """Return True iff commit_sha is a clean 2-parent merge of an ancestor of main into release."""
    return _int_helpers.is_clean_main_convergence_merge(
        commit_sha, repo_dir=repo_dir, main_sha=main_sha,
    )


def _record_audit_exception(
    exc: Exception,
    record: Dict[str, Any],
    unverified: List[Dict[str, Any]],
) -> None:
    if type(exc).__name__ == "UnsupportedGitVersionError":
        raise exc
    record.pop("confirmed_bare_commit", None)
    record["reason"] = f"audit error: {exc}"
    record["metadata_validation_error"] = record["reason"]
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

        if _zero_diff_bridge_release_parent(
            commit_sha, repo_dir=repo_dir, main_sha=main_sha, integration_branch=integration_branch,
            list_earlier_release_bases=list_earlier_release_bases,
            verify_ancestor_release_base=verify_ancestor_release_base,
        ) is not None:
            # Structural skip, not a promotion: the commit is a zero-diff bridge merge whose only
            # content is an earlier release branch's history. It is accounted for in the audit
            # ledger so pending == verified + unverified, but it can never become verified.
            record["reason"] = "zero_diff_bridge_parent:structural_skip"
            record["structural_skip"] = True
            unverified.append(record)
            return

        if _is_clean_main_convergence_merge(
            commit_sha, repo_dir=repo_dir, main_sha=main_sha,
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


def _tail_commit_declares_unverified(
    tail_sha: str,
    tail_msg: str,
    unverified_shas: set[str],
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Optional[Callable[[str], Optional[int]]],
) -> bool:
    """Pre-filter tail commits whose message or candidate PR body attests an unverified SHA."""
    if _int_helpers.has_retroactive_attestation_marker(tail_msg):
        return bool(parse_retroactive_attestation_commits(tail_msg) & unverified_shas)
    tail_subject = tail_msg.splitlines()[0] if tail_msg else ""
    numbers = extract_pr_numbers_from_commits([tail_subject])
    pr_num: Optional[int] = numbers[0] if numbers else None
    meta: Any = None
    if pr_num is not None:
        try:
            meta = fetch_pr_meta(pr_num)
        except Exception:
            meta = None
    merge_oid = (
        str((meta.get("mergeCommit") or {}).get("oid") or "").strip().lower()
        if isinstance(meta, Mapping) and isinstance(meta.get("mergeCommit"), Mapping)
        else ""
    )
    if not (isinstance(meta, Mapping) and (not merge_oid or merge_oid == tail_sha.lower())) and resolve_pr_number is not None:
        try:
            resolved = resolve_pr_number(tail_sha)
            if _is_strict_int(resolved) and resolved > 0 and resolved != pr_num:
                meta = fetch_pr_meta(resolved)
        except Exception:
            meta = None
    if not isinstance(meta, Mapping):
        return False
    return bool(parse_retroactive_attestation_commits(meta.get("body")) & unverified_shas)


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

    for idx, commit in enumerate(commits):
        _audit_single_integrated_commit(
            commit,
            fetch_pr_meta,
            verify_evidence,
            repo_dir=repo_dir,
            fetch_prs_for_commit=fetch_prs_for_commit,
            resolve_pr_number=resolve_pr_number,
            integration_branch=integration_branch,
            verify_ancestor_release_base=verify_ancestor_release_base,
            main_sha=main_sha,
            list_earlier_release_bases=list_earlier_release_bases,
            verified=verified,
            unverified=unverified,
            blocked_attestors=blocked_attestors,
            commit_order=commit_order,
            idx=idx,
        )

    verified, unverified = _int_helpers.apply_retroactive_pr_attestations(
        verified,
        unverified,
        repo_dir=repo_dir,
        commit_order=commit_order,
        append_verified_via_fn=_append_verified_via,
        blocked_attestors=blocked_attestors,
    )
    tail_blocked: List[Dict[str, Any]] = []
    if (unverified or blocked_attestors) and tail_commit_shas and repo_dir:
        verified_shas = {
            sha for rec in verified if isinstance(rec.get("commit"), Mapping)
            and _HEX40_RE.fullmatch(sha := str(rec["commit"].get("sha") or "").strip().lower())
        }
        unverified_shas = {
            sha for rec in unverified if isinstance(rec.get("commit"), Mapping)
            and _HEX40_RE.fullmatch(sha := str(rec["commit"].get("sha") or "").strip().lower())
        } | {
            sha for rec in blocked_attestors if isinstance(rec.get("commit"), Mapping)
            and _HEX40_RE.fullmatch(sha := str(rec["commit"].get("sha") or "").strip().lower())
            and sha not in verified_shas and not _int_helpers._has_hard_non_convergeable_label(rec)
        }
        if unverified_shas:
            tail_verified: List[Dict[str, Any]] = []
            tail_unverified: List[Dict[str, Any]] = []
            for raw_tail_sha in tail_commit_shas:
                tail_sha = str(raw_tail_sha or "").strip()
                tail_sha_lower = tail_sha.lower()
                if _HEX40_RE.fullmatch(tail_sha) is None or tail_sha_lower in commit_order:
                    continue
                tail_msg = _int_helpers._read_git_commit_message(repo_dir, tail_sha)
                if not tail_msg:
                    continue
                if not _tail_commit_declares_unverified(
                    tail_sha, tail_msg, unverified_shas, fetch_pr_meta, resolve_pr_number,
                ):
                    continue
                tail_subject = tail_msg.splitlines()[0] if tail_msg else ""
                _audit_single_integrated_commit(
                    {"sha": tail_sha, "subject": tail_subject, "message": tail_msg},
                    fetch_pr_meta,
                    verify_evidence,
                    repo_dir=repo_dir,
                    fetch_prs_for_commit=fetch_prs_for_commit,
                    resolve_pr_number=resolve_pr_number,
                    integration_branch=integration_branch,
                    verify_ancestor_release_base=verify_ancestor_release_base,
                    main_sha=main_sha,
                    list_earlier_release_bases=list_earlier_release_bases,
                    verified=tail_verified,
                    unverified=tail_unverified,
                    blocked_attestors=tail_blocked,
                )
            if tail_verified:
                # Tail-blocked rows are outside this batch. They are ledger-only (reported through
                # ``tail_blocked_attestor_ledger``) and must never be promotion candidates: passing
                # them as ``blocked_attestors`` let a later tail attestor promote a tail row into
                # this batch's ``verified`` list, breaking the `verified + unverified <= commits`
                # denominator. Only the batch's own blocked rows are eligible for promotion here.
                verified, unverified = _int_helpers.apply_retroactive_pr_attestations(
                    verified,
                    unverified,
                    repo_dir=repo_dir,
                    commit_order=commit_order,
                    append_verified_via_fn=_append_verified_via,
                    blocked_attestors=blocked_attestors,
                    extra_attestor_verified=tail_verified,
                )
    def _audit_promoted_main_source(cand: Dict[str, Any]) -> List[Dict[str, Any]]:
        pv: List[Dict[str, Any]] = []
        _audit_single_integrated_commit(cand, fetch_pr_meta, verify_evidence, repo_dir=repo_dir, fetch_prs_for_commit=fetch_prs_for_commit, resolve_pr_number=resolve_pr_number, integration_branch=integration_branch, verify_ancestor_release_base=verify_ancestor_release_base, main_sha=main_sha, list_earlier_release_bases=list_earlier_release_bases, verified=pv, unverified=[], blocked_attestors=[])
        return pv
    unverified = _int_helpers.skip_bare_commits_superseded_on_main(unverified, repo_dir=repo_dir, main_sha=main_sha, already_replayed_shas=already_replayed_shas, audit_commit_fn=_audit_promoted_main_source)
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
