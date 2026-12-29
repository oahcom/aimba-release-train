"""Private stdlib-only helpers for release_train_integration audit and PR diagnostics."""
from __future__ import annotations

from datetime import date, datetime
import math
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import inspect

_RELEASE_BRANCH_DATE_RE = re.compile(r"release/([0-9]{4}-[0-9]{2}-[0-9]{2})")
ROLLOVER_RETARGET_ENABLED_ENV = "AIMBA_ROLLOVER_RETARGET_ENABLED"
ROLLOVER_RETARGET_MAX_PRS_ENV = "AIMBA_ROLLOVER_RETARGET_MAX_PRS"
ROLLOVER_RETARGET_COMMENT_ENABLED_ENV = "AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED"
DEFAULT_ROLLOVER_RETARGET_MAX_PRS = 20
MIN_ROLLOVER_RETARGET_MAX_PRS = 1
MAX_ROLLOVER_RETARGET_MAX_PRS = 100


def parse_rollover_bool_env(
    env_name: str, *, default: bool = True, env: Optional[Mapping[str, str]] = None
) -> bool:
    """Parse a rollover boolean env toggle (Fail-Closed to False on invalid values)."""
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(
        env_name,
        default=default,
        env=env,
        on_invalid="false",
        log_prefix="[release-train]",
    )


def resolve_rollover_retarget_max_prs(env: Optional[Mapping[str, str]] = None) -> int:
    """Resolve bounded AIMBA_ROLLOVER_RETARGET_MAX_PRS in [1, 100] (Fail-Closed)."""
    try:
        from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
    except ImportError:  # pragma: no cover
        from _release_train_turbo_runtime import parse_bounded_int_env  # type: ignore[no-redef]
    return parse_bounded_int_env(
        ROLLOVER_RETARGET_MAX_PRS_ENV,
        DEFAULT_ROLLOVER_RETARGET_MAX_PRS,
        min_value=MIN_ROLLOVER_RETARGET_MAX_PRS,
        max_value=MAX_ROLLOVER_RETARGET_MAX_PRS,
        env=env,
    )


def _rollover_comment_marker(old_base: str, new_base: str) -> str:
    return f"<!-- aimba-rollover-retarget: old_base={old_base} new_base={new_base} -->"


def build_rollover_retarget_comment(old_base: str, new_base: str, *, compare_status: str) -> str:
    """Build idempotent audit comment for automatic rollover base retargeting."""
    marker = _rollover_comment_marker(old_base, new_base)
    return (
        f"{marker}\n"
        f"**[Release Train Rollover Retarget]** Automatically retargeted PR base from `{old_base}` to `{new_base}` "
        f"after CST midnight rollover (`compare_status={compare_status}`, `ahead_by=0` verified).\n\n"
        "Existing `head_sha`, Owner Gate receipts, and `AIMBA_REVIEW_EVIDENCE` remain valid — no re-review is required."
    )


def _comment_contains_marker(comments: Any, marker: str) -> bool:
    for item in comments or ():
        text = item.get("body") if isinstance(item, Mapping) else item
        if isinstance(text, str) and marker in text:
            return True
    return False


def post_rollover_audit_comment(
    gh: Any, pr_number: int, old_base: str, new_base: str,
    *, compare_status: str, comment_failures: Optional[List[Dict[str, Any]]] = None,
) -> None:
    if bool(getattr(gh, "dry_run", False)):
        return
    comment_fn = getattr(gh, "comment_pr", None)
    if not callable(comment_fn):
        return
    try:
        from scripts.ci.release_train_signal_guard import RunCancelledError
        from scripts.ci._release_train_turbo_runtime import UnreapedChildProcessError
    except ImportError:  # pragma: no cover
        from release_train_signal_guard import RunCancelledError  # type: ignore[no-redef]
        from _release_train_turbo_runtime import UnreapedChildProcessError  # type: ignore[no-redef]
    marker = _rollover_comment_marker(old_base, new_base)
    list_fn = getattr(gh, "list_pr_comments", None)
    if callable(list_fn):
        try:
            if _comment_contains_marker(list_fn(pr_number), marker):
                return
        except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
            raise
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(f"[release-train] WARNING: rollover_retarget comment dedup check failed for PR #{pr_number}: {err}", file=sys.stderr)
            if comment_failures is not None:
                comment_failures.append({"number": pr_number, "old_base": old_base, "error": err})
            return
    body = build_rollover_retarget_comment(old_base, new_base, compare_status=compare_status)
    try:
        comment_fn(pr_number, body)
    except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
        raise
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
        print(f"[release-train] WARNING: rollover_retarget comment failed for PR #{pr_number}: {err}", file=sys.stderr)
        if comment_failures is not None:
            comment_failures.append({"number": pr_number, "old_base": old_base, "error": err})


def discover_older_release_bases_with_prs(
    gh: Any, today_date: Any, yesterday_branch: str
) -> Tuple[List[str], Dict[str, List[int]], bool]:
    list_diag = getattr(gh, "list_open_prs_for_diagnostics", None)
    if not callable(list_diag):
        return [yesterday_branch], {}, False
    diag_params = inspect.signature(list_diag).parameters
    diag_kw = {k: v for k, v in (("fields", "number,baseRefName"), ("fail_on_truncation", True)) if k in diag_params}
    candidates: Dict[Any, str] = {}
    prs_by_base: Dict[str, List[int]] = {}
    for pr in list_diag(**diag_kw) or ():
        if not isinstance(pr, Mapping):
            continue
        base = str(pr.get("baseRefName") or "").strip()
        parsed = _parse_release_branch_date(base)
        if parsed is None or parsed >= today_date:
            continue
        candidates[parsed] = base
        num = pr.get("number")
        if isinstance(num, int) and not isinstance(num, bool) and num > 0:
            prs_by_base.setdefault(base, []).append(num)
    prs_by_base = {b: sorted(set(nums)) for b, nums in prs_by_base.items()}
    return [candidates[d] for d in sorted(candidates)], prs_by_base, True


def verify_rollover_bases(
    gh: Any, existing_bases: Sequence[str], today_branch: str, prs_by_base: Mapping[str, List[int]]
) -> Tuple[List[Tuple[str, str]], List[Dict[str, Any]]]:
    eligible_bases: List[Tuple[str, str]] = []
    refused_bases: List[Dict[str, Any]] = []
    for old_base in existing_bases:
        cmp = gh.compare_branches(today_branch, old_base)
        ahead_by = cmp.get("ahead_by") if isinstance(cmp, Mapping) else None
        cmp_status = str(cmp.get("status") or "").strip().lower() if isinstance(cmp, Mapping) else ""
        if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
            raise RuntimeError(
                f"Fail-Closed: compare_branches({today_branch!r}, {old_base!r}) returned invalid ahead_by={ahead_by!r}"
            )
        if ahead_by > 0 or (cmp_status and cmp_status not in ("identical", "behind")):
            open_pr_nums = list(prs_by_base.get(old_base, ()))
            print(
                f"[release-train] rollover_retarget_refused old_base={old_base} new_base={today_branch} "
                f"compare_status={cmp_status or 'unknown'} ahead_by={ahead_by} open_pr_numbers={open_pr_nums}",
                file=sys.stderr,
            )
            refused_bases.append({
                "old_base": old_base, "ahead_by": ahead_by,
                "compare_status": cmp_status or "unknown", "open_pr_numbers": open_pr_nums,
            })
            continue
        eligible_bases.append((old_base, cmp_status or "ancestor"))
    return eligible_bases, refused_bases


def execute_rollover_retargets(
    gh: Any, eligible_bases: Sequence[Tuple[str, str]], today_branch: str,
    prs_by_base: Mapping[str, List[int]], *, max_prs: int, comment_enabled: bool,
    retarget_fn: Callable[..., List[int]],
) -> Tuple[List[int], List[Dict[str, Any]], List[Dict[str, Any]], int]:
    retargeted: List[int] = []
    seen: set[int] = set()
    failures: List[Dict[str, Any]] = []
    comment_failures: List[Dict[str, Any]] = []
    remaining, truncated_count = max_prs, 0
    params = inspect.signature(retarget_fn).parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    for old_base, cmp_status in eligible_bases:
        if remaining <= 0:
            known = prs_by_base.get(old_base)
            truncated_count += len(known) if known is not None else len(list(gh.list_open_prs_by_base(old_base) or ()))
            continue
        base_failures: List[Dict[str, Any]] = []
        base_truncated: List[int] = []
        opt_kw: Dict[str, Any] = {
            "failures": base_failures, "max_prs": remaining, "truncated_out": base_truncated,
            "comment_enabled": comment_enabled, "compare_status": cmp_status, "comment_failures": comment_failures,
        }
        call_kw = opt_kw if has_var_kw else {k: v for k, v in opt_kw.items() if k in params}
        base_retargeted = list(retarget_fn(gh, old_base, today_branch, **call_kw))
        for num in base_retargeted:
            if num not in seen:
                seen.add(num)
                retargeted.append(num)
        for item in base_failures:
            failures.append({"old_base": old_base, **dict(item)})
        remaining = max(0, remaining - (len(base_retargeted) + len(base_failures)))
        truncated_count += sum(base_truncated)
    return retargeted, failures, comment_failures, truncated_count
try:
    from scripts.ci.release_train_common import _LOWER_HEX40_RE, _OWNER_REJECT_ISOLATION_MARKER, extract_pr_label_names as _extract_pr_label_names, extract_pr_metadata_entries, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state
    from scripts.ci._release_train_attestation_helpers import _ALLOWED_ATTESTATION_KEYS, _FENCED_CODE_RE, _HARD_NON_CONVERGEABLE_LABELS, _INLINE_CODE_RE, _RETROACTIVE_ATTESTATION_MARKER_RE, _RETROACTIVE_ATTESTATION_RE, _collect_verified_attestors, _has_hard_non_convergeable_label, _is_retroactively_promoted, _is_strict_git_ancestor, _match_verified_attestor, _promote_attested_blocked_records, _read_git_commit_message, apply_retroactive_pr_attestations, parse_retroactive_attestation_commits, promote_pr_records_attested_on_main, skip_bare_commits_superseded_on_main
except ImportError:  # pragma: no cover
    from release_train_common import _LOWER_HEX40_RE, _OWNER_REJECT_ISOLATION_MARKER, extract_pr_label_names as _extract_pr_label_names, extract_pr_metadata_entries, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state  # type: ignore[no-redef]
    from _release_train_attestation_helpers import _ALLOWED_ATTESTATION_KEYS, _FENCED_CODE_RE, _HARD_NON_CONVERGEABLE_LABELS, _INLINE_CODE_RE, _RETROACTIVE_ATTESTATION_MARKER_RE, _RETROACTIVE_ATTESTATION_RE, _collect_verified_attestors, _has_hard_non_convergeable_label, _is_retroactively_promoted, _is_strict_git_ancestor, _match_verified_attestor, _promote_attested_blocked_records, _read_git_commit_message, apply_retroactive_pr_attestations, parse_retroactive_attestation_commits, promote_pr_records_attested_on_main, skip_bare_commits_superseded_on_main  # type: ignore[no-redef]


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _parse_release_branch_date(branch: Any) -> Optional[date]:
    """Parse a strict release/YYYY-MM-DD branch name into a real calendar date."""
    if not isinstance(branch, str):
        return None
    match = _RELEASE_BRANCH_DATE_RE.fullmatch(branch)
    if match is None:
        return None
    try:
        return date.fromisoformat(match.group(1))
    except ValueError:
        return None


def _is_valid_release_branch_date(branch: str) -> bool:
    """Return whether a release branch suffix is a real YYYY-MM-DD calendar date."""
    try:
        datetime.strptime(branch.removeprefix("release/"), "%Y-%m-%d")
    except ValueError:
        return False
    return True


def find_zero_diff_release_parents(
    fields: Sequence[str],
    cur_tree: str,
    main_sha: str,
    run_fn: Callable[..., Any],
) -> List[str]:
    rel_parents: List[str] = []
    for main_cand, rel in ((fields[1], fields[2]), (fields[2], fields[1])):
        if run_fn("merge-base", "--is-ancestor", main_cand, main_sha).returncode != 0:
            continue
        rt = run_fn("rev-parse", "--verify", f"{rel}^{{tree}}")
        if rt.returncode == 0 and rt.stdout.strip() == cur_tree:
            rel_parents.append(rel)
    return rel_parents


_NO_MERGED_PR_REASON = "no merged PR associated with commit SHA"


def _is_confirmed_no_merged_pr_candidates(candidates: Any, commit_sha: str) -> bool:
    """Return True iff candidates is a valid PR list proving no merged PR owns commit_sha.

    Any merged PR in the list disqualifies the confirmation regardless of ``merge_commit_sha``:
    squash, merge and rebase merges all associate the PR with the commit through other fields, and
    a missing/oddly typed merge SHA must never turn a merged PR into a "bare commit" promotion.
    A valid empty list is GitHub's authoritative "no PR associated with this commit" answer and
    confirms a bare commit; malformed/error responses are non-sequences and fail closed above.
    """
    if not is_valid_sequence(candidates):
        return False
    for candidate in candidates:
        if not isinstance(candidate, Mapping):
            return False
        num = candidate.get("number")
        if not _is_strict_int(num) or num <= 0:
            return False
        merged_at = candidate.get("merged_at")
        if (isinstance(merged_at, str) and merged_at.strip()) or candidate.get("merged") is True:
            return False
    return True


def resolve_pr_via_authoritative_callback(
    commit_sha: str,
    integration_branch: str,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Callable[[str], Optional[int]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    contract_violation_fn: Callable[..., Optional[str]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[int], Any, str]:
    resolved = resolve_pr_number(commit_sha)
    if resolved is None:
        return None, None, _NO_MERGED_PR_REASON
    if not is_strict_int_fn(resolved) or resolved <= 0:
        return None, None, f"invalid resolved PR number: {resolved!r}"
    meta = fetch_pr_meta(resolved)
    if not isinstance(meta, Mapping) or meta.get("number") != resolved:
        return (
            None,
            None,
            "reverse-resolved PR metadata is unavailable or does not carry the associated PR number",
        )
    reverse_violation = contract_violation_fn(
        meta, commit_sha, integration_branch,
        verify_ancestor_release_base=verify_ancestor_release_base,
    )
    if reverse_violation is not None:
        return None, None, "reverse-resolved PR metadata rejected: " + reverse_violation
    return resolved, meta, ""


def resolve_audit_pr_fallback(
    commit_sha: str,
    suffix_number: Optional[int],
    violation: str,
    integration_branch: str,
    record: Dict[str, Any],
    *,
    fetch_pr_meta: Callable[[int], Any],
    resolve_pr_number: Optional[Callable[[str], Optional[int]]],
    fetch_prs_for_commit: Optional[Callable[[str], Any]],
    verify_ancestor_release_base: Optional[Callable[[str, str], Tuple[bool, str]]],
    contract_violation_fn: Callable[..., Optional[str]],
    reverse_lookup_fn: Callable[..., Tuple[Optional[int], Any, str]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[int], Any, str]:
    record.pop("confirmed_bare_commit", None)
    confirmed_bare = False
    has_resolver = False
    if resolve_pr_number is not None:
        has_resolver = True
        record["pr_number"] = None
        number, meta, lookup_reason = resolve_pr_via_authoritative_callback(
            commit_sha, integration_branch, fetch_pr_meta, resolve_pr_number,
            verify_ancestor_release_base, contract_violation_fn, is_strict_int_fn,
        )
        confirmed_bare = number is None and lookup_reason == _NO_MERGED_PR_REASON
    elif fetch_prs_for_commit is not None:
        has_resolver = True
        candidates = fetch_prs_for_commit(commit_sha)
        number, meta, lookup_reason = reverse_lookup_fn(
            candidates, commit_sha,
            str(integration_branch or ""), fetch_pr_meta,
            verify_ancestor_release_base=verify_ancestor_release_base,
        )
        confirmed_bare = number is None and _is_confirmed_no_merged_pr_candidates(candidates, commit_sha)
    else:
        number, meta, lookup_reason = None, None, "no authoritative commit-to-PR resolver is configured"
    if number is not None:
        record["pr_number"] = number
        return number, meta, ""
    reason = (
        f"commit subject has no (#PR) reference; reverse lookup: {lookup_reason}"
        if suffix_number is None
        else f"{violation}; reverse lookup: {lookup_reason}"
    )
    if confirmed_bare:
        record["confirmed_bare_commit"] = True
    elif has_resolver:
        record["metadata_validation_error"] = reason
    return None, None, reason


def evaluate_evidence_outcome(outcome: Any) -> Tuple[bool, str]:
    if isinstance(outcome, tuple):
        ok = bool(outcome[0]) if outcome else False
        reason = str(outcome[1]) if len(outcome) > 1 else "evidence rejected"
        return ok, reason
    return False, "evidence verifier returned no decision tuple"


def is_valid_sequence(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray))


def is_valid_issue_numbers(value: Any, is_strict_int_fn: Callable[[Any], bool]) -> bool:
    return is_valid_sequence(value) and all(is_strict_int_fn(n) and n > 0 for n in value)


def normalize_changed_files(value: Any) -> Tuple[Optional[List[str]], str]:
    if not is_valid_sequence(value):
        return None, "changed_files must be a sequence"
    normalized: List[str] = []
    for raw_path in value:
        if not isinstance(raw_path, str) or not raw_path.strip():
            return None, "changed_files must contain non-empty paths"
        path = posixpath.normpath(raw_path.strip().replace("\\", "/"))
        if path in ("", ".") or path.startswith("/") or path == ".." or path.startswith("../"):
            return None, f"invalid repository-relative changed file path: {raw_path!r}"
        normalized.append(path)
    return sorted(set(normalized)), ""


def _validate_integrated_commit(
    item: Any,
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[Dict[str, Any]], str]:
    if not isinstance(item, Mapping):
        return None, "integrated commit must be a mapping"
    sha = item.get("sha")
    pr_number = item.get("pr_number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not isinstance(sha, str) or not sha.strip():
        reason = "missing or invalid commit SHA"
    elif not is_strict_int_fn(pr_number) or pr_number <= 0:
        reason = "missing or invalid integrated PR number"
    elif not is_valid_issue_numbers(issue_numbers, is_strict_int_fn):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = normalize_changed_files(item.get("changed_files"))
        if not reason and files_error:
            reason = files_error
    if reason:
        return None, reason
    return {
        "sha": sha.strip(),
        "pr_number": pr_number,
        "issue_numbers": sorted(set(issue_numbers)),
        "changed_files": changed_files,
    }, ""


def collect_valid_integrations(
    integrated_commits: Sequence[Mapping[str, Any]],
    invalid_out: List[Dict[str, Any]],
    is_strict_int_fn: Callable[[Any], bool],
) -> List[Dict[str, Any]]:
    integrations: List[Dict[str, Any]] = []
    for index, item in enumerate(integrated_commits):
        entry, reason = _validate_integrated_commit(item, is_strict_int_fn)
        if entry is None:
            invalid_out.append({"index": index, "reason": reason})
        else:
            integrations.append(entry)
    return integrations


def _validate_open_pr_item(
    item: Any,
    is_strict_int_fn: Callable[[Any], bool],
) -> Tuple[Optional[Tuple[int, Sequence[int], Optional[List[str]]]], str]:
    if not isinstance(item, Mapping):
        return None, "open PR must be a mapping"
    pr_number = item.get("number")
    issue_numbers = item.get("issue_numbers")
    reason = ""
    if not is_strict_int_fn(pr_number) or pr_number <= 0:
        reason = "missing or invalid PR number"
    elif not is_valid_issue_numbers(issue_numbers, is_strict_int_fn):
        reason = "missing or invalid issue_numbers"
    changed_files: Optional[List[str]] = None
    if "changed_files" in item:
        changed_files, files_error = normalize_changed_files(item.get("changed_files"))
        if not reason and files_error:
            reason = files_error
    if reason:
        return None, reason
    return (pr_number, issue_numbers, changed_files), ""


def match_open_pr_against_integrations(
    index: int,
    item: Any,
    integrations: Sequence[Dict[str, Any]],
    invalid_out: List[Dict[str, Any]],
    is_strict_int_fn: Callable[[Any], bool],
) -> Optional[Dict[str, Any]]:
    parsed, reason = _validate_open_pr_item(item, is_strict_int_fn)
    if parsed is None:
        invalid_out.append({"index": index, "reason": reason})
        return None
    pr_number, issue_numbers, changed_files = parsed
    issue_set = set(issue_numbers)
    open_file_set = set(changed_files or [])
    issue_matches = [it for it in integrations if issue_set.intersection(it["issue_numbers"])]
    file_matches = [
        it for it in integrations
        if open_file_set and it["changed_files"] is not None and open_file_set.intersection(it["changed_files"])
    ]
    matched_by_key = {(it["sha"], it["pr_number"]): it for it in issue_matches + file_matches}
    if not matched_by_key:
        return None
    matched_integrations = [matched_by_key[key] for key in sorted(matched_by_key)]
    overlapping_files = sorted({
        path for it in file_matches for path in open_file_set.intersection(it["changed_files"] or [])
    })
    covered_issues = sorted({
        issue for it in issue_matches for issue in issue_set.intersection(it["issue_numbers"])
    })
    return {
        "status": "superseded-by-integration",
        "pr_number": pr_number,
        "issue_numbers": covered_issues,
        "overlapping_files": overlapping_files,
        "integrated_commits": [
            {"sha": it["sha"], "pr_number": it["pr_number"]} for it in matched_integrations
        ],
    }


def diagnose_nonstandard_pr_bases(
    open_prs: Sequence[Mapping[str, Any]],
    today_branch: str,
) -> Dict[str, Any]:
    """Diagnose open PRs targeting neither main nor today's release branch.

    The function is pure and accepts only already-fetched PR metadata.
    Missing or malformed baseRefName values are reported as incomplete,
    never silently treated as an allowed base.
    """

    report: Dict[str, Any] = {
        "status": "complete",
        "diagnostics": [],
        "invalid_open_prs": [],
    }

    if (
        not isinstance(today_branch, str)
        or re.fullmatch(
            r"release/[0-9]{4}-[0-9]{2}-[0-9]{2}",
            today_branch,
        ) is None
        or _is_valid_release_branch_date(today_branch) is False
    ):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({
            "index": None,
            "reason": "today_branch must match release/YYYY-MM-DD",
        })
        return report

    if (
        not isinstance(open_prs, Sequence)
        or isinstance(open_prs, (str, bytes, bytearray))
    ):
        report["status"] = "incomplete"
        report["invalid_open_prs"].append({
            "index": None,
            "reason": "open_prs must be a sequence",
        })
        return report

    expected_bases = ["main", today_branch]

    for index, item in enumerate(open_prs):
        if not isinstance(item, Mapping):
            report["invalid_open_prs"].append({
                "index": index,
                "reason": "open PR must be a mapping",
            })
            continue

        pr_number = item.get("number")
        base_ref = item.get("baseRefName")

        if not _is_strict_int(pr_number) or pr_number <= 0:
            reason = "missing or invalid PR number"
        elif not isinstance(base_ref, str) or not base_ref.strip():
            reason = "missing or invalid baseRefName"
        else:
            reason = ""

        if reason:
            report["invalid_open_prs"].append({
                "index": index,
                "reason": reason,
            })
            continue

        base_ref = base_ref.strip()

        if base_ref in expected_bases:
            continue

        report["diagnostics"].append({
            "status": "nonstandard-base",
            "pr_number": pr_number,
            "baseRefName": base_ref,
            "expected_bases": expected_bases,
        })

    if report["invalid_open_prs"]:
        report["status"] = "incomplete"

    return report


MERGE_AUDIT_TIMEOUT_ENV = "AIMBA_MERGE_AUDIT_TIMEOUT_SECONDS"
DEFAULT_MERGE_AUDIT_TIMEOUT_SECONDS = 60.0
MAX_MERGE_AUDIT_TIMEOUT_SECONDS = 300.0
_HEX40_ASCII_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX40_BYTES_RE = re.compile(rb"^[0-9a-fA-F]{40}$")
_ALLOWED_DIFF_TREE_STATUSES = frozenset({b"A", b"M", b"D", b"T"})


def resolve_merge_audit_timeout(
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve bounded subprocess timeout for merge-convergence audit (fail-closed)."""
    source = os.environ if env is None else env
    raw = str(source.get(MERGE_AUDIT_TIMEOUT_ENV, "")).strip()
    if not raw:
        return DEFAULT_MERGE_AUDIT_TIMEOUT_SECONDS
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"invalid {MERGE_AUDIT_TIMEOUT_ENV}: {raw!r}") from exc
    if not math.isfinite(val) or val <= 0.0 or val > MAX_MERGE_AUDIT_TIMEOUT_SECONDS:
        raise ValueError(
            f"{MERGE_AUDIT_TIMEOUT_ENV} out of bounds (0, {MAX_MERGE_AUDIT_TIMEOUT_SECONDS}]: {raw!r}"
        )
    return val


def _run_git_bytes(
    repo_dir: str,
    args: Sequence[bytes | str],
    *,
    timeout: float,
) -> subprocess.CompletedProcess[bytes]:
    cmd: List[bytes] = [b"git"]
    for arg in args:
        cmd.append(arg if isinstance(arg, bytes) else arg.encode("utf-8"))
    return subprocess.run(
        cmd,
        cwd=repo_dir,
        capture_output=True,
        check=False,
        timeout=timeout,
    )


def _parse_merge_tree_output(
    stdout: bytes,
    returncode: int,
) -> Optional[Tuple[str, set[bytes]]]:
    """Parse `git merge-tree --write-tree -z --name-only` output fail-closed."""
    parts = stdout.split(b"\x00")
    if not parts or not _HEX40_BYTES_RE.fullmatch(parts[0]):
        return None
    merged_tree = parts[0].decode("ascii").lower()
    if returncode == 0:
        return merged_tree, set()
    if returncode != 1:
        return None
    try:
        sep_idx = parts.index(b"", 1)
    except ValueError:
        return None
    conflicts = {p for p in parts[1:sep_idx] if p}
    if not conflicts:
        return None
    return merged_tree, conflicts


def _diff_tree_paths_within(
    repo_dir: str,
    merged_tree: str,
    cur_tree: str,
    allowed_paths: set[bytes],
    *,
    timeout: float,
) -> bool:
    """Return True iff every path differing between merged_tree and cur_tree is in allowed_paths."""
    diff = _run_git_bytes(
        repo_dir,
        ["diff-tree", "-r", "-z", "--no-renames", "--raw", merged_tree, cur_tree],
        timeout=timeout,
    )
    if diff.returncode != 0:
        return False
    raw = diff.stdout
    if not raw:
        return True
    if not raw.endswith(b"\x00"):
        return False
    tokens = raw[:-1].split(b"\x00")
    if len(tokens) % 2 != 0:
        return False
    for idx in range(0, len(tokens), 2):
        header, path = tokens[idx], tokens[idx + 1]
        if not header.startswith(b":") or not path:
            return False
        status = header.rsplit(b" ", 1)[-1]
        if status not in _ALLOWED_DIFF_TREE_STATUSES:
            return False
        if path not in allowed_paths:
            return False
    return True


def _tree_entry_state(
    repo_dir: str,
    rev: str,
    path: bytes,
    *,
    timeout: float,
) -> Optional[Tuple[bytes, bytes, bytes]]:
    """Return exact (mode, obj_type, sha_lower) for literal path at rev, or None if absent."""
    res = _run_git_bytes(
        repo_dir,
        [b"ls-tree", b"-z", rev.encode("ascii"), b"--", b":(literal)" + path],
        timeout=timeout,
    )
    if res.returncode != 0:
        raise ValueError(f"git ls-tree failed for {rev}")
    raw = res.stdout
    if not raw:
        return None
    if not raw.endswith(b"\x00"):
        raise ValueError("unterminated git ls-tree -z output")
    entries = raw[:-1].split(b"\x00")
    if len(entries) != 1 or b"	" not in entries[0]:
        raise ValueError("unexpected git ls-tree entry count or format")
    meta, found_path = entries[0].split(b"	", 1)
    if found_path != path:
        raise ValueError("git ls-tree returned non-exact path")
    cols = meta.split(b" ")
    if len(cols) != 3 or not _HEX40_BYTES_RE.fullmatch(cols[2]):
        raise ValueError("malformed git ls-tree metadata")
    return cols[0], cols[1], cols[2].lower()


def _matches_standard_merge_tree(
    repo_dir: str,
    p1: str,
    p2: str,
    cur_tree: str,
    *,
    timeout: float,
) -> bool:
    mt = _run_git_bytes(
        repo_dir,
        ["merge-tree", "--write-tree", "-z", "--name-only", p1, p2],
        timeout=timeout,
    )
    parsed = _parse_merge_tree_output(mt.stdout, mt.returncode)
    if parsed is None:
        return False
    merged_tree, conflict_paths = parsed
    if mt.returncode == 0:
        return merged_tree == cur_tree
    if not _diff_tree_paths_within(
        repo_dir, merged_tree, cur_tree, conflict_paths, timeout=timeout
    ):
        return False
    for path in conflict_paths:
        cur_state = _tree_entry_state(repo_dir, cur_tree, path, timeout=timeout)
        p1_state = _tree_entry_state(repo_dir, p1, path, timeout=timeout)
        p2_state = _tree_entry_state(repo_dir, p2, path, timeout=timeout)
        if cur_state not in (p1_state, p2_state):
            return False
    return True


def _is_verified_zero_diff_dag_bridge(
    repo_dir: str,
    *,
    p1: str,
    p2: str,
    cur_tree: str,
    verify_commit_trusted_fn: Any,
    timeout: float,
    cycle_memo: Any = None,
) -> bool:
    p1_tree_res = _run_git_bytes(
        repo_dir,
        ["rev-parse", "--verify", f"{p1}^{{tree}}"],
        timeout=timeout,
    )
    if p1_tree_res.returncode != 0:
        return False
    p1_tree = p1_tree_res.stdout.strip().decode("ascii").lower()
    if not _HEX40_ASCII_RE.fullmatch(p1_tree) or cur_tree != p1_tree:
        return False
    try:
        from scripts.ci._release_train_phase2_mergeback import plan_safe_main_to_today_merge
    except ImportError:  # pragma: no cover
        from _release_train_phase2_mergeback import plan_safe_main_to_today_merge  # type: ignore[no-redef]
    plan = plan_safe_main_to_today_merge(
        repo_dir,
        live_today_sha=p1,
        target_sha=p2,
        verify_commit_trusted_fn=verify_commit_trusted_fn,
        allow_clean_hotfix_merge=False,
        cycle_memo=cycle_memo,
    )
    return plan.mode == "zero_diff_dag_bridge" and plan.tree_sha.lower() == cur_tree


def is_clean_main_convergence_merge(
    commit_sha: str,
    *,
    repo_dir: str | None,
    main_sha: str | None,
    verify_commit_trusted_fn: Any = None,
    cycle_memo: Any = None,
) -> bool:
    """Return True iff commit_sha is a fail-closed verified 2-parent merge from main into release."""
    if not (
        repo_dir
        and commit_sha
        and main_sha
        and _HEX40_ASCII_RE.fullmatch(commit_sha)
        and _HEX40_ASCII_RE.fullmatch(main_sha)
    ):
        return False
    has_verifier = verify_commit_trusted_fn is not None
    if cycle_memo is not None and hasattr(cycle_memo, "get_clean_merge"):
        hit, cached = cycle_memo.get_clean_merge(repo_dir, commit_sha, main_sha, has_verifier)
        if hit:
            return cached
    try:
        from scripts.ci.release_train_signal_guard import RunCancelledError
    except ImportError:  # pragma: no cover
        from release_train_signal_guard import RunCancelledError  # type: ignore[no-redef]
    try:
        timeout = resolve_merge_audit_timeout()
        parents = _run_git_bytes(
            repo_dir,
            ["rev-list", "--parents", "-n", "1", commit_sha],
            timeout=timeout,
        )
        if parents.returncode != 0:
            return False
        fields = [tok.decode("ascii") for tok in parents.stdout.split()]
        if (
            len(fields) != 3
            or not all(_HEX40_ASCII_RE.fullmatch(f) for f in fields)
            or fields[0].lower() != commit_sha.lower()
            or fields[1].lower() == fields[2].lower()
        ):
            return False
        p1, p2 = fields[1].lower(), fields[2].lower()
        anc = _run_git_bytes(
            repo_dir,
            ["merge-base", "--is-ancestor", p2, main_sha],
            timeout=timeout,
        )
        if anc.returncode != 0:
            return False
        tree_res = _run_git_bytes(
            repo_dir,
            ["rev-parse", "--verify", f"{commit_sha}^{{tree}}"],
            timeout=timeout,
        )
        if tree_res.returncode != 0:
            return False
        cur_tree = tree_res.stdout.strip().decode("ascii").lower()
        if not _HEX40_ASCII_RE.fullmatch(cur_tree):
            return False
        res = _matches_standard_merge_tree(repo_dir, p1, p2, cur_tree, timeout=timeout) or _is_verified_zero_diff_dag_bridge(
            repo_dir,
            p1=p1,
            p2=p2,
            cur_tree=cur_tree,
            verify_commit_trusted_fn=verify_commit_trusted_fn,
            timeout=timeout,
            cycle_memo=cycle_memo,
        )
        if cycle_memo is not None and hasattr(cycle_memo, "put_clean_merge"):
            cycle_memo.put_clean_merge(repo_dir, commit_sha, main_sha, has_verifier, res)
        return res
    except (InterruptedError, RunCancelledError):
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError):
        return False


def find_clean_main_convergence_merges(
    shas: Sequence[str],
    *,
    repo_dir: str | None,
    main_sha: str | None,
    already_replayed_shas: set[str],
    verify_commit_trusted_fn: Any = None,
    cycle_memo: Any = None,
) -> set[str]:
    """Batch-prefilter 2-parent commits in 200-SHA chunks before running full convergence audit."""
    pending = [s for s in shas if s not in already_replayed_shas]
    if not (pending and repo_dir and main_sha):
        return set()
    candidates: List[str] = []
    try:
        timeout = resolve_merge_audit_timeout()
        for i in range(0, len(pending), 200):
            chunk = pending[i : i + 200]
            res = _run_git_bytes(repo_dir, ["show", "-s", "--format=%H %P", *chunk], timeout=timeout)
            if res.returncode != 0:
                candidates.extend(chunk)
                continue
            for ln in res.stdout.decode("ascii", "replace").splitlines():
                parts = ln.split()
                if len(parts) == 3:
                    candidates.append(parts[0].lower())
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError, ValueError):
        candidates = pending
    return {
        s for s in candidates
        if is_clean_main_convergence_merge(
            s, repo_dir=repo_dir, main_sha=main_sha,
            verify_commit_trusted_fn=verify_commit_trusted_fn, cycle_memo=cycle_memo,
        )
    }


def _should_run_rollover_retarget(
    *, allow_rollover_retarget: bool, summary: Mapping[str, Any], active_release_branch: str,
    fallback_branch: str, retarget_rollover_fn: Any, run_main_sync: bool,
    sync_repo_dir: Optional[Path], main_sync_fn: Any, owner_gate_fn: Any,
) -> bool:
    if not allow_rollover_retarget or active_release_branch != fallback_branch:
        return False
    if summary["main_sync_blocked"] and summary.get("main_sync_wait_mode") != "waiting":
        return False
    return retarget_rollover_fn is not None or (
        run_main_sync and sync_repo_dir is not None and (main_sync_fn is None or owner_gate_fn is None)
    )


def _is_rollover_retarget_blocking(rr_res: Any, *, has_custom_fn: bool) -> bool:
    if not isinstance(rr_res, dict):
        return False
    status = rr_res.get("status")
    if status in {"partial_failure", "refused_not_ancestor"}:
        return True
    return status == "error" and (
        has_custom_fn or not any(m in str(rr_res.get("error") or "") for m in ("GH_TOKEN", "gh auth login", "not logged into"))
    )
