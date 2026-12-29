"""Release train candidate PR selection, check evaluation, release notes, bisect, and integration replay."""
from __future__ import annotations

import functools
import inspect
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_common import (
    IntegrationLookupCache, REQUIRED_CHECKS_REL_PATH, extract_pr_comment_bodies,
    parse_required_checks_json, read_origin_main_required_checks_raw,
)
from release_train_check_runs import check_run_recency_key
from release_train_evidence import resolve_selection_commit_timestamp, verify_review_evidence
from release_train_issue_close import make_github_issue_verifier, verify_pr_issue_binding
from gh_transient_retry import fail_closed_on_transient_errors, pause_transient_fail_closed
from release_train_integration import (
    IntegrationAuditBlockedError,
    TransientAuditError,
    _is_clean_main_convergence_merge, _int_helpers as _rt_int_helpers,
    _zero_diff_bridge_release_parent,
    extract_pr_numbers_from_commits, make_rest_commit_trust_verifier, merge_structural_skips_into_batch_state,
)
from _release_train_issue_bundle import _resolve_tail_pr_num, build_tail_pr_resolver
try:
    from scripts.ci._release_train_attestation_helpers import CycleAuditMemo as _MemoCls
except ImportError:  # pragma: no cover
    from _release_train_attestation_helpers import CycleAuditMemo as _MemoCls  # type: ignore[no-redef]
from release_train_selection_replay import (
    _ReleaseBaseResolver,
    _build_replayed_candidate_prs,
    _collect_raw_integration_commits,
    _find_already_replayed_shas,
    _initialize_and_top_up_staging_branch,
    _resolve_unverified_isolation,
    _audit_with_isolation_slot_budget,
    _slice_and_verify_batch_prefix,
    _verify_integrated_pr_evidence,
    _verify_partial_batch_boundary,
    filter_remaining_isolated, prepare_staging_attested_batch, resolve_staging_integration_ref,
    rollback_unpaired_replayed_commits, split_blocked_attestor_ledger, split_structural_skips,
)
from _release_train_attested_replay import _eject_isolated_unverified_prs
from _release_train_integrated_conflict_guard import invoke_eject_replay_failures
from _release_train_pr_meta_cache import prefetch_pr_metadata_for_audit

REQUIRED_CHECKS: Tuple[str, ...] = ("BMCP conformance suite (hard gate)", "GOV-DOC-001 structural checks", "Test reachability")

READY_LABEL = "ready-for-release"
EJECTED_LABEL = "release-ejected"
BLOCKING_LABELS = (EJECTED_LABEL, "release-train-ejected", "do-not-merge", "needs-owner-triage", "owner-reject", "owner-rejected")
REQUIRED_CHECKS_APP_ID = 15368

CST = timezone(timedelta(hours=8))
MAX_COMMITS_ENV_VAR, MAX_ISSUES_ENV_VAR = "AIMBA_MAX_COMMITS_PER_BATCH", "AIMBA_MAX_ISSUES_PER_BATCH"
from _release_train_batch_floor import MIN_COMMITS_ENV_VAR, MIN_ISSUES_ENV_VAR, TAIL_DRAIN_SECONDS_ENV_VAR, resolve_min_commits, resolve_tail_drain_seconds

def resolve_max_commits(max_commits: Optional[int] = None, *, env_value: Optional[str] = None) -> int:
    """Resolve non-negative batch limit from CLI override or env (0 = unlimited; ISSUES > COMMITS)."""
    if max_commits is not None:
        if isinstance(max_commits, bool) or not isinstance(max_commits, int) or max_commits < 0:
            raise ValueError(f"max_commits must be a non-negative integer, got {max_commits!r}")
        return max_commits
    env_name, raw = (MAX_COMMITS_ENV_VAR, env_value) if env_value is not None else ((MAX_ISSUES_ENV_VAR, v) if (v := os.environ.get(MAX_ISSUES_ENV_VAR, "")).strip() else (MAX_COMMITS_ENV_VAR, os.environ.get(MAX_COMMITS_ENV_VAR, "")))
    text = str(raw).strip()
    if not text: return 0
    if not re.fullmatch(r"\d+", text): raise ValueError(f"{env_name} must be a non-negative integer, got {raw!r}")
    return int(text)

def may_unlock_release_date(target_date: date, now: Optional[datetime] = None) -> bool:
    """Return True only while current CST date has not passed target_date."""
    return target_date >= (now or datetime.now(CST)).astimezone(CST).date()

def load_required_checks(repo_root: Optional[Path] = None, *, profile: Any = None, default_branch: str = "main") -> Tuple[str, ...]:
    """Load authoritative required check contexts honoring RepoProfile inline_checks and custom default_branch."""
    from _repo_profile_v2 import resolve_required_checks_for_repo
    return resolve_required_checks_for_repo(
        repo_root, profile=profile, default_branch=default_branch, read_origin_fn=read_origin_main_required_checks_raw,
        parse_json_fn=parse_required_checks_json, rel_path=REQUIRED_CHECKS_REL_PATH,
        local_config_path=Path(__file__).resolve().parent / "config" / "main-required-contexts.json", fallback_checks=REQUIRED_CHECKS,
    )


def daily_release_branches(now: Optional[datetime] = None) -> Tuple[str, str]:
    """Return (today_release_branch, next_release_branch) in CST (UTC+8)."""
    cur = (now or datetime.now(CST)).astimezone(CST)
    nxt = cur + timedelta(days=1)
    return f"release/{cur.strftime('%Y-%m-%d')}", f"release/{nxt.strftime('%Y-%m-%d')}"


def daily_release_tag(now: Optional[datetime] = None) -> str:
    cur = (now or datetime.now(CST)).astimezone(CST)
    return f"v{cur.strftime('%Y.%m.%d')}"


@dataclass
class CandidatePR:
    number: int
    title: str
    head_sha: str
    created_at: str
    is_draft: bool
    labels: List[str]
    checks: Dict[str, str] = field(default_factory=dict)
    comments: List[str] = field(default_factory=list)
    base_branch: str = "main"
    body: str = ""
    closing_issues: List[int] = field(default_factory=list)
    attested_by_pr: Optional[int] = None
    atomic_unit_id: str = ""
    attested_by_promoted_main_pr: bool = False
    attested_by_promoted_main_sha: str = ""


def evaluate_checks(check_runs: Sequence[Dict[str, Any]], required: Sequence[str] = REQUIRED_CHECKS) -> Tuple[str, List[str]]:
    latest: Dict[str, Tuple[Tuple[int, str, int], str, str]] = {}
    for idx, run in enumerate(check_runs or []):
        name = run.get("name") or ""
        if name not in required:
            continue
        app_info = run.get("app")
        if not isinstance(app_info, dict) or app_info.get("id") is None or int(app_info["id"]) != REQUIRED_CHECKS_APP_ID:
            continue
        key = check_run_recency_key(run, idx)
        status = (run.get("status") or "").lower()
        conclusion = (run.get("conclusion") or "").lower()
        prev = latest.get(name)
        if prev is None or key > prev[0]:
            latest[name] = (key, status, conclusion)

    missing_or_pending: List[str] = []
    failed: List[str] = []
    for req in required:
        if req not in latest:
            missing_or_pending.append(f"{req}:missing")
            continue
        _key, status, conclusion = latest[req]
        if status != "completed":
            missing_or_pending.append(f"{req}:{status or 'pending'}")
        elif conclusion != "success":
            failed.append(f"{req}:{conclusion or 'unknown'}")

    if failed:
        return "FAILURE", failed
    if missing_or_pending:
        return "PENDING", missing_or_pending
    return "SUCCESS", []


def sort_prs_with_p0_hotfix(prs: Sequence[Any], *, trusted_hotfix_prs: frozenset[int] = frozenset()) -> List[Any]:
    """Sort PRs with verified P0 hotfix PRs first, then by (created_at, number)."""
    return sorted(prs, key=lambda p: (0 if p.number in trusted_hotfix_prs else 1, p.created_at, p.number))


def select_eligible_prs(
    prs: Sequence[CandidatePR],
    required: Sequence[str] = REQUIRED_CHECKS,
    *,
    require_review_evidence: bool = True,
    require_ready_label: bool = False,
    session_verifier: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    now: Optional[datetime] = None,
    require_linked_issue: bool = True,
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
    repo_name: str = "",
    trusted_hotfix_prs: frozenset[int] = frozenset(),
    allowed_base_branches: Optional[Sequence[str]] = None,
    governance_path_verifier: Optional[Callable[[CandidatePR], Tuple[bool, str]]] = None,
) -> Tuple[List[CandidatePR], List[Tuple[int, str]]]:
    eligible: List[CandidatePR] = []
    skipped: List[Tuple[int, str]] = []
    allowed_bases: Optional[frozenset[str]] = None if allowed_base_branches is None else frozenset(str(b).strip() for b in allowed_base_branches if str(b).strip())
    for pr in sort_prs_with_p0_hotfix(prs, trusted_hotfix_prs=trusted_hotfix_prs):
        if pr.is_draft:
            skipped.append((pr.number, "draft"))
            continue
        if allowed_bases is not None and (pr.base_branch or "").strip() not in allowed_bases:
            detail = f"only {', '.join(sorted(allowed_bases))} allowed" if allowed_bases else "no active release branch"
            skipped.append((pr.number, f"disallowed base branch: {pr.base_branch!r} ({detail})"))
            continue
        blocked = [lb for lb in pr.labels if lb in BLOCKING_LABELS]
        if blocked:
            skipped.append((pr.number, "blocked by label: " + ", ".join(blocked)))
            continue
        if require_ready_label and READY_LABEL not in pr.labels:
            skipped.append((pr.number, f"missing label {READY_LABEL}"))
            continue
        missing_or_bad = [r for r in required if (pr.checks.get(r) or "").lower() != "success"]
        if missing_or_bad:
            skipped.append((pr.number, "pr head checks not all green: " + ", ".join(missing_or_bad)))
            continue
        if require_linked_issue:
            ok_issue, issue_reason = verify_pr_issue_binding(
                pr_number=pr.number, title=pr.title, body=pr.body, closing_issues=pr.closing_issues,
                labels=pr.labels, repo_name=repo_name, issue_verifier=issue_verifier,
            )
            if not ok_issue:
                skipped.append((pr.number, issue_reason))
                continue
        if require_review_evidence:
            ok_rev, rev_reason = verify_review_evidence(
                pr.comments, pr.head_sha, session_verifier=session_verifier, pr_number=pr.number,
                commit_timestamp=resolve_selection_commit_timestamp(pr.created_at, now=now),
            )
            if not ok_rev:
                skipped.append((pr.number, rev_reason))
                continue
        if governance_path_verifier is not None:
            ok_gov, gov_reason = governance_path_verifier(pr)
            if not ok_gov:
                skipped.append((pr.number, gov_reason)); continue
        eligible.append(pr)
    return eligible, skipped


def format_release_notes(
    *,
    tag: str,
    today_branch: str,
    next_branch: str,
    main_before: str,
    main_after: str,
    accepted: Sequence[int],
    ejected: Sequence[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]],
) -> str:
    lines = [
        f"## Daily Release Train `{tag}` (`{today_branch}` → `main`)",
        "",
        f"- **main before**: `{main_before[:12]}`",
        f"- **main after**: `{main_after[:12]}`",
        f"- **daily release branch**: `{today_branch}` (single daily branch; stays open for same-day incremental promotions, locked after 00:00 CST)",
        *(
            [f"- **next day branch**: `{next_branch}` (not pre-created; created after 00:00 CST once prior release is fully promoted)"]
            if next_branch and next_branch != today_branch
            else []
        ),
        "",
        f"### Accepted PRs ({len(accepted)})",
    ]
    if accepted:
        lines.extend(f"- #{n}" for n in accepted)
    else:
        lines.append("- None")
    lines.append("")
    lines.append(f"### Ejected PRs ({len(ejected)})")
    if ejected:
        for item in ejected:
            lines.append(f"- #{item['number']}: {item.get('reason', 'unknown')}")
    else:
        lines.append("- None")
    if skipped:
        lines.append("")
        lines.append(f"### Skipped PRs ({len(skipped)})")
        for num, reason in skipped:
            lines.append(f"- #{num}: {reason}")
    return "\n".join(lines) + "\n"


def bisect_batch(
    batch: Sequence[Any],
    test_subset: Callable[[Sequence[Any]], Tuple[bool, List[str]]],
    *,
    test_pair: Optional[Callable[[Sequence[Any], Sequence[Any]], Tuple[Tuple[bool, List[str]], Tuple[bool, List[str]]]]] = None,
) -> Tuple[List[Any], List[Tuple[Any, List[str]]]]:
    """Speculative batch verifier with automatic bisect on failure."""
    if test_pair is not None:
        try:
            from scripts.ci._release_train_promotion_isolation_helpers import bisect_batch_with_pair
        except ImportError:  # pragma: no cover
            from _release_train_promotion_isolation_helpers import bisect_batch_with_pair  # type: ignore[no-redef]
        return bisect_batch_with_pair(batch, test_subset, test_pair)
    items = list(batch)
    if not items:
        return [], []
    ok, details = test_subset(items)
    if ok:
        return items, []
    if len(items) == 1:
        return [], [(items[0], details)]
    mid = len(items) // 2
    left_ok, left_bad = bisect_batch(items[:mid], test_subset)
    right_ok, right_bad = bisect_batch(items[mid:], test_subset)
    if left_ok and right_ok:
        combined = left_ok + right_ok
        ok_comb, comb_details = test_subset(combined)
        if ok_comb:
            return combined, left_bad + right_bad
        final_ok, extra_bad = list(left_ok), []
        for cand in right_ok:
            ok_one, d_one = test_subset(final_ok + [cand])
            final_ok.append(cand) if ok_one else extra_bad.append((cand, d_one or comb_details))
        return final_ok, left_bad + right_bad + extra_bad
    return left_ok + right_ok, left_bad + right_bad


def _emit_integration_diagnostics_impl(
    gh: Any,
    verified_integrated: Sequence[Dict[str, Any]],
    today_branch: str,
    *,
    diagnose_superseded_fn: Callable[..., Dict[str, Any]],
    diagnose_nonstandard_fn: Callable[..., Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    """Emit best-effort, read-only diagnostics without changing release eligibility."""
    open_prs: Optional[List[Dict[str, Any]]] = None
    open_prs_error: Optional[str] = None
    try:
        raw_open_prs = gh.list_open_prs_for_diagnostics()
        open_prs = []
        for item in raw_open_prs:
            if isinstance(item, dict):
                issue_refs = item.get("closingIssuesReferences") or []
                issue_numbers = [
                    issue.get("number") for issue in issue_refs
                    if isinstance(issue, dict) and isinstance(issue.get("number"), int)
                    and not isinstance(issue.get("number"), bool)
                ]
                changed_files = [
                    entry.get("path") for entry in (item.get("files") or [])
                    if isinstance(entry, dict) and isinstance(entry.get("path"), str)
                ]
                open_prs.append({
                    **item,
                    "issue_numbers": issue_numbers,
                    "changed_files": changed_files,
                })
            else:
                open_prs.append(item)
    except Exception as exc:
        open_prs_error = f"{type(exc).__name__}: {exc}"

    integrated_records: List[Dict[str, Any]] = []
    for item in verified_integrated:
        if item.get("pr_number") is None: continue
        meta = item.get("pr_meta") or {}
        issue_refs = meta.get("closingIssuesReferences") or []
        issue_numbers = [
            issue.get("number") for issue in issue_refs
            if isinstance(issue, dict) and isinstance(issue.get("number"), int) and not isinstance(issue.get("number"), bool)
        ]
        commit = item.get("commit") or {}
        integrated_records.append({
            "sha": str(commit.get("sha") or "") if isinstance(commit, dict) else "",
            "pr_number": item.get("pr_number"),
            "issue_numbers": issue_numbers,
            "changed_files": [
                entry.get("path") for entry in (meta.get("files") or [])
                if isinstance(entry, dict) and isinstance(entry.get("path"), str)
            ],
        })

    superseded = diagnose_superseded_fn(open_prs, integrated_records)
    nonstandard = diagnose_nonstandard_fn(open_prs, today_branch)
    if open_prs_error:
        superseded["status"] = "incomplete"
        nonstandard["status"] = "incomplete"
        superseded["open_prs_error"] = open_prs_error
        nonstandard["open_prs_error"] = open_prs_error
    for name, report in (
        ("superseded_integrations", superseded),
        ("nonstandard_pr_bases", nonstandard),
    ):
        print(
            f"[release-train] integration diagnostic: "
            f"{json.dumps({'diagnostic': name, **report}, ensure_ascii=False, sort_keys=True)}",
            file=sys.stderr,
        )
    return {
        "superseded_integrations": superseded,
        "nonstandard_pr_bases": nonstandard,
    }


def _finalize_replayed_batch(
    gh: Any, repo: str, today_branch: str, integration_base_sha: str,
    replayed_integrated: Sequence[Dict[str, Any]], isolated_unverified: Sequence[Dict[str, Any]],
    replay_ejections: Sequence[Dict[str, Any]], *, integrated_commit_shas_out: Optional[Dict[int, str]],
    batch_state: Optional[Dict[str, Any]], has_candidate_prs: bool, defer_ci_to_promotion: bool,
    active_required: Sequence[str], timeout_per_pr: int, push_staging_fn: Callable[[], None],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
) -> List[CandidatePR]:
    """Build replayed CandidatePRs, apply 0-verified queue recovery, and gate on staging checks."""
    integrated_prs = _build_replayed_candidate_prs(
        replayed_integrated, today_branch, integrated_commit_shas_out, CandidatePR, repo_name=repo,
    )
    if (
        batch_state is not None
        and not integrated_prs
        and has_candidate_prs
        and (isolated_unverified or replay_ejections)
        and not batch_state.get("cap_starved")
        and not batch_state.get("cap_deferred_commits")
    ):
        batch_state["prefix_truncated"] = False
        batch_state["partial_batch"] = False
        if isolated_unverified:
            batch_state["deferred_unverified_commits"] = list(isolated_unverified)
    if replayed_integrated and not defer_ci_to_promotion:
        push_staging_fn()
        checks_ok, check_errors = wait_for_checks_fn(
            gh.get_check_runs, integration_base_sha, required=active_required, timeout_seconds=timeout_per_pr,
        )
        if not checks_ok:
            raise RuntimeError(
                "Replayed integration commits on current main failed required checks: " + ", ".join(check_errors)
            )
    return integrated_prs


def _make_paused_call(fn: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        with pause_transient_fail_closed():
            return fn(*args, **kwargs)
    return _wrapped


def audit_and_replay_integration_branch(
    gh: Any,
    repo: str,
    tmpdir: str,
    main_sha: str,
    today_branch: str,
    staging_branch: str,
    active_required: Sequence[str],
    *,
    timeout_per_pr: int,
    integration_sess_verifier: Any,
    ejected: List[Dict[str, Any]],
    push_staging_fn: Callable[[], None],
    fetch_release_branch_fn: Callable[..., str],
    audit_integrated_commits_fn: Any,
    invoke_audit_fn: Callable[..., Any],
    emit_diagnostics_fn: Callable[..., Any],
    initialize_staging_branch_fn: Callable[..., Any],
    eject_replay_failures_fn: Callable[..., Any],
    resolve_pr_number_by_commit_sha_fn: Callable[..., Any],
    wait_for_checks_fn: Callable[..., Tuple[bool, List[str]]],
    verify_review_evidence_fn: Callable[..., Tuple[bool, str]] = verify_review_evidence,
    max_commits: int = 0,
    batch_state: Optional[Dict[str, Any]] = None,
    integrated_commit_shas_out: Optional[Dict[int, str]] = None,
    isolate_unverified: bool = False,
    defer_ci_to_promotion: bool = False,
    has_candidate_prs: bool = False,
    lock_file: Any = None,
    convergence_ref_out: Optional[List[str]] = None,
    lookup_cache: Optional[IntegrationLookupCache] = None,
) -> Tuple[str, List[CandidatePR]]:
    """Audit pre-integrated commits on today_branch and replay verified ones onto staging_branch."""
    integration_ref = f"refs/remotes/origin/{today_branch}"
    with fail_closed_on_transient_errors(TransientAuditError.from_cause):
        fetch_release_branch_fn(lambda refspec: gh._git_remote(["fetch", "origin", refspec], cwd=tmpdir), lambda ref: gh._run(["git", "rev-parse", "--verify", ref], cwd=tmpdir), today_branch)
        base_resolver = _ReleaseBaseResolver(gh, tmpdir, today_branch, fetch_release_branch_fn)
        lookup_cache = lookup_cache if lookup_cache is not None else IntegrationLookupCache()
        raw_commit_shas, bridge_expanded = _collect_raw_integration_commits(gh, tmpdir, main_sha, today_branch, integration_ref, lookup_cache, base_resolver)
        mb_target = raw_commit_shas[0] if raw_commit_shas else integration_ref
        already_replayed_shas = _find_already_replayed_shas(
            gh, tmpdir, main_sha, mb_target,
            candidate_shas=set(raw_commit_shas),
            raw_commit_shas=raw_commit_shas,
        )
        cycle_memo = _MemoCls.from_env()
        rest_trust_verifier = make_rest_commit_trust_verifier(gh, repo, cycle_memo=cycle_memo)
        already_replayed_shas.update(_rt_int_helpers.find_clean_main_convergence_merges(
            raw_commit_shas, repo_dir=tmpdir, main_sha=main_sha, already_replayed_shas=already_replayed_shas, verify_commit_trusted_fn=rest_trust_verifier, cycle_memo=cycle_memo,
        ))
        lookup_cache.record_already_replayed_shas(already_replayed_shas)
        get_pr_meta = lambda pr_num: lookup_cache.get_pr_metadata(pr_num, gh.get_pr_metadata_for_integration_audit)
        rate_limit_fn = lambda: json.loads(gh._run(["gh", "api", "rate_limit"]))
        resolve_pr_num = lambda s: lookup_cache.resolve_pr_number(
            s, lambda sha: resolve_pr_number_by_commit_sha_fn(repo, sha, gh._run, rate_limit_query_fn=rate_limit_fn),
        )
        get_subject = lambda s: lookup_cache.get_subject(s, lambda sha: gh._run(["git", "show", "-s", "--format=%s", sha], cwd=tmpdir).strip())
        is_bridge = lambda s: lookup_cache.is_zero_diff_bridge(
            s,
            lambda sha: _zero_diff_bridge_release_parent(
                sha,
                repo_dir=tmpdir,
                main_sha=main_sha,
                integration_branch=today_branch,
                list_earlier_release_bases=base_resolver.list_earlier_release_bases,
                verify_ancestor_release_base=base_resolver.verify_ancestor_release_base,
            ) is not None,
        )
        issue_verifier = make_github_issue_verifier(gh)
        prefetch_pr_metadata_for_audit(gh, repo, tmpdir, raw_commit_shas, already_replayed_shas, lookup_cache, lock_file=lock_file, issue_verifier=issue_verifier)
        verify_integrated_pr = lambda meta: lookup_cache.verify_pr_evidence(meta, lambda m: _verify_integrated_pr_evidence(
            m, gh=gh, repo=repo, tmpdir=tmpdir, verify_review_evidence_fn=verify_review_evidence_fn,
            integration_sess_verifier=integration_sess_verifier, issue_verifier=issue_verifier,
        ))
        audit_kwargs = {
            "repo_dir": tmpdir, "fetch_commit": lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir),
            "resolve_pr_number": resolve_pr_num, "integration_branch": today_branch, "main_sha": main_sha,
            "verify_ancestor_release_base": base_resolver.verify_ancestor_release_base,
            "already_replayed_shas": already_replayed_shas, "list_earlier_release_bases": base_resolver.list_earlier_release_bases,
            "repo": repo, "verify_commit_trusted_fn": rest_trust_verifier, "cycle_memo": cycle_memo,
        }
        effective_max = resolve_max_commits(max_commits)
        tail_blocked_attestor_ledger: List[Dict[str, Any]] = []

        def run_audit(shas: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Any:
            call_kwargs = dict(audit_kwargs)
            tail_blocked_attestor_ledger.clear()
            if tail_shas:
                call_kwargs["tail_commit_shas"] = tuple(tail_shas)
                call_kwargs["tail_blocked_attestor_ledger"] = tail_blocked_attestor_ledger
            return invoke_audit_fn(
                audit_integrated_commits_fn,
                [{"sha": s, "subject": get_subject(s)} for s in shas],
                get_pr_meta, verify_integrated_pr, call_kwargs,
            )
        commit_shas, partial_batch, cut_sha, verified_integrated, unverified_integrated = _audit_with_isolation_slot_budget(
            gh, tmpdir, main_sha, raw_commit_shas, already_replayed_shas,
            effective_max=effective_max, bridge_expanded=bridge_expanded,
            isolate_unverified=isolate_unverified,
            get_subject=get_subject, get_pr_meta=get_pr_meta,
            resolve_pr_num=resolve_pr_num, is_bridge=is_bridge, batch_state=batch_state,
            run_audit_fn=run_audit, integration_ref=integration_ref,
        )
        print(f"[release-train] cycle_audit_memo={json.dumps(cycle_memo.stats(), sort_keys=True)}", file=sys.stderr)
        if tail_blocked_attestor_ledger and batch_state is not None:
            batch_state["tail_blocked_attestor_ledger"] = list(tail_blocked_attestor_ledger)
        # Split non-actionable ledger rows out before coalescing: blocked-attestor and structural-skip
        # rows are already decided upstream and must never be merged, promoted or re-ejected.
        unverified_integrated, blocked_attestor_ledger = split_blocked_attestor_ledger(unverified_integrated)
        if blocked_attestor_ledger and batch_state is not None:
            batch_state["blocked_attestor_ledger"] = blocked_attestor_ledger
        # Zero-diff bridge parents are excluded from the audited denominator (so verified_count can
        # equal commit_shas_count and the bridge can hold), but they are never dropped silently: they
        # are re-materialized here as structural-skip ledger rows and split out before coalescing.
        structural_skip_shas = (batch_state or {}).get("structural_skip_shas") or ()
        if structural_skip_shas:
            known_shas = {
                str(((rec.get("commit") or {}).get("sha")) or "").strip().lower()
                for rec in [*verified_integrated, *unverified_integrated]
                if isinstance(rec, dict)
            }
            for sha in structural_skip_shas:
                if str(sha).strip().lower() in known_shas:
                    continue
                unverified_integrated.append({
                    "commit": {"sha": sha},
                    "pr_number": None,
                    "reason": "zero_diff_bridge_parent:structural_skip",
                    "structural_skip": True,
                })
        unverified_integrated, structural_skips = split_structural_skips(unverified_integrated)
        merge_structural_skips_into_batch_state(batch_state, structural_skips)
        integrated_commits = [{"sha": sha, "subject": get_subject(sha)} for sha in commit_shas]
        _make_paused_call(emit_diagnostics_fn)(gh, verified_integrated, today_branch)
        verified_integrated, isolated_unverified, partial_batch = _resolve_unverified_isolation(
            verified_integrated, unverified_integrated,
            isolate_unverified=isolate_unverified, get_pr_meta=get_pr_meta,
            ejected=ejected, partial_batch=partial_batch, batch_state=batch_state,
            has_candidate_prs=has_candidate_prs,
        )
        resolve_tail_pr_num = build_tail_pr_resolver(
            gh=gh, repo_dir=tmpdir, get_subject=get_subject, get_pr_meta=get_pr_meta,
            resolve_pr_num=resolve_pr_num, lookup_cache=lookup_cache,
        )

        remaining_isolated: List[Dict[str, Any]] = []
        integration_base_sha, replayed_integrated, replay_ejections = _initialize_and_top_up_staging_branch(
            gh, tmpdir, main_sha, today_branch, staging_branch, integration_ref,
            cut_sha=cut_sha, partial_batch=partial_batch, raw_commit_shas=raw_commit_shas,
            already_replayed_shas=already_replayed_shas, commit_shas=commit_shas, commit_shas_count=len(integrated_commits),
            verified_integrated=verified_integrated, unverified_integrated=unverified_integrated,
            isolated_unverified=isolated_unverified, effective_max=effective_max, isolate_unverified=isolate_unverified,
            ejected=ejected, batch_state=batch_state, run_audit_fn=run_audit,
            initialize_staging_branch_fn=initialize_staging_branch_fn,
            eject_replay_failures_fn=_make_paused_call(eject_replay_failures_fn),
            lock_file=lock_file, remaining_isolated_out=remaining_isolated, is_bridge=is_bridge,
            repo_name=repo, get_pr_meta=get_pr_meta, resolve_pr_num=resolve_tail_pr_num,
            convergence_ref_out=convergence_ref_out,
        )
    _eject_isolated_unverified_prs(gh, remaining_isolated, today_branch)
    integrated_prs = _finalize_replayed_batch(
        gh, repo, today_branch, integration_base_sha, replayed_integrated, remaining_isolated, replay_ejections,
        integrated_commit_shas_out=integrated_commit_shas_out, batch_state=batch_state,
        has_candidate_prs=has_candidate_prs, defer_ci_to_promotion=defer_ci_to_promotion,
        active_required=active_required, timeout_per_pr=timeout_per_pr,
        push_staging_fn=push_staging_fn, wait_for_checks_fn=wait_for_checks_fn,
    )
    return integration_base_sha, integrated_prs
