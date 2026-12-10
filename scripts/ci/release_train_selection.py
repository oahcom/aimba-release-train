"""Release train candidate PR selection, check evaluation, release notes, bisect, and integration replay."""
from __future__ import annotations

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

from release_train_common import IntegrationLookupCache, extract_pr_comment_bodies
from release_train_evidence import verify_review_evidence
from release_train_evidence_schema import normalize_timestamp_field, resolve_selection_commit_timestamp
from release_train_forward_fix import enforce_atomic_max_commits_prefix, fetch_tail_commit_comments
from release_train_integration import (
    IntegrationAuditBlockedError,
    _parse_release_branch_date,
    _zero_diff_bridge_release_parent,
    extract_pr_numbers_from_commits,
)
from release_train_prescan import build_prescan_blocked_error, finalize_integration_prescan

REQUIRED_CHECKS: Tuple[str, ...] = (
    "BMCP conformance suite (hard gate)",
    "GOV-DOC-001 structural checks",
    "Test reachability",
    "rust-workspace-test",
    "rt-gates",
    "crate-layering",
)

READY_LABEL = "ready-for-release"
EJECTED_LABEL = "release-ejected"
BLOCKING_LABELS = (EJECTED_LABEL, "release-train-ejected", "do-not-merge", "needs-owner-triage")
REQUIRED_CHECKS_APP_ID = 15368

CST = timezone(timedelta(hours=8))
MAX_COMMITS_ENV_VAR = "AIMBA_MAX_COMMITS_PER_BATCH"


def resolve_max_commits(
    max_commits: Optional[int] = None,
    *,
    env_value: Optional[str] = None,
) -> int:
    """Resolve non-negative batch commit limit from CLI override or environment (0 = unlimited)."""
    if max_commits is not None:
        if isinstance(max_commits, bool) or not isinstance(max_commits, int) or max_commits < 0:
            raise ValueError(f"max_commits must be a non-negative integer, got {max_commits!r}")
        return max_commits
    raw = os.environ.get(MAX_COMMITS_ENV_VAR, "") if env_value is None else env_value
    text = str(raw).strip()
    if not text:
        return 0
    if not re.fullmatch(r"\d+", text):
        raise ValueError(f"{MAX_COMMITS_ENV_VAR} must be a non-negative integer, got {raw!r}")
    return int(text)


def may_unlock_release_date(target_date: date, now: Optional[datetime] = None) -> bool:
    """Return True only while current CST date has not passed target_date."""
    return target_date >= (now or datetime.now(CST)).astimezone(CST).date()

def load_required_checks(repo_root: Optional[Path] = None) -> Tuple[str, ...]:
    """Load authoritative required check contexts from main-required-contexts.json (Fail-Closed on corrupt file)."""
    candidates: List[Path] = []
    if repo_root is not None:
        candidates.append(repo_root / "scripts" / "ci" / "config" / "main-required-contexts.json")
    candidates.append(Path(__file__).resolve().parent / "config" / "main-required-contexts.json")
    for cfg_path in candidates:
        if cfg_path.is_file():
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            invs = data.get("inventories") or []
            active = [inv for inv in invs if inv.get("effective_until") is None]
            chosen = active[-1] if active else (invs[-1] if invs else None)
            if not (chosen and isinstance(chosen.get("contexts"), list) and chosen["contexts"]):
                raise RuntimeError(f"Invalid main-required-contexts.json at {cfg_path}: missing contexts")
            return tuple(str(c) for c in chosen["contexts"])
    return REQUIRED_CHECKS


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


def evaluate_checks(check_runs: Sequence[Dict[str, Any]], required: Sequence[str] = REQUIRED_CHECKS) -> Tuple[str, List[str]]:
    latest: Dict[str, Tuple[Tuple[str, int, int], str, str]] = {}
    for idx, run in enumerate(check_runs or []):
        name = run.get("name") or ""
        if name not in required:
            continue
        app_info = run.get("app")
        if not isinstance(app_info, dict) or app_info.get("id") is None or int(app_info["id"]) != REQUIRED_CHECKS_APP_ID:
            continue
        ts = str(run.get("created_at") or run.get("started_at") or run.get("completed_at") or "")
        run_id = int(run.get("id") or 0)
        # GitHub Check Runs API returns newest first; break ties deterministically by higher (ts, id) or earlier index (-idx)
        key = (ts, run_id, -idx)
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


def select_eligible_prs(
    prs: Sequence[CandidatePR],
    required: Sequence[str] = REQUIRED_CHECKS,
    *,
    require_review_evidence: bool = True,
    require_ready_label: bool = False,
    session_verifier: Optional[Callable[[str, str], Tuple[bool, str]]] = None,
    now: Optional[datetime] = None,
) -> Tuple[List[CandidatePR], List[Tuple[int, str]]]:
    eligible: List[CandidatePR] = []
    skipped: List[Tuple[int, str]] = []
    for pr in sorted(prs, key=lambda p: (p.created_at, p.number)):
        if pr.is_draft:
            skipped.append((pr.number, "draft"))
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
        if require_review_evidence:
            ok_rev, rev_reason = verify_review_evidence(
                pr.comments,
                pr.head_sha,
                session_verifier=session_verifier,
                pr_number=pr.number,
                commit_timestamp=resolve_selection_commit_timestamp(pr.created_at, now=now),
            )
            if not ok_rev:
                skipped.append((pr.number, rev_reason))
                continue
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
) -> Tuple[List[Any], List[Tuple[Any, List[str]]]]:
    """Speculative batch verifier with automatic bisect on failure.

    Returns (accepted_items, ejected_items_with_reasons).
    """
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
    # Re-verify combined surviving items if both halves had survivors
    if left_ok and right_ok:
        combined = left_ok + right_ok
        ok_comb, comb_details = test_subset(combined)
        if ok_comb:
            return combined, left_bad + right_bad
        # Interaction failure between left_ok and right_ok: keep left_ok (older) and bisect right_ok against left_ok
        final_ok = list(left_ok)
        extra_bad: List[Tuple[Any, List[str]]] = []
        for cand in right_ok:
            ok_one, d_one = test_subset(final_ok + [cand])
            if ok_one:
                final_ok.append(cand)
            else:
                extra_bad.append((cand, d_one or comb_details))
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
        meta = item.get("pr_meta") or {}
        issue_refs = meta.get("closingIssuesReferences") or []
        issue_numbers = [
            issue.get("number") for issue in issue_refs
            if isinstance(issue, dict) and isinstance(issue.get("number"), int)
            and not isinstance(issue.get("number"), bool)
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
    integrated_commit_shas_out: Optional[Dict[int, str]] = None, prescan_out: Optional[Dict[str, Any]] = None,
    isolate_unverified: bool = False,
    defer_ci_to_promotion: bool = False,
) -> Tuple[str, List[CandidatePR]]:
    """Audit pre-integrated commits on today_branch and replay verified ones onto staging_branch."""
    integration_ref = f"refs/remotes/origin/{today_branch}"
    fetch_release_branch_fn(
        lambda refspec: gh._git_remote(["fetch", "origin", refspec], cwd=tmpdir),
        lambda ref: gh._run(["git", "rev-parse", "--verify", ref], cwd=tmpdir),
        today_branch,
    )
    fetched_ancestor_bases: Dict[str, Optional[str]] = {}

    def _verify_ancestor_release_base(base_branch: str, commit_sha: str) -> Tuple[bool, str]:
        if base_branch not in fetched_ancestor_bases:
            try:
                fetch_release_branch_fn(
                    lambda refspec: gh._git_remote(["fetch", "origin", refspec], cwd=tmpdir),
                    lambda ref: gh._run(["git", "rev-parse", "--verify", ref], cwd=tmpdir),
                    base_branch,
                )
                fetched_ancestor_bases[base_branch] = None
            except Exception as exc:
                fetched_ancestor_bases[base_branch] = f"could not fetch {base_branch}: {exc}"
        if (fetch_err := fetched_ancestor_bases[base_branch]) is not None:
            return False, fetch_err
        try:
            ancestry = subprocess.run(
                ["git", "merge-base", "--is-ancestor", commit_sha, f"refs/remotes/origin/{base_branch}"],
                cwd=tmpdir, capture_output=True, text=True, timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"git merge-base error: {exc}"
        if ancestry.returncode == 0:
            return True, ""
        if ancestry.returncode == 1:
            return False, f"commit {commit_sha[:12]} is not an ancestor of {base_branch}"
        return False, f"git merge-base --is-ancestor failed (rc={ancestry.returncode}): {(ancestry.stderr or ancestry.stdout or '').strip()}"

    earlier_bases_cache: Optional[List[str]] = None

    def _list_earlier_release_bases() -> List[str]:
        nonlocal earlier_bases_cache
        if earlier_bases_cache is None:
            td = _parse_release_branch_date(today_branch)
            out = gh._git_remote(["ls-remote", "--heads", "origin", "refs/heads/release/*"], cwd=tmpdir) if td else ""
            parsed = [(d, b) for ln in out.splitlines() if len(ln.split()) >= 2 and ln.split()[1].startswith("refs/heads/") for b in (ln.split()[1].removeprefix("refs/heads/"),) if (d := _parse_release_branch_date(b)) and td and d < td]
            earlier_bases_cache = [b for _, b in sorted(parsed, reverse=True)]
        return earlier_bases_cache

    raw_commits = gh._run(
        ["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{integration_ref}"],
        cwd=tmpdir,
    )
    raw_commit_shas: List[str] = []
    bridge_expanded = False
    lookup_cache = IntegrationLookupCache()
    for sha in (line.strip() for line in raw_commits.splitlines() if line.strip()):
        rel_p = _zero_diff_bridge_release_parent(sha, repo_dir=tmpdir, main_sha=main_sha, integration_branch=today_branch, list_earlier_release_bases=_list_earlier_release_bases, verify_ancestor_release_base=_verify_ancestor_release_base)
        lookup_cache.record_zero_diff_bridge(sha, rel_p is not None)
        if rel_p and rel_p not in raw_commit_shas:
            carry = [s for ln in gh._run(["git", "rev-list", "--first-parent", "--reverse", f"{main_sha}..{rel_p}"], cwd=tmpdir).splitlines() if (s := ln.strip()) and s not in raw_commit_shas]
            raw_commit_shas.extend(carry)
            bridge_expanded = bridge_expanded or bool(carry)
        raw_commit_shas.append(sha)
    already_replayed_shas: set[str] = set()
    mb_target = raw_commit_shas[0] if raw_commit_shas else integration_ref
    merge_base = gh._run(["git", "merge-base", main_sha, mb_target], cwd=tmpdir).strip()
    if merge_base != main_sha:
        main_replay_shas = gh._run(
            ["git", "rev-list", "--first-parent", f"{merge_base}..{main_sha}"], cwd=tmpdir,
        ).splitlines()
        patch_ids: Dict[str, str] = {}

        def _verbatim_patch_id(sha: str) -> str:
            if sha not in patch_ids:
                patch = gh._run([
                    "git", "show", "--first-parent", "--format=", "--unified=0",
                    "--no-color", "--binary", sha,
                ], cwd=tmpdir)
                result = subprocess.run(
                    ["git", "patch-id", "--verbatim"], cwd=tmpdir, input=patch,
                    capture_output=True, text=True, timeout=60,
                )
                if result.returncode:
                    raise RuntimeError(f"Could not compute verbatim patch-id for {sha}: {result.stderr.strip()}")
                patch_ids[sha] = result.stdout.split()[0] if result.stdout.split() else ""
            return patch_ids[sha]

        for replayed_sha in main_replay_shas:
            message = gh._run(["git", "show", "-s", "--format=%B", replayed_sha], cwd=tmpdir)
            for original_sha in re.findall(
                r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$", message,
            ):
                replayed_patch = _verbatim_patch_id(replayed_sha)
                if replayed_patch and replayed_patch == _verbatim_patch_id(original_sha):
                    already_replayed_shas.add(original_sha)
    commit_shas = [sha for sha in raw_commit_shas if sha not in already_replayed_shas]
    total_pending = len(commit_shas)
    effective_max = resolve_max_commits(max_commits)
    get_pr_meta = lambda pr_num: lookup_cache.get_pr_metadata(pr_num, gh.get_pr_metadata_for_integration_audit)
    rate_limit_fn = lambda: json.loads(gh._run(["gh", "api", "rate_limit"]))
    resolve_pr_num = lambda s: lookup_cache.resolve_pr_number(s, lambda sha: resolve_pr_number_by_commit_sha_fn(repo, sha, gh._run, rate_limit_query_fn=rate_limit_fn))
    get_subject = lambda s: lookup_cache.get_subject(s, lambda sha: gh._run(["git", "show", "-s", "--format=%s", sha], cwd=tmpdir).strip())
    is_bridge = lambda s: lookup_cache.is_zero_diff_bridge(s, lambda sha: _zero_diff_bridge_release_parent(sha, repo_dir=tmpdir, main_sha=main_sha, integration_branch=today_branch, list_earlier_release_bases=_list_earlier_release_bases, verify_ancestor_release_base=_verify_ancestor_release_base) is not None)
    partial_batch = effective_max > 0 and total_pending > effective_max
    if partial_batch:
        commit_shas = enforce_atomic_max_commits_prefix(
            commit_shas, effective_max, repo_dir=tmpdir,
            fetch_commit_comments=lambda tail_sha: fetch_tail_commit_comments(
                tail_sha,
                get_subject=get_subject,
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=get_pr_meta,
                resolve_pr_number=resolve_pr_num,
                is_zero_diff_bridge_commit=is_bridge,
            ),
        )
        partial_batch = len(commit_shas) < total_pending
    cut_sha = commit_shas[-1] if partial_batch else None
    if cut_sha and not bridge_expanded:
        first_parent_count = gh._run(
            ["git", "rev-list", "--first-parent", "--count", f"{main_sha}..{cut_sha}"],
            cwd=tmpdir,
        ).strip()
        cut_index = raw_commit_shas.index(cut_sha)
        replayed_prefix_count = sum(
            sha in already_replayed_shas for sha in raw_commit_shas[:cut_index + 1]
        )
        expected_prefix_count = len(commit_shas) + replayed_prefix_count
        if not first_parent_count.isdigit() or int(first_parent_count) != expected_prefix_count:
            raise RuntimeError(
                "Fail-Closed integration batch boundary mismatch: "
                f"first-parent count={first_parent_count!r}, audited commits={len(commit_shas)}, "
                f"already replayed prefix commits={replayed_prefix_count}, "
                f"cut_sha={cut_sha}"
            )
    if batch_state is not None:
        batch_state["partial_batch"] = partial_batch
        batch_state["total_pending_commits"] = total_pending
        batch_state["selected_commits"] = len(commit_shas)
    integrated_commits = [{"sha": sha, "subject": get_subject(sha)} for sha in commit_shas]

    def _verify_integrated_pr(meta: Dict[str, Any]) -> Tuple[bool, str]:
        merged_at = normalize_timestamp_field(meta.get("mergedAt"))
        if not merged_at:
            return False, "referenced PR is not recorded as merged"
        head = str(meta.get("headRefOid") or "").strip()
        if not head:
            return False, "PR metadata has no headRefOid"
        from release_train_integration_evidence import verify_rebased_review_evidence

        evidence_ok, evidence_reason, _verified_via = verify_rebased_review_evidence(
            meta.get("comments") or [], head,
            str(meta.get("_integration_commit_sha") or ""),
            review_verifier=verify_review_evidence_fn,
            session_verifier=integration_sess_verifier,
            pr_number=int(meta.get("number") or 0), repo=repo,
            repo_dir=tmpdir,
            fetch_commit=lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir),
            commit_timestamp=merged_at,
        )
        return evidence_ok, evidence_reason

    verified_integrated, unverified_integrated = invoke_audit_fn(
        audit_integrated_commits_fn, integrated_commits, get_pr_meta, _verify_integrated_pr,
        {
            "repo_dir": tmpdir,
            "fetch_commit": lambda sha: gh._git_remote(["fetch", "--no-tags", "origin", "--", sha], cwd=tmpdir),
            "resolve_pr_number": resolve_pr_num,
            "integration_branch": today_branch,
            "verify_ancestor_release_base": _verify_ancestor_release_base,
            "main_sha": main_sha,
            "list_earlier_release_bases": _list_earlier_release_bases,
        },
    )
    emit_diagnostics_fn(gh, verified_integrated, today_branch)
    prescan_report = finalize_integration_prescan(integrated_commits, verified_integrated, unverified_integrated, integration_branch=today_branch, total_pending=total_pending, partial_batch=partial_batch, prescan_out=prescan_out, fail_closed=bool(unverified_integrated and (not isolate_unverified or not verified_integrated)))
    isolated_unverified: List[Dict[str, Any]] = []
    if unverified_integrated:
        from release_train_common import isolate_unverified_with_atomic_bundles
        verified_integrated, isolated_unverified = isolate_unverified_with_atomic_bundles(
            verified_integrated, unverified_integrated, get_pr_meta=get_pr_meta, ejected=ejected,
        )
        if not verified_integrated:
            raise build_prescan_blocked_error(prescan_report, unverified_integrated)
        partial_batch = True
        if batch_state is not None:
            batch_state["partial_batch"] = True
    skipped_bridge = len(verified_integrated) < len(integrated_commits)
    staging_integration_ref = None if (skipped_bridge or bool(isolated_unverified)) else (cut_sha if partial_batch else integration_ref)
    integration_base_sha, replayed_integrated, replay_ejections = initialize_staging_branch_fn(
        staging_branch, main_sha, verified_integrated,
        lambda args: subprocess.run(["git", *args], cwd=tmpdir, capture_output=True, text=True, timeout=120),
        integration_ref=staging_integration_ref, has_unverified=bool(unverified_integrated or isolated_unverified),
    )
    eject_replay_failures_fn(gh, replay_ejections, today_branch)
    ejected.extend(replay_ejections)
    integrated_prs: List[CandidatePR] = []
    for item in replayed_integrated:
        meta = item["pr_meta"]
        commit_sha = str((item.get("commit") or {}).get("sha") or "").strip()
        if commit_sha and integrated_commit_shas_out is not None:
            integrated_commit_shas_out[int(meta["number"])] = commit_sha
        checks = {str(c.get("name") or c.get("context") or ""): str(c.get("conclusion") or c.get("state") or "").lower() for c in (meta.get("statusCheckRollup") or []) if c.get("name") or c.get("context")}
        integrated_prs.append(CandidatePR(
            number=int(meta["number"]), title=str(meta.get("title") or ""), head_sha=str(meta.get("headRefOid") or ""),
            created_at=str(meta.get("createdAt") or ""), is_draft=False,
            labels=[str(label.get("name") or "") for label in (meta.get("labels") or [])],
            checks=checks, comments=extract_pr_comment_bodies(meta), base_branch=today_branch,
        ))
    if replayed_integrated and not defer_ci_to_promotion:
        push_staging_fn()
        checks_ok, check_errors = wait_for_checks_fn(gh.get_check_runs, integration_base_sha, required=active_required, timeout_seconds=timeout_per_pr)
        if not checks_ok:
            raise RuntimeError("Replayed integration commits on current main failed required checks: " + ", ".join(check_errors))
    return integration_base_sha, integrated_prs
