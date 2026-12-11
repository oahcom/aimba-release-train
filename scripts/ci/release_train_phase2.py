"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import inspect
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("release_train_phase2", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_phase2", sys.modules[__name__])

from release_train_integration import _parse_release_branch_date
from release_train_selection import CST, daily_release_branches, may_unlock_release_date
from gh_transient_retry import is_not_found_error


class TodayBranchSnapshotDriftError(RuntimeError):
    """Raised Fail-Closed when remote today_branch HEAD moved during Phase 1 review."""


CARRYOVER_LOOKBACK_DAYS = 14


@dataclass
class BranchSelection:
    target_date: date
    today_branch: str
    next_branch: str
    today_branch_exists: bool
    selection_status: str
    carryover_from: Optional[str] = None

def resolve_target_release_branch(
    gh: Any,
    *,
    release_date: Optional[date] = None,
    now: Optional[datetime] = None,
    daily_release_branches_fn: Callable[[Optional[datetime]], Tuple[str, str]] = daily_release_branches,
) -> BranchSelection:
    """Resolve active release branch with bounded cross-midnight carryover and multi-branch Fail-Closed."""
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    current_cst_date = (now or datetime.now(CST)).astimezone(CST).date()
    if release_date is not None:
        target_now = datetime.combine(release_date, datetime.min.time(), tzinfo=CST)
        today_branch, next_branch = daily_release_branches_fn(target_now)
        exists = bool(gh.branch_exists(today_branch))
        return BranchSelection(
            target_date=release_date, today_branch=today_branch, next_branch=next_branch,
            today_branch_exists=exists, selection_status="explicit_date" if exists else "branch_missing",
        )
    target_now = datetime.combine(current_cst_date, datetime.min.time(), tzinfo=CST)
    natural_today, natural_next = daily_release_branches_fn(target_now)
    natural_today_date = _parse_release_branch_date(natural_today) or current_cst_date
    if gh.branch_exists(natural_today):
        return BranchSelection(
            target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
            today_branch_exists=True, selection_status="today_branch",
        )
    pending: List[Tuple[date, str, int, Dict[str, Any]]] = []
    for offset in range(CARRYOVER_LOOKBACK_DAYS, 0, -1):
        b_date = natural_today_date - timedelta(days=offset)
        b_name = f"release/{b_date.isoformat()}"
        if not gh.branch_exists(b_name):
            continue
        cmp = gh.compare_branches("main", b_name)
        ahead_by = cmp.get("ahead_by") if isinstance(cmp, dict) else None
        if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
            raise RuntimeError(f"Fail-Closed: compare_branches('main', {b_name!r}) returned invalid ahead_by={ahead_by!r}")
        if ahead_by > 0:
            pending.append((b_date, b_name, ahead_by, cmp))
    if len(pending) >= 2:
        # Filter out older branches already 100% subsumed (ancestor) by a newer pending branch
        # (e.g., locked release/2026-12-09 zero-diff bridged into release/2026-12-10).
        active_pending: List[Tuple[date, str, int, Dict[str, Any]]] = []
        for idx, item in enumerate(pending):
            _d, older_name, _ahead, _cmp = item
            subsumed = False
            for _nd, newer_name, _na, _ncmp in pending[idx + 1 :]:
                sub_cmp = gh.compare_branches(newer_name, older_name)
                sub_ahead = sub_cmp.get("ahead_by") if isinstance(sub_cmp, dict) else None
                if not isinstance(sub_ahead, bool) and sub_ahead == 0:
                    subsumed = True
                    break
            if not subsumed:
                active_pending.append(item)
        pending = active_pending
    if len(pending) >= 2:
        listing = ", ".join(f"{name} (ahead_by={ahead})" for _d, name, ahead, _cmp in pending)
        raise RuntimeError(
            f"Fail-Closed: multiple unpromoted historical release branches detected in last "
            f"{CARRYOVER_LOOKBACK_DAYS} days ({len(pending)}): "
            f"{listing}. Clear them in chronological order starting with --release-date {pending[0][0].isoformat()}."
        )
    if len(pending) == 1:
        b_date, b_name, ahead_by, _cmp = pending[0]
        print(f"[release-train] carryover_selected: {b_name} (ahead_by={ahead_by}, next={natural_today})", file=sys.stderr)
        return BranchSelection(
            target_date=b_date, today_branch=b_name, next_branch=natural_today,
            today_branch_exists=True, selection_status="carryover_selected", carryover_from=b_name,
        )
    return BranchSelection(
        target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
        today_branch_exists=False, selection_status="branch_missing",
    )


def assert_not_future_release_branch(today_branch: str, now: Optional[datetime] = None) -> date:
    """Fail-Closed guard: reject malformed or future-dated release/YYYY-MM-DD branches."""
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise RuntimeError("Phase 2 aborted: naive datetime is not an acceptable release-time reference")
    match = re.fullmatch(r"release/(\d{4}-\d{2}-\d{2})", today_branch)
    if not match:
        raise RuntimeError(f"Phase 2 aborted: invalid release branch name {today_branch!r}")
    try:
        branch_date = date.fromisoformat(match.group(1))
    except ValueError as exc:
        raise RuntimeError(f"Phase 2 aborted: invalid release branch date {today_branch!r}") from exc
    current_cst_date = (now or datetime.now(CST)).astimezone(CST).date()
    if branch_date > current_cst_date:
        raise RuntimeError(
            f"Phase 2 aborted: refusing to create or promote future branch {today_branch} "
            f"(current CST date is {current_cst_date.isoformat()})"
        )
    return branch_date


def _should_unlock_today_branch(today_branch: str, now: Optional[datetime] = None) -> bool:
    branch_date = assert_not_future_release_branch(today_branch, now=now)
    return may_unlock_release_date(branch_date, now=now)


def _verify_today_snapshot_before_main_push(
    gh: Any,
    cwd: str,
    today_branch: str,
    target_sha: str,
    *,
    expected_today_sha: Optional[str],
    require_exact_today_sha: bool,
    partial_batch: bool,
    required_checks: Sequence[str],
    lock_path: Path,
    clear_tx_checkpoint: Callable[[Path], Any],
    now: Optional[datetime],
) -> None:
    """Verify locked today_branch HEAD matches reviewed snapshot before pushing main (Fail-Closed)."""
    gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
    live_today = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip().lower()
    clean_target = target_sha.strip().lower()
    drift_reason: Optional[str] = None
    if expected_today_sha is not None:
        if live_today != expected_today_sha:
            drift_reason = (
                f"Phase 2 deferred (re-snapshot required): {today_branch} HEAD moved during Phase 1 "
                f"({expected_today_sha[:12]} -> {live_today[:12]}); refusing to promote stale target {clean_target[:12]}"
            )
    elif require_exact_today_sha:
        if live_today != clean_target:
            drift_reason = (
                f"Phase 2 deferred (re-snapshot required): {today_branch} HEAD ({live_today[:12]}) "
                f"!= reviewed target_sha ({clean_target[:12]}); refusing to promote stale snapshot"
            )
    elif not partial_batch and live_today != clean_target:
        adv = subprocess.run(
            ["git", "merge-base", "--is-ancestor", clean_target, live_today],
            cwd=cwd, capture_output=True, text=True, timeout=120,
        )
        if adv.returncode == 0:
            drift_reason = (
                f"Phase 2 deferred (re-snapshot required): {today_branch} HEAD ({live_today[:12]}) "
                f"advanced past reviewed target_sha ({clean_target[:12]}); refusing to promote stale snapshot"
            )
        elif adv.returncode != 1:
            raise RuntimeError(
                f"Phase 2 aborted: cannot verify {today_branch} snapshot ancestry "
                f"(returncode={adv.returncode}; stderr={adv.stderr.strip()})"
            )
    if drift_reason is not None:
        clear_tx_checkpoint(lock_path)
        if _should_unlock_today_branch(today_branch, now=now):
            gh.reconcile_integration_release_protection(today_branch, required_checks, locked=False)
        raise TodayBranchSnapshotDriftError(drift_reason)


def _brief_unlock_for_merge(gh: Any, branch: str) -> Any:
    """Unlock branch allowing merge commits if gh.brief_unlock supports allow_merge_commit."""
    try:
        params = inspect.signature(gh.brief_unlock).parameters
    except (TypeError, ValueError):
        params = {}
    if "allow_merge_commit" in params:
        return gh.brief_unlock(branch, allow_force_push=False, allow_merge_commit=True)
    return gh.brief_unlock(branch, allow_force_push=False)


def _merge_main_into_today_branch(
    gh: Any,
    cwd: str,
    today_branch: str,
    live_today_sha: str,
    target_sha: str,
) -> bool:
    """Converge a diverged release branch by merging main (target_sha) into today_branch."""
    prev_head = subprocess.run(
        ["git", "symbolic-ref", "-q", "--short", "HEAD"],
        cwd=cwd, capture_output=True, text=True, timeout=60,
    )
    restore_ref = prev_head.stdout.strip() if prev_head.returncode == 0 else None
    if not restore_ref:
        rev = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=cwd, capture_output=True, text=True, timeout=60,
        )
        restore_ref = rev.stdout.strip() if rev.returncode == 0 else None
    try:
        co = subprocess.run(
            ["git", "checkout", "--detach", live_today_sha],
            cwd=cwd, capture_output=True, text=True, timeout=120,
        )
        if co.returncode != 0:
            print(
                f"WARNING: could not checkout {today_branch} ({live_today_sha[:12]}) "
                f"for merge convergence: {co.stderr.strip()}",
                file=sys.stderr,
            )
            return False
        merge = subprocess.run(
            [
                "git",
                "-c", "user.name=aimba-release-train",
                "-c", "user.email=release-train@aimba.local",
                "merge", "--no-ff", "--no-edit",
                "-m", f"chore(release-train): merge main ({target_sha[:12]}) into {today_branch}",
                target_sha,
            ],
            cwd=cwd, capture_output=True, text=True, timeout=120,
        )
        if merge.returncode != 0:
            subprocess.run(["git", "merge", "--abort"], cwd=cwd, capture_output=True, text=True, timeout=60)
            print(
                f"WARNING: merge main ({target_sha[:12]}) into {today_branch} ({live_today_sha[:12]}) "
                f"had conflicts; aborted merge and preserved {today_branch}: "
                f"{(merge.stderr or merge.stdout).strip()}",
                file=sys.stderr,
            )
            return False
        merged_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd, capture_output=True, text=True, check=True, timeout=60,
        ).stdout.strip()
        with _brief_unlock_for_merge(gh, today_branch):
            gh._git_remote(["push", "origin", f"{merged_sha}:refs/heads/{today_branch}"], cwd=cwd)
        print(
            f"[release-train] converged diverged {today_branch} via merge main ({target_sha[:12]}) -> {merged_sha[:12]}",
            file=sys.stderr,
        )
        return True
    finally:
        if restore_ref:
            subprocess.run(
                ["git", "checkout", "-q", restore_ref],
                cwd=cwd, capture_output=True, text=True, timeout=60,
            )


def converge_diverged_today_branch(
    gh: Any,
    cwd: str,
    today_branch: str,
    main_sha: str,
) -> bool:
    """Best-effort merge of main into today_branch when diverged, even with 0 promoted PRs."""
    if not today_branch or not main_sha or len(main_sha.strip()) < 7:
        return False
    try:
        gh._git_remote(["fetch", "origin", "main"], cwd=cwd)
        live_main_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip() or main_sha
        gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
        live_today_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    except Exception as exc:
        print(f"WARNING: converge_diverged_today_branch fetch failed for {today_branch}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return False
    if not live_today_sha or live_today_sha == live_main_sha:
        return False
    anc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", live_today_sha, live_main_sha],
        cwd=cwd, capture_output=True, text=True, timeout=60,
    )
    rev = subprocess.run(
        ["git", "merge-base", "--is-ancestor", live_main_sha, live_today_sha],
        cwd=cwd, capture_output=True, text=True, timeout=60,
    )
    if anc.returncode == 1 and rev.returncode == 1:
        try:
            return _merge_main_into_today_branch(gh, cwd, today_branch, live_today_sha, live_main_sha)
        except Exception as exc:
            print(f"WARNING: converge_diverged_today_branch failed for {today_branch}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return False
    return False


def _parse_closing_issue_refs(refs: Any, repo_name: str) -> List[int]:
    if not isinstance(refs, list):
        return []
    target_repo = repo_name.lower()
    result: List[int] = []
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        repo_info = ref.get("repository")
        if target_repo and isinstance(repo_info, dict):
            owner_info = repo_info.get("owner")
            owner_login = owner_info.get("login") if isinstance(owner_info, dict) else None
            rname = repo_info.get("name")
            if owner_login and rname and f"{owner_login}/{rname}".lower() != target_repo:
                continue
        num = ref.get("number")
        if isinstance(num, int) and not isinstance(num, bool) and num > 0 and num not in result:
            result.append(num)
    return result


def fetch_pr_closing_issues(gh: Any, pr_number: int) -> Optional[List[int]]:
    """Query same-repo closing issue numbers for a PR via GitHubCLI with transient retry."""
    repo_name = str(getattr(gh, "repo", "") or "")
    closing_fn = getattr(gh, "get_pr_closing_issues", None)
    if callable(closing_fn):
        nums = closing_fn(pr_number)
        if isinstance(nums, list):
            return [n for n in nums if isinstance(n, int) and not isinstance(n, bool) and n > 0]
        return []
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    if callable(retry_fn) and repo_name:
        out = retry_fn([
            "gh", "pr", "view", str(pr_number), "-R", repo_name,
            "--json", "closingIssuesReferences",
        ])
        payload = json.loads(out)
        refs = payload.get("closingIssuesReferences") if isinstance(payload, dict) else None
        return _parse_closing_issue_refs(refs, repo_name)
    meta_fn = getattr(gh, "get_pr_metadata", None)
    if not callable(meta_fn):
        return None
    meta = meta_fn(pr_number)
    if not isinstance(meta, dict):
        return []
    return _parse_closing_issue_refs(meta.get("closingIssuesReferences"), repo_name)


def close_issue_if_open(gh: Any, issue_number: int, *, comment: str) -> Optional[str]:
    """Idempotently comment and close an open issue via GitHubCLI with transient retry."""
    if getattr(gh, "dry_run", False):
        return "dry_run"
    custom_close = getattr(gh, "close_issue_if_open", None)
    if callable(custom_close):
        return str(custom_close(issue_number, comment=comment))
    retry_fn = getattr(gh, "_run_with_transient_retry", None)
    repo_name = str(getattr(gh, "repo", "") or "")
    if not callable(retry_fn) or not repo_name:
        return None
    try:
        out = retry_fn(["gh", "api", f"repos/{repo_name}/issues/{issue_number}"])
    except RuntimeError as exc:
        if is_not_found_error(str(exc)):
            return "not_found"
        raise
    payload = json.loads(out)
    if not isinstance(payload, dict) or "pull_request" in payload:
        return "not_found"
    state = str(payload.get("state") or "").strip().lower()
    if state != "open":
        return "already_closed"
    retry_fn(
        ["gh", "api", "-X", "POST", f"repos/{repo_name}/issues/{issue_number}/comments", "--input", "-"],
        input_text=json.dumps({"body": comment}),
    )
    retry_fn(
        ["gh", "api", "-X", "PATCH", f"repos/{repo_name}/issues/{issue_number}", "--input", "-"],
        input_text=json.dumps({"state": "closed", "state_reason": "completed"}),
    )
    return "closed"


def _close_linked_issues_after_main_push(
    gh: Any,
    accepted_prs: Sequence[Any],
    target_sha: str,
    release_tag: str,
) -> Dict[str, Any]:
    """Best-effort idempotent close of open closingIssuesReferences after main push succeeds."""
    summary: Dict[str, Any] = {"closed": [], "already_closed": [], "skipped": [], "failed": []}
    can_close = callable(getattr(gh, "close_issue_if_open", None)) or (
        callable(getattr(gh, "_run_with_transient_retry", None)) and bool(getattr(gh, "repo", ""))
    )
    if not accepted_prs or not can_close:
        return summary
    issue_to_prs: Dict[int, List[int]] = {}
    for raw_pr in accepted_prs:
        if isinstance(raw_pr, bool) or not isinstance(raw_pr, int) or raw_pr <= 0:
            continue
        try:
            linked = fetch_pr_closing_issues(gh, raw_pr)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to query closingIssuesReferences for PR #{raw_pr}: {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"pr_number": raw_pr, "error": err})
            continue
        if linked is None:
            return summary
        for issue_num in linked:
            prs_for_issue = issue_to_prs.setdefault(issue_num, [])
            if raw_pr not in prs_for_issue:
                prs_for_issue.append(raw_pr)
    for issue_num, pr_nums in issue_to_prs.items():
        pr_refs = ", ".join(f"#{n}" for n in pr_nums)
        comment = (
            f"Automatically closed by release train after promotion to `main`.\n\n"
            f"- Promoted PR(s): {pr_refs}\n"
            f"- `main` commit: `{target_sha}`\n"
            f"- Release tag: `{release_tag}`"
        )
        try:
            status = close_issue_if_open(gh, issue_num, comment=comment)
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"
            print(
                f"WARNING: failed to close linked issue #{issue_num} (PR {pr_refs}): {err}",
                file=sys.stderr,
            )
            summary["failed"].append({"issue": issue_num, "prs": pr_nums, "error": err})
            continue
        if status == "closed":
            summary["closed"].append(issue_num)
        elif status == "already_closed":
            summary["already_closed"].append(issue_num)
        elif status is not None:
            summary["skipped"].append({"issue": issue_num, "status": str(status)})
    return summary


def run_phase2_promotion(
    gh: Any,
    cwd: str,
    tx: Dict[str, Any],
    lock_path: Path,
    required_checks: Sequence[str],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    retarget_open_prs: Optional[Callable[[Any, str, str], Any]] = None,
    *,
    now: Optional[datetime] = None,
) -> str:
    """Promote main, sync today's branch, publish release, and restore today's branch unlocked.

    ``retarget_open_prs`` is accepted for positional signature compatibility and is not
    invoked under same-day multi-promotion (PRs stay on ``today_branch``).
    """
    target_sha = str(tx["target_sha"])
    main_before = str(tx["main_before"])
    today_branch = str(tx["today_branch"])
    assert_not_future_release_branch(today_branch, now=now)
    completed = set(tx.get("completed_stages") or [])
    partial_batch = bool(tx.get("partial_batch"))
    expected_today_sha = str(tx.get("expected_today_sha") or "").strip().lower() or None
    require_exact_today_sha = bool(tx.get("require_exact_today_sha"))

    def finish(stage: str) -> None:
        completed.add(stage)
        tx["completed_stages"] = sorted(completed)
        write_tx_checkpoint(lock_path, tx)

    gh._git_remote(["fetch", "origin", "main"], cwd=cwd)
    live_main = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    today_locked_in_precheck = False
    if live_main != target_sha:
        ancestor = subprocess.run(
            ["git", "merge-base", "--is-ancestor", target_sha, live_main],
            cwd=cwd, capture_output=True, text=True, timeout=120,
        )
        if ancestor.returncode == 0:
            pass  # main already contains target_sha; preserve any later commits.
        elif ancestor.returncode == 1:
            if live_main != main_before:
                raise RuntimeError(
                    f"Phase 2 aborted: main diverged ({live_main[:12]} does not "
                    f"contain target {target_sha[:12]} and is not main_before "
                    f"{main_before[:12]})"
                )
            # Acquire today_branch physical lock strictly for the Phase 2 critical section
            # and verify remote today_branch HEAD before mutating main.
            gh.ensure_branch(today_branch, main_before)
            gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
            today_locked_in_precheck = True
            _verify_today_snapshot_before_main_push(
                gh, cwd, today_branch, target_sha,
                expected_today_sha=expected_today_sha,
                require_exact_today_sha=require_exact_today_sha,
                partial_batch=partial_batch,
                required_checks=required_checks,
                lock_path=lock_path,
                clear_tx_checkpoint=clear_tx_checkpoint,
                now=now,
            )
            with gh.brief_unlock("main", allow_force_push=False):
                gh._git_remote(["push", "origin", f"{target_sha}:refs/heads/main"], cwd=cwd)
        else:
            raise RuntimeError(
                "Phase 2 aborted: cannot verify target ancestry in origin/main "
                f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
            )
    if "main_pushed" not in completed:
        finish("main_pushed")

    if not today_locked_in_precheck:
        gh.ensure_branch(today_branch, main_before)
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
    today_converged = bool(tx.get("today_branch_converged", True))
    if "today_synced" not in completed:
        today_converged = True
        gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
        live_today_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
        if live_today_sha != target_sha:
            ancestor = subprocess.run(
                ["git", "merge-base", "--is-ancestor", live_today_sha, target_sha],
                cwd=cwd, capture_output=True, text=True, timeout=120,
            )
            if ancestor.returncode == 0:
                with gh.brief_unlock(today_branch, allow_force_push=False):
                    gh._git_remote(
                        ["push", "origin", f"{target_sha}:refs/heads/{today_branch}"], cwd=cwd,
                    )
            elif ancestor.returncode == 1:
                reverse_ancestor = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", target_sha, live_today_sha],
                    cwd=cwd, capture_output=True, text=True, timeout=120,
                )
                if reverse_ancestor.returncode == 0:
                    pass  # today_branch already contains target_sha; never move it backwards.
                elif reverse_ancestor.returncode == 1:
                    today_converged = _merge_main_into_today_branch(
                        gh, cwd, today_branch, live_today_sha, target_sha,
                    )
                else:
                    raise RuntimeError(
                        f"Phase 2 aborted: cannot verify reverse {today_branch} ancestry "
                        f"(returncode={reverse_ancestor.returncode}; stderr={reverse_ancestor.stderr.strip()})"
                    )
            else:
                raise RuntimeError(
                    f"Phase 2 aborted: cannot verify {today_branch} ancestry "
                    f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
                )
        tx["today_branch_converged"] = today_converged
        if today_converged:
            finish("today_synced")
        else:
            write_tx_checkpoint(lock_path, tx)
            print(
                f"WARNING: {today_branch} failed to converge with main ({target_sha[:12]}); "
                "skipping today_synced stage and recording today_branch_converged=False",
                file=sys.stderr,
            )

    if "release_created" not in completed or not tx.get("release_tag"):
        tx["release_tag"] = gh.create_github_release(
            str(tx["tag_base"]), target_sha,
            str(tx.get("release_notes") or f"Recovered release {tx['tag_base']}"),
        )
        finish("release_created")

    accepted_prs = tx.get("accepted") or []
    if accepted_prs and "issues_closed" not in completed:
        tx["issue_close_summary"] = _close_linked_issues_after_main_push(
            gh,
            accepted_prs,
            target_sha,
            str(tx.get("release_tag") or tx.get("tag_base") or ""),
        )
        finish("issues_closed")

    # Keep today_branch writable only while CST date has not passed branch_date;
    # cross-midnight or historical --release-date catch-up must keep it locked.
    should_unlock_today = _should_unlock_today_branch(today_branch, now=now)
    tx["today_unlocked"] = should_unlock_today
    if should_unlock_today:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=False)
        if "today_unlocked" not in completed:
            finish("today_unlocked")
    else:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
        if "today_locked" not in completed:
            finish("today_locked")

    clear_tx_checkpoint(lock_path)
    return str(tx["release_tag"])
