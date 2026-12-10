"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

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


class TodayBranchSnapshotDriftError(RuntimeError):
    """Raised Fail-Closed when remote today_branch HEAD moved during Phase 1 review."""


CARRYOVER_LOOKBACK_DAYS = 14


@dataclass(frozen=True)
class BranchSelection:
    """Resolved release branch target and cross-midnight carryover metadata."""

    target_date: date
    today_branch: str
    next_branch: str
    today_branch_exists: bool
    selection_status: str  # "today_branch" | "explicit_date" | "carryover_selected" | "branch_missing"
    carryover_from: Optional[str] = None
    cleared_historical_branches: Tuple[str, ...] = ()


def _strict_ahead_by(gh: Any, base: str, head: str) -> int:
    cmp = gh.compare_branches(base, head)
    ahead_by = cmp.get("ahead_by") if isinstance(cmp, dict) else None
    if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
        raise RuntimeError(f"Fail-Closed: compare_branches({base!r}, {head!r}) returned invalid ahead_by={ahead_by!r}")
    return ahead_by


def resolve_target_release_branch(
    gh: Any,
    *,
    release_date: Optional[date] = None,
    now: Optional[datetime] = None,
    daily_release_branches_fn: Callable[[Optional[datetime]], Tuple[str, str]] = daily_release_branches,
) -> BranchSelection:
    """Resolve active release branch with all-branch cross-midnight carryover and multi-branch Fail-Closed."""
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
    raw_branches = gh.list_release_branches()
    if not isinstance(raw_branches, (list, tuple)):
        raise RuntimeError(f"Fail-Closed: list_release_branches() returned invalid type {type(raw_branches).__name__}")
    dated_branches: Dict[date, str] = {}
    for b_name in raw_branches:
        if not isinstance(b_name, str):
            raise RuntimeError(f"Fail-Closed: invalid release branch entry {b_name!r}")
        b_date = _parse_release_branch_date(b_name)
        if b_date is not None and b_date <= natural_today_date:
            dated_branches[b_date] = b_name
    today_exists = bool(gh.branch_exists(natural_today))
    if today_exists:
        dated_branches.setdefault(natural_today_date, natural_today)
    else:
        dated_branches.pop(natural_today_date, None)

    pending: List[Tuple[date, str, int]] = []
    cleared_historical: List[str] = []
    for b_date, b_name in sorted(dated_branches.items()):
        if b_name != natural_today and not gh.branch_exists(b_name):
            continue
        ahead_by = _strict_ahead_by(gh, "main", b_name)
        if ahead_by > 0:
            pending.append((b_date, b_name, ahead_by))
        elif b_date < natural_today_date:
            cleared_historical.append(b_name)

    if len(pending) >= 2:
        active_pending: List[Tuple[date, str, int]] = []
        for idx, item in enumerate(pending):
            _d, older_name, _ahead = item
            subsumed = False
            for _nd, newer_name, _na in pending[idx + 1 :]:
                if _strict_ahead_by(gh, newer_name, older_name) == 0:
                    subsumed = True
                    break
            if not subsumed:
                active_pending.append(item)
        pending = active_pending

    if len(pending) >= 2:
        listing = ", ".join(f"{name} (ahead_by={ahead})" for _d, name, ahead in pending)
        raise RuntimeError(
            f"Fail-Closed: multiple unpromoted historical release branches detected ({len(pending)}): "
            f"{listing}. Clear them in chronological order starting with --release-date {pending[0][0].isoformat()}."
        )
    if len(pending) == 1:
        b_date, b_name, ahead_by = pending[0]
        if b_date == natural_today_date:
            return BranchSelection(
                target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
                today_branch_exists=True, selection_status="today_branch",
                cleared_historical_branches=tuple(cleared_historical),
            )
        print(f"[release-train] carryover_selected: {b_name} (ahead_by={ahead_by}, next={natural_today})", file=sys.stderr)
        return BranchSelection(
            target_date=b_date, today_branch=b_name, next_branch=natural_today,
            today_branch_exists=True, selection_status="carryover_selected", carryover_from=b_name,
            cleared_historical_branches=tuple(cleared_historical),
        )
    if today_exists:
        return BranchSelection(
            target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
            today_branch_exists=True, selection_status="today_branch",
            cleared_historical_branches=tuple(cleared_historical),
        )
    return BranchSelection(
        target_date=current_cst_date, today_branch=natural_today, next_branch=natural_next,
        today_branch_exists=False, selection_status="branch_missing",
        cleared_historical_branches=tuple(cleared_historical),
    )


def _detect_open_prs_with_status(
    gh: Any, old_branches: Sequence[str], target_branch: str,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Detect open PRs targeting sealed release branches and report whether detection completed."""
    targets = [b for b in old_branches if b and b != target_branch]
    if not targets:
        return [], True
    list_fn = getattr(gh, "list_open_prs_by_base", None)
    if not callable(list_fn):
        return [], False
    items, seen, complete = [], set(), True
    for old_branch in targets:
        try:
            raw = list_fn(old_branch)
        except Exception as exc:
            print(f"[release-train] WARNING: failed to list open PRs targeting {old_branch}: {exc}", file=sys.stderr)
            complete = False
            continue
        if not isinstance(raw, list):
            print(f"[release-train] WARNING: malformed open-PR list for {old_branch}: {type(raw).__name__}", file=sys.stderr)
            complete = False
            continue
        for entry in raw:
            num_val = entry.get("number") if isinstance(entry, dict) else entry
            if type(num_val) is not int:
                print(f"[release-train] WARNING: malformed open-PR entry for {old_branch}: {entry!r}", file=sys.stderr)
                complete = False
                continue
            key = (old_branch, num_val)
            if key in seen:
                continue
            seen.add(key)
            items.append({"number": num_val, "old_base": old_branch, "target_base": target_branch})
    items.sort(key=lambda it: (it["old_base"], it["number"]))
    if items:
        pr_list = ", ".join(f"#{it['number']} ({it['old_base']})" for it in items)
        print(f"[release-train] rollover_retarget_required: {pr_list} -> retarget to {target_branch}", file=sys.stderr)
    return items, complete


def detect_open_prs_requiring_retarget(
    gh: Any, old_branches: Sequence[str], target_branch: str,
) -> List[Dict[str, Any]]:
    """Detect open PRs targeting sealed release branches and warn to retarget."""
    items, _complete = _detect_open_prs_with_status(gh, old_branches, target_branch)
    return items


def _sync_existing_rollover_target(
    gh: Any, target_branch: str, target_sha: str, required_checks: Sequence[str],
) -> None:
    """Verify an existing rollover target branch matches target_sha or fast-forward it under lock."""
    if getattr(gh, "dry_run", False) is True:
        return
    live_sha = gh.get_branch_sha(target_branch)
    if live_sha == target_sha:
        return
    gh.reconcile_integration_release_protection(target_branch, required_checks, locked=True)
    live_sha = gh.get_branch_sha(target_branch)
    if live_sha == target_sha:
        return
    cmp_res = gh.compare_branches(live_sha, target_sha)
    status = cmp_res.get("status") if isinstance(cmp_res, dict) else None
    behind_by = cmp_res.get("behind_by") if isinstance(cmp_res, dict) else None
    ahead_by = cmp_res.get("ahead_by") if isinstance(cmp_res, dict) else None
    if (
        status != "ahead"
        or type(behind_by) is not int
        or behind_by != 0
        or type(ahead_by) is not int
        or ahead_by <= 0
    ):
        raise RuntimeError(
            f"{target_branch}: existing SHA {live_sha} cannot fast-forward to {target_sha} "
            f"(status={status!r}, behind_by={behind_by!r}, ahead_by={ahead_by!r}); locked fail-closed"
        )
    with gh.brief_unlock(target_branch, allow_force_push=False):
        gh.fast_forward_branch(target_branch, target_sha)
    post_sha = gh.get_branch_sha(target_branch)
    if post_sha != target_sha:
        raise RuntimeError(
            f"{target_branch}: post-rollover SHA {post_sha} != expected {target_sha}; locked fail-closed"
        )


def perform_post_clear_rollover(
    gh: Any, *, sealed_branches: Sequence[str], target_branch: str, target_sha: str, required_checks: Sequence[str],
) -> Dict[str, Any]:
    """Seal cleared branch(es), create/sync/protect target_branch, and detect open PRs to retarget."""
    sealed: List[str] = []
    for old_br in sealed_branches:
        if not old_br or old_br == target_branch:
            continue
        gh.reconcile_integration_release_protection(old_br, required_checks, locked=True)
        sealed.append(old_br)
    created = gh.ensure_branch(target_branch, target_sha)
    if created is False:
        _sync_existing_rollover_target(gh, target_branch, target_sha, required_checks)
    try:
        gh.reconcile_integration_release_protection(target_branch, required_checks, locked=False)
    except Exception as prot_exc:
        try:
            gh.reconcile_integration_release_protection(target_branch, required_checks, locked=True)
        except Exception as lock_exc:
            if created is True:
                gh.delete_branch(target_branch, expected_sha=target_sha)
                raise RuntimeError(f"{target_branch}: prot={prot_exc}; lock={lock_exc}; rolled back") from prot_exc
            raise RuntimeError(f"{target_branch}: prot={prot_exc}; lock={lock_exc}; rollback skipped") from prot_exc
        raise RuntimeError(f"{target_branch}: prot={prot_exc}; locked fail-closed") from prot_exc
    retarget_prs, retarget_complete = _detect_open_prs_with_status(gh, sealed, target_branch)
    if not retarget_complete:
        try:
            gh.reconcile_integration_release_protection(target_branch, required_checks, locked=True)
        except Exception as lock_exc:
            if created is True:
                gh.delete_branch(target_branch, expected_sha=target_sha)
                raise RuntimeError(f"{target_branch}: retarget_detection_incomplete; lock={lock_exc}; rolled back") from lock_exc
            raise RuntimeError(f"{target_branch}: retarget_detection_incomplete; lock={lock_exc}; rollback skipped") from lock_exc
    return {
        "rolled_over": True, "sealed_branches": sealed, "active_branch": target_branch,
        "retarget_required_prs": retarget_prs, "retarget_detection_complete": retarget_complete,
    }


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
    if "today_synced" not in completed:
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
                    if partial_batch:
                        pass  # Prefix sub-batch: preserve remaining unpromoted commits on today_branch.
                    else:
                        with gh.brief_unlock(today_branch, allow_force_push=True):
                            gh._git_remote([
                                "push", f"--force-with-lease=refs/heads/{today_branch}:{live_today_sha}",
                                "origin", f"{target_sha}:refs/heads/{today_branch}",
                            ], cwd=cwd)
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
    if "today_synced" not in completed:
        finish("today_synced")

    if "release_created" not in completed or not tx.get("release_tag"):
        tx["release_tag"] = gh.create_github_release(
            str(tx["tag_base"]), target_sha,
            str(tx.get("release_notes") or f"Recovered release {tx['tag_base']}"),
        )
        finish("release_created")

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
