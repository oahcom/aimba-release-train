"""Idempotent Phase 2 promotion shared by normal execution and recovery."""
from __future__ import annotations

import contextlib
import fcntl
import inspect
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

sys.modules.setdefault("release_train_phase2", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_phase2", sys.modules[__name__])

from release_train_common import validate_git_branch_name
from release_train_integration import _parse_release_branch_date
from release_train_issue_close import (
    _close_linked_issues_after_main_push,
    _parse_closing_issue_refs,
    close_issue_if_open,
    fetch_pr_closing_issues,
)
from release_train_selection import CST, daily_release_branches, may_unlock_release_date

REF_UPDATE_LOCK_SUFFIX = ".ref-update.lock"
REF_UPDATE_LOCK_FILE_ENV = "AIMBA_REF_UPDATE_LOCK_FILE"
RELEASE_TRAIN_LOCK_FILE_ENV = "AIMBA_RELEASE_TRAIN_LOCK_FILE"
DEFAULT_RELEASE_TRAIN_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"


class RefUpdateLockBusyError(BlockingIOError):
    """Raised when the narrow-scope cross-process ref-update lock is held by another process."""


def derive_ref_update_lock_path(lock_file: Path | str) -> Path:
    return Path(f"{os.fspath(lock_file)}{REF_UPDATE_LOCK_SUFFIX}")


def resolve_ref_update_lock_path_for_repo(
    repo: str,
    *,
    lock_file: Path | str | None = None,
    ref_update_lock_path: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    if ref_update_lock_path is not None and str(ref_update_lock_path).strip():
        return Path(ref_update_lock_path)
    if lock_file is not None and str(lock_file).strip():
        return derive_ref_update_lock_path(lock_file)
    src = os.environ if env is None else env
    if raw_ref := str(src.get(REF_UPDATE_LOCK_FILE_ENV) or "").strip():
        return Path(raw_ref)
    if raw_main := str(src.get(RELEASE_TRAIN_LOCK_FILE_ENV) or "").strip():
        return derive_ref_update_lock_path(raw_main)
    try:
        from scripts.ci.repo_profile import get_repo_profile
        prof_lock = str(getattr(getattr(get_repo_profile(repo), "state_isolation", None), "lock_file", "") or "").strip()
        if prof_lock:
            return derive_ref_update_lock_path(prof_lock)
    except Exception:
        pass
    return derive_ref_update_lock_path(DEFAULT_RELEASE_TRAIN_LOCK_FILE)


@contextlib.contextmanager
def acquire_ref_update_lock(
    lock_path: Path | str,
    *,
    blocking: bool = True,
    timeout_seconds: float = 120.0,
    poll_interval_seconds: float = 0.05,
) -> Iterator[int]:
    """Acquire narrow-scope cross-process flock on `lock_path` (CLOEXEC, guaranteed release).

    Strict lock order: release-train.lock -> <lock_file>.ref-update.lock.
    owner-gate-bg only tries ref-update.lock non-blocking and never acquires release-train.lock.
    """
    try:
        from scripts.ci._release_train_state_io import open_nofollow_lock_file
    except ImportError:
        from _release_train_state_io import open_nofollow_lock_file  # type: ignore[no-redef]
    target = Path(lock_path)
    fd = open_nofollow_lock_file(target)
    os.set_inheritable(fd, False)
    locked = False
    try:
        if not blocking:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except BlockingIOError as exc:
                raise RefUpdateLockBusyError(f"ref-update lock busy: {target}") from exc
        else:
            deadline = time.monotonic() + max(0.0, float(timeout_seconds))
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError as exc:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0.0:
                        raise RefUpdateLockBusyError(f"ref-update lock busy after {timeout_seconds:.1f}s: {target}") from exc
                    time.sleep(min(max(0.005, float(poll_interval_seconds)), remaining))
        yield fd
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


@contextlib.contextmanager
def narrow_ref_update_lock_for_merge(
    repo: str,
    *,
    ref_update_lock_path: Path | str | None,
    env: Mapping[str, str] | None,
    is_default_merge_fn: bool,
) -> Iterator[Optional[int]]:
    """Try narrow-scope ref-update.lock non-blocking around `gh pr merge`."""
    src_env = os.environ if env is None else env
    explicit = bool(
        (ref_update_lock_path is not None and str(ref_update_lock_path).strip())
        or str(src_env.get(REF_UPDATE_LOCK_FILE_ENV) or "").strip()
        or str(src_env.get(RELEASE_TRAIN_LOCK_FILE_ENV) or "").strip()
    )
    target = resolve_ref_update_lock_path_for_repo(repo, ref_update_lock_path=ref_update_lock_path, env=env)
    try:
        ctx = acquire_ref_update_lock(target, blocking=False)
        fd = ctx.__enter__()
    except PermissionError:
        if is_default_merge_fn or explicit:
            raise
        yield None
        return
    try:
        yield fd
    finally:
        ctx.__exit__(None, None, None)


def _ref_update_lock_ctx(lock_path: Optional[Path]) -> Any:
    """Return narrow-scope ref-update lock context for branch push critical sections."""
    if lock_path is None:
        return contextlib.nullcontext()
    return acquire_ref_update_lock(derive_ref_update_lock_path(lock_path), blocking=True)


class TodayBranchSnapshotDriftError(RuntimeError):
    """Raised Fail-Closed when remote today_branch HEAD moved during Phase 1 review."""


CARRYOVER_LOOKBACK_DAYS = 14
CARRYOVER_LOOKBACK_DAYS_ENV = "AIMBA_CARRYOVER_LOOKBACK_DAYS"
MAX_CARRYOVER_LOOKBACK_DAYS = 90


def resolve_carryover_lookback_days(env: Optional[Mapping[str, str]] = None) -> int:
    """Resolve carryover lookback days from env with strict fail-closed bounds [1, 90]."""
    em = os.environ if env is None else env
    raw = (em.get(CARRYOVER_LOOKBACK_DAYS_ENV) or "").strip()
    if not raw:
        val = CARRYOVER_LOOKBACK_DAYS
    else:
        try:
            val = int(raw, 10)
        except ValueError as exc:
            raise ValueError(
                f"invalid {CARRYOVER_LOOKBACK_DAYS_ENV}={raw!r}: must be an integer"
            ) from exc
    if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > MAX_CARRYOVER_LOOKBACK_DAYS:
        raise ValueError(
            f"invalid {CARRYOVER_LOOKBACK_DAYS_ENV}={val!r}: must be in [1, {MAX_CARRYOVER_LOOKBACK_DAYS}]"
        )
    return val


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
    default_branch: str = "main",
) -> BranchSelection:
    """Resolve active release branch with bounded cross-midnight carryover and multi-branch Fail-Closed."""
    eff_branch = validate_git_branch_name(default_branch)
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    lookback_days = resolve_carryover_lookback_days()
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
    for offset in range(lookback_days, 0, -1):
        b_date = natural_today_date - timedelta(days=offset)
        b_name = f"release/{b_date.isoformat()}"
        if not gh.branch_exists(b_name):
            continue
        cmp = gh.compare_branches(eff_branch, b_name)
        ahead_by = cmp.get("ahead_by") if isinstance(cmp, dict) else None
        if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by < 0:
            raise RuntimeError(f"Fail-Closed: compare_branches({eff_branch!r}, {b_name!r}) returned invalid ahead_by={ahead_by!r}")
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
            f"{lookback_days} days ({len(pending)}): "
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
    rel_br = validate_git_branch_name(today_branch, label="today_branch")
    gh._git_remote(["fetch", "origin", f"+refs/heads/{rel_br}:refs/remotes/origin/{rel_br}"], cwd=cwd)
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


_ORIG_SUBPROCESS_RUN = subprocess.run


def _run_phase2_git(
    args: Sequence[str], *, cwd: str, timeout: float, check: bool = False, allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    from release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS
    from release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess
    full_argv = ["git", *_SAFE_GIT_CONFIG_FLAGS, *args]
    guard = get_active_signal_guard()
    if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        proc = run_cancellable_subprocess(full_argv, cwd=cwd, timeout=timeout, guard=guard, allow_during_cleanup=allow_during_cleanup)
        if check and proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, full_argv, proc.stdout, proc.stderr)
        return proc
    return subprocess.run(full_argv, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=check)


def _merge_main_into_today_branch(
    gh: Any,
    cwd: str,
    today_branch: str,
    live_today_sha: str,
    target_sha: str,
    *,
    lock_path: Optional[Path] = None,
) -> bool:
    """Converge a diverged release branch by merging main (target_sha) into today_branch."""
    prev_head = _run_phase2_git(["symbolic-ref", "-q", "--short", "HEAD"], cwd=cwd, timeout=60)
    restore_ref = prev_head.stdout.strip() if prev_head.returncode == 0 else None
    if not restore_ref:
        rev = _run_phase2_git(["rev-parse", "--verify", "HEAD"], cwd=cwd, timeout=60)
        restore_ref = rev.stdout.strip() if rev.returncode == 0 else None
    try:
        co = _run_phase2_git(["checkout", "--detach", live_today_sha], cwd=cwd, timeout=120)
        if co.returncode != 0:
            print(
                f"WARNING: could not checkout {today_branch} ({live_today_sha[:12]}) "
                f"for merge convergence: {co.stderr.strip()}",
                file=sys.stderr,
            )
            return False
        try:
            merge = _run_phase2_git(
                [
                    "-c", "user.name=aimba-release-train",
                    "-c", "user.email=release-train@aimba.local",
                    "merge", "--no-ff", "--no-edit",
                    "-m", f"chore(release-train): merge main ({target_sha[:12]}) into {today_branch}",
                    target_sha,
                ],
                cwd=cwd, timeout=120,
            )
        except BaseException:
            try:
                _run_phase2_git(["merge", "--abort"], cwd=cwd, timeout=60, allow_during_cleanup=True)
            except Exception:
                pass
            raise
        if merge.returncode != 0:
            _run_phase2_git(["merge", "--abort"], cwd=cwd, timeout=60, allow_during_cleanup=True)
            print(
                f"WARNING: merge main ({target_sha[:12]}) into {today_branch} ({live_today_sha[:12]}) "
                f"had conflicts; aborted merge and preserved {today_branch}: "
                f"{(merge.stderr or merge.stdout).strip()}",
                file=sys.stderr,
            )
            return False
        merged_sha = _run_phase2_git(["rev-parse", "HEAD"], cwd=cwd, check=True, timeout=60).stdout.strip()
        with _ref_update_lock_ctx(lock_path):
            with _brief_unlock_for_merge(gh, today_branch):
                gh._git_remote(["push", "origin", f"{merged_sha}:refs/heads/{today_branch}"], cwd=cwd)
        print(
            f"[release-train] converged diverged {today_branch} via merge main ({target_sha[:12]}) -> {merged_sha[:12]}",
            file=sys.stderr,
        )
        return True
    finally:
        if restore_ref:
            _run_phase2_git(["checkout", "-q", restore_ref], cwd=cwd, timeout=60, allow_during_cleanup=True)


def converge_diverged_today_branch(
    gh: Any,
    cwd: str,
    today_branch: str,
    main_sha: str,
    *,
    default_branch: str = "main",
) -> bool:
    """Best-effort merge of default branch into today_branch when diverged, even with 0 promoted PRs."""
    if not today_branch or not main_sha or len(main_sha.strip()) < 7:
        return False
    eff_branch = validate_git_branch_name(default_branch)
    rel_br = validate_git_branch_name(today_branch, label="today_branch")
    try:
        gh._git_remote(["fetch", "origin", "main" if eff_branch == "main" else f"+refs/heads/{eff_branch}:refs/remotes/origin/{eff_branch}"], cwd=cwd)
        live_main_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip() or main_sha
        gh._git_remote(["fetch", "origin", f"+refs/heads/{rel_br}:refs/remotes/origin/{rel_br}"], cwd=cwd)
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
        from release_train_git_utils import has_synced_main_trailer
        from release_train_main_sync import _default_verify_commit_trusted
        from release_train_locking import resolve_repo_trusted_logins

        repo_slug = str(getattr(gh, "repo", "") or "").strip()
        trusted = resolve_repo_trusted_logins(repo_slug)
        verifier = (lambda sha: _default_verify_commit_trusted(repo_slug, sha, trusted)) if repo_slug else None
        if has_synced_main_trailer(cwd, live_today_sha, live_main_sha, verify_commit_trusted_fn=verifier):
            return False
        try:
            return _merge_main_into_today_branch(gh, cwd, today_branch, live_today_sha, live_main_sha)
        except Exception as exc:
            print(f"WARNING: converge_diverged_today_branch failed for {today_branch}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return False
    return False


def _sync_today_branch_after_main_push(
    gh: Any,
    cwd: str,
    today_branch: str,
    target_sha: str,
    *,
    lock_path: Optional[Path] = None,
) -> bool:
    """Fast-forward or merge-converge today_branch with target_sha; returns convergence status."""
    rel_br = validate_git_branch_name(today_branch, label="today_branch")
    gh._git_remote(["fetch", "origin", f"+refs/heads/{rel_br}:refs/remotes/origin/{rel_br}"], cwd=cwd)
    live_today_sha = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip()
    if live_today_sha == target_sha:
        return True
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", live_today_sha, target_sha],
        cwd=cwd, capture_output=True, text=True, timeout=120,
    )
    if ancestor.returncode == 0:
        with _ref_update_lock_ctx(lock_path):
            with gh.brief_unlock(today_branch, allow_force_push=False):
                gh._git_remote(
                    ["push", "origin", f"{target_sha}:refs/heads/{today_branch}"], cwd=cwd,
                )
        return True
    if ancestor.returncode != 1:
        raise RuntimeError(
            f"Phase 2 aborted: cannot verify {today_branch} ancestry "
            f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
        )
    reverse_ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", target_sha, live_today_sha],
        cwd=cwd, capture_output=True, text=True, timeout=120,
    )
    if reverse_ancestor.returncode == 0:
        return True  # today_branch already contains target_sha; never move it backwards.
    if reverse_ancestor.returncode == 1:
        return _merge_main_into_today_branch(
            gh, cwd, today_branch, live_today_sha, target_sha, lock_path=lock_path,
        )
    raise RuntimeError(
        f"Phase 2 aborted: cannot verify reverse {today_branch} ancestry "
        f"(returncode={reverse_ancestor.returncode}; stderr={reverse_ancestor.stderr.strip()})"
    )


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
    default_branch: str = "main",
) -> str:
    """Promote default branch, sync today's branch, publish release, and restore today's branch unlocked.

    ``retarget_open_prs`` is accepted for positional signature compatibility and is not
    invoked under same-day multi-promotion (PRs stay on ``today_branch``).
    """
    eff_branch = validate_git_branch_name(default_branch)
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

    gh._git_remote(["fetch", "origin", "main" if eff_branch == "main" else f"+refs/heads/{eff_branch}:refs/remotes/origin/{eff_branch}"], cwd=cwd)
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
                    f"Phase 2 aborted: {eff_branch} diverged ({live_main[:12]} does not "
                    f"contain target {target_sha[:12]} and is not main_before "
                    f"{main_before[:12]})"
                )
            # Acquire today_branch physical lock strictly for the Phase 2 critical section
            # and verify remote today_branch HEAD before mutating default branch.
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
            with _ref_update_lock_ctx(lock_path):
                with gh.brief_unlock(eff_branch, allow_force_push=False):
                    gh._git_remote(["push", "origin", f"{target_sha}:refs/heads/{eff_branch}"], cwd=cwd)
        else:
            raise RuntimeError(
                f"Phase 2 aborted: cannot verify target ancestry in origin/{eff_branch} "
                f"(returncode={ancestor.returncode}; stderr={ancestor.stderr.strip()})"
            )
    if "main_pushed" not in completed:
        finish("main_pushed")

    if not today_locked_in_precheck:
        gh.ensure_branch(today_branch, main_before)
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
    if "today_synced" not in completed:
        today_converged = _sync_today_branch_after_main_push(
            gh, cwd, today_branch, target_sha, lock_path=lock_path,
        )
        tx["today_branch_converged"] = today_converged
        if today_converged:
            finish("today_synced")
        else:
            write_tx_checkpoint(lock_path, tx)
            print(
                f"WARNING: {today_branch} failed to converge with {eff_branch} ({target_sha[:12]}); "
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
