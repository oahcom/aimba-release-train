"""Mutex locking, Phase 2 transaction checkpoints, branch lock reconciliation, and emergency revert."""
from __future__ import annotations

import fcntl
import json
import os
import re
import sys
import tempfile
import time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_integration import (
    retarget_open_prs,
    should_keep_release_branch_locked,
    sync_release_branch_to_main,
)
from release_train_phase2 import _detect_open_prs_with_status, run_phase2_promotion
from release_train_selection import CST, format_release_notes, may_unlock_release_date

MAX_LOCK_HOLD_SECONDS = 5400
DEFAULT_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"


def _may_unlock_unpromoted_release(target_date: date, now: Optional[datetime] = None) -> bool:
    return may_unlock_release_date(target_date, now=now)


def _validate_checkpoint_for_watchdog(checkpoint: Dict[str, Any], repo: str) -> str:
    sha_re = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
    branch_re = r"release/\d{4}-\d{2}-\d{2}"
    if checkpoint.get("repo") != repo:
        raise RuntimeError("Invalid Phase 2 checkpoint repo; refusing watchdog reconciliation")
    for key in ("target_sha", "main_before"):
        val = checkpoint.get(key)
        if not isinstance(val, str) or not re.fullmatch(sha_re, val):
            raise RuntimeError(f"Invalid Phase 2 checkpoint {key}; refusing watchdog reconciliation")
    tag_base = checkpoint.get("tag_base")
    if not isinstance(tag_base, str) or not re.fullmatch(r"v\d{4}\.\d{2}\.\d{2}", tag_base):
        raise RuntimeError("Invalid Phase 2 checkpoint tag_base; refusing watchdog reconciliation")
    try:
        tag_day = date.fromisoformat(tag_base[1:].replace(".", "-"))
    except ValueError as exc:
        raise RuntimeError("Invalid Phase 2 checkpoint tag_base date; refusing watchdog reconciliation") from exc
    today_val = checkpoint.get("today_branch")
    if not isinstance(today_val, str) or not re.fullmatch(branch_re, today_val):
        raise RuntimeError("Invalid Phase 2 checkpoint today_branch; refusing watchdog reconciliation")
    try:
        today_day = date.fromisoformat(today_val.removeprefix("release/"))
    except ValueError as exc:
        raise RuntimeError("Invalid Phase 2 checkpoint today_branch date; refusing watchdog reconciliation") from exc
    next_val = checkpoint.get("next_branch")
    if next_val not in (None, "") and next_val != today_val:
        if not isinstance(next_val, str) or not re.fullmatch(branch_re, next_val):
            raise RuntimeError("Invalid Phase 2 checkpoint next_branch; refusing watchdog reconciliation")
        try:
            next_day = date.fromisoformat(next_val.removeprefix("release/"))
        except ValueError as exc:
            raise RuntimeError("Invalid Phase 2 checkpoint next_branch date; refusing watchdog reconciliation") from exc
        if next_day != today_day + timedelta(days=1):
            raise RuntimeError("Invalid Phase 2 checkpoint branch relationship; refusing watchdog reconciliation")
    if tag_day != today_day:
        raise RuntimeError("Invalid Phase 2 checkpoint tag_base relationship; refusing watchdog reconciliation")
    return str(today_val)


def _tx_checkpoint_path(lock_path: Path) -> Path:
    return lock_path.with_suffix(lock_path.suffix + ".tx.json")


def _write_tx_checkpoint(lock_path: Path, payload: Dict[str, Any]) -> Path:
    cp = _tx_checkpoint_path(lock_path)
    cp.parent.mkdir(parents=True, exist_ok=True)
    tmp = cp.with_suffix(".tmp")
    data = json.dumps(payload, ensure_ascii=False, indent=2)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, cp)
    dir_fd = os.open(str(cp.parent), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return cp


def _load_tx_checkpoint(lock_path: Path) -> Optional[Dict[str, Any]]:
    cp = _tx_checkpoint_path(lock_path)
    if not cp.is_file():
        return None
    data = json.loads(cp.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not data.get("target_sha"):
        raise RuntimeError(f"Corrupt Phase 2 checkpoint at {cp}")
    return data


def _clear_tx_checkpoint(lock_path: Path) -> None:
    try:
        _tx_checkpoint_path(lock_path).unlink(missing_ok=True)
    except OSError:
        pass


def _open_lock_file(lock_path: Path) -> int:
    """Open lock file with O_CREAT|O_RDWR so contention never truncates or resets mtime."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    return os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)


def _write_lock_metadata(fd: int, acquired_at: Optional[float] = None) -> None:
    payload = json.dumps({"pid": os.getpid(), "acquired_at": acquired_at if acquired_at is not None else time.time()})
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, payload.encode("utf-8"))
    os.fsync(fd)


def _read_lock_hold_age(lock_path: Path, now: Optional[float] = None) -> float:
    cur = now if now is not None else time.time()
    try:
        raw = lock_path.read_text(encoding="utf-8").strip()
        if raw:
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("acquired_at"), (int, float)):
                return max(0.0, cur - float(obj["acquired_at"]))
    except Exception:
        pass
    try:
        return max(0.0, cur - lock_path.stat().st_mtime)
    except OSError:
        return 0.0


def _acquire_flock_with_retry(
    fd: int,
    *,
    lock_file: str,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> None:
    """Acquire exclusive flock with bounded retry to absorb brief watchdog overlap."""
    deadline = clock_fn() + max(0.0, timeout_seconds)
    first_attempt = True
    while True:
        if not first_attempt and clock_fn() >= deadline:
            raise RuntimeError(
                f"Another release train is already running ({lock_file}) after {timeout_seconds:.0f}s wait"
            )
        first_attempt = False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            if clock_fn() >= deadline:
                raise RuntimeError(
                    f"Another release train is already running ({lock_file}) after {timeout_seconds:.0f}s wait"
                ) from exc
            remaining = max(0.0, deadline - clock_fn())
            sleep_fn(min(poll_interval_seconds, remaining))


def recover_phase2_checkpoint(
    gh: Any,
    repo: str,
    pending_tx: Dict[str, Any],
    lock_path: Path,
    train_status: Any,
    *,
    load_required_checks_fn: Callable[..., Any],
    run_phase2_promotion_fn: Callable[..., Any] = run_phase2_promotion,
    retarget_open_prs_fn: Callable[..., Any] = retarget_open_prs,
    write_tx_checkpoint_fn: Callable[..., Any] = _write_tx_checkpoint,
    clear_tx_checkpoint_fn: Callable[..., Any] = _clear_tx_checkpoint,
) -> Dict[str, Any]:
    """Resume an unfinished Phase 2 promotion checkpoint after cross-process crash recovery."""
    with tempfile.TemporaryDirectory(prefix="aimba-release-recover-") as rdir:
        repo_url = f"https://github.com/{repo}.git"
        ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
        clone_args = ["clone", "--no-tags", "--single-branch", "--branch", "main"]
        if ref_repo and Path(ref_repo).exists():
            clone_args.extend(["--reference-if-able", ref_repo])
        gh._git_remote([*clone_args, repo_url, rdir])
        gh._git_remote(["fetch", "origin", pending_tx["target_sha"]], cwd=rdir)
        rec_tag = run_phase2_promotion_fn(
            gh, rdir, pending_tx, lock_path, load_required_checks_fn(),
            write_tx_checkpoint_fn, clear_tx_checkpoint_fn, retarget_open_prs_fn,
        )
        train_status.mark_finished(
            state="promoted", phase="recovered_phase2",
            target_sha=str(pending_tx["target_sha"]),
        )
        return {
            "mode": "recovered_phase2", "repo": repo,
            "today_branch": pending_tx["today_branch"],
            "next_branch": pending_tx.get("next_branch") or "",
            "release_tag": rec_tag,
            "main_before": pending_tx["main_before"],
            "main_after": pending_tx["target_sha"], "promoted": True,
        }


def execute_phase2_promotion_with_toctou(
    gh: Any,
    repo: str,
    tmpdir: str,
    lock_path: Path,
    *,
    tag_base: str,
    today_branch: str,
    next_branch: str,
    main_sha: str,
    last_good_sha: str,
    accepted: Sequence[int],
    ejected: Sequence[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]],
    approval_decision: Any,
    active_required: Sequence[str],
    on_promotion_started: Callable[[], None],
    partial_batch: bool = False,
    format_release_notes_fn: Callable[..., str] = format_release_notes,
    run_phase2_promotion_fn: Callable[..., str] = run_phase2_promotion,
    retarget_open_prs_fn: Callable[..., Any] = retarget_open_prs,
    write_tx_checkpoint_fn: Callable[..., Any] = _write_tx_checkpoint,
    clear_tx_checkpoint_fn: Callable[..., Any] = _clear_tx_checkpoint,
) -> str:
    """Verify origin/main TOCTOU guard, persist Phase 2 tx checkpoint, and promote official branches."""
    notes = format_release_notes_fn(
        tag=tag_base, today_branch=today_branch, next_branch=next_branch,
        main_before=main_sha, main_after=last_good_sha,
        accepted=accepted, ejected=ejected, skipped=skipped,
    )
    approval_lines = ["", "## Canonical Owner Approvals (B-I -> A)", ""]
    for ap in approval_decision.approvals:
        approval_lines.append(
            f"- Owner `{ap.owner}`: `{ap.verdict}` (session `{ap.session_id}`) — {ap.summary}"
        )
    full_notes = notes + "\n".join(approval_lines) + "\n"
    # TOCTOU guard: verify origin/main has not moved during approval
    gh._git_remote(["fetch", "origin", "main"], cwd=tmpdir)
    live_main_sha = gh._run(["git", "rev-parse", "origin/main"], cwd=tmpdir).strip()
    if live_main_sha not in (main_sha, last_good_sha):
        raise RuntimeError(
            f"TOCTOU abort: main moved during approval ({main_sha[:12]} -> {live_main_sha[:12]}); official branches untouched"
        )
    phase2_tx = {
        "repo": repo, "today_branch": today_branch, "next_branch": next_branch,
        "tag_base": tag_base, "main_before": main_sha,
        "target_sha": last_good_sha, "accepted": list(accepted),
        "partial_batch": bool(partial_batch),
        "release_notes": full_notes, "completed_stages": [],
    }
    write_tx_checkpoint_fn(lock_path, phase2_tx)
    on_promotion_started()
    return run_phase2_promotion_fn(
        gh, tmpdir, phase2_tx, lock_path, active_required,
        write_tx_checkpoint_fn, clear_tx_checkpoint_fn, retarget_open_prs_fn,
    )


def _maybe_create_today_branch(
    gh: Any,
    today_branch: str,
    historical_branches: Sequence[str],
    required_checks: Sequence[str],
    errors: List[str],
    warnings: List[str],
) -> bool:
    """Auto-create today's release branch from the latest prior release/* (or main when behind/empty)."""
    today_date = date.fromisoformat(today_branch.removeprefix("release/"))
    prior = sorted(
        (date.fromisoformat(b.removeprefix("release/")), b)
        for b in historical_branches
        if re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", b) and date.fromisoformat(b.removeprefix("release/")) < today_date
    )
    base_ref = "main"
    if prior:
        prev_branch = prior[-1][1]
        try:
            cmp_res = gh.compare_branches("main", prev_branch)
        except Exception as exc:
            warnings.append(f"defer creating {today_branch}: failed to compare {prev_branch} against main ({exc})")
            return False
        ahead = cmp_res.get("ahead_by") if isinstance(cmp_res, dict) else None
        behind = cmp_res.get("behind_by") if isinstance(cmp_res, dict) else None
        if type(ahead) is not int or ahead < 0 or type(behind) is not int or behind < 0:
            warnings.append(f"defer creating {today_branch}: invalid compare counts for {prev_branch}")
            return False
        base_ref = "main" if (ahead == 0 and behind > 0) else prev_branch
    try:
        base_sha = gh.get_branch_sha(base_ref)
    except Exception as exc:
        warnings.append(f"defer creating {today_branch}: failed to resolve {base_ref} SHA ({exc})")
        return False
    if not isinstance(base_sha, str) or not base_sha.strip():
        warnings.append(f"defer creating {today_branch}: empty SHA for {base_ref}")
        return False
    target_sha = base_sha.strip()
    try:
        created = gh.ensure_branch(today_branch, target_sha)
    except Exception as exc:
        errors.append(f"{today_branch}: {exc}")
        return False
    try:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=False)
    except Exception as prot_exc:
        # Fail-Closed compensation: prefer locking the new branch; if locking cannot be
        # confirmed, safely delete-rollback ONLY when this call newly created the branch.
        try:
            gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
            errors.append(
                f"{today_branch}: protection setup failed ({prot_exc}); "
                "fail-closed compensation locked branch"
            )
            return False
        except Exception as lock_exc:
            if created is not True:
                errors.append(
                    f"{today_branch}: protection setup failed ({prot_exc}); "
                    f"fail-closed lock compensation failed ({lock_exc}); "
                    "skipped rollback deletion because branch was not confirmed newly created"
                )
                return False
            try:
                gh.delete_branch(today_branch, expected_sha=target_sha)
                errors.append(
                    f"{today_branch}: protection setup failed ({prot_exc}); "
                    f"fail-closed lock compensation failed ({lock_exc}); "
                    "rolled back newly created branch"
                )
                return False
            except Exception as del_exc:
                errors.append(
                    f"{today_branch}: protection setup failed ({prot_exc}); "
                    f"fail-closed lock compensation failed ({lock_exc}); "
                    f"rollback deletion failed ({del_exc}); branch state uncertain (fail-closed)"
                )
                return False
    retarget_items, detection_complete = _detect_open_prs_with_status(
        gh, historical_branches, today_branch
    )
    for item in retarget_items:
        warnings.append(
            f"retarget open PR #{item['number']} from {item['old_base']} to {item['target_base']}"
        )
    if not detection_complete:
        errors.append(
            f"{today_branch}: open PR retarget detection incomplete for historical branches"
        )
        return False
    return True


def _ensure_branch_locks_impl(
    repo: str,
    *,
    now: Optional[datetime] = None,
    lock_file: Optional[str] = None,
    sync_active_branches: bool = True,
    github_cli_cls: Any,
    load_required_checks_fn: Callable[..., Any],
    daily_release_branches_fn: Callable[..., Any],
    daily_release_tag_fn: Callable[..., Any],
    should_keep_locked_fn: Callable[..., bool] = should_keep_release_branch_locked,
    sync_release_branch_fn: Callable[..., Dict[str, Any]] = sync_release_branch_to_main,
    open_lock_file_fn: Callable[[Path], int] = _open_lock_file,
    write_lock_metadata_fn: Callable[[int], None] = _write_lock_metadata,
    read_lock_hold_age_fn: Callable[..., float] = _read_lock_hold_age,
    max_lock_hold_seconds: int = MAX_LOCK_HOLD_SECONDS,
    load_tx_checkpoint_fn: Callable[[Path], Optional[Dict[str, Any]]] = _load_tx_checkpoint,
    validate_checkpoint_fn: Callable[[Dict[str, Any], str], str] = _validate_checkpoint_for_watchdog,
) -> Dict[str, Any]:
    """Declarative reconciler with shared flock mutex and Fail-Loud error reporting."""
    lf = None
    try:
        if lock_file:
            lp = Path(lock_file)
            lock_fd = open_lock_file_fn(lp)
            lf = os.fdopen(lock_fd, "r+", encoding="utf-8")
            try:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                hold_age = read_lock_hold_age_fn(lp)
                if hold_age > max_lock_hold_seconds:
                    raise RuntimeError(
                        f"Watchdog alert: release train lock {lp} held for {int(hold_age)}s (> {max_lock_hold_seconds}s)"
                    )
                active_phase = "phase1_review"
                has_phase2_cp = False
                cp_branch: Optional[str] = None
                cp_error: Optional[str] = None
                try:
                    cp_obj = load_tx_checkpoint_fn(lp)
                    if cp_obj is not None:
                        has_phase2_cp = True
                        cp_branch = validate_checkpoint_fn(cp_obj, repo)
                        active_phase = "phase2_promotion"
                except Exception as exc:
                    has_phase2_cp = True
                    active_phase = "phase2_checkpoint_invalid"
                    cp_error = str(exc)
                return {
                    "mode": "ensure_locks",
                    "repo": repo,
                    "status": "skipped_train_active",
                    "active_phase": active_phase,
                    "has_phase2_checkpoint": has_phase2_cp,
                    "checkpoint_branch": cp_branch,
                    **({"checkpoint_error": cp_error} if cp_error else {}),
                    "lock_hold_seconds": int(hold_age),
                    "locked_branches": [],
                }
            write_lock_metadata_fn(lf.fileno())

        gh = github_cli_cls(repo, dry_run=False)
        required_checks = load_required_checks_fn()
        anchor_now = (now or datetime.now(CST)).astimezone(CST)
        real_today_date = anchor_now.date()
        today_branch, next_branch = daily_release_branches_fn(anchor_now)
        promoted_today = gh.tag_exists(daily_release_tag_fn(anchor_now))
        locked: List[str] = []
        errors: List[str] = []
        sync_results: List[Dict[str, Any]] = []
        warnings: List[str] = []
        active_checkpoint_branch: Optional[str] = None
        checkpoint_invalid = False
        if lock_file:
            try:
                checkpoint = load_tx_checkpoint_fn(Path(lock_file))
                if checkpoint is not None:
                    active_checkpoint_branch = validate_checkpoint_fn(checkpoint, repo)
            except Exception as exc:
                errors.append(f"checkpoint: {exc}")
                active_checkpoint_branch = None
                checkpoint_invalid = True
        main_protection_ok = False
        try:
            gh.reconcile_main_protection(required_checks, locked=True)
            locked.append("main")
            main_protection_ok = True
        except Exception as exc:
            errors.append(f"main: {exc}")
        today_exists: Optional[bool] = None
        for br in (today_branch, next_branch):
            try:
                exists = gh.branch_exists(br)
                if br == today_branch:
                    today_exists = bool(exists)
                if not exists:
                    continue  # branch not created yet
                branch_locked = (
                    checkpoint_invalid
                    or br == active_checkpoint_branch
                    or should_keep_locked_fn(
                        br, today_branch=today_branch, next_branch=next_branch,
                        promoted_today=promoted_today,
                    )
                )
                gh.reconcile_integration_release_protection(br, required_checks, locked=branch_locked)
                if branch_locked:
                    locked.append(br)
                elif sync_active_branches and callable(
                    getattr(type(gh), "compare_branches", None)
                ):
                    sync_result = sync_release_branch_fn(
                        gh, br, locked=branch_locked
                    )
                    sync_results.append(sync_result)
                    warning = sync_result.get("warning")
                    if warning:
                        warnings.append(str(warning))
                        print(str(warning), file=sys.stderr)
            except Exception as exc:
                errors.append(f"{br}: {exc}")
        if active_checkpoint_branch and active_checkpoint_branch not in (
            today_branch,
            next_branch,
        ):
            try:
                gh.reconcile_integration_release_protection(
                    active_checkpoint_branch, required_checks, locked=True
                )
                locked.append(active_checkpoint_branch)
            except Exception as exc:
                errors.append(f"{active_checkpoint_branch}: {exc}")
        historical_branches: List[str] = []
        historical_list_clean = False
        try:
            release_branches = gh.list_release_branches()
        except Exception as exc:
            errors.append(f"historical release locks: {exc}")
            release_branches = None
        if release_branches is not None:
            historical_list_clean = True
            for branch in release_branches:
                try:
                    match = re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", branch)
                    if not match:
                        historical_list_clean = False
                        raise RuntimeError(f"Malformed remote release branch name: {branch!r}")
                    branch_date = date.fromisoformat(branch.removeprefix("release/"))
                    if branch_date < real_today_date:
                        historical_branches.append(branch)
                        if branch != active_checkpoint_branch:
                            gh.reconcile_integration_release_protection(branch, required_checks, locked=True)
                            locked.append(branch)
                except Exception as exc:
                    historical_list_clean = False
                    errors.append(f"historical release locks: {exc}")
        if (
            main_protection_ok
            and today_exists is False
            and not checkpoint_invalid
            and active_checkpoint_branch is None
            and historical_list_clean
        ):
            _maybe_create_today_branch(
                gh, today_branch, historical_branches, required_checks, errors, warnings
            )
        if errors:
            raise RuntimeError("Watchdog reconciliation failed: " + "; ".join(errors))
        return {
            "mode": "ensure_locks",
            "repo": repo,
            "status": "reconciled",
            "active_phase": "phase2_recovery_pending" if active_checkpoint_branch else "idle",
            "has_phase2_checkpoint": bool(active_checkpoint_branch),
            "checkpoint_branch": active_checkpoint_branch,
            "locked_branches": locked,
            "reconciled_main_checks": list(required_checks),
            "branch_sync": sync_results,
            "warnings": warnings,
        }
    finally:
        if lf is not None:
            try:
                lf.close()
            except OSError:
                pass


def _emergency_revert_tag_impl(
    repo: str,
    tag: str,
    *,
    lock_file: str = DEFAULT_LOCK_FILE,
    timeout_seconds: int = 2700,
    github_cli_cls: Any,
    load_required_checks_fn: Callable[..., Any],
    wait_for_required_checks_fn: Callable[..., Any],
) -> Dict[str, Any]:
    """Forward-revert a released tag without rewriting main history."""
    lock_path = Path(lock_file)
    lock_fd = _open_lock_file(lock_path)
    with os.fdopen(lock_fd, "r+", encoding="utf-8") as lf:
        _acquire_flock_with_retry(lf.fileno(), lock_file=lock_file, timeout_seconds=30.0)
        _write_lock_metadata(lf.fileno())
        gh = github_cli_cls(repo, dry_run=False)
        staging = f"release-staging/revert-{tag}"
        revert_tag = f"{tag}-revert.1"
        with tempfile.TemporaryDirectory(prefix="aimba-revert-") as tmpdir:
            repo_url = f"https://github.com/{repo}.git"
            gh._git_remote(["clone", "--branch", "main", repo_url, tmpdir])
            gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
            gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
            active_required = load_required_checks_fn(Path(tmpdir))
            gh._git_remote(["fetch", "origin", "tag", tag], cwd=tmpdir)
            main_before = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            target_sha = gh._run(["git", "rev-parse", f"{tag}^{{commit}}"], cwd=tmpdir).strip()
            parent_sha = gh._run(["git", "rev-parse", f"{target_sha}^1"], cwd=tmpdir).strip()

            gh._run(["git", "checkout", "-B", staging, main_before], cwd=tmpdir)
            gh._run(["git", "revert", "--no-edit", "-m", "1", f"{parent_sha}..{target_sha}"], cwd=tmpdir)
            cand_sha = gh._run(["git", "rev-parse", "HEAD"], cwd=tmpdir).strip()
            gh._git_remote(["push", "--force", "origin", f"{staging}:refs/heads/{staging}"], cwd=tmpdir)

            try:
                ok, failed = wait_for_required_checks_fn(
                    gh.get_check_runs, cand_sha, required=active_required, timeout_seconds=timeout_seconds
                )
            finally:
                try:
                    gh._git_remote(["push", "origin", f":refs/heads/{staging}"], cwd=tmpdir, timeout=30)
                except Exception:
                    pass
            if not ok:
                raise RuntimeError(f"Emergency revert checks failed for {tag}: {failed}")

            with gh.brief_unlock("main", allow_force_push=False):
                gh._git_remote(["push", "origin", f"{cand_sha}:refs/heads/main"], cwd=tmpdir)
            notes = f"## Emergency Forward Revert `{revert_tag}`\n\n- Reverted release tag: `{tag}` (`{target_sha[:12]}`)\n- Main: `{main_before[:12]}` -> `{cand_sha[:12]}`\n"
            created_tag = gh.create_github_release(revert_tag, cand_sha, notes)

        return {
            "mode": "emergency_revert",
            "repo": repo,
            "reverted_tag": tag,
            "revert_tag": created_tag,
            "main_before": main_before,
            "main_after": cand_sha,
        }
