"""Mutex locking, Phase 2 transaction checkpoints, branch lock reconciliation, and emergency revert."""
from __future__ import annotations

import errno, fcntl, json, os, re, stat, sys, tempfile, time
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_common import validate_git_branch_name
from release_train_integration import retarget_open_prs, should_keep_release_branch_locked, sync_release_branch_to_main
from release_train_selection import CST, format_release_notes, may_unlock_release_date

try:
    from scripts.ci._release_train_state_io import (
        StateIOError, locked_state_file, open_nofollow_lock_file,
        read_json_object_nofollow, read_text_nofollow, write_json_atomic,
    )
except ImportError:
    from _release_train_state_io import (  # type: ignore[no-redef]
        StateIOError, locked_state_file, open_nofollow_lock_file,
        read_json_object_nofollow, read_text_nofollow, write_json_atomic,
    )

try:
    from scripts.ci._release_train_locking_helpers import (
        build_skipped_train_active_result, compensate_today_branch_protection_failure,
        load_active_checkpoint_state, reconcile_daily_branches,
        reconcile_historical_release_branches, resolve_repo_trusted_logins,
        resolve_today_branch_base_ref,
    )
except ImportError:
    from _release_train_locking_helpers import (  # type: ignore[no-redef]
        build_skipped_train_active_result, compensate_today_branch_protection_failure,
        load_active_checkpoint_state, reconcile_daily_branches,
        reconcile_historical_release_branches, resolve_repo_trusted_logins,
        resolve_today_branch_base_ref,
    )

try:
    from scripts.ci.repo_profile import DEFAULT_REPO_PROFILES_DIR, FORBIDDEN_AUTO_MERGE_REPOS, RepoProfile, load_all_repo_profiles
except ImportError:
    from repo_profile import DEFAULT_REPO_PROFILES_DIR, FORBIDDEN_AUTO_MERGE_REPOS, RepoProfile, load_all_repo_profiles  # type: ignore[no-redef]

MAX_LOCK_HOLD_SECONDS = 12600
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
    with locked_state_file(cp, shared=False):
        return write_json_atomic(cp, payload, indent=2, sort_keys=False, ensure_ascii=False)


def _load_tx_checkpoint(lock_path: Path) -> Optional[Dict[str, Any]]:
    cp = _tx_checkpoint_path(lock_path)
    if not cp.parent.exists():
        return None
    if not cp.exists() and not cp.is_symlink():
        return None
    with locked_state_file(cp, shared=True):
        data = read_json_object_nofollow(cp)
    if data is None:
        return None
    if not data.get("target_sha"):
        raise StateIOError(f"Corrupt Phase 2 checkpoint at {cp}")
    return data


def _clear_tx_checkpoint(lock_path: Path) -> None:
    cp = _tx_checkpoint_path(lock_path)
    if not cp.parent.exists():
        return
    with locked_state_file(cp, shared=False):
        if cp.is_symlink():
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(cp))
        try:
            cp.unlink()
        except FileNotFoundError:
            pass


def _open_lock_file(lock_path: Path) -> int:
    """Open lock file with O_CREAT|O_RDWR|O_NOFOLLOW (0o600, regular file) without truncating."""
    return open_nofollow_lock_file(lock_path)


def _write_lock_metadata(fd: int, acquired_at: Optional[float] = None) -> None:
    payload = json.dumps({"pid": os.getpid(), "acquired_at": acquired_at if acquired_at is not None else time.time()})
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, payload.encode("utf-8"))
    os.fsync(fd)


def _read_lock_hold_age(lock_path: Path, now: Optional[float] = None) -> float:
    cur = now if now is not None else time.time()
    try:
        raw = (read_text_nofollow(lock_path) or "").strip()
        if raw:
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("acquired_at"), (int, float)):
                return max(0.0, cur - float(obj["acquired_at"]))
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise
    except Exception:
        pass
    try:
        st = os.lstat(str(lock_path))
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(lock_path))
        return max(0.0, cur - st.st_mtime)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise
        return 0.0


def _acquire_flock_with_retry(
    fd: int, *, lock_file: str, timeout_seconds: float = 30.0, poll_interval_seconds: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep, clock_fn: Callable[[], float] = time.monotonic,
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
    gh: Any, repo: str, pending_tx: Dict[str, Any], lock_path: Path, train_status: Any,
    *, load_required_checks_fn: Callable[..., Any], run_phase2_promotion_fn: Optional[Callable[..., Any]] = None,
    retarget_open_prs_fn: Callable[..., Any] = retarget_open_prs,
    write_tx_checkpoint_fn: Callable[..., Any] = _write_tx_checkpoint,
    clear_tx_checkpoint_fn: Callable[..., Any] = _clear_tx_checkpoint,
    default_branch: str = "main",
) -> Dict[str, Any]:
    """Resume an unfinished Phase 2 promotion checkpoint after cross-process crash recovery."""
    if run_phase2_promotion_fn is None:
        from release_train_phase2 import run_phase2_promotion as run_phase2_promotion_fn
    branch = validate_git_branch_name(default_branch)
    with tempfile.TemporaryDirectory(prefix="aimba-release-recover-") as rdir:
        repo_url = f"https://github.com/{repo}.git"
        ref_repo = os.environ.get("AIMBA_GIT_REFERENCE_REPO", "").strip()
        clone_args = ["clone", "--no-tags", "--single-branch", "--branch", branch]
        if ref_repo and Path(ref_repo).exists():
            clone_args.extend(["--reference-if-able", ref_repo])
        gh._git_remote([*clone_args, repo_url, rdir])
        gh._git_remote(["fetch", "origin", pending_tx["target_sha"]], cwd=rdir)
        p2_kw: Dict[str, Any] = {"default_branch": branch} if branch != "main" else {}
        rec_tag = run_phase2_promotion_fn(
            gh, rdir, pending_tx, lock_path, load_required_checks_fn(),
            write_tx_checkpoint_fn, clear_tx_checkpoint_fn, retarget_open_prs_fn, **p2_kw,
        )
        train_status.mark_finished(
            state="promoted", phase="recovered_phase2",
            target_sha=str(pending_tx["target_sha"]),
        )
        return {
            "mode": "recovered_phase2", "repo": repo, "today_branch": pending_tx["today_branch"],
            "next_branch": pending_tx.get("next_branch") or "", "release_tag": rec_tag,
            "main_before": pending_tx["main_before"], "main_after": pending_tx["target_sha"],
            "promoted": True, "today_branch_converged": bool(pending_tx.get("today_branch_converged", True)),
            "issue_close_summary": pending_tx.get("issue_close_summary") or {},
        }


def execute_phase2_promotion_with_toctou(
    gh: Any, repo: str, tmpdir: str, lock_path: Path, *, tag_base: str, today_branch: str, next_branch: str,
    main_sha: str, last_good_sha: str, accepted: Sequence[int], ejected: Sequence[Dict[str, Any]],
    skipped: Sequence[Tuple[int, str]], approval_decision: Any, active_required: Sequence[str],
    on_promotion_started: Callable[[], None], partial_batch: bool = False,
    format_release_notes_fn: Callable[..., str] = format_release_notes,
    run_phase2_promotion_fn: Optional[Callable[..., str]] = None,
    retarget_open_prs_fn: Callable[..., Any] = retarget_open_prs,
    write_tx_checkpoint_fn: Callable[..., Any] = _write_tx_checkpoint,
    clear_tx_checkpoint_fn: Callable[..., Any] = _clear_tx_checkpoint,
    phase2_meta_out: Optional[Dict[str, Any]] = None,
    default_branch: str = "main",
) -> str:
    """Verify origin/<default_branch> TOCTOU guard, persist Phase 2 tx checkpoint, and promote official branches."""
    if run_phase2_promotion_fn is None:
        from release_train_phase2 import run_phase2_promotion as run_phase2_promotion_fn
    branch = validate_git_branch_name(default_branch)
    notes = format_release_notes_fn(
        tag=tag_base, today_branch=today_branch, next_branch=next_branch,
        main_before=main_sha, main_after=last_good_sha,
        accepted=accepted, ejected=ejected, skipped=skipped,
    )
    approval_lines = ["", "## Canonical Owner Approvals (B-I -> A)", ""]
    approval_lines.extend(f"- Owner `{ap.owner}`: `{ap.verdict}` (session `{ap.session_id}`) — {ap.summary}" for ap in approval_decision.approvals)
    full_notes = notes + "\n".join(approval_lines) + "\n"
    # TOCTOU guard: verify default branch has not moved during approval
    gh._git_remote(["fetch", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"], cwd=tmpdir)
    live_main_sha = gh._run(["git", "rev-parse", f"origin/{branch}"], cwd=tmpdir).strip()
    if live_main_sha not in (main_sha, last_good_sha):
        raise RuntimeError(
            f"TOCTOU abort: {branch} moved during approval ({main_sha[:12]} -> {live_main_sha[:12]}); official branches untouched"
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
    p2_kw: Dict[str, Any] = {"default_branch": branch} if branch != "main" else {}
    release_tag = run_phase2_promotion_fn(
        gh, tmpdir, phase2_tx, lock_path, active_required, write_tx_checkpoint_fn, clear_tx_checkpoint_fn, retarget_open_prs_fn, **p2_kw,
    )
    if phase2_meta_out is not None:
        phase2_meta_out["today_branch_converged"] = bool(phase2_tx.get("today_branch_converged", True))
        phase2_meta_out["issue_close_summary"] = dict(phase2_tx.get("issue_close_summary") or {})
    return release_tag


def _maybe_create_today_branch(
    gh: Any, today_branch: str, historical_branches: Sequence[str],
    required_checks: Sequence[str], errors: List[str], warnings: List[str],
) -> bool:
    """Auto-create today's release branch from the latest prior release/* (or main when behind/empty)."""
    base_ref = resolve_today_branch_base_ref(gh, today_branch, historical_branches, warnings)
    if base_ref is None:
        return False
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
        return True
    except Exception as prot_exc:
        compensate_today_branch_protection_failure(
            gh, today_branch, target_sha, created, required_checks, prot_exc, errors
        )
        return False


def _acquire_watchdog_lock(
    lock_file: Optional[str], repo: str, open_lock_file_fn: Callable[[Path], int],
    write_lock_metadata_fn: Callable[[int], None], read_lock_hold_age_fn: Callable[..., float],
    max_lock_hold_seconds: int, load_tx_checkpoint_fn: Callable[[Path], Optional[Dict[str, Any]]],
    validate_checkpoint_fn: Callable[[Dict[str, Any], str], str],
) -> Tuple[Optional[Any], Optional[Dict[str, Any]]]:
    if not lock_file:
        return None, None
    lp = Path(lock_file)
    lf = os.fdopen(open_lock_file_fn(lp), "r+", encoding="utf-8")
    try:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return lf, build_skipped_train_active_result(
                repo, lp, read_lock_hold_age_fn, max_lock_hold_seconds, load_tx_checkpoint_fn, validate_checkpoint_fn
            )
        write_lock_metadata_fn(lf.fileno())
        return lf, None
    except BaseException:
        try:
            lf.close()
        except OSError:
            pass
        raise


def resolve_optional_repo_profile(repo: str, *, profile: Optional[RepoProfile] = None, profiles_dir: Optional[Path] = None) -> Optional[RepoProfile]:
    return profile if profile is not None else next((c for c in load_all_repo_profiles(profiles_dir or DEFAULT_REPO_PROFILES_DIR) if c.repo.lower() == repo.strip().lower()), None)

def _reconcile_main_with_profile(gh: Any, checks: Sequence[str], specs: Optional[Sequence[Tuple[str, int]]], p: Optional[RepoProfile], *, allow_during_cleanup: bool = False) -> None:
    import inspect
    try: params = inspect.signature(gh.reconcile_main_protection).parameters
    except (TypeError, ValueError): params = {}
    has_varkw = any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values())
    def_br = validate_git_branch_name(getattr(p, "default_branch", "main"))
    extra_kw: Dict[str, Any] = {"allow_during_cleanup": True} if (allow_during_cleanup and ("allow_during_cleanup" in params or has_varkw)) else {}
    if def_br != "main":
        if "branch" in params or has_varkw:
            extra_kw["branch"] = def_br
        else:
            raise RuntimeError(f"reconcile_main_protection does not support non-main default_branch {def_br!r}")
    if p is None: gh.reconcile_main_protection(checks, locked=True, **extra_kw); return
    bp = p.branch_protection
    supports_full = "required_linear_history" in params
    if supports_full or specs is not None or not bp.strict_status_checks or not bp.enforce_admins or bp.allow_force_pushes or bp.allow_deletions or bp.required_linear_history or bp.required_conversation_resolution:
        gh.reconcile_main_protection(checks, locked=bp.lock_main, strict=bp.strict_status_checks, enforce_admins=bp.enforce_admins, allow_force_pushes=bp.allow_force_pushes, allow_deletions=bp.allow_deletions, required_linear_history=bp.required_linear_history, required_conversation_resolution=bp.required_conversation_resolution, check_specs=specs, **extra_kw)
    else: gh.reconcile_main_protection(checks, locked=bp.lock_main, **extra_kw)


def _load_checks_for_profile(fn: Callable[..., Any], rp: Optional[RepoProfile], def_br: str) -> Sequence[str]:
    if rp is None:
        return fn()
    import inspect
    try: params = inspect.signature(fn).parameters
    except (TypeError, ValueError): params = {}
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if "profile" in params or has_varkw:
        return fn(profile=rp, default_branch=def_br)
    if def_br != "main" and "default_branch" not in params:
        raise RuntimeError(f"load_required_checks_fn does not support non-main default_branch {def_br!r}")
    return fn(default_branch=def_br) if ("default_branch" in params or def_br != "main") else fn()


def _ensure_branch_locks_impl(
    repo: str,
    *,
    now: Optional[datetime] = None,
    lock_file: Optional[str] = None,
    sync_active_branches: bool = True,
    profile: Optional[RepoProfile] = None,
    profiles_dir: Optional[Path] = None,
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
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS:
        raise RuntimeError(f"Refusing --ensure-locks for {repo.strip().lower()}")
    rp = resolve_optional_repo_profile(repo, profile=profile, profiles_dir=profiles_dir)
    if rp is not None and not rp.branch_protection.watchdog_enabled:
        raise RuntimeError(f"Refusing --ensure-locks: watchdog_enabled is false for {rp.repo}")

    lf = None
    try:
        lf, skipped = _acquire_watchdog_lock(
            lock_file, repo, open_lock_file_fn, write_lock_metadata_fn,
            read_lock_hold_age_fn, max_lock_hold_seconds, load_tx_checkpoint_fn, validate_checkpoint_fn,
        )
        if skipped is not None:
            return skipped

        gh = github_cli_cls(repo, dry_run=False)
        def_br = validate_git_branch_name(getattr(rp, "default_branch", "main"))
        if rp is not None and rp.required_ci.source == "inline_checks":
            check_specs: Optional[List[Tuple[str, int]]] = [(c.context, c.app_id) for c in rp.required_ci.checks]
            required_checks: Sequence[str] = [c.context for c in rp.required_ci.checks]
        else:
            check_specs = None
            required_checks = _load_checks_for_profile(load_required_checks_fn, rp, def_br)
        locked: List[str] = []
        errors: List[str] = []
        sync_results: List[Dict[str, Any]] = []
        warnings: List[str] = []
        if rp is not None and not rp.branch_protection.reconcile_daily_release_branches:
            try:
                _reconcile_main_with_profile(gh, required_checks, check_specs, rp)
                if rp.branch_protection.lock_main: locked.append(def_br)
            except Exception as exc:
                raise RuntimeError(f"Watchdog reconciliation failed: {def_br}: {exc}") from exc
            return {"mode": "ensure_locks", "repo": repo, "status": "reconciled", "active_phase": "idle", "has_phase2_checkpoint": False, "checkpoint_branch": None, "locked_branches": locked, "reconciled_main_checks": list(required_checks), "branch_sync": sync_results, "warnings": warnings}
        anchor_now = (now or datetime.now(CST)).astimezone(CST)
        today_branch, next_branch = daily_release_branches_fn(anchor_now)
        promoted_today = gh.tag_exists(daily_release_tag_fn(anchor_now))
        active_checkpoint_branch, checkpoint_invalid = load_active_checkpoint_state(
            lock_file, repo, load_tx_checkpoint_fn, validate_checkpoint_fn, errors
        )
        main_protection_ok = False
        try:
            _reconcile_main_with_profile(gh, required_checks, check_specs, rp)
            if rp is None or rp.branch_protection.lock_main: locked.append(def_br)
            main_protection_ok = True
        except Exception as exc:
            errors.append(f"{def_br}: {exc}")

        today_exists = reconcile_daily_branches(
            gh, today_branch, next_branch, required_checks,
            promoted_today=promoted_today, checkpoint_invalid=checkpoint_invalid,
            active_checkpoint_branch=active_checkpoint_branch, sync_active_branches=sync_active_branches,
            should_keep_locked_fn=should_keep_locked_fn, sync_release_branch_fn=sync_release_branch_fn,
            locked=locked, sync_results=sync_results, warnings=warnings, errors=errors,
        )
        if active_checkpoint_branch and active_checkpoint_branch not in (today_branch, next_branch):
            try:
                gh.reconcile_integration_release_protection(active_checkpoint_branch, required_checks, locked=True)
                locked.append(active_checkpoint_branch)
            except Exception as exc:
                errors.append(f"{active_checkpoint_branch}: {exc}")

        historical_branches, historical_list_clean = reconcile_historical_release_branches(
            gh, anchor_now.date(), required_checks, active_checkpoint_branch, locked, errors
        )
        if (
            main_protection_ok
            and today_exists is False
            and not checkpoint_invalid
            and active_checkpoint_branch is None
            and historical_list_clean
        ):
            _maybe_create_today_branch(gh, today_branch, historical_branches, required_checks, errors, warnings)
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


def _cleanup_revert_staging(gh: Any, staging: str, tmpdir: str) -> None:
    try:
        gh._git_remote(["push", "origin", f":refs/heads/{staging}"], cwd=tmpdir, timeout=30)
    except Exception:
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
    default_branch: str = "main",
) -> Dict[str, Any]:
    """Forward-revert a released tag without rewriting default branch history."""
    from repo_profile import FORBIDDEN_AUTO_MERGE_REPOS
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS: raise RuntimeError(f"forbidden repo: {repo}")
    branch = validate_git_branch_name(default_branch)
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
            gh._git_remote(["clone", "--branch", branch, repo_url, tmpdir])
            gh._run(["git", "config", "user.name", "aimba-release-train"], cwd=tmpdir)
            gh._run(["git", "config", "user.email", "release-train@aimba.local"], cwd=tmpdir)
            active_required = (
                load_required_checks_fn(Path(tmpdir))
                if branch == "main"
                else load_required_checks_fn(Path(tmpdir), default_branch=branch)
            )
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
                _cleanup_revert_staging(gh, staging, tmpdir)
            if not ok:
                raise RuntimeError(f"Emergency revert checks failed for {tag}: {failed}")

            with gh.brief_unlock(branch, allow_force_push=False):
                gh._git_remote(["push", "origin", f"{cand_sha}:refs/heads/{branch}"], cwd=tmpdir)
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


SINGLE_PR_CYCLE_BUDGET_ENV = "AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS"
SINGLE_PR_PER_REPO_TIMEOUT_ENV = "AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS"
DEFAULT_SINGLE_PR_ROTATION_FILE = "/var/lib/aimba-release-train/single-pr-rotation.json"


def _parse_bounded_cli_int(raw: Any, *, name: str, default: int, lo: int, hi: int) -> int:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, bool):
        raise ValueError(f"Invalid integer for {name}={raw!r}")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer for {name}={raw!r}") from exc
    if val < lo or val > hi:
        raise ValueError(f"{name}={val} out of bounds [{lo}, {hi}]")
    return val


def _rotate_profiles(profiles: Sequence[RepoProfile], last_repo: str | None) -> List[RepoProfile]:
    ordered = sorted(profiles, key=lambda p: p.repo.lower())
    if not ordered or not last_repo:
        return ordered
    target = last_repo.strip().lower()
    for idx, prof in enumerate(ordered):
        if prof.repo.lower() == target:
            return [*ordered[idx + 1 :], *ordered[: idx + 1]]
    return ordered


def _read_rotation_last_repo(state_file: Path) -> Optional[str]:
    try:
        obj = read_json_object_nofollow(state_file, max_bytes=65536)
    except (OSError, StateIOError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    val = obj.get("last_repo")
    return str(val).strip() if isinstance(val, str) and val.strip() else None


def _write_rotation_last_repo(state_file: Path, last_repo: str) -> None:
    try:
        write_json_atomic(state_file, {"last_repo": last_repo, "updated_at": int(time.time())})
    except (OSError, StateIOError) as exc:
        print(f"[release-train] WARNING: failed to persist rotation cursor {state_file}: {exc}", file=sys.stderr)


def ensure_locks_all(
    *,
    profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR,
    ensure_locks_fn: Callable[..., Dict[str, Any]],
) -> Dict[str, Any]:
    """Run watchdog branch-lock reconciliation across all watchdog_enabled repos with fault isolation."""
    results: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    failed_count = 0
    for prof in load_all_repo_profiles(profiles_dir):
        if prof.repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS:
            skipped.append({"repo": prof.repo, "reason": "forbidden_repo"})
            continue
        if not prof.branch_protection.watchdog_enabled:
            skipped.append({"repo": prof.repo, "reason": "watchdog_disabled"})
            continue
        try:
            res = ensure_locks_fn(prof.repo, lock_file=prof.state_isolation.lock_file)
            results.append({"repo": prof.repo, "status": "ok", "result": res})
        except Exception as exc:
            failed_count += 1
            results.append({"repo": prof.repo, "status": "error", "error": f"{type(exc).__name__}: {exc}"[:300]})
    return {
        "mode": "ensure_locks_all",
        "status": "ok" if failed_count == 0 else "partial_failure",
        "results": results,
        "skipped": skipped,
        "failed_count": failed_count,
    }


def _default_run_single_pr_subprocess(
    repo: str, lock_file: str, *, dry_run: bool, session_db: str | None, timeout_seconds: float,
) -> Dict[str, Any]:
    from release_train_signal_guard import run_cancellable_subprocess
    cmd = [sys.executable, str(Path(__file__).resolve().parent / "release_train.py"), "--repo", repo, "--lock-file", lock_file]
    if dry_run:
        cmd.append("--dry-run")
    if session_db:
        cmd.extend(["--session-db", session_db])
    proc = run_cancellable_subprocess(cmd, timeout=max(0.1, float(timeout_seconds)))
    if proc.returncode != 0:
        raise RuntimeError(f"rc={proc.returncode}: {(proc.stderr or proc.stdout or '').strip()[:240]}")
    try:
        parsed = json.loads(proc.stdout or "{}")
        return parsed if isinstance(parsed, dict) else {"raw": parsed}
    except json.JSONDecodeError:
        return {"raw": (proc.stdout or "")[:240]}


def _partition_single_pr_profiles(profiles: Sequence[RepoProfile]) -> Tuple[List[RepoProfile], List[Dict[str, str]]]:
    eligible: List[RepoProfile] = []
    skipped: List[Dict[str, str]] = []
    for prof in profiles:
        if prof.repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS:
            skipped.append({"repo": prof.repo, "reason": "forbidden_repo"})
        elif prof.merge_strategy.mode != "single_pr_squash":
            skipped.append({"repo": prof.repo, "reason": f"mode:{prof.merge_strategy.mode}"})
        elif not prof.enabled:
            skipped.append({"repo": prof.repo, "reason": "disabled"})
        elif getattr(prof, "v2_ext", None) is not None and prof.v2_ext.pre_review_only:
            skipped.append({"repo": prof.repo, "reason": "pre_review_only"})
        else:
            eligible.append(prof)
    return eligible, skipped


def run_all_single_pr(
    *,
    profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR,
    rotation_state_file: str | Path = DEFAULT_SINGLE_PR_ROTATION_FILE,
    dry_run: bool = False,
    session_db: str | None = None,
    cycle_budget_seconds: int | None = None,
    per_repo_timeout_seconds: int | None = None,
    run_repo_fn: Callable[..., Dict[str, Any]] | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Run single_pr_squash repos in fair Round-Robin order with strict per-repo timeout and fault isolation."""
    eff_env = os.environ if env is None else env
    budget = _parse_bounded_cli_int(
        cycle_budget_seconds if cycle_budget_seconds is not None else eff_env.get(SINGLE_PR_CYCLE_BUDGET_ENV),
        name=SINGLE_PR_CYCLE_BUDGET_ENV, default=1800, lo=300, hi=3600,
    )
    per_repo_to = _parse_bounded_cli_int(
        per_repo_timeout_seconds if per_repo_timeout_seconds is not None else eff_env.get(SINGLE_PR_PER_REPO_TIMEOUT_ENV),
        name=SINGLE_PR_PER_REPO_TIMEOUT_ENV, default=480, lo=60, hi=1200,
    )
    eligible, skipped = _partition_single_pr_profiles(load_all_repo_profiles(profiles_dir))
    rot_path = Path(rotation_state_file)
    ordered = _rotate_profiles(eligible, _read_rotation_last_repo(rot_path))
    deadline = float(clock_fn()) + float(budget)
    runner = run_repo_fn or _default_run_single_pr_subprocess
    results: List[Dict[str, Any]] = []
    deferred: List[str] = []
    failed_count = 0
    for idx, prof in enumerate(ordered):
        rem = deadline - float(clock_fn())
        if rem <= 0.0:
            deferred.extend(p.repo for p in ordered[idx:])
            break
        _write_rotation_last_repo(rot_path, prof.repo)
        repo_to = min(float(per_repo_to), rem)
        try:
            res = runner(prof.repo, prof.state_isolation.lock_file, dry_run=dry_run, session_db=session_db, timeout_seconds=repo_to)
            results.append({"repo": prof.repo, "status": "ok", "result": res})
        except Exception as exc:
            failed_count += 1
            results.append({"repo": prof.repo, "status": "error", "error": f"{type(exc).__name__}: {exc}"[:300]})
    return {
        "mode": "run_all_single_pr",
        "status": "ok" if failed_count == 0 else "partial_failure",
        "cycle_budget_seconds": budget,
        "per_repo_timeout_seconds": per_repo_to,
        "results": results,
        "skipped": skipped,
        "deferred": deferred,
        "failed_count": failed_count,
    }


def _handle_ensure_locks_cli(args: Any, argv: Optional[Sequence[str]], ensure_locks_fn: Callable[..., Dict[str, Any]], resolve_fn: Callable[[str], Any]) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    prof = None if any(a == "--lock-file" or a.startswith("--lock-file=") for a in raw_argv) else resolve_fn(args.repo)
    lf = prof.state_isolation.lock_file if prof else args.lock_file
    print(json.dumps(ensure_locks_fn(args.repo, lock_file=lf), ensure_ascii=False, indent=2))
    return 0


def maybe_run_multi_repo_cli(argv: Optional[Sequence[str]], *, ensure_locks_fn: Callable[..., Dict[str, Any]]) -> Optional[int]:
    """Intercept --ensure-locks-all / --run-all-single-pr without disturbing single-repo CLI parsing."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--ensure-locks-all" not in raw and "--run-all-single-pr" not in raw:
        return None
    import argparse
    parser = argparse.ArgumentParser(description="Multi-repo AIMBA release train CLI")
    parser.add_argument("--ensure-locks-all", action="store_true")
    parser.add_argument("--run-all-single-pr", action="store_true")
    parser.add_argument("--profiles-dir", default=str(DEFAULT_REPO_PROFILES_DIR))
    parser.add_argument("--rotation-state-file", default=DEFAULT_SINGLE_PR_ROTATION_FILE)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--session-db", default=None)
    parser.add_argument("--cycle-budget-seconds", type=int, default=None)
    parser.add_argument("--per-repo-timeout-seconds", type=int, default=None)
    args = parser.parse_args(raw)
    if args.ensure_locks_all and args.run_all_single_pr:
        print(json.dumps({"error": "mutually exclusive: --ensure-locks-all and --run-all-single-pr"}), file=sys.stderr)
        return 2
    from release_train_signal_guard import ShutdownSignalGuard
    with ShutdownSignalGuard():
        out = (
            ensure_locks_all(profiles_dir=args.profiles_dir, ensure_locks_fn=ensure_locks_fn)
            if args.ensure_locks_all
            else run_all_single_pr(
                profiles_dir=args.profiles_dir, rotation_state_file=args.rotation_state_file,
                dry_run=args.dry_run, session_db=args.session_db,
                cycle_budget_seconds=args.cycle_budget_seconds, per_repo_timeout_seconds=args.per_repo_timeout_seconds,
            )
        )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out["failed_count"] == 0 else 1
