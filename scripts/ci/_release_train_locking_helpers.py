"""Private helpers for release_train_locking branch-lock reconciliation and emergency revert."""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple


def resolve_today_branch_base_ref(
    gh: Any,
    today_branch: str,
    historical_branches: Sequence[str],
    warnings: List[str],
) -> Optional[str]:
    today_date = date.fromisoformat(today_branch.removeprefix("release/"))
    prior = sorted(
        (date.fromisoformat(b.removeprefix("release/")), b)
        for b in historical_branches
        if re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", b) and date.fromisoformat(b.removeprefix("release/")) < today_date
    )
    if not prior:
        return "main"
    prev_branch = prior[-1][1]
    try:
        cmp_res = gh.compare_branches("main", prev_branch)
    except Exception as exc:
        warnings.append(f"defer creating {today_branch}: failed to compare {prev_branch} against main ({exc})")
        return None
    ahead = cmp_res.get("ahead_by") if isinstance(cmp_res, dict) else None
    behind = cmp_res.get("behind_by") if isinstance(cmp_res, dict) else None
    if type(ahead) is not int or ahead < 0 or type(behind) is not int or behind < 0:
        warnings.append(f"defer creating {today_branch}: invalid compare counts for {prev_branch}")
        return None
    return "main" if (ahead == 0 and behind > 0) else prev_branch


def compensate_today_branch_protection_failure(
    gh: Any,
    today_branch: str,
    target_sha: str,
    created: Any,
    required_checks: Sequence[str],
    prot_exc: Exception,
    errors: List[str],
) -> None:
    try:
        gh.reconcile_integration_release_protection(today_branch, required_checks, locked=True)
        errors.append(
            f"{today_branch}: protection setup failed ({prot_exc}); "
            "fail-closed compensation locked branch"
        )
        return
    except Exception as lock_exc:
        if created is not True:
            errors.append(
                f"{today_branch}: protection setup failed ({prot_exc}); "
                f"fail-closed lock compensation failed ({lock_exc}); "
                "skipped rollback deletion because branch was not confirmed newly created"
            )
            return
        try:
            gh.delete_branch(today_branch, expected_sha=target_sha)
            errors.append(
                f"{today_branch}: protection setup failed ({prot_exc}); "
                f"fail-closed lock compensation failed ({lock_exc}); "
                "rolled back newly created branch"
            )
        except Exception as del_exc:
            errors.append(
                f"{today_branch}: protection setup failed ({prot_exc}); "
                f"fail-closed lock compensation failed ({lock_exc}); "
                f"rollback deletion failed ({del_exc}); branch state uncertain (fail-closed)"
            )


def build_skipped_train_active_result(
    repo: str,
    lp: Path,
    read_lock_hold_age_fn: Callable[..., float],
    max_lock_hold_seconds: int,
    load_tx_checkpoint_fn: Callable[[Path], Optional[Dict[str, Any]]],
    validate_checkpoint_fn: Callable[[Dict[str, Any], str], str],
) -> Dict[str, Any]:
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


def load_active_checkpoint_state(
    lock_file: Optional[str],
    repo: str,
    load_tx_checkpoint_fn: Callable[[Path], Optional[Dict[str, Any]]],
    validate_checkpoint_fn: Callable[[Dict[str, Any], str], str],
    errors: List[str],
) -> Tuple[Optional[str], bool]:
    if not lock_file:
        return None, False
    try:
        checkpoint = load_tx_checkpoint_fn(Path(lock_file))
        if checkpoint is not None:
            return validate_checkpoint_fn(checkpoint, repo), False
        return None, False
    except Exception as exc:
        errors.append(f"checkpoint: {exc}")
        return None, True


def _reconcile_single_daily_branch(
    gh: Any,
    br: str,
    today_branch: str,
    next_branch: str,
    required_checks: Sequence[str],
    *,
    promoted_today: bool,
    checkpoint_invalid: bool,
    active_checkpoint_branch: Optional[str],
    sync_active_branches: bool,
    should_keep_locked_fn: Callable[..., bool],
    sync_release_branch_fn: Callable[..., Dict[str, Any]],
    locked: List[str],
    sync_results: List[Dict[str, Any]],
    warnings: List[str],
) -> bool:
    exists = bool(gh.branch_exists(br))
    if not exists:
        return False
    branch_locked = (
        checkpoint_invalid
        or br == active_checkpoint_branch
        or should_keep_locked_fn(
            br, today_branch=today_branch, next_branch=next_branch, promoted_today=promoted_today,
        )
    )
    gh.reconcile_integration_release_protection(br, required_checks, locked=branch_locked)
    if branch_locked:
        locked.append(br)
        return True
    if sync_active_branches and callable(getattr(type(gh), "compare_branches", None)):
        sync_result = sync_release_branch_fn(gh, br, locked=branch_locked)
        sync_results.append(sync_result)
        warning = sync_result.get("warning")
        if warning:
            warnings.append(str(warning))
            print(str(warning), file=sys.stderr)
    return True


def reconcile_daily_branches(
    gh: Any,
    today_branch: str,
    next_branch: str,
    required_checks: Sequence[str],
    *,
    promoted_today: bool,
    checkpoint_invalid: bool,
    active_checkpoint_branch: Optional[str],
    sync_active_branches: bool,
    should_keep_locked_fn: Callable[..., bool],
    sync_release_branch_fn: Callable[..., Dict[str, Any]],
    locked: List[str],
    sync_results: List[Dict[str, Any]],
    warnings: List[str],
    errors: List[str],
) -> Optional[bool]:
    today_exists: Optional[bool] = None
    for br in (today_branch, next_branch):
        try:
            exists = _reconcile_single_daily_branch(
                gh, br, today_branch, next_branch, required_checks,
                promoted_today=promoted_today, checkpoint_invalid=checkpoint_invalid,
                active_checkpoint_branch=active_checkpoint_branch, sync_active_branches=sync_active_branches,
                should_keep_locked_fn=should_keep_locked_fn, sync_release_branch_fn=sync_release_branch_fn,
                locked=locked, sync_results=sync_results, warnings=warnings,
            )
            if br == today_branch:
                today_exists = exists
        except Exception as exc:
            errors.append(f"{br}: {exc}")
    return today_exists


def reconcile_historical_release_branches(
    gh: Any,
    real_today_date: date,
    required_checks: Sequence[str],
    active_checkpoint_branch: Optional[str],
    locked: List[str],
    errors: List[str],
) -> Tuple[List[str], bool]:
    historical_branches: List[str] = []
    try:
        release_branches = gh.list_release_branches()
    except Exception as exc:
        errors.append(f"historical release locks: {exc}")
        return historical_branches, False
    historical_list_clean = True
    for branch in release_branches:
        try:
            if not re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", branch):
                raise RuntimeError(f"Malformed remote release branch name: {branch!r}")
            branch_date = date.fromisoformat(branch.removeprefix("release/"))
            if branch_date >= real_today_date:
                continue
            historical_branches.append(branch)
            if branch != active_checkpoint_branch:
                gh.reconcile_integration_release_protection(branch, required_checks, locked=True)
                locked.append(branch)
        except Exception as exc:
            historical_list_clean = False
            errors.append(f"historical release locks: {exc}")
    return historical_branches, historical_list_clean


def is_rest_commit_json_trusted(raw_json: str, trusted_logins: frozenset[str]) -> bool:
    """Return True iff GitHub REST commit JSON has trusted author and trusted/web-flow committer."""
    try:
        data = json.loads(raw_json or "{}")
    except json.JSONDecodeError:
        return False
    if not isinstance(data, Mapping):
        return False
    author = data.get("author")
    committer = data.get("committer")
    a_login = str(author.get("login") or "").strip().lower() if isinstance(author, Mapping) else ""
    c_login = str(committer.get("login") or "").strip().lower() if isinstance(committer, Mapping) else ""
    return bool(a_login and a_login in trusted_logins and c_login and c_login in (trusted_logins | {"web-flow"}))


def resolve_repo_trusted_logins(
    repo: str,
    explicit_logins: Optional[Sequence[str]] = None,
    *,
    profile: Any = None,
    profiles_dir: Optional[Path] = None,
) -> frozenset[str]:
    """Resolve trusted logins from explicit override or defaults + env + repo profile."""
    try:
        from scripts.ci.owner_gate_state import resolve_trusted_logins
        from scripts.ci.repo_profile import DEFAULT_REPO_PROFILES_DIR, load_all_repo_profiles
    except ImportError:
        from owner_gate_state import resolve_trusted_logins  # type: ignore[no-redef]
        from repo_profile import DEFAULT_REPO_PROFILES_DIR, load_all_repo_profiles  # type: ignore[no-redef]
    if explicit_logins is not None:
        return resolve_trusted_logins(explicit_logins)
    trusted = resolve_trusted_logins(None)
    prof = profile
    if prof is None and repo and repo.strip():
        norm = repo.strip().lower()
        prof = next((c for c in load_all_repo_profiles(profiles_dir or DEFAULT_REPO_PROFILES_DIR) if c.repo.lower() == norm), None)
    if prof is not None:
        trusted = trusted | resolve_trusted_logins(prof.review_gate.trusted_logins)
    return trusted


SINGLE_PR_CYCLE_BUDGET_ENV = "AIMBA_SINGLE_PR_CYCLE_BUDGET_SECONDS"
SINGLE_PR_PER_REPO_TIMEOUT_ENV = "AIMBA_SINGLE_PR_PER_REPO_TIMEOUT_SECONDS"
SINGLE_PR_REMAINING_BUDGET_ENV = "AIMBA_SINGLE_PR_REMAINING_BUDGET_SECONDS"
DEFAULT_SINGLE_PR_ROTATION_FILE = "/var/lib/aimba-release-train/single-pr-rotation.json"


def _parse_bounded_cli_int(raw: Any, *, name: str, default: int, lo: int, hi: int) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Invalid integer for {name}={raw!r}")
    from _eval_concurrency_pool import EvalSlotConfigError, _parse_bounded_int
    env_stub = {name: "" if raw is None else str(raw)}
    try:
        return _parse_bounded_int(env_stub, name, default, lo, hi)
    except EvalSlotConfigError as exc:
        raise ValueError(str(exc)) from exc


def _rotate_profiles(profiles: Sequence[Any], last_repo: str | None) -> List[Any]:
    ordered = sorted(profiles, key=lambda p: p.repo.lower())
    if not ordered or not last_repo:
        return ordered
    target = last_repo.strip().lower()
    for idx, prof in enumerate(ordered):
        if prof.repo.lower() == target:
            return [*ordered[idx + 1 :], *ordered[: idx + 1]]
    return ordered


def _read_rotation_last_repo(state_file: Path) -> Optional[str]:
    from _release_train_state_io import StateIOError, read_json_object_nofollow
    try:
        obj = read_json_object_nofollow(state_file, max_bytes=65536)
    except (OSError, StateIOError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    val = obj.get("last_repo")
    return str(val).strip() if isinstance(val, str) and val.strip() else None


def _write_rotation_last_repo(state_file: Path, last_repo: str) -> None:
    from _release_train_state_io import StateIOError, write_json_atomic
    try:
        write_json_atomic(state_file, {"last_repo": last_repo, "updated_at": int(time.time())})
    except (OSError, StateIOError) as exc:
        print(f"[release-train] WARNING: failed to persist rotation cursor {state_file}: {exc}", file=sys.stderr)


def _resolve_effective_profiles_dir(profiles_dir: str | Path | None) -> Path:
    if profiles_dir is not None:
        return Path(profiles_dir)
    raw = (os.environ.get("AIMBA_REPO_PROFILES_DIR") or "").strip()
    if raw:
        return Path(raw)
    from repo_profile import DEFAULT_REPO_PROFILES_DIR
    return DEFAULT_REPO_PROFILES_DIR


def ensure_locks_all(
    *,
    profiles_dir: str | Path | None = None,
    ensure_locks_fn: Callable[..., Dict[str, Any]],
) -> Dict[str, Any]:
    """Run watchdog branch-lock reconciliation across all watchdog_enabled repos with fault isolation."""
    import inspect
    from repo_profile import FORBIDDEN_AUTO_MERGE_REPOS, load_all_repo_profiles
    eff_dir = _resolve_effective_profiles_dir(profiles_dir)
    results: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []
    failed_count = 0
    params = inspect.signature(ensure_locks_fn).parameters
    has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    accepts_profile = has_varkw or ("profile" in params)
    accepts_profiles_dir = has_varkw or ("profiles_dir" in params)
    for prof in load_all_repo_profiles(eff_dir):
        if prof.repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS:
            skipped.append({"repo": prof.repo, "reason": "forbidden_repo"})
            continue
        if not prof.branch_protection.watchdog_enabled:
            skipped.append({"repo": prof.repo, "reason": "watchdog_disabled"})
            continue
        extra_kw: Dict[str, Any] = {}
        if accepts_profile:
            extra_kw["profile"] = prof
        if accepts_profiles_dir:
            extra_kw["profiles_dir"] = eff_dir
        try:
            res = ensure_locks_fn(prof.repo, lock_file=prof.state_isolation.lock_file, **extra_kw)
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
    profiles_dir: str | Path | None = None,
) -> Dict[str, Any]:
    from release_train_signal_guard import run_cancellable_subprocess
    cmd = [sys.executable, str(Path(__file__).resolve().parent / "release_train.py"), "--repo", repo, "--lock-file", lock_file]
    if dry_run:
        cmd.append("--dry-run")
    if session_db:
        cmd.extend(["--session-db", session_db])
    eff_to = max(0.1, float(timeout_seconds))
    child_env = dict(os.environ)
    child_env[SINGLE_PR_REMAINING_BUDGET_ENV] = f"{eff_to:.1f}"
    if profiles_dir is not None:
        child_env["AIMBA_REPO_PROFILES_DIR"] = str(profiles_dir)
    proc = run_cancellable_subprocess(cmd, env=child_env, timeout=eff_to)
    if proc.returncode != 0:
        raise RuntimeError(f"rc={proc.returncode}: {(proc.stderr or proc.stdout or '').strip()[:240]}")
    try:
        parsed = json.loads(proc.stdout or "{}")
        return parsed if isinstance(parsed, dict) else {"raw": parsed}
    except json.JSONDecodeError:
        return {"raw": (proc.stdout or "")[:240]}


def _partition_single_pr_profiles(profiles: Sequence[Any]) -> Tuple[List[Any], List[Dict[str, str]]]:
    from repo_profile import FORBIDDEN_AUTO_MERGE_REPOS
    eligible: List[Any] = []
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
    profiles_dir: str | Path | None = None,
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
    from repo_profile import DEFAULT_REPO_PROFILES_DIR, load_all_repo_profiles
    eff_env = os.environ if env is None else env
    budget = _parse_bounded_cli_int(
        cycle_budget_seconds if cycle_budget_seconds is not None else eff_env.get(SINGLE_PR_CYCLE_BUDGET_ENV),
        name=SINGLE_PR_CYCLE_BUDGET_ENV, default=1800, lo=300, hi=3600,
    )
    per_repo_to = _parse_bounded_cli_int(
        per_repo_timeout_seconds if per_repo_timeout_seconds is not None else eff_env.get(SINGLE_PR_PER_REPO_TIMEOUT_ENV),
        name=SINGLE_PR_PER_REPO_TIMEOUT_ENV, default=480, lo=60, hi=1200,
    )
    eff_pdir = _resolve_effective_profiles_dir(profiles_dir)
    eligible, skipped = _partition_single_pr_profiles(load_all_repo_profiles(eff_pdir))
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
            call_kw: Dict[str, Any] = {"dry_run": dry_run, "session_db": session_db, "timeout_seconds": repo_to}
            if run_repo_fn is None and (profiles_dir is not None or (os.environ.get("AIMBA_REPO_PROFILES_DIR") or "").strip()):
                call_kw["profiles_dir"] = eff_pdir
            res = runner(prof.repo, prof.state_isolation.lock_file, **call_kw)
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
    parser.add_argument("--profiles-dir", default=None)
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
