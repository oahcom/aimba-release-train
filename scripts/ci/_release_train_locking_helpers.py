"""Private helpers for release_train_locking branch-lock reconciliation and emergency revert."""
from __future__ import annotations

import json
import re
import sys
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
