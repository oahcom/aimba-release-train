"""Private helpers for release_train_locking branch-lock reconciliation and emergency revert."""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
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


@dataclass(frozen=True)
class ConflictContext:
    repo: str
    active_release_branch: str
    main_sha: str
    release_sha: str
    conflict_files: Mapping[str, str]
    main_hotfix_diff: str


def build_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    parts = [
        "You are resolving Git merge conflicts while syncing `main` back into an active release branch.",
        f"Repository: {ctx.repo} | Release: {ctx.active_release_branch} ({ctx.release_sha[:12]}) | Main: {ctx.main_sha[:12]}",
        "MANDATORY RULES:",
        "1. PRESERVE all emergency hotfix logic from `main` — never drop or revert hotfix fixes.",
        "2. PRESERVE non-conflicting and compatible changes already on the active `release/*` branch.",
        '3. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "4. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Main Hotfix Diff Context (truncated)", ctx.main_hotfix_diff[:20000], "\n### Conflicted Files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content}")
    return "\n".join(parts)


def build_revert_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    """Prompt for `git revert target_sha`: remove A while preserving downstream work."""
    parts = [
        "You are resolving conflicts produced by `git revert --no-commit target_sha`.",
        f"Repository: {ctx.repo} | Release branch: {ctx.active_release_branch} | target_sha: {ctx.main_sha}",
        "MANDATORY REVERT SEMANTICS:",
        f"1. Revert target_sha {ctx.main_sha}: completely remove/undo every change introduced by ancestor A.",
        "2. Preserve all valid downstream PR changes and later commits that are not part of target_sha.",
        "3. Where the same lines conflict, choose content that excludes target_sha's contribution while retaining downstream intent.",
        "4. Do not restore target_sha's feature/hotfix logic merely because it appears in the conflict context.",
        '5. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "6. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Target commit diff (the changes to remove)", ctx.main_hotfix_diff[:20000],
        "\n### Conflicted files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content}")
    return "\n".join(parts)


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    candidate = fence.group(1) if fence else text
    if not candidate.startswith("{"):
        s, e = candidate.find("{"), candidate.rfind("}")
        if s != -1 and e > s:
            candidate = candidate[s : e + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("files"), dict):
        raise ValueError("AI conflict resolver output must be JSON object with 'files' mapping")
    return parsed


def default_ai_conflict_resolver(
    ctx: ConflictContext,
    *,
    eval_cmd: str,
    timeout_seconds: int = 600,
    prompt_builder_fn: Callable[[ConflictContext], str] = build_conflict_resolution_prompt,
) -> dict[str, str]:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for AI conflict resolution")
    proc_env = dict(os.environ)
    proc_env["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha.strip().lower()
    proc = subprocess.run(
        shlex.split(eval_cmd), input=prompt_builder_fn(ctx),
        capture_output=True, text=True, timeout=timeout_seconds, check=False, env=proc_env,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"AI conflict resolver exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return {str(k): str(v) for k, v in _extract_json_object(proc.stdout)["files"].items()}
