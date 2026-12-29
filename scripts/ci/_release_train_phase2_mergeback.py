"""Fail-closed Phase 2 main -> release/* DAG convergence and safe 2-parent merge-back."""
from __future__ import annotations

import functools, os, sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

_CI_DIR, _REPO_ROOT = str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[2])
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path: sys.path.insert(0, _p)

sys.modules.setdefault("_release_train_phase2_mergeback", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_phase2_mergeback", sys.modules[__name__])

from scripts.ci._release_train_git_probes import (
    ORIGIN_GENUINE_DIRECT_MAIN, ORIGIN_PROVEN_RELEASE, ORIGIN_UNPROVEN_CHERRY_PICK,
    classify_main_commit_origin, commit_touched_paths_z,
    find_latest_trusted_synced_main_marker as _find_synced_marker,
    is_combine_commit_covered_by_release, is_git_ancestor_tri, run_replay_git,
)
from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
from scripts.ci.release_train_common import is_hex40
from scripts.ci.release_train_signal_guard import RunCancelledError

PHASE2_MERGE_GIT_TIMEOUT_ENV, DEFAULT_PHASE2_MERGE_GIT_TIMEOUT_SECONDS = "AIMBA_PHASE2_MERGE_GIT_TIMEOUT_SECONDS", 120
MIN_PHASE2_MERGE_GIT_TIMEOUT_SECONDS, MAX_PHASE2_MERGE_GIT_TIMEOUT_SECONDS = 5, 600
PHASE2_MERGE_MAX_RETRIES_ENV, DEFAULT_PHASE2_MERGE_MAX_RETRIES = "AIMBA_PHASE2_MERGE_MAX_RETRIES", 2
MIN_PHASE2_MERGE_MAX_RETRIES, MAX_PHASE2_MERGE_MAX_RETRIES = 1, 5
PHASE2_MERGE_SCAN_LIMIT_ENV, DEFAULT_PHASE2_MERGE_SCAN_LIMIT = "AIMBA_PHASE2_MERGE_SCAN_LIMIT", 200
MIN_PHASE2_MERGE_SCAN_LIMIT, MAX_PHASE2_MERGE_SCAN_LIMIT = 1, 500
PHASE2_MERGE_GIT_NAME_ENV, PHASE2_MERGE_GIT_EMAIL_ENV = "AIMBA_PHASE2_MERGE_GIT_NAME", "AIMBA_PHASE2_MERGE_GIT_EMAIL"
DEFAULT_PHASE2_MERGE_GIT_NAME, DEFAULT_PHASE2_MERGE_GIT_EMAIL = "oahcom", "81014746+oahcom@users.noreply.github.com"

_NON_FF_TOKENS = ("non-fast-forward", "[rejected]", "fetch first", "failed to push some refs")


@dataclass(frozen=True)
class MergeBackPlan:
    mode: str  # "zero_diff_dag_bridge" | "clean_three_way_merge" | "defer_to_main_sync"
    tree_sha: str = ""
    reason: str = ""
    effective_base: str = ""


def resolve_phase2_merge_git_timeout(env: Optional[Mapping[str, str]] = None) -> int:
    return parse_bounded_int_env(PHASE2_MERGE_GIT_TIMEOUT_ENV, DEFAULT_PHASE2_MERGE_GIT_TIMEOUT_SECONDS, min_value=MIN_PHASE2_MERGE_GIT_TIMEOUT_SECONDS, max_value=MAX_PHASE2_MERGE_GIT_TIMEOUT_SECONDS, env=env)


def resolve_phase2_merge_max_retries(env: Optional[Mapping[str, str]] = None) -> int:
    return parse_bounded_int_env(PHASE2_MERGE_MAX_RETRIES_ENV, DEFAULT_PHASE2_MERGE_MAX_RETRIES, min_value=MIN_PHASE2_MERGE_MAX_RETRIES, max_value=MAX_PHASE2_MERGE_MAX_RETRIES, env=env)


def resolve_phase2_merge_scan_limit(env: Optional[Mapping[str, str]] = None) -> int:
    return parse_bounded_int_env(PHASE2_MERGE_SCAN_LIMIT_ENV, DEFAULT_PHASE2_MERGE_SCAN_LIMIT, min_value=MIN_PHASE2_MERGE_SCAN_LIMIT, max_value=MAX_PHASE2_MERGE_SCAN_LIMIT, env=env)


def _validate_git_identity_field(env_name: str, val: str) -> str:
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"invalid {env_name}: control characters are disallowed")
    return val


def resolve_phase2_merge_git_identity(env: Optional[Mapping[str, str]] = None) -> tuple[str, str]:
    src = os.environ if env is None else env
    name = _validate_git_identity_field(PHASE2_MERGE_GIT_NAME_ENV, src.get(PHASE2_MERGE_GIT_NAME_ENV) or "").strip() or DEFAULT_PHASE2_MERGE_GIT_NAME
    email = _validate_git_identity_field(PHASE2_MERGE_GIT_EMAIL_ENV, src.get(PHASE2_MERGE_GIT_EMAIL_ENV) or "").strip() or DEFAULT_PHASE2_MERGE_GIT_EMAIL
    return name, email


def find_latest_trusted_synced_main_marker(
    cwd: str, *, release_sha: str, main_sha: str, true_merge_base: str,
    verify_commit_trusted_fn: Optional[Callable[[str], bool]], timeout: Optional[int] = None, env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    eff_timeout = float(resolve_phase2_merge_git_timeout(env) if timeout is None else timeout)
    return _find_synced_marker(
        cwd, release_sha=release_sha, main_sha=main_sha, true_merge_base=true_merge_base,
        verify_commit_trusted_fn=verify_commit_trusted_fn, allow_equal_main=True,
        scan_limit=resolve_phase2_merge_scan_limit(env), timeout=eff_timeout, env=env,
    )


def _is_combine_commit_covered_by_release(
    cwd: str, commit_sha: str, footers: Sequence[str], *, release_sha: str, timeout: int, env: Optional[Mapping[str, str]] = None,
) -> bool:
    return is_combine_commit_covered_by_release(cwd, commit_sha, footers, release_sha=release_sha, timeout=float(timeout), env=env)


def _resolve_unique_merge_base(runner: Callable[[Sequence[str]], Any], norm_today: str, norm_target: str) -> tuple[str, str]:
    mb_proc = runner(["merge-base", "--all", norm_today, norm_target])
    if mb_proc.returncode != 0:
        return "", "merge_base_unavailable"
    mbs = list(dict.fromkeys(ln.strip().lower() for ln in str(mb_proc.stdout or "").splitlines() if ln.strip()))
    if not mbs or any(not is_hex40(s) for s in mbs):
        return "", "merge_base_unavailable"
    return (mbs[0], "") if len(mbs) == 1 else ("", "multiple_merge_bases")


def _collect_class_paths(
    cwd: str, ahead: Sequence[str], origins: Sequence[str], target_origin: str, runner: Callable[[Sequence[str]], Any],
) -> Optional[set[str]]:
    collected: set[str] = set()
    for csha, origin in zip(ahead, origins):
        if origin != target_origin:
            continue
        touched = commit_touched_paths_z(cwd, csha, run_git=runner, no_renames=True)
        if touched is None:
            return None
        collected.update(touched)
    return collected


def _plan_fresh_base_hotfix_merge(
    cwd: str, *, norm_today: str, norm_target: str, ahead: Sequence[str], origins: Sequence[str],
    effective_base: str, runner: Callable[[Sequence[str]], Any],
) -> MergeBackPlan:
    has_proven = any(o == ORIGIN_PROVEN_RELEASE for o in origins)
    p3_paths: Optional[set[str]] = None
    if has_proven:
        p1_paths = _collect_class_paths(cwd, ahead, origins, ORIGIN_PROVEN_RELEASE, runner)
        p3_paths = _collect_class_paths(cwd, ahead, origins, ORIGIN_GENUINE_DIRECT_MAIN, runner)
        if p1_paths is None or p3_paths is None:
            return MergeBackPlan("defer_to_main_sync", reason="mixed_release_diff_tree_failed", effective_base=effective_base)
        if p1_paths & p3_paths:
            return MergeBackPlan("defer_to_main_sync", reason="mixed_release_and_direct_main_path_overlap", effective_base=effective_base)
    mt_proc = runner(["merge-tree", "--write-tree", norm_today, norm_target])
    mt_lines = str(mt_proc.stdout or "").splitlines()
    mt_tree = mt_lines[0].strip().lower() if mt_lines else ""
    if mt_proc.returncode != 0 or not is_hex40(mt_tree):
        return MergeBackPlan("defer_to_main_sync", reason="merge_conflict_deferred_to_main_sync", effective_base=effective_base)
    if has_proven:
        dt = runner(["diff-tree", "-z", "--no-commit-id", "--name-only", "-r", "--no-renames", norm_today, mt_tree])
        if dt.returncode != 0:
            return MergeBackPlan("defer_to_main_sync", reason="mixed_release_diff_tree_failed", effective_base=effective_base)
        mt_changed = {p for p in str(dt.stdout or "").split("\0") if p}
        assert p3_paths is not None
        if not (mt_changed <= p3_paths):
            return MergeBackPlan("defer_to_main_sync", reason="mixed_release_path_mutated_by_merge_tree", effective_base=effective_base)
    return MergeBackPlan("clean_three_way_merge", tree_sha=mt_tree, reason="clean_fresh_base_merge", effective_base=effective_base)


def plan_safe_main_to_today_merge(
    cwd: str, *, live_today_sha: str, target_sha: str, verify_commit_trusted_fn: Optional[Callable[[str], bool]] = None,
    allow_clean_hotfix_merge: bool = True, env: Optional[Mapping[str, str]] = None, cycle_memo: Any = None,
) -> MergeBackPlan:
    """Determine a Fail-Closed, zero-regression tree for a 2-parent merge of target_sha into live_today_sha."""
    timeout, scan_limit = float(resolve_phase2_merge_git_timeout(env)), resolve_phase2_merge_scan_limit(env)
    norm_today, norm_target = (live_today_sha or "").strip().lower(), (target_sha or "").strip().lower()
    if not is_hex40(norm_today) or not is_hex40(norm_target):
        return MergeBackPlan("defer_to_main_sync", reason="invalid_commit_sha")
    runner = lambda args: run_replay_git(cwd, args, timeout=timeout, env=env, lc_all_c=True)
    true_mb, mb_err = _resolve_unique_merge_base(runner, norm_today, norm_target)
    if mb_err:
        return MergeBackPlan("defer_to_main_sync", reason=mb_err)
    tree_proc = runner(["rev-parse", "--verify", f"{norm_today}^{{tree}}"])
    today_tree = str(tree_proc.stdout or "").strip().lower()
    if tree_proc.returncode != 0 or not is_hex40(today_tree):
        return MergeBackPlan("defer_to_main_sync", reason="today_tree_unavailable")

    marker = _find_synced_marker(
        cwd, release_sha=norm_today, main_sha=norm_target, true_merge_base=true_mb,
        verify_commit_trusted_fn=verify_commit_trusted_fn, allow_equal_main=True, scan_limit=scan_limit, run_git=runner,
    )
    if marker == norm_target:
        return MergeBackPlan("zero_diff_dag_bridge", tree_sha=today_tree, reason="trusted_synced_main_sha", effective_base=marker)
    effective_base = marker or true_mb
    rev_proc = runner(["rev-list", "--first-parent", f"{effective_base}..{norm_target}"])
    if rev_proc.returncode != 0:
        return MergeBackPlan("defer_to_main_sync", reason="rev_list_failed", effective_base=effective_base)
    ahead = [ln.strip().lower() for ln in str(rev_proc.stdout or "").splitlines() if is_hex40(ln.strip().lower())]
    if not ahead or len(ahead) > scan_limit:
        return MergeBackPlan("defer_to_main_sync", reason=f"ahead_out_of_bounds:{len(ahead)}/{scan_limit}", effective_base=effective_base)

    pid_cache: Dict[str, str] = {}
    origins = [
        classify_main_commit_origin(
            cwd, csha, release_sha=norm_today, true_merge_base=true_mb,
            run_git=runner, timeout=timeout, env=env, pid_cache=pid_cache, cycle_memo=cycle_memo,
        )
        for csha in ahead
    ]
    if any(o == ORIGIN_UNPROVEN_CHERRY_PICK for o in origins):
        return MergeBackPlan("defer_to_main_sync", reason="unproven_cherry_pick_deferred_to_main_sync", effective_base=effective_base)
    if all(o == ORIGIN_PROVEN_RELEASE for o in origins):
        return MergeBackPlan("zero_diff_dag_bridge", tree_sha=today_tree, reason="proven_release_originated_delta", effective_base=effective_base)
    if not allow_clean_hotfix_merge:
        return MergeBackPlan("defer_to_main_sync", reason="zero_diff_only_hotfix_present", effective_base=effective_base)
    if marker is not None:
        return MergeBackPlan("defer_to_main_sync", reason="stale_merge_base_with_unsynced_main_commits", effective_base=effective_base)
    return _plan_fresh_base_hotfix_merge(
        cwd, norm_today=norm_today, norm_target=norm_target, ahead=ahead, origins=origins, effective_base=effective_base, runner=runner,
    )


def _is_non_ff_push_error(exc: BaseException) -> bool:
    text = str(exc or "").lower()
    return any(tok in text for tok in _NON_FF_TOKENS)


def execute_merge_main_into_today_branch(
    gh: Any, cwd: str, today_branch: str, live_today_sha: str, target_sha: str, *,
    lock_ctx_fn: Callable[[Optional[Path]], Any], brief_unlock_fn: Callable[..., Any],
    lock_path: Optional[Path] = None, restore_locked: bool = True,
    verify_commit_trusted_fn: Optional[Callable[[str], bool]] = None,
    allow_clean_hotfix_merge: bool = True, env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Create and push a verified 2-parent merge commit via pure git plumbing with bounded non-FF retry."""
    timeout, max_retries = float(resolve_phase2_merge_git_timeout(env)), resolve_phase2_merge_max_retries(env)
    git_name, git_email = resolve_phase2_merge_git_identity(env)
    cur_today, norm_target = (live_today_sha or "").strip().lower(), (target_sha or "").strip().lower()

    for attempt in range(max_retries):
        plan = plan_safe_main_to_today_merge(
            cwd, live_today_sha=cur_today, target_sha=norm_target,
            verify_commit_trusted_fn=verify_commit_trusted_fn, allow_clean_hotfix_merge=allow_clean_hotfix_merge, env=env,
        )
        if plan.mode == "defer_to_main_sync" or not is_hex40(plan.tree_sha):
            print(f"WARNING: merge main ({norm_target[:12]}) into {today_branch} ({cur_today[:12]}) deferred ({plan.reason}); preserving {today_branch} for main_sync", file=sys.stderr)
            return False

        msg = f"chore(release-train): merge main ({norm_target[:12]}) into {today_branch}\n"
        ct_env = {**(os.environ if env is None else env), "GIT_AUTHOR_NAME": git_name, "GIT_AUTHOR_EMAIL": git_email, "GIT_COMMITTER_NAME": git_name, "GIT_COMMITTER_EMAIL": git_email}
        ct = run_replay_git(cwd, ["commit-tree", plan.tree_sha, "-p", cur_today, "-p", norm_target, "-m", msg], timeout=timeout, env=ct_env, lc_all_c=True)
        merged_sha = str(ct.stdout or "").strip().lower()
        if ct.returncode != 0 or not is_hex40(merged_sha):
            print(f"WARNING: commit-tree failed for {today_branch} convergence: {(ct.stderr or ct.stdout).strip()[:300]}", file=sys.stderr)
            return False
        p_chk = run_replay_git(cwd, ["rev-list", "--parents", "-n", "1", merged_sha], timeout=timeout, env=env, lc_all_c=True)
        if p_chk.returncode != 0 or str(p_chk.stdout or "").strip().lower().split() != [merged_sha, cur_today, norm_target]:
            print(f"WARNING: convergence commit {merged_sha[:12]} failed 2-parent verification", file=sys.stderr)
            return False
        try:
            with lock_ctx_fn(lock_path):
                with brief_unlock_fn(gh, today_branch, restore_locked=restore_locked):
                    gh._git_remote(["push", "origin", f"{merged_sha}:refs/heads/{today_branch}"], cwd=cwd)
            print(f"[release-train] converged diverged {today_branch} via {plan.mode} ({plan.reason}) main ({norm_target[:12]}) -> {merged_sha[:12]}", file=sys.stderr)
            return True
        except (InterruptedError, RunCancelledError):
            raise
        except Exception as exc:
            if attempt + 1 >= max_retries or not _is_non_ff_push_error(exc):
                raise
            print(f"WARNING: concurrent push race on {today_branch} (attempt {attempt + 1}/{max_retries}); refetching and retrying convergence", file=sys.stderr)
            gh._git_remote(["fetch", "origin", today_branch], cwd=cwd)
            refreshed = gh._run(["git", "rev-parse", "FETCH_HEAD"], cwd=cwd).strip().lower()
            if not is_hex40(refreshed):
                return False
            if refreshed == norm_target or is_git_ancestor_tri(cwd, norm_target, refreshed, timeout=timeout, env=env) is True:
                return True
            cur_today = refreshed
    return False
