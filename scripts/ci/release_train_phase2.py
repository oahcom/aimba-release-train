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


class TodayBranchSnapshotDriftError(RuntimeError):
    """Raised Fail-Closed when remote today_branch HEAD moved during Phase 1 review."""


CARRYOVER_LOOKBACK_DAYS = 14
MAX_ABSORPTION_CHECK_COMMITS = 250
MAX_ABSORPTION_CHECK_FILES = 50
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REGULAR_FILE_MODES = frozenset({"100644", "100755"})


@dataclass
class BranchSelection:
    target_date: date
    today_branch: str
    next_branch: str
    today_branch_exists: bool
    selection_status: str
    carryover_from: Optional[str] = None


def _extract_tree_sha(commit_obj: Any) -> Optional[str]:
    if not isinstance(commit_obj, dict):
        return None
    inner = commit_obj.get("commit")
    tree = inner.get("tree") if isinstance(inner, dict) else None
    sha = tree.get("sha") if isinstance(tree, dict) else None
    if isinstance(sha, str) and _HEX40_RE.fullmatch(sha):
        return sha.lower()
    return None


def _fetch_git_tree_uncached(gh: Any, key: str) -> Tuple[bool, Any]:
    repo = getattr(gh, "repo", None)
    run_fn = getattr(gh, "_run_with_transient_retry", None)
    if not isinstance(repo, str) or not repo.strip() or not callable(run_fn):
        return False, "gh_git_trees_api_unavailable"
    try:
        raw = run_fn(["gh", "api", f"repos/{repo}/git/trees/{key}"])
    except RuntimeError as exc:
        return False, f"api_error:{exc}"
    except Exception as exc:
        return False, f"unexpected_error:{type(exc).__name__}"
    if not isinstance(raw, str):
        return False, "non_string_api_response"
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        return False, "invalid_json_response"
    if not isinstance(payload, dict):
        return False, "non_object_tree_payload"
    if payload.get("truncated"):
        return False, "tree_payload_truncated"
    entries = payload.get("tree")
    if not isinstance(entries, list):
        return False, "invalid_tree_entries"
    by_name: Dict[str, Dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict):
            return False, "malformed_tree_entry"
        name = item.get("path")
        if not isinstance(name, str) or not name or "/" in name or name in by_name:
            return False, "invalid_or_duplicate_tree_entry_path"
        by_name[name] = item
    return True, by_name


def _fetch_git_tree(gh: Any, tree_sha: str, cache: Dict[str, Tuple[bool, Any]]) -> Tuple[bool, Any]:
    """Fetch a Git tree by 40-hex SHA via GitHub Git Trees API; Fail-Closed on error/truncation."""
    if not isinstance(tree_sha, str) or not _HEX40_RE.fullmatch(tree_sha):
        return False, "invalid_tree_sha"
    key = tree_sha.lower()
    if key not in cache:
        cache[key] = _fetch_git_tree_uncached(gh, key)
    return cache[key]


def _lookup_tree_entry(
    gh: Any,
    root_tree_sha: str,
    rel_path: str,
    cache: Dict[str, Tuple[bool, Any]],
) -> Tuple[str, Optional[str], Optional[str]]:
    """Walk rel_path in root_tree_sha -> ('blob', mode, sha) | ('missing', None, None) | ('unverifiable', reason, None)."""
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or rel_path.endswith("/"):
        return "unverifiable", "invalid_path", None
    parts = rel_path.split("/")
    if any(not p or p in (".", "..") for p in parts):
        return "unverifiable", "invalid_path", None
    cur_tree_sha = root_tree_sha
    for idx, part in enumerate(parts):
        ok, tree_or_err = _fetch_git_tree(gh, cur_tree_sha, cache)
        if not ok:
            return "unverifiable", str(tree_or_err), None
        entry = tree_or_err.get(part)
        if entry is None:
            return "missing", None, None
        etype = entry.get("type")
        emode = entry.get("mode")
        esha = entry.get("sha")
        if not isinstance(esha, str) or not _HEX40_RE.fullmatch(esha):
            return "unverifiable", "invalid_tree_entry_sha", None
        if idx == len(parts) - 1:
            if etype != "blob" or emode not in _REGULAR_FILE_MODES:
                return "unverifiable", f"non_regular_file:{etype!r}:{emode!r}", None
            return "blob", emode, esha.lower()
        if etype != "tree":
            return "unverifiable", f"non_tree_intermediate:{etype!r}", None
        cur_tree_sha = esha.lower()
    return "unverifiable", "empty_path", None


def _is_branch_content_absorbed_in_main(
    gh: Any,
    branch_name: str,
    main_compare: Any,
) -> Tuple[bool, str]:
    """Fail-Closed check whether all file changes (blob SHA + mode) in branch_name are absorbed in main."""
    if not isinstance(main_compare, dict):
        return False, "invalid_compare_payload"
    if main_compare.get("too_large") or main_compare.get("truncated"):
        return False, "compare_payload_truncated"
    ahead_by = main_compare.get("ahead_by")
    if isinstance(ahead_by, bool) or not isinstance(ahead_by, int) or ahead_by <= 0:
        return False, f"invalid_ahead_by:{ahead_by!r}"
    if ahead_by > MAX_ABSORPTION_CHECK_COMMITS:
        return False, f"ahead_by_exceeds_limit:{ahead_by}"
    total_commits = main_compare.get("total_commits")
    if isinstance(total_commits, bool) or not isinstance(total_commits, int) or total_commits != ahead_by:
        return False, f"total_commits_mismatch:{total_commits!r}!={ahead_by}"
    base_commit = main_compare.get("base_commit")
    main_ref_sha = base_commit.get("sha") if isinstance(base_commit, dict) else None
    if not isinstance(main_ref_sha, str) or not _HEX40_RE.fullmatch(main_ref_sha):
        return False, "invalid_main_base_commit_sha"
    main_tree_sha = _extract_tree_sha(base_commit)
    if main_tree_sha is None:
        return False, "invalid_main_base_tree_sha"
    commits = main_compare.get("commits")
    if not isinstance(commits, list) or len(commits) != ahead_by:
        return False, "compare_commits_unavailable"
    head_tree_sha = _extract_tree_sha(commits[-1])
    if head_tree_sha is None:
        return False, "invalid_branch_head_tree_sha"
    files = main_compare.get("files")
    if not isinstance(files, list):
        return False, "compare_files_unavailable"
    if len(files) == 0:
        mb_tree = _extract_tree_sha(main_compare.get("merge_base_commit"))
        if mb_tree is not None and mb_tree == head_tree_sha and main_tree_sha == head_tree_sha:
            return True, "zero_diff_tree_equal"
        return False, "empty_files_unverifiable"
    if len(files) > MAX_ABSORPTION_CHECK_FILES:
        return False, f"changed_files_exceed_limit:{len(files)}"

    tree_cache: Dict[str, Tuple[bool, Any]] = {}
    for entry in files:
        if not isinstance(entry, dict):
            return False, "malformed_file_entry"
        status = entry.get("status")
        filename = entry.get("filename")
        if not isinstance(filename, str) or not filename:
            return False, "missing_filename"
        if status in ("added", "modified"):
            blob_sha = entry.get("sha")
            if not isinstance(blob_sha, str) or not _HEX40_RE.fullmatch(blob_sha):
                return False, f"invalid_branch_blob_sha:{filename}"
            h_state, h_mode, h_sha = _lookup_tree_entry(gh, head_tree_sha, filename, tree_cache)
            if h_state != "blob" or h_sha != blob_sha.lower():
                return False, f"branch_tree_mismatch:{filename}:{h_state}"
            m_state, m_mode, m_sha = _lookup_tree_entry(gh, main_tree_sha, filename, tree_cache)
            if m_state != "blob" or m_sha != h_sha or m_mode != h_mode:
                return False, f"file_or_mode_mismatch:{filename}:{m_state}"
        elif status == "removed":
            h_state, _, _ = _lookup_tree_entry(gh, head_tree_sha, filename, tree_cache)
            if h_state != "missing":
                return False, f"removed_branch_file_still_present_or_unverifiable:{filename}:{h_state}"
            m_state, _, _ = _lookup_tree_entry(gh, main_tree_sha, filename, tree_cache)
            if m_state != "missing":
                return False, f"removed_file_still_present_or_unverifiable:{filename}:{m_state}"
        elif status == "renamed":
            prev_name = entry.get("previous_filename")
            blob_sha = entry.get("sha")
            if not isinstance(prev_name, str) or not prev_name:
                return False, f"missing_previous_filename:{filename}"
            if prev_name == filename:
                return False, f"malformed_self_rename:{filename}"
            if not isinstance(blob_sha, str) or not _HEX40_RE.fullmatch(blob_sha):
                return False, f"invalid_branch_blob_sha:{filename}"
            h_prev_state, _, _ = _lookup_tree_entry(gh, head_tree_sha, prev_name, tree_cache)
            if h_prev_state != "missing":
                return False, f"renamed_branch_source_still_present_or_unverifiable:{prev_name}:{h_prev_state}"
            prev_state, _, _ = _lookup_tree_entry(gh, main_tree_sha, prev_name, tree_cache)
            if prev_state != "missing":
                return False, f"renamed_source_still_present_or_unverifiable:{prev_name}:{prev_state}"
            h_state, h_mode, h_sha = _lookup_tree_entry(gh, head_tree_sha, filename, tree_cache)
            if h_state != "blob" or h_sha != blob_sha.lower():
                return False, f"renamed_branch_tree_mismatch:{filename}:{h_state}"
            m_state, m_mode, m_sha = _lookup_tree_entry(gh, main_tree_sha, filename, tree_cache)
            if m_state != "blob" or m_sha != h_sha or m_mode != h_mode:
                return False, f"renamed_target_mismatch:{filename}:{m_state}"
        else:
            return False, f"unsupported_file_status:{filename}:{status!r}"
    return True, f"all_{len(files)}_files_identical_in_main"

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
    if pending:
        # Filter out historical orphan branches whose commits were replayed into main under
        # different SHAs (ahead_by > 0 topologically, but all changed files are proven
        # identically absorbed in main). Strictly Fail-Closed on any uncertainty or API error.
        unabsorbed_pending: List[Tuple[date, str, int, Dict[str, Any]]] = []
        for item in pending:
            _d, b_name, ahead, main_cmp = item
            absorbed, reason = _is_branch_content_absorbed_in_main(gh, b_name, main_cmp)
            if absorbed:
                print(
                    f"[release-train] carryover_orphan_absorbed: skipping {b_name} "
                    f"(ahead_by={ahead}, reason={reason})",
                    file=sys.stderr,
                )
            else:
                print(
                    f"[release-train] carryover_branch_retained: keeping {b_name} "
                    f"(ahead_by={ahead}, absorption_check={reason})",
                    file=sys.stderr,
                )
                unabsorbed_pending.append(item)
        pending = unabsorbed_pending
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
                "git", "merge", "--no-ff", "--no-edit",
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
                    _merge_main_into_today_branch(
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
