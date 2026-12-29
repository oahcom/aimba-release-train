"""Shared Fail-Closed governance guard, single-PR v2 Owner Gate verifier, pending deploy recovery, and baseline validation."""
from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from _governance_path_guard import (
    GovernanceDiffEntry,
    GovernancePathHit,
    collect_pr_governance_diff_entries,
    compile_governance_glob,
    match_protected_governance_paths,
)
from _release_train_diff_fingerprint import MAX_OWNER_GATE_RUNS, ensure_commits_fetched, parse_trusted_receipts
from _release_train_state_io import StateIOError, read_json_object_nofollow, write_json_atomic
from _repo_profile_v2 import BASELINE_MAX_AGE_BOUNDS, DEFAULT_PROTECTED_GOVERNANCE_PATHS
from gh_transient_retry import is_rate_limit_error, is_transient_error
from owner_gate_receipt_sig import verify_owner_gate_receipt_signature
from release_train_evidence import (
    EVIDENCE_SCHEMA_V2,
    make_sqlite_session_verifier,
    verify_review_evidence,
)
from release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS
from release_train_locking import resolve_repo_trusted_logins
from release_train_signal_guard import (
    current_invocation_id,
    get_active_signal_guard,
    resolve_scripts_sha as _signal_resolve_scripts_sha,
    run_cancellable_subprocess,
)
from repo_profile import (
    DEFAULT_REPO_PROFILES_DIR,
    REPO_PATTERN,
    RepoProfileError,
    RepoProfileNotFoundError,
    get_repo_profile,
)

MIN_DEPLOY_BUDGET_ENV = "AIMBA_SINGLE_PR_MIN_DEPLOY_BUDGET_SECONDS"
DEFAULT_MIN_DEPLOY_BUDGET_SECONDS = 360.0
MIN_DEPLOY_BUDGET_FLOOR_SECONDS = 300.0
MAX_DEPLOY_BUDGET_SECONDS = 1200.0
GITHUB_PR_FILES_API_CAP = 3000
GITHUB_COMPARE_FILES_API_CAP = 300

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_API_STATUS_TO_CHANGE_TYPE = {
    "added": "A",
    "removed": "D",
    "modified": "M",
    "renamed": "R",
    "copied": "C",
    "changed": "T",
    "unchanged": "M",
}
_MAX_FUTURE_MTIME_SKEW_SECONDS = 60.0
_MAX_BASELINE_BYTES = 1_048_576
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


class GovernanceTransientError(RuntimeError):
    """Raised when governance path verification fails due to transient git/API/lock/timeout errors."""


def _run_cmd_cancellable(
    argv: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    eff_timeout = max(0.1, float(timeout))
    guard = get_active_signal_guard()
    if guard is not None:
        return run_cancellable_subprocess(
            list(argv),
            cwd=str(cwd) if cwd is not None else None,
            env=dict(env) if env is not None else None,
            timeout=eff_timeout,
            guard=guard,
        )
    return subprocess.run(
        list(argv),
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        capture_output=True,
        text=True,
        timeout=eff_timeout,
        check=False,
    )


def _is_transient_governance_exc(exc: BaseException) -> bool:
    if isinstance(exc, (GovernanceTransientError, TimeoutError, subprocess.TimeoutExpired, OSError)):
        return True
    err = exc if isinstance(exc, BaseException) else RuntimeError(str(exc))
    return is_transient_error(err) or is_rate_limit_error(err)


def _parse_json_object(raw: Any, label: str) -> dict[str, Any]:
    parsed = json.loads(raw or "{}") if isinstance(raw, (str, bytes)) else raw
    if not isinstance(parsed, dict):
        raise ValueError(f"{label}_non_object")
    return parsed


def resolve_effective_protected_paths(
    *,
    profile: Any = None,
    repo: Optional[str] = None,
    profiles_dir: Optional[Path] = None,
) -> tuple[str, ...]:
    """Return protected governance path globs; falls back to defaults only when profile is absent."""
    prof = profile
    if prof is None and repo:
        pdir = Path(profiles_dir) if profiles_dir is not None else DEFAULT_REPO_PROFILES_DIR
        try:
            prof = get_repo_profile(repo, pdir)
        except RepoProfileNotFoundError:
            prof = None
    v2_ext = getattr(prof, "v2_ext", None) if prof is not None else None
    patterns = getattr(v2_ext, "protected_governance_paths", None) if v2_ext is not None else None
    if patterns:
        return tuple(patterns)
    return DEFAULT_PROTECTED_GOVERNANCE_PATHS


def check_profile_allows_auto_squash(profile: Any) -> tuple[bool, str]:
    """Reject pre_review_only repos or repos with governance_flags.auto_squash_merge=false."""
    v2_ext = getattr(profile, "v2_ext", None)
    if v2_ext is None:
        return True, "ok"
    if getattr(v2_ext, "pre_review_only", False) is True:
        return False, "pre_review_only_auto_merge_forbidden"
    gov_flags = getattr(v2_ext, "governance_flags", None)
    if gov_flags is not None and getattr(gov_flags, "auto_squash_merge", True) is False:
        return False, "auto_squash_merge_disabled_by_profile"
    return True, "ok"


def _norm_api_path(raw_path: str) -> str:
    return "/".join(seg for seg in raw_path.replace("\\", "/").split("/") if seg not in ("", "."))


def _lookup_tree_mode(
    mode_map: Optional[Mapping[str, str]],
    raw_path: str,
    fallback_mode: str,
    label: str,
) -> str:
    if mode_map is None:
        return fallback_mode
    norm = _norm_api_path(raw_path)
    if norm not in mode_map:
        raise ValueError(f"git_tree_missing_path:{label}:{norm}")
    return str(mode_map[norm])


def _maybe_append_old_mode_entry(
    entries: list[GovernanceDiffEntry],
    item: Mapping[str, Any],
    *,
    raw_fn: str,
    raw_status: str,
    ctype: str,
    fallback: str,
    base_modes: Optional[Mapping[str, str]],
) -> None:
    if ctype == "A" or base_modes is None:
        return
    old_lookup = (item.get("previous_filename") or raw_fn) if raw_status == "renamed" else raw_fn
    if not isinstance(old_lookup, str) or not old_lookup.strip():
        return
    old_norm = _norm_api_path(old_lookup)
    if raw_status == "removed" or old_norm in base_modes:
        old_mode = _lookup_tree_mode(base_modes, old_lookup, fallback, "base")
        if raw_status not in ("renamed", "removed") and old_mode in ("120000", "160000"):
            entries.append(GovernanceDiffEntry(path=raw_fn, change_type=ctype, new_mode=old_mode, symlink_target=None))
    elif raw_status not in ("renamed", "copied"):
        raise ValueError(f"git_tree_missing_path:base:{_norm_api_path(raw_fn)}")


def _api_files_to_diff_entries(
    file_entries: Sequence[Mapping[str, Any]],
    *,
    head_modes: Optional[Mapping[str, str]] = None,
    base_modes: Optional[Mapping[str, str]] = None,
    cap: int = GITHUB_PR_FILES_API_CAP,
) -> tuple[GovernanceDiffEntry, ...]:
    if len(file_entries) >= cap:
        raise ValueError(f"pr_files_api_truncated:{len(file_entries)}>={cap}")
    entries: list[GovernanceDiffEntry] = []
    for idx, item in enumerate(file_entries):
        if not isinstance(item, Mapping):
            raise ValueError(f"pr_files_entry_invalid_type:{idx}")
        raw_fn = item.get("filename")
        if not isinstance(raw_fn, str) or not raw_fn.strip():
            raise ValueError(f"pr_files_missing_filename:{idx}")
        raw_status = str(item.get("status") or "modified").strip().lower()
        ctype = _API_STATUS_TO_CHANGE_TYPE.get(raw_status, raw_status[:1].upper() or "M")
        fallback = str(item.get("mode") or "100644")
        _maybe_append_old_mode_entry(entries, item, raw_fn=raw_fn, raw_status=raw_status, ctype=ctype, fallback=fallback, base_modes=base_modes)
        new_mode = _lookup_tree_mode(base_modes if ctype == "D" else head_modes, raw_fn, fallback, "base" if ctype == "D" else "head")
        # Symlink target is not fetched in API mode; empty target triggers Fail-Closed <symlink-escape>.
        entries.append(GovernanceDiffEntry(path=raw_fn, change_type=ctype, new_mode=new_mode, symlink_target=None))
        prev_fn = item.get("previous_filename")
        if raw_status == "renamed" and (not isinstance(prev_fn, str) or not prev_fn.strip()):
            raise ValueError(f"pr_files_missing_previous_filename:{idx}")
        if isinstance(prev_fn, str) and prev_fn.strip():
            prev_mode = _lookup_tree_mode(base_modes, prev_fn, "100644", "base")
            entries.append(GovernanceDiffEntry(path=prev_fn, change_type=ctype, new_mode=prev_mode, symlink_target=None))
    return tuple(entries)


def _tree_modes_from_api(run_gh_fn: Callable[[list[str]], str], repo: str, commit_sha: str) -> dict[str, str]:
    obj = _parse_json_object(
        run_gh_fn(["gh", "api", f"repos/{repo}/git/trees/{commit_sha}?recursive=1"]),
        "git_tree",
    )
    if obj.get("truncated") is True:
        raise ValueError(f"git_tree_truncated:{commit_sha[:12]}")
    tree = obj.get("tree")
    if not isinstance(tree, list):
        raise ValueError(f"git_tree_missing_entries:{commit_sha[:12]}")
    modes: dict[str, str] = {}
    for item in tree:
        if isinstance(item, Mapping) and isinstance(item.get("path"), str) and isinstance(item.get("mode"), str):
            modes[_norm_api_path(item["path"])] = item["mode"].strip()
    return modes


def _format_hits_reason(hits: Sequence[GovernancePathHit]) -> str:
    first = hits[0]
    return f"blocked_protected_governance_path:{first.path}:{first.matched_pattern}"


def _resolve_git_merge_base(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    pr_number: Optional[int] = None,
    deadline: float,
) -> str:
    b = str(base_sha or "").strip().lower()
    h = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(h)):
        raise ValueError(f"invalid_commit_sha_for_governance_diff:base={b!r},head={h!r}")
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise GovernanceTransientError("timeout_before_commit_fetch")
    ok_fetch, fetch_reason = ensure_commits_fetched(
        repo_root, (b, h), pr_number=pr_number, timeout=rem, deadline=deadline,
    )
    if not ok_fetch:
        raise GovernanceTransientError(f"commit_fetch_failed:{fetch_reason}")
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise GovernanceTransientError("timeout_before_git_merge_base")
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = _run_cmd_cancellable(
            ["git", *_SAFE_GIT_CONFIG_FLAGS, "merge-base", "--all", b, h],
            cwd=repo_root,
            env=env,
            timeout=rem,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GovernanceTransientError(f"git_merge_base_runtime_error:{exc}") from exc
    if proc.returncode == 1:
        raise ValueError("disjoint_history_no_merge_base")
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:200]
        raise GovernanceTransientError(f"git_merge_base_failed:rc={proc.returncode}:{err}")
    bases = [ln.strip().lower() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if len(bases) != 1 or not _HEX40_RE.fullmatch(bases[0]):
        raise ValueError(f"ambiguous_merge_base:count={len(bases)}")
    return bases[0]


def check_pr_governance_paths_blocked(
    *,
    protected_patterns: Sequence[str],
    file_entries: Optional[Sequence[Mapping[str, Any]]] = None,
    head_modes: Optional[Mapping[str, str]] = None,
    base_modes: Optional[Mapping[str, str]] = None,
    api_cap: int = GITHUB_PR_FILES_API_CAP,
    repo_root: Optional[Path] = None,
    base_sha: str = "",
    head_sha: str = "",
    pr_number: Optional[int] = None,
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Return (True, 'ok') if no protected governance path is touched; Fail-Closed on errors or truncation."""
    if not protected_patterns:
        return False, "governance_path_check_failed:empty_protected_patterns"
    deadline = time.monotonic() + max(0.1, float(timeout))
    try:
        if repo_root is not None and base_sha and head_sha and (Path(repo_root) / ".git").exists():
            merge_base = _resolve_git_merge_base(
                Path(repo_root), base_sha, head_sha, pr_number=pr_number, deadline=deadline,
            )
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise GovernanceTransientError("timeout_before_git_diff")
            diff_entries = collect_pr_governance_diff_entries(Path(repo_root), merge_base, head_sha, timeout=rem)
        elif file_entries is not None:
            diff_entries = _api_files_to_diff_entries(
                file_entries, head_modes=head_modes, base_modes=base_modes, cap=api_cap,
            )
        else:
            return False, "governance_path_check_failed:no_diff_source"
        hits = match_protected_governance_paths(diff_entries, protected_patterns)
    except Exception as exc:
        if _is_transient_governance_exc(exc):
            return False, f"governance_path_unknown:{type(exc).__name__}:{exc}"
        return False, f"governance_path_check_failed:{type(exc).__name__}:{exc}"
    if hits:
        return False, _format_hits_reason(hits)
    return True, "ok"


def fetch_and_check_sha_bound_api_governance(
    run_gh_fn: Callable[[list[str]], str],
    repo: str,
    base_sha: str,
    head_sha: str,
    *,
    protected_patterns: Sequence[str],
) -> tuple[bool, str, list[dict[str, Any]]]:
    """Verify governance paths via SHA-bound Compare + Git Trees APIs (real 120000/160000 modes, zero head TOCTOU)."""
    b = str(base_sha or "").strip().lower()
    h = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(h)):
        return False, f"governance_path_check_failed:invalid_sha:base={b!r},head={h!r}", []
    try:
        cmp_obj = _parse_json_object(run_gh_fn(["gh", "api", f"repos/{repo}/compare/{b}...{h}"]), "compare_api")
        raw_files = cmp_obj.get("files")
        if not isinstance(raw_files, list):
            return False, "governance_path_check_failed:compare_missing_files", []
        file_entries = [item for item in raw_files if isinstance(item, dict)]
        if len(file_entries) != len(raw_files):
            return False, "governance_path_check_failed:compare_invalid_file_entry", []
        if len(file_entries) >= GITHUB_COMPARE_FILES_API_CAP:
            return False, f"governance_path_check_failed:compare_files_truncated:{len(file_entries)}", []
        mb_obj = cmp_obj.get("merge_base_commit")
        merge_base_sha = str((mb_obj.get("sha") if isinstance(mb_obj, Mapping) else "") or "").strip().lower()
        if not _HEX40_RE.fullmatch(merge_base_sha):
            return False, "governance_path_check_failed:compare_missing_merge_base_commit", []
        head_modes = _tree_modes_from_api(run_gh_fn, repo, h)
        needs_base_tree = any(
            str(e.get("status") or "").strip().lower() != "added" for e in file_entries
        )
        base_modes = _tree_modes_from_api(run_gh_fn, repo, merge_base_sha) if needs_base_tree else None
        ok, reason = check_pr_governance_paths_blocked(
            protected_patterns=protected_patterns,
            file_entries=file_entries,
            head_modes=head_modes,
            base_modes=base_modes,
            api_cap=GITHUB_COMPARE_FILES_API_CAP,
        )
        return ok, reason, file_entries
    except Exception as exc:
        if _is_transient_governance_exc(exc):
            return False, f"governance_path_unknown:{type(exc).__name__}:{exc}", []
        return False, f"governance_path_check_failed:{type(exc).__name__}:{exc}", []


def _default_run_gh_api(argv: list[str], *, timeout: float = 30.0) -> str:
    try:
        proc = _run_cmd_cancellable(argv, timeout=max(0.1, float(timeout)))
    except (OSError, subprocess.SubprocessError) as exc:
        raise GovernanceTransientError(f"gh api failed: {exc}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:240]
        msg = f"gh api failed (rc={proc.returncode}): {err}"
        if is_transient_error(RuntimeError(msg)) or is_rate_limit_error(RuntimeError(msg)):
            raise GovernanceTransientError(msg)
        raise RuntimeError(msg)
    return proc.stdout


def _remaining_or_timeout(deadline: float, label: str) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise GovernanceTransientError(label)
    return rem


def check_auto_merge_governance_paths(
    repo: str,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    *,
    repo_root: Optional[Path] = None,
    get_pr_files_fn: Optional[Callable[..., Sequence[Mapping[str, Any]]]] = None,
    profiles_dir: Optional[Path] = None,
    timeout: float = 30.0,
) -> tuple[bool, str]:
    """Fail-Closed governance path & profile flag guard invoked before auto-squash-merge."""
    deadline = time.monotonic() + max(0.0, float(timeout))
    try:
        pdir = Path(profiles_dir) if profiles_dir is not None else DEFAULT_REPO_PROFILES_DIR
        prof = None
        try:
            prof = get_repo_profile(repo, pdir)
        except RepoProfileNotFoundError:
            prof = None
        except RepoProfileError as exc:
            return False, f"governance_path_check_failed:RepoProfileError:{exc}"
        if prof is not None:
            ok_prof, prof_reason = check_profile_allows_auto_squash(prof)
            if not ok_prof:
                return False, prof_reason
        patterns = resolve_effective_protected_paths(profile=prof)
        if get_pr_files_fn is not None:
            rem = _remaining_or_timeout(deadline, "timeout_before_pr_files_check")
            files = list(get_pr_files_fn(repo, pr_number))
            return check_pr_governance_paths_blocked(
                protected_patterns=patterns,
                file_entries=files,
                timeout=rem,
            )
        if repo_root is not None and (Path(repo_root) / ".git").exists():
            rem = _remaining_or_timeout(deadline, "timeout_before_git_governance_check")
            return check_pr_governance_paths_blocked(
                protected_patterns=patterns,
                repo_root=Path(repo_root),
                base_sha=base_sha,
                head_sha=head_sha,
                pr_number=pr_number,
                timeout=rem,
            )
        ok, reason, _ = fetch_and_check_sha_bound_api_governance(
            lambda argv: _default_run_gh_api(argv, timeout=_remaining_or_timeout(deadline, "timeout_before_gh_api")),
            repo,
            base_sha,
            head_sha,
            protected_patterns=patterns,
        )
        return ok, reason
    except Exception as exc:
        if _is_transient_governance_exc(exc):
            return False, f"governance_path_unknown:{type(exc).__name__}:{exc}"
        return False, f"governance_path_check_failed:{type(exc).__name__}:{exc}"


def _parse_comment_items(raw_c: Any) -> Optional[list[dict[str, Any]]]:
    parsed_c = json.loads(raw_c or "[]") if isinstance(raw_c, (str, bytes)) else raw_c
    if not isinstance(parsed_c, list):
        return None
    return [x for e in parsed_c for x in (e if isinstance(e, list) else [e]) if isinstance(x, dict)]


def verify_single_pr_owner_gate_receipt(
    gh: Any,
    repo: str,
    pr_num: int,
    head_sha: str,
    created_at: str,
    profile: Any,
    session_db: Optional[str],
    *,
    comments: Optional[Sequence[Mapping[str, Any]]] = None,
    verify_evidence_fn: Any = verify_review_evidence,
    verify_signature_fn: Any = verify_owner_gate_receipt_signature,
    public_key_pem: str | bytes | None = None,
    require_signature: Optional[bool] = None,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[bool, str]:
    """Verify AIMBA_REVIEW_EVIDENCE V2 plus exact-head trusted Ed25519 Owner Gate receipt."""
    if not session_db or not Path(session_db).is_file():
        return False, "owner_gate_session_db_missing"
    if not str(created_at or "").strip():
        return False, "owner_gate_missing_created_at"
    if comments is None:
        raw_c = gh._run_with_transient_retry(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_num}/comments?per_page=100"]
        )
        items = _parse_comment_items(raw_c)
        if items is None:
            return False, "owner_gate_comments_invalid"
    else:
        items = list(comments)

    bodies = [str(c.get("body") or "") for c in items if isinstance(c, Mapping) and str(c.get("body") or "").strip()]
    ok_ev, ev_reason = verify_evidence_fn(
        bodies,
        head_sha,
        session_verifier=make_sqlite_session_verifier(Path(session_db), repo=repo),
        pr_number=pr_num,
        repo=repo,
        commit_timestamp=created_at,
        min_schema_version=EVIDENCE_SCHEMA_V2,
    )
    if not ok_ev:
        return False, f"owner_gate_review_evidence_invalid:{ev_reason}"

    trusted_logins = resolve_repo_trusted_logins(repo, profile=profile)
    receipts = parse_trusted_receipts(items, trusted_logins=trusted_logins)
    if not receipts:
        return False, "owner_gate_receipt_missing"
    latest = receipts[-1]
    if latest.head != head_sha.lower():
        return False, f"owner_gate_receipt_head_mismatch:{latest.head[:12]}!={head_sha[:12]}"
    valid_bypass = latest.status == "auto_bypassed" and latest.run == MAX_OWNER_GATE_RUNS
    if latest.status != "passed" and not valid_bypass:
        return False, f"owner_gate_receipt_invalid_status:{latest.status}:{latest.run}/{MAX_OWNER_GATE_RUNS}"

    eff_env = os.environ if env is None else env
    if True if require_signature is None else bool(require_signature):
        sig_ok = verify_signature_fn(
            repo=repo,
            pr_number=pr_num,
            run=latest.run,
            head_sha=latest.head,
            status=latest.status,
            signature_hex=latest.sig or None,
            diff_fingerprint=latest.fp or None,
            public_key_pem=public_key_pem,
            env=eff_env,
        )
        if not sig_ok:
            return False, "owner_gate_receipt_signature_invalid"
    return True, "ok"


def resolve_min_deploy_budget_seconds(env: Optional[Mapping[str, str]] = None) -> float:
    """Resolve bounded minimum remaining cycle budget required before starting svc-deploy."""
    eff_env = os.environ if env is None else env
    raw = str(eff_env.get(MIN_DEPLOY_BUDGET_ENV, "") or "").strip()
    if not raw:
        return DEFAULT_MIN_DEPLOY_BUDGET_SECONDS
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid {MIN_DEPLOY_BUDGET_ENV}={raw!r}") from exc
    if not math.isfinite(val) or val <= MIN_DEPLOY_BUDGET_FLOOR_SECONDS or val > MAX_DEPLOY_BUDGET_SECONDS:
        raise ValueError(
            f"{MIN_DEPLOY_BUDGET_ENV}={val!r} must be in ({MIN_DEPLOY_BUDGET_FLOOR_SECONDS}, {MAX_DEPLOY_BUDGET_SECONDS}]"
        )
    return val


def check_deploy_cycle_budget(
    remaining_budget_seconds: Optional[float],
    *,
    min_deploy_budget_seconds: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> tuple[bool, str]:
    """Ensure enough cycle budget remains to run svc-deploy without mid-deploy SIGKILL."""
    threshold = (
        resolve_min_deploy_budget_seconds(env)
        if min_deploy_budget_seconds is None
        else float(min_deploy_budget_seconds)
    )
    if not math.isfinite(threshold) or threshold <= MIN_DEPLOY_BUDGET_FLOOR_SECONDS or threshold > MAX_DEPLOY_BUDGET_SECONDS:
        return False, f"invalid_min_deploy_budget:{threshold!r}"
    if remaining_budget_seconds is None:
        return True, "ok"
    rem = float(remaining_budget_seconds)
    if not math.isfinite(rem) or rem < threshold:
        return False, f"insufficient_deploy_budget:{rem:.1f}s<{threshold:.1f}s"
    return True, "ok"


def pending_deploy_path_for(cb_path: Optional[str | Path]) -> Optional[Path]:
    return Path(f"{cb_path}.pending-deploy.json") if cb_path else None


def emit_deploy_deferred_health(repo: str, merge_sha: str, reason: str, *, stream: Any = None) -> dict[str, Any]:
    sha = next(
        (v for k in ("AIMBA_SCRIPTS_SHA", "AIMBA_RELEASE_TRAIN_SCRIPTS_SHA") if _HEX40_RE.fullmatch(v := (os.environ.get(k) or "").strip().lower())),
        _signal_resolve_scripts_sha(),
    )
    pl: dict[str, Any] = {
        "schema_version": 1, "scripts_sha": sha, "state": "deploy_deferred",
        "repo": repo, "merge_sha": merge_sha, "reason": reason,
        "invocation_id": current_invocation_id(),
    }
    print(f"[aimba-health-v1] {json.dumps(pl, sort_keys=True)}", file=(sys.stdout if stream is None else stream), flush=True)
    return pl


def write_pending_deploy_marker(
    path: Optional[Path], *, repo: str, pr_number: int, head_sha: str, merge_sha: str, service: str, reason: str,
) -> Path:
    if path is None:
        raise RuntimeError(f"Cannot persist pending deploy marker without circuit_breaker_path for {repo} {merge_sha}")
    payload = {
        "repo": repo, "pr_number": pr_number, "head_sha": head_sha,
        "merge_sha": merge_sha, "service": service, "reason": reason,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    return write_json_atomic(path, payload, indent=2)


def read_pending_deploy_marker(
    path: Path,
    *,
    expected_repo: str,
    expected_service: Optional[str],
) -> dict[str, Any]:
    obj = read_json_object_nofollow(path)
    if obj is None:
        raise StateIOError(f"Pending deploy marker disappeared during read: {path}")
    msha = str(obj.get("merge_sha") or "").strip().lower()
    svc = str(obj.get("service") or "").strip()
    m_repo = str(obj.get("repo") or "").strip().lower()
    exp_svc = str(expected_service or "").strip()
    if not exp_svc or not _HEX40_RE.fullmatch(msha) or not svc or svc != exp_svc or m_repo != expected_repo.strip().lower():
        raise StateIOError(
            f"Corrupt or mismatched pending deploy marker {path}: repo={m_repo!r} merge_sha={msha!r} "
            f"service={svc!r} expected_service={exp_svc!r}"
        )
    return obj


def _reject_ancestor_symlinks(path: Path) -> None:
    cur = path.parent
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            if cur.parent == cur:
                return
            cur = cur.parent
            continue
        if stat.S_ISLNK(st.st_mode):
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(cur))
        if cur.parent == cur:
            return
        cur = cur.parent


def read_baseline_json_single_fd(
    path: Path,
    *,
    max_age_seconds: int,
    now_epoch: Optional[float] = None,
) -> tuple[Optional[dict[str, Any]], int, str]:
    """Open baseline JSON once with O_NOFOLLOW, fstat the same fd (zero TOCTOU), and validate freshness."""
    lo_age, hi_age = BASELINE_MAX_AGE_BOUNDS
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < lo_age or max_age_seconds > hi_age:
        return None, 6, f"invalid max_age_seconds={max_age_seconds!r} (expected [{lo_age}, {hi_age}])"
    try:
        _reject_ancestor_symlinks(path)
        fd = os.open(str(path), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK)
    except FileNotFoundError:
        return None, 4, f"missing baseline digest at {path}"
    except OSError as exc:
        return None, 6, f"baseline digest open failed (symlink/permission): {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, 6, f"non-regular baseline digest file: {path}"
        if st.st_size == 0:
            return None, 4, f"empty baseline digest at {path}"
        chunks: list[bytes] = []
        remaining = _MAX_BASELINE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > _MAX_BASELINE_BYTES:
        return None, 6, f"baseline digest exceeds {_MAX_BASELINE_BYTES} bytes: {path}"
    age = float(time.time() if now_epoch is None else now_epoch) - st.st_mtime
    if age > max_age_seconds:
        return None, 5, f"stale baseline digest ({int(age)}s > {max_age_seconds}s)"
    if age < -_MAX_FUTURE_MTIME_SKEW_SECONDS:
        return None, 5, f"future baseline digest mtime skew ({int(age)}s)"
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return None, 6, f"invalid baseline digest JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, 6, "baseline digest JSON must be an object"
    return parsed, 0, "ok"


def _validate_nonempty_str_list(val: Any, key: str) -> Optional[str]:
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        return f"invalid {key}: expected list of non-empty strings"
    return None


def verify_repo_baseline_digest_json(
    digest_path: Path | str,
    *,
    expected_repo: str,
    expected_main_sha: Optional[str] = None,
    require_expected_sha: bool = True,
    max_age_seconds: int = 3600,
    now_epoch: Optional[float] = None,
    preloaded: Optional[dict[str, Any]] = None,
) -> tuple[int, str]:
    """Validate a per-repo baseline_digest.json with single-fd symlink refusal and anti-cross-repo binding."""
    exp_repo = str(expected_repo or "").strip().lower()
    if not REPO_PATTERN.fullmatch(exp_repo):
        return 6, f"invalid expected_repo={expected_repo!r}"
    if preloaded is not None:
        parsed = preloaded
    else:
        parsed, code, reason = read_baseline_json_single_fd(
            Path(digest_path), max_age_seconds=max_age_seconds, now_epoch=now_epoch,
        )
        if code != 0 or parsed is None:
            return code, reason
    for req_key in ("repo", "head_sha", "required_contexts", "architecture_red_lines"):
        if req_key not in parsed:
            return 6, f"missing key {req_key}"
    for list_key in ("required_contexts", "architecture_red_lines"):
        err = _validate_nonempty_str_list(parsed[list_key], list_key)
        if err is not None:
            return 6, err
    digest_repo = str(parsed.get("repo") or "").strip().lower()
    if not REPO_PATTERN.fullmatch(digest_repo):
        return 6, f"invalid baseline repo={parsed.get('repo')!r}"
    if digest_repo != exp_repo:
        return 7, f"baseline repo mismatch ({digest_repo} != {exp_repo})"
    digest_sha = str(parsed.get("head_sha") or "").strip().lower()
    if not _HEX40_RE.fullmatch(digest_sha):
        return 7, f"baseline head_sha invalid ({digest_sha[:12]})"
    if not require_expected_sha:
        return 0, "ok"
    exp_sha = str(expected_main_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(exp_sha) or digest_sha != exp_sha:
        return 7, f"baseline head_sha invalid/mismatch ({digest_sha[:12]} != {exp_sha[:12]})"
    return 0, "ok"


def _match_compiled_glob(paths: Sequence[str], globs: Sequence[str]) -> Optional[str]:
    compiled = [compile_governance_glob(g) for g in globs if g and g.strip()]
    for path in paths if compiled else ():
        norm = _norm_api_path(str(path or ""))
        if any(rx.fullmatch(norm) for _pat, rx in compiled):
            return norm
    return None


def check_single_pr_files_gates(gh: Any, repo: str, pr: Any, prof: Any) -> tuple[bool, str]:
    """SHA-bound Compare + Git Trees governance, deploy-unit glob, and lockfile glob checks."""
    base_sha = pr.base_sha
    if not _HEX40_RE.fullmatch(base_sha):
        det = json.loads(gh._run_with_transient_retry(["gh", "api", f"repos/{repo}/pulls/{pr.number}"]) or "{}")
        head_obj = det.get("head") if isinstance(det, Mapping) else None
        live_sha = str((head_obj.get("sha") if isinstance(head_obj, Mapping) else "") or "").strip().lower()
        if live_sha != pr.head_sha:
            return False, "stale_head_sha"
        base_obj = det.get("base") if isinstance(det, Mapping) else None
        base_sha = str((base_obj.get("sha") if isinstance(base_obj, Mapping) else "") or "").strip().lower()
    protected = resolve_effective_protected_paths(profile=prof)
    ok_gov, gov_reason, file_entries = fetch_and_check_sha_bound_api_governance(
        gh._run_with_transient_retry, repo, base_sha, pr.head_sha, protected_patterns=protected,
    )
    if not ok_gov:
        return False, gov_reason
    dp = prof.post_merge_deploy
    if dp.deploy_unit_globs or dp.lockfile_globs:
        changed = [str(e[k]).strip() for e in file_entries for k in ("filename", "previous_filename") if isinstance(e.get(k), str) and e[k].strip()]
        hit = _match_compiled_glob(changed, dp.deploy_unit_globs)
        if hit is not None:
            return False, f"blocked_deploy_unit_glob:{hit}"
        hit = _match_compiled_glob(changed, dp.lockfile_globs)
        if hit is not None:
            return False, f"blocked_lockfile_glob:{hit}"
    return True, "ok"


def try_recover_pending_deploy(
    repo: str, prof: Any, cb: Optional[str | Path], *, dry_run: bool,
    cycle_deadline: Optional[float], clock_fn: Callable[[], float],
    min_deploy_budget: Optional[float], deploy_runner_fn: Optional[Callable[..., Any]],
    cand_cls: Any, run_deploy_fn: Callable[..., None], emit_cycle_ok_fn: Callable[[], Any],
    is_cancelled_fn: Optional[Callable[[], bool]] = None,
    cancelled_exc_cls: type[BaseException] = RuntimeError,
) -> Optional[dict[str, Any]]:
    pd_path = pending_deploy_path_for(cb)
    if pd_path is None or not os.path.lexists(pd_path):
        return None
    rec = read_pending_deploy_marker(
        pd_path, expected_repo=repo, expected_service=prof.post_merge_deploy.deploy_service,
    )
    p_msha, p_svc = str(rec["merge_sha"]), str(rec["service"])
    if dry_run:
        return {"mode": "single_pr_squash", "repo": repo, "status": "pending_deploy_detected", "promoted": False, "deployed": False, "merge_sha": p_msha, "pending_deploy_path": str(pd_path), "retry_class": "blocked_transient", "retry_after_seconds": 60, "blocker_kind": "pending_deploy"}
    rem_p = (cycle_deadline - clock_fn()) if cycle_deadline is not None else None
    ok_pb, pb_reason = check_deploy_cycle_budget(rem_p, min_deploy_budget_seconds=min_deploy_budget)
    if not ok_pb:
        emit_deploy_deferred_health(repo, p_msha, pb_reason)
        return {"mode": "single_pr_squash", "repo": repo, "status": "deferred_pending_deploy", "promoted": False, "deployed": False, "merge_sha": p_msha, "pending_deploy_path": str(pd_path), "detail": pb_reason, "retry_class": "blocked_transient", "retry_after_seconds": 60, "blocker_kind": "deploy_budget"}
    if is_cancelled_fn is not None and is_cancelled_fn():
        raise cancelled_exc_cls("Run cancelled before pending deploy recovery")
    p_cand = cand_cls(int(rec.get("pr_number") or 0), str(rec.get("head_sha") or p_msha), "", prof.default_branch, False, frozenset(), True, "clean")
    run_deploy_fn(repo, p_cand, p_msha, p_svc, cb, deploy_runner_fn)
    pd_path.unlink(missing_ok=True)
    emit_cycle_ok_fn()
    return {"mode": "single_pr_squash", "repo": repo, "status": "recovered_pending_deploy", "promoted": False, "deployed": True, "merge_sha": p_msha, "deploy_service": p_svc, "retry_class": "progress", "retry_after_seconds": 0, "blocker_kind": "none"}


def check_batch_pr_governance_paths(gh: Any, repo: str, pr: Any, prof: Any) -> tuple[bool, str]:
    """Batch-mode SHA-bound governance path check for v2 profiles with protected_governance_paths."""
    if prof is None or getattr(prof, "v2_ext", None) is None:
        return True, "ok"
    pr_num = int(getattr(pr, "number", 0) or 0)
    head_sha = str(getattr(pr, "head_sha", "") or "").strip().lower()
    if pr_num <= 0 or not _HEX40_RE.fullmatch(head_sha):
        return False, "governance_path_unknown:invalid_pr_ref"
    det = _parse_json_object(gh._run_with_transient_retry(["gh", "api", f"repos/{repo}/pulls/{pr_num}"]), "pr_detail")
    head_obj = det.get("head") if isinstance(det, Mapping) else None
    live_sha = str((head_obj.get("sha") if isinstance(head_obj, Mapping) else "") or "").strip().lower()
    if live_sha != head_sha:
        return False, "stale_head_sha"
    base_obj = det.get("base") if isinstance(det, Mapping) else None
    base_sha = str((base_obj.get("sha") if isinstance(base_obj, Mapping) else "") or "").strip().lower()
    protected = resolve_effective_protected_paths(profile=prof)
    ok_gov, gov_reason, _entries = fetch_and_check_sha_bound_api_governance(
        gh._run_with_transient_retry, repo, base_sha, head_sha, protected_patterns=protected,
    )
    return ok_gov, gov_reason


def auto_merge_gov_and_body_gate(
    repo: str, pr_number: int, base_sha: str, head_sha: str, live_pr: Mapping[str, Any], *,
    subject: str, repo_root: Optional[Path], get_pr_files_fn: Optional[Callable[..., Sequence[Mapping[str, Any]]]],
    body_builder_fn: Optional[Callable[[Mapping[str, Any], str], str]],
    cycle_deadline: Optional[float], clock_fn: Callable[[], float],
    prepare_body_fn: Callable[..., tuple[Optional[str], Optional[str]]],
    result_cls: Any, gov_fail_fn: Callable[[int, str, str], Any],
) -> tuple[Optional[str], Any]:
    if cycle_deadline is not None and (rem := cycle_deadline - clock_fn()) <= 0.0:
        return None, result_cls(pr_number, head_sha, "skipped", False, "cycle_deadline exhausted before governance path check")
    gov_to = min(30.0, rem) if cycle_deadline is not None else 30.0
    ok_gov, gov_reason = check_auto_merge_governance_paths(repo, pr_number, base_sha, head_sha, repo_root=repo_root, get_pr_files_fn=get_pr_files_fn, timeout=gov_to)
    if not ok_gov:
        return None, gov_fail_fn(pr_number, head_sha, gov_reason)
    merge_body, abort_reason = prepare_body_fn(pr_number, head_sha, live_pr, subject=subject, body_builder_fn=body_builder_fn)
    if abort_reason is not None or merge_body is None:
        return None, result_cls(pr_number, head_sha, "attestation_abort", False, abort_reason or "attestation pre-validation failed")
    return merge_body, None


def resolve_target_repo_plan_overrides(
    prof: Any, repo_root: Path, main_sha: str, *,
    load_owners_fn: Callable[..., dict[str, Any]],
    deadline_monotonic: Optional[float], clock_fn: Callable[[], float],
) -> dict[str, Any]:
    v2 = getattr(prof, "v2_ext", None) if prof is not None else None
    cfg_path = (getattr(getattr(prof, "review_gate", None), "owners_config_path", None) or "").strip() if prof is not None else ""
    if v2 is None or getattr(v2, "owners_config_source", None) != "target_origin_main" or not cfg_path:
        return {}
    cfg = load_owners_fn(repo_root, main_sha, rel_path=cfg_path, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    return {"config": cfg, "trusted_ref": main_sha}


def build_profile_eval_env(prof: Any) -> tuple[Optional[dict[str, str]], Optional[str]]:
    v2 = getattr(prof, "v2_ext", None) if prof is not None else None
    if prof is None or v2 is None:
        return None, None
    extra = {
        "AIMBA_EXPECTED_REPO": prof.repo,
        "AIMBA_BASELINE_MODE": prof.review_gate.baseline_mode,
        "AIMBA_BASELINE_DIGEST_PATH": v2.baseline_digest_path,
        "AIMBA_BASELINE_MAX_AGE_SECONDS": None if v2.baseline_max_age_seconds is None else str(v2.baseline_max_age_seconds),
    }
    provider = (getattr(prof.review_gate, "eval_provider", None) or "").strip() or None
    return extra, provider
