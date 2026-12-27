"""Shared Fail-Closed governance guard, single-PR v2 Owner Gate verifier, deploy budget, and repo baseline validation."""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from _governance_path_guard import (
    GovernanceDiffEntry,
    GovernancePathHit,
    collect_pr_governance_diff_entries,
    match_protected_governance_paths,
)
from _release_train_diff_fingerprint import MAX_OWNER_GATE_RUNS, ensure_commits_fetched, parse_trusted_receipts
from _release_train_state_io import StateIOError, read_json_object_nofollow
from _repo_profile_v2 import BASELINE_MAX_AGE_BOUNDS, DEFAULT_PROTECTED_GOVERNANCE_PATHS
from gh_transient_retry import is_rate_limit_error, is_transient_error
from owner_gate_receipt_sig import verify_owner_gate_receipt_signature
from release_train_evidence import (
    EVIDENCE_SCHEMA_V2,
    make_sqlite_session_verifier,
    verify_review_evidence,
)
from release_train_locking import resolve_repo_trusted_logins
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


class GovernanceTransientError(RuntimeError):
    """Raised when governance path verification fails due to transient git/API/lock/timeout errors."""


def _flatten_json_pages(raw: Any) -> list[dict[str, Any]]:
    data = json.loads(raw or "[]") if isinstance(raw, (str, bytes)) else raw
    if not isinstance(data, list):
        raise ValueError(f"Expected JSON list, got {type(data).__name__}")
    out: list[dict[str, Any]] = []
    for entry in data:
        if isinstance(entry, list):
            out.extend(item for item in entry if isinstance(item, dict))
        elif isinstance(entry, dict):
            out.append(entry)
    return out


def _is_transient_governance_exc(exc: BaseException) -> bool:
    if isinstance(exc, (GovernanceTransientError, TimeoutError, subprocess.TimeoutExpired, OSError)):
        return True
    err = exc if isinstance(exc, BaseException) else RuntimeError(str(exc))
    return is_transient_error(err) or is_rate_limit_error(err)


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


def _api_files_to_diff_entries(file_entries: Sequence[Mapping[str, Any]]) -> tuple[GovernanceDiffEntry, ...]:
    if len(file_entries) >= GITHUB_PR_FILES_API_CAP:
        raise ValueError(f"pr_files_api_truncated:{len(file_entries)}>={GITHUB_PR_FILES_API_CAP}")
    entries: list[GovernanceDiffEntry] = []
    for idx, item in enumerate(file_entries):
        if not isinstance(item, Mapping):
            raise ValueError(f"pr_files_entry_invalid_type:{idx}")
        raw_fn = item.get("filename")
        if not isinstance(raw_fn, str) or not raw_fn.strip():
            raise ValueError(f"pr_files_missing_filename:{idx}")
        raw_status = str(item.get("status") or "modified").strip().lower()
        ctype = _API_STATUS_TO_CHANGE_TYPE.get(raw_status, raw_status[:1].upper() or "M")
        entries.append(GovernanceDiffEntry(path=raw_fn, change_type=ctype))
        prev_fn = item.get("previous_filename")
        if raw_status == "renamed" and (not isinstance(prev_fn, str) or not prev_fn.strip()):
            raise ValueError(f"pr_files_missing_previous_filename:{idx}")
        if isinstance(prev_fn, str) and prev_fn.strip():
            entries.append(GovernanceDiffEntry(path=prev_fn, change_type=ctype))
    return tuple(entries)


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
        proc = subprocess.run(
            ["git", "merge-base", "--all", b, h],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=rem,
            check=False,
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
            diff_entries = _api_files_to_diff_entries(file_entries)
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


def _default_get_pr_files(repo: str, pr_number: int, *, timeout: float = 30.0) -> list[dict[str, Any]]:
    try:
        proc = subprocess.run(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/pulls/{pr_number}/files?per_page=100"],
            capture_output=True,
            text=True,
            timeout=max(1.0, float(timeout)),
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise GovernanceTransientError(f"gh api pulls/{pr_number}/files failed: {exc}") from exc
    if proc.returncode != 0:
        err = (proc.stderr or "").strip()[:240]
        msg = f"gh api pulls/{pr_number}/files failed (rc={proc.returncode}): {err}"
        if is_transient_error(RuntimeError(msg)) or is_rate_limit_error(RuntimeError(msg)):
            raise GovernanceTransientError(msg)
        raise RuntimeError(msg)
    return _flatten_json_pages(proc.stdout)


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
            files = list(get_pr_files_fn(repo, pr_number))
            return check_pr_governance_paths_blocked(
                protected_patterns=patterns,
                file_entries=files,
                timeout=timeout,
            )
        if repo_root is not None and (Path(repo_root) / ".git").exists():
            return check_pr_governance_paths_blocked(
                protected_patterns=patterns,
                repo_root=Path(repo_root),
                base_sha=base_sha,
                head_sha=head_sha,
                pr_number=pr_number,
                timeout=timeout,
            )
        files = _default_get_pr_files(repo, pr_number, timeout=timeout)
        return check_pr_governance_paths_blocked(
            protected_patterns=patterns,
            file_entries=files,
            timeout=timeout,
        )
    except Exception as exc:
        if _is_transient_governance_exc(exc):
            return False, f"governance_path_unknown:{type(exc).__name__}:{exc}"
        return False, f"governance_path_check_failed:{type(exc).__name__}:{exc}"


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
        items = _flatten_json_pages(raw_c)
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
    if (True if require_signature is None else bool(require_signature)):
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


def _validate_nonempty_str_list(val: Any, key: str) -> Optional[str]:
    if not isinstance(val, list) or not all(isinstance(item, str) and item.strip() for item in val):
        return f"invalid {key}: expected list of non-empty strings"
    return None


def _read_and_check_baseline_freshness(
    path: Path,
    max_age_seconds: int,
    now_epoch: Optional[float],
    preloaded: Optional[tuple[dict[str, Any], float]] = None,
) -> tuple[Optional[dict[str, Any]], int, str]:
    if preloaded is not None:
        parsed, mtime = preloaded
    else:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None, 4, f"missing baseline digest at {path}"
        except OSError as exc:
            return None, 6, f"baseline digest lstat failed: {exc}"
        if st.st_size == 0:
            return None, 4, f"empty baseline digest at {path}"
        try:
            parsed = read_json_object_nofollow(path)
        except (OSError, StateIOError) as exc:
            return None, 6, f"invalid baseline digest JSON/file: {exc}"
        if parsed is None:
            return None, 4, f"missing baseline digest at {path}"
        mtime = st.st_mtime
    age = float(time.time() if now_epoch is None else now_epoch) - mtime
    if age > max_age_seconds:
        return None, 5, f"stale baseline digest ({int(age)}s > {max_age_seconds}s)"
    if age < -_MAX_FUTURE_MTIME_SKEW_SECONDS:
        return None, 5, f"future baseline digest mtime skew ({int(age)}s)"
    return parsed, 0, "ok"


def verify_repo_baseline_digest_json(
    digest_path: Path | str,
    *,
    expected_repo: str,
    expected_main_sha: Optional[str] = None,
    require_expected_sha: bool = True,
    max_age_seconds: int = 3600,
    now_epoch: Optional[float] = None,
    preloaded: Optional[tuple[dict[str, Any], float]] = None,
) -> tuple[int, str]:
    """Validate a per-repo baseline_digest.json with symlink refusal and anti-cross-repo binding.

    Exit codes mirror chatgpt_eval_dispatch:
      0=ok, 4=missing/empty, 5=stale/clock-skew, 6=invalid JSON/schema/symlink/config, 7=repo or SHA mismatch.
    """
    lo_age, hi_age = BASELINE_MAX_AGE_BOUNDS
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < lo_age or max_age_seconds > hi_age:
        return 6, f"invalid max_age_seconds={max_age_seconds!r} (expected [{lo_age}, {hi_age}])"
    exp_repo = str(expected_repo or "").strip().lower()
    if not REPO_PATTERN.fullmatch(exp_repo):
        return 6, f"invalid expected_repo={expected_repo!r}"
    parsed, code, reason = _read_and_check_baseline_freshness(
        Path(digest_path), max_age_seconds, now_epoch, preloaded=preloaded,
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
