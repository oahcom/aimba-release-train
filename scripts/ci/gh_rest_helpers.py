"""Git clone retry, REST PR enrichment fallback, and SHA->PR resolver helpers (Issue #10 Stage 4B)."""
from __future__ import annotations

import inspect
import json
import os
import random
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, Sequence, TypeVar

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("gh_rest_helpers", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.gh_rest_helpers") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.gh_rest_helpers"] = _mod
    if not hasattr(_scripts_ci_pkg, "gh_rest_helpers"):
        _scripts_ci_pkg.gh_rest_helpers = sys.modules["scripts.ci.gh_rest_helpers"]

from gh_rate_limit import is_rate_limit_error, is_transient_error

T = TypeVar("T")

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config",
    "--depth", "--filter", "--jobs", "-j", "--reference",
    "--reference-if-able", "--separate-git-dir", "--template", "-u", "--upload-pack",
})

_COMMIT_PR_CACHE: Dict[tuple[str, str], int | None] = {}
_COMMIT_PR_CACHE_STATS: Dict[str, int] = {"hits": 0, "misses": 0}


def clear_commit_pr_cache() -> None:
    """Clear the process-local (repo, commit_sha) -> PR number cache and stats."""
    _COMMIT_PR_CACHE.clear()
    _COMMIT_PR_CACHE_STATS["hits"] = 0
    _COMMIT_PR_CACHE_STATS["misses"] = 0


def get_commit_pr_cache_stats() -> Dict[str, int]:
    """Return a snapshot of process-local SHA->PR cache hits, misses, and size."""
    return {
        "hits": _COMMIT_PR_CACHE_STATS["hits"],
        "misses": _COMMIT_PR_CACHE_STATS["misses"],
        "size": len(_COMMIT_PR_CACHE),
    }


def _find_clone_dest_index(subargs: Sequence[str]) -> int | None:
    positional_indices: list[int] = []
    skip_next = False
    for idx in range(1, len(subargs)):
        arg = subargs[idx]
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            positional_indices.extend(range(idx + 1, len(subargs)))
            break
        if arg.startswith("-"):
            if "=" not in arg and arg in _CLONE_FLAGS_WITH_VALUE:
                skip_next = True
            continue
        positional_indices.append(idx)
    return positional_indices[-1] if len(positional_indices) >= 2 else None


def _extract_clone_dest(subargs: Sequence[str]) -> Path | None:
    idx = _find_clone_dest_index(subargs)
    return Path(subargs[idx]) if idx is not None else None


def _invoke_clone(operation: Callable[..., T], subargs: Sequence[str]) -> T:
    if len(inspect.signature(operation).parameters) >= 1:
        return operation(subargs)
    return operation()


def run_git_clone_with_retry_impl(
    subargs: Sequence[str],
    operation: Callable[..., T],
    *,
    retry_fn: Callable[..., T],
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Retry transient git clone failures in an exclusive staging dir and atomically replace dest."""
    dest_idx = _find_clone_dest_index(subargs)
    if dest_idx is None:
        return _invoke_clone(operation, subargs)
    dest = Path(subargs[dest_idx])
    if dest.is_symlink():
        return _invoke_clone(operation, subargs)
    existed_before = dest.exists()
    was_empty_before = existed_before and dest.is_dir() and not any(dest.iterdir())
    if (existed_before and not was_empty_before) or not dest.parent.is_dir():
        return _invoke_clone(operation, subargs)

    def _attempt() -> T:
        staging_dir = Path(tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        staging_subargs = list(subargs)
        staging_subargs[dest_idx] = str(staging_dir)
        try:
            result = _invoke_clone(operation, staging_subargs)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            os.replace(staging_dir, dest)
            return result
        finally:
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=False)

    return retry_fn(
        _attempt,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
    )


def _collect_paginated_items(payload: Any, key: str, *, label: str) -> list[Any]:
    if isinstance(payload, dict):
        pages: list[Any] = [payload]
    elif isinstance(payload, list):
        pages = payload
    else:
        raise ValueError(f"Malformed REST {label} response")
    items: list[Any] = []
    for page in pages:
        if not isinstance(page, dict):
            raise ValueError(f"Malformed REST {label} page")
        raw = page.get(key, [])
        if not isinstance(raw, list):
            raise ValueError(f"Malformed REST {label} {key} list")
        items.extend(raw)
    return items


def enrich_pr_via_rest(
    repo: str,
    pr_number: int,
    run_fn: Callable[[Sequence[str]], str],
) -> Dict[str, Any]:
    """Fetch PR enrichment through single-attempt REST calls after transient GraphQL failure."""
    pull = json.loads(run_fn(["gh", "api", f"repos/{repo}/pulls/{pr_number}"]))
    head_sha = str(((pull.get("head") or {}).get("sha")) or "").strip()
    if not head_sha:
        raise ValueError(f"REST PR response for #{pr_number} has no head SHA")
    check_runs_payload = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100",
    ]))
    check_runs = _collect_paginated_items(check_runs_payload, "check_runs", label=f"check-runs for #{pr_number}")
    statuses_payload = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/commits/{head_sha}/status?per_page=100",
    ]))
    statuses = _collect_paginated_items(statuses_payload, "statuses", label=f"status for #{pr_number}")
    pages = json.loads(run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/issues/{pr_number}/comments?per_page=100",
    ]))
    rollup = [
        {"name": check.get("name"), "conclusion": check.get("conclusion"), "state": check.get("status")}
        for check in check_runs
    ]
    rollup.extend(
        {"context": status.get("context"), "state": status.get("state")}
        for status in statuses
    )
    if not isinstance(pages, list):
        raise ValueError(f"Malformed REST comments response for PR #{pr_number}")
    comments = [
        comment
        for page in pages
        for comment in (page if isinstance(page, list) else [page])
    ]
    return {
        "headRefOid": head_sha,
        "statusCheckRollup": rollup,
        "comments": [{"body": comment.get("body") or ""} for comment in comments],
    }


def enrich_pr_with_rest_fallback(
    graphql_fn: Callable[[], str],
    rest_fallback_fn: Callable[[], Dict[str, Any]],
    *,
    is_rate_limit_error_fn: Callable[[BaseException], bool] = is_rate_limit_error,
    is_transient_error_fn: Callable[[BaseException], bool] = is_transient_error,
) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on transient errors.

    Rate-limit errors are re-raised immediately without triggering 4x REST calls.
    """
    try:
        return json.loads(graphql_fn())
    except Exception as original_exc:
        if is_rate_limit_error_fn(original_exc) or not is_transient_error_fn(original_exc):
            raise
        try:
            return rest_fallback_fn()
        except Exception:
            raise original_exc


def _flatten_paginated_commit_pulls(pages: list[Any], *, commit_sha: str) -> list[Dict[str, Any]]:
    items: list[Dict[str, Any]] = []
    for page in pages:
        for entry in page:
            if not isinstance(entry, dict):
                raise ValueError(f"Malformed commit-pulls entry for {commit_sha}: expected object")
            items.append(entry)
    return items


def _flatten_commit_pulls_payload(payload: Any, *, commit_sha: str) -> list[Dict[str, Any]]:
    """Flatten single-page or --slurp paginated commit-pulls JSON strictly."""
    if not isinstance(payload, list):
        raise ValueError(f"Malformed commit-pulls response for {commit_sha}: expected list")
    if not payload:
        return []
    if all(isinstance(page, list) for page in payload):
        return _flatten_paginated_commit_pulls(payload, commit_sha=commit_sha)
    if all(isinstance(entry, dict) for entry in payload):
        return list(payload)
    raise ValueError(f"Malformed commit-pulls response for {commit_sha}: mixed or invalid elements")


def _validate_repo_and_sha(repo: str, commit_sha: str) -> tuple[str, str]:
    repo_clean = str(repo or "").strip()
    if not _REPO_RE.fullmatch(repo_clean) or any(part in (".", "..") for part in repo_clean.split("/")):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    sha_clean = str(commit_sha or "").strip()
    if not _HEX40_RE.fullmatch(sha_clean):
        raise ValueError(f"Invalid commit SHA: {commit_sha!r}")
    return repo_clean, sha_clean


def _match_merged_pr_numbers(
    entries: list[Dict[str, Any]],
    *,
    target_sha: str,
    sha_clean: str,
) -> int | None:
    matched_numbers: set[int] = set()
    for pr in entries:
        merged_at = pr.get("merged_at")
        if not isinstance(merged_at, str) or not merged_at.strip():
            continue
        merge_commit_sha = pr.get("merge_commit_sha")
        if not isinstance(merge_commit_sha, str) or merge_commit_sha.strip().lower() != target_sha:
            continue
        number = pr.get("number")
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            raise ValueError(f"Invalid merged PR number for commit {sha_clean}: {number!r}")
        matched_numbers.add(number)

    if not matched_numbers:
        return None
    if len(matched_numbers) > 1:
        raise ValueError(f"Ambiguous merged PRs for commit {sha_clean}: {sorted(matched_numbers)}")
    return next(iter(matched_numbers))


def resolve_pr_number_by_commit_sha_impl(
    repo: str,
    commit_sha: str,
    run_fn: Callable[[Sequence[str]], str],
    *,
    retry_fn: Callable[..., str],
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
    use_cache: bool = True,
    cache: Dict[tuple[str, str], int | None] | None = None,
    max_rate_limit_wait_seconds: float | None = None,
    clock_fn: Callable[[], float] = time.time,
    rate_limit_query_fn: Callable[[], Dict[str, Any]] | None = None,
    log_fn: Callable[[str], None] | None = None,
) -> int | None:
    """Resolve the unique merged PR whose merge_commit_sha matches commit_sha."""
    repo_clean, sha_clean = _validate_repo_and_sha(repo, commit_sha)
    target_sha = sha_clean.lower()
    cache_key = (repo_clean.lower(), target_sha)
    active_cache = cache if cache is not None else (_COMMIT_PR_CACHE if use_cache else None)
    if active_cache is not None and cache_key in active_cache:
        if cache is None:
            _COMMIT_PR_CACHE_STATS["hits"] += 1
        return active_cache[cache_key]

    cmd = [
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo_clean}/commits/{sha_clean}/pulls?per_page=100",
    ]
    raw = retry_fn(
        lambda: run_fn(cmd),
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
        rand_fn=rand_fn,
        max_rate_limit_wait_seconds=max_rate_limit_wait_seconds,
        clock_fn=clock_fn,
        rate_limit_query_fn=rate_limit_query_fn,
        log_fn=log_fn,
    )
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed commit-pulls JSON for {sha_clean}: {exc}") from exc

    entries = _flatten_commit_pulls_payload(payload, commit_sha=sha_clean)
    resolved = _match_merged_pr_numbers(entries, target_sha=target_sha, sha_clean=sha_clean)
    if active_cache is not None:
        active_cache[cache_key] = resolved
        if cache is None:
            _COMMIT_PR_CACHE_STATS["misses"] += 1
    return resolved
