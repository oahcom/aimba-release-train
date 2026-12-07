#!/usr/bin/env python3
"""Bounded transient-retry helpers for read-only GitHub CLI and git network calls."""
from __future__ import annotations

import inspect
import json
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from datetime import timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, TypeVar

T = TypeVar("T")

_TRANSIENT_PATTERNS = (
    re.compile(r"\bhttp\s*(?:502|503|504)\b", re.IGNORECASE),
    re.compile(r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b", re.IGNORECASE),
    re.compile(r"\b503\s+service\s+unavailable\b", re.IGNORECASE),
    re.compile(r"\b504\s+gateway\s+timeout\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s:\"'])(?:unexpected\s+)?eof(?:\s|$|[\"',.])", re.IGNORECASE),
    re.compile(r"\b(?:connection\s+reset(?:\s+by\s+peer)?|connection\s+refused|broken\s+pipe)\b", re.IGNORECASE),
    re.compile(r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b", re.IGNORECASE),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\s+(?:error|reset|closed)|remote\s+error:\s*tls:|bad\s+record\s+mac)\b", re.IGNORECASE),
)

_RATE_LIMIT_INDICATORS = re.compile(
    r"\b(?:rate[ -]?limit|too\s+many\s+requests|abuse\s+detection)\b",
    re.IGNORECASE,
)

_SECONDARY_RATE_LIMIT_RE = re.compile(
    r"\b(?:secondary\s+rate[ -]?limit|abuse\s+detection|http\s*429|429\s+too\s+many\s+requests)\b",
    re.IGNORECASE,
)

_RETRY_AFTER_RE = re.compile(
    r"(?:^|[\r\n,;(\s])retry-after\s*[:=]\s*([^\r\n;)]+)",
    re.IGNORECASE,
)

_RATELIMIT_REMAINING_RE = re.compile(
    r"(?:^|[\r\n,;(\s])x-ratelimit-remaining\s*[:=]\s*(\d+)\b",
    re.IGNORECASE,
)

_RATELIMIT_RESET_RE = re.compile(
    r"(?:^|[\r\n,;(\s])x-ratelimit-reset\s*[:=]\s*(\d+)\b",
    re.IGNORECASE,
)

_RATELIMIT_RESOURCE_RE = re.compile(
    r"(?:^|[\r\n,;(\s])x-ratelimit-resource\s*[:=]\s*([A-Za-z0-9_-]+)\b",
    re.IGNORECASE,
)


class RateLimitExhaustedError(RuntimeError):
    """Raised when GitHub API rate-limit budget is exhausted or reset exceeds wait cap."""

    def __init__(
        self,
        message: str,
        *,
        retry_after_seconds: Optional[float] = None,
        reset_epoch: Optional[int] = None,
        remaining: Optional[int] = None,
        resource: Optional[str] = None,
        is_secondary: bool = False,
    ) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds
        self.reset_epoch = reset_epoch
        self.remaining = remaining
        self.resource = resource
        self.is_secondary = is_secondary


def is_rate_limit_error(exc: BaseException) -> bool:
    """Return True when exc represents a GitHub 403/429 rate-limit or secondary limit error."""
    if isinstance(exc, RateLimitExhaustedError):
        return True
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message) or _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    return bool(_RATE_LIMIT_INDICATORS.search(message))


def parse_rate_limit_hints(
    message: str,
    *,
    now_epoch: Optional[float] = None,
) -> Dict[str, Any]:
    """Parse Retry-After and X-RateLimit-* hints from an error message or header dump."""
    text = str(message or "")
    now = float(time.time() if now_epoch is None else now_epoch)
    retry_after_seconds: Optional[float] = None
    retry_match = _RETRY_AFTER_RE.search(text)
    if retry_match:
        raw_val = retry_match.group(1).strip()
        num_match = re.match(r"^(\d+(?:\.\d+)?)\b", raw_val)
        if num_match:
            retry_after_seconds = max(0.0, float(num_match.group(1)))
        else:
            try:
                dt = parsedate_to_datetime(raw_val)
                if dt is not None:
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    retry_after_seconds = max(0.0, dt.timestamp() - now)
            except (TypeError, ValueError, OverflowError):
                retry_after_seconds = None

    remaining: Optional[int] = None
    rem_match = _RATELIMIT_REMAINING_RE.search(text)
    if rem_match:
        remaining = int(rem_match.group(1))

    reset_epoch: Optional[int] = None
    reset_match = _RATELIMIT_RESET_RE.search(text)
    if reset_match:
        reset_epoch = int(reset_match.group(1))

    resource: Optional[str] = None
    res_match = _RATELIMIT_RESOURCE_RE.search(text)
    if res_match:
        resource = res_match.group(1).strip().lower()

    return {
        "retry_after_seconds": retry_after_seconds,
        "remaining": remaining,
        "reset_epoch": reset_epoch,
        "resource": resource,
        "is_secondary": bool(_SECONDARY_RATE_LIMIT_RE.search(text)),
    }


def probe_github_rate_limit(
    run_fn: Callable[[Sequence[str]], str],
    *,
    resource: str = "core",
) -> Optional[Dict[str, Any]]:
    """Query the free GitHub /rate_limit endpoint (0 quota cost) for remaining/reset."""
    try:
        raw = run_fn(["gh", "api", "rate_limit"])
        payload = json.loads(raw)
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    resources = payload.get("resources")
    bucket = resources.get(resource) if isinstance(resources, dict) else None
    if not isinstance(bucket, dict):
        return None
    remaining = bucket.get("remaining")
    reset_epoch = bucket.get("reset")
    limit = bucket.get("limit")
    if not isinstance(remaining, int) or isinstance(remaining, bool):
        return None
    if not isinstance(reset_epoch, int) or isinstance(reset_epoch, bool):
        return None
    return {
        "resource": resource,
        "remaining": remaining,
        "reset_epoch": reset_epoch,
        "limit": limit if isinstance(limit, int) and not isinstance(limit, bool) else None,
    }


def check_rate_limit_budget(
    run_fn: Callable[[Sequence[str]], str],
    *,
    resource: str = "core",
    min_remaining: int = 100,
    max_wait_seconds: float = 90.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
) -> Optional[Dict[str, Any]]:
    """Guard against starting a GitHub API burst with exhausted quota.

    Queries the free `/rate_limit` endpoint. If remaining quota is below
    `min_remaining`, sleeps until `reset_epoch + 1s` when within `max_wait_seconds`,
    or raises `RateLimitExhaustedError` cleanly to avoid a 403 restart storm.
    """
    if min_remaining < 0:
        raise ValueError("min_remaining must be >= 0")
    snapshot = probe_github_rate_limit(run_fn, resource=resource)
    if snapshot is None:
        return None
    remaining = snapshot["remaining"]
    reset_epoch = snapshot["reset_epoch"]
    if remaining >= min_remaining:
        return snapshot
    wait_seconds = max(0.0, float(reset_epoch) - float(now_fn())) + 1.0
    if wait_seconds > max_wait_seconds:
        raise RateLimitExhaustedError(
            f"GitHub {resource} rate-limit budget too low (remaining={remaining} < {min_remaining}); "
            f"reset in {wait_seconds:.1f}s exceeds max_wait_seconds={max_wait_seconds:.1f}s",
            retry_after_seconds=wait_seconds,
            reset_epoch=reset_epoch,
            remaining=remaining,
            resource=resource,
            is_secondary=False,
        )
    if wait_seconds > 0:
        sleep_fn(wait_seconds)
    return snapshot

_NON_TRANSIENT_CERT_ERROR = re.compile(
    r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b",
    re.IGNORECASE,
)

_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(
    r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable)\b",
    re.IGNORECASE,
)

_NON_404_HTTP_STATUS = re.compile(r"\bhttp\s*(?!404\b)[45]\d{2}\b", re.IGNORECASE)

_NOT_FOUND_PATTERNS = (
    re.compile(r"\bhttp\s*404\b", re.IGNORECASE),
    re.compile(r"\b404\s+not\s+found\b", re.IGNORECASE),
    re.compile(r"\bnot\s+found\b", re.IGNORECASE),
)

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config",
    "--depth", "--filter", "--jobs", "-j", "--reference",
    "--reference-if-able", "--separate-git-dir", "--template", "-u", "--upload-pack",
})


def is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network, gateway, or GitHub rate-limit failures."""
    if isinstance(exc, RateLimitExhaustedError):
        return False
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message):
        return False
    if _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    if re.search(r"\bhttp\s*403\b", message, re.IGNORECASE):
        return bool(_RATE_LIMIT_INDICATORS.search(message))
    if _RATE_LIMIT_INDICATORS.search(message):
        return True
    return any(pat.search(message) for pat in _TRANSIENT_PATTERNS)


def is_not_found_error(message: str) -> bool:
    """Return True only when an error string indicates 404/Not Found without 5xx/4xx/transient errors."""
    text = (message or "").strip()
    if not text:
        return False
    if _NON_404_HTTP_STATUS.search(text) or is_transient_error(RuntimeError(text)):
        return False
    return any(pat.search(text) for pat in _NOT_FOUND_PATTERNS)


def run_with_transient_retry(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
    rate_limit_max_wait_seconds: float = 90.0,
    secondary_rate_limit_backoff_seconds: float = 15.0,
    rate_limit_probe: Optional[Callable[[], Optional[Mapping[str, Any]]]] = None,
    now_fn: Callable[[], float] = time.time,
) -> T:
    """Execute operation with bounded exponential backoff + jitter and rate-limit guard."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    if rate_limit_max_wait_seconds < 0:
        raise ValueError("rate_limit_max_wait_seconds must be >= 0")
    if secondary_rate_limit_backoff_seconds < 0:
        raise ValueError("secondary_rate_limit_backoff_seconds must be >= 0")
    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if isinstance(exc, RateLimitExhaustedError):
                raise
            if not is_transient_error(exc):
                raise
            base_delay = backoff_seconds * (2 ** attempt)
            jitter = base_delay * jitter_ratio * max(0.0, min(1.0, float(rand_fn()))) if jitter_ratio > 0 else 0.0
            delay = base_delay + jitter

            if is_rate_limit_error(exc):
                now_epoch = float(now_fn())
                hints = parse_rate_limit_hints(str(exc), now_epoch=now_epoch)
                retry_after = hints["retry_after_seconds"]
                reset_epoch = hints["reset_epoch"]
                remaining = hints["remaining"]
                resource = hints["resource"]
                is_secondary = bool(hints["is_secondary"])

                if retry_after is None and reset_epoch is None and rate_limit_probe is not None:
                    try:
                        probed = rate_limit_probe()
                    except Exception:
                        probed = None
                    if isinstance(probed, Mapping):
                        if isinstance(probed.get("remaining"), int) and not isinstance(probed.get("remaining"), bool):
                            remaining = probed["remaining"]
                        raw_reset = probed.get("reset_epoch", probed.get("reset"))
                        if isinstance(raw_reset, int) and not isinstance(raw_reset, bool):
                            reset_epoch = raw_reset
                        if isinstance(probed.get("resource"), str) and probed["resource"].strip():
                            resource = probed["resource"].strip().lower()

                required_wait: Optional[float] = None
                if retry_after is not None:
                    required_wait = retry_after
                elif reset_epoch is not None and (remaining is None or remaining <= 0):
                    required_wait = max(0.0, float(reset_epoch) - now_epoch) + 1.0
                elif is_secondary and secondary_rate_limit_backoff_seconds > 0:
                    sec_base = secondary_rate_limit_backoff_seconds * (2 ** attempt)
                    sec_jitter = (
                        sec_base * jitter_ratio * max(0.0, min(1.0, float(rand_fn())))
                        if jitter_ratio > 0
                        else 0.0
                    )
                    required_wait = sec_base + sec_jitter

                if required_wait is not None and required_wait > rate_limit_max_wait_seconds:
                    raise RateLimitExhaustedError(
                        f"GitHub API rate limit wait ({required_wait:.1f}s) exceeds cap "
                        f"({rate_limit_max_wait_seconds:.1f}s): {exc}",
                        retry_after_seconds=required_wait,
                        reset_epoch=reset_epoch,
                        remaining=remaining,
                        resource=resource,
                        is_secondary=is_secondary,
                    ) from exc

                if attempt + 1 >= attempts:
                    raise RateLimitExhaustedError(
                        f"GitHub API rate limit persisted after {attempts} attempt(s): {exc}",
                        retry_after_seconds=required_wait,
                        reset_epoch=reset_epoch,
                        remaining=remaining,
                        resource=resource,
                        is_secondary=is_secondary,
                    ) from exc

                if required_wait is not None:
                    delay = max(delay, required_wait)
                sleep_fn(delay)
                continue

            if attempt + 1 >= attempts:
                raise
            sleep_fn(delay)
    raise AssertionError("unreachable retry loop")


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


def run_git_clone_with_retry(
    subargs: Sequence[str],
    operation: Callable[..., T],
    *,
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

    return run_with_transient_retry(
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
) -> Any:
    """Run GraphQL PR enrichment and fall back to REST once on transient errors."""
    try:
        return json.loads(graphql_fn())
    except Exception as original_exc:
        allow_rest_fallback = is_transient_error(original_exc) or (
            isinstance(original_exc, RateLimitExhaustedError)
            and original_exc.resource != "core"
            and not original_exc.is_secondary
        )
        if not allow_rest_fallback:
            raise
        try:
            return rest_fallback_fn()
        except Exception:
            raise original_exc


def _flatten_commit_pulls_payload(payload: Any, *, commit_sha: str) -> list[Dict[str, Any]]:
    """Flatten single-page or --slurp paginated commit-pulls JSON strictly."""
    if not isinstance(payload, list):
        raise ValueError(f"Malformed commit-pulls response for {commit_sha}: expected list")
    if not payload:
        return []
    if all(isinstance(page, list) for page in payload):
        items: list[Dict[str, Any]] = []
        for page in payload:
            for entry in page:
                if not isinstance(entry, dict):
                    raise ValueError(f"Malformed commit-pulls entry for {commit_sha}: expected object")
                items.append(entry)
        return items
    if all(isinstance(entry, dict) for entry in payload):
        return list(payload)
    raise ValueError(f"Malformed commit-pulls response for {commit_sha}: mixed or invalid elements")


def resolve_pr_number_by_commit_sha(
    repo: str,
    commit_sha: str,
    run_fn: Callable[[Sequence[str]], str],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
) -> int | None:
    """Resolve the unique merged PR whose merge_commit_sha matches commit_sha.

    Uses paginated GitHub REST `/repos/{repo}/commits/{sha}/pulls` with bounded
    transient retry. Returns:
      - int: the sole merged PR whose `merge_commit_sha` equals `commit_sha`
      - None: when the API response is valid and 0 merged PRs match `commit_sha`
    Raises ValueError on invalid SHA/repo, malformed JSON/structure, invalid PR
    number, or >1 distinct merged PRs matching `commit_sha`.
    """
    repo_clean = str(repo or "").strip()
    if not _REPO_RE.fullmatch(repo_clean) or any(part in (".", "..") for part in repo_clean.split("/")):
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    sha_clean = str(commit_sha or "").strip()
    if not _HEX40_RE.fullmatch(sha_clean):
        raise ValueError(f"Invalid commit SHA: {commit_sha!r}")

    cmd = [
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo_clean}/commits/{sha_clean}/pulls?per_page=100",
    ]
    raw = run_with_transient_retry(
        lambda: run_fn(cmd),
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
        rand_fn=rand_fn,
    )
    try:
        payload = json.loads(raw)
    except Exception as exc:
        raise ValueError(f"Malformed commit-pulls JSON for {sha_clean}: {exc}") from exc

    entries = _flatten_commit_pulls_payload(payload, commit_sha=sha_clean)
    target_sha = sha_clean.lower()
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
        raise ValueError(
            f"Ambiguous merged PRs for commit {sha_clean}: {sorted(matched_numbers)}"
        )
    return next(iter(matched_numbers))
