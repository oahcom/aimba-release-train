#!/usr/bin/env python3
"""GitHub Actions cache pagination, protected-ref filtering, LRU planning, and retryable deletion."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import time
from typing import Callable, Mapping, Sequence

from local_ci_checks import build_subprocess_env

DEFAULT_CACHE_MIN_AGE_HOURS = 24.0
DEFAULT_CACHE_TARGET_GB = 7.5
BYTES_PER_GB = 1024 ** 3
CACHE_API_PER_PAGE = 100
CACHE_API_MAX_PAGES = 100
CACHE_API_MAX_ATTEMPTS = 3
CACHE_API_BACKOFF_BASE_SECONDS = 1.0

_TRANSIENT_HTTP_RE = re.compile(r"\b(?:429|500|502|503|504)\b")
_NOT_FOUND_HTTP_RE = re.compile(r"\b404\b|\bnot found\b", re.IGNORECASE)
_TRANSIENT_MARKERS = (
    "rate limit",
    "secondary rate limit",
    "timed out",
    "timeout",
    "connection reset",
    "connection refused",
    "temporary failure",
    "temporarily unavailable",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "eof",
    "tls handshake",
)


def is_protected_cache_ref(ref: object) -> bool:
    """Protect refs/heads/main, refs/heads/release/*, and missing/unknown refs (fail-closed)."""
    if not isinstance(ref, str) or not ref.strip():
        return True
    return ref == "refs/heads/main" or ref.startswith("refs/heads/release/")


def parse_iso_epoch(raw: object) -> float | None:
    """Parse an ISO-8601 UTC timestamp string into epoch seconds, or None on error."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _is_not_found_error(detail: str) -> bool:
    return bool(_NOT_FOUND_HTTP_RE.search(detail))


def _is_transient_gh_error(returncode: int, detail: str) -> bool:
    if returncode == 124 or _TRANSIENT_HTTP_RE.search(detail):
        return True
    lowered = detail.lower()
    return any(marker in lowered for marker in _TRANSIENT_MARKERS)


def _run_gh_api_once(
    cmd: list[str], *, env: dict[str, str], timeout: int, label: str
) -> tuple[bool, int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        return False, 124, "", f"{label} timed out after {exc.timeout}s"
    except OSError as exc:
        return False, 127, "", f"{label} failed to execute: {exc}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or f"exit_code={proc.returncode}"
        return False, proc.returncode, "", detail
    return True, 0, proc.stdout, ""


def _run_gh_api_with_retry(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    label: str,
    max_attempts: int = CACHE_API_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] = time.sleep,
    treat_404_as_absent: bool = False,
) -> tuple[bool, int, str, str]:
    attempts = max(1, max_attempts)
    last_rc, last_detail = 1, ""
    for attempt in range(1, attempts + 1):
        ok, rc, stdout, detail = _run_gh_api_once(cmd, env=env, timeout=timeout, label=label)
        if ok:
            return True, 0, stdout, ""
        if treat_404_as_absent and rc not in (124, 127) and _is_not_found_error(detail):
            return True, 0, "", "already_absent"
        last_rc, last_detail = rc, detail
        if attempt >= attempts or rc == 127 or not _is_transient_gh_error(rc, detail):
            return False, last_rc, "", last_detail
        sleep_fn(CACHE_API_BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)))
    return False, last_rc, "", last_detail


def _parse_cache_page(endpoint: str, stdout: str) -> list[dict]:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh api {endpoint} returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("actions_caches"), list):
        raise RuntimeError(f"gh api {endpoint} returned unexpected payload shape")
    return [item for item in payload["actions_caches"] if isinstance(item, dict)]


def _merge_cache_page(caches: list[dict], seen_ids: set[int], page_items: Sequence[dict]) -> None:
    for item in page_items:
        cid = item.get("id")
        if isinstance(cid, int) and cid in seen_ids:
            continue
        if isinstance(cid, int):
            seen_ids.add(cid)
        caches.append(item)


def list_actions_caches(
    repo: str,
    *,
    timeout_seconds: int = 60,
    max_attempts: int = CACHE_API_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> list[dict]:
    """Paginate GitHub Actions caches via gh api with bounded retry; fail closed on truncation."""
    env = build_subprocess_env({})
    per_call_timeout = min(max(1, timeout_seconds), 60)
    caches: list[dict] = []
    seen_ids: set[int] = set()
    for page in range(1, CACHE_API_MAX_PAGES + 1):
        endpoint = f"repos/{repo}/actions/caches?per_page={CACHE_API_PER_PAGE}&page={page}"
        ok, rc, stdout, detail = _run_gh_api_with_retry(
            ["gh", "api", endpoint],
            env=env, timeout=per_call_timeout, label=f"gh api {endpoint}",
            max_attempts=max_attempts, sleep_fn=sleep_fn,
        )
        if not ok:
            prefix = f"gh api {endpoint} failed (rc={rc}): " if not detail.startswith("gh api ") else ""
            raise RuntimeError(f"{prefix}{detail}")
        page_items = _parse_cache_page(endpoint, stdout)
        _merge_cache_page(caches, seen_ids, page_items)
        if len(page_items) < CACHE_API_PER_PAGE:
            return caches
    raise RuntimeError(
        f"gh api repos/{repo}/actions/caches reached CACHE_API_MAX_PAGES={CACHE_API_MAX_PAGES} "
        f"with a full last page ({CACHE_API_PER_PAGE} items); refusing to silently truncate"
    )


def delete_actions_cache(
    repo: str,
    cache_id: int,
    *,
    timeout_seconds: int = 60,
    max_attempts: int = CACHE_API_MAX_ATTEMPTS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, int, str]:
    """Delete a single GitHub Actions cache entry by ID with bounded retry; 404 -> already_absent."""
    env = build_subprocess_env({})
    per_call_timeout = min(max(1, timeout_seconds), 60)
    endpoint = f"repos/{repo}/actions/caches/{cache_id}"
    ok, rc, _, detail = _run_gh_api_with_retry(
        ["gh", "api", "-X", "DELETE", endpoint],
        env=env, timeout=per_call_timeout, label=f"gh api DELETE {endpoint}",
        max_attempts=max_attempts, sleep_fn=sleep_fn, treat_404_as_absent=True,
    )
    return ok, rc, detail


def _build_unprotected_entry(
    item: Mapping[str, object], size_bytes: int, now_epoch: float
) -> tuple[bool, float, int, dict] | None:
    cid = item.get("id")
    if not isinstance(cid, int):
        return None
    last_ts = parse_iso_epoch(item.get("last_accessed_at"))
    created_ts = parse_iso_epoch(item.get("created_at"))
    effective_ts = last_ts if last_ts is not None else created_ts
    age_hours = round(max(0.0, (now_epoch - effective_ts) / 3600.0), 2) if effective_ts is not None else None
    entry = {
        "id": cid, "ref": str(item.get("ref")), "key": str(item.get("key") or ""),
        "size_in_bytes": size_bytes, "size_mib": round(size_bytes / (1024.0 * 1024.0), 2),
        "last_accessed_at": item.get("last_accessed_at"), "created_at": item.get("created_at"),
        "age_hours": age_hours, "_effective_ts": effective_ts,
    }
    sort_ts = effective_ts if effective_ts is not None else float("inf")
    return (effective_ts is None, sort_ts, cid, entry)


def _select_prune_candidates(
    unprotected_entries: Sequence[tuple[bool, float, int, dict]],
    *,
    total_bytes: int,
    now_epoch: float,
    min_age_hours: float,
    target_bytes: int,
) -> tuple[list[dict], int, int, int]:
    min_age_seconds = min_age_hours * 3600.0
    candidates: list[dict] = []
    remaining: list[dict] = []
    expired_age_count = 0
    reclaim_bytes = 0

    for _, _, _, entry in unprotected_entries:
        eff_ts = entry["_effective_ts"]
        if eff_ts is not None and (now_epoch - eff_ts) >= min_age_seconds:
            out_entry = {k: v for k, v in entry.items() if k != "_effective_ts"}
            out_entry["reason"] = "expired_age"
            candidates.append(out_entry)
            reclaim_bytes += entry["size_in_bytes"]
            expired_age_count += 1
        else:
            remaining.append(entry)

    lru_trim_count = 0
    projected = total_bytes - reclaim_bytes
    for entry in remaining:
        if projected <= target_bytes:
            break
        out_entry = {k: v for k, v in entry.items() if k != "_effective_ts"}
        out_entry["reason"] = "lru_target_trim"
        candidates.append(out_entry)
        reclaim_bytes += entry["size_in_bytes"]
        projected -= entry["size_in_bytes"]
        lru_trim_count += 1

    return candidates, expired_age_count, lru_trim_count, reclaim_bytes


def plan_cache_prune(
    caches: Sequence[Mapping[str, object]],
    *,
    now_epoch: float,
    min_age_hours: float = DEFAULT_CACHE_MIN_AGE_HOURS,
    target_gb: float = DEFAULT_CACHE_TARGET_GB,
) -> dict:
    """Select unprotected caches for pruning by age (>= min_age_hours) and LRU down to target_gb."""
    total_bytes = protected_count = protected_bytes = unprotected_count = unprotected_bytes = 0
    unprotected_entries: list[tuple[bool, float, int, dict]] = []

    for item in caches:
        raw_size = item.get("size_in_bytes")
        size_bytes = raw_size if isinstance(raw_size, int) and raw_size > 0 else 0
        total_bytes += size_bytes
        if is_protected_cache_ref(item.get("ref")):
            protected_count += 1
            protected_bytes += size_bytes
            continue
        unprotected_count += 1
        unprotected_bytes += size_bytes
        row = _build_unprotected_entry(item, size_bytes, now_epoch)
        if row is not None:
            unprotected_entries.append(row)

    unprotected_entries.sort(key=lambda row: (row[0], row[1], row[2]))
    target_bytes = int(round(target_gb * BYTES_PER_GB))
    candidates, expired_age_count, lru_trim_count, reclaim_bytes = _select_prune_candidates(
        unprotected_entries,
        total_bytes=total_bytes, now_epoch=now_epoch,
        min_age_hours=min_age_hours, target_bytes=target_bytes,
    )
    projected_remaining_bytes = total_bytes - reclaim_bytes
    return {
        "total_caches": len(caches), "total_bytes": total_bytes,
        "total_gb": round(total_bytes / BYTES_PER_GB, 3),
        "protected_caches": protected_count, "protected_bytes": protected_bytes,
        "protected_gb": round(protected_bytes / BYTES_PER_GB, 3),
        "unprotected_caches": unprotected_count, "unprotected_bytes": unprotected_bytes,
        "unprotected_gb": round(unprotected_bytes / BYTES_PER_GB, 3),
        "min_age_hours": min_age_hours, "target_gb": target_gb, "target_bytes": target_bytes,
        "candidate_count": len(candidates), "expired_age_count": expired_age_count,
        "lru_target_trim_count": lru_trim_count, "reclaim_bytes": reclaim_bytes,
        "reclaim_gb": round(reclaim_bytes / BYTES_PER_GB, 3),
        "projected_remaining_bytes": projected_remaining_bytes,
        "projected_remaining_gb": round(projected_remaining_bytes / BYTES_PER_GB, 3),
        "target_reached": projected_remaining_bytes <= target_bytes,
        "candidates": candidates,
    }


def apply_cache_deletions(
    candidates: Sequence[dict],
    *,
    repo: str,
    timeout: int,
    deleter: Callable[..., tuple[bool, int, str]],
) -> tuple[list[int], int, list[int], list[dict]]:
    """Apply deletion for planned unprotected cache candidates; classify 404 as already_absent."""
    deleted_ids: list[int] = []
    deleted_bytes = 0
    already_absent_ids: list[int] = []
    failed_deletes: list[dict] = []
    for cand in candidates:
        if is_protected_cache_ref(cand.get("ref")):
            continue
        ok, rc_del, detail = deleter(repo, cand["id"], timeout)
        if ok and detail == "already_absent":
            already_absent_ids.append(cand["id"])
        elif ok:
            deleted_ids.append(cand["id"])
            deleted_bytes += cand["size_in_bytes"]
        else:
            failed_deletes.append({
                "id": cand["id"], "ref": cand["ref"], "exit_code": rc_del, "error": detail,
            })
    return deleted_ids, deleted_bytes, already_absent_ids, failed_deletes


def emit_cache_prune_lines(report: dict) -> None:
    """Render human-readable cache-prune summary lines to stdout."""
    plan = report["plan"]
    print(
        f"  [cache] repo={report.get('repo', '')} total={plan['total_caches']} ({plan['total_gb']:.3f} GiB) "
        f"protected={plan['protected_caches']} ({plan['protected_gb']:.3f} GiB) "
        f"unprotected={plan['unprotected_caches']} ({plan['unprotected_gb']:.3f} GiB)"
    )
    print(
        f"  [prune] candidates={plan['candidate_count']} "
        f"(expired_age={plan['expired_age_count']}, lru_trim={plan['lru_target_trim_count']}) "
        f"reclaim={plan['reclaim_gb']:.3f} GiB projected_remaining={plan['projected_remaining_gb']:.3f} GiB "
        f"target={plan['target_gb']:.2f} GiB target_reached={plan['target_reached']}"
    )
    if not report.get("dry_run"):
        print(
            f"  [apply] deleted={report.get('deleted_count', 0)} ({report.get('deleted_gb', 0.0):.3f} GiB) "
            f"already_absent={report.get('already_absent_count', 0)} failed={report.get('failed_count', 0)}"
        )
    for cand in plan.get("candidates", [])[:25]:
        age_str = f"{cand['age_hours']:.1f}h" if cand.get("age_hours") is not None else "n/a"
        print(
            f"    - id={cand['id']} ref={cand['ref']} size={cand['size_mib']:.1f}MiB "
            f"age={age_str} reason={cand['reason']} key={cand['key'][:60]}"
        )
    extra_cands = len(plan.get("candidates", [])) - 25
    if extra_cands > 0:
        print(f"    ... and {extra_cands} more candidate(s)")


def run_cache_prune_workflow(
    *,
    repo: str,
    timeout: int,
    dry_run: bool,
    min_age_hours: float,
    target_gb: float,
    mem_mib: float,
    ts_iso: str,
    today_utc: str,
    now_ts: float,
    alerts_path: Path,
    runs_dir: Path,
    record_alert_fn: Callable[..., bool],
    write_report_fn: Callable[..., Path],
    cache_lister: Callable[..., list[dict]] | None = None,
    cache_deleter: Callable[..., tuple[bool, int, str]] | None = None,
) -> tuple[dict, int]:
    """Execute cache-prune listing, planning, deletion, alerting, and report generation."""
    lister = cache_lister or (lambda r, t: list_actions_caches(r, timeout_seconds=t))
    deleter = cache_deleter or (lambda r, cid, t: delete_actions_cache(r, cid, timeout_seconds=t))
    try:
        caches = lister(repo, timeout)
    except RuntimeError as exc:
        if not dry_run:
            record_alert_fn(
                alerts_path, suite="cache-prune", check_name="cache-list",
                dedup_key=today_utc, exit_code=2, summary=str(exc), now_epoch=now_ts,
            )
        err_report = {
            "ts": ts_iso, "suite": "cache-prune", "status": "error", "results": [],
            "reason": "cache_list_failed", "error": str(exc),
            "repo": repo, "mem_available_mib": round(mem_mib, 1),
        }
        return err_report, 1

    plan = plan_cache_prune(caches, now_epoch=now_ts, min_age_hours=min_age_hours, target_gb=target_gb)
    deleted_ids, deleted_bytes, already_absent_ids, failed_deletes = (
        ([], 0, [], []) if dry_run
        else apply_cache_deletions(plan["candidates"], repo=repo, timeout=timeout, deleter=deleter)
    )
    if failed_deletes:
        record_alert_fn(
            alerts_path, suite="cache-prune", check_name="cache-delete", dedup_key=today_utc, exit_code=1,
            summary=f"Failed to delete {len(failed_deletes)} cache(s): {failed_deletes[0]['error']}",
            now_epoch=now_ts,
        )
    prune_report: dict = {
        "ts": ts_iso, "suite": "cache-prune",
        "status": "dry_run" if dry_run else ("passed" if not failed_deletes else "failed"),
        "dry_run": dry_run, "repo": repo, "mem_available_mib": round(mem_mib, 1),
        "plan": plan, "deleted_count": len(deleted_ids), "deleted_bytes": deleted_bytes,
        "deleted_gb": round(deleted_bytes / BYTES_PER_GB, 3), "deleted_ids": deleted_ids,
        "already_absent_count": len(already_absent_ids), "already_absent_ids": already_absent_ids,
        "failed_count": len(failed_deletes), "failed_deletes": failed_deletes, "results": [],
    }
    if not dry_run:
        prune_report["report_path"] = str(write_report_fn(runs_dir, "cache-prune", prune_report, now_epoch=now_ts))
    return prune_report, (0 if (dry_run or not failed_deletes) else 1)
