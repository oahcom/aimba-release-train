"""Persistent SQLite native `gh pr view` cache with composite GraphQL freshness stamps.

Slashes Phase 0 serial `gh pr view` and `issue_verifier` network I/O while preserving
strict Fail-Closed semantics:
- Step A: Lightweight GraphQL composite freshness stamp (`MERGED` only, pagination-checked).
- Step B: Persistent SQLite cache (`0o600`, WAL, `user_version=1`, LRU `MAX_ROWS`, TTL,
  symlink refusal, corrupt-DB quarantine/rebuild).
- Step C: Bounded parallel single-attempt native `gh pr view` miss prefetch with
  `ShutdownSignalGuard` cancellation (zero worker `time.sleep` retry loops) and
  Step A -> Step C anti-TOCTOU verification before persisting.
- Step D: Cycle-local in-memory GraphQL batch `issue_verifier` pre-warming (zero disk).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, TypeVar

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_pr_meta_cache", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_pr_meta_cache", sys.modules[__name__])

from release_train_common import IntegrationLookupCache, PR_METADATA_JSON_FIELDS, PR_SUBJECT_SUFFIX_RE, is_positive_int
from release_train_issue_binding import _extract_repo_full_name, extract_linked_issue_numbers
try:
    from scripts.ci.release_train_signal_guard import RunCancelledError, get_active_signal_guard, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from release_train_signal_guard import RunCancelledError, get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]

_SCHEMA_VERSION = 1
_ORIG_SUBPROCESS_RUN = subprocess.run
_FALSE_STRINGS = frozenset({"0", "false", "no", "off"})
_CORRUPT_MARKERS = ("malformed", "not a database", "corrupt", "file is encrypted", "disk image")
_FUTURE_SKEW_SECONDS = 60.0
_COMMENT_SETTLE_SECONDS = 60.0
_MAX_CORRUPT_BACKUPS = 3
_POOL_CANCEL_TLS = threading.local()

T = TypeVar("T")
R = TypeVar("R")


@dataclass(frozen=True)
class _CacheConfig:
    enabled: bool
    db_path: Optional[Path]
    ttl_seconds: int
    max_rows: int
    prefetch_workers: int
    stamp_batch_size: int
    max_prs: int
    prefetch_timeout_seconds: int


@dataclass(frozen=True)
class _PrFreshnessStamp:
    number: int
    updated_at: str
    merged_at: str
    head_ref_oid: str
    base_ref_name: str
    is_draft: bool
    merge_commit_oid: str
    labels: Tuple[str, ...]
    comment_count: int
    comment_ids: Tuple[str, ...]
    comment_updated_ats: Tuple[str, ...]
    comment_minimized: Tuple[bool, ...]
    closing_issues: Tuple[Tuple[int, str], ...]
    rollup_state: Optional[str]
    rollup_contexts: Tuple[Tuple[str, str, str, str, str], ...]
    stamp_hash: str


def _env_get(env: Optional[Mapping[str, str]], key: str) -> str:
    src = os.environ if env is None else env
    raw = src.get(key)
    return str(raw).strip() if raw is not None else ""


def _read_bounded_int(name: str, default: int, minimum: int, maximum: int, env: Optional[Mapping[str, str]]) -> int:
    raw = _env_get(env, name)
    if not raw:
        return default
    try:
        return max(minimum, min(maximum, int(raw)))
    except ValueError:
        return default


def _resolve_cache_config(lock_file: Any, env: Optional[Mapping[str, str]] = None) -> _CacheConfig:
    enabled = _env_get(env, "AIMBA_PR_META_CACHE_ENABLED").lower() not in _FALSE_STRINGS
    explicit_db = _env_get(env, "AIMBA_PR_META_CACHE_DB")
    db_path: Optional[Path] = Path(explicit_db) if explicit_db else None
    if db_path is None and lock_file is not None and str(lock_file).strip():
        lp = Path(str(lock_file).strip())
        db_path = lp.with_name(f"{lp.stem}.pr-meta-cache.sqlite3")
    return _CacheConfig(
        enabled=enabled, db_path=db_path,
        ttl_seconds=_read_bounded_int("AIMBA_PR_META_CACHE_TTL_SECONDS", 3600, 0, 86400, env),
        max_rows=_read_bounded_int("AIMBA_PR_META_CACHE_MAX_ROWS", 5000, 100, 50000, env),
        prefetch_workers=_read_bounded_int("AIMBA_PR_META_PREFETCH_WORKERS", 4, 1, 8, env),
        stamp_batch_size=_read_bounded_int("AIMBA_PR_META_STAMP_BATCH_SIZE", 25, 1, 50, env),
        max_prs=_read_bounded_int("AIMBA_PR_META_PREFETCH_MAX_PRS", 500, 1, 2000, env),
        prefetch_timeout_seconds=_read_bounded_int("AIMBA_PR_META_PREFETCH_TIMEOUT_SECONDS", 30, 5, 120, env),
    )


def _split_repo(repo: str) -> Optional[Tuple[str, str]]:
    parts = str(repo or "").strip().split("/")
    if len(parts) != 2 or not (parts[0] and parts[1]):
        return None
    return parts[0], parts[1]


def _check_not_cancelled(cancel_event: Optional[threading.Event] = None) -> None:
    guard = get_active_signal_guard()
    if guard is not None and guard.is_cancelled():
        raise RunCancelledError("pr_meta_cache cancelled by signal guard")
    if cancel_event is not None and cancel_event.is_set():
        raise RunCancelledError("pr_meta_cache cancelled")


def _run_cancellable_cmd(
    args: Sequence[str], *, cwd: Optional[str] = None, timeout: int = 30,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[int, str]:
    eff_cancel = cancel_event if cancel_event is not None else getattr(_POOL_CANCEL_TLS, "event", None)
    _check_not_cancelled(eff_cancel)
    guard = get_active_signal_guard()
    if (guard is not None or eff_cancel is not None) and subprocess.run is _ORIG_SUBPROCESS_RUN:
        proc = run_cancellable_subprocess(list(args), cwd=cwd, timeout=timeout, guard=guard, cancel_event=eff_cancel)
    else:
        proc = subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)
    rc = int(getattr(proc, "returncode", 1))
    stdout = str(getattr(proc, "stdout", "") or "")
    stderr = str(getattr(proc, "stderr", "") or "").strip()
    if rc != 0 and stderr and len(args) >= 3 and args[0] == "gh" and args[1] == "api" and args[2] == "graphql":
        if _parse_graphql_repo_node(rc, stdout) is None:
            print(f"[release-train] WARNING: GraphQL query failed (rc={rc}): {stderr[:240]}", file=sys.stderr)
    return rc, stdout


def _run_cancellable_pool(
    items: Sequence[T], worker: Callable[[T], R], max_workers: int, *, label: str = "pr_meta_cache",
) -> List[Tuple[T, R]]:
    if not items:
        return []
    _check_not_cancelled()
    workers = max(1, min(int(max_workers), len(items)))
    if workers == 1 or len(items) == 1:
        results: List[Tuple[T, R]] = []
        for item in items:
            _check_not_cancelled()
            try:
                results.append((item, worker(item)))
            except (RunCancelledError, InterruptedError, KeyboardInterrupt):
                raise
            except Exception as exc:
                print(f"[release-train] WARNING: {label} worker failed ({type(exc).__name__}: {str(exc)[:180]})", file=sys.stderr)
        return results

    cancel_event = threading.Event()

    def _wrapped(item: T) -> R:
        prev = getattr(_POOL_CANCEL_TLS, "event", None)
        _POOL_CANCEL_TLS.event = cancel_event
        try:
            _check_not_cancelled(cancel_event)
            return worker(item)
        finally:
            _POOL_CANCEL_TLS.event = prev

    pool = ThreadPoolExecutor(max_workers=workers)
    futs: List[Tuple[T, Any]] = []
    out: List[Tuple[T, R]] = []
    try:
        for item in items:
            _check_not_cancelled(cancel_event)
            futs.append((item, pool.submit(_wrapped, item)))
        for item, fut in futs:
            try:
                out.append((item, fut.result()))
            except (RunCancelledError, InterruptedError, KeyboardInterrupt):
                cancel_event.set()
                raise
            except Exception as exc:
                print(f"[release-train] WARNING: {label} worker failed ({type(exc).__name__}: {str(exc)[:180]})", file=sys.stderr)
        return out
    except BaseException:
        cancel_event.set()
        raise
    finally:
        pool.shutdown(wait=True, cancel_futures=True)


def _all_errors_not_found(errors: Any) -> bool:
    return (
        isinstance(errors, list)
        and bool(errors)
        and all(isinstance(err, dict) and err.get("type") == "NOT_FOUND" for err in errors)
    )


def _parse_graphql_repo_node(rc: int, stdout: str) -> Optional[Dict[str, Any]]:
    try:
        payload = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    errors = payload.get("errors")
    if (rc != 0 or errors) and not _all_errors_not_found(errors):
        return None
    data = payload.get("data")
    repo_node = data.get("repository") if isinstance(data, dict) else None
    return repo_node if isinstance(repo_node, dict) else None


def _parse_stamp_labels(node: Mapping[str, Any]) -> Optional[Tuple[str, ...]]:
    conn = node.get("labels")
    if not isinstance(conn, Mapping):
        return None
    pi = conn.get("pageInfo")
    nodes = conn.get("nodes")
    if not (isinstance(pi, Mapping) and pi.get("hasNextPage") is False and isinstance(nodes, list)):
        return None
    names: List[str] = []
    for entry in nodes:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("name"), str):
            return None
        names.append(entry["name"])
    return tuple(sorted(names))


def _parse_stamp_comments(
    node: Mapping[str, Any],
) -> Optional[Tuple[int, Tuple[str, ...], Tuple[str, ...], Tuple[bool, ...]]]:
    conn = node.get("comments")
    if not isinstance(conn, Mapping):
        return None
    pi = conn.get("pageInfo")
    nodes = conn.get("nodes")
    total = conn.get("totalCount")
    if not (
        isinstance(pi, Mapping)
        and pi.get("hasNextPage") is False
        and isinstance(nodes, list)
        and isinstance(total, int)
        and not isinstance(total, bool)
        and len(nodes) == total
    ):
        return None
    c_ids: List[str] = []
    c_updated: List[str] = []
    c_min: List[bool] = []
    for entry in nodes:
        if not isinstance(entry, Mapping):
            return None
        cid = entry.get("id")
        upd = entry.get("updatedAt")
        minimized = entry.get("isMinimized")
        if not (isinstance(cid, str) and cid and isinstance(upd, str) and upd and isinstance(minimized, bool)):
            return None
        c_ids.append(cid)
        c_updated.append(upd)
        c_min.append(minimized)
    return total, tuple(c_ids), tuple(c_updated), tuple(c_min)


def _parse_stamp_closing_issues(node: Mapping[str, Any]) -> Optional[Tuple[Tuple[int, str], ...]]:
    conn = node.get("closingIssuesReferences")
    if not isinstance(conn, Mapping):
        return None
    pi = conn.get("pageInfo")
    nodes = conn.get("nodes")
    if not (isinstance(pi, Mapping) and pi.get("hasNextPage") is False and isinstance(nodes, list)):
        return None
    items: List[Tuple[int, str]] = []
    for entry in nodes:
        if not isinstance(entry, Mapping) or not is_positive_int(entry.get("number")):
            return None
        items.append((int(entry["number"]), _extract_repo_full_name(entry.get("repository"))))
    return tuple(sorted(items))


def _normalize_rollup_entry(entry: Mapping[str, Any], *, include_created_at: bool) -> Optional[Tuple[str, str, str, str, str]]:
    typename = str(entry.get("__typename") or "")
    if typename == "CheckRun":
        return ("CheckRun", str(entry.get("name") or ""), str(entry.get("status") or ""), str(entry.get("conclusion") or ""), str(entry.get("completedAt") or ""))
    if typename == "StatusContext":
        ts = str(entry.get("createdAt") or "") if include_created_at else ""
        return ("StatusContext", str(entry.get("context") or ""), str(entry.get("state") or ""), "", ts)
    return None


def _parse_stamp_rollup(
    node: Mapping[str, Any],
) -> Optional[Tuple[Optional[str], Tuple[Tuple[str, str, str, str, str], ...], Tuple[Tuple[str, str, str, str, str], ...]]]:
    commits = node.get("commits")
    commit_nodes = commits.get("nodes") if isinstance(commits, Mapping) else None
    if not isinstance(commit_nodes, list) or len(commit_nodes) != 1:
        return None
    c_wrap = commit_nodes[0]
    commit_obj = c_wrap.get("commit") if isinstance(c_wrap, Mapping) else None
    if not isinstance(commit_obj, Mapping):
        return None
    rollup = commit_obj.get("statusCheckRollup")
    if rollup is None:
        return None, (), ()
    if not isinstance(rollup, Mapping):
        return None
    ctx_conn = rollup.get("contexts")
    pi = ctx_conn.get("pageInfo") if isinstance(ctx_conn, Mapping) else None
    ctx_nodes = ctx_conn.get("nodes") if isinstance(ctx_conn, Mapping) else None
    total = ctx_conn.get("totalCount") if isinstance(ctx_conn, Mapping) else None
    if not (
        isinstance(pi, Mapping)
        and pi.get("hasNextPage") is False
        and isinstance(ctx_nodes, list)
        and isinstance(total, int)
        and not isinstance(total, bool)
        and len(ctx_nodes) == total
    ):
        return None
    cmp_items: List[Tuple[str, str, str, str, str]] = []
    hash_items: List[Tuple[str, str, str, str, str]] = []
    for entry in ctx_nodes:
        if not isinstance(entry, Mapping):
            return None
        norm_cmp = _normalize_rollup_entry(entry, include_created_at=False)
        norm_hash = _normalize_rollup_entry(entry, include_created_at=True)
        if norm_cmp is None or norm_hash is None:
            return None
        cmp_items.append(norm_cmp)
        hash_items.append(norm_hash)
    state_val = rollup.get("state")
    return (str(state_val) if state_val is not None else None), tuple(sorted(cmp_items)), tuple(sorted(hash_items))


def _is_confirmed_non_pr_node(node: Any) -> bool:
    return isinstance(node, Mapping) and node.get("__typename") == "Issue"


def _parse_stamp_node(pr_num: int, node: Any) -> Optional[_PrFreshnessStamp]:
    if not isinstance(node, Mapping) or node.get("__typename") != "PullRequest":
        return None
    if node.get("number") != pr_num or node.get("state") != "MERGED":
        return None
    updated_at = node.get("updatedAt")
    merged_at = node.get("mergedAt")
    head_oid = node.get("headRefOid")
    base_ref = node.get("baseRefName")
    is_draft = node.get("isDraft")
    mc = node.get("mergeCommit")
    mc_oid = mc.get("oid") if isinstance(mc, Mapping) else None
    if not (
        all(isinstance(v, str) and v for v in (updated_at, merged_at, head_oid, base_ref, mc_oid))
        and isinstance(is_draft, bool)
    ):
        return None
    labels = _parse_stamp_labels(node)
    comments_parsed = _parse_stamp_comments(node)
    closing = _parse_stamp_closing_issues(node)
    rollup_parsed = _parse_stamp_rollup(node)
    if labels is None or comments_parsed is None or closing is None or rollup_parsed is None:
        return None
    c_count, c_ids, c_updated, c_min = comments_parsed
    rollup_state, rollup_cmp, rollup_hash = rollup_parsed
    canonical = {
        "v": _SCHEMA_VERSION, "number": pr_num, "state": "MERGED", "updatedAt": updated_at,
        "mergedAt": merged_at, "headRefOid": head_oid, "baseRefName": base_ref, "isDraft": is_draft,
        "mergeCommitOid": mc_oid, "labels": labels, "comments": list(zip(c_ids, c_updated, c_min)),
        "closingIssues": closing, "rollupState": rollup_state, "rollupContexts": rollup_hash,
    }
    stamp_hash = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    return _PrFreshnessStamp(
        number=pr_num, updated_at=updated_at, merged_at=merged_at, head_ref_oid=head_oid,
        base_ref_name=base_ref, is_draft=is_draft, merge_commit_oid=mc_oid, labels=labels,
        comment_count=c_count, comment_ids=c_ids, comment_updated_ats=c_updated, comment_minimized=c_min,
        closing_issues=closing, rollup_state=rollup_state, rollup_contexts=rollup_cmp, stamp_hash=stamp_hash,
    )


def _comments_settled_for_persist(
    stamp: _PrFreshnessStamp, *, now: Optional[float] = None, settle_seconds: float = _COMMENT_SETTLE_SECONDS,
) -> bool:
    if not stamp.comment_updated_ats:
        return True
    ts = time.time() if now is None else float(now)
    for raw in stamp.comment_updated_ats:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        age = ts - parsed.timestamp()
        if age <= settle_seconds:
            return False
    return True


def _payload_matches_stamp(payload: Any, stamp: _PrFreshnessStamp) -> bool:
    if not isinstance(payload, Mapping):
        return False
    mc = payload.get("mergeCommit")
    mc_oid = mc.get("oid") if isinstance(mc, Mapping) else None
    if (
        payload.get("number") != stamp.number
        or payload.get("state") != "MERGED"
        or payload.get("updatedAt") != stamp.updated_at
        or payload.get("mergedAt") != stamp.merged_at
        or payload.get("headRefOid") != stamp.head_ref_oid
        or payload.get("baseRefName") != stamp.base_ref_name
        or payload.get("isDraft") is not stamp.is_draft
        or mc_oid != stamp.merge_commit_oid
    ):
        return False
    raw_labels = payload.get("labels")
    if not isinstance(raw_labels, list):
        return False
    if any(not isinstance(lb, Mapping) or not isinstance(lb.get("name"), str) for lb in raw_labels):
        return False
    if tuple(sorted(lb["name"] for lb in raw_labels)) != stamp.labels:
        return False
    return _payload_collections_match_stamp(payload, stamp)


def _payload_comments_match_stamp(comments: Any, stamp: _PrFreshnessStamp) -> bool:
    if not isinstance(comments, list) or len(comments) != stamp.comment_count:
        return False
    if any(not isinstance(c, Mapping) or not isinstance(c.get("isMinimized"), bool) for c in comments):
        return False
    if tuple(c.get("id") for c in comments) != stamp.comment_ids:
        return False
    if tuple(c["isMinimized"] for c in comments) != stamp.comment_minimized:
        return False
    if any("updatedAt" in c for c in comments):
        return tuple(c.get("updatedAt") for c in comments) == stamp.comment_updated_ats
    return True


def _payload_collections_match_stamp(payload: Mapping[str, Any], stamp: _PrFreshnessStamp) -> bool:
    if not _payload_comments_match_stamp(payload.get("comments"), stamp):
        return False
    closing = payload.get("closingIssuesReferences")
    closing_list = [] if closing is None else closing
    if not isinstance(closing_list, list):
        return False
    norm_closing: List[Tuple[int, str]] = []
    for ref in closing_list:
        if not isinstance(ref, Mapping) or not is_positive_int(ref.get("number")):
            return False
        norm_closing.append((int(ref["number"]), _extract_repo_full_name(ref.get("repository"))))
    if tuple(sorted(norm_closing)) != stamp.closing_issues:
        return False
    rollup = payload.get("statusCheckRollup")
    rollup_list = [] if rollup is None else rollup
    if not isinstance(rollup_list, list) or len(rollup_list) != len(stamp.rollup_contexts):
        return False
    norm_rollup: List[Tuple[str, str, str, str, str]] = []
    for entry in rollup_list:
        if not isinstance(entry, Mapping):
            return False
        norm = _normalize_rollup_entry(entry, include_created_at=False)
        if norm is None:
            return False
        norm_rollup.append(norm)
    return tuple(sorted(norm_rollup)) == stamp.rollup_contexts


def batch_fetch_pr_freshness_stamps(
    repo: str,
    pr_numbers: Sequence[int],
    *,
    batch_size: int = 25,
    max_workers: int = 4,
    timeout: int = 30,
    run_cmd: Optional[Callable[[Sequence[str], int], Tuple[int, str]]] = None,
    non_pr_out: Optional[set[int]] = None,
) -> Dict[int, _PrFreshnessStamp]:
    """Fetch composite GraphQL freshness stamps for MERGED PRs (Fail-Closed)."""
    split = _split_repo(repo)
    nums = list(dict.fromkeys(int(n) for n in pr_numbers if is_positive_int(n)))
    if split is None or not nums:
        return {}
    owner, name = split
    step = max(1, int(batch_size))
    chunks = [nums[i : i + step] for i in range(0, len(nums), step)]
    runner = run_cmd if run_cmd is not None else (lambda a, t: _run_cancellable_cmd(a, timeout=t))

    def _fetch_chunk(chunk: List[int]) -> Tuple[Dict[int, _PrFreshnessStamp], set[int]]:
        fields = " ".join(
            f"p{idx}: issueOrPullRequest(number: {pn}) {{ __typename ... on PullRequest {{ "
            f"number updatedAt state mergedAt headRefOid baseRefName isDraft mergeCommit {{ oid }} "
            f"labels(first: 30) {{ pageInfo {{ hasNextPage }} nodes {{ name }} }} "
            f"comments(first: 50) {{ totalCount pageInfo {{ hasNextPage }} nodes {{ id updatedAt isMinimized }} }} "
            f"closingIssuesReferences(first: 20) {{ pageInfo {{ hasNextPage }} nodes {{ number url repository {{ nameWithOwner }} }} }} "
            f"commits(last: 1) {{ nodes {{ commit {{ statusCheckRollup {{ state contexts(first: 50) {{ totalCount pageInfo {{ hasNextPage }} "
            f"nodes {{ __typename ... on CheckRun {{ name status conclusion completedAt }} "
            f"... on StatusContext {{ context state createdAt }} }} }} }} }} }} }} }} }}"
            for idx, pn in enumerate(chunk)
        )
        query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
        rc, stdout = runner(
            ["gh", "api", "graphql", "-f", f"owner={owner}", "-f", f"name={name}", "-f", f"query={query}"],
            timeout,
        )
        repo_node = _parse_graphql_repo_node(rc, stdout)
        if repo_node is None:
            return {}, set()
        chunk_out: Dict[int, _PrFreshnessStamp] = {}
        chunk_non_prs: set[int] = set()
        for idx, pn in enumerate(chunk):
            alias = f"p{idx}"
            if alias not in repo_node:
                continue
            node = repo_node[alias]
            if _is_confirmed_non_pr_node(node):
                chunk_non_prs.add(pn)
                continue
            parsed = _parse_stamp_node(pn, node)
            if parsed is not None:
                chunk_out[pn] = parsed
        return chunk_out, chunk_non_prs

    out: Dict[int, _PrFreshnessStamp] = {}
    for _, (chunk_res, chunk_non_prs) in _run_cancellable_pool(chunks, _fetch_chunk, max_workers, label="pr_meta_stamp"):
        out.update(chunk_res)
        if non_pr_out is not None:
            non_pr_out.update(chunk_non_prs)
    return out


def _has_symlink_component(db_path: Path) -> bool:
    return any(p.is_symlink() for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")))


def _enforce_private_modes(db_path: Path) -> None:
    if os.name != "posix":
        return
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        try:
            if candidate.exists() and not candidate.is_symlink():
                os.chmod(candidate, 0o600)
        except OSError:
            pass


def _is_corruption_error(exc: BaseException) -> bool:
    return isinstance(exc, sqlite3.DatabaseError) and any(m in str(exc).lower() for m in _CORRUPT_MARKERS)


def _quarantine_corrupt_db(db_path: Path) -> None:
    quarantine = db_path.with_name(f"{db_path.name}.corrupt.{os.getpid()}.{int(time.time())}")
    try:
        if db_path.exists() and not db_path.is_symlink():
            os.replace(db_path, quarantine)
    except OSError:
        pass
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        try:
            if sidecar.exists() and not sidecar.is_symlink():
                sidecar.unlink()
        except OSError:
            pass
    try:
        backups = sorted(db_path.parent.glob(f"{db_path.name}.corrupt.*"), key=lambda p: p.stat().st_mtime, reverse=True)
        for stale in backups[_MAX_CORRUPT_BACKUPS:]:
            stale.unlink(missing_ok=True)
    except OSError:
        pass


class _PrMetaSqliteStore:
    """Fail-Closed persistent SQLite cache store with WAL, 0600 permissions, and LRU."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000) -> None:
        self.db_path = db_path
        self.busy_timeout_ms = max(1, int(busy_timeout_ms))

    def _open(self) -> Optional[sqlite3.Connection]:
        if _has_symlink_component(self.db_path):
            print(f"[release-train] WARNING: refusing symlink SQLite cache path: {self.db_path}", file=sys.stderr)
            return None
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=max(0.05, self.busy_timeout_ms / 1000.0), isolation_level=None)
        try:
            if _has_symlink_component(self.db_path):
                conn.close()
                return None
            _enforce_private_modes(self.db_path)
            conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms}")
            for attempt in range(4 if self.busy_timeout_ms >= 500 else 1):
                try:
                    if str(conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower() != "wal":
                        conn.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError:
                    if attempt >= (3 if self.busy_timeout_ms >= 500 else 0):
                        raise
                    time.sleep(0.05 * (attempt + 1))
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if ver != _SCHEMA_VERSION:
                conn.execute("BEGIN IMMEDIATE")
                ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
                if ver != _SCHEMA_VERSION:
                    conn.execute("DROP TABLE IF EXISTS pr_meta_cache")
                    conn.execute(
                        "CREATE TABLE pr_meta_cache ("
                        "repo TEXT NOT NULL, pr_number INTEGER NOT NULL, stamp_hash TEXT NOT NULL, "
                        "payload_json TEXT NOT NULL, stored_at REAL NOT NULL, last_hit_at REAL NOT NULL, "
                        "PRIMARY KEY (repo, pr_number)) WITHOUT ROWID"
                    )
                    conn.execute("CREATE INDEX idx_pr_meta_cache_lru ON pr_meta_cache (last_hit_at)")
                    conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
                conn.execute("COMMIT")
            _enforce_private_modes(self.db_path)
            return conn
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            conn.close()
            raise

    def load_hits(
        self,
        repo: str,
        stamps: Mapping[int, _PrFreshnessStamp],
        *,
        ttl_seconds: int,
        now: Optional[float] = None,
    ) -> Dict[int, Dict[str, Any]]:
        if ttl_seconds <= 0 or not stamps or _has_symlink_component(self.db_path):
            return {}
        if not self.db_path.exists():
            return {}
        ts = time.time() if now is None else float(now)
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._open()
            if conn is None:
                return {}
            hits: Dict[int, Dict[str, Any]] = {}
            pr_nums = list(stamps.keys())
            for i in range(0, len(pr_nums), 200):
                chunk = pr_nums[i : i + 200]
                placeholders = ",".join("?" for _ in chunk)
                rows = conn.execute(
                    f"SELECT pr_number, stamp_hash, payload_json, stored_at FROM pr_meta_cache "
                    f"WHERE repo = ? AND pr_number IN ({placeholders})",
                    [repo, *chunk],
                ).fetchall()
                for pr_num, stamp_hash, payload_json, stored_at in rows:
                    stamp = stamps.get(int(pr_num))
                    if stamp is None or stamp_hash != stamp.stamp_hash:
                        continue
                    age = ts - float(stored_at)
                    if age > ttl_seconds or age < -_FUTURE_SKEW_SECONDS:
                        continue
                    try:
                        payload = json.loads(payload_json)
                    except (ValueError, TypeError):
                        continue
                    if _payload_matches_stamp(payload, stamp):
                        hits[int(pr_num)] = payload
            if hits:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.executemany(
                        "UPDATE pr_meta_cache SET last_hit_at = ? WHERE repo = ? AND pr_number = ?",
                        [(ts, repo, pn) for pn in hits],
                    )
                    conn.execute("COMMIT")
                    _enforce_private_modes(self.db_path)
                except sqlite3.Error:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
            return hits
        except (sqlite3.Error, OSError) as exc:
            if conn is not None:
                conn.close()
                conn = None
            if _is_corruption_error(exc):
                print(f"[release-train] WARNING: corrupt PR metadata SQLite cache quarantined ({exc})", file=sys.stderr)
                _quarantine_corrupt_db(self.db_path)
            else:
                print(f"[release-train] WARNING: PR metadata SQLite read failed Fail-Closed ({exc})", file=sys.stderr)
            return {}
        finally:
            if conn is not None:
                conn.close()

    def store_batch(
        self, repo: str, entries: Sequence[Tuple[int, str, Dict[str, Any]]], *,
        ttl_seconds: int, max_rows: int, now: Optional[float] = None,
    ) -> int:
        if ttl_seconds <= 0 or not entries or _has_symlink_component(self.db_path):
            return 0
        ts = time.time() if now is None else float(now)
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._open()
            if conn is None:
                return 0
            serialized = [
                (repo, int(pn), stamp_hash, json.dumps(payload, separators=(",", ":")), ts, ts)
                for pn, stamp_hash, payload in entries
            ]
            conn.execute("BEGIN IMMEDIATE")
            conn.executemany(
                "INSERT OR REPLACE INTO pr_meta_cache "
                "(repo, pr_number, stamp_hash, payload_json, stored_at, last_hit_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                serialized,
            )
            conn.execute(
                "DELETE FROM pr_meta_cache WHERE stored_at < ? OR stored_at > ?",
                (ts - ttl_seconds, ts + _FUTURE_SKEW_SECONDS),
            )
            conn.execute(
                "DELETE FROM pr_meta_cache WHERE (repo, pr_number) IN ("
                "SELECT repo, pr_number FROM pr_meta_cache ORDER BY last_hit_at ASC "
                "LIMIT MAX(0, (SELECT COUNT(*) FROM pr_meta_cache) - ?))",
                (int(max_rows),),
            )
            conn.execute("COMMIT")
            _enforce_private_modes(self.db_path)
            return len(serialized)
        except (sqlite3.Error, OSError) as exc:
            if conn is not None:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                conn.close()
                conn = None
            if _is_corruption_error(exc):
                print(f"[release-train] WARNING: corrupt PR metadata SQLite cache quarantined on write ({exc})", file=sys.stderr)
                _quarantine_corrupt_db(self.db_path)
            else:
                print(f"[release-train] WARNING: PR metadata SQLite write failed Fail-Closed ({exc})", file=sys.stderr)
            return 0
        finally:
            if conn is not None:
                conn.close()


def _extract_pending_pr_numbers(
    gh: Any, tmpdir: str, pending_shas: Sequence[str], *, max_prs: int
) -> List[int]:
    if not pending_shas:
        return []
    use_direct_git = bool(tmpdir) and Path(tmpdir).is_dir() and (Path(tmpdir) / ".git").exists()
    numbers: List[int] = []
    seen: set[int] = set()
    for i in range(0, len(pending_shas), 200):
        chunk = list(pending_shas[i : i + 200])
        try:
            if use_direct_git:
                rc, out = _run_cancellable_cmd(
                    ["git", "show", "-s", "--format=%H%x00%s%x1e", *chunk], cwd=tmpdir, timeout=30,
                )
                if rc != 0:
                    return numbers
            else:
                run_fn = getattr(gh, "_run", None)
                if not callable(run_fn):
                    return numbers
                out = str(run_fn(["git", "show", "-s", "--format=%H%x00%s%x1e", *chunk], cwd=tmpdir) or "")
        except (RunCancelledError, InterruptedError, KeyboardInterrupt):
            raise
        except Exception:
            return numbers
        for record in out.split("\x1e"):
            if "\x00" not in record:
                continue
            _, subject = record.split("\x00", 1)
            match = PR_SUBJECT_SUFFIX_RE.search(subject.strip())
            if match is None:
                continue
            pr_num = int(match.group(1))
            if pr_num not in seen:
                seen.add(pr_num)
                numbers.append(pr_num)
                if len(numbers) >= max_prs:
                    return numbers
    return numbers


def _can_use_direct_single_attempt_pr_view(gh: Any) -> bool:
    if type(gh).__name__ != "GitHubCLI":
        return False
    checks = (
        ("_run", "GitHubCLI._run"),
        ("_run_with_transient_retry", "GitHubCLI._run_with_transient_retry"),
        ("get_pr_metadata", "GitHubCLI.get_pr_metadata"),
        ("get_pr_metadata_for_integration_audit", "GitHubCLI.get_pr_metadata_for_integration_audit"),
    )
    return all(getattr(getattr(gh, attr, None), "__qualname__", "") == qn for attr, qn in checks)


def _fetch_single_pr_miss(gh: Any, repo: str, pr_num: int, *, direct: bool, timeout: int) -> Optional[Dict[str, Any]]:
    _check_not_cancelled()
    if direct:
        out = gh._run(
            ["gh", "pr", "view", str(pr_num), "-R", repo, "--json", PR_METADATA_JSON_FIELDS],
            timeout=timeout,
        )
        parsed = json.loads(out)
        return parsed if isinstance(parsed, dict) else None
    result = gh.get_pr_metadata_for_integration_audit(pr_num)
    return result if isinstance(result, dict) else None


def _fetch_issue_chunk(
    owner: str, name: str, chunk: Sequence[int], runner: Callable[[Sequence[str], int], Tuple[int, str]], timeout: int,
) -> Dict[int, Tuple[bool, str]]:
    fields = " ".join(
        f"i{idx}: issueOrPullRequest(number: {num}) {{ __typename ... on Issue {{ number }} ... on PullRequest {{ number }} }}"
        for idx, num in enumerate(chunk)
    )
    query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
    rc, stdout = runner(["gh", "api", "graphql", "-f", f"owner={owner}", "-f", f"name={name}", "-f", f"query={query}"], timeout)
    repo_node = _parse_graphql_repo_node(rc, stdout)
    if repo_node is None:
        return {}
    verdicts: Dict[int, Tuple[bool, str]] = {}
    for idx, num in enumerate(chunk):
        alias = f"i{idx}"
        if alias not in repo_node:
            continue
        node = repo_node[alias]
        if node is None:
            verdicts[num] = (False, "not_found")
        elif isinstance(node, Mapping) and node.get("__typename") == "Issue" and node.get("number") == num:
            verdicts[num] = (True, "ok")
        elif isinstance(node, Mapping) and node.get("__typename") == "PullRequest":
            verdicts[num] = (False, "is_pull_request")
    return verdicts


def prefetch_linked_issues_for_verifier(
    gh: Any, repo: str, pr_payloads: Mapping[int, Mapping[str, Any]], issue_verifier: Any, *,
    max_workers: int = 4, timeout: int = 30, run_cmd: Optional[Callable[[Sequence[str], int], Tuple[int, str]]] = None,
) -> int:
    """In-memory GraphQL batch pre-warming for make_github_issue_verifier (zero disk)."""
    if issue_verifier is None or not callable(getattr(issue_verifier, "seed_verified_issues", None)) or getattr(gh, "verify_issue_exists", None) is not None:
        return 0
    split = _split_repo(repo)
    if split is None or not pr_payloads:
        return 0
    issue_nums: List[int] = []
    seen: set[int] = set()
    for pr_num, payload in pr_payloads.items():
        if not isinstance(payload, Mapping):
            continue
        linked = extract_linked_issue_numbers(
            str(payload.get("title") or ""), str(payload.get("body") or ""),
            repo_name=repo, closing_issue_refs=payload.get("closingIssuesReferences"), pr_number=pr_num,
        )
        for num in linked:
            if is_positive_int(num) and num not in seen:
                seen.add(num)
                issue_nums.append(num)
    if not issue_nums:
        return 0
    owner, name = split
    chunks = [issue_nums[i : i + 50] for i in range(0, len(issue_nums), 50)]
    runner = run_cmd if run_cmd is not None else (lambda a, t: _run_cancellable_cmd(a, timeout=t))
    merged: Dict[int, Tuple[bool, str]] = {}
    for _, chunk_res in _run_cancellable_pool(
        chunks, lambda c: _fetch_issue_chunk(owner, name, c, runner, timeout), max_workers, label="issue_verifier_prefetch"
    ):
        merged.update(chunk_res)
    return int(issue_verifier.seed_verified_issues(merged)) if merged else 0


def _prefetch_pr_misses(
    gh: Any, repo: str, misses: Sequence[int], stamps: Mapping[int, _PrFreshnessStamp],
    lookup_cache: IntegrationLookupCache, seeded_payloads: Dict[int, Mapping[str, Any]],
    *, direct: bool, cfg: _CacheConfig,
) -> Tuple[int, List[Tuple[int, str, Dict[str, Any]]]]:
    if not misses:
        return 0, []
    fetched = _run_cancellable_pool(
        misses, lambda pn: _fetch_single_pr_miss(gh, repo, pn, direct=direct, timeout=cfg.prefetch_timeout_seconds),
        cfg.prefetch_workers, label="pr_meta_prefetch",
    )
    prefetched = 0
    to_persist: List[Tuple[int, str, Dict[str, Any]]] = []
    for pn, payload in fetched:
        if not isinstance(payload, dict):
            continue
        lookup_cache.seed_pr_metadata(pn, payload)
        seeded_payloads[pn] = copy.deepcopy(payload)
        prefetched += 1
        stamp = stamps.get(pn)
        if stamp is not None and _payload_matches_stamp(payload, stamp) and _comments_settled_for_persist(stamp):
            to_persist.append((pn, stamp.stamp_hash, payload))
    return prefetched, to_persist


def prefetch_pr_metadata_for_audit(
    gh: Any, repo: str, tmpdir: str, raw_commit_shas: Sequence[str], already_replayed_shas: Iterable[str],
    lookup_cache: IntegrationLookupCache, *, lock_file: Any = None, issue_verifier: Any = None,
    env: Optional[Mapping[str, str]] = None, run_graphql_cmd: Optional[Callable[[Sequence[str], int], Tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """Pre-warm IntegrationLookupCache and issue_verifier for pending Phase 0 commits."""
    t0 = time.monotonic()
    cfg = _resolve_cache_config(lock_file, env=env)
    stats: Dict[str, Any] = {
        "total": 0, "stamped": 0, "non_prs": 0, "cache_hits": 0, "cache_misses": 0,
        "prefetched": 0, "persisted": 0, "issues_prefetched": 0,
        "elapsed_ms": 0, "workers": cfg.prefetch_workers, "db_enabled": int(cfg.db_path is not None),
    }
    if not cfg.enabled or _split_repo(repo) is None:
        return stats
    direct = _can_use_direct_single_attempt_pr_view(gh)
    if run_graphql_cmd is None and not direct:
        return stats
    replayed_set = set(already_replayed_shas)
    pending_shas = [sha for sha in raw_commit_shas if sha not in replayed_set]
    candidate_prs = _extract_pending_pr_numbers(gh, tmpdir, pending_shas, max_prs=cfg.max_prs)
    tail_light = getattr(lookup_cache, "_tail_light_meta", None)
    to_fetch = [
        pn for pn in candidate_prs
        if not lookup_cache.peek_pr_metadata(pn)[0]
        and not (isinstance(tail_light, Mapping) and pn in tail_light and tail_light[pn] is None)
    ]
    stats["total"] = len(to_fetch)
    if not to_fetch:
        return stats

    non_prs: set[int] = set()
    stamps = batch_fetch_pr_freshness_stamps(
        repo, to_fetch, batch_size=cfg.stamp_batch_size, max_workers=cfg.prefetch_workers,
        timeout=cfg.prefetch_timeout_seconds, run_cmd=run_graphql_cmd, non_pr_out=non_prs,
    )
    if isinstance(tail_light, dict):
        for pn in non_prs:
            tail_light.setdefault(pn, None)
    stats["stamped"] = len(stamps)
    stats["non_prs"] = len(non_prs)
    store = _PrMetaSqliteStore(cfg.db_path) if cfg.db_path is not None else None
    hits = store.load_hits(repo, stamps, ttl_seconds=cfg.ttl_seconds) if store is not None else {}
    seeded_payloads: Dict[int, Mapping[str, Any]] = {}
    for pn, payload in hits.items():
        lookup_cache.seed_pr_metadata(pn, payload)
        seeded_payloads[pn] = payload
    stats["cache_hits"] = len(hits)

    misses = [pn for pn in to_fetch if pn not in hits and pn not in non_prs]
    stats["cache_misses"] = len(misses)
    stats["prefetched"], to_persist = _prefetch_pr_misses(
        gh, repo, misses, stamps, lookup_cache, seeded_payloads, direct=direct, cfg=cfg,
    )
    if store is not None and to_persist:
        stats["persisted"] = store.store_batch(
            repo, to_persist, ttl_seconds=cfg.ttl_seconds, max_rows=cfg.max_rows,
        )
    if seeded_payloads:
        stats["issues_prefetched"] = prefetch_linked_issues_for_verifier(
            gh, repo, seeded_payloads, issue_verifier,
            max_workers=cfg.prefetch_workers, timeout=cfg.prefetch_timeout_seconds, run_cmd=run_graphql_cmd,
        )
    stats["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    print(
        f"[release-train] event=pr_meta_prefetch total={stats['total']} stamped={stats['stamped']} "
        f"non_prs={stats['non_prs']} cache_hits={stats['cache_hits']} cache_misses={stats['cache_misses']} "
        f"prefetched={stats['prefetched']} persisted={stats['persisted']} "
        f"issues_prefetched={stats['issues_prefetched']} elapsed_ms={stats['elapsed_ms']} "
        f"workers={stats['workers']} db_enabled={stats['db_enabled']}",
        file=sys.stderr,
        flush=True,
    )
    return stats
