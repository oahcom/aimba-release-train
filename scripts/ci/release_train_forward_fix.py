"""Fail-Closed Forward-Fix Superseding Bundle helpers for aimba-release-train.

Allows a later merged forward-fix commit ``C_fix`` on the same ``main..release``
sequence to atomically supersede an earlier defective commit ``C_old`` ONLY when:
  1. ``C_fix``'s verified ``AIMBA_REVIEW_EVIDENCE`` declares ``supersedes_commits``
     listing ``C_old``'s 40-char hex SHA;
  2. ``C_old`` and ``C_fix`` are both in the current pending ``main..release``
     sequence with ``index(C_old) < index(C_fix)`` and
     ``git merge-base --is-ancestor C_old C_fix`` succeeds;
  3. ``C_fix``'s 2/2 independent cold-start ``so-mcp`` reviews explicitly bind
     both ``C_old`` and ``C_fix`` and return strict ``APPROVE``;
  4. Neither ``max_commits`` prefix truncation nor decoupled promotion split /
     bisect / Owner PR-level reject isolation can separate ``C_old`` from ``C_fix``.
"""
from __future__ import annotations

import json
import os
import re
import selectors
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, TypeVar

sys.modules.setdefault("release_train_forward_fix", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_forward_fix", sys.modules[__name__])

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_common import extract_comment_body as _comment_body

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MARKER_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->", re.S)
DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS = 64

T = TypeVar("T")


class AtomicBundleBlockedError(RuntimeError):
    """Structured Fail-Closed block when a single minimal atomic bundle exceeds the hard commit cap."""

    train_state = "blocked"

    def __init__(self, message: str, *, bundle_size: int, max_commits: int,
                 hard_cap: int, old_sha: str, fix_sha: str) -> None:
        super().__init__(message)
        self.bundle_size, self.max_commits, self.hard_cap = int(bundle_size), int(max_commits), int(hard_cap)
        self.old_sha, self.fix_sha = str(old_sha), str(fix_sha)


def resolve_atomic_bundle_max_commits(explicit: Optional[int] = None) -> int:
    """Resolve hard safety cap for single minimal atomic forward-fix bundle expansion."""
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit <= 0:
            raise ValueError(f"Invalid atomic_bundle_max_commits={explicit!r}: must be a positive integer")
        return explicit
    raw = (os.environ.get("AIMBA_ATOMIC_BUNDLE_MAX_COMMITS") or "").strip()
    if not raw:
        return DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(f"Invalid AIMBA_ATOMIC_BUNDLE_MAX_COMMITS={raw!r}: must be a positive integer") from exc
    if val <= 0:
        raise ValueError(f"Invalid AIMBA_ATOMIC_BUNDLE_MAX_COMMITS={raw!r}: must be a positive integer")
    return val


def parse_supersedes_commits(
    raw: Any,
    *,
    self_sha: Optional[str] = None,
) -> Tuple[Optional[Tuple[str, ...]], Optional[str]]:
    """Validate optional ``supersedes_commits`` field from AIMBA_REVIEW_EVIDENCE."""
    if raw is None:
        return None, None
    if not isinstance(raw, list) or not raw:
        return None, "supersedes_commits must be a non-empty list of 40-char hex SHAs"
    self_lower = self_sha.strip().lower() if isinstance(self_sha, str) and self_sha.strip() else ""
    seen: Set[str] = set()
    normalized: List[str] = []
    for item in raw:
        if not isinstance(item, str) or not _HEX40_RE.fullmatch(item):
            return None, f"invalid SHA in supersedes_commits: {item!r} (40-char hex required)"
        low = item.lower()
        if low in seen:
            return None, f"duplicate SHA in supersedes_commits: {low[:12]}"
        if self_lower and low == self_lower:
            return None, f"supersedes_commits cannot reference self commit {low[:12]}"
        seen.add(low)
        normalized.append(low)
    return tuple(normalized), None


def verify_supersedes_prompt_binding(
    prompt_text: str,
    supersedes_commits: Sequence[str],
    *,
    role: str,
    sid: str,
    integration_commit_sha: Optional[str] = None,
) -> Tuple[bool, str]:
    """Require a reviewer cold-start prompt to explicitly bind every superseded SHA and C_fix."""
    if not supersedes_commits:
        return True, "ok"
    low_prompt = (prompt_text or "").lower()
    if integration_commit_sha is not None and str(integration_commit_sha).strip():
        fix_sha = str(integration_commit_sha).strip().lower()
        if not _HEX40_RE.fullmatch(fix_sha):
            return False, f"{role} {sid} invalid integration commit SHA {integration_commit_sha!r}"
        if fix_sha not in low_prompt:
            return False, f"{role} {sid} prompt is not bound to forward-fix commit {fix_sha[:12]}"
    for raw_sha in supersedes_commits:
        if not isinstance(raw_sha, str) or not _HEX40_RE.fullmatch(raw_sha):
            return False, f"{role} {sid} invalid superseded commit SHA {raw_sha!r}"
        low_sha = raw_sha.lower()
        if low_sha not in low_prompt:
            return False, f"{role} {sid} prompt is not bound to superseded commit {low_sha[:12]}"
    return True, "ok"


def extract_superseding_marker_comments(
    comments: Sequence[Any],
    *,
    target_sha: Optional[str] = None,
    self_sha: Optional[str] = None,
) -> List[Tuple[str, Tuple[str, ...]]]:
    """Return ``(marker_text, supersedes_tuple)`` for markers declaring valid supersedes_commits."""
    target_low = target_sha.strip().lower() if isinstance(target_sha, str) and target_sha.strip() else None
    results: List[Tuple[str, Tuple[str, ...]]] = []
    for comment in comments or ():
        body = _comment_body(comment)
        for match in _MARKER_RE.finditer(body):
            try:
                obj = json.loads(match.group(1))
            except (TypeError, json.JSONDecodeError):
                continue
            if not isinstance(obj, dict) or "supersedes_commits" not in obj:
                continue
            parsed, err = parse_supersedes_commits(obj.get("supersedes_commits"), self_sha=self_sha)
            if err is not None or not parsed:
                continue
            if target_low is not None and target_low not in parsed:
                continue
            results.append((match.group(0), parsed))
    return results


def extract_declared_supersedes_shas(
    comments: Sequence[Any],
    *,
    self_sha: Optional[str] = None,
) -> Set[str]:
    """Collect all syntactically valid 40-char SHAs declared in supersedes_commits markers."""
    declared: Set[str] = set()
    for _marker, shas in extract_superseding_marker_comments(comments, self_sha=self_sha):
        declared.update(shas)
    return declared


def is_strict_ancestor(repo_dir: Optional[str], old_sha: str, fix_sha: str) -> Tuple[bool, str]:
    """Fail-Closed git ancestry proof: require ``old_sha != fix_sha`` and ``old_sha`` ancestor of ``fix_sha``."""
    if not repo_dir:
        return False, "repo_dir is required for forward-fix ancestry verification"
    old_low = str(old_sha or "").strip().lower()
    fix_low = str(fix_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(old_low) or not _HEX40_RE.fullmatch(fix_low):
        return False, "invalid 40-char commit SHA for ancestry verification"
    if old_low == fix_low:
        return False, "commit cannot supersede itself"
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", old_low, fix_low],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"git merge-base --is-ancestor error: {exc}"
    if proc.returncode == 0:
        return True, "ok"
    if proc.returncode == 1:
        return False, f"{old_low[:12]} is not an ancestor of {fix_low[:12]}"
    detail = (proc.stderr or proc.stdout or "").strip()
    return False, f"git merge-base --is-ancestor failed (rc={proc.returncode}): {detail}"


def _record_commit_sha(record: Mapping[str, Any]) -> str:
    commit = record.get("commit")
    if isinstance(commit, Mapping):
        return str(commit.get("sha") or "").strip().lower()
    return ""


def resolve_forward_fix_superseding_audit(
    ordered_commits: Sequence[Any],
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    verify_evidence: Callable[[Any], Any],
    *,
    repo_dir: Optional[str],
    append_verified_via: Callable[[Dict[str, Any], str], None],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified C_old commits cleanly superseded by a later verified C_fix in the same sequence."""
    ordered_shas = [
        str(c.get("sha") or "").strip().lower()
        for c in ordered_commits
        if isinstance(c, Mapping) and _HEX40_RE.fullmatch(str(c.get("sha") or "").strip())
    ]
    index_by_sha: Dict[str, int] = {sha: idx for idx, sha in enumerate(ordered_shas)}
    if not repo_dir or not verified or not unverified:
        return list(verified), list(unverified)

    new_verified: List[Dict[str, Any]] = list(verified)
    remaining_unverified: List[Dict[str, Any]] = []

    for u_rec in unverified:
        old_sha = _record_commit_sha(u_rec)
        # C_old must still satisfy the 4-condition PR provenance contract on the release branch.
        if not old_sha or old_sha not in index_by_sha or not isinstance(u_rec.get("pr_meta"), Mapping):
            remaining_unverified.append(u_rec)
            continue
        old_idx = index_by_sha[old_sha]
        superseded = False

        for v_rec in verified:
            fix_sha = _record_commit_sha(v_rec)
            if not fix_sha or fix_sha not in index_by_sha:
                continue
            if index_by_sha[fix_sha] <= old_idx:
                continue
            fix_meta = v_rec.get("pr_meta")
            if not isinstance(fix_meta, Mapping):
                continue
            marker_entries = extract_superseding_marker_comments(
                fix_meta.get("comments") or (),
                target_sha=old_sha,
                self_sha=fix_sha,
            )
            if not marker_entries:
                continue
            anc_ok, _anc_reason = is_strict_ancestor(repo_dir, old_sha, fix_sha)
            if not anc_ok:
                continue
            # Re-verify C_fix using ONLY the marker(s) that explicitly declare old_sha in supersedes_commits.
            filtered_meta = dict(fix_meta)
            filtered_meta["comments"] = [{"body": m_text} for m_text, _ in marker_entries]
            filtered_meta["_integration_commit_sha"] = fix_sha
            filtered_meta["_supersedes_target_sha"] = old_sha
            try:
                outcome = verify_evidence(filtered_meta)
            except Exception as exc:
                if type(exc).__name__ == "UnsupportedGitVersionError":
                    raise
                outcome = (False, f"forward-fix verification error: {exc}")
            ok = bool(outcome[0]) if isinstance(outcome, tuple) and outcome else False
            if not ok:
                continue

            promoted = dict(u_rec)
            promoted.pop("reason", None)
            append_verified_via(promoted, "superseded_by_forward_fix")
            promoted["superseded_by_commit"] = fix_sha
            promoted["superseded_by_pr"] = v_rec.get("pr_number")
            new_verified.append(promoted)
            existing_sup = v_rec.setdefault("supersedes_commits", [])
            if old_sha not in existing_sup:
                existing_sup.append(old_sha)
            superseded = True
            break

        if not superseded:
            remaining_unverified.append(u_rec)

    new_verified.sort(key=lambda rec: index_by_sha.get(_record_commit_sha(rec), len(ordered_shas)))
    return new_verified, remaining_unverified


def enforce_atomic_max_commits_prefix(
    commit_shas: Sequence[str],
    effective_max: int,
    *,
    repo_dir: str,
    fetch_commit_comments: Callable[[str], Sequence[Any]],
    atomic_bundle_max_commits: Optional[int] = None,
) -> List[str]:
    """Truncate ``commit_shas`` to at most ``effective_max`` without splitting any [C_old..C_fix] bundle.

    If a commit at index ``>= selected_limit`` declares ``supersedes_commits`` targeting an ancestor
    at index ``< selected_limit``, shrinks ``selected_limit`` to strictly before the earliest split
    ``C_old``. If shrinking reaches ``0`` (the leading minimal atomic bundle spans ``> effective_max``),
    auto-expands to the minimal closed atomic prefix up to ``AIMBA_ATOMIC_BUNDLE_MAX_COMMITS``
    (default 64); raises structured ``AtomicBundleBlockedError`` if that bundle still exceeds the cap.
    """
    hard_cap = resolve_atomic_bundle_max_commits(atomic_bundle_max_commits)
    shas = [str(s).strip().lower() for s in commit_shas]
    if effective_max <= 0 or len(shas) <= effective_max:
        return shas
    index_by_sha = {sha: idx for idx, sha in enumerate(shas)}
    declared_old_indices_cache: Dict[int, List[int]] = {}

    def _get_declared_old_indices(fix_idx: int) -> List[int]:
        if fix_idx in declared_old_indices_cache:
            return declared_old_indices_cache[fix_idx]
        fix_sha = shas[fix_idx]
        comments = fetch_commit_comments(fix_sha) or ()
        declared = extract_declared_supersedes_shas(comments, self_sha=fix_sha)
        matched: List[int] = []
        for old_sha in declared:
            old_idx = index_by_sha.get(old_sha)
            if old_idx is not None and old_idx < fix_idx:
                anc_ok, _ = is_strict_ancestor(repo_dir, old_sha, fix_sha)
                if anc_ok:
                    matched.append(old_idx)
        declared_old_indices_cache[fix_idx] = matched
        return matched

    limit = effective_max
    scanned_from = len(shas)
    last_crossing: Optional[Tuple[str, str]] = None
    while True:
        new_limit = limit
        for fix_idx in range(limit, scanned_from):
            for old_idx in _get_declared_old_indices(fix_idx):
                if old_idx < new_limit:
                    new_limit = old_idx
                    last_crossing = (shas[old_idx], shas[fix_idx])
        scanned_from = limit
        if new_limit == limit:
            break
        limit = new_limit
        if limit == 0:
            expanded = 1
            while True:
                next_expanded = expanded
                for fix_idx in range(len(shas) - 1, expanded - 1, -1):
                    if fix_idx + 1 <= next_expanded:
                        break
                    old_indices = _get_declared_old_indices(fix_idx)
                    if any(old_idx < next_expanded for old_idx in old_indices):
                        next_expanded = fix_idx + 1
                        last_crossing = (shas[min(old_indices)], shas[fix_idx])
                if next_expanded == expanded:
                    break
                expanded = next_expanded
            if expanded <= hard_cap:
                return shas[:expanded]
            old_s, fix_s = last_crossing or (shas[0], shas[min(expanded - 1, len(shas) - 1)])
            raise AtomicBundleBlockedError(
                f"Fail-Closed: single minimal atomic forward-fix bundle ({old_s[:12]} -> {fix_s[:12]}) "
                f"requires {expanded} commits, exceeding hard cap {hard_cap} "
                f"(max_commits={effective_max}); raise AIMBA_ATOMIC_BUNDLE_MAX_COMMITS or split the bundle",
                bundle_size=expanded, max_commits=effective_max, hard_cap=hard_cap,
                old_sha=old_s, fix_sha=fix_s)
    return shas[:limit]


def resolve_promotion_split_superseding(
    candidates: Sequence[Any],
    verified: Sequence[Any],
    failures: Sequence[Any],
    *,
    repo: str,
    repo_dir: str,
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    fetch_commit: Optional[Callable[[str], Any]],
    verify_rebased_fn: Callable[..., Tuple[bool, str, str]],
) -> Tuple[List[Any], List[Any]]:
    """Promote evidence-failed C_old candidates validly superseded by a later verified C_fix candidate."""
    if not candidates or not verified or not failures or not repo_dir or session_verifier is None:
        return list(verified), list(failures)
    index_by_sha = {str(c.sha or "").strip().lower(): idx for idx, c in enumerate(candidates)}
    cand_by_sha = {str(c.sha or "").strip().lower(): c for c in candidates}
    verified_list = list(verified)
    remaining_failures: List[Any] = []

    for fail in failures:
        if getattr(fail, "stage", "") != "evidence":
            remaining_failures.append(fail)
            continue
        old_sha = str(getattr(fail, "sha", "") or "").strip().lower()
        old_cand = cand_by_sha.get(old_sha)
        if old_cand is None or old_sha not in index_by_sha or getattr(old_cand, "is_open_pr", False):
            remaining_failures.append(fail)
            continue
        old_idx = index_by_sha[old_sha]
        superseded = False

        for v_cand in verified:
            if getattr(v_cand, "is_open_pr", False):
                continue
            fix_sha = str(v_cand.sha or "").strip().lower()
            if fix_sha not in index_by_sha or index_by_sha[fix_sha] <= old_idx:
                continue
            marker_entries = extract_superseding_marker_comments(
                v_cand.comments,
                target_sha=old_sha,
                self_sha=fix_sha,
            )
            if not marker_entries:
                continue
            anc_ok, _ = is_strict_ancestor(repo_dir, old_sha, fix_sha)
            if not anc_ok:
                continue
            ok, _reason, _via = verify_rebased_fn(
                [m_text for m_text, _ in marker_entries], v_cand.head_sha, v_cand.sha,
                review_verifier=review_verifier, session_verifier=session_verifier,
                pr_number=v_cand.pr_number, repo=repo, repo_dir=repo_dir,
                fetch_commit=fetch_commit,
            )
            if ok:
                verified_list.append(old_cand)
                superseded = True
                break

        if not superseded:
            remaining_failures.append(fail)

    verified_list.sort(key=lambda c: index_by_sha.get(str(c.sha or "").strip().lower(), len(candidates)))
    return verified_list, remaining_failures


def _read_changed_files_bounded(
    repo_dir: str,
    sha: str,
    *,
    timeout_seconds: float,
    max_output_bytes: int,
) -> Tuple[Optional[Set[bytes]], int]:
    """Stream NUL-delimited changed paths for ``sha`` (including merge commits via ``-m``)
    under strict time and byte-memory budgets. Always returns ``(files_or_none, bytes_consumed)``
    so callers charge consumed bytes against the aggregate budget even on failure or overflow."""
    if timeout_seconds <= 0 or max_output_bytes <= 0:
        return (None, 0)
    deadline = time.monotonic() + timeout_seconds
    cmd = ["git", "-C", str(repo_dir), "diff-tree", "-m", "--no-commit-id", "--name-only", "-r", "--root", "-z", sha]
    proc: Optional[subprocess.Popen[bytes]] = None
    sel: Optional[selectors.BaseSelector] = None
    chunks: List[bytes] = []
    total_bytes = 0
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        stdout = proc.stdout
        if stdout is None:
            return (None, total_bytes)
        fd = stdout.fileno()
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return (None, total_bytes)
            events = sel.select(timeout=remaining)
            if not events:
                return (None, total_bytes)
            data = os.read(fd, 65536)
            if not data:
                break
            total_bytes += len(data)
            if total_bytes > max_output_bytes:
                return (None, total_bytes)
            chunks.append(data)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return (None, total_bytes)
        rc = proc.wait(timeout=remaining)
        if rc != 0:
            return (None, total_bytes)
        raw = b"".join(chunks)
        return ({p for p in raw.split(b"\0") if p}, total_bytes)
    except (OSError, subprocess.SubprocessError):
        return (None, total_bytes)
    finally:
        if sel is not None:
            try:
                sel.close()
            except OSError:
                pass
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5)
                except (OSError, subprocess.SubprocessError):
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass


def group_atomic_candidate_units(
    candidates: Sequence[T],
    *,
    repo_dir: str,
) -> List[Tuple[T, ...]]:
    """Group candidates into indivisible atomic units via supersedes_commits connected components.

    Before allowing a non-adjacent atomic component ``[C_old, ..., C_fix]`` to skip over an
    intermediate candidate ``C_mid``, verify that ``C_mid`` and every lagging commit in the
    component touch strictly disjoint file sets. If any file overlaps or changed-file
    inspection fails (Fail-Closed), merge ``C_mid`` into the component to preserve
    topological commit order.
    """
    n = len(candidates)
    if n == 0:
        return []
    index_by_sha = {str(getattr(c, "sha", "") or "").strip().lower(): idx for idx, c in enumerate(candidates)}
    parent = list(range(n))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    has_edge = False
    for fix_idx, cand in enumerate(candidates):
        if getattr(cand, "is_open_pr", False):
            continue
        fix_sha = str(getattr(cand, "sha", "") or "").strip().lower()
        if not _HEX40_RE.fullmatch(fix_sha):
            continue
        for old_sha in extract_declared_supersedes_shas(getattr(cand, "comments", ()), self_sha=fix_sha):
            old_idx = index_by_sha.get(old_sha)
            if old_idx is None or old_idx >= fix_idx or getattr(candidates[old_idx], "is_open_pr", False):
                continue
            anc_ok, _ = is_strict_ancestor(repo_dir, old_sha, fix_sha)
            if anc_ok:
                ra, rb = _find(old_idx), _find(fix_idx)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
                has_edge = True

    if not has_edge:
        return [_AtomicUnit((c,), min_idx=idx, max_idx=idx) for idx, c in enumerate(candidates)]

    file_cache: Dict[str, Optional[Set[bytes]]] = {}
    remaining_output_bytes = 4 * 1024 * 1024
    deadline = time.monotonic() + 60.0

    def _changed_files(idx: int) -> Optional[Set[bytes]]:
        nonlocal remaining_output_bytes
        cand = candidates[idx]
        if getattr(cand, "is_open_pr", False):
            return None
        sha = str(getattr(cand, "sha", "") or "").strip().lower()
        if sha in file_cache:
            return file_cache[sha]
        if not _HEX40_RE.fullmatch(sha):
            file_cache[sha] = None
            return None
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0 or remaining_output_bytes <= 0:
            file_cache[sha] = None
            return None
        files, bytes_read = _read_changed_files_bounded(
            str(repo_dir),
            sha,
            timeout_seconds=min(30.0, remaining_time),
            max_output_bytes=remaining_output_bytes,
        )
        remaining_output_bytes = max(0, remaining_output_bytes - max(0, bytes_read))
        file_cache[sha] = files
        return files

    while True:
        groups: Dict[int, List[int]] = {}
        for idx in range(n):
            groups.setdefault(_find(idx), []).append(idx)
        merged_any = False
        for members in groups.values():
            if len(members) <= 1:
                continue
            min_i, max_i = members[0], members[-1]
            if max_i - min_i + 1 == len(members):
                continue
            member_set = set(members)
            for mid_idx in range(min_i + 1, max_i):
                if mid_idx in member_set:
                    continue
                mid_files = _changed_files(mid_idx)
                must_merge = mid_files is None
                if not must_merge:
                    for lag_idx in members:
                        if lag_idx <= mid_idx:
                            continue
                        lag_files = _changed_files(lag_idx)
                        if lag_files is None or bool(mid_files & lag_files):
                            must_merge = True
                            break
                if must_merge:
                    ra, rb = _find(mid_idx), _find(min_i)
                    if ra != rb:
                        parent[max(ra, rb)] = min(ra, rb)
                        merged_any = True
        if not merged_any:
            break

    groups: Dict[int, List[int]] = {}
    for idx in range(n):
        groups.setdefault(_find(idx), []).append(idx)
    return [
        _AtomicUnit(
            tuple(candidates[i] for i in groups[root]),
            min_idx=groups[root][0],
            max_idx=groups[root][-1],
        )
        for root in sorted(groups)
    ]


class _AtomicUnit(tuple):
    """Tuple preserving exact Union-Find component plus original chronological index span."""

    _min_idx: int
    _max_idx: int

    def __new__(cls, items: Sequence[Any], *, min_idx: int, max_idx: int) -> "_AtomicUnit":
        obj = super().__new__(cls, items)
        obj._min_idx = int(min_idx)
        obj._max_idx = int(max_idx)
        return obj


def _unit_index_span(
    unit: Tuple[T, ...],
    fallback_pos: int,
    item_order: Optional[Callable[[T], int]],
) -> Tuple[int, int]:
    if item_order is not None and unit:
        idxs = [int(item_order(c)) for c in unit]
        return min(idxs), max(idxs)
    if isinstance(unit, _AtomicUnit):
        return unit._min_idx, unit._max_idx
    return fallback_pos, fallback_pos


def chunk_atomic_units(
    units: Sequence[Tuple[T, ...]],
    batch_size: int,
    *,
    item_order: Optional[Callable[[T], int]] = None,
) -> List[List[Tuple[T, ...]]]:
    """Pack indivisible atomic units into chunks while preserving strict chronological order across boundaries."""
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    if not units:
        return []
    indexed = sorted(
        ((_unit_index_span(u, pos, item_order), pos, u) for pos, u in enumerate(units)),
        key=lambda item: (item[0][0], item[0][1], item[1]),
    )
    # Sweep-line merge overlapping chronological spans ONLY at chunk boundaries;
    # individual Union-Find units stay distinct inside each chunk for minimal isolation.
    blocks: List[List[Tuple[T, ...]]] = []
    cur_block: List[Tuple[T, ...]] = []
    cur_max = -1
    for (u_min, u_max), _pos, unit in indexed:
        if not cur_block:
            cur_block = [unit]
            cur_max = u_max
        elif u_min <= cur_max:
            cur_block.append(unit)
            if u_max > cur_max:
                cur_max = u_max
        else:
            blocks.append(cur_block)
            cur_block = [unit]
            cur_max = u_max
    if cur_block:
        blocks.append(cur_block)

    chunks: List[List[Tuple[T, ...]]] = []
    current: List[Tuple[T, ...]] = []
    current_count = 0
    for block in blocks:
        b_len = sum(len(u) for u in block)
        if current and current_count + b_len > batch_size:
            chunks.append(current)
            current = list(block)
            current_count = b_len
        else:
            current.extend(block)
            current_count += b_len
    if current:
        chunks.append(current)
    return chunks


def expand_rejected_prs_for_atomic_bundles(
    rejected_prs: Sequence[int],
    candidates: Sequence[Any],
    *,
    repo_dir: str,
) -> List[int]:
    """Expand Owner PR-level rejections to include entire atomic [C_old..C_fix] bundles."""
    rejected_set = set(int(p) for p in rejected_prs)
    if not rejected_set or not candidates:
        return list(rejected_prs)
    units = group_atomic_candidate_units(candidates, repo_dir=repo_dir)
    expanded_set = set(rejected_set)
    for unit in units:
        unit_prs = [int(c.pr_number) for c in unit]
        if any(p in rejected_set for p in unit_prs):
            expanded_set.update(unit_prs)
    return [int(c.pr_number) for c in candidates if int(c.pr_number) in expanded_set]


def fetch_tail_commit_comments(
    tail_sha: str,
    *,
    get_subject: Callable[[str], str],
    extract_pr_numbers: Callable[[Sequence[str]], List[int]],
    get_pr_metadata: Callable[[int], Any],
    resolve_pr_number: Callable[[str], Optional[int]],
    is_zero_diff_bridge_commit: Optional[Callable[[str], bool]] = None,
    pr_metadata_cache: Optional[Dict[int, Any]] = None,
    resolved_pr_cache: Optional[Dict[str, Optional[int]]] = None,
) -> Sequence[Any]:
    """Fail-Closed PR comment lookup for a tail commit during max_commits truncation."""
    clean_sha = str(tail_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise RuntimeError(f"Fail-Closed: invalid tail commit SHA {tail_sha!r} during max_commits truncation")

    if is_zero_diff_bridge_commit is not None:
        try:
            is_bridge = is_zero_diff_bridge_commit(clean_sha)
        except Exception as exc:
            raise RuntimeError(f"Fail-Closed: zero-diff bridge check failed for tail commit {clean_sha[:12]}: {exc}") from exc
        if is_bridge is True:
            return ()

    def _validated_comments(meta: Any) -> Optional[Sequence[Any]]:
        if not isinstance(meta, Mapping):
            return None
        merge_obj = meta.get("mergeCommit")
        oid = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
        if oid != clean_sha:
            return None
        if "comments" not in meta or meta.get("comments") is None:
            raise RuntimeError(f"Fail-Closed: missing comments metadata for tail commit {clean_sha[:12]}")
        comments = meta.get("comments")
        if not isinstance(comments, Sequence) or isinstance(comments, (str, bytes, bytearray)):
            raise RuntimeError(f"Fail-Closed: malformed comments metadata for tail commit {clean_sha[:12]}")
        return comments

    def _cached_pr_meta(pr_number: int) -> Any:
        if pr_metadata_cache is not None and pr_number in pr_metadata_cache:
            return pr_metadata_cache[pr_number]
        meta_obj = get_pr_metadata(pr_number)
        if pr_metadata_cache is not None:
            pr_metadata_cache[pr_number] = meta_obj
        return meta_obj

    subject = str(get_subject(clean_sha) or "").strip()
    nums = extract_pr_numbers([subject])
    attempted_subject_pr: Optional[Tuple[int, Any]] = None
    if nums:
        try:
            cand = _cached_pr_meta(nums[0])
            attempted_subject_pr = (nums[0], cand)
        except Exception:
            cand = None
        verified_comments = _validated_comments(cand)
        if verified_comments is not None:
            return verified_comments

    try:
        if resolved_pr_cache is not None and clean_sha in resolved_pr_cache:
            pr_num = resolved_pr_cache[clean_sha]
        else:
            pr_num = resolve_pr_number(clean_sha)
            if resolved_pr_cache is not None:
                resolved_pr_cache[clean_sha] = pr_num
    except Exception as exc:
        raise RuntimeError(f"Fail-Closed: reverse PR lookup failed for tail commit {clean_sha[:12]}: {exc}") from exc
    if not isinstance(pr_num, int) or isinstance(pr_num, bool) or pr_num <= 0:
        raise RuntimeError(f"Fail-Closed: cannot resolve PR metadata for tail commit {clean_sha[:12]} during max_commits truncation")
    if attempted_subject_pr is not None and attempted_subject_pr[0] == pr_num:
        meta = attempted_subject_pr[1]
    else:
        try:
            meta = _cached_pr_meta(pr_num)
        except Exception as exc:
            raise RuntimeError(f"Fail-Closed: failed to fetch PR #{pr_num} metadata for tail commit {clean_sha[:12]}: {exc}") from exc
    verified_comments = _validated_comments(meta)
    if verified_comments is None:
        raise RuntimeError(f"Fail-Closed: tail commit {clean_sha[:12]} metadata mismatch or missing mergeCommit for PR #{pr_num}")
    return verified_comments
