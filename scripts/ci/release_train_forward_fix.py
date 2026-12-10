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
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, TypeVar

sys.modules.setdefault("release_train_forward_fix", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_forward_fix", sys.modules[__name__])

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_MARKER_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->", re.S)
DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS = 64


class AtomicBundleBlockedError(RuntimeError):
    """Raised Fail-Closed when the minimal leading atomic bundle exceeds safety cap."""
    train_state = "blocked"


def resolve_atomic_bundle_max_commits(explicit: Optional[int] = None) -> int:
    raw = os.environ.get("AIMBA_ATOMIC_BUNDLE_MAX_COMMITS") if explicit is None else str(explicit)
    if raw is None or not str(raw).strip():
        return DEFAULT_ATOMIC_BUNDLE_MAX_COMMITS
    val = int(str(raw).strip())
    if val <= 0:
        raise ValueError(f"AIMBA_ATOMIC_BUNDLE_MAX_COMMITS must be > 0, got {raw!r}")
    return val

T = TypeVar("T")


def _comment_body(comment: Any) -> str:
    if isinstance(comment, str):
        return comment
    if isinstance(comment, Mapping):
        return str(comment.get("body") or "")
    return ""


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
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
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
) -> List[str]:
    """Truncate ``commit_shas`` to at most ``effective_max`` without splitting any [C_old..C_fix] bundle.

    If a commit at index ``>= selected_limit`` declares ``supersedes_commits`` targeting an ancestor
    at index ``< selected_limit``, shrinks ``selected_limit`` to strictly before the earliest split
    ``C_old``. Raises Fail-Closed RuntimeError if shrinking would leave an empty prefix.
    """
    shas = [str(s).strip().lower() for s in commit_shas]
    if effective_max <= 0 or len(shas) <= effective_max:
        return shas
    index_by_sha = {sha: idx for idx, sha in enumerate(shas)}
    comments_cache: Dict[str, Sequence[Any]] = {}

    def _get_declared_old_indices(fix_idx: int) -> List[int]:
        fix_sha = shas[fix_idx]
        if fix_sha not in comments_cache:
            comments_cache[fix_sha] = fetch_commit_comments(fix_sha) or ()
        declared = extract_declared_supersedes_shas(comments_cache[fix_sha], self_sha=fix_sha)
        matched: List[int] = []
        for old_sha in declared:
            old_idx = index_by_sha.get(old_sha)
            if old_idx is not None and old_idx < fix_idx:
                anc_ok, _ = is_strict_ancestor(repo_dir, old_sha, fix_sha)
                if anc_ok:
                    matched.append(old_idx)
        return matched

    limit = effective_max
    last_crossing: Optional[Tuple[str, str]] = None
    while True:
        new_limit = limit
        for fix_idx in range(limit, len(shas)):
            for old_idx in _get_declared_old_indices(fix_idx):
                if old_idx < new_limit:
                    new_limit = old_idx
                    last_crossing = (shas[old_idx], shas[fix_idx])
        if new_limit == limit:
            break
        limit = new_limit
        if limit == 0:
            old_s, fix_s = last_crossing or (shas[0], shas[effective_max])
            cap = max(resolve_atomic_bundle_max_commits(), effective_max)
            bundle_end = 1
            while True:
                expanded = bundle_end
                for fix_idx in range(bundle_end, len(shas)):
                    for old_idx in _get_declared_old_indices(fix_idx):
                        if old_idx < bundle_end and fix_idx + 1 > expanded:
                            expanded = fix_idx + 1
                if expanded == bundle_end:
                    break
                bundle_end = expanded
            if bundle_end <= cap:
                return shas[:bundle_end]
            raise AtomicBundleBlockedError(
                f"Fail-Closed: max_commits={effective_max} would split atomic forward-fix bundle "
                f"({old_s[:12]} -> {fix_s[:12]}); minimal bundle ({bundle_end} commits) exceeds cap {cap}"
            )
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
                [m_text for m_text, _ in marker_entries],
                v_cand.head_sha,
                v_cand.sha,
                review_verifier=review_verifier,
                session_verifier=session_verifier,
                pr_number=v_cand.pr_number,
                repo=repo,
                repo_dir=repo_dir,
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


def group_atomic_candidate_units(
    candidates: Sequence[T],
    *,
    repo_dir: str,
) -> List[Tuple[T, ...]]:
    """Group candidates into indivisible atomic units so [C_old..C_fix] is never split."""
    n = len(candidates)
    if n == 0:
        return []
    index_by_sha = {str(getattr(c, "sha", "") or "").strip().lower(): idx for idx, c in enumerate(candidates)}
    spans: List[Tuple[int, int]] = []
    for fix_idx, cand in enumerate(candidates):
        if getattr(cand, "is_open_pr", False):
            continue
        fix_sha = str(getattr(cand, "sha", "") or "").strip().lower()
        if not _HEX40_RE.fullmatch(fix_sha):
            continue
        declared = extract_declared_supersedes_shas(getattr(cand, "comments", ()), self_sha=fix_sha)
        for old_sha in declared:
            old_idx = index_by_sha.get(old_sha)
            if old_idx is None or old_idx >= fix_idx or getattr(candidates[old_idx], "is_open_pr", False):
                continue
            anc_ok, _ = is_strict_ancestor(repo_dir, old_sha, fix_sha)
            if anc_ok:
                spans.append((old_idx, fix_idx))

    if not spans:
        return [(c,) for c in candidates]

    spans.sort()
    merged: List[Tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    units: List[Tuple[T, ...]] = []
    cursor = 0
    for start, end in merged:
        while cursor < start:
            units.append((candidates[cursor],))
            cursor += 1
        units.append(tuple(candidates[start : end + 1]))
        cursor = end + 1
    while cursor < n:
        units.append((candidates[cursor],))
        cursor += 1
    return units


def chunk_atomic_units(
    units: Sequence[Tuple[T, ...]],
    batch_size: int,
) -> List[List[Tuple[T, ...]]]:
    """Pack indivisible atomic units into chunks without ever splitting a unit."""
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    chunks: List[List[Tuple[T, ...]]] = []
    current: List[Tuple[T, ...]] = []
    current_count = 0
    for unit in units:
        u_len = len(unit)
        if current and current_count + u_len > batch_size:
            chunks.append(current)
            current = [unit]
            current_count = u_len
        else:
            current.append(unit)
            current_count += u_len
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
) -> Sequence[Any]:
    """Fail-Closed PR comment lookup for a tail commit during max_commits truncation."""
    clean_sha = str(tail_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_sha):
        raise RuntimeError(f"Fail-Closed: invalid tail commit SHA {tail_sha!r} during max_commits truncation")

    if is_zero_diff_bridge_commit is not None:
        try:
            is_bridge = is_zero_diff_bridge_commit(clean_sha)
        except Exception as exc:
            raise RuntimeError(
                f"Fail-Closed: zero-diff bridge check failed for tail commit {clean_sha[:12]}: {exc}"
            ) from exc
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

    subject = str(get_subject(clean_sha) or "").strip()
    nums = extract_pr_numbers([subject])
    if nums:
        try:
            cand = get_pr_metadata(nums[0])
        except Exception:
            cand = None
        verified_comments = _validated_comments(cand)
        if verified_comments is not None:
            return verified_comments

    try:
        pr_num = resolve_pr_number(clean_sha)
    except Exception as exc:
        raise RuntimeError(
            f"Fail-Closed: reverse PR lookup failed for tail commit {clean_sha[:12]}: {exc}"
        ) from exc
    if not isinstance(pr_num, int) or isinstance(pr_num, bool) or pr_num <= 0:
        raise RuntimeError(
            f"Fail-Closed: cannot resolve PR metadata for tail commit {clean_sha[:12]} during max_commits truncation"
        )
    try:
        meta = get_pr_metadata(pr_num)
    except Exception as exc:
        raise RuntimeError(
            f"Fail-Closed: failed to fetch PR #{pr_num} metadata for tail commit {clean_sha[:12]}: {exc}"
        ) from exc
    verified_comments = _validated_comments(meta)
    if verified_comments is None:
        raise RuntimeError(
            f"Fail-Closed: tail commit {clean_sha[:12]} metadata mismatch or missing mergeCommit for PR #{pr_num}"
        )
    return verified_comments
