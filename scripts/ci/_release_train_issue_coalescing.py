"""Tier-1 issue-level coalescing for integrated PRs (all-or-nothing audit & replay)."""
from __future__ import annotations

import hashlib
import re

from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from release_train_issue_binding import (
        _has_issue_exemption_label,
        extract_linked_issue_numbers,
    )
except ImportError:  # pragma: no cover
    from scripts.ci.release_train_issue_binding import (  # type: ignore[no-redef]
        _has_issue_exemption_label,
        extract_linked_issue_numbers,
    )


def _is_strict_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def extract_pr_issue_bundle_keys(
    item: Mapping[str, Any],
    *,
    repo_name: str = "",
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    """Return sorted same-repo issue numbers for a PR record, or (None, error) fail-closed."""
    pr_num = item.get("pr_number")
    if pr_num is None:
        return (), None
    if not _is_strict_pos_int(pr_num):
        return None, "invalid_pr_number_for_issue_coalescing"

    pr_meta = item.get("pr_meta")
    if not isinstance(pr_meta, Mapping):
        return None, "missing_pr_metadata_for_issue_coalescing"

    target_repo = str(repo_name or "").strip().lower()
    issue_nums: List[int] = []

    closing_refs = pr_meta.get("closingIssuesReferences")
    if closing_refs is not None:
        if not isinstance(closing_refs, Sequence) or isinstance(closing_refs, (str, bytes, bytearray)):
            return None, "malformed_closing_issues_references"
        for entry in closing_refs:
            if not isinstance(entry, Mapping):
                return None, "malformed_closing_issues_entry"
            num = entry.get("number")
            if num is None:
                continue
            if not _is_strict_pos_int(num):
                return None, "malformed_closing_issues_number"
            if num == pr_num:
                continue
            repo_obj = entry.get("repository")
            if isinstance(repo_obj, Mapping):
                nwo = str(repo_obj.get("nameWithOwner") or "").strip().lower()
                if target_repo and nwo and nwo != target_repo:
                    continue
            issue_nums.append(num)

    if not issue_nums:
        title = str(pr_meta.get("title") or "")
        body = str(pr_meta.get("body") or "")
        for num in extract_linked_issue_numbers(title, body, repo_name=target_repo):
            if _is_strict_pos_int(num) and num != pr_num:
                issue_nums.append(num)

    if not issue_nums and _has_issue_exemption_label(pr_meta.get("labels")):
        return (), None

    return tuple(sorted(set(issue_nums))), None


def coalesce_issue_bundles(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_name: str = "",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Group PRs sharing same-repo issues into all-or-nothing bundles.

    Every PR still passes independent evidence verification first. If any PR
    within an issue-connected component is unverified (or fails metadata
    extraction fail-closed), all sibling PRs in that component are blocked and
    moved to ``unverified``. Preserves original commit ordering.
    """
    parent: Dict[int, int] = {}

    def _find(x: int) -> int:
        while parent.get(x, x) != x:
            parent[x] = parent.get(parent[x], parent[x])
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            lo, hi = (ra, rb) if ra < rb else (rb, ra)
            parent[hi] = lo

    v_keys: List[Tuple[Optional[Tuple[int, ...]], Optional[str]]] = []
    for item in verified:
        keys, err = extract_pr_issue_bundle_keys(item, repo_name=repo_name)
        v_keys.append((keys, err))
        if keys:
            first = keys[0]
            parent.setdefault(first, first)
            for k in keys[1:]:
                parent.setdefault(k, k)
                _union(first, k)

    u_keys: List[Tuple[Optional[Tuple[int, ...]], Optional[str]]] = []
    for item in unverified:
        keys, err = extract_pr_issue_bundle_keys(item, repo_name=repo_name)
        u_keys.append((keys, err))
        if keys:
            first = keys[0]
            parent.setdefault(first, first)
            for k in keys[1:]:
                parent.setdefault(k, k)
                _union(first, k)

    blocked_roots: set[int] = set()
    for keys, _err in u_keys:
        if keys:
            blocked_roots.add(_find(keys[0]))
    for keys, err in v_keys:
        if err is not None and keys:
            blocked_roots.add(_find(keys[0]))

    root_issues: Dict[int, List[int]] = {}
    for issue_num in sorted(parent):
        root_issues.setdefault(_find(issue_num), []).append(issue_num)

    new_verified: List[Dict[str, Any]] = []
    new_unverified: List[Dict[str, Any]] = [dict(item) for item in unverified]

    for item, (keys, err) in zip(verified, v_keys):
        rec = dict(item)
        if err is not None:
            rec["reason"] = err
            new_unverified.append(rec)
            continue
        if keys:
            root = _find(keys[0])
            if root in blocked_roots:
                rec["reason"] = f"issue_bundle_blocked_by_unverified_sibling:#{root}"
                rec["issue_bundle_issues"] = root_issues.get(root, list(keys))
                new_unverified.append(rec)
                continue
            comp_issues = root_issues.get(root, list(keys))
            rec["issue_bundle_id"] = f"issue-bundle:#{root}"
            rec["issue_bundle_issues"] = comp_issues
        new_verified.append(rec)

    return new_verified, new_unverified


def collect_squash_preserved_markers(
    run_git_fn: Any,
    repo_dir: str,
    chosen_mb: str,
    pr_head: str,
    *,
    is_hex40_fn: Any,
    attest_re: Any,
    supersedes_marker_re: Any,
    supersedes_trailer_re: Any,
) -> List[str]:
    rev = run_git_fn(repo_dir, ["rev-list", "--reverse", f"{chosen_mb}..{pr_head}"])
    if rev.returncode != 0:
        return []
    preserved: List[str] = []
    seen: set[str] = set()
    for line in rev.stdout.splitlines():
        csha = line.strip()
        if not is_hex40_fn(csha):
            continue
        show = run_git_fn(repo_dir, ["show", "-s", "--format=%B", csha])
        if show.returncode != 0 or not show.stdout:
            continue
        body = show.stdout
        for pattern in (attest_re, supersedes_marker_re):
            for match in pattern.finditer(body):
                token = match.group(0).strip()
                if token and token not in seen:
                    seen.add(token)
                    preserved.append(token)
        for match in supersedes_trailer_re.finditer(body):
            token = match.group(0).strip()
            if token and token not in seen:
                seen.add(token)
                preserved.append(token)
    return preserved


def rollback_failed_issue_bundles_on_replay(
    verified: Sequence[Mapping[str, Any]],
    replayed: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
    *,
    base_head: str,
    max_replayed: int,
    convergence_ref: Optional[str],
    reconciled_files: Optional[set[str]],
    run_git: Any,
    item_sha_fn: Any,
    replay_commit_into_fn: Any,
) -> List[Dict[str, Any]]:
    failed_bundles: set[str] = set()
    cumulative_replayed = len(replayed)
    max_rounds = len(verified) + 1
    for _ in range(max_rounds):
        ejected_shas = {e.get("commit") for e in ejected if e.get("commit")}
        newly_failed: set[str] = set()
        for item in verified:
            bid = item.get("issue_bundle_id")
            if not isinstance(bid, str) or not bid or bid in failed_bundles:
                continue
            csha = item_sha_fn(item)
            if csha and csha in ejected_shas:
                newly_failed.add(bid)
        if not newly_failed:
            break
        failed_bundles.update(newly_failed)
        if not (base_head and any(r.get("issue_bundle_id") in failed_bundles for r in replayed)):
            break
        reset_proc = run_git(["reset", "--hard", base_head])
        if getattr(reset_proc, "returncode", 0) != 0:
            raise RuntimeError(f"Fail-Closed: git reset --hard {base_head[:12]} failed during issue bundle rollback")
        if reconciled_files is not None:
            reconciled_files.clear()
        budget_left = (max_replayed - cumulative_replayed) if max_replayed > 0 else 0
        if max_replayed > 0 and budget_left <= 0:
            replayed = []
            break
        remaining_items = [
            item
            for item in verified
            if item.get("issue_bundle_id") not in failed_bundles
            and not ((csha := item_sha_fn(item)) and csha in ejected_shas)
        ]
        replayed_clean: List[Dict[str, Any]] = []
        for idx, item in enumerate(remaining_items):
            if max_replayed > 0 and len(replayed_clean) >= budget_left:
                break
            replay_commit_into_fn(
                item,
                run_git,
                replayed_clean,
                ejected,
                later_items=remaining_items[idx + 1 :],
                convergence_ref=convergence_ref,
                reconciled_files=reconciled_files,
            )
        cumulative_replayed += len(replayed_clean)
        replayed = replayed_clean

    if not failed_bundles:
        return replayed

    ejected_shas = {e.get("commit") for e in ejected if e.get("commit")}
    for item in verified:
        bid = item.get("issue_bundle_id")
        if bid in failed_bundles:
            csha = item_sha_fn(item)
            if not (csha and csha in ejected_shas):
                ejected.append({
                    "number": item.get("pr_number"),
                    "commit": csha,
                    "reason": f"issue_bundle_replay_blocked:{bid}",
                    "transient": True,
                })
                if csha:
                    ejected_shas.add(csha)
    return replayed

_SUPERSEDES_COMMIT_MARKER_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->",
    re.IGNORECASE,
)
_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^(?:Aimba-)?Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)
_AIMBA_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^Aimba-Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)
_UNPREFIXED_SUPERSEDES_COMMIT_TRAILER_RE = re.compile(
    r"(?im)^Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$"
)
_HEX_PREFIX_RE = re.compile(r"[0-9a-f]{7,40}")


def _is_hex40(val: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}", str(val or "").strip()))

def _extract_verified_pr_body(
    item: Mapping[str, Any],
    item_sha: str,
) -> str:
    """Return PR body only when bound to an independent review_evidence digest and head SHA."""
    pr_meta = item.get("pr_meta")
    if not isinstance(pr_meta, Mapping):
        return ""
    body = str(pr_meta.get("body") or "")
    if not body:
        return ""
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return ""
    verified_digest = str(
        review_evidence.get("verified_pr_body_sha256") or ""
    ).strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", verified_digest):
        return ""
    actual_digest = hashlib.sha256(body.encode("utf-8")).hexdigest().lower()
    if actual_digest != verified_digest:
        return ""
    verified_head = str(
        review_evidence.get("verified_head_sha") or ""
    ).strip().lower()
    head_ref_oid = str(pr_meta.get("headRefOid") or "").strip().lower()
    norm_item_sha = item_sha.strip().lower()
    if not (
        _is_hex40(verified_head)
        and _is_hex40(head_ref_oid)
        and _is_hex40(norm_item_sha)
        and verified_head == head_ref_oid == norm_item_sha
    ):
        return ""
    return body


def _has_verifiable_non_retroactive_evidence(
    item: Mapping[str, Any],
    item_sha: str,
) -> bool:
    review_evidence = item.get("review_evidence")
    if not isinstance(review_evidence, Mapping):
        return False
    if review_evidence.get("verified_via") == "retroactive_attestation":
        return False
    verified_head = str(review_evidence.get("verified_head_sha") or "").strip().lower()
    norm_item_sha = item_sha.strip().lower()
    if not (_is_hex40(verified_head) and _is_hex40(norm_item_sha) and verified_head == norm_item_sha):
        return False
    pr_meta = item.get("pr_meta")
    if isinstance(pr_meta, Mapping):
        head_ref_oid = str(pr_meta.get("headRefOid") or "").strip().lower()
        if not (_is_hex40(head_ref_oid) and head_ref_oid == norm_item_sha):
            return False
    return True


def _extract_superseded_commit_refs(
    item: Mapping[str, Any],
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> Tuple[str, ...]:
    if item.get("attested_by_pr") is not None:
        return ()
    review_evidence = item.get("review_evidence")
    item_sha = (str(item["commit"].get("sha") or "").strip() if isinstance(item.get("commit"), Mapping) else "") or ""
    if isinstance(review_evidence, Mapping):
        if review_evidence.get("verified_via") == "retroactive_attestation":
            return ()
        verified_head = str(review_evidence.get("verified_head_sha") or "").strip().lower()
        if verified_head and item_sha and verified_head != item_sha.strip().lower():
            return ()
    refs: List[str] = []
    raw_list = (
        review_evidence.get("supersedes_commits")
        if isinstance(review_evidence, Mapping)
        else None
    )
    if isinstance(raw_list, Sequence) and not isinstance(raw_list, (str, bytes, bytearray)):
        for entry in raw_list:
            token = str(entry or "").strip().lower()
            if _HEX_PREFIX_RE.fullmatch(token):
                refs.append(token)
    commit = item.get("commit")
    commit_msg = ""
    if isinstance(commit, Mapping) and isinstance(commit.get("message"), str):
        commit_msg = str(commit.get("message") or "")
    elif item_sha and run_git is not None:
        log_proc = run_git(["log", "-n", "1", "--format=%B", item_sha])
        if getattr(log_proc, "returncode", 1) == 0:
            commit_msg = str(getattr(log_proc, "stdout", "") or "")
    msg_patterns: List[Any] = [_AIMBA_SUPERSEDES_COMMIT_TRAILER_RE, _SUPERSEDES_COMMIT_MARKER_RE]
    if _has_verifiable_non_retroactive_evidence(item, item_sha):
        msg_patterns.append(_UNPREFIXED_SUPERSEDES_COMMIT_TRAILER_RE)
    for pattern in msg_patterns:
        for match in pattern.findall(commit_msg):
            for token in _HEX_PREFIX_RE.findall(match.lower()):
                refs.append(token)
    verified_body = _extract_verified_pr_body(item, item_sha)
    if verified_body:
        body_patterns: List[Any] = [_SUPERSEDES_COMMIT_MARKER_RE, _AIMBA_SUPERSEDES_COMMIT_TRAILER_RE]
        if _has_verifiable_non_retroactive_evidence(item, item_sha):
            body_patterns.append(_UNPREFIXED_SUPERSEDES_COMMIT_TRAILER_RE)
        for pattern in body_patterns:
            for match in pattern.findall(verified_body):
                for token in _HEX_PREFIX_RE.findall(match.lower()):
                    refs.append(token)
    return tuple(dict.fromkeys(refs))


def _matches_commit_sha(
    target_sha: str,
    refs: Sequence[str],
    *,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    known_shas: Sequence[str] = (),
) -> bool:
    norm = target_sha.strip().lower()
    if not _is_hex40(norm):
        return False
    norm_known = [s.strip().lower() for s in known_shas if _is_hex40(s.strip().lower())]
    for ref in refs:
        if not _HEX_PREFIX_RE.fullmatch(ref):
            continue
        if len(ref) == 40:
            if norm == ref:
                return True
            continue
        if not norm.startswith(ref):
            continue
        if norm_known and sum(1 for ks in norm_known if ks.startswith(ref)) > 1:
            continue
        if run_git is not None:
            rv = run_git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
            resolved = str(getattr(rv, "stdout", "") or "").strip().lower()
            if getattr(rv, "returncode", 1) != 0 or resolved != norm:
                continue
        return True
    return False

