"""Ordered Tier-1 Issue-Bundle coalescing and Tier-2 squash marker helpers."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_issue_bundle", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_issue_bundle", sys.modules[__name__])

from release_train_common import is_positive_int
from release_train_issue_binding import (
    _FENCE_OPEN_RE,
    _INLINE_CODE_RE,
    _UNCLOSED_INLINE_CODE_RE,
    _extract_repo_full_name,
    _has_issue_exemption_label,
    _strip_markdown_non_prose,
    _url_matches_target_repo,
    extract_linked_issue_numbers,
)

_ATTESTATION_MARKER_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\s*:[\s\S]*?-->", re.IGNORECASE)
_ATTESTATION_OPEN_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:",
    re.IGNORECASE,
)
_SUPERSEDES_HTML_RE = re.compile(r"<!--\s*aimba-supersedes-commit\s*:[\s\S]*?-->", re.IGNORECASE)
_SUPERSEDES_HTML_OPEN_RE = re.compile(r"<!--\s*aimba-supersedes-commit\b", re.IGNORECASE)
_SUPERSEDES_TRAILER_RE = re.compile(r"(?im)^(?:Aimba-)?Supersedes-Commit:\s*\S.*$")
_COMBINE_HTML_RE = re.compile(r"<!--\s*aimba-combine-with-commit\s*:[\s\S]*?-->", re.IGNORECASE)
_COMBINE_HTML_OPEN_RE = re.compile(r"<!--\s*aimba-combine-with-commit\b", re.IGNORECASE)
_COMBINE_TRAILER_RE = re.compile(r"(?im)^Aimba-Combine-With-Commit:\s*\S.*$")


def _norm_sha(value: Any) -> str:
    return str(value or "").strip().lower()


def _item_sha(item: Any) -> str:
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    return _norm_sha(commit.get("sha")) if isinstance(commit, Mapping) else ""


def _is_confirmed_bare(item: Any, pr_meta: Any = None) -> bool:
    if not isinstance(item, Mapping):
        return False
    return (
        item.get("confirmed_bare_commit") is True
        and item.get("pr_number") is None
        and pr_meta is None
        and item.get("pr_meta") is None
        and not item.get("metadata_validation_error")
    )


def extract_pr_issue_bundle_keys(
    item: Any,
    pr_meta: Optional[Mapping[str, Any]],
    repo_name: str,
) -> Tuple[Tuple[int, ...], Optional[str]]:
    """Extract same-repo linked issue keys via GraphQL refs + PR title/body (Fail-Closed)."""
    if isinstance(item, Mapping) and item.get("metadata_validation_error"):
        return (), f"metadata_validation_error:{item['metadata_validation_error']}"
    if _is_confirmed_bare(item, pr_meta):
        return (), None
    meta = pr_meta if pr_meta is not None else (item.get("pr_meta") if isinstance(item, Mapping) else None)
    pr_num = item.get("pr_number") if isinstance(item, Mapping) else None
    if pr_num is None and isinstance(meta, Mapping) and "number" in meta:
        pr_num = meta.get("number")
    if not is_positive_int(pr_num):
        return (), f"invalid_pr_number:{pr_num!r}"
    if not isinstance(meta, Mapping):
        return (), f"missing_pr_meta:#{pr_num}"
    if _has_issue_exemption_label(meta.get("labels")):
        return (), None
    if "closingIssuesReferences" not in meta:
        return (), f"missing_closing_issues_references:#{pr_num}"
    raw_refs = meta.get("closingIssuesReferences")
    if not isinstance(raw_refs, list):
        return (), f"malformed_closing_issues_references:#{pr_num}"
    raw_title = meta.get("title")
    if raw_title is not None and not isinstance(raw_title, str):
        return (), f"malformed_pr_title:#{pr_num}"
    raw_body = meta.get("body")
    if raw_body is not None and not isinstance(raw_body, str):
        return (), f"malformed_pr_body:#{pr_num}"
    target_repo = str(repo_name or "").strip().lower()
    for ref in raw_refs:
        if not isinstance(ref, Mapping):
            return (), f"malformed_closing_issue_ref:#{pr_num}"
        num = ref.get("number")
        if not is_positive_int(num):
            return (), f"malformed_closing_issue_number:#{pr_num}"
        has_repo, has_url = "repository" in ref, "url" in ref
        if not (has_repo or has_url):
            return (), f"malformed_closing_issue_repo:#{pr_num}"
        if has_repo:
            ref_repo = _extract_repo_full_name(ref.get("repository"))
            if not ref_repo:
                return (), f"malformed_closing_issue_repo:#{pr_num}"
        if has_url:
            raw_url = ref.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                return (), f"malformed_closing_issue_url:#{pr_num}"
    issues = extract_linked_issue_numbers(
        title=raw_title or "",
        body=raw_body or "",
        repo_name=target_repo,
        closing_issue_refs=raw_refs,
        pr_number=int(pr_num),
    )
    return tuple(sorted(issues)), None


def find_tail_same_issue_shas(
    verified_items: Sequence[Mapping[str, Any]],
    tail_shas: Sequence[str],
    resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    get_pr_meta: Optional[Callable[[int], Any]],
    repo_name: str,
) -> Tuple[List[str], set[int]]:
    """Transitively scan tail_shas for same-issue siblings; return (matched_shas, blocked_issues)."""
    target_repo = str(repo_name or "").strip()
    if not (verified_items and tail_shas and target_repo):
        return [], set()
    seed_issues: set[int] = set()
    for item in verified_items:
        keys, _err = extract_pr_issue_bundle_keys(item, None, target_repo)
        seed_issues.update(keys)
    if not seed_issues:
        return [], set()
    if resolve_pr_num is None or get_pr_meta is None:
        return [], set(seed_issues)
    tail_entries: List[Tuple[str, frozenset[int]]] = []
    blocked_issues: set[int] = set()
    for sha in tail_shas:
        try:
            pr_num = resolve_pr_num(sha)
        except Exception:
            blocked_issues.update(seed_issues)
            continue
        if pr_num is None:
            continue
        if not is_positive_int(pr_num):
            blocked_issues.update(seed_issues)
            continue
        try:
            meta = get_pr_meta(int(pr_num))
        except Exception:
            blocked_issues.update(seed_issues)
            continue
        keys, err = extract_pr_issue_bundle_keys({"pr_number": int(pr_num), "pr_meta": meta}, meta, target_repo)
        if err is not None:
            blocked_issues.update(seed_issues)
            continue
        if keys:
            tail_entries.append((sha, frozenset(keys)))
    active_issues = set(seed_issues)
    matched: set[str] = set()
    while True:
        changed = False
        for sha, keys in tail_entries:
            if sha not in matched and (keys & active_issues):
                matched.add(sha)
                active_issues.update(keys)
                changed = True
        if not changed:
            break
    if blocked_issues:
        blocked_issues.update(active_issues)
    return [sha for sha in tail_shas if sha in matched], blocked_issues


def build_unified_atomic_units(
    active_verified: Sequence[Mapping[str, Any]],
    blocking_pool: Sequence[Any],
    repo_name: str,
    *,
    blocked_issues: Collection[int] = (),
    get_pr_meta: Optional[Callable[[int], Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Single Union-Find over attestation and same-issue edges; defer poisoned components."""
    active = [dict(item) for item in active_verified]
    if not active:
        return [], []
    blockers = [
        dict(item) for item in blocking_pool
        if isinstance(item, Mapping) and not item.get("structural_skip")
    ]
    n_active = len(active)
    nodes = [*active, *blockers]
    parent = list(range(len(nodes)))

    def find(idx: int) -> int:
        while parent[idx] != idx:
            parent[idx] = parent[parent[idx]]
            idx = parent[idx]
        return idx

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    target_repo = str(repo_name or "").strip()
    blocked_issue_set = {int(n) for n in blocked_issues if is_positive_int(n)}
    node_issues: List[Tuple[int, ...]] = [()] * len(nodes)
    node_poisoned: List[bool] = [i >= n_active for i in range(len(nodes))]
    pr_hub: Dict[int, int] = {}
    issue_hub: Dict[int, int] = {}
    has_indeterminate_blocker = False

    for idx, node in enumerate(nodes):
        pr_num = node.get("pr_number")
        if is_positive_int(pr_num):
            pr_int = int(pr_num)
            if pr_int in pr_hub:
                union(idx, pr_hub[pr_int])
            else:
                pr_hub[pr_int] = idx
        if not target_repo:
            continue
        meta = node.get("pr_meta")
        if meta is None and get_pr_meta is not None and is_positive_int(pr_num):
            try:
                meta = get_pr_meta(int(pr_num))
            except Exception:
                node_poisoned[idx] = True
                has_indeterminate_blocker = True
                continue
        keys, err = extract_pr_issue_bundle_keys(node, meta, target_repo)
        if err is not None:
            node_poisoned[idx] = True
            has_indeterminate_blocker = True
            continue
        node_issues[idx] = keys
        if any(k in blocked_issue_set for k in keys):
            node_poisoned[idx] = True
        for issue_num in keys:
            if issue_num in issue_hub:
                union(idx, issue_hub[issue_num])
            else:
                issue_hub[issue_num] = idx

    for idx, node in enumerate(nodes):
        attestor = node.get("attested_by_pr")
        if is_positive_int(attestor):
            att_int = int(attestor)
            if att_int in pr_hub:
                union(idx, pr_hub[att_int])
            else:
                pr_hub[att_int] = idx

    comps: Dict[int, List[int]] = {}
    for idx in range(len(nodes)):
        comps.setdefault(find(idx), []).append(idx)

    unit_meta: Dict[int, Tuple[bool, str, Tuple[int, ...]]] = {}
    for root, members in comps.items():
        poisoned = any(node_poisoned[m] for m in members)
        comp_issues = tuple(sorted({k for m in members for k in node_issues[m]}))
        comp_prs = sorted({int(nodes[m]["pr_number"]) for m in members if is_positive_int(nodes[m].get("pr_number"))})
        comp_shas = sorted({s for m in members if (s := _item_sha(nodes[m]))})
        active_count = sum(1 for m in members if m < n_active)
        if comp_issues:
            unit_id = "unit:issue:" + ",".join(str(i) for i in comp_issues)
        elif active_count > 1:
            anchor = f"pr:{comp_prs[0]}" if comp_prs else f"sha:{comp_shas[0][:12]}"
            unit_id = f"unit:attested:{anchor}"
        else:
            anchor = f"pr:{comp_prs[0]}" if comp_prs else f"sha:{comp_shas[0][:12] if comp_shas else root}"
            unit_id = f"unit:solo:{anchor}"
        unit_meta[root] = (poisoned, unit_id, comp_issues)

    surviving: List[Dict[str, Any]] = []
    deferred: List[Dict[str, Any]] = []
    for idx in range(n_active):
        poisoned, unit_id, comp_issues = unit_meta[find(idx)]
        rec = nodes[idx]
        rec["atomic_unit_id"] = unit_id
        if comp_issues:
            rec["issue_bundle_id"] = "issue:" + ",".join(str(i) for i in comp_issues)
            rec["issue_bundle_issues"] = list(comp_issues)
        if poisoned:
            rec["deferred"] = True
            rec["transient"] = True
            rec["reason"] = f"atomic_unit_blocked_by_unverified_sibling:{unit_id}"
            deferred.append(rec)
        elif has_indeterminate_blocker and comp_issues:
            rec["deferred"] = True
            rec["transient"] = True
            rec["reason"] = "atomic_unit_blocked_by_indeterminate_blocker"
            deferred.append(rec)
        else:
            surviving.append(rec)
    return surviving, deferred


def collect_expected_atomic_units(items: Sequence[Mapping[str, Any]]) -> Dict[str, frozenset[str]]:
    """Build deterministic unit_id -> frozenset[commit_sha] mapping for rollback enforcement."""
    grouped: Dict[str, set[str]] = {}
    for item in items:
        uid = str(item.get("atomic_unit_id") or "").strip()
        sha = _item_sha(item)
        if uid and sha:
            grouped.setdefault(uid, set()).add(sha)
    return {uid: frozenset(shas) for uid, shas in grouped.items() if len(shas) > 1}


def normalize_prior_ejection_nodes(
    entries: Sequence[Any],
    resolve_pr_num: Optional[Callable[[str], Optional[int]]] = None,
    *,
    exclude_shas: Collection[str] = (),
) -> List[Dict[str, Any]]:
    """Normalize prior ejection entries for blocker pooling without misclassifying bare commits."""
    excluded = {_norm_sha(s) for s in exclude_shas if str(s or "").strip()}
    nodes: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        sha = _norm_sha(entry.get("commit"))
        if sha and sha in excluded:
            continue
        node: Dict[str, Any] = {"commit": {"sha": sha}}
        if is_positive_int(entry.get("attested_by_pr")):
            node["attested_by_pr"] = int(entry["attested_by_pr"])
        num = entry.get("number")
        if is_positive_int(num):
            node["pr_number"] = int(num)
        else:
            node["pr_number"] = None
            if entry.get("confirmed_bare_commit") is True:
                node["confirmed_bare_commit"] = True
            elif sha and resolve_pr_num is not None:
                try:
                    resolved = resolve_pr_num(sha)
                except Exception:
                    resolved = "error"
                if resolved is None:
                    node["confirmed_bare_commit"] = True
                elif is_positive_int(resolved):
                    node["pr_number"] = int(resolved)
        nodes.append(node)
    return nodes


def partition_top_up_atomic_units(
    more_verified: Sequence[Mapping[str, Any]],
    more_unverified: Sequence[Any],
    tail_shas: Sequence[str],
    *,
    need: int,
    repo_name: str,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    get_pr_meta: Optional[Callable[[int], Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Partition top-up candidates into intact, non-poisoned atomic units within `need` and deferred units."""
    target_repo = str(repo_name or "").strip()
    if not (more_verified and target_repo):
        return [dict(it) for it in more_verified], []
    surviving, poisoned = build_unified_atomic_units(
        more_verified, more_unverified, target_repo, get_pr_meta=get_pr_meta,
    )
    deferred: List[Dict[str, Any]] = [dict(it) for it in poisoned]
    if not surviving:
        return [], deferred
    units_order: List[str] = []
    units_map: Dict[str, List[Dict[str, Any]]] = {}
    for item in surviving:
        uid = str(item.get("atomic_unit_id") or "")
        if uid not in units_map:
            units_order.append(uid)
            units_map[uid] = []
        units_map[uid].append(item)
    kept: List[Dict[str, Any]] = []
    rem = max(0, int(need))
    for uid in units_order:
        u_items = units_map[uid]
        tail_hits, blocked_tail = find_tail_same_issue_shas(
            u_items, tail_shas, resolve_pr_num, get_pr_meta, target_repo,
        )
        if tail_hits or blocked_tail or len(u_items) > rem:
            deferred.extend(u_items)
            continue
        kept.extend(u_items)
        rem -= len(u_items)
    return kept, deferred


def check_top_up_atomic_units(
    more_verified: Sequence[Mapping[str, Any]],
    more_unverified: Sequence[Any],
    tail_shas: Sequence[str],
    *,
    need: int,
    repo_name: str,
    resolve_pr_num: Optional[Callable[[str], Optional[int]]],
    get_pr_meta: Optional[Callable[[int], Any]],
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Validate top-up chunk does not split an Issue Bundle or exceed slot budget."""
    target_repo = str(repo_name or "").strip()
    if not (more_verified and target_repo):
        return True, [dict(it) for it in more_verified]
    tail_hits, blocked_tail = find_tail_same_issue_shas(
        more_verified, tail_shas, resolve_pr_num, get_pr_meta, target_repo,
    )
    if tail_hits or blocked_tail:
        return False, []
    surviving, deferred = build_unified_atomic_units(
        more_verified, more_unverified, target_repo, get_pr_meta=get_pr_meta,
    )
    if deferred or len(surviving) != len(more_verified):
        return False, []
    unit_counts: Dict[str, int] = {}
    for item in surviving:
        uid = str(item.get("atomic_unit_id") or "")
        unit_counts[uid] = unit_counts.get(uid, 0) + 1
    if any(cnt > need for cnt in unit_counts.values()):
        return False, []
    if len(surviving) > need:
        kept_units = {str(it.get("atomic_unit_id") or "") for it in surviving[:need]}
        dropped_units = {str(it.get("atomic_unit_id") or "") for it in surviving[need:]}
        if kept_units & dropped_units:
            return False, []
    return True, surviving


def _strip_markdown_code(text: str) -> str:
    """Strip fenced/indented code blocks and inline code while preserving HTML comments."""
    kept: List[str] = []
    fence_char: Optional[str] = None
    fence_len = 0
    for line in text.splitlines():
        if fence_char is not None:
            if re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", line):
                fence_char, fence_len = None, 0
            continue
        fence_match = _FENCE_OPEN_RE.match(line)
        if fence_match:
            fence_char, fence_len = fence_match.group(1)[0], len(fence_match.group(1))
            continue
        if not (line.startswith("    ") or line.startswith("\t")):
            kept.append(line)
    return _UNCLOSED_INLINE_CODE_RE.sub(" ", _INLINE_CODE_RE.sub(" ", "\n".join(kept)))


def collect_squash_preserved_markers(repo_dir: str, base_sha: str, head_sha: str) -> List[str]:
    """Collect attestation and supersedes governance markers across base_sha..head_sha (Fail-Closed)."""
    rev = subprocess.run(
        ["git", "rev-list", "--reverse", f"{base_sha}..{head_sha}"],
        cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
    )
    if rev.returncode != 0:
        detail = (rev.stderr or rev.stdout or "").strip()
        raise RuntimeError(f"Fail-Closed: git rev-list failed for {base_sha[:12]}..{head_sha[:12]}: {detail}")
    markers: List[str] = []
    seen: set[str] = set()
    for sha in (ln.strip() for ln in rev.stdout.splitlines() if ln.strip()):
        show = subprocess.run(
            ["git", "show", "-s", "--format=%B", sha],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
        )
        if show.returncode != 0:
            detail = (show.stderr or show.stdout or "").strip()
            raise RuntimeError(f"Fail-Closed: git show failed for {sha[:12]}: {detail}")
        body = show.stdout or ""
        code_stripped = _strip_markdown_code(body)
        if _ATTESTATION_OPEN_RE.search(_ATTESTATION_MARKER_RE.sub(" ", code_stripped)):
            raise RuntimeError(f"Fail-Closed: unclosed aimba-retroactive-attestation marker in commit {sha[:12]}")
        if _SUPERSEDES_HTML_OPEN_RE.search(_SUPERSEDES_HTML_RE.sub(" ", code_stripped)):
            raise RuntimeError(f"Fail-Closed: unclosed aimba-supersedes-commit marker in commit {sha[:12]}")
        if _COMBINE_HTML_OPEN_RE.search(_COMBINE_HTML_RE.sub(" ", code_stripped)):
            raise RuntimeError(f"Fail-Closed: unclosed aimba-combine-with-commit marker in commit {sha[:12]}")
        prose = _strip_markdown_non_prose(body)
        for pat, source in (
            (_ATTESTATION_MARKER_RE, code_stripped),
            (_SUPERSEDES_HTML_RE, code_stripped),
            (_SUPERSEDES_TRAILER_RE, prose),
            (_COMBINE_HTML_RE, code_stripped),
            (_COMBINE_TRAILER_RE, prose),
        ):
            for match in pat.findall(source):
                text = match.strip()
                if text and text not in seen:
                    seen.add(text)
                    markers.append(text)
    return markers


def _extract_bundle_issue_set(item: Mapping[str, Any]) -> frozenset[int]:
    raw = item.get("issue_bundle_issues")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return frozenset()
    return frozenset(int(n) for n in raw if is_positive_int(n))


def find_same_issue_bundle_reconciler(
    current_item: Mapping[str, Any],
    unmerged_files: Collection[str],
    later_items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
    changed_files_fn: Callable[[str, Callable[[Sequence[str]], Any]], set[str]],
) -> Optional[Mapping[str, Any]]:
    """Return a later verified same-Issue-Bundle PR commit that covers all conflicting paths (Fail-Closed)."""
    if not isinstance(current_item, Mapping) or not unmerged_files or not later_items:
        return None
    a_sha = _item_sha(current_item)
    a_unit_id = str(current_item.get("atomic_unit_id") or "").strip()
    a_bundle_id = str(current_item.get("issue_bundle_id") or "").strip()
    a_issues = _extract_bundle_issue_set(current_item)
    if not (a_sha and a_unit_id.startswith("unit:issue:") and a_bundle_id.startswith("issue:") and a_issues and _has_verified_pr_body_digest(current_item, a_sha)):
        return None
    conflict_paths = {str(p).strip() for p in unmerged_files if str(p or "").strip()}
    if not conflict_paths:
        return None
    for later in later_items:
        if not isinstance(later, Mapping):
            continue
        b_sha = _item_sha(later)
        if not b_sha or b_sha == a_sha or not is_positive_int(later.get("pr_number")):
            continue
        if (
            str(later.get("atomic_unit_id") or "").strip() != a_unit_id
            or str(later.get("issue_bundle_id") or "").strip() != a_bundle_id
            or not (a_issues & _extract_bundle_issue_set(later))
        ):
            continue
        if not has_verified_evidence_fn(later, b_sha):
            continue
        if not _has_verified_pr_body_digest(later, b_sha):
            continue
        if conflict_paths.issubset(changed_files_fn(b_sha, run_git)):
            return later
    return None


def _has_verified_pr_body_digest(item: Mapping[str, Any], item_sha: str) -> bool:
    """Verify pr_meta.body matches review_evidence.verified_pr_body_sha256 bound to item_sha."""
    pr_meta = item.get("pr_meta")
    rev_ev = item.get("review_evidence")
    if not isinstance(pr_meta, Mapping) or not isinstance(rev_ev, Mapping):
        return False
    body = str(pr_meta.get("body") or "")
    digest = str(rev_ev.get("verified_pr_body_sha256") or "").strip().lower()
    if not body or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    import hashlib
    if hashlib.sha256(body.encode("utf-8")).hexdigest().lower() != digest:
        return False
    verified_head = str(rev_ev.get("verified_head_sha") or "").strip().lower()
    head_ref = str(pr_meta.get("headRefOid") or "").strip().lower()
    norm_sha = str(item_sha or "").strip().lower()
    if not (verified_head and head_ref and norm_sha):
        return False
    if verified_head != head_ref:
        verified_for = str(rev_ev.get("verified_for_head_ref_oid") or "").strip().lower()
        if not verified_for or verified_for != head_ref:
            return False
    merge_commit = pr_meta.get("mergeCommit")
    if isinstance(merge_commit, Mapping) and merge_commit.get("oid") is not None:
        return str(merge_commit.get("oid") or "").strip().lower() == norm_sha
    return head_ref == norm_sha


def _same_issue_bundle_members(
    current_item: Mapping[str, Any],
    later_items: Sequence[Mapping[str, Any]],
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
) -> List[Mapping[str, Any]]:
    """Return later verified same-Issue-Bundle members whose bundle metadata is digest-bound."""
    a_sha = _item_sha(current_item)
    a_unit_id = str(current_item.get("atomic_unit_id") or "").strip()
    a_bundle_id = str(current_item.get("issue_bundle_id") or "").strip()
    a_issues = _extract_bundle_issue_set(current_item)
    if not (
        a_sha
        and a_unit_id.startswith("unit:issue:")
        and a_bundle_id.startswith("issue:")
        and a_issues
        and _has_verified_pr_body_digest(current_item, a_sha)
    ):
        return []
    members: List[Mapping[str, Any]] = []
    seen: set[str] = {a_sha.lower()}
    for later in later_items:
        if not isinstance(later, Mapping):
            continue
        b_sha = _item_sha(later)
        if not b_sha or b_sha.lower() in seen or not is_positive_int(later.get("pr_number")):
            continue
        if (
            str(later.get("atomic_unit_id") or "").strip() != a_unit_id
            or str(later.get("issue_bundle_id") or "").strip() != a_bundle_id
            or not (a_issues & _extract_bundle_issue_set(later))
        ):
            continue
        if not has_verified_evidence_fn(later, b_sha):
            continue
        if not _has_verified_pr_body_digest(later, b_sha):
            continue
        seen.add(b_sha.lower())
        members.append(later)
    return members


def _first_tree_oid(proc: Any) -> Optional[str]:
    if getattr(proc, "returncode", 1) != 0:
        return None
    lines = [ln.strip() for ln in str(getattr(proc, "stdout", "") or "").splitlines() if ln.strip()]
    return lines[0] if lines else None


def _build_combined_bundle_tree(
    base_parent: str,
    first_sha: str,
    member_shas: Sequence[str],
    run_git: Callable[[Sequence[str]], Any],
) -> Optional[str]:
    """Build a synthetic tree containing strictly first_sha + member_shas (no interleaved commits)."""
    cur_tree_proc = run_git(["rev-parse", "--verify", f"{first_sha}^{{tree}}"])
    cur_tree = _first_tree_oid(cur_tree_proc)
    if not cur_tree:
        return None
    prev_sha = first_sha
    for msha in member_shas:
        mparent_proc = run_git(["rev-parse", "--verify", f"{msha}^1"])
        mparent = _first_tree_oid(mparent_proc)
        if not mparent:
            return None
        if mparent.lower() == prev_sha.lower():
            # Strictly consecutive commit: its tree already equals previous + msha.
            mtree = _first_tree_oid(run_git(["rev-parse", "--verify", f"{msha}^{{tree}}"]))
            if not mtree:
                return None
            cur_tree = mtree
            prev_sha = msha
            continue
        # Non-consecutive: cherry-pick msha's diff onto cur_tree via merge-tree (no working tree mutation).
        cur_commit = _first_tree_oid(run_git(["commit-tree", cur_tree, "-p", base_parent, "-m", "tmp"]))
        if not cur_commit:
            return None
        mt = run_git(["merge-tree", "--write-tree", f"--merge-base={mparent}", cur_commit, msha])
        merged_tree = _first_tree_oid(mt)
        if not merged_tree:
            return None
        cur_tree = merged_tree
        prev_sha = msha
    return cur_tree


def try_combine_same_issue_bundle_replay(
    current_item: Mapping[str, Any],
    later_items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
) -> Optional[List[Mapping[str, Any]]]:
    """Combine same-Issue bundle commits (A + B...) into one net-diff commit against HEAD (Fail-Closed).

    Never drops A's conflicting hunk via "ours". Instead computes the exact net diff of A + B...
    and 3-way merges that combined tree onto HEAD. Any remaining conflict fails closed (returns None).
    Returns the list of later member items folded into the commit on success.
    """
    if not isinstance(current_item, Mapping) or not later_items:
        return None
    a_sha = _item_sha(current_item)
    if not a_sha:
        return None
    members = _same_issue_bundle_members(current_item, later_items, has_verified_evidence_fn)
    if not members:
        return None
    base_parent = _first_tree_oid(run_git(["rev-parse", "--verify", f"{a_sha}^1"]))
    head_sha = _first_tree_oid(run_git(["rev-parse", "--verify", "HEAD"]))
    if not base_parent or not head_sha:
        return None
    member_shas = [_item_sha(m) for m in members]
    combined_tree = _build_combined_bundle_tree(base_parent, a_sha, member_shas, run_git)
    if not combined_tree:
        return None
    combined_commit = _first_tree_oid(
        run_git(["commit-tree", combined_tree, "-p", base_parent, "-m", "bundle-net-diff"])
    )
    if not combined_commit:
        return None
    mt = run_git(["merge-tree", "--write-tree", f"--merge-base={base_parent}", head_sha, combined_commit])
    final_tree = _first_tree_oid(mt)
    if not final_tree:
        return None
    unit_id = str(current_item.get("atomic_unit_id") or "")
    all_items = [current_item, *members]
    pr_list = ", ".join(f"#{it.get('pr_number')}" for it in all_items if is_positive_int(it.get("pr_number")))
    sha_lines = "\n".join(f"(cherry picked from commit {_item_sha(it)})" for it in all_items)
    msg = f"feat(bundle): combine {unit_id} net diff ({pr_list})\n\n{sha_lines}\n"
    new_commit = _first_tree_oid(
        run_git([
            "-c", "user.name=aimba-release-train",
            "-c", "user.email=release-train@aimba.local",
            "commit-tree", final_tree, "-p", head_sha, "-m", msg,
        ])
    )
    if not new_commit:
        return None
    if getattr(run_git(["reset", "--hard", new_commit]), "returncode", 1) != 0:
        return None
    return members


def try_fold_same_issue_bundle_after_conflict(
    item: Mapping[str, Any],
    items_to_replay: Sequence[Mapping[str, Any]],
    idx: int,
    run_git: Callable[[Sequence[str]], Any],
    replayed: List[Dict[str, Any]],
    ejected: List[Dict[str, Any]],
    landed_shas: set[str],
    folded_shas: set[str],
    *,
    has_verified_evidence_fn: Callable[[Mapping[str, Any], str], bool],
) -> bool:
    """When item just failed with cherry_pick_conflict_after_main_hotfix, try A+B net-diff combine."""
    if not ejected or ejected[-1].get("reason") != "cherry_pick_conflict_after_main_hotfix":
        return False
    a_sha = _item_sha(item).lower()
    if not a_sha or str(ejected[-1].get("commit") or "").strip().lower() != a_sha:
        return False
    later_candidates = [it for it in items_to_replay[idx + 1 :] if _item_sha(it).lower() not in folded_shas]
    members = try_combine_same_issue_bundle_replay(
        item, later_candidates, run_git, has_verified_evidence_fn=has_verified_evidence_fn,
    )
    if not members:
        return False
    ejected.pop()
    cur_sha = _first_tree_oid(run_git(["rev-parse", "--verify", "HEAD"])) or ""
    for member in (item, *members):
        rec = dict(member)
        if cur_sha:
            rec["replayed_sha"] = cur_sha
        rec["combined_bundle_replay"] = True
        replayed.append(rec)
        msha = _item_sha(member).lower()
        if msha:
            landed_shas.add(msha)
            if member is not item:
                folded_shas.add(msha)
    return True
