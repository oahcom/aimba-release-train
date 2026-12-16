"""Three-tier merge consolidation helpers: issue bundling, squash marker retention, and cross-batch attestation."""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import subprocess
import sys
from typing import Any, Callable, Collection, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from release_train_issue_binding import (
    _has_issue_exemption_label,
    _invoke_issue_verifier_strict,
    _is_positive_int,
    _parse_closing_issue_refs,
    extract_linked_issue_numbers,
)

ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE_ENV = "AIMBA_ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE"
DEFAULT_ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE = 20
MAX_ISSUE_CONSOLIDATION_BUNDLE_SIZE = 100

RETROACTIVE_LOOKAHEAD_MAX_ENV = "AIMBA_RETROACTIVE_ATTESTATION_LOOKAHEAD_MAX"
DEFAULT_RETROACTIVE_LOOKAHEAD_MAX = 500
MAX_RETROACTIVE_LOOKAHEAD_MAX = 2000

ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV = "AIMBA_ALLOW_LEGACY_SUPERSEDES_TRAILER"

_HEX40_LOWER_RE = re.compile(r"^[0-9a-f]{40}$")
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$")
_RETROACTIVE_BLOCK_RE = re.compile(
    r"<!--\s*aimba-retroactive-attestation\s*:.*?-->",
    re.IGNORECASE | re.DOTALL,
)
_RETROACTIVE_UNCLOSED_LINE_RE = re.compile(
    r"(?im)^.*aimba-retroactive-attestation\s*:.*$"
)
_SUPERSEDES_MARKER_LINE_RE = re.compile(
    r"<!--\s*aimba-supersedes-commit\s*:.*?-->",
    re.IGNORECASE | re.DOTALL,
)
_SUPERSEDES_TRAILER_LINE_RE = re.compile(
    r"(?im)^(?:Aimba-Supersedes-Commit|Supersedes-Commit):\s*.*$"
)


def resolve_issue_max_bundle_size(
    override: Optional[int] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve bounded max PRs per consolidated issue bundle (Fail-Closed)."""
    if override is not None:
        if isinstance(override, bool) or not isinstance(override, int):
            raise ValueError(f"max_bundle_size must be an integer, got {override!r}")
        if override < 1 or override > MAX_ISSUE_CONSOLIDATION_BUNDLE_SIZE:
            raise ValueError(
                f"max_bundle_size out of bounds [1, {MAX_ISSUE_CONSOLIDATION_BUNDLE_SIZE}]: {override}"
            )
        return override
    source = os.environ if env is None else env
    raw = str(source.get(ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE_ENV, "")).strip()
    if not raw:
        return DEFAULT_ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE
    if not re.fullmatch(r"\d+", raw):
        raise ValueError(f"invalid {ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE_ENV}: {raw!r}")
    val = int(raw)
    if val < 1 or val > MAX_ISSUE_CONSOLIDATION_BUNDLE_SIZE:
        raise ValueError(
            f"{ISSUE_CONSOLIDATION_MAX_BUNDLE_SIZE_ENV} out of bounds "
            f"[1, {MAX_ISSUE_CONSOLIDATION_BUNDLE_SIZE}]: {raw!r}"
        )
    return val


def resolve_retroactive_lookahead_max(
    override: Optional[int] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve bounded cross-batch lookahead depth for retroactive attestations (Fail-Closed)."""
    if override is not None:
        if isinstance(override, bool) or not isinstance(override, int):
            raise ValueError(f"lookahead_max must be an integer, got {override!r}")
        if override < 0 or override > MAX_RETROACTIVE_LOOKAHEAD_MAX:
            raise ValueError(
                f"lookahead_max out of bounds [0, {MAX_RETROACTIVE_LOOKAHEAD_MAX}]: {override}"
            )
        return override
    source = os.environ if env is None else env
    raw = str(source.get(RETROACTIVE_LOOKAHEAD_MAX_ENV, "")).strip()
    if not raw:
        return DEFAULT_RETROACTIVE_LOOKAHEAD_MAX
    if not re.fullmatch(r"\d+", raw):
        raise ValueError(f"invalid {RETROACTIVE_LOOKAHEAD_MAX_ENV}: {raw!r}")
    val = int(raw)
    if val < 0 or val > MAX_RETROACTIVE_LOOKAHEAD_MAX:
        raise ValueError(
            f"{RETROACTIVE_LOOKAHEAD_MAX_ENV} out of bounds "
            f"[0, {MAX_RETROACTIVE_LOOKAHEAD_MAX}]: {raw!r}"
        )
    return val


def resolve_allow_legacy_supersedes_trailer(
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Resolve whether legacy 40-hex ``Supersedes-Commit:`` git trailers are accepted."""
    source = os.environ if env is None else env
    raw = str(source.get(ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV, "")).strip().lower()
    if not raw:
        return True
    if raw in ("1", "true", "yes"):
        return True
    if raw in ("0", "false", "no"):
        return False
    raise ValueError(f"invalid {ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV}: {raw!r}")


@dataclass(frozen=True)
class IssueConsolidationBundle:
    """Atomic issue-scoped consolidation unit across one or more PRs."""

    bundle_key: str
    issue_numbers: Tuple[int, ...]
    pr_numbers: Tuple[int, ...]
    items: Tuple[Dict[str, Any], ...]
    all_verified: bool
    failed_reasons: Tuple[str, ...] = ()


@dataclass(frozen=True)
class IssueConsolidationResult:
    """Outcome of Tier 1 issue-level consolidation."""

    bundles: Tuple[IssueConsolidationBundle, ...]
    verified_items: List[Dict[str, Any]]
    unverified_items: List[Dict[str, Any]]


def extract_authoritative_issue_keys(
    meta: Any,
    *,
    repo_name: str = "",
    pr_number: Optional[int] = None,
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
) -> Tuple[Tuple[int, ...], Optional[str]]:
    """Extract authoritative same-repo issue keys for Tier 1 consolidation.

    Precedence:
      1. ``closingIssuesReferences`` (same-repo, excluding self PR number).
      2. Fallback to ``extract_linked_issue_numbers(title, body)`` ONLY when
         ``closingIssuesReferences`` is empty (avoids false bundling on ``Refs #epic``
         when an authoritative closing issue exists).
      3. ``no-issue-required`` label -> standalone (empty tuple, no error).
      4. When ``issue_verifier`` is provided, every candidate issue MUST pass strict
         verification; API errors/exceptions fail closed.
    """
    if not isinstance(meta, Mapping):
        return (), None
    if _has_issue_exemption_label(meta.get("labels")):
        return (), None
    target_repo = str(repo_name or "").strip().lower()
    excluded = pr_number if _is_positive_int(pr_number) else None

    raw_closing = _parse_closing_issue_refs(meta.get("closingIssuesReferences"), target_repo)
    closing_issues = [n for n in raw_closing if _is_positive_int(n) and n != excluded]
    if closing_issues:
        candidates = list(dict.fromkeys(closing_issues))
    else:
        title = str(meta.get("title") or "")
        body = str(meta.get("body") or "")
        candidates = extract_linked_issue_numbers(
            title, body, repo_name=target_repo, pr_number=excluded
        )
    if not candidates:
        return (), None
    if issue_verifier is None:
        return tuple(sorted(candidates)), None
    verified_nums: List[int] = []
    failures: List[str] = []
    for num in candidates:
        ok, detail = _invoke_issue_verifier_strict(issue_verifier, num)
        if ok is True:
            verified_nums.append(num)
        else:
            failures.append(f"#{num}({detail})")
    if failures:
        return (), "issue_consolidation_query_failed: " + ", ".join(failures)
    return tuple(sorted(set(verified_nums))), None


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _item_order_key(
    item: Mapping[str, Any],
    commit_order: Optional[Mapping[str, int]],
    fallback_idx: int,
) -> Tuple[int, int]:
    commit = item.get("commit")
    sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
    if commit_order is not None and sha in commit_order:
        return commit_order[sha], fallback_idx
    return fallback_idx, fallback_idx


def consolidate_integrated_items_by_issue(
    verified: Sequence[Mapping[str, Any]],
    unverified: Sequence[Mapping[str, Any]],
    *,
    repo_name: str = "",
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
    commit_order: Optional[Mapping[str, int]] = None,
    max_bundle_size: Optional[int] = None,
) -> IssueConsolidationResult:
    """Consolidate integrated audit items by shared authoritative issue (All-or-Nothing, Fail-Closed).

    Every PR still passes its own independent ``verify_review_evidence`` check beforehand.
    If multiple PRs share an issue and any member is unverified, fails issue lookup, or
    exceeds ``max_bundle_size``, all members of that issue bundle are blocked together.
    """
    limit = resolve_issue_max_bundle_size(max_bundle_size)
    entries: List[Tuple[Dict[str, Any], bool, int]] = []
    for idx, item in enumerate(verified):
        rec = dict(item)
        rec.pop("issue_bundle_key", None)
        rec.pop("issue_bundle_issues", None)
        rec.pop("_issue_bundle_downgraded", None)
        entries.append((rec, True, idx))
    base_unv = len(entries)
    for idx, item in enumerate(unverified):
        rec = dict(item)
        rec.pop("issue_bundle_key", None)
        rec.pop("issue_bundle_issues", None)
        rec.pop("_issue_bundle_downgraded", None)
        entries.append((rec, False, base_unv + idx))
    if not entries:
        return IssueConsolidationResult(bundles=(), verified_items=[], unverified_items=[])

    item_issues: List[Tuple[int, ...]] = []
    lookup_errors: Dict[int, str] = {}
    for idx, (rec, is_ver, _orig) in enumerate(entries):
        pr_num = rec.get("pr_number")
        meta = rec.get("pr_meta")
        if not (_is_positive_int(pr_num) and isinstance(meta, Mapping)):
            item_issues.append(())
            continue
        issues, err = extract_authoritative_issue_keys(
            meta,
            repo_name=repo_name,
            pr_number=pr_num,
            issue_verifier=issue_verifier,
        )
        item_issues.append(issues)
        if err is not None:
            lookup_errors[idx] = err
            if is_ver:
                # Fail-Closed: verified item cannot pass if issue consolidation lookup failed.
                rec["reason"] = err

    uf = _UnionFind(len(entries))
    issue_owner: Dict[int, int] = {}
    for idx, issues in enumerate(item_issues):
        for issue_num in issues:
            prev = issue_owner.get(issue_num)
            if prev is None:
                issue_owner[issue_num] = idx
            else:
                uf.union(prev, idx)

    groups: Dict[int, List[int]] = {}
    for idx in range(len(entries)):
        root = uf.find(idx)
        groups.setdefault(root, []).append(idx)

    bundles: List[IssueConsolidationBundle] = []
    out_verified: List[Tuple[Tuple[int, int], Dict[str, Any]]] = []
    out_unverified: List[Tuple[Tuple[int, int], Dict[str, Any]]] = []

    for member_indices in groups.values():
        member_indices.sort(key=lambda i: _item_order_key(entries[i][0], commit_order, i))
        all_issues = tuple(sorted({n for i in member_indices for n in item_issues[i]}))
        pr_nums = tuple(
            int(entries[i][0]["pr_number"])
            for i in member_indices
            if _is_positive_int(entries[i][0].get("pr_number"))
        )
        if all_issues:
            bundle_key = f"issue:#{all_issues[0]}"
        elif pr_nums:
            bundle_key = f"pr:#{pr_nums[0]}"
        else:
            cobj = entries[member_indices[0]][0].get("commit")
            csha = str(cobj.get("sha") or "")[:12] if isinstance(cobj, Mapping) else "unknown"
            bundle_key = f"commit:{csha or 'unknown'}"

        failed_reasons: List[str] = []
        oversized = bool(all_issues) and len(member_indices) > limit
        if oversized:
            failed_reasons.append(
                f"issue_bundle_size_exceeded({bundle_key}): {len(member_indices)} > {limit}"
            )
        for i in member_indices:
            rec, is_ver, _ = entries[i]
            if i in lookup_errors:
                failed_reasons.append(
                    f"PR #{rec.get('pr_number') or 'unknown'}: {lookup_errors[i]}"
                )
            elif not is_ver:
                failed_reasons.append(
                    f"PR #{rec.get('pr_number') or 'unknown'}: {rec.get('reason') or 'unverified'}"
                )

        bundle_ok = not failed_reasons
        bundle_items: List[Dict[str, Any]] = []
        for i in member_indices:
            rec, is_ver, _ = entries[i]
            if all_issues and len(member_indices) > 1:
                rec["issue_bundle_key"] = bundle_key
                rec["issue_bundle_issues"] = list(all_issues)
            bundle_items.append(rec)
            order_k = _item_order_key(rec, commit_order, i)
            if bundle_ok:
                out_verified.append((order_k, rec))
            else:
                if is_ver and i not in lookup_errors:
                    rec["_issue_bundle_downgraded"] = True
                    rec["reason"] = (
                        f"issue_bundle_blocked({bundle_key}): " + "; ".join(failed_reasons)
                    )
                elif oversized and not rec.get("reason"):
                    rec["reason"] = failed_reasons[0]
                out_unverified.append((order_k, rec))

        bundles.append(
            IssueConsolidationBundle(
                bundle_key=bundle_key,
                issue_numbers=all_issues,
                pr_numbers=pr_nums,
                items=tuple(bundle_items),
                all_verified=bundle_ok,
                failed_reasons=tuple(failed_reasons),
            )
        )

    out_verified.sort(key=lambda pair: pair[0])
    out_unverified.sort(key=lambda pair: pair[0])
    return IssueConsolidationResult(
        bundles=tuple(bundles),
        verified_items=[rec for _, rec in out_verified],
        unverified_items=[rec for _, rec in out_unverified],
    )


def consolidate_candidate_prs_by_issue(
    eligible: Sequence[Any],
    skipped: Sequence[Tuple[int, str]],
    all_prs: Sequence[Any],
    *,
    repo_name: str = "",
    issue_verifier: Optional[Callable[[int], Tuple[bool, str]]] = None,
    max_bundle_size: Optional[int] = None,
) -> Tuple[List[Any], List[Tuple[int, str]]]:
    """Apply Tier 1 All-or-Nothing issue consolidation across Open PR candidates."""
    limit = resolve_issue_max_bundle_size(max_bundle_size)
    eligible_ids = {p.number for p in eligible}
    skipped_map: Dict[int, str] = {num: reason for num, reason in skipped}
    prs_list = list(all_prs)
    if not prs_list or not eligible:
        return list(eligible), list(skipped)

    pr_issues: List[Tuple[int, ...]] = []
    lookup_errors: Dict[int, str] = {}
    for idx, pr in enumerate(prs_list):
        closing_refs = [
            {"number": n, "repository": {"nameWithOwner": repo_name}}
            for n in (getattr(pr, "closing_issues", None) or ())
            if _is_positive_int(n)
        ]
        meta = {
            "title": getattr(pr, "title", ""),
            "body": getattr(pr, "body", ""),
            "labels": getattr(pr, "labels", ()),
            "closingIssuesReferences": closing_refs,
        }
        issues, err = extract_authoritative_issue_keys(
            meta,
            repo_name=repo_name,
            pr_number=pr.number,
            issue_verifier=issue_verifier,
        )
        pr_issues.append(issues)
        if err is not None:
            lookup_errors[idx] = err

    uf = _UnionFind(len(prs_list))
    issue_owner: Dict[int, int] = {}
    for idx, issues in enumerate(pr_issues):
        for issue_num in issues:
            prev = issue_owner.get(issue_num)
            if prev is None:
                issue_owner[issue_num] = idx
            else:
                uf.union(prev, idx)

    groups: Dict[int, List[int]] = {}
    for idx in range(len(prs_list)):
        groups.setdefault(uf.find(idx), []).append(idx)

    blocked_eligible: Dict[int, str] = {}
    for member_indices in groups.values():
        all_issues = sorted({n for i in member_indices for n in pr_issues[i]})
        if not all_issues:
            for i in member_indices:
                if i in lookup_errors and prs_list[i].number in eligible_ids:
                    blocked_eligible[prs_list[i].number] = lookup_errors[i]
            continue
        bundle_key = f"issue:#{all_issues[0]}"
        reasons: List[str] = []
        if len(member_indices) > limit:
            reasons.append(f"issue_bundle_size_exceeded({bundle_key}): {len(member_indices)} > {limit}")
        for i in member_indices:
            pr = prs_list[i]
            if i in lookup_errors:
                reasons.append(f"PR #{pr.number}: {lookup_errors[i]}")
            elif pr.number not in eligible_ids:
                reasons.append(f"PR #{pr.number}: {skipped_map.get(pr.number, 'ineligible')}")
        if reasons:
            msg = f"issue_bundle_blocked({bundle_key}): " + "; ".join(reasons)
            for i in member_indices:
                pr = prs_list[i]
                if pr.number in eligible_ids:
                    blocked_eligible[pr.number] = msg

    if not blocked_eligible:
        return list(eligible), list(skipped)
    new_eligible = [p for p in eligible if p.number not in blocked_eligible]
    new_skipped = list(skipped) + [(num, reason) for num, reason in blocked_eligible.items()]
    return new_eligible, new_skipped


def extract_preserved_squash_governance_lines(messages: Sequence[str]) -> List[str]:
    """Extract governance attestation/supersedes markers to preserve across PR squashing."""
    preserved: List[str] = []
    seen: set[str] = set()
    for raw_msg in messages:
        if not isinstance(raw_msg, str) or not raw_msg.strip():
            continue
        cleaned = _FENCED_CODE_RE.sub("", raw_msg)
        matched_blocks: List[str] = []
        for match in _RETROACTIVE_BLOCK_RE.finditer(cleaned):
            matched_blocks.append(match.group(0).strip())
        # Preserve malformed/unclosed retroactive declarations too so Fail-Closed behavior is never lost.
        stripped_closed = _RETROACTIVE_BLOCK_RE.sub("", cleaned)
        for match in _RETROACTIVE_UNCLOSED_LINE_RE.finditer(stripped_closed):
            matched_blocks.append(match.group(0).strip())
        for match in _SUPERSEDES_MARKER_LINE_RE.finditer(cleaned):
            matched_blocks.append(match.group(0).strip())
        for match in _SUPERSEDES_TRAILER_LINE_RE.finditer(cleaned):
            matched_blocks.append(match.group(0).strip())
        for item in matched_blocks:
            if item and item not in seen:
                seen.add(item)
                preserved.append(item)
    return preserved


def find_cross_batch_attestation_candidates(
    unverified_shas: Iterable[str],
    lookahead_shas: Sequence[str],
    *,
    repo_dir: str,
    parse_attestation_fn: Callable[[Any], frozenset[str]],
    lookahead_max: Optional[int] = None,
) -> List[str]:
    """Scan local git commit messages beyond the current batch window for retroactive attestors.

    Zero GitHub API calls are made here; every returned candidate SHA MUST subsequently
    pass the full native ``audit_integrated_commits`` pipeline before it can attest anything.
    """
    target_set = {
        str(s or "").strip().lower()
        for s in unverified_shas
        if _HEX40_LOWER_RE.fullmatch(str(s or "").strip().lower())
    }
    if not target_set or not lookahead_shas or not repo_dir:
        return []
    bound = resolve_retroactive_lookahead_max(lookahead_max)
    if bound <= 0:
        return []
    candidates: List[str] = []
    for raw_sha in lookahead_shas[:bound]:
        cand_sha = str(raw_sha or "").strip().lower()
        if not _HEX40_LOWER_RE.fullmatch(cand_sha):
            continue
        try:
            proc = subprocess.run(
                ["git", "show", "-s", "--format=%B", cand_sha],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        except (subprocess.TimeoutExpired, OSError):
            continue
        if proc.returncode != 0:
            continue
        attested = parse_attestation_fn(proc.stdout)
        overlap = attested & target_set
        if not overlap:
            continue
        # Verify strict ancestry locally before triggering any GitHub API audit on cand_sha.
        has_strict_ancestor = False
        for u_sha in overlap:
            if u_sha == cand_sha:
                continue
            try:
                anc = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", u_sha, cand_sha],
                    cwd=repo_dir,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
            except (subprocess.TimeoutExpired, OSError):
                continue
            if anc.returncode == 0:
                has_strict_ancestor = True
                break
        if has_strict_ancestor:
            candidates.append(cand_sha)
    return candidates


def reset_hard_or_raise(
    run_git: Callable[[Sequence[str]], Any],
    target_sha: str,
    context: str,
) -> None:
    """Run `git reset --hard <target_sha>` and raise Fail-Closed on non-zero exit."""
    proc = run_git(["reset", "--hard", target_sha])
    if getattr(proc, "returncode", 1) != 0:
        detail = str(getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or "").strip()
        raise RuntimeError(
            f"Fail-Closed: git reset --hard {target_sha[:12]} failed during {context}: {detail}"
        )


def _append_bundle_rollback_ejections(
    rolled_back: Sequence[Mapping[str, Any]],
    ejected: List[Dict[str, Any]],
    item_commit_sha_fn: Callable[[Mapping[str, Any]], str],
) -> None:
    for item in rolled_back:
        ejection: Dict[str, Any] = {
            "number": item.get("pr_number"),
            "commit": item_commit_sha_fn(item),
            "reason": f"issue_bundle_replay_rollback({item.get('issue_bundle_key')})",
            "transient": True,
        }
        attested_by_pr = item.get("attested_by_pr")
        if _is_positive_int(attested_by_pr):
            ejection["attested_by_pr"] = attested_by_pr
        ejected.append(ejection)


def replay_items_bundle_atomic(
    items: Sequence[Mapping[str, Any]],
    run_git: Callable[[Sequence[str]], Any],
    *,
    start_head: str,
    ejected: List[Dict[str, Any]],
    replay_commit_into_fn: Callable[..., None],
    item_commit_sha_fn: Callable[[Mapping[str, Any]], str],
    convergence_ref: Optional[str] = None,
    max_replayed: int = 0,
    ejected_pr_numbers: Optional[Collection[int]] = None,
) -> List[Dict[str, Any]]:
    """Replay items preserving Tier 1 issue_bundle_key All-or-Nothing atomicity via fixed-point rollback."""
    eligible_items: List[Mapping[str, Any]] = []
    for item in items:
        attested_by = item.get("attested_by_pr")
        if (
            ejected_pr_numbers
            and item.get("pr_number") is None
            and _is_positive_int(attested_by)
            and attested_by in ejected_pr_numbers
        ):
            sha = item_commit_sha_fn(item)
            print(
                f"INFO: skipping bare commit {sha[:12] or '(unknown)'} "
                f"attested by ejected PR #{attested_by}",
                file=sys.stderr,
            )
            continue
        eligible_items.append(item)

    replayed: List[Dict[str, Any]] = []
    reconciled_files: set[str] = set()
    ejected_bundle_keys: set[str] = set()
    truncated_idx: Optional[int] = None
    for idx, item in enumerate(eligible_items):
        if max_replayed > 0 and len(replayed) >= max_replayed:
            truncated_idx = idx
            break
        before_ej = len(ejected)
        replay_commit_into_fn(
            item, run_git, replayed, ejected,
            later_items=eligible_items[idx + 1 :],
            convergence_ref=convergence_ref,
            reconciled_files=reconciled_files,
        )
        if len(ejected) > before_ej and item.get("issue_bundle_key"):
            ejected_bundle_keys.add(str(item["issue_bundle_key"]))

    truncated_bundle_keys: set[str] = set()
    if truncated_idx is not None:
        unprocessed_bks = {
            str(it.get("issue_bundle_key") or "")
            for it in eligible_items[truncated_idx:]
            if it.get("issue_bundle_key")
        }
        replayed_bks = {
            str(it.get("issue_bundle_key") or "")
            for it in replayed
            if it.get("issue_bundle_key")
        }
        truncated_bundle_keys = (unprocessed_bks & replayed_bks) - ejected_bundle_keys

    for _ in range(len(replayed) + 2):
        rollback_keys = ejected_bundle_keys | truncated_bundle_keys
        if not rollback_keys or not any(
            str(it.get("issue_bundle_key") or "") in rollback_keys for it in replayed
        ):
            return replayed
        if not start_head:
            raise RuntimeError(
                "Fail-Closed: cannot rollback partial issue bundle without replay_start_head"
            )
        keep_items = [
            it for it in replayed if str(it.get("issue_bundle_key") or "") not in rollback_keys
        ]
        rolled_back_ejected = [
            it for it in replayed if str(it.get("issue_bundle_key") or "") in ejected_bundle_keys
        ]
        reset_hard_or_raise(run_git, start_head, "issue bundle atomic rollback")
        _append_bundle_rollback_ejections(rolled_back_ejected, ejected, item_commit_sha_fn)
        replayed = []
        reconciled_files = set()
        ejected_bundle_keys = set()
        truncated_bundle_keys = set()
        for k_idx, item in enumerate(keep_items):
            before_ej = len(ejected)
            replay_commit_into_fn(
                item, run_git, replayed, ejected,
                later_items=keep_items[k_idx + 1 :],
                convergence_ref=convergence_ref,
                reconciled_files=reconciled_files,
            )
            if len(ejected) > before_ej and item.get("issue_bundle_key"):
                ejected_bundle_keys.add(str(item["issue_bundle_key"]))

    if start_head:
        reset_hard_or_raise(run_git, start_head, "bounded issue bundle rollback")
    _append_bundle_rollback_ejections(replayed, ejected, item_commit_sha_fn)
    return []
