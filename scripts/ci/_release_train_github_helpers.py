"""Private helpers for GitHubCLI branch-lock restoration and PR listing/enrichment."""
from __future__ import annotations

import json
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from release_train_selection import BLOCKING_LABELS, CandidatePR


def _extract_enabled_flag(prot: Dict[str, Any], key: str) -> Any:
    obj = prot.get(key)
    return obj.get("enabled") if isinstance(obj, dict) and "enabled" in obj else "unknown"


def verify_brief_unlock_restored(
    get_branch_protection_fn: Callable[[str], Dict[str, Any]],
    branch: str,
    *,
    allow_force_push: bool,
    allow_merge_commit: bool,
) -> Tuple[bool, str]:
    try:
        live_prot = get_branch_protection_fn(branch)
        live_locked = _extract_enabled_flag(live_prot, "lock_branch")
        live_force = _extract_enabled_flag(live_prot, "allow_force_pushes")
        live_linear = _extract_enabled_flag(live_prot, "required_linear_history")
        live_admins = _extract_enabled_flag(live_prot, "enforce_admins")
        restored = (
            (live_locked is True)
            and (not allow_force_push or live_force is False)
            and (not allow_merge_commit or (live_linear is True and live_admins is True))
        )
        verify_status = (
            f"live_locked={live_locked}, live_allow_force_pushes={live_force}, "
            f"live_linear={live_linear}, live_admins={live_admins}"
        )
        return restored, verify_status
    except Exception as get_exc:
        return False, f"independent_get_failed={type(get_exc).__name__}: {get_exc}"


def relock_after_brief_unlock(
    update_protection_fn: Callable[..., None],
    get_branch_protection_fn: Callable[[str], Dict[str, Any]],
    branch: str,
    *,
    allow_force_push: bool,
    allow_merge_commit: bool,
    sleep_fn: Callable[[float], None],
) -> None:
    merge_relock = {"allow_merge_commit": False} if allow_merge_commit else {}
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        try:
            update_protection_fn(
                branch,
                allow_force=False if allow_force_push else None,
                locked=True,
                **merge_relock,
            )
            return
        except Exception as exc:
            last_exc = exc
            if attempt < 2:
                sleep_fn(1.0 * (attempt + 1))
    assert last_exc is not None
    restored, verify_status = verify_brief_unlock_restored(
        get_branch_protection_fn,
        branch,
        allow_force_push=allow_force_push,
        allow_merge_commit=allow_merge_commit,
    )
    if restored:
        print(
            f"WARNING: brief_unlock relock PUT failed on {branch} after 3 attempts "
            f"({type(last_exc).__name__}: {last_exc}), but independent GET confirmed "
            f"protection restored ({verify_status})",
            file=sys.stderr,
        )
        return
    print(
        f"CRITICAL: brief_unlock failed to restore lock on {branch} after 3 attempts "
        f"({type(last_exc).__name__}: {last_exc}); {verify_status}",
        file=sys.stderr,
    )
    raise last_exc


def collect_ready_pr_metadata(
    run_with_retry_fn: Callable[[Sequence[str]], str],
    repo: str,
    bases: Sequence[str],
) -> Dict[int, Dict[str, Any]]:
    metadata_by_number: Dict[int, Dict[str, Any]] = {}
    for base in bases:
        out = run_with_retry_fn([
            "gh", "pr", "list", "-R", repo,
            "--base", base,
            "--state", "open",
            "--limit", "500",
            "--json", "number,title,headRefOid,baseRefName,isDraft,labels,createdAt,updatedAt",
        ])
        for item in json.loads(out):
            if not isinstance(item, dict):
                raise ValueError(f"Malformed PR metadata entry for base {base}: expected object")
            num = int(item["number"])
            if num in metadata_by_number:
                continue
            actual_base = item.get("baseRefName") or base
            if not isinstance(actual_base, str) or actual_base not in bases:
                continue
            item["_actual_base"] = actual_base
            metadata_by_number[num] = item
    return metadata_by_number


def parse_pr_labels(num: int, item: Dict[str, Any]) -> List[str]:
    raw_labels = [] if item.get("labels") is None else item.get("labels")
    if not isinstance(raw_labels, list):
        raise ValueError(f"Malformed labels for PR #{num}: expected list or null")
    labels: List[str] = []
    for index, label in enumerate(raw_labels):
        if not isinstance(label, dict) or not isinstance(label.get("name"), str):
            raise ValueError(f"Malformed label at index {index} for PR #{num}: expected object with string name")
        labels.append(label["name"])
    return labels


def build_enrichment_plan(
    metadata_by_number: Dict[int, Dict[str, Any]],
) -> List[Tuple[int, Dict[str, Any], List[str], bool, bool]]:
    items_meta: List[Tuple[int, Dict[str, Any], List[str], bool, bool]] = []
    for num, item in metadata_by_number.items():
        labels = parse_pr_labels(num, item)
        is_draft = bool(item.get("isDraft", False))
        should = not is_draft and not any(lb in BLOCKING_LABELS for lb in labels)
        items_meta.append((num, item, labels, is_draft, should))
    return items_meta


def _parse_enriched_comments(num: int, details: Dict[str, Any]) -> List[str]:
    raw_comments = details.get("comments")
    if raw_comments is None:
        return []
    if not isinstance(raw_comments, list):
        raise ValueError(f"Malformed comments for PR #{num}: expected list or null")
    for index, comment in enumerate(raw_comments):
        if not isinstance(comment, dict):
            raise ValueError(f"Malformed comment entry at index {index} for PR #{num}: expected object")
        if comment.get("body") is not None and not isinstance(comment.get("body"), str):
            raise ValueError(f"Malformed comment body at index {index} for PR #{num}: expected string or null")
    return [c.get("body") or "" for c in raw_comments]


def parse_enriched_pr_payload(
    num: int,
    item: Dict[str, Any],
    details: Any,
    parse_checks_fn: Callable[[List[Dict[str, Any]]], Dict[str, str]],
) -> Tuple[Dict[str, str], List[str]]:
    if not isinstance(details, dict):
        raise ValueError(f"Malformed enrichment payload for PR #{num}: expected object")
    if "headRefOid" in details:
        detail_head_sha = details["headRefOid"]
        if not isinstance(detail_head_sha, str):
            raise ValueError(f"Malformed headRefOid for PR #{num}: expected string when present")
        if detail_head_sha:
            item["headRefOid"] = detail_head_sha
    raw_checks = [] if details.get("statusCheckRollup") is None else details.get("statusCheckRollup")
    if not isinstance(raw_checks, list):
        raise ValueError(f"Malformed statusCheckRollup for PR #{num}: expected list or null")
    for index, c in enumerate(raw_checks):
        if not isinstance(c, dict):
            raise ValueError(f"Malformed statusCheckRollup entry at index {index} for PR #{num}: expected object")
    checks = parse_checks_fn(raw_checks)
    comments = _parse_enriched_comments(num, details)
    return checks, comments


def build_candidate_prs(
    items_meta: Sequence[Tuple[int, Dict[str, Any], List[str], bool, bool]],
    enriched_by_num: Dict[int, Any],
    parse_checks_fn: Callable[[List[Dict[str, Any]]], Dict[str, str]],
    extract_issue_fields_fn: Optional[Callable[[Dict[str, Any], int], Tuple[str, List[int]]]] = None,
) -> List[CandidatePR]:
    candidates: List[CandidatePR] = []
    for num, item, labels, is_draft, should_enrich in items_meta:
        checks: Dict[str, str] = {}
        comments: List[str] = []
        body, closing_issues = "", []
        if should_enrich:
            details = enriched_by_num[num]
            checks, comments = parse_enriched_pr_payload(num, item, details, parse_checks_fn)
            if extract_issue_fields_fn is not None:
                body, closing_issues = extract_issue_fields_fn(details, num)
        candidates.append(CandidatePR(
            number=num,
            title=str(item.get("title") or ""),
            head_sha=str(item.get("headRefOid") or ""),
            created_at=str(item.get("createdAt") or item.get("updatedAt") or ""),
            is_draft=is_draft,
            labels=labels,
            checks=checks,
            comments=comments,
            base_branch=str(item["_actual_base"]),
            body=body,
            closing_issues=closing_issues,
        ))
    return candidates
