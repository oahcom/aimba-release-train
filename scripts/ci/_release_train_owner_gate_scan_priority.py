#!/usr/bin/env python3
"""Priority ordering helpers for release_train_pr_owner_gate scan scheduling.

Prevents tail starvation under `per-cycle cap` when many lower-numbered PRs
sit at run=0/2 while high-numbered `ready-for-release` PRs have already passed
`run=1/2` and only need `run=2/2` to converge.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from scripts.ci._release_train_integration_helpers import parse_retroactive_attestation_commits
from scripts.ci._release_train_diff_fingerprint import RECEIPT_RE as _RECEIPT_RE
from scripts.ci._release_train_owner_gate_state import (
    _READY_FOR_RELEASE_LABEL,
    _comment_author_login,
    _entry_run_int,
    _pr_has_conflict,
)
from scripts.ci._release_train_pr_owner_gate_gh import P0_HOTFIX_LABEL, strip_markdown_non_prose
from scripts.ci.release_train_selection import BLOCKING_LABELS

TIER_P0_HOTFIX = -3
TIER_IN_FLIGHT_RUN1_READY = -2
TIER_RETROACTIVE_ATTESTATION = -1
TIER_READY_FOR_RELEASE = 0
TIER_REGULAR = 1
TIER_BLOCKED_OR_CONFLICTED = 2

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def load_attempt_state_readonly(path: Path | None) -> Mapping[str, Any]:
    """Best-effort read-only load of attempt state JSON for scan priority sorting."""
    if path is None:
        return {}
    try:
        if not path.exists():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, json.JSONDecodeError, ValueError):
        return {}


def _extract_embedded_comments(pr: Mapping[str, Any]) -> Sequence[Mapping[str, Any]]:
    for key in ("recentComments", "comments"):
        raw = pr.get(key)
        if isinstance(raw, Mapping) and isinstance(raw.get("nodes"), list):
            return [c for c in raw["nodes"] if isinstance(c, Mapping)]
        if isinstance(raw, (list, tuple)):
            return [c for c in raw if isinstance(c, Mapping)]
    return ()


def _trusted_run1_status_from_comments(
    comments: Sequence[Mapping[str, Any]],
    *,
    head_sha: str,
    trusted_logins: frozenset[str],
) -> bool | None:
    """Return True if trusted comments show run=1/2 passed (and no run>=2) for head_sha.

    Returns False if authoritative comments show run>=2 or run=1 changes_requested,
    or None if no trusted receipt for head_sha is present in embedded comments.
    """
    if not comments or not trusted_logins:
        return None
    saw_for_head = False
    has_run2_or_more = False
    latest_run1_status: str | None = None
    for comment in comments:
        if _comment_author_login(comment) not in trusted_logins:
            continue
        cleaned = strip_markdown_non_prose(str(comment.get("body") or ""))
        for m in _RECEIPT_RE.finditer(cleaned):
            if m.group("head").lower() != head_sha:
                continue
            saw_for_head = True
            run_no = int(m.group("run"))
            if run_no >= 2:
                has_run2_or_more = True
            elif run_no == 1:
                latest_run1_status = m.group("status")
    if not saw_for_head:
        return None
    if has_run2_or_more:
        return False
    return latest_run1_status in ("passed", "auto_bypassed")


def is_in_flight_run1_pr(
    pr: Mapping[str, Any],
    *,
    repo: str = "",
    trusted_logins: frozenset[str] = frozenset(),
    attempt_state: Mapping[str, Any] | None = None,
) -> bool:
    """Return True when PR at its current headRefOid is in-flight after run=1/2."""
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return False

    embedded = _extract_embedded_comments(pr)
    comment_signal = _trusted_run1_status_from_comments(
        embedded, head_sha=head_sha, trusted_logins=trusted_logins,
    )
    if comment_signal is not None:
        return comment_signal

    if not attempt_state or not repo:
        return False
    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        return False
    if pr_number <= 0:
        return False
    entries = attempt_state.get(f"{repo.lower()}#{pr_number}")
    if not isinstance(entries, list):
        return False

    has_run1 = False
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        if str(entry.get("head") or "").strip().lower() != head_sha:
            continue
        run_no = _entry_run_int(entry.get("run"))
        if run_no >= 2:
            return False
        if run_no == 1:
            status = str(entry.get("status") or "").strip().lower()
            if status == "changes_requested":
                return False
            has_run1 = True
    return has_run1


def pr_scan_priority_key(
    pr: Mapping[str, Any],
    *,
    repo: str = "",
    trusted_logins: frozenset[str] = frozenset(),
    attempt_state: Mapping[str, Any] | None = None,
    hotfix_verifier_fn: Optional[Callable[[str, int, str, frozenset[str]], tuple[bool, str]]] = None,
    hotfix_label: str = P0_HOTFIX_LABEL,
    hotfix_enabled: bool = True,
) -> tuple[int, int]:
    """Deterministic (tier, pr_number) priority key for owner-gate PR scanning."""
    try:
        pr_number = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        pr_number = 0
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if _pr_has_conflict(pr) or any(lb.lower() in labels for lb in BLOCKING_LABELS):
        return (TIER_BLOCKED_OR_CONFLICTED, pr_number)

    is_draft = bool(pr.get("isDraft") or pr.get("draft"))
    target_hotfix_label = (hotfix_label or P0_HOTFIX_LABEL).strip().lower()
    if hotfix_enabled and not is_draft and target_hotfix_label and target_hotfix_label in labels:
        if hotfix_verifier_fn is not None:
            try:
                verified, reason = hotfix_verifier_fn(repo, pr_number, hotfix_label, trusted_logins)
            except Exception:
                verified, reason = False, "p0_hotfix_denied_api_error"
            if verified:
                return (TIER_P0_HOTFIX, pr_number)
            print(
                f"[priority] {reason or 'p0_hotfix_denied'} repo={repo} pr=#{pr_number}",
                file=sys.stderr,
            )

    has_ready_label = _READY_FOR_RELEASE_LABEL in labels
    if not is_draft and has_ready_label and is_in_flight_run1_pr(
        pr, repo=repo, trusted_logins=trusted_logins, attempt_state=attempt_state,
    ):
        return (TIER_IN_FLIGHT_RUN1_READY, pr_number)

    if not is_draft and parse_retroactive_attestation_commits(pr.get("body")):
        return (TIER_RETROACTIVE_ATTESTATION, pr_number)

    if has_ready_label:
        return (TIER_READY_FOR_RELEASE, pr_number)

    return (TIER_REGULAR, pr_number)


def sort_eligible_prs_for_owner_gate(
    prs: Sequence[Mapping[str, Any]],
    *,
    repo: str = "",
    trusted_logins: frozenset[str] = frozenset(),
    attempt_state_path: Path | None = None,
    hotfix_verifier_fn: Optional[Callable[[str, int, str, frozenset[str]], tuple[bool, str]]] = None,
    hotfix_label: str = P0_HOTFIX_LABEL,
    hotfix_enabled: bool = True,
) -> list[Mapping[str, Any]]:
    """Sort eligible release PRs to prevent tail starvation of in-flight run=1/2 PRs."""
    attempt_state = load_attempt_state_readonly(attempt_state_path)
    return sorted(
        prs,
        key=lambda pr: pr_scan_priority_key(
            pr,
            repo=repo,
            trusted_logins=trusted_logins,
            attempt_state=attempt_state,
            hotfix_verifier_fn=hotfix_verifier_fn,
            hotfix_label=hotfix_label,
            hotfix_enabled=hotfix_enabled,
        ),
    )
