"""Fail-Closed head-SHA-pinned auto-squash-merge with strict %B preservation."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from scripts.ci._release_train_integration_helpers import (
    _FENCED_CODE_RE,
    _INLINE_CODE_RE,
    _RETROACTIVE_ATTESTATION_MARKER_RE,
    _is_valid_release_branch_date,
    parse_retroactive_attestation_commits,
)
from scripts.ci.release_train_evidence import verify_review_evidence
from scripts.ci.release_train_git_utils import _HEX40_RE
from scripts.ci.release_train_selection import (
    BLOCKING_LABELS,
    evaluate_checks,
    load_required_checks,
)

AUTO_SQUASH_MERGE_ENV = "AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE"
_RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
_TRANSIENT_MERGE_ERROR_RE = re.compile(
    r"(?:timeout|timed\s+out|rate[_ -]?limit|cooldown|connection|"
    r"econnreset|econnrefused|socket\s+hang\s+up|could\s+not\s+resolve\s+host|"
    r"\b(?:408|429|502|503|504)\b)",
    re.IGNORECASE,
)
_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})


@dataclass(frozen=True)
class AutoMergeResult:
    pr_number: int
    head_sha: str
    status: str  # "merged" | "dry_run" | "disabled" | "refused" | "attestation_abort" | "transient_error" | "merge_failed" | "error"
    merged: bool = False
    reason: str = ""
    command: tuple[str, ...] = ()


def is_auto_squash_merge_enabled(
    env: Mapping[str, str] | None = None,
    *,
    default: bool = True,
) -> bool:
    """Return whether auto-squash-merge is enabled via env toggle (Fail-Closed on invalid values)."""
    src = os.environ if env is None else env
    raw = str(src.get(AUTO_SQUASH_MERGE_ENV) or "").strip().lower()
    if not raw:
        return bool(default)
    if raw in _FALSE_VALUES:
        return False
    if raw in _TRUE_VALUES:
        return True
    return False


def _is_transient_error(exc: BaseException | str) -> bool:
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, ConnectionError)):
        return True
    if getattr(exc, "transient", False) is True:
        return True
    return bool(_TRANSIENT_MERGE_ERROR_RE.search(str(exc)))


def _has_retroactive_attestation_marker(text: str) -> bool:
    if not isinstance(text, str) or "aimba-retroactive-attestation" not in text.lower():
        return False
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", text))
    return _RETROACTIVE_ATTESTATION_MARKER_RE.search(cleaned) is not None


def _default_get_check_runs(repo: str, head_sha: str, *, timeout: int = 30) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/commits/{head_sha}/check-runs?per_page=100"],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()[:300]
        msg = f"gh api check-runs for {head_sha[:12]} failed (rc={proc.returncode}): {stderr}"
        raise RuntimeError(msg)
    try:
        pages = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh api check-runs returned invalid JSON: {exc}") from exc
    out: list[dict[str, Any]] = []
    for page in (pages if isinstance(pages, list) else ()):
        if isinstance(page, Mapping) and isinstance(page.get("check_runs"), list):
            out.extend(item for item in page["check_runs"] if isinstance(item, dict))
    return out


def _default_run_merge(cmd: Sequence[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout, check=False)


def _extract_comment_bodies(comments: Sequence[Any]) -> list[str]:
    bodies: list[str] = []
    for item in comments or ():
        if isinstance(item, Mapping):
            bodies.append(str(item.get("body") or ""))
        elif isinstance(item, str):
            bodies.append(item)
    return bodies


def _validate_pr_mergeability_and_labels(pr: Mapping[str, Any], active_release_branch: str | None) -> str | None:
    if bool(pr.get("isDraft") or pr.get("draft")):
        return "PR is draft"
    base_ref = str(pr.get("baseRefName") or "").strip()
    active_ref = str(active_release_branch or "").strip()
    if not active_ref or not _RELEASE_BRANCH_RE.fullmatch(active_ref) or not _is_valid_release_branch_date(active_ref):
        return f"invalid or missing active_release_branch: {active_ref!r}"
    if base_ref != active_ref:
        return f"baseRefName {base_ref!r} does not match active release branch {active_ref!r}"
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    blocking = sorted(lb for lb in BLOCKING_LABELS if lb.lower() in labels)
    if blocking:
        return f"blocked by label(s): {', '.join(blocking)}"
    mergeable = pr.get("mergeable")
    mergeable_ok = (mergeable is True) or (isinstance(mergeable, str) and mergeable.strip().upper() == "MERGEABLE")
    if not mergeable_ok:
        return f"PR is not MERGEABLE (mergeable={mergeable!r})"
    merge_state = str(pr.get("mergeStateStatus") or pr.get("mergeable_state") or "").strip().upper()
    if merge_state != "CLEAN":
        return f"PR mergeStateStatus is {merge_state!r}, expected 'CLEAN'"
    return None


def _prepare_and_validate_merge_body(
    pr_number: int,
    head_sha: str,
    pr: Mapping[str, Any],
    *,
    body_builder_fn: Callable[[Mapping[str, Any], str], str] | None = None,
) -> tuple[str | None, str | None]:
    """Return (merge_body, abort_reason). Aborts Fail-Closed with [ATTESTATION_ABORT] on attestation loss/corruption."""
    pr_body = str(pr.get("body") or "")
    has_marker = _has_retroactive_attestation_marker(pr_body)
    expected_attested = parse_retroactive_attestation_commits(pr_body) if has_marker else frozenset()
    if has_marker and not expected_attested:
        reason = "PR body contains malformed/invalid aimba-retroactive-attestation block"
        print(
            f"[owner-gate] ERROR [ATTESTATION_ABORT]: PR #{pr_number} head={head_sha[:12]} "
            f"reason={reason} expected=[] actual=[]",
            file=sys.stderr,
        )
        return None, reason

    merge_body = body_builder_fn(pr, pr_body) if body_builder_fn is not None else pr_body
    if not isinstance(merge_body, str):
        reason = "merge body builder returned non-string body"
        print(
            f"[owner-gate] ERROR [ATTESTATION_ABORT]: PR #{pr_number} head={head_sha[:12]} "
            f"reason={reason} expected={sorted(expected_attested)} actual=[]",
            file=sys.stderr,
        )
        return None, reason

    if has_marker:
        actual_attested = parse_retroactive_attestation_commits(merge_body)
        if not actual_attested or actual_attested != expected_attested:
            reason = (
                "pre-merge --body retroactive attestation mismatch or loss "
                f"(expected {len(expected_attested)} SHA(s), got {len(actual_attested)})"
            )
            print(
                f"[owner-gate] ERROR [ATTESTATION_ABORT]: PR #{pr_number} head={head_sha[:12]} "
                f"reason={reason} expected={sorted(expected_attested)} actual={sorted(actual_attested)}",
                file=sys.stderr,
            )
            return None, reason
    return merge_body, None


def maybe_auto_squash_merge(
    repo: str,
    pr: Mapping[str, Any],
    *,
    comments: Sequence[Mapping[str, Any]],
    active_release_branch: str | None,
    trusted_logins: frozenset[str],
    repo_root: Path | None = None,
    required_checks: Sequence[str] | None = None,
    dry_run: bool = False,
    env: Mapping[str, str] | None = None,
    session_verifier: Callable[[dict[str, str], str], tuple[bool, str]] | None = None,
    get_check_runs_fn: Callable[[str, str], Sequence[Mapping[str, Any]]] = _default_get_check_runs,
    run_merge_fn: Callable[[Sequence[str]], Any] = _default_run_merge,
    body_builder_fn: Callable[[Mapping[str, Any], str], str] | None = None,
) -> AutoMergeResult:
    """Execute Fail-Closed head-SHA-pinned non-admin squash merge when ALL gates pass."""
    try:
        pr_number = int(pr["number"])
    except (KeyError, TypeError, ValueError):
        return AutoMergeResult(pr_number=0, head_sha="", status="refused", reason="invalid PR number")
    if pr_number <= 0:
        return AutoMergeResult(pr_number=pr_number, head_sha="", status="refused", reason="invalid PR number")

    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status="refused", reason="invalid 40-hex head_sha")

    if not is_auto_squash_merge_enabled(env, default=True):
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="disabled",
            reason=f"disabled by {AUTO_SQUASH_MERGE_ENV}",
        )

    pre_err = _validate_pr_mergeability_and_labels(pr, active_release_branch)
    if pre_err is not None:
        return AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status="refused", reason=pre_err)

    from scripts.ci.release_train_pr_owner_gate import parse_trusted_receipts

    receipts = parse_trusted_receipts(comments, trusted_logins=trusted_logins)
    if not receipts:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason="missing trusted aimba-owner-gate receipt",
        )
    latest_receipt = receipts[-1]
    if latest_receipt.status != "passed" or latest_receipt.head != head_sha:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason=(
                f"latest trusted owner-gate receipt is status={latest_receipt.status!r} "
                f"head={latest_receipt.head[:12]} (expected passed for {head_sha[:12]})"
            ),
        )

    try:
        req_checks = tuple(required_checks) if required_checks is not None else tuple(load_required_checks(repo_root))
    except Exception as exc:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason=f"failed to load required checks: {exc}",
        )
    if not req_checks:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason="empty required checks configuration",
        )

    try:
        check_runs = list(get_check_runs_fn(repo, head_sha))
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(
            f"[owner-gate] WARNING: PR #{pr_number} auto-merge check-runs fetch failed ({status}): {exc}",
            file=sys.stderr,
        )
        return AutoMergeResult(pr_number=pr_number, head_sha=head_sha, status=status, reason=str(exc))

    try:
        check_status, check_details = evaluate_checks(check_runs, required=req_checks)
    except Exception as exc:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason=f"check-run evaluation error: {exc}",
        )
    if check_status != "SUCCESS":
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason=f"required checks not SUCCESS ({check_status}): {', '.join(check_details)}",
        )

    commit_ts = str(pr.get("createdAt") or pr.get("created_at") or "").strip() or None
    ev_ok, ev_reason = verify_review_evidence(
        _extract_comment_bodies(comments),
        head_sha,
        session_verifier=session_verifier,
        pr_number=pr_number,
        repo=repo,
        commit_timestamp=commit_ts,
    )
    if not ev_ok:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason=f"AIMBA_REVIEW_EVIDENCE invalid: {ev_reason}",
        )

    raw_title = " ".join(str(pr.get("title") or "").splitlines()).strip()
    if not raw_title:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="refused",
            reason="PR title is empty",
        )
    subject = f"{raw_title} (#{pr_number})"

    merge_body, abort_reason = _prepare_and_validate_merge_body(
        pr_number, head_sha, pr, body_builder_fn=body_builder_fn
    )
    if abort_reason is not None or merge_body is None:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="attestation_abort",
            reason=abort_reason or "attestation pre-validation failed",
        )

    cmd = (
        "gh",
        "pr",
        "merge",
        str(pr_number),
        "--repo",
        repo,
        "--squash",
        "--match-head-commit",
        head_sha,
        "--subject",
        subject,
        "--body",
        merge_body,
    )
    if dry_run:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="dry_run",
            merged=False,
            reason="all gates passed (dry_run)",
            command=cmd,
        )

    try:
        proc = run_merge_fn(cmd)
    except Exception as exc:
        status = "transient_error" if _is_transient_error(exc) else "error"
        print(
            f"[owner-gate] WARNING: PR #{pr_number} auto-merge execution failed ({status}): {exc}",
            file=sys.stderr,
        )
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status=status,
            reason=str(exc),
            command=cmd,
        )

    rc = int(getattr(proc, "returncode", 1))
    if rc == 0:
        return AutoMergeResult(
            pr_number=pr_number,
            head_sha=head_sha,
            status="merged",
            merged=True,
            reason="merged",
            command=cmd,
        )

    stderr = str(getattr(proc, "stderr", "") or "").strip()[:300]
    status = "transient_error" if (rc == 124 or _is_transient_error(stderr)) else "merge_failed"
    print(
        f"[owner-gate] WARNING: PR #{pr_number} gh pr merge failed (status={status}, rc={rc}): {stderr}",
        file=sys.stderr,
    )
    return AutoMergeResult(
        pr_number=pr_number,
        head_sha=head_sha,
        status=status,
        merged=False,
        reason=f"gh pr merge failed (rc={rc}): {stderr}",
        command=cmd,
    )


def apply_auto_squash_merge_for_action(
    act: Any,
    *,
    repo: str,
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    active_release_branch: str | None,
    trusted_logins: frozenset[str],
    repo_root: Path,
    dry_run: bool = False,
    auto_merge_fn: Callable[..., Any] | None = None,
    action_cls: Callable[..., Any],
) -> Any:
    """Invoke auto-squash-merge for an `already_passed` PRGateAction with fault isolation."""
    merge_fn = auto_merge_fn or maybe_auto_squash_merge
    try:
        merge_res = merge_fn(
            repo,
            pr,
            comments=comments,
            active_release_branch=active_release_branch,
            trusted_logins=trusted_logins,
            repo_root=repo_root,
            dry_run=dry_run,
        )
    except Exception as exc:
        print(
            f"[owner-gate] WARNING: PR #{act.pr_number} auto-squash-merge unexpected error: {exc}",
            file=sys.stderr,
        )
        return act
    m_status = str(getattr(merge_res, "status", "") or "")
    m_reason = str(getattr(merge_res, "reason", "") or "")
    if getattr(merge_res, "merged", False) or m_status == "merged":
        return action_cls(
            pr_number=act.pr_number, head_sha=act.head_sha, action="auto_merged",
            run_number=act.run_number, status="merged", detail=m_reason,
        )
    if m_status == "dry_run":
        return action_cls(
            pr_number=act.pr_number, head_sha=act.head_sha, action="auto_merge_dry_run",
            run_number=act.run_number, status="dry_run", detail=m_reason,
        )
    if m_status == "attestation_abort":
        return action_cls(
            pr_number=act.pr_number, head_sha=act.head_sha, action="auto_merge_attestation_abort",
            run_number=act.run_number, status="attestation_abort", detail=m_reason,
        )
    return act
