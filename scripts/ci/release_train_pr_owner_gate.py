#!/usr/bin/env python3
"""Initial-PR-only automatic Owner review gate for active release/* PRs.

Enforces the hard 2-run Owner review cap on open, non-draft PRs targeting `release/YYYY-MM-DD`:
- Run 1: automatic once on initial PR creation.
- Run 2: ONLY on explicit retry (`/owner-review` comment or `owner-review-retry` label) after
  Run 1 returned `changes_requested` (never on ordinary `synchronize` pushes).
- Cap (>= 2): strictly 0 AI calls; on new commit after `changes_requested`, posts
  `status=auto_bypassed` and reruns failed `pr-gate.yml` runs; never spams once `auto_bypassed`.
- Steady-state (`already_passed`/`already_bypassed`): ONLY compensates a failed `pr-gate.yml`
  run created strictly BEFORE the latest receipt timestamp (zero infinite rerun loops).
"""
from __future__ import annotations

import datetime as dt, functools, inspect, json, os, re, subprocess, sys, time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("release_train_pr_owner_gate", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_pr_owner_gate", sys.modules[__name__])

from scripts.ci import pr_preflight_cli
from scripts.ci._release_train_integration_helpers import _is_valid_release_branch_date
from scripts.ci.release_train_git_utils import _HEX40_RE, managed_repo_lock
from scripts.ci._release_train_owner_gate_state import (
    DEFAULT_ATTEMPT_STATE_FILENAME,
    DEFAULT_MAX_PRS_PER_CYCLE,
    DEFAULT_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS,
    DEFAULT_TIME_BUDGET_SECONDS,
    MAX_ALLOWED_PRS_PER_CYCLE,
    MAX_ALLOWED_TIME_BUDGET_SECONDS,
    MAX_OWNER_GATE_DISPATCH_TIMEOUT_SECONDS,
    MAX_PRS_PER_CYCLE_ENV,
    MAX_TRANSIENT_RETRIES,
    MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
    TIME_BUDGET_SECONDS_ENV,
    _entry_run_int,
    _save_attempt_state_atomic,
    default_attempt_state_path,
    release_reserved_attempt_on_transient_error_with_lock,
    release_reserved_attempt_with_lock,
    resolve_max_prs_per_cycle,
    resolve_owner_gate_dispatch_timeout,
    resolve_time_budget_seconds,
    try_reserve_attempt_with_lock,
)
from scripts.ci.release_train_github import build_github_git_env

DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
RETRY_LABEL = "owner-review-retry"
READY_FOR_RELEASE_LABEL = "ready-for-release"
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")
MAX_OWNER_GATE_RUNS = 2
PR_GATE_WORKFLOW_NAME = "pr-gate.yml"
_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_BQ_LINE_RE = re.compile(r"^[ ]{0,3}>")
_BQ_PREFIX_RE = re.compile(r"^(?:[ ]{0,3}>[ \t]?)+")
_BQ_BREAK_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]|$)|(?:`{3,}|~{3,})|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$|(?:[-*+]|1[.)])[ \t]+)")
_NONPARA_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]+|$)|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$)")
RECEIPT_RE = re.compile(
    r"(?m)^[ \t]*<!--\s*aimba-owner-gate:\s*run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-fA-F]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed)\s*-->[ \t]*$"
)


@dataclass(frozen=True)
class OwnerGateReceipt:
    run: int; head: str; status: str
    created_at: str = ""; author: str = ""; comment_index: int = -1


@dataclass(frozen=True)
class OwnerReviewOutcome:
    status: str; summary: str = ""


@dataclass(frozen=True)
class PRGateAction:
    pr_number: int; head_sha: str; action: str
    run_number: int = 0; status: str = ""; detail: str = ""


class TransientOwnerReviewError(RuntimeError):
    """Explicitly transient owner-review failure eligible for bounded attempt rollback."""
    transient = True


_TRANSIENT_DISPATCH_ERROR_RE = re.compile(
    r"(?:timeout|timed\s+out|outcome_unknown|rate[_ -]?limit|cooldown|connection|\b(?:429|502|503|504)\b)",
    re.IGNORECASE,
)


def resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra


def _pr_has_conflict(pr: Mapping[str, Any]) -> bool:
    mergeable = pr.get("mergeable")
    if mergeable is False:
        return True
    if isinstance(mergeable, str) and mergeable.strip().upper() == "CONFLICTING":
        return True
    state = str(pr.get("mergeable_state") or pr.get("mergeStateStatus") or "").strip().lower()
    return state in ("dirty", "conflicting")


def _is_transient_owner_review_error(exc: BaseException) -> bool:
    return (
        isinstance(exc, (TimeoutError, subprocess.TimeoutExpired, ConnectionError, TransientOwnerReviewError))
        or getattr(exc, "transient", False) is True
    )


def _is_transient_dispatch_failure(res: Mapping[str, Any]) -> bool:
    reason = str(res.get("validation_reason") or "")
    if _TRANSIENT_DISPATCH_ERROR_RE.search(reason):
        return True
    rc = res.get("returncode")
    if rc is not None and rc != 0:
        if rc == 124:
            return True
        stderr = str(res.get("stderr") or "")
        if _TRANSIENT_DISPATCH_ERROR_RE.search(stderr):
            return True
    return False


def _pr_scan_priority(pr: Mapping[str, Any]) -> int:
    if _pr_has_conflict(pr):
        return 2
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if READY_FOR_RELEASE_LABEL in labels:
        return 0
    return 1


def strip_markdown_non_prose(text: str) -> str:
    """Strip fenced/indented code blocks and blockquotes (aligned 1:1 with AIMBA markdown_strip.py)."""
    kept: list[str] = []
    fence: tuple[str, int] | None = None
    bq_fence: tuple[str, int] | None = None
    para = indented = in_blockquote = False
    for line in (text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if fence is not None:
            m = _FENCE_CLOSE_RE.fullmatch(line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                para, fence = False, None
            continue
        if _BQ_LINE_RE.match(line):
            rem = _BQ_PREFIX_RE.sub("", line)
            if bq_fence is not None:
                m = _FENCE_CLOSE_RE.fullmatch(rem)
                if m and m.group(1)[0] == bq_fence[0] and len(m.group(1)) >= bq_fence[1]:
                    bq_fence = None
                in_blockquote = False
            else:
                op = _FENCE_OPEN_RE.match(rem)
                if op and (op.group(1)[0] == "~" or "`" not in op.group(2)):
                    bq_fence, in_blockquote = (op.group(1)[0], len(op.group(1))), False
                else:
                    in_blockquote = bool(rem.strip(" \t"))
            para, indented = False, False
            continue
        bq_fence = None
        if in_blockquote:
            if not line.strip(" \t") or _BQ_BREAK_RE.match(line):
                in_blockquote = False
            else:
                continue
        opened = _FENCE_OPEN_RE.match(line)
        if opened and (opened.group(1)[0] == "~" or "`" not in opened.group(2)):
            fence = (opened.group(1)[0], len(opened.group(1)))
            continue
        is_blank = not line.strip(" \t")
        exp = line.expandtabs(4)
        cols = len(exp) - len(exp.lstrip(" "))
        if indented and (is_blank or cols >= 4):
            if is_blank:
                kept.append("")
            continue
        indented = False
        if cols >= 4 and not para:
            indented = True
            continue
        para = not (is_blank or bool(_NONPARA_RE.match(line)))
        kept.append(line)
    return "\n".join(kept)


def _parse_iso_utc(ts: str) -> dt.datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=dt.timezone.utc) if parsed.tzinfo is None else parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def format_owner_gate_receipt(run: int, head_sha: str, status: str) -> str:
    norm_head = head_sha.strip().lower()
    if not _HEX40_RE.fullmatch(norm_head):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")
    if status not in ("passed", "changes_requested", "auto_bypassed"):
        raise ValueError(f"Invalid owner gate status: {status!r}")
    if run < 1 or run > MAX_OWNER_GATE_RUNS:
        raise ValueError(f"Invalid owner gate run number: {run}")
    return f"<!-- aimba-owner-gate: run={run}/2 head={norm_head} status={status} -->"


def _comment_author_login(item: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = item.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(item.get("author_login") or "").strip().lower()


def is_eligible_release_pr(
    pr: Mapping[str, Any],
    *,
    active_release_branch: str | None = None,
    trusted_logins: frozenset[str] | None = None,
) -> bool:
    if bool(pr.get("isDraft") or pr.get("draft")):
        return False
    base_ref = str(pr.get("baseRefName") or "").strip()
    if not RELEASE_BRANCH_RE.fullmatch(base_ref) or not _is_valid_release_branch_date(base_ref):
        return False
    if active_release_branch and base_ref != active_release_branch:
        return False
    head_ref = str(pr.get("headRefName") or "").strip()
    m_sync = SYNC_BRANCH_RE.fullmatch(head_ref)
    if not bool(pr.get("isCrossRepository")) and m_sync and _is_valid_release_branch_date(f"release/{m_sync.group(1)}"):
        trusted = trusted_logins if trusted_logins is not None else resolve_trusted_logins()
        if _comment_author_login(pr) in trusted:
            return False
    return True


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]], *, trusted_logins: frozenset[str],
) -> list[OwnerGateReceipt]:
    receipts: list[OwnerGateReceipt] = []
    for idx, comment in enumerate(comments):
        if _comment_author_login(comment) not in trusted_logins:
            continue
        cleaned = strip_markdown_non_prose(str(comment.get("body") or ""))
        for m in RECEIPT_RE.finditer(cleaned):
            receipts.append(OwnerGateReceipt(
                run=int(m.group("run")), head=m.group("head").lower(), status=m.group("status"),
                created_at=str(comment.get("createdAt") or comment.get("created_at") or ""),
                author=_comment_author_login(comment), comment_index=idx,
            ))
    return receipts


def has_explicit_retry_trigger(
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    *,
    after_receipt: OwnerGateReceipt,
    trusted_logins: frozenset[str],
) -> bool:
    labels = {
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower()
        for lbl in (pr.get("labels") or ())
    }
    if RETRY_LABEL in labels:
        return True
    pr_author = _comment_author_login(pr)
    for idx, comment in enumerate(comments):
        if idx <= after_receipt.comment_index:
            continue
        login = _comment_author_login(comment)
        if not (login in trusted_logins or (pr_author and login == pr_author)):
            continue
        if RETRY_COMMAND_RE.search(strip_markdown_non_prose(str(comment.get("body") or ""))):
            return True
    return False


def _gh_json(args: Sequence[str], *, timeout: int = 30) -> Any:
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:4])} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout or "[]")


def _gh_api_paginate_list(endpoint: str, *, timeout: int = 45) -> list[dict[str, Any]]:
    data = _gh_json(["api", "--paginate", "--slurp", endpoint], timeout=timeout)
    out: list[dict[str, Any]] = []
    for page in (data if isinstance(data, list) else ()):
        if isinstance(page, list):
            out.extend(item for item in page if isinstance(item, dict))
        elif isinstance(page, dict):
            out.append(page)
    return out


def _normalize_rest_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    base_repo = (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), Mapping) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), Mapping) else ""
    return {
        "number": raw.get("number"), "title": raw.get("title") or "",
        "baseRefName": base.get("ref") or raw.get("baseRefName") or "",
        "baseRefOid": base.get("sha") or raw.get("baseRefOid") or "",
        "headRefName": head.get("ref") or raw.get("headRefName") or "",
        "headRefOid": head.get("sha") or raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("draft") or raw.get("isDraft")),
        "isCrossRepository": bool(base_repo and head_repo and str(base_repo).lower() != str(head_repo).lower()),
        "author": raw.get("user") or raw.get("author") or {},
        "labels": raw.get("labels") or [],
        "mergeable": raw.get("mergeable"),
        "mergeable_state": raw.get("mergeable_state") or raw.get("mergeStateStatus") or "",
    }


_OPEN_PRS_GRAPHQL_QUERY = """
query($owner: String!, $name: String!, $baseRefName: String, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(
      states: OPEN
      baseRefName: $baseRefName
      orderBy: {field: CREATED_AT, direction: DESC}
      first: 100
      after: $endCursor
    ) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number
        title
        baseRefName
        baseRefOid
        headRefName
        headRefOid
        isDraft
        isCrossRepository
        mergeable
        mergeStateStatus
        author { login }
        labels(first: 50) { nodes { name } }
      }
    }
  }
}
""".strip()


def _normalize_graphql_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    raw_labels = raw.get("labels")
    if isinstance(raw_labels, Mapping) and isinstance(raw_labels.get("nodes"), list):
        labels = [n for n in raw_labels["nodes"] if isinstance(n, Mapping)]
    elif isinstance(raw_labels, list):
        labels = raw_labels
    else:
        labels = []
    merge_state = str(raw.get("mergeStateStatus") or raw.get("mergeable_state") or "")
    return {
        "number": raw.get("number"),
        "title": raw.get("title") or "",
        "baseRefName": raw.get("baseRefName") or "",
        "baseRefOid": raw.get("baseRefOid") or "",
        "headRefName": raw.get("headRefName") or "",
        "headRefOid": raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("isDraft")),
        "isCrossRepository": bool(raw.get("isCrossRepository")),
        "author": raw.get("author") if isinstance(raw.get("author"), Mapping) else {},
        "labels": labels,
        "mergeable": raw.get("mergeable"),
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
    }


def _default_list_open_prs(repo: str, active_release_branch: str | None) -> list[dict[str, Any]]:
    if "/" not in repo:
        raise ValueError(f"Invalid repo format (expected owner/name): {repo!r}")
    owner, name = repo.split("/", 1)
    args = [
        "api", "graphql", "--paginate", "--slurp",
        "-F", f"owner={owner}",
        "-F", f"name={name}",
        "-f", f"query={_OPEN_PRS_GRAPHQL_QUERY}",
    ]
    if active_release_branch:
        args.extend(["-F", f"baseRefName={active_release_branch}"])
    pages = _gh_json(args, timeout=45)
    out: list[dict[str, Any]] = []
    for page in (pages if isinstance(pages, list) else ()):
        if not isinstance(page, Mapping):
            continue
        prs_conn = (((page.get("data") or {}).get("repository") or {}).get("pullRequests") or {})
        nodes = prs_conn.get("nodes") if isinstance(prs_conn, Mapping) else None
        for node in (nodes if isinstance(nodes, list) else ()):
            if isinstance(node, Mapping):
                out.append(_normalize_graphql_pr(node))
    return out


def _default_get_pr_comments(repo: str, pr_number: int) -> list[dict[str, Any]]:
    return _gh_api_paginate_list(f"repos/{repo}/issues/{pr_number}/comments?per_page=100")


def _default_post_pr_comment(repo: str, pr_number: int, body: str) -> None:
    proc = subprocess.run(["gh", "pr", "comment", str(pr_number), "--repo", repo, "--body", body], capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr comment #{pr_number} failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_remove_retry_label(repo: str, pr_number: int) -> None:
    proc = subprocess.run(["gh", "pr", "edit", str(pr_number), "--repo", repo, "--remove-label", RETRY_LABEL], capture_output=True, text=True, timeout=20, check=False)
    if proc.returncode != 0:
        print(f"[owner-gate] INFO: remove label {RETRY_LABEL} on PR #{pr_number} rc={proc.returncode}", file=sys.stderr)


def _effective_run_dt(run: Mapping[str, Any]) -> dt.datetime | None:
    return _parse_iso_utc(str(run.get("startedAt") or "")) or _parse_iso_utc(str(run.get("createdAt") or ""))


def _default_rerun_failed_pr_gate(
    repo: str, head_sha: str, *, only_before_created_at: str | None = None,
) -> int:
    data = _gh_json([
        "run", "list", "--repo", repo, "--workflow", PR_GATE_WORKFLOW_NAME,
        "--commit", head_sha, "--json", "databaseId,conclusion,status,createdAt,startedAt",
    ])
    runs = [item for item in (data if isinstance(data, list) else ()) if isinstance(item, dict) and item.get("databaseId")]
    if not runs:
        return 0
    runs.sort(key=lambda r: (str(r.get("startedAt") or r.get("createdAt") or ""), int(r.get("databaseId") or 0)), reverse=True)
    latest = runs[0]
    if str(latest.get("conclusion") or "").lower() != "failure":
        return 0
    if only_before_created_at is not None:
        run_dt, receipt_dt = _effective_run_dt(latest), _parse_iso_utc(only_before_created_at)
        if run_dt is None or receipt_dt is None or run_dt >= receipt_dt:
            return 0
    proc = subprocess.run(["gh", "run", "rerun", str(latest["databaseId"]), "--repo", repo, "--failed"], capture_output=True, text=True, timeout=30, check=False)
    return 1 if proc.returncode == 0 else 0


def _safe_rerun_pr_gate(
    rerun_fn: Callable[..., int], repo: str, head_sha: str, pr_number: int,
    *, only_before_created_at: str | None = None,
) -> int:
    try:
        sig = inspect.signature(rerun_fn)
        if "only_before_created_at" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
            return int(rerun_fn(repo, head_sha, only_before_created_at=only_before_created_at))
        if only_before_created_at is not None:
            return 0
        return int(rerun_fn(repo, head_sha))
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} pr-gate rerun failed safely: {exc}", file=sys.stderr)
        return 0


def _default_run_owner_review(
    repo: str, pr: Mapping[str, Any], *, eval_cmd: str, repo_root: Path,
    stop_requested_fn: Callable[[], bool] | None = None,
) -> OwnerReviewOutcome:
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before owner review")
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for owner gate dispatch")
    pr_number = int(pr["number"])
    base_sha = str(pr.get("baseRefOid") or "").strip().lower()
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not (_HEX40_RE.fullmatch(base_sha) and _HEX40_RE.fullmatch(head_sha)):
        raise RuntimeError(f"PR #{pr_number} missing 40-hex base/head SHA")
    git_env = build_github_git_env()
    with managed_repo_lock(repo_root):
        fetch = subprocess.run(["git", "fetch", "origin", "main", base_sha, f"refs/pull/{pr_number}/head"], cwd=str(repo_root), capture_output=True, text=True, timeout=60, check=False, env=git_env)
        if fetch.returncode != 0:
            fetch = subprocess.run(["git", "fetch", "origin", "main", base_sha, head_sha], cwd=str(repo_root), capture_output=True, text=True, timeout=60, check=False, env=git_env)
        if fetch.returncode != 0:
            fetch_err = fetch.stderr.strip()[:250]
            msg = f"PR #{pr_number} git fetch failed: {fetch_err}"
            if _TRANSIENT_DISPATCH_ERROR_RE.search(fetch_err):
                raise TransientOwnerReviewError(msg)
            raise RuntimeError(msg)
        main_res = subprocess.run(["git", "rev-parse", "--verify", "origin/main^{commit}"], cwd=str(repo_root), capture_output=True, text=True, timeout=15, check=False, env=git_env)
        main_sha = (main_res.stdout or "").strip().lower()
        if main_res.returncode != 0 or not _HEX40_RE.fullmatch(main_sha):
            raise RuntimeError(f"PR #{pr_number} unable to resolve origin/main SHA in {repo_root}")
        files = _gh_api_paginate_list(f"repos/{repo}/pulls/{pr_number}/files?per_page=100")
        changed_files = [str(f["filename"]) for f in files if f.get("filename")]
        plan = pr_preflight_cli.build_preflight_plan(repo=repo, repo_root=repo_root, pr_number=pr_number, base_sha=base_sha, head_sha=head_sha, changed_files=changed_files, pr_title=str(pr.get("title") or ""), release_branch=str(pr.get("baseRefName") or "release/preflight"), layer="2")
    if not plan.get("prompts"):
        return OwnerReviewOutcome(status="passed", summary="No impacted owners require Layer-2 review.")
    kw: dict[str, Any] = {"eval_cmd": eval_cmd, "expected_main_sha": main_sha, "timeout_seconds": resolve_owner_gate_dispatch_timeout()}
    if stop_requested_fn is not None: kw["stop_requested_fn"] = stop_requested_fn
    results = pr_preflight_cli.dispatch_preflight_prompts(plan, **kw)
    if not results:
        raise RuntimeError(f"PR #{pr_number}: empty dispatch results")
    for key, res in results.items():
        if res.get("returncode") != 0 or not res.get("validation_ok"):
            msg = f"PR #{pr_number} {key} dispatch failed: {res.get('validation_reason') or res.get('returncode')}"
            if _is_transient_dispatch_failure(res):
                raise TransientOwnerReviewError(msg)
            raise RuntimeError(msg)
    if pr_preflight_cli._dispatch_succeeded(results):
        return OwnerReviewOutcome(status="passed", summary="All impacted Owners approved.")
    summaries = [
        f"{k}: {v.get('verdict')} ({v.get('summary') or v.get('validation_reason') or ''})"
        for k, v in results.items() if v.get("verdict") != "APPROVE"
    ]
    return OwnerReviewOutcome(status="changes_requested", summary="; ".join(summaries)[:600])


def _build_receipt_comment(run: int, head_sha: str, status: str, summary: str) -> str:
    receipt = format_owner_gate_receipt(run, head_sha, status)
    titles = {
        "passed": f"### AIMBA Owner Gate — Passed (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "changes_requested": f"### AIMBA Owner Gate — Changes Requested (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "auto_bypassed": f"### AIMBA Owner Gate — Auto-Bypassed (Cap {MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS} Reached)",
    }
    detail = f"\n\n{summary.strip()}" if summary and summary.strip() else ""
    return f"{receipt}\n{titles[status]}\n- Head: `{head_sha[:12]}`{detail}\n"


def _try_reserve_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return try_reserve_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock, max_runs=MAX_OWNER_GATE_RUNS)


def _release_reserved_attempt(path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str) -> bool:
    return release_reserved_attempt_with_lock(path, repo, pr_number, run_number, head_sha, lock_fn=managed_repo_lock)


def _release_reserved_attempt_on_transient_error(
    path: Path | None, repo: str, pr_number: int, run_number: int, head_sha: str,
    *, max_rollbacks: int = MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT,
) -> bool:
    return release_reserved_attempt_on_transient_error_with_lock(
        path, repo, pr_number, run_number, head_sha,
        lock_fn=managed_repo_lock, max_rollbacks=max_rollbacks,
    )


def _safe_remove_retry_label(remove_retry_label_fn: Callable[[str, int], None], repo: str, pr_number: int) -> None:
    try:
        remove_retry_label_fn(repo, pr_number)
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} remove retry label failed safely: {exc}", file=sys.stderr)


def evaluate_pr_owner_gate(
    repo: str, pr: Mapping[str, Any], *, comments: Sequence[Mapping[str, Any]], trusted_logins: frozenset[str],
    eval_cmd: str = "", repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None,
) -> PRGateAction:
    pr_number = int(pr["number"])
    head_sha = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_sha):
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="skipped_invalid_head")
    if stop_requested_fn is not None and stop_requested_fn():
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped")

    def _invoke_review() -> OwnerReviewOutcome:
        params = inspect.signature(run_owner_review_fn).parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        extra = {"stop_requested_fn": stop_requested_fn} if (stop_requested_fn is not None and ("stop_requested_fn" in params or has_var_kw)) else {}
        return run_owner_review_fn(repo, pr, eval_cmd=eval_cmd, repo_root=repo_root, **extra)

    receipts = parse_trusted_receipts(comments, trusted_logins=trusted_logins)
    run_count = max((r.run for r in receipts), default=0)
    latest = receipts[-1] if receipts else None

    if run_count == 0:
        if not _try_reserve_attempt(attempt_state_path, repo, pr_number, 1, head_sha):
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=1)
        try:
            outcome = _invoke_review()
            if outcome.status not in ("passed", "changes_requested"):
                raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
            comment_body = _build_receipt_comment(1, head_sha, outcome.status, outcome.summary)
        except InterruptedError:
            if not _release_reserved_attempt(attempt_state_path, repo, pr_number, 1, head_sha):
                print(f"[owner-gate] WARNING: PR #{pr_number} run 1 interrupt rollback failed; attempt kept fail-closed", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped")
        except Exception as exc:
            if _is_transient_owner_review_error(exc):
                rolled_back = _release_reserved_attempt_on_transient_error(attempt_state_path, repo, pr_number, 1, head_sha)
                suffix = "transient attempt rolled back" if rolled_back else "transient rollback cap reached or release failed; attempt kept fail-closed"
            else:
                suffix = "non-transient error; attempt kept fail-closed"
            print(f"[owner-gate] WARNING: PR #{pr_number} run 1 failed safely ({suffix}): {exc}", file=sys.stderr)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="error", detail=str(exc))
        post_comment_fn(repo, pr_number, comment_body)
        if outcome.status == "passed":
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run1", run_number=1, status=outcome.status)

    assert latest is not None
    if latest.status in ("passed", "auto_bypassed"):
        if latest.created_at:
            _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number, only_before_created_at=latest.created_at)
        act = "already_bypassed" if latest.status == "auto_bypassed" else "already_passed"
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action=act, run_number=run_count, status=latest.status)

    if run_count == 1:
        if not has_explicit_retry_trigger(pr, comments, after_receipt=latest, trusted_logins=trusted_logins):
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry", run_number=1, status=latest.status)
        preserve_retry_label = False
        try:
            if not _try_reserve_attempt(attempt_state_path, repo, pr_number, 2, head_sha):
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=2)
            try:
                outcome = _invoke_review()
                if outcome.status not in ("passed", "changes_requested"):
                    raise ValueError(f"Invalid owner review outcome status: {outcome.status!r}")
                comment_body = _build_receipt_comment(2, head_sha, outcome.status, outcome.summary)
            except InterruptedError:
                preserve_retry_label = _release_reserved_attempt(attempt_state_path, repo, pr_number, 2, head_sha)
                if not preserve_retry_label:
                    print(f"[owner-gate] WARNING: PR #{pr_number} run 2 interrupt rollback failed; attempt kept fail-closed", file=sys.stderr)
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="stopped", run_number=1)
            except Exception as exc:
                if _is_transient_owner_review_error(exc):
                    rolled_back = _release_reserved_attempt_on_transient_error(attempt_state_path, repo, pr_number, 2, head_sha)
                    preserve_retry_label = rolled_back
                    suffix = "transient attempt rolled back" if rolled_back else "transient rollback cap reached or release failed; attempt kept fail-closed"
                else:
                    suffix = "non-transient error; attempt kept fail-closed"
                print(f"[owner-gate] WARNING: PR #{pr_number} run 2 failed safely ({suffix}): {exc}", file=sys.stderr)
                return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="error", run_number=1, detail=str(exc))
            post_comment_fn(repo, pr_number, comment_body)
            if outcome.status == "passed":
                _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
            return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="reviewed_run2", run_number=2, status=outcome.status)
        finally:
            if not preserve_retry_label:
                _safe_remove_retry_label(remove_retry_label_fn, repo, pr_number)

    # Hard cap reached (run_count >= 2) and latest.status == "changes_requested": strictly 0 AI calls.
    if head_sha == latest.head:
        return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="waiting_for_new_commit", run_number=run_count, status=latest.status)
    post_comment_fn(
        repo, pr_number,
        _build_receipt_comment(MAX_OWNER_GATE_RUNS, head_sha, "auto_bypassed", "2-run Owner review hard cap reached; skipping AI review and auto-bypassing gate."),
    )
    _safe_rerun_pr_gate(rerun_pr_gate_fn, repo, head_sha, pr_number)
    return PRGateAction(pr_number=pr_number, head_sha=head_sha, action="auto_bypassed", run_number=MAX_OWNER_GATE_RUNS, status="auto_bypassed")


def scan_release_prs_for_owner_gate(
    repo: str, *, active_release_branch: str | None = None, eval_cmd: str = "",
    repo_root: Path = Path(_REPO_ROOT), attempt_state_path: Path | None = None,
    trusted_logins: Sequence[str] | None = None, max_prs_per_cycle: int | None = None,
    time_budget_seconds: float | int | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    list_prs_fn: Callable[[str, str | None], Sequence[Mapping[str, Any]]] = _default_list_open_prs,
    get_comments_fn: Callable[[str, int], Sequence[Mapping[str, Any]]] = _default_get_pr_comments,
    run_owner_review_fn: Callable[..., OwnerReviewOutcome] = _default_run_owner_review,
    post_comment_fn: Callable[[str, int, str], None] = _default_post_pr_comment,
    rerun_pr_gate_fn: Callable[..., int] = _default_rerun_failed_pr_gate,
    remove_retry_label_fn: Callable[[str, int], None] = _default_remove_retry_label,
    stop_requested_fn: Callable[[], bool] | None = None,
) -> list[PRGateAction]:
    trusted, cap, actions, dispatched = resolve_trusted_logins(trusted_logins), resolve_max_prs_per_cycle(max_prs_per_cycle), [], 0
    # `time_budget_seconds` is a per-cycle admission time budget for starting new reviews
    # (checked before fetching comments and re-checked before dispatching `evaluate_pr_owner_gate`);
    # it does not hard-kill an in-flight review.
    budget, started = resolve_time_budget_seconds(time_budget_seconds), clock_fn()
    if stop_requested_fn is not None and stop_requested_fn(): return actions
    eligible_prs = [
        pr for pr in list_prs_fn(repo, active_release_branch)
        if is_eligible_release_pr(pr, active_release_branch=active_release_branch, trusted_logins=trusted)
    ]
    eligible_prs.sort(key=_pr_scan_priority)
    for idx, pr in enumerate(eligible_prs):
        if stop_requested_fn is not None and stop_requested_fn(): break
        if dispatched >= cap:
            remaining_unchecked = len(eligible_prs) - idx
            print(
                f"[owner-gate] INFO: per-cycle cap reached "
                f"cap_reached=True dispatched={dispatched} cap={cap} remaining_unchecked={remaining_unchecked}",
                file=sys.stderr,
            )
            break
        elapsed = max(0.0, clock_fn() - started)
        if elapsed >= budget:
            remaining_unchecked = len(eligible_prs) - idx
            print(
                f"[owner-gate] INFO: per-cycle admission time budget reached "
                f"time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} "
                f"dispatched={dispatched} remaining_unchecked={remaining_unchecked}",
                file=sys.stderr,
            )
            break
        pr_number, pr_dispatched = int(pr["number"]), False

        @functools.wraps(run_owner_review_fn)
        def _counted_run_owner_review(*args: Any, **kwargs: Any) -> OwnerReviewOutcome:
            nonlocal pr_dispatched
            pr_dispatched = True
            return run_owner_review_fn(*args, **kwargs)

        try:
            comments = get_comments_fn(repo, pr_number)
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
            act = PRGateAction(pr_number=pr_number, head_sha=str(pr.get("headRefOid") or "").lower(), action="error", detail=str(exc))
            actions.append(act)
            if stop_requested_fn is not None and stop_requested_fn(): break
            continue
        if stop_requested_fn is not None and stop_requested_fn(): break
        elapsed = max(0.0, clock_fn() - started)
        if elapsed >= budget:
            remaining_unchecked = len(eligible_prs) - idx
            print(
                f"[owner-gate] INFO: per-cycle admission time budget reached after comment fetch "
                f"time_budget_reached=True elapsed_seconds={elapsed:.1f} budget_seconds={budget:.1f} "
                f"dispatched={dispatched} remaining_unchecked={remaining_unchecked}",
                file=sys.stderr,
            )
            break
        try:
            act = evaluate_pr_owner_gate(
                repo, pr, comments=comments, trusted_logins=trusted,
                eval_cmd=eval_cmd, repo_root=repo_root, attempt_state_path=attempt_state_path, run_owner_review_fn=_counted_run_owner_review,
                post_comment_fn=post_comment_fn, rerun_pr_gate_fn=rerun_pr_gate_fn,
                remove_retry_label_fn=remove_retry_label_fn, stop_requested_fn=stop_requested_fn,
            )
        except Exception as exc:
            print(f"[owner-gate] WARNING: PR #{pr_number} unexpected error: {exc}", file=sys.stderr)
            act = PRGateAction(pr_number=pr_number, head_sha=str(pr.get("headRefOid") or "").lower(), action="error", detail=str(exc))
        if pr_dispatched:
            dispatched += 1
        actions.append(act)
        if act.action == "stopped" or (stop_requested_fn is not None and stop_requested_fn()): break
    return actions
