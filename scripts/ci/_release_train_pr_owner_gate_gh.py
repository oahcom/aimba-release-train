"""GitHub normalization and markdown helpers for release_train_pr_owner_gate."""
from __future__ import annotations

import datetime as dt
import inspect
import json
import os
import re
import subprocess
import sys
from typing import Any, Callable, Mapping, Optional, Sequence

try:
    from scripts.ci._release_train_owner_gate_models import TransientOwnerReviewError
except ImportError:  # pragma: no cover
    from _release_train_owner_gate_models import TransientOwnerReviewError  # type: ignore[no-redef]

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_BQ_LINE_RE = re.compile(r"^[ ]{0,3}>")
_BQ_PREFIX_RE = re.compile(r"^(?:[ ]{0,3}>[ \t]?)+")
_BQ_BREAK_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]|$)|(?:`{3,}|~{3,})|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$|(?:[-*+]|1[.)])[ \t]+)")
_NONPARA_RE = re.compile(r"^[ ]{0,3}(?:#{1,6}(?:[ \t]+|$)|(?:[*][ \t]*){3,}$|(?:-[ \t]*){3,}$|(?:_[ \t]*){3,}$)")
RETRY_LABEL = "owner-review-retry"
P0_HOTFIX_LABEL = "priority:p0-hotfix"
RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
SYNC_BRANCH_RE = re.compile(r"^sync/main-to-release-(\d{4}-\d{2}-\d{2})$")
RETRY_COMMAND_RE = re.compile(r"(?im)^\s*/owner-review(?:\s|$)")
_TRANSIENT_DISPATCH_ERROR_RE = re.compile(
    r"(?:timeout|timed\s+out|outcome_unknown|rate[_ -]?limit|cooldown|connection|"
    r"econnreset|econnrefused|socket\s+hang\s+up|could\s+not\s+resolve\s+host|"
    r"\bhttp(?:/\d(?:\.\d)?)?\s*(?:error\s*)?(?:408|429|502|503|504)\b|"
    r"\bstatus(?:[ _-]?code)?\s*[:=]?\s*(?:408|429|502|503|504)\b|"
    r"\breturned\s+error\s*:\s*(?:408|429|502|503|504)\b|"
    r"\b408\s*:?\s*request\s+timeout\b|\b429\s*:?\s*too\s+many\s+requests\b|"
    r"\b502\s*:?\s*bad\s+gateway\b|\b503\s*:?\s*service\s+unavailable\b|"
    r"\b504\s*:?\s*gateway\s+timeout\b)",
    re.IGNORECASE,
)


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


def _normalize_rest_pr(raw: Mapping[str, Any]) -> dict[str, Any]:
    base = raw.get("base") if isinstance(raw.get("base"), Mapping) else {}
    head = raw.get("head") if isinstance(raw.get("head"), Mapping) else {}
    base_repo = (base.get("repo") or {}).get("full_name") if isinstance(base.get("repo"), Mapping) else ""
    head_repo = (head.get("repo") or {}).get("full_name") if isinstance(head.get("repo"), Mapping) else ""
    head_repo_missing_fork = "repo" in head and head.get("repo") is None and bool(base_repo)
    return {
        "number": raw.get("number"), "title": raw.get("title") or "",
        "body": raw.get("body") or "",
        "state": str(raw.get("state") or "OPEN").strip().upper(),
        "createdAt": str(raw.get("created_at") or raw.get("createdAt") or "").strip(),
        "baseRefName": base.get("ref") or raw.get("baseRefName") or "",
        "baseRefOid": base.get("sha") or raw.get("baseRefOid") or "",
        "headRefName": head.get("ref") or raw.get("headRefName") or "",
        "headRefOid": head.get("sha") or raw.get("headRefOid") or "",
        "isDraft": bool(raw.get("draft") or raw.get("isDraft")),
        "isCrossRepository": (
            bool(raw.get("isCrossRepository"))
            or head_repo_missing_fork
            or bool(base_repo and head_repo and str(base_repo).lower() != str(head_repo).lower())
        ),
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
        body
        state
        createdAt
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
        "body": raw.get("body") or "",
        "state": str(raw.get("state") or "OPEN").strip().upper(),
        "createdAt": str(raw.get("createdAt") or raw.get("created_at") or "").strip(),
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


def _parse_iso_utc(ts: str) -> dt.datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=dt.timezone.utc) if parsed.tzinfo is None else parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def _effective_run_dt(run: Mapping[str, Any]) -> dt.datetime | None:
    return _parse_iso_utc(str(run.get("startedAt") or "")) or _parse_iso_utc(str(run.get("createdAt") or ""))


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


def _safe_remove_retry_label(remove_retry_label_fn: Callable[[str, int], None], repo: str, pr_number: int) -> None:
    try:
        remove_retry_label_fn(repo, pr_number)
    except Exception as exc:
        print(f"[owner-gate] WARNING: PR #{pr_number} remove retry label failed safely: {exc}", file=sys.stderr)


def resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra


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
    from scripts.ci._release_train_integration_helpers import _is_valid_release_branch_date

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


def has_explicit_retry_trigger(
    pr: Mapping[str, Any],
    comments: Sequence[Mapping[str, Any]],
    *,
    after_receipt: Any,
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


def _default_fetch_issue_events_page(repo: str, pr_number: int, page: int) -> list[dict[str, Any]]:
    proc = subprocess.run(
        ["gh", "api", f"repos/{repo}/issues/{pr_number}/events?per_page=100&page={page}"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"gh api events failed rc={proc.returncode}")
    data = json.loads(proc.stdout or "[]")
    if not isinstance(data, list):
        raise ValueError("gh api events returned non-list JSON")
    return data


def verify_trusted_p0_hotfix_actor(
    repo: str,
    pr_number: int,
    *,
    label: str = P0_HOTFIX_LABEL,
    trusted_logins: frozenset[str],
    fetch_events_fn: Optional[Callable[..., Any]] = None,
    max_pages: int = 10,
) -> tuple[bool, str]:
    """Fail-closed check that the latest `labeled` event for `label` came from a trusted actor."""
    if max_pages < 1:
        return False, "p0_hotfix_denied_pagination_limit"
    fetcher = fetch_events_fn if fetch_events_fn is not None else _default_fetch_issue_events_page
    all_events: list[Any] = []
    reached_end = False
    try:
        for page in range(1, max_pages + 1):
            raw_page = fetcher(repo, pr_number, page)
            page_events = json.loads(raw_page) if isinstance(raw_page, str) else raw_page
            if not isinstance(page_events, list):
                return False, "p0_hotfix_denied_api_error"
            all_events.extend(page_events)
            if len(page_events) < 100:
                reached_end = True
                break
    except Exception:
        return False, "p0_hotfix_denied_api_error"

    if not reached_end:
        return False, "p0_hotfix_denied_pagination_limit"

    target_label = (label or P0_HOTFIX_LABEL).strip().lower()
    last_labeled: Mapping[str, Any] | None = None
    for ev in all_events:
        if not isinstance(ev, Mapping):
            continue
        if str(ev.get("event") or "").strip().lower() != "labeled":
            continue
        lbl = ev.get("label")
        lbl_name = str(lbl.get("name") or "").strip().lower() if isinstance(lbl, Mapping) else ""
        if lbl_name == target_label:
            last_labeled = ev

    if last_labeled is None:
        return False, "p0_hotfix_denied_missing_event"

    actor = last_labeled.get("actor")
    actor_login = str(actor.get("login") or "").strip().lower() if isinstance(actor, Mapping) else ""
    trusted_norm = {str(u).strip().lower() for u in (trusted_logins or ()) if str(u).strip()}
    if actor_login and actor_login in trusted_norm:
        return True, "p0_hotfix_verified"
    return False, "p0_hotfix_denied_untrusted_actor"


def _default_get_pr_comments(
    repo: str,
    pr_number: int,
    *,
    timeout: int | float | None = None,
    attempts: int | None = None,
    env: Mapping[str, Any] | None = None,
    read_runner: Callable[..., Any] | None = None,
) -> list[dict[str, Any]]:
    """Fetch live PR issue comments from GitHub."""
    def _fetch(eff_timeout: int | float) -> list[dict[str, Any]]:
        proc = subprocess.run(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repo}/issues/{pr_number}/comments?per_page=100"],
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )
        if proc.returncode != 0:
            stderr = (proc.stderr or "").strip()[:300]
            msg = f"gh api comments #{pr_number} failed (rc={proc.returncode}): {stderr}"
            if _TRANSIENT_DISPATCH_ERROR_RE.search(stderr):
                raise TransientOwnerReviewError(msg)
            raise RuntimeError(msg)
        try:
            pages = json.loads(proc.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"gh api comments #{pr_number} returned invalid JSON: {exc}") from exc
        out: list[dict[str, Any]] = []
        for page in (pages if isinstance(pages, list) else ()):
            if isinstance(page, list):
                out.extend(item for item in page if isinstance(item, dict))
            elif isinstance(page, dict):
                out.append(page)
        return out

    if read_runner is not None:
        return read_runner(_fetch, timeout=timeout, attempts=attempts, env=env)
    _ = (attempts, env)
    eff_timeout = 45 if timeout is None else timeout
    return _fetch(eff_timeout)


