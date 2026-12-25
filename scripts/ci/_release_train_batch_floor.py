"""Batch admission floor policy for aimba-release-train (Issue #425)."""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

try:
    from scripts.ci.release_train_common import is_positive_int
    from scripts.ci.release_train_issue_binding import extract_linked_issue_numbers
except ImportError:  # pragma: no cover
    from release_train_common import is_positive_int  # type: ignore[no-redef]
    from release_train_issue_binding import extract_linked_issue_numbers  # type: ignore[no-redef]

MIN_COMMITS_ENV_VAR = "AIMBA_MIN_COMMITS_PER_BATCH"
MIN_ISSUES_ENV_VAR = "AIMBA_MIN_ISSUES_PER_BATCH"
TAIL_DRAIN_SECONDS_ENV_VAR = "AIMBA_BATCH_TAIL_DRAIN_SECONDS"
DEFAULT_TAIL_DRAIN_SECONDS, DEFAULT_WAIT_POLL_SECONDS = 300, 60
DEFAULT_HOTFIX_LABEL, READY_FOR_RELEASE_LABEL = "priority:p0-hotfix", "ready-for-release"
BATCH_FLOOR_BLOCKER_KIND = REASON_UNDERFILLED_WAITING = "batch_underfilled_waiting"
REASON_BATCH_FULL_30, REASON_BATCH_CAPACITY_PACKED = "batch_full_30", "batch_capacity_packed"
REASON_FLOOR_DISABLED, REASON_EMPTY_BATCH = "floor_disabled", "empty_batch"
REASON_PRIORITY_HOTFIX, REASON_TAIL_DRAIN = "priority_hotfix", "tail_drain"
REASON_EXHAUSTED_WITH_BLOCKERS = "exhausted_with_blockers"

_NON_EFFECTIVE_FLAGS = ("tree_equivalent_skip", "zero_diff", "empty_commit", "skipped")
_PENDING_CHECKS_PREFIX = "pr head checks not all green:"
_NON_READY_SKIP_PREFIXES = ("draft", "disallowed base branch:", "blocked by label:", "missing label ")
_BLOCKED_SKIP_PREFIXES = (
    "missing_linked_issue:", "linked_issue_not_found_or_is_pr:",
    "invalid_issue_verifier_result", "malformed_api_response", "invalid_issue_number",
    "schema v2 ", "invalid evidence schema_version", "evidence schema_version ", "reviewer_1 and reviewer_2 ",
    "failed to resolve required evidence schema version", "head_sha review failed:",
    "missing review", "missing aimba_review_evidence", "review evidence", "missing linked issue", "issue ",
    "replay patch verification", "commit sha or merge sha is invalid", "commit object unavailable or invalid",
    "root or merge commits are not eligible for patch replay", "reviewed or integrated commit object is unavailable",
    "rebase tree verification failed", "rebase tree mismatch",
    "conflict", "merge_conflict", "ejected", "blocking_label:", "invalid_head_sha", "already_promoted_patch_id",
)
_GITHUB_PR_URL_REPO_RE = re.compile(r"^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/\d+(?:[/?#].*)?$", re.IGNORECASE)


def _get(item: Any, key: str, default: Any = None) -> Any:
    return item.get(key, default) if isinstance(item, Mapping) else getattr(item, key, default)


def _parse_non_negative_int(raw: int | str, name: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"{name} must be a non-negative integer, got bool")
    try:
        value = int(str(raw).strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a non-negative integer, got {raw!r}") from exc
    if value < 0:
        raise ValueError(f"{name} must be >= 0, got {value}")
    return value


def resolve_min_commits(max_commits: int, min_commits: int | None = None, *, env_value: str | None = None) -> int:
    cap = _parse_non_negative_int(max_commits, "max_commits")
    if min_commits is not None:
        resolved = _parse_non_negative_int(min_commits, "min_commits")
    elif env_value is not None:
        resolved = (cap if cap > 1 else 0) if not str(env_value).strip() else _parse_non_negative_int(env_value, MIN_COMMITS_ENV_VAR)
    else:
        raw_issues = os.environ.get(MIN_ISSUES_ENV_VAR)
        if raw_issues is not None and str(raw_issues).strip():
            resolved = _parse_non_negative_int(raw_issues, MIN_ISSUES_ENV_VAR)
        else:
            raw = os.environ.get(MIN_COMMITS_ENV_VAR)
            resolved = (cap if cap > 1 else 0) if (raw is None or not str(raw).strip()) else _parse_non_negative_int(raw, MIN_COMMITS_ENV_VAR)
    return cap if (cap > 0 and resolved > cap) else resolved


def resolve_tail_drain_seconds(tail_drain_seconds: int | None = None, *, env_value: str | None = None) -> int:
    if tail_drain_seconds is not None:
        return _parse_non_negative_int(tail_drain_seconds, "tail_drain_seconds")
    raw = env_value if env_value is not None else os.environ.get(TAIL_DRAIN_SECONDS_ENV_VAR)
    return DEFAULT_TAIL_DRAIN_SECONDS if (raw is None or not str(raw).strip()) else _parse_non_negative_int(raw, TAIL_DRAIN_SECONDS_ENV_VAR)


def _extract_labels(item: Any) -> set[str]:
    return {
        n.strip().lower()
        for e in (_get(item, "labels", ()) or ())
        if isinstance((n := e if isinstance(e, str) else _get(e, "name")), str)
    }


def _item_identifier(item: Any) -> str:
    if isinstance(item, str) and (s := item.strip()):
        return f"sha:{s.lower()}"
    for key in ("number", "pr_number"):
        val = _get(item, key)
        if not isinstance(val, bool) and val is not None and (s := str(val).strip()).isdigit() and int(s) > 0:
            return f"pr:{int(s)}"
    for key in ("sha", "commit_sha"):
        if (s := str(_get(item, key, "") or "").strip()):
            return f"sha:{s.lower()}"
    return f"id:{s}" if (s := str(_get(item, "id", "") or "").strip()) else repr(item)


def _parse_positive_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    if isinstance(val, str):
        text = val.strip()
        if text.lower().startswith("issue:"):
            text = text[6:].strip()
        if text.isascii() and text.isdigit() and int(text) > 0:
            return int(text)
    return None


def _collect_issue_keys_from_seq(raw: Any, out: set[str]) -> None:
    if isinstance(raw, Mapping):
        raw = raw.get("nodes") if "nodes" in raw else [raw]
    elif isinstance(raw, (int, str)) and not isinstance(raw, bool):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return
    for entry in raw:
        val = entry.get("number") if isinstance(entry, Mapping) else entry
        if isinstance(entry, Mapping) and val is None:
            val = entry.get("id")
        if (num := _parse_positive_int(val)) is not None:
            out.add(f"issue:{num}")


def _collect_issue_keys_from_text(
    title: Any,
    body: Any,
    *,
    pr_num: int | None,
    repo_name: str,
    out: set[str],
) -> None:
    t = title if isinstance(title, str) else ""
    b = body if isinstance(body, str) else ""
    if not (t or b):
        return
    for num in extract_linked_issue_numbers(title=t, body=b, repo_name=repo_name, pr_number=pr_num):
        out.add(f"issue:{num}")


def _infer_repo_from_pr_url(raw_url: Any) -> str:
    if not isinstance(raw_url, str):
        return ""
    match = _GITHUB_PR_URL_REPO_RE.match(raw_url.strip())
    return match.group(1) if match else ""


def extract_item_issue_keys(item: Any, repo_name: str = "") -> frozenset[str]:
    """Extract deduplicated ``issue:<N>`` keys from atomic_unit_id, issue fields, pr_meta, and PR title/body."""
    if item is None or isinstance(item, (str, bytes, int, float, bool)):
        return frozenset()
    keys: set[str] = set()
    uid = str(_get(item, "atomic_unit_id", "") or "").strip()
    raw_uid_issues = uid[11:] if uid.startswith("unit:issue:") else (uid[6:] if uid.startswith("issue:") else "")
    if raw_uid_issues:
        for raw_tok in raw_uid_issues.split(","):
            if (num := _parse_positive_int(raw_tok)) is not None:
                keys.add(f"issue:{num}")
    for attr in ("issue_bundle_keys", "closing_issues", "issue_ids"):
        _collect_issue_keys_from_seq(_get(item, attr), keys)
    pr_num = _parse_positive_int(_get(item, "number")) or _parse_positive_int(_get(item, "pr_number"))
    meta = _get(item, "pr_meta")
    if pr_num is None and isinstance(meta, Mapping):
        pr_num = _parse_positive_int(meta.get("number"))
    raw_repo = _get(item, "repo_name", "")
    resolved_repo = raw_repo.strip() if isinstance(raw_repo, str) else ""
    if not resolved_repo and isinstance(repo_name, str):
        resolved_repo = repo_name.strip()
    if not resolved_repo:
        resolved_repo = _infer_repo_from_pr_url(meta.get("url") if isinstance(meta, Mapping) else None) or _infer_repo_from_pr_url(_get(item, "url"))
    _collect_issue_keys_from_text(_get(item, "title"), _get(item, "body"), pr_num=pr_num, repo_name=resolved_repo, out=keys)
    if isinstance(meta, Mapping):
        _collect_issue_keys_from_seq(meta.get("closingIssuesReferences"), keys)
        _collect_issue_keys_from_text(meta.get("title"), meta.get("body"), pr_num=pr_num, repo_name=resolved_repo, out=keys)
    return frozenset(keys)


def count_net_effective_commits(integrated_prs: Sequence[Any] = (), surviving_prs: Sequence[Any] = (), *, deduplicate: bool = True) -> int:
    items = [x for x in (*integrated_prs, *surviving_prs) if not any(bool(_get(x, f, False)) for f in _NON_EFFECTIVE_FLAGS)]
    return len({_item_identifier(x) for x in items}) if deduplicate else len(items)


def bill_unit_issue_quota(unit_items: Sequence[Any], seen_issue_ids: set[str]) -> int:
    """Single source of truth (SSOT) for Issue-unit quota billing across cap and floor.

    Units with extracted ``issue:<N>`` keys bill only newly-seen distinct Issues.
    Atomic units without issue metadata (solo commits or retroactive attested pairs
    grouped by PR/``atomic_unit_id``/``attested_by_pr``) bill as 1 slot total rather
    than ``len(unit_items)``; ``hard_max_commits`` enforces the hard commit ceiling.
    """
    unit_issues: set[str] = set()
    for item in unit_items:
        unit_issues.update(extract_item_issue_keys(item))
    if unit_issues:
        new_issues = unit_issues - seen_issue_ids
        seen_issue_ids.update(new_issues)
        return len(new_issues)
    return 1 if unit_items else 0


def group_atomic_issue_unit_indices(items: Sequence[Any]) -> list[list[int]]:
    """Group items into unified union-find components by PR, atomic_unit_id, shared issue keys, and attestor."""
    if not items:
        return []
    parent = list(range(len(items)))

    def find(idx: int) -> int:
        while parent[idx] != idx:
            parent[idx] = parent[parent[idx]]
            idx = parent[idx]
        return idx

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)

    by_pr: dict[int, int] = {}
    by_unit: dict[str, int] = {}
    by_issue: dict[str, int] = {}
    for idx, item in enumerate(items):
        pr_num = _parse_positive_int(_get(item, "number")) or _parse_positive_int(_get(item, "pr_number"))
        if pr_num is not None:
            if pr_num in by_pr:
                union(idx, by_pr[pr_num])
            else:
                by_pr[pr_num] = idx
        uid = str(_get(item, "atomic_unit_id") or "").strip()
        if uid:
            if uid in by_unit:
                union(idx, by_unit[uid])
            else:
                by_unit[uid] = idx
        for key in extract_item_issue_keys(item):
            if key in by_issue:
                union(idx, by_issue[key])
            else:
                by_issue[key] = idx
    for idx, item in enumerate(items):
        att = _parse_positive_int(_get(item, "attested_by_pr"))
        if att is not None and att in by_pr:
            union(idx, by_pr[att])
    units: dict[int, list[int]] = {}
    for idx in range(len(items)):
        units.setdefault(find(idx), []).append(idx)
    return [units[root] for root in sorted(units)]


def count_net_effective_issues(integrated_prs: Sequence[Any] = (), surviving_prs: Sequence[Any] = ()) -> int:
    """Count distinct effective Issues across integrated + surviving items via union-find + SSOT billing."""
    raw_items = [x for x in (*integrated_prs, *surviving_prs) if not any(bool(_get(x, f, False)) for f in _NON_EFFECTIVE_FLAGS)]
    items: list[Any] = []
    seen_idents: set[str] = set()
    for item in raw_items:
        if (ident := _item_identifier(item)) not in seen_idents:
            seen_idents.add(ident)
            items.append(item)
    if not items:
        return 0
    seen_issue_ids: set[str] = set()
    return sum(
        bill_unit_issue_quota([items[idx] for idx in group], seen_issue_ids)
        for group in group_atomic_issue_unit_indices(items)
    )


def _parse_epoch_seconds(value: float | int | str | None) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if math.isfinite(float(value)) else None
    text = str(value).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(f"{text[:-1]}+00:00" if text.endswith("Z") else text)
        return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt).timestamp()
    except ValueError:
        return None


@dataclass(frozen=True)
class BatchFloorDecision:
    allow_promotion: bool
    reason: str
    net_effective_commits: int
    effective_min_commits: int
    effective_max_commits: int
    retry_after_seconds: int | None = None
    blocker_kind: str | None = None
    quiet_elapsed_seconds: float | None = None
    tail_drain_seconds: int = DEFAULT_TAIL_DRAIN_SECONDS
    blocker_summary: dict[str, Any] = field(default_factory=dict)
    net_effective_issues: int = 0

    def to_dict(self) -> dict[str, Any]:
        extras = {
            "retry_after_seconds": self.retry_after_seconds,
            "blocker_kind": self.blocker_kind,
            "quiet_elapsed_seconds": None if self.quiet_elapsed_seconds is None else round(self.quiet_elapsed_seconds, 2),
        }
        return {
            **batch_floor_result_fields(self),
            "allow_promotion": self.allow_promotion,
            "max_commits": self.effective_max_commits,
            "tail_drain_seconds": self.tail_drain_seconds,
            **{k: v for k, v in extras.items() if v is not None},
        }


def _git_commit_epoch(gh: Any, tmpdir: str, ref: str, *, event_name: str, label: str = "") -> float | None:
    try:
        raw = gh._run(["git", "log", "-1", "--format=%ct", ref, "--"], cwd=tmpdir).strip()
        if raw.isdigit():
            return float(int(raw))
        print(f"[release-train] event={event_name}_non_digit {label} raw={raw!r}", file=sys.stderr, flush=True)
    except Exception as exc:
        print(f"[release-train] event={event_name}_failed {label} error={exc!r}", file=sys.stderr, flush=True)
    return None


def _latest_timestamp(items: Sequence[Any], gh: Any = None, tmpdir: str | None = None) -> float | None:
    best: float | None = None
    for item in items:
        sha = str(_get(item, "head_sha") or _get(item, "sha") or "").strip()
        ts = _git_commit_epoch(gh, tmpdir, sha, event_name="batch_floor_surviving_git_log", label=f"sha={sha[:12]}") if all((gh, tmpdir, sha)) else None
        if ts is None:
            ts = next((v for k in ("commit_timestamp", "updated_at", "created_at") if (v := _parse_epoch_seconds(_get(item, k))) is not None), None)
        if ts is not None:
            best = ts if best is None else max(best, ts)
    return best


def _resolve_quiet_elapsed(*, surviving_prs: Sequence[Any], latest_commit_timestamp: Any, latest_surviving_timestamp: Any = None, now_epoch: Any) -> float | None:
    branch_ts = _parse_epoch_seconds(latest_commit_timestamp)
    if surviving_prs:
        parsed = _parse_epoch_seconds(latest_surviving_timestamp)
        surv_ts = _latest_timestamp(surviving_prs) if parsed is None else parsed
        if surv_ts is None:
            return 0.0
        target_ts = surv_ts if branch_ts is None else max(branch_ts, surv_ts)
    else:
        target_ts = branch_ts
    if target_ts is None:
        return None
    delta = (time.time() if now_epoch is None else float(now_epoch)) - target_ts
    if delta < 0:
        print(f"[release-train] event=batch_floor_future_commit_timestamp skew_seconds={round(-delta, 2)}", file=sys.stderr, flush=True)
        return None
    return delta


def _build_blocker_summary(blocked: Sequence[Any], isolated: Sequence[Any], ejected: Sequence[Any], skipped_blocked: Sequence[Any] = (), limit: int = 10) -> dict[str, Any]:
    groups = (("blocked", blocked), ("isolated", isolated), ("ejected", ejected), ("skipped_blocked", skipped_blocked))
    return {"scan_exhausted": True, **{f"{k}_count": len(v) for k, v in groups}, **{f"{k}_sample": [_item_identifier(x) for x in v[:limit]] for k, v in groups}}


def _check_bypass(
    *, base_kw: dict[str, Any], has_queued: bool, open_pr_count: int | None, quiet: float | None,
    tail_drain_seconds: int, cap_deferred: bool, has_unscanned_commits: bool,
    blocked: Sequence[Any], isolated: Sequence[Any], ejected: Sequence[Any], skipped_open_prs: Sequence[Any], has_new_staged: bool,
) -> BatchFloorDecision | None:
    if cap_deferred:
        return BatchFloorDecision(allow_promotion=True, reason=REASON_BATCH_CAPACITY_PACKED, quiet_elapsed_seconds=quiet, **base_kw)
    if any((has_unscanned_commits, has_queued, open_pr_count != 0)):
        return None
    drained, has_blockers = (quiet is not None and quiet >= tail_drain_seconds), any((blocked, isolated, ejected))
    if any((has_blockers and not has_new_staged, drained and any((has_blockers, skipped_open_prs)))):
        return BatchFloorDecision(
            allow_promotion=True, reason=REASON_EXHAUSTED_WITH_BLOCKERS, quiet_elapsed_seconds=quiet,
            blocker_summary=_build_blocker_summary(blocked, isolated, ejected, skipped_open_prs), **base_kw,
        )
    return BatchFloorDecision(allow_promotion=True, reason=REASON_TAIL_DRAIN, quiet_elapsed_seconds=quiet, **base_kw) if drained else None


def evaluate_batch_floor(
    *, effective_max_commits: int, effective_min_commits: int, integrated_prs: Sequence[Any] = (), surviving_prs: Sequence[Any] = (),
    remaining_eligible_prs: Sequence[Any] = (), skipped_open_prs: Sequence[Any] = (), pending_check_prs: Sequence[Any] = (),
    open_pr_count_on_today_branch: int | None = None, latest_commit_timestamp: float | int | str | None = None,
    latest_surviving_timestamp: float | int | str | None = None, now_epoch: float | None = None,
    tail_drain_seconds: int = DEFAULT_TAIL_DRAIN_SECONDS, cap_deferred: bool = False, has_unscanned_commits: bool = False,
    blocked_commits: Sequence[Any] = (), isolated_commits: Sequence[Any] = (), ejected_commits: Sequence[Any] = (),
    hotfix_label: str = DEFAULT_HOTFIX_LABEL, default_wait_poll_seconds: int = DEFAULT_WAIT_POLL_SECONDS,
) -> BatchFloorDecision:
    net, hotfix = count_net_effective_commits(integrated_prs, surviving_prs), hotfix_label.strip().lower()
    net_issues = count_net_effective_issues(integrated_prs, surviving_prs)
    base_kw = dict(net_effective_commits=net, net_effective_issues=net_issues, effective_min_commits=effective_min_commits, effective_max_commits=effective_max_commits, tail_drain_seconds=tail_drain_seconds)
    for cond, reason in (
        (effective_min_commits <= 1, REASON_FLOOR_DISABLED),
        (net == 0, REASON_EMPTY_BATCH),
        (net_issues >= effective_min_commits, REASON_BATCH_FULL_30 if effective_min_commits == 30 else f"batch_full_{effective_min_commits}"),
        (any(hotfix in _extract_labels(x) for x in (*integrated_prs, *surviving_prs)), REASON_PRIORITY_HOTFIX),
    ):
        if cond:
            return BatchFloorDecision(allow_promotion=True, reason=reason, **base_kw)
    quiet = _resolve_quiet_elapsed(surviving_prs=surviving_prs, latest_commit_timestamp=latest_commit_timestamp, latest_surviving_timestamp=latest_surviving_timestamp, now_epoch=now_epoch)
    has_queued = any((remaining_eligible_prs, pending_check_prs, any(READY_FOR_RELEASE_LABEL in _extract_labels(pr) for pr in skipped_open_prs)))
    if (bypass := _check_bypass(base_kw=base_kw, has_queued=has_queued, open_pr_count=open_pr_count_on_today_branch, quiet=quiet, tail_drain_seconds=tail_drain_seconds, cap_deferred=cap_deferred, has_unscanned_commits=has_unscanned_commits, blocked=blocked_commits, isolated=isolated_commits, ejected=ejected_commits, skipped_open_prs=skipped_open_prs, has_new_staged=bool(surviving_prs))) is not None:
        return bypass
    retry = max(1, min(default_wait_poll_seconds, math.ceil(tail_drain_seconds - quiet))) if (not has_queued and quiet is not None and quiet < tail_drain_seconds) else default_wait_poll_seconds
    return BatchFloorDecision(allow_promotion=False, reason=REASON_UNDERFILLED_WAITING, retry_after_seconds=retry, blocker_kind=BATCH_FLOOR_BLOCKER_KIND, quiet_elapsed_seconds=quiet, **base_kw)


def _classify_skipped_prs(skipped: Sequence[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pending_ready, skipped_blocked = [], []
    for n, r in skipped:
        text, low = (s := str(r).strip()), s.lower()
        if low.startswith(_NON_READY_SKIP_PREFIXES):
            continue
        if low.startswith(_PENDING_CHECKS_PREFIX):
            pending_ready.append({"number": n, "reason": text, "labels": [READY_FOR_RELEASE_LABEL]})
        elif low.startswith(_BLOCKED_SKIP_PREFIXES):
            skipped_blocked.append({"number": n, "reason": text})
        else:
            print(f"[release-train] event=batch_floor_unknown_skip_reason pr={n} reason={text!r}", file=sys.stderr, flush=True)
            pending_ready.append({"number": n, "reason": text})
    return pending_ready, skipped_blocked


def evaluate_run_batch_floor(
    gh: Any, tmpdir: str, today_branch: str, today_branch_exists: bool, *,
    effective_max_commits: int, effective_min_commits: int, tail_drain_seconds: int,
    integrated_prs: Sequence[Any], surviving_prs: Sequence[Any], eligible: Sequence[Any],
    skipped: Sequence[Any], prefix_truncated: bool, batch_state: Mapping[str, Any], ejected: Sequence[Any],
) -> BatchFloorDecision:
    net_issues = count_net_effective_issues(integrated_prs, surviving_prs)
    need_ts = today_branch_exists and effective_min_commits > 1 and 0 < net_issues < effective_min_commits
    latest_ts = _git_commit_epoch(gh, tmpdir, f"refs/remotes/origin/{today_branch}", event_name="batch_floor_git_log", label=f"branch={today_branch}") if need_ts else None
    seen = {_item_identifier(p) for p in (*integrated_prs, *surviving_prs, *ejected)}
    rem_elig = [p for p in eligible if _item_identifier(p) not in seen]
    pending_ready, skipped_blocked = _classify_skipped_prs(skipped)
    dec = evaluate_batch_floor(
        effective_max_commits=effective_max_commits, effective_min_commits=effective_min_commits, integrated_prs=integrated_prs, surviving_prs=surviving_prs,
        remaining_eligible_prs=rem_elig, skipped_open_prs=skipped_blocked, pending_check_prs=pending_ready, open_pr_count_on_today_branch=len(rem_elig) + len(pending_ready),
        latest_commit_timestamp=latest_ts, latest_surviving_timestamp=_latest_timestamp(surviving_prs, gh, tmpdir) if need_ts else None, tail_drain_seconds=tail_drain_seconds,
        cap_deferred=bool(batch_state.get("cap_deferred_commits")), has_unscanned_commits=bool(prefix_truncated or batch_state.get("prefix_truncated")),
        blocked_commits=(*(batch_state.get("deferred_issue_bundle_commits") or ()), *(batch_state.get("deferred_attested_commits") or ())),
        isolated_commits=batch_state.get("deferred_unverified_commits") or (), ejected_commits=ejected,
    )
    print(f"[release-train] event=batch_floor_decision reason={dec.reason} allow={dec.allow_promotion} net_issues={dec.net_effective_issues} net={dec.net_effective_commits} min={dec.effective_min_commits} max={dec.effective_max_commits}", file=sys.stderr, flush=True)
    return dec


def deferred_promotion_stub() -> Any:
    return type("_DeferredPromotion", (), {"promoted": False, "release_tag": None, "today_branch_converged": False, "issue_close_summary": {}})()


def batch_floor_result_fields(dec: BatchFloorDecision) -> dict[str, Any]:
    out: dict[str, Any] = {"min_commits": dec.effective_min_commits, "batch_admission_reason": dec.reason, "net_effective_commits": dec.net_effective_commits, "net_effective_issues": dec.net_effective_issues}
    return {**out, "batch_floor_diagnostics": dec.blocker_summary} if dec.blocker_summary else out


def classify_run_with_batch_floor(dec: BatchFloorDecision, rts: Any, *, promoted: bool, main_sha: str, last_good_sha: str, approval_decision: Any, ejected: Sequence[Any]) -> tuple[str, bool, str, int | None]:
    if not dec.allow_promotion:
        return "waiting_for_batch_fill", True, dec.reason, dec.retry_after_seconds
    return (*rts.classify_execute_outcome(promoted=promoted, main_sha=main_sha, last_good_sha=last_good_sha, approval_decision=approval_decision, ejected=ejected), None)


HARD_MAX_COMMITS_ENV_VAR = "AIMBA_HARD_MAX_COMMITS_PER_BATCH"
DEFAULT_HARD_MAX_COMMITS_MULTIPLIER = 4
MIN_HARD_MAX_COMMITS = 120
MAX_HARD_MAX_COMMITS = 1000
MAX_STREAM_WAVES_ENV_VAR = "AIMBA_MAX_STREAM_WAVES"
DEFAULT_MAX_STREAM_WAVES = 64
MIN_MAX_STREAM_WAVES = 1
MAX_MAX_STREAM_WAVES = 1000


def _issue_unit_ids_for(items: Sequence[dict[str, Any]], indices: Sequence[int] | set[int]) -> set[str]:
    """Return distinct normalized ``issue:<N>`` keys present in ``indices``."""
    keys: set[str] = set()
    for idx in indices:
        keys.update(extract_item_issue_keys(items[idx]))
    return keys


def _parse_bounded_int_env(name: str, raw: str, *, lo: int, hi: int, label: str = "decimal integer") -> int:
    if not (raw.isascii() and raw.isdigit()):
        raise ValueError(f"{name} must be a {label}, got {raw!r}")
    parsed = int(raw)
    if parsed < lo or parsed > hi:
        raise ValueError(f"{name} must be in [{lo}, {hi}], got {parsed}")
    return parsed


def _resolve_hard_max_commits(effective_max: int) -> int:
    """Resolve bounded commit hard cap protecting against per-issue commit explosion."""
    raw = (os.environ.get(HARD_MAX_COMMITS_ENV_VAR) or "").strip()
    if raw:
        return _parse_bounded_int_env(
            HARD_MAX_COMMITS_ENV_VAR, raw, lo=effective_max if effective_max > 0 else 1, hi=MAX_HARD_MAX_COMMITS,
        )
    return max(effective_max * DEFAULT_HARD_MAX_COMMITS_MULTIPLIER, MIN_HARD_MAX_COMMITS)


def resolve_replay_max(verified_integrated: Sequence[dict[str, Any]], effective_max: int) -> int:
    """Expand replay cap to admitted batch size when issue-unit or attested packing is active."""
    if effective_max > 0 and (
        _issue_unit_ids_for(verified_integrated, range(len(verified_integrated)))
        or any(is_positive_int(item.get("attested_by_pr")) for item in verified_integrated)
        or len(group_atomic_issue_unit_indices(verified_integrated)) < len(verified_integrated)
    ):
        return min(max(effective_max, len(verified_integrated)), _resolve_hard_max_commits(effective_max))
    return effective_max


def log_staging_batch_summary(
    batch_state: Mapping[str, Any] | None,
    prepared: Sequence[Any],
    verified: Sequence[Any],
    cap_deferred: Sequence[Any],
    replayed_before_rb: int,
    replayed: Sequence[Any],
    replay_ejections: Sequence[Any],
    landed_shas: set[str],
    *,
    configured_max: int = 0,
    replay_max: int = 0,
    rollback_unpaired_count: int | None = None,
) -> None:
    issue_units = len(_issue_unit_ids_for(verified, range(len(verified))))
    rb_unpaired = (
        max(0, rollback_unpaired_count)
        if rollback_unpaired_count is not None
        else max(0, replayed_before_rb - len(replayed))
    )
    raw_selected = batch_state.get("selected_commits") if batch_state is not None else None
    selected_commits = (
        raw_selected
        if isinstance(raw_selected, int) and not isinstance(raw_selected, bool)
        else len(verified)
    )
    cap_starved = bool(batch_state.get("cap_starved")) if batch_state is not None else False
    print(
        f"[release-train] event=staging_batch_summary prepared={len(prepared)} verified={len(verified)} "
        f"configured_max={configured_max} replay_max={replay_max} selected_issue_units={issue_units} "
        f"selected_commits={selected_commits} cap_deferred={len(cap_deferred)} cap_starved={cap_starved} "
        f"replayed={len(replayed)} rollback_unpaired={rb_unpaired} "
        f"replay_ejections={len(replay_ejections)} landed_shas={len(landed_shas)}",
        file=sys.stderr,
        flush=True,
    )


def resolve_quota_hard_cap(effective_max: int) -> int:
    return _resolve_hard_max_commits(effective_max) if effective_max > 0 else 0


def resolve_max_stream_waves(max_waves: int | None = None, *, env_value: str | None = None) -> int:
    """Resolve bounded streaming wave limit from explicit arg or AIMBA_MAX_STREAM_WAVES."""
    if max_waves is not None:
        if isinstance(max_waves, bool) or not isinstance(max_waves, int):
            raise ValueError(f"{MAX_STREAM_WAVES_ENV_VAR} must be an integer, got {max_waves!r}")
        if max_waves < MIN_MAX_STREAM_WAVES or max_waves > MAX_MAX_STREAM_WAVES:
            raise ValueError(f"{MAX_STREAM_WAVES_ENV_VAR} must be in [{MIN_MAX_STREAM_WAVES}, {MAX_MAX_STREAM_WAVES}], got {max_waves}")
        return max_waves
    text = (env_value if env_value is not None else os.environ.get(MAX_STREAM_WAVES_ENV_VAR) or "").strip()
    if not text:
        return DEFAULT_MAX_STREAM_WAVES
    return _parse_bounded_int_env(
        MAX_STREAM_WAVES_ENV_VAR, text, lo=MIN_MAX_STREAM_WAVES, hi=MAX_MAX_STREAM_WAVES, label="positive decimal integer",
    )


def stream_item_sha(item: Any) -> str:
    if not isinstance(item, Mapping):
        return ""
    commit = item.get("commit")
    raw = (commit.get("sha") or item.get("commit_sha") or item.get("sha")) if isinstance(commit, Mapping) else (item.get("commit_sha") or item.get("sha") or commit)
    return str(raw or "").strip()


def _ejection_dedup_key(entry: Any) -> tuple[str, int | None]:
    if not isinstance(entry, Mapping):
        return "", None
    raw_num = entry.get("number") if entry.get("number") is not None else entry.get("pr_number")
    return stream_item_sha(entry).lower(), (int(raw_num) if is_positive_int(raw_num) else None)


def extend_unique_ejections(
    dst: list[dict[str, Any]],
    new_items: Sequence[dict[str, Any]],
    *,
    extra_seen: Sequence[Mapping[str, Any]] = (),
) -> None:
    """Append ejection entries idempotently across SHA and commitless PR-number keys."""
    seen_shas: set[str] = set()
    seen_nums: set[int] = set()
    commitless_idx: dict[int, int] = {}
    dst_len = len(dst)
    for idx, existing in enumerate((*dst, *extra_seen)):
        sha, num = _ejection_dedup_key(existing)
        if sha:
            seen_shas.add(sha)
        elif num is not None and idx < dst_len:
            commitless_idx.setdefault(num, idx)
        if num is not None:
            seen_nums.add(num)
    for entry in new_items:
        sha, num = _ejection_dedup_key(entry)
        if sha:
            if sha in seen_shas:
                continue
            seen_shas.add(sha)
            if num is not None:
                seen_nums.add(num)
                if num in commitless_idx:
                    dst[commitless_idx.pop(num)] = entry
                    continue
        elif num is not None:
            if num in seen_nums:
                continue
            seen_nums.add(num)
            commitless_idx[num] = len(dst)
        dst.append(entry)


def extend_unique_blocking_pool(blocking_pool: list[Any], items: Sequence[Any]) -> None:
    """Append unverified/blocked items to blocking_pool idempotently by commit SHA."""
    seen = {sha for it in blocking_pool if (sha := stream_item_sha(it).lower())}
    for item in items:
        sha = stream_item_sha(item).lower()
        if not sha or sha not in seen:
            if sha:
                seen.add(sha)
            blocking_pool.append(item)


def eval_isolation_scan_start(
    verified: Sequence[Mapping[str, Any]], unverified: Sequence[Any], commit_shas: Sequence[str], *,
    partial_batch: bool, effective_max: int, isolate_unverified: bool,
) -> tuple[int, int, bool]:
    verified_quota, hard_cap = count_net_effective_issues(verified), resolve_quota_hard_cap(effective_max)
    skipped_in_audit = len(verified) + len(unverified) < len(commit_shas)
    only_excluded = bool(unverified) and all(isinstance(u, dict) and (u.get("structural_skip") or u.get("blocked_attestor")) for u in unverified)
    do_scan = (
        partial_batch and effective_max > 0 and verified_quota < effective_max and len(verified) < hard_cap
        and (not unverified or isolate_unverified or only_excluded or skipped_in_audit)
    )
    return verified_quota, hard_cap, do_scan


def pack_stream_atomic_units(
    candidates: Sequence[dict[str, Any]], replayed: Sequence[dict[str, Any]], *, effective_max: int, hard_cap: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Pack whole atomic units from candidates into remaining batch quota without splitting units."""
    items = list(candidates)
    if effective_max <= 0 or not items or len(replayed) >= hard_cap:
        return [], items
    seen_issues: set[str] = set()
    used_quota = sum(bill_unit_issue_quota([replayed[i] for i in grp], seen_issues) for grp in group_atomic_issue_unit_indices(replayed))
    if used_quota >= effective_max:
        return [], items
    used_commits, kept = len(replayed), set()
    for unit in group_atomic_issue_unit_indices(items):
        if used_commits + len(kept) + len(unit) > hard_cap:
            break
        probe = set(seen_issues)
        cost = bill_unit_issue_quota([items[i] for i in unit], probe)
        if cost > 0 and used_quota + cost > effective_max and (used_commits > 0 or kept or not probe):
            break
        kept.update(unit)
        seen_issues = probe
        used_quota += cost
    return [items[i] for i in range(len(items)) if i in kept], [items[i] for i in range(len(items)) if i not in kept]
