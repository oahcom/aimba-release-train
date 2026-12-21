"""Batch admission floor policy for aimba-release-train (Issue #425)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
import os
import sys
import time
from typing import Any, Mapping, Sequence

MIN_COMMITS_ENV_VAR = "AIMBA_MIN_COMMITS_PER_BATCH"
TAIL_DRAIN_SECONDS_ENV_VAR = "AIMBA_BATCH_TAIL_DRAIN_SECONDS"
DEFAULT_TAIL_DRAIN_SECONDS = 300
DEFAULT_HOTFIX_LABEL = "priority:p0-hotfix"
READY_FOR_RELEASE_LABEL = "ready-for-release"
BATCH_FLOOR_BLOCKER_KIND = "batch_underfilled_waiting"
DEFAULT_WAIT_POLL_SECONDS = 60

REASON_BATCH_FULL_30 = "batch_full_30"
REASON_FLOOR_DISABLED = "floor_disabled"
REASON_EMPTY_BATCH = "empty_batch"
REASON_PRIORITY_HOTFIX = "priority_hotfix"
REASON_TAIL_DRAIN = "tail_drain"
REASON_EXHAUSTED_WITH_BLOCKERS = "exhausted_with_blockers"
REASON_UNDERFILLED_WAITING = "batch_underfilled_waiting"

_PENDING_CHECKS_PREFIX = "pr head checks not all green:"
_NON_READY_SKIP_PREFIXES = ("draft", "disallowed base branch:", "blocked by label:", "missing label ")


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
    """Resolve effective minimum batch size (defaults to max_commits when > 1)."""
    effective_max = _parse_non_negative_int(max_commits, "max_commits")
    if min_commits is not None:
        resolved = _parse_non_negative_int(min_commits, "min_commits")
    else:
        raw_env = env_value if env_value is not None else os.environ.get(MIN_COMMITS_ENV_VAR)
        resolved = (effective_max if effective_max > 1 else 0) if (raw_env is None or str(raw_env).strip() == "") else _parse_non_negative_int(raw_env, MIN_COMMITS_ENV_VAR)
    return effective_max if (effective_max > 0 and resolved > effective_max) else resolved


def resolve_tail_drain_seconds(tail_drain_seconds: int | None = None, *, env_value: str | None = None) -> int:
    """Resolve quiet window (seconds) for ``tail_drain`` bypass."""
    if tail_drain_seconds is not None:
        return _parse_non_negative_int(tail_drain_seconds, "tail_drain_seconds")
    raw_env = env_value if env_value is not None else os.environ.get(TAIL_DRAIN_SECONDS_ENV_VAR)
    return DEFAULT_TAIL_DRAIN_SECONDS if (raw_env is None or str(raw_env).strip() == "") else _parse_non_negative_int(raw_env, TAIL_DRAIN_SECONDS_ENV_VAR)


def _extract_field(item: Any, key: str, default: Any = None) -> Any:
    return item.get(key, default) if isinstance(item, Mapping) else getattr(item, key, default)


def _extract_labels(item: Any) -> set[str]:
    labels: set[str] = set()
    for entry in (_extract_field(item, "labels", ()) or ()):
        if isinstance(entry, str):
            labels.add(entry.strip().lower())
        elif isinstance(entry, Mapping) and isinstance(entry.get("name"), str):
            labels.add(entry["name"].strip().lower())
        elif isinstance(name := getattr(entry, "name", None), str):
            labels.add(name.strip().lower())
    return labels


def _is_non_effective_commit(item: Any) -> bool:
    return any(bool(_extract_field(item, f, False)) for f in ("tree_equivalent_skip", "zero_diff", "empty_commit", "skipped"))


def _item_identifier(item: Any) -> str:
    for key in ("number", "pr_number"):
        val = _extract_field(item, key, None)
        if val is not None and not isinstance(val, bool) and (s := str(val).strip()):
            return f"pr:{int(s)}" if s.isdigit() else f"pr:{s}"
    for key in ("sha", "commit_sha"):
        val = _extract_field(item, key, None)
        if val is not None and (s := str(val).strip()):
            return f"sha:{s.lower()}"
    if (val := _extract_field(item, "id", None)) is not None and (s := str(val).strip()):
        return f"id:{s}"
    return repr(item)


def count_net_effective_commits(
    integrated_prs: Sequence[Any] = (),
    surviving_prs: Sequence[Any] = (),
    *,
    net_replayed_count: int | None = None,
    deduplicate: bool = True,
) -> int:
    """Count net effective commits, excluding tree-equivalent skips and zero-diff entries."""
    if net_replayed_count is not None:
        return max(0, int(net_replayed_count))
    effective_items = [item for item in (*integrated_prs, *surviving_prs) if not _is_non_effective_commit(item)]
    return len({_item_identifier(item) for item in effective_items}) if deduplicate else len(effective_items)


def _parse_epoch_seconds(value: float | int | str | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    text = str(value).strip()
    if not text:
        return None
    dt = datetime.fromisoformat(text.replace("Z", "+00:00") if text.endswith("Z") else text)
    return (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt).timestamp()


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

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "batch_admission_reason": self.reason, "allow_promotion": self.allow_promotion,
            "net_effective_commits": self.net_effective_commits, "min_commits": self.effective_min_commits,
            "max_commits": self.effective_max_commits, "tail_drain_seconds": self.tail_drain_seconds,
        }
        if self.retry_after_seconds is not None:
            payload["retry_after_seconds"] = self.retry_after_seconds
        if self.blocker_kind is not None:
            payload["blocker_kind"] = self.blocker_kind
        if self.quiet_elapsed_seconds is not None:
            payload["quiet_elapsed_seconds"] = round(self.quiet_elapsed_seconds, 2)
        if self.blocker_summary:
            payload["batch_floor_diagnostics"] = self.blocker_summary
        return payload


def _has_priority_hotfix(items: Sequence[Any], *, hotfix_label: str = DEFAULT_HOTFIX_LABEL) -> bool:
    target = hotfix_label.strip().lower()
    return any(target in _extract_labels(item) for item in items)


def _build_blocker_summary(
    *, blocked_commits: Sequence[Any], isolated_commits: Sequence[Any], ejected_commits: Sequence[Any], sample_limit: int = 10,
) -> dict[str, Any]:
    return {
        "scan_exhausted": True, "blocked_count": len(blocked_commits),
        "isolated_count": len(isolated_commits), "ejected_count": len(ejected_commits),
        "blocked_sample": [_item_identifier(x) for x in blocked_commits[:sample_limit]],
        "isolated_sample": [_item_identifier(x) for x in isolated_commits[:sample_limit]],
        "ejected_sample": [_item_identifier(x) for x in ejected_commits[:sample_limit]],
    }


def _compute_quiet_elapsed(latest_commit_timestamp: float | int | str | None, now_epoch: float | None) -> float | None:
    latest_epoch = _parse_epoch_seconds(latest_commit_timestamp)
    if latest_epoch is None:
        return None
    return max(0.0, (time.time() if now_epoch is None else float(now_epoch)) - latest_epoch)


def _has_queued_ready_prs(remaining_eligible_prs: Sequence[Any], skipped_open_prs: Sequence[Any], pending_check_prs: Sequence[Any]) -> bool:
    return bool(remaining_eligible_prs or pending_check_prs) or any(READY_FOR_RELEASE_LABEL in _extract_labels(pr) for pr in skipped_open_prs)


def _check_tail_or_blocker_bypass(
    *, net_count: int, effective_min_commits: int, effective_max_commits: int,
    remaining_eligible_prs: Sequence[Any], skipped_open_prs: Sequence[Any], pending_check_prs: Sequence[Any],
    open_pr_count_on_today_branch: int | None, quiet_elapsed: float | None, tail_drain_seconds: int,
    cap_deferred: bool, has_unscanned_commits: bool,
    blocked_commits: Sequence[Any], isolated_commits: Sequence[Any], ejected_commits: Sequence[Any],
) -> BatchFloorDecision | None:
    has_queued_ready = _has_queued_ready_prs(remaining_eligible_prs, skipped_open_prs, pending_check_prs)
    if cap_deferred or has_unscanned_commits or has_queued_ready:
        return None
    if bool(blocked_commits or isolated_commits or ejected_commits):
        return BatchFloorDecision(
            allow_promotion=True, reason=REASON_EXHAUSTED_WITH_BLOCKERS, net_effective_commits=net_count,
            effective_min_commits=effective_min_commits, effective_max_commits=effective_max_commits,
            quiet_elapsed_seconds=quiet_elapsed, tail_drain_seconds=tail_drain_seconds,
            blocker_summary=_build_blocker_summary(blocked_commits=blocked_commits, isolated_commits=isolated_commits, ejected_commits=ejected_commits),
        )
    no_open_prs = open_pr_count_on_today_branch is None or open_pr_count_on_today_branch == 0
    if no_open_prs and quiet_elapsed is not None and quiet_elapsed >= tail_drain_seconds:
        return BatchFloorDecision(
            allow_promotion=True, reason=REASON_TAIL_DRAIN, net_effective_commits=net_count,
            effective_min_commits=effective_min_commits, effective_max_commits=effective_max_commits,
            quiet_elapsed_seconds=quiet_elapsed, tail_drain_seconds=tail_drain_seconds,
        )
    return None


def evaluate_batch_floor(
    *, effective_max_commits: int, effective_min_commits: int,
    integrated_prs: Sequence[Any] = (), surviving_prs: Sequence[Any] = (), candidate_prs: Sequence[Any] = (),
    remaining_eligible_prs: Sequence[Any] = (), skipped_open_prs: Sequence[Any] = (), pending_check_prs: Sequence[Any] = (),
    open_pr_count_on_today_branch: int | None = None, latest_commit_timestamp: float | int | str | None = None,
    now_epoch: float | None = None, tail_drain_seconds: int = DEFAULT_TAIL_DRAIN_SECONDS,
    cap_deferred: bool = False, has_unscanned_commits: bool = False,
    blocked_commits: Sequence[Any] = (), isolated_commits: Sequence[Any] = (), ejected_commits: Sequence[Any] = (),
    net_replayed_count: int | None = None, hotfix_label: str = DEFAULT_HOTFIX_LABEL,
    default_wait_poll_seconds: int = DEFAULT_WAIT_POLL_SECONDS,
) -> BatchFloorDecision:
    """Evaluate whether the candidate batch may proceed to promotion."""
    _ = candidate_prs
    net_count = count_net_effective_commits(integrated_prs, surviving_prs, net_replayed_count=net_replayed_count)
    base_kw = dict(net_effective_commits=net_count, effective_min_commits=effective_min_commits, effective_max_commits=effective_max_commits, tail_drain_seconds=tail_drain_seconds)
    if effective_min_commits <= 1:
        return BatchFloorDecision(allow_promotion=True, reason=REASON_FLOOR_DISABLED, **base_kw)
    if net_count == 0:
        return BatchFloorDecision(allow_promotion=True, reason=REASON_EMPTY_BATCH, **base_kw)
    if net_count >= effective_min_commits:
        full_reason = REASON_BATCH_FULL_30 if effective_min_commits == 30 else f"batch_full_{effective_min_commits}"
        return BatchFloorDecision(allow_promotion=True, reason=full_reason, **base_kw)
    if _has_priority_hotfix((*integrated_prs, *surviving_prs), hotfix_label=hotfix_label):
        return BatchFloorDecision(allow_promotion=True, reason=REASON_PRIORITY_HOTFIX, **base_kw)
    quiet_elapsed = _compute_quiet_elapsed(latest_commit_timestamp, now_epoch)
    bypass = _check_tail_or_blocker_bypass(
        net_count=net_count, effective_min_commits=effective_min_commits, effective_max_commits=effective_max_commits,
        remaining_eligible_prs=remaining_eligible_prs, skipped_open_prs=skipped_open_prs, pending_check_prs=pending_check_prs,
        open_pr_count_on_today_branch=open_pr_count_on_today_branch, quiet_elapsed=quiet_elapsed,
        tail_drain_seconds=tail_drain_seconds, cap_deferred=cap_deferred, has_unscanned_commits=has_unscanned_commits,
        blocked_commits=blocked_commits, isolated_commits=isolated_commits, ejected_commits=ejected_commits,
    )
    if bypass is not None:
        return bypass
    has_queued = _has_queued_ready_prs(remaining_eligible_prs, skipped_open_prs, pending_check_prs)
    retry_after = default_wait_poll_seconds
    if not has_queued and quiet_elapsed is not None and quiet_elapsed < tail_drain_seconds:
        retry_after = max(1, min(default_wait_poll_seconds, math.ceil(tail_drain_seconds - quiet_elapsed)))
    return BatchFloorDecision(
        allow_promotion=False, reason=REASON_UNDERFILLED_WAITING, retry_after_seconds=retry_after,
        blocker_kind=BATCH_FLOOR_BLOCKER_KIND, quiet_elapsed_seconds=quiet_elapsed, **base_kw,
    )


def _read_latest_branch_timestamp(gh: Any, tmpdir: str, today_branch: str, today_branch_exists: bool) -> int | None:
    if not today_branch_exists:
        return None
    try:
        raw = gh._run(["git", "log", "-1", "--format=%ct", f"origin/{today_branch}"], cwd=tmpdir).strip()
        if raw.isdigit():
            return int(raw)
        print(f"[release-train] event=batch_floor_git_log_non_digit branch={today_branch} raw={raw!r}", file=sys.stderr, flush=True)
    except Exception as exc:
        print(f"[release-train] event=batch_floor_git_log_failed branch={today_branch} error={exc!r}", file=sys.stderr, flush=True)
    return None


def _classify_skipped_prs(skipped: Sequence[Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    pending_ready: list[dict[str, Any]] = []
    skipped_blocked: list[dict[str, Any]] = []
    for n, r in skipped:
        reason_text = str(r).strip()
        reason_l = reason_text.lower()
        if reason_l.startswith(_NON_READY_SKIP_PREFIXES):
            continue
        if reason_l.startswith(_PENDING_CHECKS_PREFIX):
            pending_ready.append({"number": n, "reason": reason_text, "labels": [READY_FOR_RELEASE_LABEL]})
        else:
            skipped_blocked.append({"number": n, "reason": reason_text})
    return pending_ready, skipped_blocked


def evaluate_run_batch_floor(
    gh: Any, tmpdir: str, today_branch: str, today_branch_exists: bool,
    *, effective_max_commits: int, effective_min_commits: int, tail_drain_seconds: int,
    integrated_prs: Sequence[Any], surviving_prs: Sequence[Any], eligible: Sequence[Any],
    skipped: Sequence[Any], prefix_truncated: bool, batch_state: Mapping[str, Any], ejected: Sequence[Any],
) -> BatchFloorDecision:
    """Thin run_release_train wrapper keeping run_release_train CC unchanged."""
    latest_ts = _read_latest_branch_timestamp(gh, tmpdir, today_branch, today_branch_exists)
    included_or_ejected = {_item_identifier(p) for p in (*integrated_prs, *surviving_prs, *ejected)}
    rem_elig = [p for p in eligible if _item_identifier(p) not in included_or_ejected]
    pending_ready, skipped_blocked = _classify_skipped_prs(skipped)
    dec = evaluate_batch_floor(
        effective_max_commits=effective_max_commits, effective_min_commits=effective_min_commits,
        integrated_prs=integrated_prs, surviving_prs=surviving_prs,
        remaining_eligible_prs=rem_elig, skipped_open_prs=skipped_blocked, pending_check_prs=pending_ready,
        open_pr_count_on_today_branch=len(rem_elig) + len(pending_ready),
        latest_commit_timestamp=latest_ts, tail_drain_seconds=tail_drain_seconds,
        cap_deferred=bool(batch_state.get("cap_deferred_commits")),
        has_unscanned_commits=bool(prefix_truncated or batch_state.get("prefix_truncated")),
        blocked_commits=batch_state.get("deferred_issue_bundle_commits") or (),
        isolated_commits=batch_state.get("deferred_unverified_commits") or (),
        ejected_commits=ejected,
    )
    print(f"[release-train] event=batch_floor_decision reason={dec.reason} allow={dec.allow_promotion} net={dec.net_effective_commits} min={dec.effective_min_commits} max={dec.effective_max_commits}", file=sys.stderr, flush=True)
    return dec


def deferred_promotion_stub() -> Any:
    return type("_DeferredPromotion", (), {"promoted": False, "release_tag": None, "today_branch_converged": False, "issue_close_summary": {}})()


def batch_floor_result_fields(dec: BatchFloorDecision) -> dict[str, Any]:
    out: dict[str, Any] = {"min_commits": dec.effective_min_commits, "batch_admission_reason": dec.reason, "net_effective_commits": dec.net_effective_commits}
    if dec.blocker_summary:
        out["batch_floor_diagnostics"] = dec.blocker_summary
    return out


def classify_run_with_batch_floor(
    dec: BatchFloorDecision, rts: Any,
    *, promoted: bool, main_sha: str, last_good_sha: str, approval_decision: Any, ejected: Sequence[Any],
) -> tuple[str, bool, str, int | None]:
    if not dec.allow_promotion:
        return "waiting_for_batch_fill", True, dec.reason, dec.retry_after_seconds
    rs, blk, br = rts.classify_execute_outcome(promoted=promoted, main_sha=main_sha, last_good_sha=last_good_sha, approval_decision=approval_decision, ejected=ejected)
    return rs, blk, br, None
