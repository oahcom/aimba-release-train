"""Private stdlib-only helpers for release_train_turbo retry classification and cycle parsing."""
from __future__ import annotations

import codecs
import json
import os
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

VALID_RETRY_CLASSES = frozenset({
    "progress",
    "idle",
    "immediate",
    "blocked_transient",
    "blocked_permanent",
    "recovery_required",
    "fatal",
})


def log_turbo_event(event: str, **fields: Any) -> None:
    """Emit a single-line structured supervisor transition log to stdout (flushed for journald)."""
    parts = [f"event={event}"]
    for key, val in fields.items():
        parts.append(f"{key}={val}")
    print(f"[turbo] {' '.join(parts)}", file=sys.stdout, flush=True)


def _is_transient_ejection(item: Any) -> bool:
    return isinstance(item, Mapping) and bool(item.get("transient"))


def _classify_blocked_outcome(
    reason_l: str,
    ejected: Sequence[Any],
    partial_batch: bool,
) -> tuple[str, int, str]:
    if "owner" in reason_l or "reject" in reason_l or "approval" in reason_l:
        return "blocked_permanent", 300, "owner_rejected"
    if ejected:
        if any(not _is_transient_ejection(item) for item in ejected):
            return "blocked_permanent", 120, "ejected_prs"
        if partial_batch:
            return "progress", 0, "none"
        return "blocked_transient", 120, "transient_replay_blocked"
    if partial_batch:
        return "progress", 0, "none"
    return "blocked_permanent", 300, "owner_rejected"


def classify_retry_outcome_impl(
    *,
    status: str,
    promoted: bool,
    main_before: str = "",
    main_after: str = "",
    partial_batch: bool = False,
    ejected: Sequence[Any] = (),
    blocking_reason: str = "",
    error_type: str = "",
    wait_seconds: Optional[int] = None,
    has_tx_checkpoint: bool = False,
) -> tuple[str, int, str]:
    if has_tx_checkpoint:
        return "recovery_required", 0, "phase2_recovery"
    if promoted or (main_before and main_after and main_after != main_before):
        return "progress", 0, "none"
    if error_type == "RateLimitExceededError":
        return "blocked_transient", max(30, min(int(wait_seconds or 300), 3600)), "rate_limit"
    if error_type == "CIQueueTimeoutError":
        return "blocked_transient", 120, "ci_timeout"
    if error_type == "IntegrationAuditBlockedError":
        return "blocked_permanent", 300, "audit_blocked"
    norm_status = str(status or "").strip().lower()
    reason_l = str(blocking_reason or "").lower()
    if norm_status == "idle":
        return "idle", 120, "none"
    if "lock" in reason_l and ("held" in reason_l or "contention" in reason_l or "busy" in reason_l):
        return "blocked_transient", 60, "lock_contention"
    if norm_status in ("failed", "aborted", "interrupted"):
        return "fatal", 60, "infra_error"
    if norm_status == "blocked":
        return _classify_blocked_outcome(reason_l, ejected, partial_batch)
    return "idle", 120, "none"


def parse_cycle_summary_json(stdout: str) -> tuple[dict[str, Any], bool]:
    text = (stdout or "").strip()
    if not text:
        return {}, False
    brace_idx = text.rfind("\n{")
    candidate = text[brace_idx + 1 :] if brace_idx != -1 else text
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        return {}, False
    if not isinstance(parsed, dict):
        return {}, False
    has_status = isinstance(parsed.get("status"), str) and bool(parsed["status"].strip())
    has_retry_class = isinstance(parsed.get("retry_class"), str) and bool(parsed["retry_class"].strip())
    if has_status or has_retry_class:
        return parsed, True
    return {}, False


def resolve_parsed_retry_fields(
    exit_code: int,
    summary: Mapping[str, Any],
    *,
    has_tx: bool,
    valid_retry_classes: frozenset[str] | set[str],
    classify_fn: Callable[..., tuple[str, int, str]],
) -> tuple[str, int, str]:
    if "retry_class" in summary and not has_tx:
        raw_rc = str(summary["retry_class"])
        if raw_rc not in valid_retry_classes or (exit_code != 0 and raw_rc == "idle"):
            return "blocked_transient", 120, "invalid_cycle_output"
        return raw_rc, int(summary.get("retry_after_seconds", 120)), str(summary.get("blocker_kind", "none"))
    default_status = "failed" if exit_code == 1 else ("blocked" if exit_code == 2 else "idle")
    retry_class, retry_after, blocker_kind = classify_fn(
        status=str(summary.get("status") or default_status),
        promoted=bool(summary.get("promoted")),
        main_before=str(summary.get("main_before") or ""),
        main_after=str(summary.get("main_after") or ""),
        partial_batch=bool(summary.get("partial_batch")),
        ejected=summary.get("ejected_prs") or (),
        blocking_reason=str(summary.get("blocking_reason") or ""),
        error_type=str(summary.get("error_type") or ""),
        wait_seconds=summary.get("wait_seconds"),
        has_tx_checkpoint=has_tx,
    )
    if exit_code != 0 and retry_class == "idle":
        return "blocked_transient", 120, "unexpected_exit_code"
    return retry_class, retry_after, blocker_kind


def compute_transient_backoff(streak: int, base_seconds: float, max_seconds: float) -> float:
    return min(base_seconds * (2 ** (streak - 1)), max_seconds)


def signal_process_group(proc: Optional[subprocess.Popen[Any]], signum: int) -> None:
    """Best-effort propagate a signal to an active child process group (valid until reaped)."""
    if proc is not None and proc.pid > 0:
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _terminate_remaining_process_group(pgid: int, *, grace_seconds: float) -> None:
    """Ensure no descendant remains alive in pgid (SIGTERM -> bounded wait -> SIGKILL)."""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def run_cycle_streaming(
    full_cmd: Sequence[str],
    *,
    set_active_proc: Callable[[Optional[subprocess.Popen[Any]]], None],
    is_stop_requested: Callable[[], bool],
    stop_grace_seconds: float = 5.0,
    poll_interval_seconds: float = 0.1,
) -> tuple[int, str, str]:
    """Run a single cycle in its own session, inheriting stderr and tee-streaming stdout."""
    proc = subprocess.Popen(
        list(full_cmd),
        stdout=subprocess.PIPE,
        stderr=None,
        bufsize=0,
        start_new_session=True,
    )
    pgid = proc.pid
    set_active_proc(proc)
    stop_deadline: Optional[float] = None
    if is_stop_requested():
        stop_deadline = time.monotonic() + max(0.0, stop_grace_seconds)
        signal_process_group(proc, signal.SIGTERM)
    reaped = False
    stdout_chunks: list[str] = []
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    sel = selectors.DefaultSelector()
    try:
        if proc.stdout is not None:
            fd = proc.stdout.fileno()
            sel.register(fd, selectors.EVENT_READ)
            while True:
                if stop_deadline is None and is_stop_requested():
                    stop_deadline = time.monotonic() + max(0.0, stop_grace_seconds)
                    signal_process_group(proc, signal.SIGTERM)
                if stop_deadline is not None:
                    remaining = stop_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    wait_t = min(poll_interval_seconds, remaining)
                else:
                    wait_t = poll_interval_seconds
                if not sel.select(timeout=wait_t):
                    continue
                chunk = os.read(fd, 4096)
                if not chunk:
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        sys.stdout.write(tail)
                        sys.stdout.flush()
                        stdout_chunks.append(tail)
                    break
                text = decoder.decode(chunk)
                if text:
                    sys.stdout.write(text)
                    sys.stdout.flush()
                    stdout_chunks.append(text)
        while True:
            if stop_deadline is None and is_stop_requested():
                stop_deadline = time.monotonic() + max(0.0, stop_grace_seconds)
                signal_process_group(proc, signal.SIGTERM)
            if stop_deadline is not None:
                remaining = stop_deadline - time.monotonic()
                if remaining <= 0:
                    signal_process_group(proc, signal.SIGKILL)
                    returncode = proc.wait()
                    break
                wait_t = min(poll_interval_seconds, remaining)
            else:
                wait_t = poll_interval_seconds
            try:
                returncode = proc.wait(timeout=wait_t)
                break
            except subprocess.TimeoutExpired:
                continue
        reaped = True
        set_active_proc(None)
    finally:
        sel.close()
        if proc.stdout is not None:
            proc.stdout.close()
        if not reaped:
            signal_process_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=max(0.0, stop_grace_seconds))
            except subprocess.TimeoutExpired:
                signal_process_group(proc, signal.SIGKILL)
                proc.wait()
            reaped = True
        set_active_proc(None)
        remaining_grace = (
            max(0.0, stop_deadline - time.monotonic())
            if stop_deadline is not None
            else max(0.0, stop_grace_seconds)
        )
        _terminate_remaining_process_group(pgid, grace_seconds=remaining_grace)
    return returncode, "".join(stdout_chunks), ""


MAIN_SYNC_BLOCKING_ACTIONS = frozenset({
    "conflict_resolution_failed",
    "conflict_file_too_large",
    "unsupported_conflict_type",
    "fetch_failed",
    "push_failed",
    "error",
})


def run_pre_cycle_governance_hooks(
    *,
    repo: str,
    cst_date: str,
    eval_cmd: str | None = None,
    repo_dir: Path | str | None = None,
    main_sync_fn: Optional[Callable[..., Any]] = None,
    owner_gate_fn: Optional[Callable[..., Any]] = None,
    ensure_repo_fn: Optional[Callable[..., Path]] = None,
) -> dict[str, Any]:
    """Run Module B (main->release sync) then Module A (initial-PR Owner gate) with fault isolation."""
    active_release_branch = f"release/{cst_date}"
    resolved_eval_cmd = (eval_cmd or "").strip()
    sync_repo_dir: Optional[Path] = Path(repo_dir) if (repo_dir is not None and str(repo_dir).strip()) else None
    summary: dict[str, Any] = {
        "active_release_branch": active_release_branch,
        "main_sync": None,
        "owner_gate": None,
        "main_sync_blocked": False,
    }

    if sync_repo_dir is None and (ensure_repo_fn is not None or main_sync_fn is None or owner_gate_fn is None):
        try:
            if ensure_repo_fn is None:
                from scripts.ci._release_train_git_auth import ensure_managed_target_repo
                ensure_repo_fn = ensure_managed_target_repo
            sync_repo_dir = ensure_repo_fn(repo)
        except Exception as exc:
            summary["main_sync"] = {"action": "error", "error": str(exc)}
            summary["main_sync_blocked"] = True
            log_turbo_event("main_sync_error", branch=active_release_branch, error=type(exc).__name__)
            print(f"[turbo] WARNING: managed target repo setup failed: {exc}", file=sys.stderr)

    if not summary["main_sync_blocked"]:
        try:
            if main_sync_fn is None:
                from scripts.ci.release_train_main_sync import sync_main_to_active_release
                main_sync_fn = sync_main_to_active_release
            sync_res = main_sync_fn(
                repo=repo, repo_dir=sync_repo_dir,
                active_release_branch=active_release_branch, eval_cmd=resolved_eval_cmd,
            )
            action = getattr(sync_res, "action", str(sync_res))
            pr_num = getattr(sync_res, "pr_number", None)
            summary["main_sync"] = {"action": action, "pr_number": pr_num}
            summary["main_sync_blocked"] = action in MAIN_SYNC_BLOCKING_ACTIONS
            log_turbo_event("main_sync", branch=active_release_branch, action=action, pr_number=pr_num, blocked=summary["main_sync_blocked"])
        except Exception as exc:
            summary["main_sync"] = {"action": "error", "error": str(exc)}
            summary["main_sync_blocked"] = True
            log_turbo_event("main_sync_error", branch=active_release_branch, error=type(exc).__name__)
            print(f"[turbo] WARNING: main_sync hook failed: {exc}", file=sys.stderr)

    try:
        if owner_gate_fn is None:
            from scripts.ci.release_train_pr_owner_gate import scan_release_prs_for_owner_gate
            owner_gate_fn = scan_release_prs_for_owner_gate
        gate_kwargs: dict[str, Any] = {
            "repo": repo, "active_release_branch": active_release_branch, "eval_cmd": resolved_eval_cmd,
        }
        if sync_repo_dir is not None:
            gate_kwargs["repo_root"] = sync_repo_dir
        gate_actions = list(owner_gate_fn(**gate_kwargs))
        summary["owner_gate"] = [{"pr": getattr(a, "pr_number", None), "action": getattr(a, "action", str(a))} for a in gate_actions]
        log_turbo_event("owner_gate", branch=active_release_branch, scanned=len(gate_actions))
    except Exception as exc:
        summary["owner_gate"] = {"action": "error", "error": str(exc)}
        log_turbo_event("owner_gate_error", branch=active_release_branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: owner_gate hook failed: {exc}", file=sys.stderr)

    return summary
