#!/usr/bin/env python3
"""Separate Turbo-Mode supervisor for AIMBA Release Train.

Keeps `release_train.py` strictly single-cycle and transactional.
All 5 P0 + 9 P1 adversarial-review invariants enforced:
- Never holds `release-train.lock` during idle, digest wait, health check, or cooldown sleeps.
- Computes work identity `(cst_date, main_sha, today_branch, today_branch_sha, eligible_prs)`
  explicitly excluding `ejected_pr_ids`.
- Computes fresh CST (`Asia/Shanghai`) date on every cycle for clean midnight rollover.
- Unconditional Phase 2 TX checkpoint override (`<lock>.tx.json` bypasses idle/backoff).
- Immediate retry ONLY on `main_after != main_before` OR (`partial_batch` and remaining eligible work).
- Non-empty `ejected_prs` triggers a cheap eligibility rescan before deciding sleep vs retry.
- Blocker-specific polling/backoff (`rate_limit`, `ci_timeout`, `owner_rejected`, `audit_blocked`, `fatal`).
- Bounded wait for atomic `baseline_digest.md` (`head_sha == expected_main_sha`, age < 3600s).
- Lightweight Gemini Bridge + `so-mcp` health check (zero account enumeration or cooldown duplication).
- Graceful SIGTERM/SIGINT shutdown without killing an active in-flight release-train transaction.
"""
from __future__ import annotations

import argparse
import datetime as dt
import inspect
import json
import math
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence
from zoneinfo import ZoneInfo


def _rollover_retarget_succeeded(hook_res: Any) -> bool:
    rr = hook_res.get("rollover_retarget") if isinstance(hook_res, Mapping) else None
    if not isinstance(rr, Mapping):
        return False
    status = str(rr.get("status") or "").strip().lower()
    return status in {"retargeted", "no_open_prs", "disabled_by_env"} and int(rr.get("truncated_count") or 0) == 0

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_CI_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from scripts.ci.release_train_status import (
        DEFAULT_STATUS_FILE,
        _safe_error,
        tx_checkpoint_path_for_lock,
    )
except ImportError:
    from release_train_status import (  # type: ignore[no-redef]
        DEFAULT_STATUS_FILE,
        _safe_error,
        tx_checkpoint_path_for_lock,
    )
try:
    from scripts.ci import _release_train_turbo_helpers as _turbo_helpers
except ImportError:  # pragma: no cover
    import _release_train_turbo_helpers as _turbo_helpers  # type: ignore[no-redef]
try:
    from scripts.ci.release_train_github import GitHubCLI
    from scripts.ci.release_train_phase2 import resolve_target_release_branch
except ImportError:  # pragma: no cover
    from release_train_github import GitHubCLI  # type: ignore[no-redef]
    from release_train_phase2 import resolve_target_release_branch  # type: ignore[no-redef]
try:
    from scripts.ci.release_train_convergence_runner import build_default_turbo_convergence_hook
except ImportError:  # pragma: no cover
    from release_train_convergence_runner import build_default_turbo_convergence_hook  # type: ignore[no-redef]


try:
    from scripts.ci._release_train_turbo_lifecycle import (
        CST_TZ, DEFAULT_BASELINE_DIGEST_PATH, DEFAULT_LOCK_FILE, GH_QUERY_TIMEOUT_SECONDS_ENV,
        HTTP_TRIGGER_STOP_GRACE_ENV, OWNER_GATE_BG_INTERVAL_SECONDS_ENV, OWNER_GATE_BG_LOOP_ENABLED_ENV,
        OWNER_GATE_BG_MAX_RUNS_PER_CYCLE_ENV, VALID_RETRY_CLASSES, CycleOutcome, OwnerGateBgCycleSpec, WorkIdentity,
        WorkIdentityFetchError, _HEX_SHA_RE, build_interruptible_gh_cli, build_release_train_cmd,
        classify_retry_outcome, compute_work_identity, current_cst_date, fetch_work_identity,
        create_nonblocking_pipe, has_pending_tx_checkpoint, parse_cycle_outcome, resolve_owner_gate_bg_interval_seconds,
        resolve_owner_gate_bg_loop_enabled, resolve_owner_gate_bg_max_runs_per_cycle,
        run_interruptible_gh, run_owner_gate_bg_loop, run_turbo_cli, should_retry_immediately,
        start_embedded_http_trigger,
    )
except ImportError:  # pragma: no cover
    from _release_train_turbo_lifecycle import (  # type: ignore[no-redef]
        CST_TZ, DEFAULT_BASELINE_DIGEST_PATH, DEFAULT_LOCK_FILE, GH_QUERY_TIMEOUT_SECONDS_ENV,
        HTTP_TRIGGER_STOP_GRACE_ENV, OWNER_GATE_BG_INTERVAL_SECONDS_ENV, OWNER_GATE_BG_LOOP_ENABLED_ENV,
        OWNER_GATE_BG_MAX_RUNS_PER_CYCLE_ENV, VALID_RETRY_CLASSES, CycleOutcome, OwnerGateBgCycleSpec, WorkIdentity,
        WorkIdentityFetchError, _HEX_SHA_RE, build_interruptible_gh_cli, build_release_train_cmd,
        classify_retry_outcome, compute_work_identity, current_cst_date, fetch_work_identity,
        create_nonblocking_pipe, has_pending_tx_checkpoint, parse_cycle_outcome, resolve_owner_gate_bg_interval_seconds,
        resolve_owner_gate_bg_loop_enabled, resolve_owner_gate_bg_max_runs_per_cycle,
        run_interruptible_gh, run_owner_gate_bg_loop, run_turbo_cli, should_retry_immediately,
        start_embedded_http_trigger,
    )

IDLE_POLL_SECONDS_ENV = "AIMBA_TURBO_IDLE_POLL_SECONDS"
TRANSIENT_BASE_SECONDS_ENV = "AIMBA_TURBO_TRANSIENT_BASE_SECONDS"
TRANSIENT_MAX_SECONDS_ENV = "AIMBA_TURBO_TRANSIENT_MAX_SECONDS"
PERMANENT_POLL_SECONDS_ENV = "AIMBA_TURBO_PERMANENT_POLL_SECONDS"
DIGEST_WAIT_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS"
MAX_CONSECUTIVE_RECOVERY_FAILURES_ENV = "AIMBA_TURBO_MAX_CONSECUTIVE_RECOVERY_FAILURES"
GH_QUERY_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS"
GH_PR_LIST_LIMIT_ENV = "AIMBA_TURBO_GH_PR_LIST_LIMIT"
CYCLE_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_CYCLE_TIMEOUT_SECONDS_ENV
MAX_CAPTURED_STDOUT_BYTES_ENV = _turbo_helpers.TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV
BG_JOIN_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV
SIGKILL_REAP_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV
POLL_INTERVAL_SECONDS_ENV = _turbo_helpers.TURBO_POLL_INTERVAL_SECONDS_ENV
SUBPROCESS_GRACE_SECONDS_ENV = _turbo_helpers.TURBO_SUBPROCESS_GRACE_SECONDS_ENV
BASELINE_DIGEST_MAX_AGE_SECONDS_ENV = _turbo_helpers.TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV
DIGEST_POLL_INTERVAL_SECONDS_ENV = _turbo_helpers.TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV
HEALTH_PROBE_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_HEALTH_PROBE_TIMEOUT_SECONDS_ENV
GIT_CMD_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_GIT_CMD_TIMEOUT_SECONDS_ENV
GIT_CLONE_TIMEOUT_SECONDS_ENV = _turbo_helpers.TURBO_GIT_CLONE_TIMEOUT_SECONDS_ENV
BASELINE_DIGEST_MAX_AGE_SECONDS = _turbo_helpers.BASELINE_DIGEST_MAX_AGE_SECONDS
DigestCheckResult = _turbo_helpers.DigestCheckResult
HealthCheckResult = _turbo_helpers.HealthCheckResult
check_baseline_digest = _turbo_helpers.check_baseline_digest
wait_for_baseline_digest = _turbo_helpers.wait_for_baseline_digest
probe_endpoint_health = _turbo_helpers.probe_endpoint_health
check_eval_backends_health = _turbo_helpers.check_eval_backends_health
STALL_BREAKER_THRESHOLD_ENV = _turbo_helpers.STALL_BREAKER_THRESHOLD_ENV
compute_stall_fingerprint = _turbo_helpers.compute_stall_fingerprint
SameStateStallBreaker = _turbo_helpers.SameStateStallBreaker



class TurboSupervisor:
    """Event-driven continuous supervisor wrapping single-cycle `release_train.py`."""

    def __init__(
        self,
        *,
        repo: str,
        release_train_cmd: Sequence[str],
        lock_file: str = DEFAULT_LOCK_FILE,
        baseline_digest_path: Path = Path(DEFAULT_BASELINE_DIGEST_PATH),
        idle_poll_seconds: Optional[float] = None,
        transient_base_seconds: Optional[float] = None,
        transient_max_seconds: Optional[float] = None,
        permanent_poll_seconds: Optional[float] = None,
        digest_wait_timeout_seconds: Optional[int] = None,
        max_consecutive_recovery_failures: Optional[int] = None,
        gh_query_timeout_seconds: Optional[float] = None,
        gh_pr_list_limit: Optional[int] = None,
        cycle_timeout_seconds: Optional[float] = None,
        max_captured_stdout_bytes: Optional[int] = None,
        bg_join_timeout_seconds: Optional[float] = None,
        sigkill_reap_timeout_seconds: Optional[float] = None,
        bridge_urls: Sequence[str] = (),
        so_mcp_url: str = "",
        run_cycle_fn: Optional[Callable[[Sequence[str], str], tuple[int, str, str]]] = None,
        fetch_work_identity_fn: Optional[Callable[[str], WorkIdentity]] = None,
        health_check_fn: Optional[Callable[[], HealthCheckResult]] = None,
        digest_wait_fn: Optional[Callable[[str], DigestCheckResult]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        now_utc_fn: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
        pre_cycle_hooks_fn: Optional[Callable[[str], Any]] = None,
        owner_gate_bg_fn: Optional[Callable[[str], Any]] = None,
        convergence_hook_fn: Optional[Callable[[CycleOutcome, WorkIdentity], Any]] = None,
        owner_gate_bg_loop_enabled: Optional[bool] = None,
        owner_gate_bg_interval_seconds: Optional[float] = None,
        owner_gate_bg_max_runs_per_cycle: Optional[int] = None,
    ) -> None:
        self.repo = repo
        self.release_train_cmd = tuple(release_train_cmd)
        self.lock_file = lock_file
        self.baseline_digest_path = baseline_digest_path
        self.idle_poll_seconds = _turbo_helpers.parse_bounded_float_env(
            IDLE_POLL_SECONDS_ENV, 30.0, min_value=0.0, max_value=3600.0, explicit=idle_poll_seconds,
        )
        self.transient_base_seconds = _turbo_helpers.parse_bounded_float_env(
            TRANSIENT_BASE_SECONDS_ENV, 60.0, min_value=0.0, max_value=3600.0, explicit=transient_base_seconds,
        )
        self.transient_max_seconds = _turbo_helpers.parse_bounded_float_env(
            TRANSIENT_MAX_SECONDS_ENV, 600.0, min_value=0.0, max_value=86400.0, explicit=transient_max_seconds,
        )
        if self.transient_base_seconds > self.transient_max_seconds:
            raise ValueError(
                f"invalid backoff bounds: {TRANSIENT_BASE_SECONDS_ENV}={self.transient_base_seconds!r} "
                f"> {TRANSIENT_MAX_SECONDS_ENV}={self.transient_max_seconds!r}"
            )
        self.permanent_poll_seconds = _turbo_helpers.parse_bounded_float_env(
            PERMANENT_POLL_SECONDS_ENV, 60.0, min_value=0.0, max_value=3600.0, explicit=permanent_poll_seconds,
        )
        self.digest_wait_timeout_seconds = _turbo_helpers.parse_bounded_int_env(
            DIGEST_WAIT_TIMEOUT_SECONDS_ENV, 180, min_value=1, max_value=3600, explicit=digest_wait_timeout_seconds,
        )
        self.max_consecutive_recovery_failures = _turbo_helpers.parse_bounded_int_env(
            MAX_CONSECUTIVE_RECOVERY_FAILURES_ENV, 3, min_value=1, max_value=100,
            explicit=max_consecutive_recovery_failures,
        )
        self.gh_query_timeout_seconds = _turbo_helpers.parse_bounded_float_env(
            GH_QUERY_TIMEOUT_SECONDS_ENV, 20.0, min_value=0.0, max_value=300.0, explicit=gh_query_timeout_seconds,
        )
        self.gh_pr_list_limit = _turbo_helpers.parse_bounded_int_env(
            GH_PR_LIST_LIMIT_ENV, 200, min_value=1, max_value=1000, explicit=gh_pr_list_limit,
        )
        self.cycle_timeout_seconds = _turbo_helpers.resolve_cycle_timeout_seconds(cycle_timeout_seconds)
        self.max_captured_stdout_bytes = _turbo_helpers.resolve_max_captured_stdout_bytes(max_captured_stdout_bytes)
        self.bg_join_timeout_seconds = _turbo_helpers.resolve_bg_join_timeout_seconds(bg_join_timeout_seconds)
        self.owner_gate_bg_loop_enabled = resolve_owner_gate_bg_loop_enabled(owner_gate_bg_loop_enabled)
        self.owner_gate_bg_interval_seconds = resolve_owner_gate_bg_interval_seconds(owner_gate_bg_interval_seconds)
        self.owner_gate_bg_max_runs_per_cycle = resolve_owner_gate_bg_max_runs_per_cycle(owner_gate_bg_max_runs_per_cycle)
        self.sigkill_reap_timeout_seconds = _turbo_helpers.resolve_sigkill_reap_timeout_seconds(
            sigkill_reap_timeout_seconds
        )
        self.poll_interval_seconds = _turbo_helpers.resolve_poll_interval_seconds()
        self.subprocess_grace_seconds = _turbo_helpers.resolve_subprocess_grace_seconds()
        self.baseline_digest_max_age_seconds = _turbo_helpers.resolve_baseline_digest_max_age_seconds()
        self.digest_poll_interval_seconds = _turbo_helpers.resolve_digest_poll_interval_seconds()
        self.health_probe_timeout_seconds = _turbo_helpers.resolve_health_probe_timeout_seconds()
        self.git_cmd_timeout_seconds = _turbo_helpers.resolve_git_cmd_timeout_seconds()
        self.git_clone_timeout_seconds = _turbo_helpers.resolve_git_clone_timeout_seconds()
        self.bridge_urls = tuple(bridge_urls)
        self.so_mcp_url = so_mcp_url
        self._run_cycle_fn = run_cycle_fn or self._default_run_cycle
        self._fetch_work_identity_fn = fetch_work_identity_fn or self._default_fetch_work_identity
        self._health_check_fn = health_check_fn or (
            lambda: check_eval_backends_health(
                bridge_urls=self.bridge_urls,
                so_mcp_url=self.so_mcp_url,
                probe_fn=lambda url: probe_endpoint_health(url, timeout_seconds=self.health_probe_timeout_seconds),
            )
        )
        self._digest_wait_fn = digest_wait_fn or (
            lambda expected_sha: wait_for_baseline_digest(
                self.baseline_digest_path,
                expected_main_sha=expected_sha,
                timeout_seconds=self.digest_wait_timeout_seconds,
                poll_interval_seconds=self.digest_poll_interval_seconds,
                max_age_seconds=self.baseline_digest_max_age_seconds,
                sleep_fn=self._sleep_interruptible,
                stop_requested_fn=lambda: self._stop_requested,
            )
        )
        self._sleep_fn = sleep_fn
        self._now_utc_fn = now_utc_fn
        self._pre_cycle_hooks_fn = pre_cycle_hooks_fn
        self._owner_gate_bg_fn = owner_gate_bg_fn
        self._convergence_hook_fn = convergence_hook_fn
        self._stop_requested: bool = False
        self._stop_signum: int = int(signal.SIGTERM)
        self._stop_requested_at: Optional[float] = None
        self._active_release_branch = self._pre_cycle_rollover_branch = None
        self._rollover_retarget_done: Optional[tuple[str, str]] = None
        self._wakeup_rfd, self._wakeup_wfd = create_nonblocking_pipe()
        self._bg_wakeup_rfd, self._bg_wakeup_wfd = create_nonblocking_pipe()
        self._active_proc: Optional[subprocess.Popen[str]] = None
        self._owner_gate_thread: Optional[threading.Thread] = None
        self._bg_state_lock = threading.Lock()
        self._bg_thread_running: bool = False
        self._bg_cycle_gen: int = 0
        self._bg_finished_gen: int = 0
        self._bg_cycle_spec: Optional[OwnerGateBgCycleSpec] = None
        self._transient_streak = 0
        self._recovery_streak = 0
        self._stall_breaker = SameStateStallBreaker()
        self._last_blocked_identity: Optional[WorkIdentity] = None
        self._last_idle_identity: Optional[WorkIdentity] = None

    def close(self) -> None:
        """Close the non-blocking self-pipe file descriptors (idempotent)."""
        fds = (self._wakeup_rfd, self._wakeup_wfd, self._bg_wakeup_rfd, self._bg_wakeup_wfd)
        self._wakeup_rfd = None
        self._wakeup_wfd = None
        self._bg_wakeup_rfd = None
        self._bg_wakeup_wfd = None
        for fd in fds:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __del__(self) -> None:
        try:
            self.close()
        except (OSError, AttributeError):
            pass

    def request_stop(self, signum: int = signal.SIGTERM) -> None:
        # Pure signal-safe stop: scalar flags + non-blocking self-pipe write only.
        # Never poll/read /proc or signal child processes from inside a signal handler;
        # the main thread wakes via selectors on _wakeup_rfd and signals the active child.
        self._stop_signum = int(signum)
        if self._stop_requested_at is None:
            self._stop_requested_at = time.monotonic()
        self._stop_requested = True
        for wfd in (self._wakeup_wfd, self._bg_wakeup_wfd):
            if wfd is not None:
                try:
                    os.write(wfd, b"\x01")
                except (BlockingIOError, OSError):
                    pass

    @staticmethod
    def _drain_wakeup_pipe(rfd: int) -> None:
        _turbo_helpers.drain_wakeup_pipe(rfd)

    def _sleep_interruptible(self, seconds: float) -> None:
        if seconds <= 0 or self._stop_requested:
            return
        if self._sleep_fn is not time.sleep:
            self._sleep_fn(seconds)
            return
        deadline = time.monotonic() + seconds
        while not self._stop_requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            rfd = self._wakeup_rfd
            if rfd is None:
                time.sleep(min(0.1, remaining))
                continue
            sel: Optional[selectors.BaseSelector] = None
            try:
                sel = selectors.DefaultSelector()
                sel.register(rfd, selectors.EVENT_READ)
                ready = sel.select(timeout=remaining)
            except InterruptedError:
                continue
            except (OSError, ValueError):
                time.sleep(min(0.1, remaining))
                continue
            finally:
                if sel is not None:
                    try:
                        sel.close()
                    except OSError:
                        pass
            if ready:
                self._drain_wakeup_pipe(rfd)
            if self._stop_requested:
                return

    def _default_run_cycle(self, cmd: Sequence[str], cst_date: str) -> tuple[int, str, str]:
        def _set_proc(p: Optional[subprocess.Popen[str]]) -> None:
            self._active_proc = p

        child_env = {**os.environ, "AIMBA_ROLLOVER_RETARGET_DONE_BRANCH": self._pre_cycle_rollover_branch} if self._pre_cycle_rollover_branch else None
        return _turbo_helpers.run_cycle_streaming(list(cmd), set_active_proc=_set_proc, is_stop_requested=lambda: self._stop_requested, poll_interval_seconds=self.poll_interval_seconds, wakeup_rfd=self._wakeup_rfd, get_stop_signum=lambda: self._stop_signum, cycle_timeout_seconds=self.cycle_timeout_seconds, max_captured_stdout_bytes=self.max_captured_stdout_bytes, sigkill_reap_timeout_seconds=self.sigkill_reap_timeout_seconds, env=child_env)


    def _run_interruptible_gh(
        self,
        argv: Sequence[str],
        *,
        input_text: str = "",
        cwd: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout_seconds: Optional[float] = None,
        allow_during_cleanup: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        return run_interruptible_gh(
            argv,
            default_timeout_seconds=self.gh_query_timeout_seconds,
            poll_interval_seconds=self.poll_interval_seconds,
            subprocess_grace_seconds=self.subprocess_grace_seconds,
            sigkill_reap_timeout_seconds=self.sigkill_reap_timeout_seconds,
            stop_requested_fn=lambda: self._stop_requested,
            input_text=input_text,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            allow_during_cleanup=allow_during_cleanup,
        )

    def _build_interruptible_gh_cli(self, *, dry_run: bool = True) -> GitHubCLI:
        return build_interruptible_gh_cli(
            self.repo,
            gh_query_timeout_seconds=self.gh_query_timeout_seconds,
            run_gh_fn=lambda *a, **kw: self._run_interruptible_gh(*a, **kw),
            dry_run=dry_run,
        )

    def _default_fetch_work_identity(self, cst_date: str) -> WorkIdentity:
        identity = fetch_work_identity(
            self.repo,
            cst_date,
            gh_pr_list_limit=self.gh_pr_list_limit,
            run_gh_fn=lambda *a, **kw: self._run_interruptible_gh(*a, **kw),
            build_gh_cli_fn=self._build_interruptible_gh_cli,
        )
        self._active_release_branch = identity.today_branch
        return identity

    def _next_transient_delay(self) -> float:
        self._transient_streak += 1
        return _turbo_helpers.compute_transient_backoff(
            self._transient_streak, self.transient_base_seconds, self.transient_max_seconds,
        )

    def _prepare_cycle_identity(
        self, cst_date: str, has_tx: bool,
    ) -> tuple[Optional[WorkIdentity], Optional[tuple[str, float]]]:
        if has_tx:
            try:
                return self._fetch_work_identity_fn(cst_date), None
            except InterruptedError:
                return None, ("stop_requested", 0.0)
            except WorkIdentityFetchError as exc:
                _turbo_helpers.log_turbo_event(
                    "work_identity_error",
                    phase="prepare_tx",
                    cst_date=cst_date,
                    error=repr(_safe_error(str(exc))),
                )
                empty_id = compute_work_identity(
                    cst_date=cst_date, main_sha="", today_branch=f"release/{cst_date}",
                    today_branch_sha="", eligible_prs=(),
                )
                return empty_id, None
        health = self._health_check_fn()
        if not health.healthy:
            return None, (f"health_wait:{health.reason}", self._next_transient_delay())
        try:
            identity = self._fetch_work_identity_fn(cst_date)
        except InterruptedError:
            return None, ("stop_requested", 0.0)
        except WorkIdentityFetchError as exc:
            _turbo_helpers.log_turbo_event(
                "work_identity_error",
                phase="prepare",
                cst_date=cst_date,
                error=repr(_safe_error(str(exc))),
            )
            return None, ("work_identity_error", self._next_transient_delay())
        if self._last_blocked_identity is not None and identity == self._last_blocked_identity:
            return None, ("wait_blocked_unchanged", self.permanent_poll_seconds)
        if self._last_idle_identity is not None and identity == self._last_idle_identity:
            return None, ("wait_idle_unchanged", self.idle_poll_seconds)
        if self._last_blocked_identity is not None:
            self._stall_breaker.reset()
        self._last_blocked_identity = None
        self._last_idle_identity = None
        return identity, None

    def _check_same_state_stall(self, outcome: CycleOutcome, post_identity: WorkIdentity) -> Optional[tuple[str, float]]:
        if bool(outcome.summary.get("promoted")):
            self._stall_breaker.reset()
            return None
        if outcome.blocker_kind in _turbo_helpers.STALL_BREAKER_EXEMPT_BLOCKERS:
            return None
        fp = compute_stall_fingerprint(post_identity.main_sha, post_identity.today_branch_sha, outcome.blocker_kind, str(outcome.summary.get("blocking_reason") or ""))
        bounded_threshold = _turbo_helpers.resolve_stall_breaker_threshold(outcome.blocker_kind, poll_seconds=self.permanent_poll_seconds if outcome.blocker_kind == "batch_underfilled_waiting" else outcome.retry_after_seconds)
        if not self._stall_breaker.record(fp, threshold_override=bounded_threshold):
            return None
        if outcome.blocker_kind != "batch_underfilled_waiting":
            self._last_blocked_identity = post_identity
        _turbo_helpers.log_turbo_event(
            "same_state_stall_tripped", fingerprint=fp, streak=self._stall_breaker.streak,
            blocker_kind=outcome.blocker_kind, main_sha=post_identity.main_sha, branch_sha=post_identity.today_branch_sha,
        )
        print(f"[turbo] ALERT [STALL_CIRCUIT_OPEN] fingerprint={fp} streak={self._stall_breaker.streak} blocker_kind={outcome.blocker_kind} main_sha={post_identity.main_sha} branch_sha={post_identity.today_branch_sha}", file=sys.stderr)
        return "wait_blocked:same_state_stall", self.permanent_poll_seconds

    def _resolve_transient_delay(self, outcome: CycleOutcome) -> float:
        if outcome.blocker_kind == "rate_limit":
            return float(max(30, min(outcome.retry_after_seconds, 3600)))
        if outcome.blocker_kind == "batch_underfilled_waiting":
            return float(max(1, min(outcome.retry_after_seconds, 3600)))
        return self._next_transient_delay()

    def _decide_post_cycle(
        self, outcome: CycleOutcome, identity: WorkIdentity, post_tx: bool,
    ) -> tuple[str, float]:
        main_before = str(outcome.summary.get("main_before") or "")
        main_after = str(outcome.summary.get("main_after") or "")
        if main_before and main_after and main_after != main_before:
            self._transient_streak = 0
            self._stall_breaker.reset()
            self._digest_wait_fn(main_after)
            return "progress_immediate", 0.0
        try:
            post_identity = self._fetch_work_identity_fn(current_cst_date(self._now_utc_fn()))
        except InterruptedError:
            return "stop_requested", 0.0
        except WorkIdentityFetchError as exc:
            _turbo_helpers.log_turbo_event(
                "work_identity_error",
                phase="post_cycle",
                cst_date=identity.cst_date,
                error=repr(_safe_error(str(exc))),
            )
            self._last_blocked_identity = None
            self._last_idle_identity = None
            return "work_identity_error", self._next_transient_delay()
        if self._stop_requested:
            return "stop_requested", 0.0
        if should_retry_immediately(outcome, has_tx_checkpoint=post_tx, remaining_eligible_prs=post_identity.eligible_prs):
            self._transient_streak = 0
            self._stall_breaker.reset()
            return "partial_batch_immediate", 0.0
        if outcome.retry_class != "blocked_transient" and (outcome.summary.get("ejected_prs") or ()) and post_identity != identity and post_identity.eligible_prs:
            self._transient_streak = 0
            self._stall_breaker.reset()
            return "ejected_rescan_immediate", 0.0
        if outcome.retry_class == "blocked_transient":
            stalled = self._check_same_state_stall(outcome, post_identity)
            if stalled is not None:
                return stalled
            if (
                outcome.blocker_kind == "transient_replay_blocked"
                and self._convergence_hook_fn is not None
                and not self._stop_requested
            ):
                try:
                    hook_results = self._convergence_hook_fn(outcome, post_identity)
                    results = list(hook_results or ())
                    status_counts: dict[str, int] = {}
                    failed_reasons: list[str] = []
                    for result in results:
                        status = str(getattr(result, "status", "unknown") or "unknown")
                        status_counts[status] = status_counts.get(status, 0) + 1
                        if status == "failed":
                            failed_reasons.append(str(getattr(result, "reason", "") or "unknown")[:300])
                    _turbo_helpers.log_turbo_event(
                        "convergence_hook_result", cst_date=identity.cst_date,
                        result_count=len(results), status_counts=json.dumps(status_counts, sort_keys=True),
                        failed_reasons=json.dumps(failed_reasons[:10]),
                    )
                except Exception as exc:
                    _turbo_helpers.log_turbo_event(
                        "convergence_hook_error",
                        cst_date=identity.cst_date,
                        error=repr(_safe_error(str(exc))),
                    )
            delay = self._resolve_transient_delay(outcome)
            return f"backoff_transient:{outcome.blocker_kind}", delay
        self._transient_streak = 0
        self._stall_breaker.reset()
        if outcome.retry_class == "blocked_permanent":
            self._last_blocked_identity = post_identity
            return f"wait_blocked:{outcome.blocker_kind}", self.permanent_poll_seconds
        self._last_idle_identity = post_identity
        return "wait_idle", self.idle_poll_seconds

    def _handle_main_sync_blocked(
        self, cst_date: str, hook_res: Mapping[str, Any], resolved_hook_branch: Optional[str],
    ) -> tuple[str, float]:
        is_wait = hook_res.get("main_sync_wait_mode") == "waiting"
        if is_wait:
            self._maybe_start_owner_gate_bg(
                cst_date, active_branch=resolved_hook_branch, allow_auto_merge=False, loop_enabled=False,
            )
        act = "wait_main_sync_pending" if is_wait else "wait_blocked:main_sync_blocked"
        delay = self.idle_poll_seconds if is_wait else self.permanent_poll_seconds
        _turbo_helpers.log_turbo_event(
            "cycle_end", cst_date=cst_date, action=act,
            retry_class="blocked_transient" if is_wait else "blocked_permanent",
            blocker_kind="main_sync_pending" if is_wait else "main_sync_blocked",
            sleep_seconds=delay, exit_code="none",
        )
        return act, delay

    def is_rollover_retarget_done_for_date(self, cst_date: str) -> bool:
        return self._rollover_retarget_done is not None and self._rollover_retarget_done[0] == cst_date

    def run_once(self) -> tuple[str, float]:
        """Execute one supervisor decision step. Returns (action, sleep_seconds)."""
        cst_date = current_cst_date(self._now_utc_fn())
        has_tx = has_pending_tx_checkpoint(self.lock_file)
        resolved_hook_branch: Optional[str] = None
        pre_cycle_rollover_branch = self._rollover_retarget_done[1] if self.is_rollover_retarget_done_for_date(cst_date) else None
        if not has_tx and self._pre_cycle_hooks_fn is not None:
            try:
                hook_res = self._pre_cycle_hooks_fn(cst_date)
            except InterruptedError:
                if not self._stop_requested:
                    raise
                _turbo_helpers.log_turbo_event(
                    "cycle_end", cst_date=cst_date, action="stop_requested",
                    retry_class="none", blocker_kind="cancelled", sleep_seconds=0.0,
                    exit_code="none", invocation_id=_turbo_helpers.current_invocation_id(),
                    scripts_sha=_turbo_helpers.resolve_scripts_sha(),
                )
                return "stop_requested", 0.0
            if isinstance(hook_res, Mapping) and hook_res.get("active_release_branch"):
                resolved_hook_branch = str(hook_res["active_release_branch"]).strip() or None
            if _rollover_retarget_succeeded(hook_res):
                pre_cycle_rollover_branch = resolved_hook_branch or f"release/{cst_date}"
                self._rollover_retarget_done = (cst_date, pre_cycle_rollover_branch)
            if self._stop_requested:
                _turbo_helpers.log_turbo_event("cycle_end", cst_date=cst_date, action="stop_requested", retry_class="none", blocker_kind="none", sleep_seconds=0.0, exit_code="none")
                return "stop_requested", 0.0
            if isinstance(hook_res, Mapping) and hook_res.get("main_sync_blocked"):
                return self._handle_main_sync_blocked(cst_date, hook_res, resolved_hook_branch)
        if not has_tx:
            self._maybe_start_owner_gate_bg(cst_date, active_branch=resolved_hook_branch)
        identity, pre_result = self._prepare_cycle_identity(cst_date, has_tx)
        if pre_result is not None or identity is None:
            self._finish_owner_gate_bg_cycle()
            action, sleep_seconds = pre_result or ("work_identity_error", self._next_transient_delay())
            _turbo_helpers.log_turbo_event(
                "cycle_end", cst_date=cst_date, action=action, retry_class="none",
                blocker_kind="none", sleep_seconds=sleep_seconds, exit_code="none",
            )
            return action, sleep_seconds
        if self._stop_requested:
            self._finish_owner_gate_bg_cycle()
            _turbo_helpers.log_turbo_event(
                "cycle_end", cst_date=cst_date, action="stop_requested", retry_class="none",
                blocker_kind="cancelled", sleep_seconds=0.0, exit_code="none",
                invocation_id=_turbo_helpers.current_invocation_id(),
                scripts_sha=_turbo_helpers.resolve_scripts_sha(),
            )
            return "stop_requested", 0.0
        _turbo_helpers.log_turbo_event(
            "cycle_start", cst_date=cst_date, has_tx=has_tx,
            eligible_prs=len(identity.eligible_prs),
            invocation_id=_turbo_helpers.current_invocation_id(),
            scripts_sha=_turbo_helpers.resolve_scripts_sha(),
        )
        try:
            self._pre_cycle_rollover_branch = pre_cycle_rollover_branch
            exit_code, stdout, _stderr = self._run_cycle_fn(self.release_train_cmd, cst_date)
        finally:
            self._pre_cycle_rollover_branch = None
            self._finish_owner_gate_bg_cycle()
            _turbo_helpers._clear_release_protection_cache()
        post_tx = has_pending_tx_checkpoint(self.lock_file)
        if self._stop_requested:
            _turbo_helpers.log_turbo_event(
                "cycle_end", cst_date=cst_date, action="stop_requested",
                retry_class="recovery_required" if post_tx else "none",
                blocker_kind="cancelled", sleep_seconds=0.0, exit_code=exit_code,
                invocation_id=_turbo_helpers.current_invocation_id(),
                scripts_sha=_turbo_helpers.resolve_scripts_sha(),
            )
            return "stop_requested", 0.0
        outcome = parse_cycle_outcome(exit_code, stdout, lock_file=self.lock_file)
        if outcome.retry_class == "fatal":
            action, sleep_seconds = "fatal_exit", 0.0
        elif post_tx or outcome.retry_class == "recovery_required":
            self._recovery_streak += 1
            if self._recovery_streak > self.max_consecutive_recovery_failures:
                action, sleep_seconds = "fatal_exit", 0.0
            else:
                action, sleep_seconds = "recovery_immediate", 0.0
        else:
            self._recovery_streak = 0
            action, sleep_seconds = self._decide_post_cycle(outcome, identity, post_tx)
        logged_retry_class = (
            "recovery_required"
            if (post_tx and action == "recovery_immediate")
            else outcome.retry_class
        )
        _turbo_helpers.log_turbo_event(
            "cycle_end", cst_date=cst_date, action=action, retry_class=logged_retry_class,
            blocker_kind=outcome.blocker_kind, sleep_seconds=sleep_seconds, exit_code=outcome.exit_code,
            invocation_id=_turbo_helpers.current_invocation_id(),
            scripts_sha=_turbo_helpers.resolve_scripts_sha(),
        )
        return action, sleep_seconds

    def _wake_owner_gate_bg(self) -> None:
        wfd = self._bg_wakeup_wfd
        if wfd is not None:
            try:
                os.write(wfd, b"\x01")
            except (BlockingIOError, OSError):
                pass

    def _finish_owner_gate_bg_cycle(self) -> None:
        self._bg_finished_gen = self._bg_cycle_gen
        self._wake_owner_gate_bg()

    def _try_exit_owner_gate_bg(self, last_seen_gen: int) -> bool:
        with self._bg_state_lock:
            spec = self._bg_cycle_spec
            if not self._stop_requested and spec is not None and spec.cycle_gen > last_seen_gen and self._bg_finished_gen < spec.cycle_gen:
                return False
            self._bg_thread_running = False
            return True

    def _mark_owner_gate_bg_stopped(self) -> None:
        with self._bg_state_lock:
            if threading.current_thread() is self._owner_gate_thread:
                self._bg_thread_running = False

    def _maybe_start_owner_gate_bg(
        self, cst_date: str, *, active_branch: Optional[str] = None,
        allow_auto_merge: Optional[bool] = None, loop_enabled: Optional[bool] = None,
    ) -> None:
        if self._owner_gate_bg_fn is None or self._stop_requested:
            return
        eff_loop = self.owner_gate_bg_loop_enabled if loop_enabled is None else bool(loop_enabled)
        with self._bg_state_lock:
            self._bg_cycle_gen += 1
            self._bg_cycle_spec = OwnerGateBgCycleSpec(
                cycle_gen=self._bg_cycle_gen, cst_date=cst_date, active_branch=active_branch,
                allow_auto_merge=allow_auto_merge, loop_enabled=eff_loop,
            )
            if self._bg_thread_running and self._owner_gate_thread is not None and self._owner_gate_thread.is_alive():
                self._wake_owner_gate_bg()
                return
            self._bg_thread_running = True
            self._owner_gate_thread = threading.Thread(
                target=run_owner_gate_bg_loop, args=(self._owner_gate_bg_fn,),
                kwargs={
                    "lock_file": self.lock_file, "wakeup_rfd": self._bg_wakeup_rfd,
                    "get_cycle_spec_fn": lambda: self._bg_cycle_spec,
                    "is_cycle_finished_fn": lambda gen: self._bg_finished_gen >= gen,
                    "claim_exit_fn": self._try_exit_owner_gate_bg, "mark_stopped_fn": self._mark_owner_gate_bg_stopped,
                    "stop_requested_fn": lambda: self._stop_requested,
                    "interval_seconds": self.owner_gate_bg_interval_seconds, "max_runs_per_cycle": self.owner_gate_bg_max_runs_per_cycle,
                },
                name="owner-gate-bg", daemon=True,
            )
            self._owner_gate_thread.start()

    def run_forever(self, *, max_cycles: Optional[int] = None, close_on_exit: bool = True) -> int:
        cycles = 0
        exit_code = 0
        exit_action = "stop_requested"
        bg_join_timed_out = False
        unreaped_child_failed = False
        _turbo_helpers.log_turbo_event(
            "supervisor_start",
            repo=self.repo,
            invocation_id=_turbo_helpers.current_invocation_id(),
            scripts_sha=_turbo_helpers.resolve_scripts_sha(),
        )
        try:
            while not self._stop_requested:
                action, sleep_seconds = self.run_once()
                cycles += 1
                if action == "fatal_exit":
                    exit_action = action
                    exit_code = 1
                    break
                if max_cycles is not None and cycles >= max_cycles:
                    exit_action = action
                    exit_code = 0
                    break
                if sleep_seconds > 0 and not self._stop_requested:
                    self._sleep_interruptible(sleep_seconds)
        except _turbo_helpers.UnreapedChildProcessError as exc:
            unreaped_child_failed = True
            exit_action = "fatal_exit"
            exit_code = 1
            _turbo_helpers.log_turbo_event(
                "unreaped_child_process_fatal",
                pid=exc.pid,
                timeout_seconds=exc.timeout_seconds,
                cycles=cycles,
            )
            _turbo_helpers.emit_aimba_health_v1(
                "fatal",
                invocation_id=_turbo_helpers.current_invocation_id(),
                scripts_sha=_turbo_helpers.resolve_scripts_sha(),
            )
        finally:
            self._stop_requested = True
            self._finish_owner_gate_bg_cycle()
            if self._owner_gate_thread is not None and self._owner_gate_thread.is_alive():
                self._owner_gate_thread.join(timeout=self.bg_join_timeout_seconds)
                if self._owner_gate_thread.is_alive():
                    bg_join_timed_out = True
                    _turbo_helpers.log_turbo_event(
                        "owner_gate_bg_join_timeout",
                        timeout_seconds=self.bg_join_timeout_seconds,
                        cycles=cycles,
                    )
                    _turbo_helpers.emit_aimba_health_v1(
                        "fatal",
                        invocation_id=_turbo_helpers.current_invocation_id(),
                        scripts_sha=_turbo_helpers.resolve_scripts_sha(),
                    )
            if close_on_exit:
                self.close()
        if bg_join_timed_out or unreaped_child_failed:
            exit_action = "fatal_exit"
            exit_code = 1
        _turbo_helpers.log_turbo_event("supervisor_exit", action=exit_action, cycles=cycles, exit_code=exit_code)
        return exit_code


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_turbo_cli(
        argv,
        supervisor_cls=TurboSupervisor,
        convergence_hook_builder=build_default_turbo_convergence_hook,
        script_dir=Path(__file__).resolve().parent,
    )


if __name__ == "__main__":
    raise SystemExit(main())
