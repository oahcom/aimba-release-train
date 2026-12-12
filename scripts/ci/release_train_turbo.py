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
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence
from zoneinfo import ZoneInfo

try:
    from scripts.ci.release_train_status import (
        DEFAULT_STATUS_FILE,
        tx_checkpoint_path_for_lock,
    )
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from release_train_status import (  # type: ignore[no-redef]
        DEFAULT_STATUS_FILE,
        tx_checkpoint_path_for_lock,
    )

sys.modules.setdefault("release_train_turbo", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_turbo", sys.modules[__name__])


def classify_retry_outcome(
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
    """Classify a single release-train cycle into (retry_class, retry_after_seconds, blocker_kind)."""
    if has_tx_checkpoint:
        return "recovery_required", 0, "phase2_recovery"
    if promoted or (main_before and main_after and main_after != main_before):
        return "progress", 0, "none"
    if error_type == "RateLimitExceededError":
        retry_after = max(30, min(int(wait_seconds or 300), 3600))
        return "blocked_transient", retry_after, "rate_limit"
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
        if "owner" in reason_l or "reject" in reason_l or "approval" in reason_l:
            return "blocked_permanent", 300, "owner_rejected"
        if ejected:
            return "blocked_permanent", 120, "ejected_prs"
        if partial_batch:
            return "progress", 0, "none"
        return "blocked_permanent", 300, "owner_rejected"
    return "idle", 120, "none"

CST_TZ = ZoneInfo("Asia/Shanghai")
DEFAULT_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"
DEFAULT_BASELINE_DIGEST_PATH = "/var/lib/aimba-release-train/baseline_digest.md"
BASELINE_DIGEST_MAX_AGE_SECONDS = 3600
_HEAD_SHA_RE = re.compile(r"(?im)\bhead_sha\s*[:=]\s*`?([0-9a-f]{40})`?")


@dataclass(frozen=True)
class WorkIdentity:
    cst_date: str
    main_sha: str
    today_branch: str
    today_branch_sha: str
    eligible_prs: tuple[int, ...]


@dataclass(frozen=True)
class CycleOutcome:
    exit_code: int
    summary: Mapping[str, Any]
    retry_class: str
    retry_after_seconds: int
    blocker_kind: str


@dataclass(frozen=True)
class DigestCheckResult:
    ready: bool
    reason: str
    head_sha: str = ""
    age_seconds: Optional[float] = None


@dataclass(frozen=True)
class HealthCheckResult:
    healthy: bool
    reason: str


def current_cst_date(now_utc: Optional[dt.datetime] = None) -> str:
    now = now_utc if now_utc is not None else dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    return now.astimezone(CST_TZ).strftime("%Y-%m-%d")


def compute_work_identity(
    *,
    cst_date: str,
    main_sha: str,
    today_branch: str,
    today_branch_sha: str,
    eligible_prs: Sequence[int],
) -> WorkIdentity:
    """Compute canonical work identity (explicitly excludes ejected_pr_ids)."""
    return WorkIdentity(
        cst_date=str(cst_date).strip(),
        main_sha=str(main_sha or "").strip(),
        today_branch=str(today_branch or "").strip(),
        today_branch_sha=str(today_branch_sha or "").strip(),
        eligible_prs=tuple(sorted({int(p) for p in eligible_prs})),
    )


def has_pending_tx_checkpoint(lock_file: str) -> bool:
    """Return True iff the Phase 2 transaction checkpoint exists."""
    return tx_checkpoint_path_for_lock(lock_file).is_file()


def check_baseline_digest(
    digest_path: Path,
    *,
    expected_main_sha: str,
    max_age_seconds: int = BASELINE_DIGEST_MAX_AGE_SECONDS,
    now_epoch: Optional[float] = None,
) -> DigestCheckResult:
    """Verify atomic baseline_digest.md matches expected_main_sha and is fresh (<3600s)."""
    if not digest_path.is_file():
        return DigestCheckResult(ready=False, reason="digest_missing")
    try:
        st = digest_path.stat()
        now = time.time() if now_epoch is None else now_epoch
        age = max(0.0, now - st.st_mtime)
        if age >= max_age_seconds:
            return DigestCheckResult(ready=False, reason="digest_stale", age_seconds=age)
        text = digest_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return DigestCheckResult(ready=False, reason=f"digest_io_error:{exc}")
    m = _HEAD_SHA_RE.search(text)
    if not m:
        return DigestCheckResult(ready=False, reason="digest_head_sha_missing", age_seconds=age)
    found_sha = m.group(1).lower()
    if found_sha != expected_main_sha.strip().lower():
        return DigestCheckResult(
            ready=False, reason="digest_head_sha_mismatch", head_sha=found_sha, age_seconds=age
        )
    return DigestCheckResult(ready=True, reason="ok", head_sha=found_sha, age_seconds=age)


def wait_for_baseline_digest(
    digest_path: Path,
    *,
    expected_main_sha: str,
    timeout_seconds: int = 180,
    poll_interval_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    now_epoch_fn: Callable[[], float] = time.time,
    stop_requested_fn: Callable[[], bool] = lambda: False,
) -> DigestCheckResult:
    """Bounded wait for baseline_digest.md synchronization without holding release-train.lock."""
    deadline = clock_fn() + max(0, timeout_seconds)
    last = check_baseline_digest(digest_path, expected_main_sha=expected_main_sha, now_epoch=now_epoch_fn())
    while not last.ready and not stop_requested_fn():
        remaining = deadline - clock_fn()
        if remaining <= 0:
            break
        sleep_fn(min(poll_interval_seconds, remaining))
        last = check_baseline_digest(digest_path, expected_main_sha=expected_main_sha, now_epoch=now_epoch_fn())
    return last


def probe_endpoint_health(url: str, *, timeout_seconds: float = 3.0) -> bool:
    """Lightweight HTTP reachability probe (no account enumeration or cooldown duplication)."""
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            return 200 <= int(getattr(resp, "status", 200)) < 500
    except urllib.error.HTTPError as exc:
        return 200 <= int(exc.code) < 500
    except Exception:
        return False


def check_eval_backends_health(
    *,
    bridge_urls: Sequence[str] = (),
    so_mcp_url: str = "",
    probe_fn: Callable[[str], bool] = probe_endpoint_health,
) -> HealthCheckResult:
    """Lightweight liveness check: at least one Gemini bridge OR so-mcp endpoint is reachable."""
    urls = [u.strip() for u in bridge_urls if u and u.strip()]
    mcp = (so_mcp_url or "").strip()
    if not urls and not mcp:
        return HealthCheckResult(healthy=True, reason="no_health_endpoints_configured")
    bridge_ok = any(probe_fn(u) for u in urls) if urls else False
    mcp_ok = probe_fn(mcp) if mcp else False
    if bridge_ok or mcp_ok:
        return HealthCheckResult(healthy=True, reason="ok")
    return HealthCheckResult(healthy=False, reason="eval_backends_unreachable")


VALID_RETRY_CLASSES = frozenset({
    "idle",
    "immediate",
    "blocked_transient",
    "blocked_permanent",
    "recovery_required",
    "fatal",
})

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


class WorkIdentityFetchError(RuntimeError):
    """Raised when live GitHub work-identity polling fails (fail-closed)."""


def parse_cycle_outcome(exit_code: int, stdout: str, *, lock_file: str) -> CycleOutcome:
    """Parse JSON summary emitted by single-cycle release_train.py."""
    summary: dict[str, Any] = {}
    text = (stdout or "").strip()
    parse_ok = False
    if text:
        brace_idx = text.rfind("\n{")
        candidate = text[brace_idx + 1 :] if brace_idx != -1 else text
        try:
            parsed = json.loads(candidate)
            has_status = isinstance(parsed, dict) and isinstance(parsed.get("status"), str) and bool(parsed["status"].strip())
            has_retry_class = isinstance(parsed, dict) and isinstance(parsed.get("retry_class"), str) and bool(parsed["retry_class"].strip())
            if has_status or has_retry_class:
                summary = parsed
                parse_ok = True
        except json.JSONDecodeError:
            summary = {}

    has_tx = has_pending_tx_checkpoint(lock_file)
    if not parse_ok:
        if has_tx:
            return CycleOutcome(
                exit_code=exit_code,
                summary={},
                retry_class="recovery_required",
                retry_after_seconds=0,
                blocker_kind="tx_checkpoint",
            )
        return CycleOutcome(
            exit_code=exit_code,
            summary={},
            retry_class="blocked_transient",
            retry_after_seconds=120,
            blocker_kind="invalid_cycle_output",
        )

    if "retry_class" in summary and not has_tx:
        raw_rc = str(summary["retry_class"])
        if raw_rc not in VALID_RETRY_CLASSES or (exit_code != 0 and raw_rc == "idle"):
            retry_class = "blocked_transient"
            retry_after = 120
            blocker_kind = "invalid_cycle_output"
        else:
            retry_class = raw_rc
            retry_after = int(summary.get("retry_after_seconds", 120))
            blocker_kind = str(summary.get("blocker_kind", "none"))
    else:
        status = str(summary.get("status") or ("failed" if exit_code == 1 else "blocked" if exit_code == 2 else "idle"))
        retry_class, retry_after, blocker_kind = classify_retry_outcome(
            status=status,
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
            retry_class = "blocked_transient"
            retry_after = 120
            blocker_kind = "unexpected_exit_code"
    return CycleOutcome(
        exit_code=exit_code,
        summary=summary,
        retry_class=retry_class,
        retry_after_seconds=max(0, retry_after),
        blocker_kind=blocker_kind,
    )


def should_retry_immediately(
    outcome: CycleOutcome,
    *,
    has_tx_checkpoint: bool,
    remaining_eligible_prs: Sequence[int] = (),
) -> bool:
    """Immediate retry ONLY on tx checkpoint, main advancement, or partial_batch with remaining eligible work."""
    if has_tx_checkpoint or outcome.retry_class == "recovery_required":
        return True
    s = outcome.summary
    main_before = str(s.get("main_before") or "")
    main_after = str(s.get("main_after") or "")
    if main_before and main_after and main_after != main_before:
        return True
    if bool(s.get("partial_batch")) and len(remaining_eligible_prs) > 0:
        return True
    return False


class TurboSupervisor:
    """Event-driven continuous supervisor wrapping single-cycle `release_train.py`."""

    def __init__(
        self,
        *,
        repo: str,
        release_train_cmd: Sequence[str],
        lock_file: str = DEFAULT_LOCK_FILE,
        baseline_digest_path: Path = Path(DEFAULT_BASELINE_DIGEST_PATH),
        idle_poll_seconds: float = 30.0,
        transient_base_seconds: float = 60.0,
        transient_max_seconds: float = 600.0,
        permanent_poll_seconds: float = 60.0,
        digest_wait_timeout_seconds: int = 180,
        max_consecutive_recovery_failures: int = 3,
        bridge_urls: Sequence[str] = (),
        so_mcp_url: str = "",
        run_cycle_fn: Optional[Callable[[Sequence[str], str], tuple[int, str, str]]] = None,
        fetch_work_identity_fn: Optional[Callable[[str], WorkIdentity]] = None,
        health_check_fn: Optional[Callable[[], HealthCheckResult]] = None,
        digest_wait_fn: Optional[Callable[[str], DigestCheckResult]] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        now_utc_fn: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc),
    ) -> None:
        self.repo = repo
        self.release_train_cmd = tuple(release_train_cmd)
        self.lock_file = lock_file
        self.baseline_digest_path = baseline_digest_path
        self.idle_poll_seconds = idle_poll_seconds
        self.transient_base_seconds = transient_base_seconds
        self.transient_max_seconds = transient_max_seconds
        self.permanent_poll_seconds = permanent_poll_seconds
        self.digest_wait_timeout_seconds = digest_wait_timeout_seconds
        self.max_consecutive_recovery_failures = max_consecutive_recovery_failures
        self.bridge_urls = tuple(bridge_urls)
        self.so_mcp_url = so_mcp_url
        self._run_cycle_fn = run_cycle_fn or self._default_run_cycle
        self._fetch_work_identity_fn = fetch_work_identity_fn or self._default_fetch_work_identity
        self._health_check_fn = health_check_fn or (
            lambda: check_eval_backends_health(bridge_urls=self.bridge_urls, so_mcp_url=self.so_mcp_url)
        )
        self._digest_wait_fn = digest_wait_fn or (
            lambda expected_sha: wait_for_baseline_digest(
                self.baseline_digest_path,
                expected_main_sha=expected_sha,
                timeout_seconds=self.digest_wait_timeout_seconds,
                sleep_fn=self._sleep_interruptible,
                stop_requested_fn=lambda: self._stop_requested,
            )
        )
        self._sleep_fn = sleep_fn
        self._now_utc_fn = now_utc_fn
        self._stop_requested = False
        self._transient_streak = 0
        self._recovery_streak = 0
        self._last_blocked_identity: Optional[WorkIdentity] = None
        self._last_idle_identity: Optional[WorkIdentity] = None

    def request_stop(self) -> None:
        self._stop_requested = True

    def _sleep_interruptible(self, seconds: float) -> None:
        if seconds <= 0 or self._stop_requested:
            return
        self._sleep_fn(seconds)

    def _default_run_cycle(self, cmd: Sequence[str], cst_date: str) -> tuple[int, str, str]:
        full_cmd = [*cmd, "--release-date", cst_date]
        proc = subprocess.run(full_cmd, capture_output=True, text=True, check=False)
        return proc.returncode, proc.stdout, proc.stderr

    def _default_fetch_work_identity(self, cst_date: str) -> WorkIdentity:
        branch = f"release/{cst_date}"
        main_sha = ""
        branch_sha = ""
        eligible: list[int] = []
        try:
            p = subprocess.run(
                ["gh", "api", f"repos/{self.repo}/git/ref/heads/main", "--jq", ".object.sha"],
                capture_output=True, text=True, timeout=20, check=False,
            )
        except Exception as exc:
            raise WorkIdentityFetchError(f"failed to query main ref: {exc}") from exc
        if p.returncode != 0:
            raise WorkIdentityFetchError(f"gh api main ref failed (rc={p.returncode}): {p.stderr.strip()}")
        main_sha = p.stdout.strip().lower()
        if not _HEX_SHA_RE.fullmatch(main_sha):
            raise WorkIdentityFetchError(f"invalid main_sha returned: {main_sha!r}")
        try:
            p = subprocess.run(
                ["gh", "api", f"repos/{self.repo}/git/ref/heads/{branch}", "--jq", ".object.sha"],
                capture_output=True, text=True, timeout=20, check=False,
            )
        except Exception as exc:
            raise WorkIdentityFetchError(f"failed to query {branch} ref: {exc}") from exc
        if p.returncode == 0:
            branch_sha = p.stdout.strip().lower()
        elif "404" not in (p.stderr or "") and "Not Found" not in (p.stderr or ""):
            raise WorkIdentityFetchError(f"gh api {branch} ref failed (rc={p.returncode}): {p.stderr.strip()}")
        try:
            p = subprocess.run(
                ["gh", "pr", "list", "--repo", self.repo, "--base", branch, "--state", "open", "--json", "number"],
                capture_output=True, text=True, timeout=20, check=False,
            )
        except Exception as exc:
            raise WorkIdentityFetchError(f"failed to list open PRs for {branch}: {exc}") from exc
        if p.returncode != 0:
            raise WorkIdentityFetchError(f"gh pr list failed (rc={p.returncode}): {p.stderr.strip()}")
        try:
            items = json.loads(p.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise WorkIdentityFetchError(f"invalid JSON from gh pr list: {exc}") from exc
        if not isinstance(items, list):
            raise WorkIdentityFetchError("gh pr list returned non-list JSON")
        eligible = [int(i["number"]) for i in items if isinstance(i, dict) and "number" in i]
        return compute_work_identity(
            cst_date=cst_date,
            main_sha=main_sha,
            today_branch=branch,
            today_branch_sha=branch_sha,
            eligible_prs=eligible,
        )

    def run_once(self) -> tuple[str, float]:
        """Execute one supervisor decision step. Returns (action, sleep_seconds)."""
        cst_date = current_cst_date(self._now_utc_fn())
        has_tx = has_pending_tx_checkpoint(self.lock_file)

        # Unconditional Phase 2 checkpoint override: bypass idle/blocked/health waits
        if not has_tx:
            health = self._health_check_fn()
            if not health.healthy:
                self._transient_streak += 1
                delay = min(self.transient_base_seconds * (2 ** (self._transient_streak - 1)), self.transient_max_seconds)
                return f"health_wait:{health.reason}", delay

            try:
                identity = self._fetch_work_identity_fn(cst_date)
            except WorkIdentityFetchError:
                self._transient_streak += 1
                delay = min(self.transient_base_seconds * (2 ** (self._transient_streak - 1)), self.transient_max_seconds)
                return "work_identity_error", delay
            if self._last_blocked_identity is not None and identity == self._last_blocked_identity:
                return "wait_blocked_unchanged", self.permanent_poll_seconds
            if self._last_idle_identity is not None and identity == self._last_idle_identity:
                return "wait_idle_unchanged", self.idle_poll_seconds
            self._last_blocked_identity = None
            self._last_idle_identity = None
        else:
            try:
                identity = self._fetch_work_identity_fn(cst_date)
            except WorkIdentityFetchError:
                identity = compute_work_identity(
                    cst_date=cst_date, main_sha="", today_branch=f"release/{cst_date}", today_branch_sha="", eligible_prs=()
                )

        exit_code, stdout, _stderr = self._run_cycle_fn(self.release_train_cmd, cst_date)
        outcome = parse_cycle_outcome(exit_code, stdout, lock_file=self.lock_file)
        post_tx = has_pending_tx_checkpoint(self.lock_file)

        if outcome.retry_class == "fatal":
            return "fatal_exit", 0.0

        if post_tx or outcome.retry_class == "recovery_required":
            self._recovery_streak += 1
            if self._recovery_streak > self.max_consecutive_recovery_failures:
                return "fatal_exit", 0.0
            return "recovery_immediate", 0.0
        self._recovery_streak = 0

        # If main advanced, wait boundedly for atomic baseline_digest.md (never holding lock)
        main_before = str(outcome.summary.get("main_before") or "")
        main_after = str(outcome.summary.get("main_after") or "")
        if main_before and main_after and main_after != main_before:
            self._transient_streak = 0
            self._digest_wait_fn(main_after)
            return "progress_immediate", 0.0

        # Cheap eligibility rescan if partial_batch or ejected_prs
        ejected = outcome.summary.get("ejected_prs") or ()
        try:
            post_identity = self._fetch_work_identity_fn(current_cst_date(self._now_utc_fn()))
        except WorkIdentityFetchError:
            self._last_blocked_identity = None
            self._last_idle_identity = None
            self._transient_streak += 1
            delay = min(self.transient_base_seconds * (2 ** (self._transient_streak - 1)), self.transient_max_seconds)
            return "work_identity_error", delay
        if should_retry_immediately(
            outcome,
            has_tx_checkpoint=post_tx,
            remaining_eligible_prs=post_identity.eligible_prs,
        ):
            self._transient_streak = 0
            return "partial_batch_immediate", 0.0

        if ejected and post_identity != identity and post_identity.eligible_prs:
            self._transient_streak = 0
            return "ejected_rescan_immediate", 0.0

        if outcome.retry_class == "blocked_transient":
            self._transient_streak += 1
            if outcome.blocker_kind == "rate_limit":
                delay = float(max(30, min(outcome.retry_after_seconds, 3600)))
            else:
                delay = min(self.transient_base_seconds * (2 ** (self._transient_streak - 1)), self.transient_max_seconds)
            return f"backoff_transient:{outcome.blocker_kind}", delay

        self._transient_streak = 0
        if outcome.retry_class == "blocked_permanent":
            self._last_blocked_identity = post_identity
            return f"wait_blocked:{outcome.blocker_kind}", self.permanent_poll_seconds

        self._last_idle_identity = post_identity
        return "wait_idle", self.idle_poll_seconds

    def run_forever(self, *, max_cycles: Optional[int] = None) -> int:
        cycles = 0
        while not self._stop_requested:
            action, sleep_seconds = self.run_once()
            cycles += 1
            if action == "fatal_exit":
                return 1
            if max_cycles is not None and cycles >= max_cycles:
                return 0
            if sleep_seconds > 0 and not self._stop_requested:
                self._sleep_interruptible(sleep_seconds)
        return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AIMBA Release Train Turbo-Mode Supervisor")
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--status-file", default=DEFAULT_STATUS_FILE)
    parser.add_argument("--baseline-digest", default=DEFAULT_BASELINE_DIGEST_PATH)
    parser.add_argument("--idle-poll-seconds", type=float, default=30.0)
    parser.add_argument("--permanent-poll-seconds", type=float, default=60.0)
    parser.add_argument("--digest-wait-timeout", type=int, default=180)
    parser.add_argument("--max-cycles", type=int, default=None)
    parser.add_argument("--require-review-evidence", action="store_true", default=True)
    parser.add_argument("--session-db", default=None)
    parser.add_argument("--chatgpt-eval-cmd", default=None)
    args = parser.parse_args(argv)

    script_path = str(Path(__file__).resolve().parent / "release_train.py")
    cmd = [sys.executable, script_path, "--repo", args.repo, "--lock-file", args.lock_file]
    if args.status_file:
        cmd.extend(["--status-file", args.status_file])
    if args.require_review_evidence:
        cmd.append("--require-review-evidence")
    if args.session_db:
        cmd.extend(["--session-db", args.session_db])
    if args.chatgpt_eval_cmd:
        cmd.extend(["--chatgpt-eval-cmd", args.chatgpt_eval_cmd])

    raw_bridges = (os.environ.get("AIMBA_GEMINI_BRIDGE_URLS") or "").strip()
    bridge_urls = [u.strip() for u in raw_bridges.split(",") if u.strip()]
    so_mcp_url = (os.environ.get("AIMBA_SO_MCP_HEALTH_URL") or "").strip()

    sup = TurboSupervisor(
        repo=args.repo,
        release_train_cmd=cmd,
        lock_file=args.lock_file,
        baseline_digest_path=Path(args.baseline_digest),
        idle_poll_seconds=args.idle_poll_seconds,
        permanent_poll_seconds=args.permanent_poll_seconds,
        digest_wait_timeout_seconds=args.digest_wait_timeout,
        bridge_urls=bridge_urls,
        so_mcp_url=so_mcp_url,
    )

    def _handle_signal(_signum: int, _frame: Any) -> None:
        sup.request_stop()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    return sup.run_forever(max_cycles=args.max_cycles)


if __name__ == "__main__":
    raise SystemExit(main())
