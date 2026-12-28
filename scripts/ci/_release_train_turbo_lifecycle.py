"""Turbo-mode work-identity, retry classification, interruptible gh helpers, and CLI lifecycle."""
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

try:
    from scripts.ci.release_train_status import DEFAULT_STATUS_FILE, tx_checkpoint_path_for_lock
except ImportError:  # pragma: no cover
    from release_train_status import DEFAULT_STATUS_FILE, tx_checkpoint_path_for_lock  # type: ignore[no-redef]
try:
    from scripts.ci import _release_train_turbo_helpers as _turbo_helpers
except ImportError:  # pragma: no cover
    import _release_train_turbo_helpers as _turbo_helpers  # type: ignore[no-redef]
try:
    from scripts.ci.gh_transient_retry import is_not_found_error, run_with_transient_retry
except ImportError:  # pragma: no cover
    from gh_transient_retry import is_not_found_error, run_with_transient_retry  # type: ignore[no-redef]
try:
    from scripts.ci.release_train_github import GitHubCLI
    from scripts.ci.release_train_phase2 import derive_ref_update_lock_path, resolve_target_release_branch
except ImportError:  # pragma: no cover
    from release_train_github import GitHubCLI  # type: ignore[no-redef]
    from release_train_phase2 import derive_ref_update_lock_path, resolve_target_release_branch  # type: ignore[no-redef]

_WORK_IDENTITY_RETRY_ATTEMPTS = 4
_WORK_IDENTITY_RETRY_BACKOFF_SECONDS = 1.0

CST_TZ = ZoneInfo("Asia/Shanghai")
DEFAULT_LOCK_FILE = "/var/lib/aimba-release-train/release-train.lock"
DEFAULT_BASELINE_DIGEST_PATH = "/var/lib/aimba/baseline_digest.md"
GH_QUERY_TIMEOUT_SECONDS_ENV = "AIMBA_TURBO_GH_QUERY_TIMEOUT_SECONDS"
HTTP_TRIGGER_STOP_GRACE_ENV = "AIMBA_OWNER_GATE_HTTP_STOP_GRACE_SECONDS"
OWNER_GATE_BG_LOOP_ENABLED_ENV = "AIMBA_OWNER_GATE_BG_LOOP_ENABLED"
OWNER_GATE_BG_INTERVAL_SECONDS_ENV = "AIMBA_OWNER_GATE_BG_INTERVAL_SECONDS"
OWNER_GATE_BG_MAX_RUNS_PER_CYCLE_ENV = "AIMBA_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE"
DEFAULT_OWNER_GATE_BG_INTERVAL_SECONDS = 90.0
DEFAULT_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE = 40


def resolve_owner_gate_bg_loop_enabled(
    explicit: Optional[bool] = None, *, env: Optional[Mapping[str, str]] = None,
) -> bool:
    if explicit is not None:
        return bool(explicit)
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(
        OWNER_GATE_BG_LOOP_ENABLED_ENV,
        default=True,
        env=env,
        on_invalid="false",
        log_prefix="[turbo]",
    )


def resolve_owner_gate_bg_interval_seconds(
    explicit: Optional[float] = None, *, env: Optional[Mapping[str, str]] = None,
) -> float:
    if explicit is not None:
        return _turbo_helpers.parse_bounded_float_env(
            OWNER_GATE_BG_INTERVAL_SECONDS_ENV, DEFAULT_OWNER_GATE_BG_INTERVAL_SECONDS,
            min_value=0.0, max_value=1800.0, strict_min=True, explicit=explicit, env=env,
        )
    return _turbo_helpers.parse_bounded_float_env(
        OWNER_GATE_BG_INTERVAL_SECONDS_ENV, DEFAULT_OWNER_GATE_BG_INTERVAL_SECONDS,
        min_value=15.0, max_value=1800.0, strict_min=False, env=env,
    )


def resolve_owner_gate_bg_max_runs_per_cycle(
    explicit: Optional[int] = None, *, env: Optional[Mapping[str, str]] = None,
) -> int:
    return _turbo_helpers.parse_bounded_int_env(
        OWNER_GATE_BG_MAX_RUNS_PER_CYCLE_ENV, DEFAULT_OWNER_GATE_BG_MAX_RUNS_PER_CYCLE,
        min_value=1, max_value=200, explicit=explicit, env=env,
    )


def _invoke_owner_gate_bg_fn(
    fn: Callable[..., Any], cst_date: str, *, active_branch: Optional[str], allow_auto_merge: Optional[bool],
) -> Any:
    params = inspect.signature(fn).parameters
    has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    kw: dict[str, Any] = {}
    if "active_branch" in params or has_kw:
        kw["active_branch"] = active_branch
    if allow_auto_merge is not None and ("auto_squash_merge" in params or has_kw):
        kw["auto_squash_merge"] = allow_auto_merge
    return fn(cst_date, **kw)


def _extract_owner_gate_tick_metrics(result: Any, default_branch: str) -> tuple[str, int, int]:
    branch = default_branch
    auto_merged = stale_reruns = 0
    if isinstance(result, Mapping):
        branch = str(result.get("active_release_branch") or default_branch).strip() or default_branch
        stats = result.get("owner_gate_stats")
        if isinstance(stats, Mapping):
            auto_merged = int(stats.get("auto_merged") or 0)
            stale_reruns = int(stats.get("stale_reruns") or 0)
        elif isinstance(result.get("owner_gate"), list):
            auto_merged = sum(1 for x in result["owner_gate"] if isinstance(x, Mapping) and x.get("action") == "auto_merged")
    return branch, auto_merged, stale_reruns


@dataclass(frozen=True)
class OwnerGateBgCycleSpec:
    cycle_gen: int
    cst_date: str
    active_branch: Optional[str]
    allow_auto_merge: Optional[bool]
    loop_enabled: bool


def create_nonblocking_pipe() -> tuple[Optional[int], Optional[int]]:
    if os.name != "posix":
        return None, None
    try:
        rfd, wfd = os.pipe()
        try:
            os.set_blocking(rfd, False)
            os.set_blocking(wfd, False)
        except OSError:
            for fd in (rfd, wfd):
                try:
                    os.close(fd)
                except OSError:
                    pass
            return None, None
        return rfd, wfd
    except OSError:
        return None, None


def _wait_bg_wakeup(
    seconds: float,
    *,
    wakeup_rfd: Optional[int],
    should_wake_fn: Callable[[], bool],
) -> bool:
    """Wait up to seconds using lock-free self-pipe + selectors (or monotonic fallback)."""
    if should_wake_fn():
        return True
    if seconds <= 0:
        return should_wake_fn()
    deadline = time.monotonic() + seconds
    while not should_wake_fn():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return should_wake_fn()
        if wakeup_rfd is None:
            time.sleep(min(0.05, remaining))
            continue
        sel: Optional[selectors.BaseSelector] = None
        try:
            sel = selectors.DefaultSelector()
            sel.register(wakeup_rfd, selectors.EVENT_READ)
            ready = sel.select(timeout=remaining)
        except InterruptedError:
            continue
        except (OSError, ValueError):
            time.sleep(min(0.05, remaining))
            continue
        finally:
            if sel is not None:
                try:
                    sel.close()
                except OSError:
                    pass
        if ready:
            _turbo_helpers.drain_wakeup_pipe(wakeup_rfd)
    return True


def _run_single_owner_gate_bg_tick(
    fn: Callable[..., Any], spec: OwnerGateBgCycleSpec, tick_index: int,
) -> None:
    default_branch = spec.active_branch or f"release/{spec.cst_date}"
    try:
        res = _invoke_owner_gate_bg_fn(
            fn, spec.cst_date, active_branch=spec.active_branch, allow_auto_merge=spec.allow_auto_merge,
        )
        branch, auto_merged, stale_reruns = _extract_owner_gate_tick_metrics(res, default_branch)
        _turbo_helpers.log_turbo_event(
            "owner_gate_bg_tick",
            branch=branch,
            tick_index=tick_index,
            auto_merged=auto_merged,
            stale_reruns=stale_reruns,
        )
    except Exception as exc:
        _turbo_helpers.log_turbo_event("owner_gate_bg_error", cst_date=spec.cst_date, error=type(exc).__name__)
        print(f"[turbo] WARNING: background owner_gate failed: {exc}", file=sys.stderr)


def run_owner_gate_bg_loop(
    fn: Callable[..., Any],
    *,
    lock_file: str,
    wakeup_rfd: Optional[int],
    get_cycle_spec_fn: Callable[[], Optional[OwnerGateBgCycleSpec]],
    is_cycle_finished_fn: Callable[[int], bool],
    claim_exit_fn: Callable[[int], bool],
    mark_stopped_fn: Callable[[], None],
    stop_requested_fn: Callable[[], bool],
    interval_seconds: float,
    max_runs_per_cycle: int,
) -> None:
    """Run bounded periodic owner_gate keep-alive ticks with lock-free self-pipe wakeup and cross-cycle handoff."""
    current_gen = -1
    tick_index = 0
    try:
        while not stop_requested_fn():
            spec = get_cycle_spec_fn()
            if spec is None or is_cycle_finished_fn(spec.cycle_gen):
                if claim_exit_fn(current_gen):
                    return
                continue
            if spec.cycle_gen != current_gen:
                current_gen = spec.cycle_gen
                tick_index = 0
            max_ticks = max(1, int(max_runs_per_cycle)) if spec.loop_enabled else 1
            if tick_index >= max_ticks:
                if claim_exit_fn(current_gen):
                    return
                continue
            def _should_wake(gen: int = current_gen) -> bool:
                latest = get_cycle_spec_fn()
                return (
                    stop_requested_fn()
                    or is_cycle_finished_fn(gen)
                    or (latest is not None and latest.cycle_gen != gen)
                )
            if tick_index > 0 and has_pending_tx_checkpoint(lock_file):
                _wait_bg_wakeup(interval_seconds, wakeup_rfd=wakeup_rfd, should_wake_fn=_should_wake)
                continue
            tick_index += 1
            _run_single_owner_gate_bg_tick(fn, spec, tick_index)
            if stop_requested_fn():
                return
            latest = get_cycle_spec_fn()
            if latest is not None and latest.cycle_gen != current_gen:
                continue
            if not spec.loop_enabled or tick_index >= max_ticks or is_cycle_finished_fn(current_gen):
                if claim_exit_fn(current_gen):
                    return
                continue
            _wait_bg_wakeup(interval_seconds, wakeup_rfd=wakeup_rfd, should_wake_fn=_should_wake)
    finally:
        mark_stopped_fn()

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
    return _turbo_helpers.classify_retry_outcome_impl(
        status=status, promoted=promoted, main_before=main_before, main_after=main_after,
        partial_batch=partial_batch, ejected=ejected, blocking_reason=blocking_reason,
        error_type=error_type, wait_seconds=wait_seconds, has_tx_checkpoint=has_tx_checkpoint,
    )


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


VALID_RETRY_CLASSES = _turbo_helpers.VALID_RETRY_CLASSES

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")


class WorkIdentityFetchError(RuntimeError):
    """Raised when live GitHub work-identity polling fails (fail-closed)."""


def parse_cycle_outcome(exit_code: int, stdout: str, *, lock_file: str) -> CycleOutcome:
    """Parse JSON summary emitted by single-cycle release_train.py."""
    summary, parse_ok = _turbo_helpers.parse_cycle_summary_json(stdout)
    has_tx = has_pending_tx_checkpoint(lock_file)
    if not parse_ok:
        if has_tx:
            return CycleOutcome(
                exit_code=exit_code, summary={}, retry_class="recovery_required",
                retry_after_seconds=0, blocker_kind="tx_checkpoint",
            )
        return CycleOutcome(
            exit_code=exit_code, summary={}, retry_class="blocked_transient",
            retry_after_seconds=120, blocker_kind="invalid_cycle_output",
        )
    retry_class, retry_after, blocker_kind = _turbo_helpers.resolve_parsed_retry_fields(
        exit_code, summary, has_tx=has_tx,
        valid_retry_classes=VALID_RETRY_CLASSES, classify_fn=classify_retry_outcome,
    )
    return CycleOutcome(
        exit_code=exit_code, summary=summary, retry_class=retry_class,
        retry_after_seconds=max(0, retry_after), blocker_kind=blocker_kind,
    )

def should_retry_immediately(
    outcome: CycleOutcome,
    *,
    has_tx_checkpoint: bool,
    remaining_eligible_prs: Sequence[int] = (),
) -> bool:
    """Immediate retry ONLY on tx checkpoint, main advancement, or partial_batch with real progress."""
    if has_tx_checkpoint or outcome.retry_class == "recovery_required":
        return True
    if outcome.retry_class in ("blocked_transient", "blocked_permanent"):
        return False
    s = outcome.summary
    main_before = str(s.get("main_before") or "")
    main_after = str(s.get("main_after") or "")
    if main_before and main_after and main_after != main_before:
        return True
    has_progress = bool(s.get("promoted")) or bool(s.get("accepted_prs"))
    return bool(s.get("partial_batch")) and bool(remaining_eligible_prs) and has_progress



def run_interruptible_gh(
    argv: Sequence[str],
    *,
    default_timeout_seconds: float,
    poll_interval_seconds: float,
    subprocess_grace_seconds: float,
    sigkill_reap_timeout_seconds: float,
    stop_requested_fn: Callable[[], bool],
    input_text: str = "",
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    timeout_seconds: Optional[float] = None,
    allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    eff_timeout = (
        default_timeout_seconds
        if timeout_seconds is None
        else _turbo_helpers.parse_bounded_float_env(
            GH_QUERY_TIMEOUT_SECONDS_ENV,
            default_timeout_seconds,
            min_value=0.0,
            max_value=300.0,
            strict_min=True,
            explicit=timeout_seconds,
        )
    )
    return _turbo_helpers.run_interruptible_subprocess(
        argv,
        input_text=input_text,
        timeout_seconds=eff_timeout,
        cwd=cwd,
        env=env,
        stop_requested_fn=None if allow_during_cleanup else stop_requested_fn,
        poll_interval=poll_interval_seconds,
        grace_seconds=subprocess_grace_seconds,
        sigkill_reap_timeout_seconds=sigkill_reap_timeout_seconds,
    )


def build_interruptible_gh_cli(
    repo: str,
    *,
    gh_query_timeout_seconds: float,
    run_gh_fn: Callable[..., subprocess.CompletedProcess[str]],
    dry_run: bool = True,
) -> GitHubCLI:
    class _InterruptibleGitHubCLI(GitHubCLI):
        def _run(
            self,
            args: Sequence[str],
            *,
            input_text: Optional[str] = None,
            cwd: Optional[str] = None,
            env: Optional[dict[str, str]] = None,
            timeout: Optional[int] = 120,
            allow_during_cleanup: bool = False,
        ) -> str:
            if timeout is None:
                eff_t = gh_query_timeout_seconds
            else:
                if isinstance(timeout, bool):
                    raise ValueError(f"invalid timeout={timeout!r}: must be a positive finite number")
                raw_t = float(timeout)
                if not math.isfinite(raw_t) or raw_t <= 0.0:
                    raise ValueError(f"invalid timeout={timeout!r}: must be a positive finite number")
                eff_t = min(raw_t, gh_query_timeout_seconds)
            cp = run_gh_fn(
                args,
                input_text=input_text or "",
                cwd=cwd,
                env=env,
                timeout_seconds=eff_t,
                allow_during_cleanup=allow_during_cleanup,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"Command failed ({cp.returncode}): {cp.stderr.strip()}")
            return cp.stdout

    return _InterruptibleGitHubCLI(repo, dry_run=dry_run)


def _run_work_identity_gh_with_retry(
    run_gh_fn: Callable[..., subprocess.CompletedProcess[str]],
    argv: Sequence[str],
    *,
    label: str,
    allow_not_found: bool = False,
    attempts: int = _WORK_IDENTITY_RETRY_ATTEMPTS,
    backoff_seconds: float = _WORK_IDENTITY_RETRY_BACKOFF_SECONDS,
    gh_query_timeout_seconds: Optional[float] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> subprocess.CompletedProcess[str]:
    eff_backoff = backoff_seconds
    deadline: Optional[float] = None
    if (
        gh_query_timeout_seconds is not None
        and not isinstance(gh_query_timeout_seconds, bool)
        and math.isfinite(gh_query_timeout_seconds)
        and gh_query_timeout_seconds > 0
    ):
        eff_backoff = min(backoff_seconds, gh_query_timeout_seconds)
        deadline = time.monotonic() + max(0.8, gh_query_timeout_seconds * 2.5)

    last_exc: list[BaseException] = []

    def _bounded_sleep(delay: float) -> None:
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError(f"stop requested during {label} retry backoff")
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                if last_exc:
                    raise last_exc[-1]
                raise TimeoutError(f"{label} timed out (retry budget exhausted)")
            delay = min(delay, rem)
        sleep_fn(delay)
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError(f"stop requested during {label} retry backoff")

    def _call() -> subprocess.CompletedProcess[str]:
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError(f"stop requested before {label}")
        try:
            p = run_gh_fn(list(argv))
        except (InterruptedError, _turbo_helpers.UnreapedChildProcessError):
            raise
        except Exception as exc:
            last_exc[:] = [exc]
            raise
        if p.returncode != 0:
            stderr = (p.stderr or "").strip()
            if allow_not_found and (is_not_found_error(stderr) or "404" in stderr or "Not Found" in stderr):
                return p
            err = RuntimeError(f"{label} failed (rc={p.returncode}): {stderr}")
            last_exc[:] = [err]
            raise err
        return p

    return run_with_transient_retry(
        _call,
        attempts=attempts,
        backoff_seconds=eff_backoff,
        sleep_fn=_bounded_sleep,
    )


def fetch_work_identity(
    repo: str,
    cst_date: str,
    *,
    gh_pr_list_limit: int,
    run_gh_fn: Callable[..., subprocess.CompletedProcess[str]],
    build_gh_cli_fn: Callable[[], GitHubCLI],
    gh_query_timeout_seconds: Optional[float] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> WorkIdentity:
    branch = f"release/{cst_date}"
    main_sha = ""
    branch_sha = ""
    eligible: list[int] = []
    retry_kw: dict[str, Any] = {
        "gh_query_timeout_seconds": gh_query_timeout_seconds,
        "stop_requested_fn": stop_requested_fn,
        "sleep_fn": sleep_fn,
    }
    try:
        p = _run_work_identity_gh_with_retry(
            run_gh_fn,
            ["gh", "api", f"repos/{repo}/git/ref/heads/main", "--jq", ".object.sha"],
            label="gh api main ref",
            **retry_kw,
        )
    except (InterruptedError, _turbo_helpers.UnreapedChildProcessError):
        raise
    except Exception as exc:
        raise WorkIdentityFetchError(f"failed to query main ref: {exc}") from exc
    main_sha = p.stdout.strip().lower()
    if not _HEX_SHA_RE.fullmatch(main_sha):
        raise WorkIdentityFetchError(f"invalid main_sha returned: {main_sha!r}")
    try:
        target_dt = dt.datetime.combine(dt.date.fromisoformat(cst_date), dt.time(12, 0), tzinfo=CST_TZ)
        sel = resolve_target_release_branch(build_gh_cli_fn(), release_date=None, now=target_dt)
    except (InterruptedError, _turbo_helpers.UnreapedChildProcessError):
        raise
    except Exception as exc:
        raise WorkIdentityFetchError(f"failed to resolve target release branch: {exc}") from exc
    branch = sel.today_branch
    if sel.today_branch_exists:
        try:
            p = _run_work_identity_gh_with_retry(
                run_gh_fn,
                ["gh", "api", f"repos/{repo}/git/ref/heads/{branch}", "--jq", ".object.sha"],
                label=f"gh api {branch} ref",
                allow_not_found=True,
                **retry_kw,
            )
        except (InterruptedError, _turbo_helpers.UnreapedChildProcessError):
            raise
        except Exception as exc:
            raise WorkIdentityFetchError(f"failed to query {branch} ref: {exc}") from exc
        if p.returncode == 0:
            branch_sha = p.stdout.strip().lower()
            if not _HEX_SHA_RE.fullmatch(branch_sha):
                raise WorkIdentityFetchError(f"invalid {branch} branch_sha returned: {branch_sha!r}")
        try:
            p = _run_work_identity_gh_with_retry(
                run_gh_fn,
                [
                    "gh", "pr", "list", "--repo", repo, "--base", branch,
                    "--state", "open", "--limit", str(gh_pr_list_limit), "--json", "number",
                ],
                label="gh pr list",
                **retry_kw,
            )
        except (InterruptedError, _turbo_helpers.UnreapedChildProcessError):
            raise
        except Exception as exc:
            raise WorkIdentityFetchError(f"failed to list open PRs for {branch}: {exc}") from exc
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


def build_release_train_cmd(args: argparse.Namespace, *, script_dir: Path) -> list[str]:
    script_path = str(script_dir / "release_train.py")
    cmd = [sys.executable, script_path, "--repo", args.repo, "--lock-file", args.lock_file]
    if args.status_file:
        cmd.extend(["--status-file", args.status_file])
    if args.require_review_evidence:
        cmd.append("--require-review-evidence")
    if args.session_db:
        cmd.extend(["--session-db", args.session_db])
    if args.chatgpt_eval_cmd:
        cmd.extend(["--chatgpt-eval-cmd", args.chatgpt_eval_cmd])
    return cmd


def _resolve_http_stop_grace_seconds() -> float:
    return _turbo_helpers.parse_bounded_float_env(
        HTTP_TRIGGER_STOP_GRACE_ENV, 25.0, min_value=1.0, max_value=120.0,
    )


def start_embedded_http_trigger(sup: Any, args: argparse.Namespace, *, stop_grace_seconds: float) -> tuple[Any, bool]:
    """Start embedded Owner Gate HTTP trigger if enabled. Returns (server_or_None, fatal)."""
    from scripts.ci.owner_gate_http_trigger import (
        OwnerGateHttpTriggerConfig,
        OwnerGateHttpTriggerServer,
        dispatch_single_pr_owner_gate,
        is_http_trigger_enabled,
    )
    if not is_http_trigger_enabled():
        return None, False

    def _resolve_trigger_repo_root(target_repo: str) -> Path:
        conv_dir = (os.environ.get("AIMBA_CONVERGENCE_REPO_DIR") or "").strip()
        if conv_dir:
            return Path(conv_dir)
        return _turbo_helpers.ensure_managed_target_repo(target_repo, stop_requested_fn=lambda: sup._stop_requested)

    def _shutdown_deadline_fn() -> float | None:
        stop_at = getattr(sup, "_stop_requested_at", None)
        if stop_at is None:
            return None
        return float(stop_at) + float(stop_grace_seconds)

    try:
        trigger_cfg = OwnerGateHttpTriggerConfig.from_env()
        http_trigger = OwnerGateHttpTriggerServer(
            trigger_cfg,
            attempt_state_path=trigger_cfg.attempt_state_path,
            dispatch_fn=lambda r, pr_num, sha: dispatch_single_pr_owner_gate(
                repo=r,
                pr_number=pr_num,
                head_sha=sha,
                repo_root=_resolve_trigger_repo_root(r),
                eval_cmd=args.chatgpt_eval_cmd or "",
                session_db=args.session_db,
                attempt_state_path=trigger_cfg.attempt_state_path,
                active_release_branch=getattr(sup, "_active_release_branch", None),
                stop_requested_fn=lambda: sup._stop_requested,
                shutdown_deadline_fn=_shutdown_deadline_fn,
                abort_grace_seconds=stop_grace_seconds,
            ),
        )
        http_trigger.start()
        return http_trigger, False
    except Exception as exc:
        polling_disabled = (os.environ.get("AIMBA_OWNER_GATE_POLLING_ENABLED") or "1").strip().lower() in (
            "0", "false", "no", "off",
        )
        if polling_disabled:
            print(
                f"[owner-gate-http] FATAL: failed to start embedded HTTP trigger ({type(exc).__name__}: {exc}) while polling is disabled",
                file=sys.stderr,
            )
            return None, True
        print(
            f"[owner-gate-http] ERROR: failed to start embedded HTTP trigger ({type(exc).__name__}: {exc}); continuing in polling-only mode",
            file=sys.stderr,
        )
        return None, False


def run_turbo_cli(
    argv: Optional[Sequence[str]],
    *,
    supervisor_cls: Any,
    convergence_hook_builder: Callable[..., Any],
    script_dir: Path,
) -> int:
    parser = argparse.ArgumentParser(description="AIMBA Release Train Turbo-Mode Supervisor")
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    parser.add_argument("--status-file", default=DEFAULT_STATUS_FILE)
    parser.add_argument("--baseline-digest", default=DEFAULT_BASELINE_DIGEST_PATH)
    parser.add_argument("--idle-poll-seconds", type=float, default=None)
    parser.add_argument("--permanent-poll-seconds", type=float, default=None)
    parser.add_argument("--digest-wait-timeout", type=int, default=None)
    parser.add_argument("--max-cycles", type=int, default=None)
    parser.add_argument("--require-review-evidence", action="store_true", default=True)
    parser.add_argument("--session-db", default=None)
    parser.add_argument("--chatgpt-eval-cmd", default=None)
    args = parser.parse_args(argv)

    cmd = build_release_train_cmd(args, script_dir=script_dir)
    raw_bridges = (os.environ.get("AIMBA_GEMINI_BRIDGE_URLS") or "").strip()
    bridge_urls = [u.strip() for u in raw_bridges.split(",") if u.strip()]
    so_mcp_url = (os.environ.get("AIMBA_SO_MCP_HEALTH_URL") or "").strip()

    sup = supervisor_cls(
        repo=args.repo,
        release_train_cmd=cmd,
        lock_file=args.lock_file,
        baseline_digest_path=Path(args.baseline_digest),
        idle_poll_seconds=args.idle_poll_seconds,
        permanent_poll_seconds=args.permanent_poll_seconds,
        digest_wait_timeout_seconds=args.digest_wait_timeout,
        bridge_urls=bridge_urls,
        so_mcp_url=so_mcp_url,
        convergence_hook_fn=convergence_hook_builder(
            repo=args.repo,
            repo_dir=os.environ.get("AIMBA_CONVERGENCE_REPO_DIR") or os.environ.get("AIMBA_GIT_REFERENCE_REPO", ""),
            ai_cmd=args.chatgpt_eval_cmd,
        ),
        pre_cycle_hooks_fn=lambda d: _turbo_helpers.run_pre_cycle_governance_hooks(
            repo=args.repo,
            cst_date=d,
            eval_cmd=args.chatgpt_eval_cmd,
            session_db=args.session_db,
            run_owner_gate=False,
            stop_requested_fn=lambda: sup._stop_requested,
            gh_cli_factory=lambda repo, dry_run=False: sup._build_interruptible_gh_cli(dry_run=dry_run),
            gh_run_fn=lambda argv_gh, timeout=30: sup._run_interruptible_gh(argv_gh, timeout_seconds=timeout),
        ),
        owner_gate_bg_fn=lambda d, active_branch=None, auto_squash_merge=None: _turbo_helpers.run_pre_cycle_governance_hooks(
            repo=args.repo,
            cst_date=d,
            eval_cmd=args.chatgpt_eval_cmd,
            session_db=args.session_db,
            run_main_sync=False,
            allow_rollover_retarget=False,
            active_release_branch=active_branch,
            auto_squash_merge=auto_squash_merge,
            ref_update_lock_path=derive_ref_update_lock_path(sup.lock_file),
            stop_requested_fn=lambda: sup._stop_requested,
            gh_cli_factory=lambda repo, dry_run=False: sup._build_interruptible_gh_cli(dry_run=dry_run),
            gh_run_fn=lambda argv_gh, timeout=30: sup._run_interruptible_gh(argv_gh, timeout_seconds=timeout),
        ),
    )

    stop_grace_seconds = _resolve_http_stop_grace_seconds()
    http_trigger, fatal = start_embedded_http_trigger(sup, args, stop_grace_seconds=stop_grace_seconds)
    if fatal:
        sup.close()
        return 1

    def _handle_signal(signum: int, _frame: Any) -> None:
        sup.request_stop(signum)

    prev_sigterm = signal.signal(signal.SIGTERM, _handle_signal)
    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
    try:
        return sup.run_forever(max_cycles=args.max_cycles, close_on_exit=False)
    finally:
        if http_trigger is not None:
            stop_at = getattr(sup, "_stop_requested_at", None)
            deadline = (float(stop_at) + stop_grace_seconds) if stop_at is not None else (time.monotonic() + stop_grace_seconds)
            http_trigger.stop(timeout_seconds=stop_grace_seconds, deadline_monotonic=deadline)
        signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        sup.close()
