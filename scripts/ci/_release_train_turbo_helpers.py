"""Private stdlib-only helpers for release_train_turbo retry classification and cycle parsing."""
from __future__ import annotations

import codecs, datetime as dt, hashlib, inspect, json, math, os, re, selectors, shutil, signal, subprocess, sys, threading, time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence
from zoneinfo import ZoneInfo

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("_release_train_turbo_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_turbo_helpers", sys.modules[__name__])

BASELINE_DIGEST_MAX_AGE_SECONDS = 3600
_HEAD_SHA_RE = re.compile(r"(?im)\bhead_sha\s*[:=]\s*`?([0-9a-f]{40})`?")
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_LOCK_CONTENTION_ERROR_TYPES = frozenset({
    "LockContentionError",
    "LockTimeoutError",
})
_LOCK_CONTENTION_RE = re.compile(
    r"\b(?:"
    r"lock(?:[_\s]*file)?s?[_\s]+(?:(?:is|are)\s+)?(?:already\s+)?(?:held|contention|busy|contended|timeout|unavailable)"
    r"|(?:held|busy|contended)\s+lock(?:[_\s]*file)?s?"
    r")\b"
)
_LOCK_CONTENTION_PATTERNS = (
    _LOCK_CONTENTION_RE,
    re.compile(
        r"(?:^|[\s;,(])(?:contention|busy)\s+(?:on|for)\s+(?:the\s+)?"
        r"(?:(?:repo|release\s+train|attempt\s+state|file|flock)\s+)?lock(?=$|[\s;,):.\]])"
    ),
    re.compile(
        r"(?:^|[\s;,(])(?:waiting\s+for|failed\s+to\s+acquire|unable\s+to\s+acquire|"
        r"cannot\s+acquire|could\s+not\s+acquire)\s+(?:the\s+)?"
        r"(?:(?:repo|release\s+train|attempt\s+state|file|flock)\s+)?lock(?=$|[\s;,):.\]])"
    ),
    re.compile(r"(?:^|[\s;,(])release\s+train\s+lock\s+\S+\s+held(?=$|[\s;,):.\]])"),
    re.compile(r"(?:^|[\s;,(])another\s+release\s+train\s+is\s+already\s+running(?=$|[\s;,):.\(])"),
)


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


def check_baseline_digest(
    digest_path: Path,
    *,
    expected_main_sha: str,
    max_age_seconds: Optional[int] = None,
    now_epoch: Optional[float] = None,
) -> DigestCheckResult:
    """Verify atomic baseline_digest.md matches expected_main_sha and is fresh (<max_age_seconds)."""
    eff_max_age = resolve_baseline_digest_max_age_seconds(max_age_seconds)
    if not digest_path.is_file():
        return DigestCheckResult(ready=False, reason="digest_missing")
    try:
        st = digest_path.stat()
        now = time.time() if now_epoch is None else now_epoch
        age = max(0.0, now - st.st_mtime)
        if age >= eff_max_age:
            return DigestCheckResult(ready=False, reason="digest_stale", age_seconds=age)
        text = digest_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return DigestCheckResult(ready=False, reason=f"digest_io_error:{exc}")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(text)
            if not isinstance(payload, dict):
                raise ValueError("digest JSON root must be an object")
            for required in ("head_sha", "required_contexts", "architecture_red_lines"):
                if required not in payload:
                    raise ValueError(f"missing required key {required}")
            if not isinstance(payload["required_contexts"], list) or not isinstance(payload["architecture_red_lines"], dict):
                raise ValueError("required_contexts must be an array and architecture_red_lines must be an object")
            raw_sha = payload.get("head_sha")
            found_sha = raw_sha.strip() if isinstance(raw_sha, str) else ""
        except (json.JSONDecodeError, UnicodeError, ValueError, TypeError) as exc:
            return DigestCheckResult(ready=False, reason=f"digest_invalid_json:{type(exc).__name__}", age_seconds=age)
    else:
        m = _HEAD_SHA_RE.search(text)
        if not m:
            return DigestCheckResult(ready=False, reason="digest_head_sha_missing", age_seconds=age)
        found_sha = m.group(1)
    if not _FULL_SHA_RE.fullmatch(found_sha):
        return DigestCheckResult(ready=False, reason="digest_head_sha_invalid", head_sha=found_sha[:40], age_seconds=age)
    if not _FULL_SHA_RE.fullmatch(expected_main_sha.strip().lower()):
        return DigestCheckResult(ready=False, reason="expected_main_sha_invalid", head_sha=found_sha, age_seconds=age)
    if found_sha != expected_main_sha.strip().lower():
        return DigestCheckResult(ready=False, reason="digest_head_sha_mismatch", head_sha=found_sha, age_seconds=age)
    return DigestCheckResult(ready=True, reason="ok", head_sha=found_sha, age_seconds=age)


def wait_for_baseline_digest(
    digest_path: Path,
    *,
    expected_main_sha: str,
    timeout_seconds: Optional[int] = None,
    poll_interval_seconds: Optional[float] = None,
    max_age_seconds: Optional[int] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
    now_epoch_fn: Callable[[], float] = time.time,
    stop_requested_fn: Callable[[], bool] = lambda: False,
) -> DigestCheckResult:
    """Bounded wait for baseline_digest.md synchronization without holding release-train.lock."""
    eff_timeout = resolve_digest_wait_timeout_seconds(timeout_seconds)
    eff_poll = resolve_digest_poll_interval_seconds(poll_interval_seconds)
    eff_max_age = resolve_baseline_digest_max_age_seconds(max_age_seconds)
    deadline = clock_fn() + eff_timeout
    last = check_baseline_digest(
        digest_path,
        expected_main_sha=expected_main_sha,
        max_age_seconds=eff_max_age,
        now_epoch=now_epoch_fn(),
    )
    while not last.ready and not stop_requested_fn():
        remaining = deadline - clock_fn()
        if remaining <= 0:
            break
        sleep_fn(min(eff_poll, remaining))
        last = check_baseline_digest(
            digest_path,
            expected_main_sha=expected_main_sha,
            max_age_seconds=eff_max_age,
            now_epoch=now_epoch_fn(),
        )
    return last


def probe_endpoint_health(url: str, *, timeout_seconds: Optional[float] = None) -> bool:
    """Lightweight HTTP reachability probe (no account enumeration or cooldown duplication)."""
    eff_timeout = resolve_health_probe_timeout_seconds(timeout_seconds)
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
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

VALID_RETRY_CLASSES = frozenset({"progress", "idle", "immediate", "blocked_transient", "blocked_permanent", "recovery_required", "fatal"})
AIMBA_HEALTH_V1_PREFIX, AIMBA_HEALTH_V1_STATES = "[aimba-health-v1]", frozenset({"ready", "cycle_ok", "fatal"})
_HEX40_RE, _SCRIPTS_SHA_ENV_KEYS = re.compile(r"^[0-9a-f]{40}$"), ("AIMBA_SCRIPTS_SHA", "AIMBA_RELEASE_TRAIN_SCRIPTS_SHA")

def resolve_scripts_sha(*, script_path: Path | str | None = None, env: Mapping[str, str] | None = None) -> str:
    em = os.environ if env is None else env
    for k in _SCRIPTS_SHA_ENV_KEYS:
        v = (em.get(k) or "").strip().lower()
        if _HEX40_RE.fullmatch(v): return v
    h = Path(script_path if script_path is not None else __file__).resolve()
    for p in ([h.parents[2]] if len(h.parents) > 2 else []) + list(h.parents):
        if _HEX40_RE.fullmatch(p.name.lower()): return p.name.lower()
    return _signal_resolve_scripts_sha() if script_path is None else "unknown"

def emit_aimba_health_v1(state: str, *, scripts_sha: str | None = None, invocation_id: str | None = None, stream: Any = None) -> dict[str, Any]:
    if state not in AIMBA_HEALTH_V1_STATES: raise ValueError(f"invalid aimba-health-v1 state {state!r}")
    pl = {"schema_version": 1, "scripts_sha": (scripts_sha or "").strip() or resolve_scripts_sha(), "state": state, "invocation_id": (invocation_id or "").strip() or current_invocation_id()}
    print(f"{AIMBA_HEALTH_V1_PREFIX} {json.dumps(pl, sort_keys=True)}", file=(sys.stdout if stream is None else stream), flush=True)
    return pl

_NON_CYCLE_OK_ACTIONS = frozenset({
    "stop_requested",
    "wait_blocked_unchanged",
    "wait_idle_unchanged",
    "wait_idle",
    "work_identity_error",
    "wait_main_sync_pending",
    "wait_blocked:main_sync_blocked",
    "recovery_immediate",
})
_NON_CYCLE_OK_BLOCKERS = frozenset({
    "cancelled",
    "invalid_cycle_output",
    "unexpected_exit_code",
    "cycle_timeout",
})

def _classify_health_v1_cycle_end(fields: Mapping[str, Any]) -> Optional[str]:
    action = str(fields.get("action") or "")
    retry_class = str(fields.get("retry_class") or "")
    blocker_kind = str(fields.get("blocker_kind") or "")
    exit_code = fields.get("exit_code")
    if action == "stop_requested" or blocker_kind == "cancelled":
        return None
    if action == "fatal_exit" or retry_class == "fatal":
        return "fatal"
    if action == "recovery_immediate" or retry_class == "recovery_required":
        return None
    if action in _NON_CYCLE_OK_ACTIONS or action.startswith("health_wait:"):
        return None
    if exit_code == "none":
        return None
    if isinstance(exit_code, int) and not isinstance(exit_code, bool) and (exit_code < 0 or exit_code == 124 or exit_code >= 128):
        return None
    if blocker_kind in _NON_CYCLE_OK_BLOCKERS:
        return None
    return "cycle_ok"

def log_turbo_event(event: str, **fields: Any) -> None:
    print(f"[turbo] {' '.join([f'event={event}', *(f'{k}={v}' for k, v in fields.items())])}", file=sys.stdout, flush=True)
    if event in ("supervisor_start", "cycle_end"):
        state = "ready" if event == "supervisor_start" else _classify_health_v1_cycle_end(fields)
        if state is not None:
            emit_aimba_health_v1(state, scripts_sha=str(fields["scripts_sha"]) if fields.get("scripts_sha") else None, invocation_id=str(fields["invocation_id"]) if fields.get("invocation_id") else None)

def _is_transient_ejection(item: Any) -> bool: return isinstance(item, Mapping) and bool(item.get("transient"))
def _is_lock_contention_signal(reason_l: str, *, error_type: str = "", ejected: Sequence[Any] = ()) -> bool:
    if error_type in _LOCK_CONTENTION_ERROR_TYPES:
        return True
    if ejected or not reason_l:
        return False
    return any(pattern.search(reason_l) for pattern in _LOCK_CONTENTION_PATTERNS)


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
    if error_type == "TransientAuditError":
        return "blocked_transient", 60, "audit_transient_error"
    if error_type == "IntegrationAuditBlockedError":
        return "blocked_permanent", 300, "audit_blocked"
    norm_status = str(status or "").strip().lower()
    reason_l = str(blocking_reason or "").lower()
    if norm_status == "idle":
        return "idle", 120, "none"
    if _is_lock_contention_signal(reason_l, error_type=error_type, ejected=ejected):
        return "blocked_transient", 60, "lock_contention"
    if "batch_underfilled_waiting" in reason_l or norm_status == "waiting_for_batch_fill":
        return "blocked_transient", max(1, int(wait_seconds or 60)), "batch_underfilled_waiting"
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
    base = float(base_seconds)
    cap = float(max_seconds)
    if not (math.isfinite(base) and math.isfinite(cap)) or base <= 0 or cap <= 0 or base > cap:
        raise ValueError(
            f"invalid backoff bounds: base_seconds={base_seconds!r}, max_seconds={max_seconds!r}"
        )
    if streak <= 1:
        return min(base, cap)
    if base >= cap:
        return cap
    max_exp = math.ceil(math.log2(cap) - math.log2(base))
    exp = int(streak) - 1
    if exp >= max_exp:
        return cap
    try:
        return min(math.ldexp(base, exp), cap)
    except OverflowError:
        return cap


STALL_BREAKER_THRESHOLD_ENV = "AIMBA_STALL_BREAKER_THRESHOLD"
DEFAULT_STALL_BREAKER_THRESHOLD = 2
STALL_BREAKER_EXEMPT_BLOCKERS = frozenset({"ci_timeout", "rate_limit", "lock_contention"})
STALL_BREAKER_BOUNDED_THRESHOLDS: dict[str, int] = {"batch_underfilled_waiting": 30, "audit_transient_error": 10}


def _safe_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        num = float(value) if not isinstance(value, bool) else float("nan")
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, int(num))) if math.isfinite(num) else default


def resolve_stall_breaker_threshold(blocker_kind: str, *, poll_seconds: Any = 60) -> Optional[int]:
    if blocker_kind != "batch_underfilled_waiting":
        return STALL_BREAKER_BOUNDED_THRESHOLDS.get(blocker_kind)
    try:
        from _release_train_batch_floor import resolve_tail_drain_seconds
    except ImportError:
        from scripts.ci._release_train_batch_floor import resolve_tail_drain_seconds
    poll = _safe_int(poll_seconds, 60, 1, 3600)
    cap = _safe_int(os.environ.get("AIMBA_STALL_BREAKER_BATCH_FLOOR_MAX_THRESHOLD"), 120, 10, 360)
    return min(cap, max(STALL_BREAKER_BOUNDED_THRESHOLDS[blocker_kind], math.ceil(resolve_tail_drain_seconds() / poll) + 3))
_STALL_NOISE_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\bpid\s*[:=]?\s*\d+\b|(?:(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]):\d+|\b\d{10,13}\b", re.IGNORECASE)


def compute_stall_fingerprint(main_sha: str, branch_sha: str, blocker_kind: str, blocking_reason: str = "") -> str:
    """Return 16-hex SHA-256 stall fingerprint with volatile timestamp/PID/port noise stripped."""
    kind = str(blocker_kind or "").strip().lower()
    norm_reason = "" if kind == "audit_transient_error" else " ".join(_STALL_NOISE_RE.sub("", str(blocking_reason or "")).split()).lower()
    raw = "|".join((str(main_sha or "").strip().lower(), str(branch_sha or "").strip().lower(), kind, norm_reason))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class SameStateStallBreaker:
    """Circuit breaker tripping after `threshold` consecutive identical blocked_transient states."""

    def __init__(self, threshold: Optional[int] = None, *, env: Mapping[str, str] | None = None) -> None:
        raw_val: Any = threshold
        if raw_val is None:
            raw_str = ((os.environ if env is None else env).get(STALL_BREAKER_THRESHOLD_ENV) or "").strip()
            try:
                raw_val = int(raw_str, 10) if raw_str else DEFAULT_STALL_BREAKER_THRESHOLD
            except ValueError:
                raw_val = DEFAULT_STALL_BREAKER_THRESHOLD
        self.threshold = max(1, min(10, int(raw_val)))
        self.last_fp, self.streak, self.tripped = None, 0, False

    def record(self, fingerprint: str, *, threshold_override: Optional[int] = None) -> bool:
        effective_threshold = self.threshold if threshold_override is None else max(1, int(threshold_override))
        self.streak = self.streak + 1 if fingerprint == self.last_fp else 1
        self.last_fp = fingerprint
        self.tripped = self.streak >= effective_threshold
        return self.tripped

    def reset(self) -> None:
        self.last_fp, self.streak, self.tripped = None, 0, False


try:
    from scripts.ci._release_train_turbo_runtime import (
        DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS,
        DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS,
        DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES,
        DEFAULT_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS,
        DEFAULT_TURBO_STOP_GRACE_SECONDS,
        TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV,
        TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV,
        TURBO_CYCLE_TIMEOUT_SECONDS_ENV,
        TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV,
        TURBO_GIT_CLONE_TIMEOUT_SECONDS_ENV,
        TURBO_GIT_CMD_TIMEOUT_SECONDS_ENV,
        TURBO_HEALTH_PROBE_TIMEOUT_SECONDS_ENV,
        TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV,
        TURBO_POLL_INTERVAL_SECONDS_ENV,
        TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV,
        TURBO_STOP_GRACE_SECONDS_ENV,
        TURBO_SUBPROCESS_GRACE_SECONDS_ENV,
        RunCancelledError,
        UnreapedChildProcessError,
        _signal_resolve_scripts_sha,
        _terminate_remaining_process_group,
        current_invocation_id,
        drain_wakeup_pipe,
        parse_bounded_float_env,
        parse_bounded_int_env,
        parse_clamped_env,
        resolve_baseline_digest_max_age_seconds,
        resolve_bg_join_timeout_seconds,
        resolve_cycle_timeout_seconds,
        resolve_digest_poll_interval_seconds,
        resolve_digest_wait_timeout_seconds,
        resolve_git_clone_timeout_seconds,
        resolve_git_cmd_timeout_seconds,
        resolve_health_probe_timeout_seconds,
        resolve_max_captured_stdout_bytes,
        resolve_poll_interval_seconds,
        resolve_sigkill_reap_timeout_seconds,
        resolve_stop_grace_seconds,
        resolve_subprocess_grace_seconds,
        run_cycle_streaming,
        make_interruptible_sleep as _make_interruptible_sleep,
        run_interruptible_subprocess,
        run_managed_repo_git as _run_managed_repo_git,
        signal_process_graceful,
        signal_process_group,
    )
except ImportError:  # pragma: no cover
    from _release_train_turbo_runtime import (  # type: ignore[no-redef]
        DEFAULT_TURBO_BG_JOIN_TIMEOUT_SECONDS,
        DEFAULT_TURBO_CYCLE_TIMEOUT_SECONDS,
        DEFAULT_TURBO_MAX_CAPTURED_STDOUT_BYTES,
        DEFAULT_TURBO_SIGKILL_REAP_TIMEOUT_SECONDS,
        DEFAULT_TURBO_STOP_GRACE_SECONDS,
        TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV,
        TURBO_BG_JOIN_TIMEOUT_SECONDS_ENV,
        TURBO_CYCLE_TIMEOUT_SECONDS_ENV,
        TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV,
        TURBO_GIT_CLONE_TIMEOUT_SECONDS_ENV,
        TURBO_GIT_CMD_TIMEOUT_SECONDS_ENV,
        TURBO_HEALTH_PROBE_TIMEOUT_SECONDS_ENV,
        TURBO_MAX_CAPTURED_STDOUT_BYTES_ENV,
        TURBO_POLL_INTERVAL_SECONDS_ENV,
        TURBO_SIGKILL_REAP_TIMEOUT_SECONDS_ENV,
        TURBO_STOP_GRACE_SECONDS_ENV,
        TURBO_SUBPROCESS_GRACE_SECONDS_ENV,
        RunCancelledError,
        UnreapedChildProcessError,
        _signal_resolve_scripts_sha,
        _terminate_remaining_process_group,
        current_invocation_id,
        drain_wakeup_pipe,
        parse_bounded_float_env,
        parse_bounded_int_env,
        parse_clamped_env,
        resolve_baseline_digest_max_age_seconds,
        resolve_bg_join_timeout_seconds,
        resolve_cycle_timeout_seconds,
        resolve_digest_poll_interval_seconds,
        resolve_digest_wait_timeout_seconds,
        resolve_git_clone_timeout_seconds,
        resolve_git_cmd_timeout_seconds,
        resolve_health_probe_timeout_seconds,
        resolve_max_captured_stdout_bytes,
        resolve_poll_interval_seconds,
        resolve_sigkill_reap_timeout_seconds,
        resolve_stop_grace_seconds,
        resolve_subprocess_grace_seconds,
        run_cycle_streaming,
        make_interruptible_sleep as _make_interruptible_sleep,
        run_interruptible_subprocess,
        run_managed_repo_git as _run_managed_repo_git,
        signal_process_graceful,
        signal_process_group,
    )


def ensure_managed_target_repo(
    repo_slug: str,
    *,
    target_dir: Path | str | None = None,
    reference_repo: Path | str | None = None,
    remote_url: str | None = None,
    env: Mapping[str, str] | None = None,
    run_fn: Callable[..., Any] = subprocess.run,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
) -> Path:
    """Ensure a writable non-bare clone of `repo_slug` exists with authenticated HTTPS origin."""
    from scripts.ci.gh_transient_retry import run_git_clone_with_retry
    from scripts.ci.release_train_git_utils import managed_repo_lock
    from scripts.ci.release_train_github import build_github_git_env

    em = os.environ if env is None else env
    git_cmd_timeout = resolve_git_cmd_timeout_seconds(env=em)
    git_clone_timeout = resolve_git_clone_timeout_seconds(env=em)
    git_env = build_github_git_env(dict(em))

    def _run_git(cmd: Sequence[str], *, cwd: Optional[str] = None, timeout: float = git_cmd_timeout) -> Any:
        return _run_managed_repo_git(cmd, run_fn=run_fn, git_env=git_env, timeout=timeout, cwd=cwd, stop_requested_fn=stop_requested_fn)

    if target_dir is not None and str(target_dir).strip():
        dest = Path(target_dir)
    elif (em.get("AIMBA_SYNC_REPO_DIR") or "").strip():
        dest = Path(em["AIMBA_SYNC_REPO_DIR"].strip())
    else:
        dest = Path((em.get("AIMBA_STATE_DIR") or "/var/lib/aimba-release-train").strip() or "/var/lib/aimba-release-train") / "aimba-sync-repo"
    url = (remote_url or "").strip() or f"https://github.com/{repo_slug.strip()}.git"

    with managed_repo_lock(dest):
        need_clone = False
        if not dest.exists():
            need_clone = True
        elif not (dest / ".git").exists():
            shutil.rmtree(dest)
            need_clone = True
        else:
            chk = _run_git(["git", "rev-parse", "--is-bare-repository"], cwd=str(dest), timeout=git_cmd_timeout)
            bare_out = (chk.stdout or "").strip().lower()
            if chk.returncode == 0 and bare_out == "false":
                need_clone = False
            elif (chk.returncode == 0 and bare_out == "true") or (
                chk.returncode == 128 and "not a git repository" in (chk.stderr or "").lower()
            ):
                shutil.rmtree(dest)
                need_clone = True
            else:
                raise RuntimeError(f"git rev-parse failed for {dest} (rc={chk.returncode}): {(chk.stderr or '').strip()[:200]}")
        if need_clone:
            dest.parent.mkdir(parents=True, exist_ok=True)
            subargs: list[str] = ["clone"]
            raw_ref = reference_repo if reference_repo is not None else (em.get("AIMBA_GIT_REFERENCE_REPO") or "").strip()
            if raw_ref and Path(raw_ref).exists() and os.access(raw_ref, os.R_OK):
                subargs.extend(["--reference-if-able", str(raw_ref)])
            subargs.extend([url, str(dest)])

            def _do_clone(args: Sequence[str] = subargs) -> str:
                p = _run_git(["git", *args], timeout=git_clone_timeout)
                if p.returncode != 0:
                    raise RuntimeError(f"git clone {repo_slug} failed (rc={p.returncode}): {(p.stderr or '').strip()[:300]}")
                return p.stdout or ""

            run_git_clone_with_retry(subargs, _do_clone, sleep_fn=_make_interruptible_sleep(stop_requested_fn))
        cur = _run_git(["git", "remote", "get-url", "origin"], cwd=str(dest), timeout=git_cmd_timeout)
        if cur.returncode != 0 or (cur.stdout or "").strip() != url:
            p = _run_git(["git", "remote", "set-url", "origin", url], cwd=str(dest), timeout=git_cmd_timeout)
            if p.returncode != 0:
                raise RuntimeError(f"git remote set-url origin failed: {(p.stderr or '').strip()[:200]}")
    return dest


MAIN_SYNC_PASS_ACTIONS = frozenset({"in_sync", "already_synced", "merged", "branch_missing", "skipped_mid_relay_cherry_pick"})
MAIN_SYNC_WAIT_ACTIONS = frozenset({"pr_created", "pr_pending", "pr_updated", "lock_timeout", "snapshot_drifted"})


def _sanitize_error(exc: BaseException) -> str:
    from scripts.ci.release_train_status import _safe_error

    return _safe_error(str(exc))


def resolve_active_release_branch_for_cst_date(
    repo: str,
    cst_date: str,
    *,
    gh_cli_factory: Optional[Callable[..., Any]] = None,
) -> str:
    """Resolve active release branch for cst_date using carryover selection."""
    from scripts.ci.release_train_github import GitHubCLI
    from scripts.ci.release_train_phase2 import resolve_target_release_branch

    target_dt = dt.datetime.combine(
        dt.date.fromisoformat(cst_date), dt.time(12, 0), tzinfo=ZoneInfo("Asia/Shanghai"),
    )
    sel = resolve_target_release_branch(
        (gh_cli_factory or GitHubCLI)(repo, dry_run=True),
        release_date=None,
        now=target_dt,
    )
    return sel.today_branch


_RELEASE_PROTECTION_TTL_ENV = "AIMBA_RELEASE_PROTECTION_TTL_SECONDS"
_RELEASE_PROTECTION_CACHE_LOCK = threading.Lock()
_RELEASE_PROTECTION_CACHE: dict[tuple[str, str], tuple[float, tuple[str, ...], dict[str, Any]]] = {}


def _clear_release_protection_cache() -> None:
    """Clear the in-process release branch protection TTL cache (for tests)."""
    with _RELEASE_PROTECTION_CACHE_LOCK:
        _RELEASE_PROTECTION_CACHE.clear()


def _resolve_release_protection_ttl_seconds() -> float:
    return float(parse_clamped_env(_RELEASE_PROTECTION_TTL_ENV, 300.0, min_value=0.0, max_value=3600.0, log_prefix="[turbo]"))

def _handle_release_protection_error(active_release_branch: str, exc: BaseException) -> dict[str, Any]:
    safe_err = _sanitize_error(exc)
    log_turbo_event("release_protection_reconcile_error", branch=active_release_branch, error=type(exc).__name__)
    print(f"[turbo] WARNING: release branch protection reconcile failed for {active_release_branch}: {safe_err}", file=sys.stderr)
    return {"branch": active_release_branch, "status": "error", "error": safe_err}


def _reconcile_active_release_protection(
    repo: str,
    active_release_branch: str,
    repo_dir: Path | None,
    *,
    dry_run: bool = False,
    gh_cli_factory: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Reconcile release/* branch protection (strict=False, unlocked) before owner_gate/auto_merge."""
    if dry_run:
        return {"branch": active_release_branch, "status": "dry_run"}
    try:
        from scripts.ci.release_train_github import GitHubCLI
        from scripts.ci.release_train_selection import load_required_checks

        req_checks = load_required_checks(repo_dir)
        checks_key = tuple(req_checks)
        ttl = _resolve_release_protection_ttl_seconds()
        max_entries = parse_bounded_int_env("AIMBA_RELEASE_PROTECTION_CACHE_MAX_ENTRIES", 64, min_value=1, max_value=1024)
        cache_key = (repo.lower(), active_release_branch)
        if ttl > 0.0:
            now = time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                entry = _RELEASE_PROTECTION_CACHE.get(cache_key)
                if entry is not None and (now - entry[0]) < ttl and entry[1] == checks_key:
                    return {**entry[2], "cached": True}
        gh = (gh_cli_factory or GitHubCLI)(repo, dry_run=False)
        if not gh.branch_exists(active_release_branch):
            log_turbo_event("release_protection_skipped", branch=active_release_branch, reason="branch_missing")
            return {"branch": active_release_branch, "status": "skipped_missing"}
        gh.reconcile_integration_release_protection(active_release_branch, req_checks, locked=False)
        log_turbo_event("release_protection_reconciled", branch=active_release_branch, strict=False, locked=False)
        result: dict[str, Any] = {"branch": active_release_branch, "status": "reconciled", "strict": False, "locked": False}
        if ttl > 0.0:
            now = time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                if cache_key not in _RELEASE_PROTECTION_CACHE and len(_RELEASE_PROTECTION_CACHE) >= max_entries:
                    for k in [k for k, v in _RELEASE_PROTECTION_CACHE.items() if (now - v[0]) >= ttl]:
                        del _RELEASE_PROTECTION_CACHE[k]
                    while len(_RELEASE_PROTECTION_CACHE) >= max_entries:
                        oldest = min(_RELEASE_PROTECTION_CACHE.items(), key=lambda kv: kv[1][0])[0]
                        del _RELEASE_PROTECTION_CACHE[oldest]
                _RELEASE_PROTECTION_CACHE[cache_key] = (now, checks_key, dict(result))
        return result
    except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
        raise
    except Exception as exc:
        return _handle_release_protection_error(active_release_branch, exc)


def _retarget_rollover_prs_if_needed(
    repo: str, active_release_branch: str, *, dry_run: bool = False,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]] = None,
    gh_cli_factory: Optional[Callable[..., Any]] = None,
) -> Any:
    """Fail-closed rollover retarget from yesterday's release branch to active_release_branch."""
    try:
        if retarget_rollover_fn is not None:
            return retarget_rollover_fn(repo, active_release_branch)
        from scripts.ci.release_train_github import GitHubCLI
        from scripts.ci.release_train_integration import retarget_rollover_open_prs

        gh = (gh_cli_factory or GitHubCLI)(repo, dry_run=dry_run)
        res = retarget_rollover_open_prs(gh, active_release_branch, dry_run=dry_run)
        log_turbo_event("rollover_retarget", branch=active_release_branch, old_base=res.get("old_base"), status=res.get("status"), checked_bases=len(res.get("checked_bases") or ()), retargeted=len(res.get("retargeted") or ()), failed=len(res.get("failed") or ()), truncated=int(res.get("truncated_count") or 0), comment_failed=int(res.get("comment_failed") or 0), reason=(res.get("audit") or {}).get("reason") or res.get("status"))
        return res
    except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
        raise
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("rollover_retarget_error", branch=active_release_branch, error=type(exc).__name__)
        msg = "gh_unauthenticated" if any(m in safe_err for m in ("GH_TOKEN", "gh auth login", "not logged into")) else safe_err
        print(f"[turbo] WARNING: rollover PR retarget failed for {active_release_branch}: {msg}", file=sys.stderr)
        return {"new_base": active_release_branch, "status": "error", "error": safe_err, "retargeted": [], "failed": []}


def _ensure_repo_for_pre_cycle(
    repo: str, branch: str, summary: dict[str, Any], *,
    ensure_repo_fn: Optional[Callable[..., Path]], stop_requested_fn: Optional[Callable[[], bool]],
) -> Optional[Path]:
    try:
        return ensure_managed_target_repo(repo, stop_requested_fn=stop_requested_fn) if ensure_repo_fn is None else ensure_repo_fn(repo)
    except InterruptedError:
        raise
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        summary["main_sync"] = {"action": "repo_init_failed", "error": safe_err}
        summary["main_sync_blocked"] = True
        summary["main_sync_wait_mode"] = "permanent"
        log_turbo_event("main_sync_error", branch=branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: managed target repo setup failed: {safe_err}", file=sys.stderr)
        return None


def run_pre_cycle_governance_hooks(
    *, repo: str, cst_date: str, eval_cmd: str | None = None, repo_dir: Path | str | None = None,
    max_prs_per_cycle: int | None = None, time_budget_seconds: float | int | None = None,
    main_sync_fn: Optional[Callable[..., Any]] = None,
    owner_gate_fn: Optional[Callable[..., Any]] = None, ensure_repo_fn: Optional[Callable[..., Path]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None, run_main_sync: bool = True, run_owner_gate: bool = True,
    run_release_protection: Optional[bool] = None,
    active_release_branch: Optional[str] = None,
    resolve_branch_fn: Optional[Callable[[str, str], str]] = None,
    reconcile_protection_fn: Optional[Callable[[str, str, Optional[Path]], Any]] = None,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]] = None,
    allow_rollover_retarget: bool = True,
    auto_squash_merge: Optional[bool] = None,
    session_db: Path | str | None = None,
    session_verifier: Optional[Callable[[dict[str, str], str], tuple[bool, str]]] = None,
    gh_cli_factory: Optional[Callable[..., Any]] = None,
    gh_run_fn: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    ref_update_lock_path: Path | str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run Module B (main->release sync) then Module A (initial-PR Owner gate) with fault isolation."""
    _stopped = lambda: stop_requested_fn is not None and bool(stop_requested_fn())
    resolved_eval_cmd = (eval_cmd or "").strip()
    fallback_branch = f"release/{cst_date}"
    try:
        if active_release_branch is not None:
            resolved_branch = str(active_release_branch).strip()
            if not resolved_branch:
                raise ValueError("active_release_branch must be a non-empty string")
        elif resolve_branch_fn is not None:
            resolved_branch = str(resolve_branch_fn(repo, cst_date) or "").strip()
            if not resolved_branch:
                raise ValueError("resolve_branch_fn returned empty active_release_branch")
        elif ensure_repo_fn is None and main_sync_fn is None and owner_gate_fn is None:
            resolved_branch = str(resolve_active_release_branch_for_cst_date(repo, cst_date, gh_cli_factory=gh_cli_factory) or "").strip()
            if not resolved_branch:
                raise ValueError("carryover branch resolution returned empty active_release_branch")
        else:
            resolved_branch = fallback_branch
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("branch_resolve_error", branch=fallback_branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: carryover branch resolution failed: {safe_err}", file=sys.stderr)
        return {
            "active_release_branch": fallback_branch,
            "main_sync": {"action": "branch_resolve_failed", "error": safe_err},
            "owner_gate": None,
            "main_sync_blocked": True,
            "main_sync_wait_mode": "permanent",
        }
    active_release_branch = resolved_branch
    sync_repo_dir: Optional[Path] = Path(repo_dir) if (repo_dir is not None and str(repo_dir).strip()) else None
    summary: dict[str, Any] = {
        "active_release_branch": active_release_branch, "main_sync": None, "owner_gate": None,
        "release_protection": None, "rollover_retarget": None,
        "main_sync_blocked": False, "main_sync_wait_mode": "none",
    }

    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=active_release_branch, stage="before_repo_init")
        return summary

    if sync_repo_dir is None and (ensure_repo_fn is not None or (run_main_sync and main_sync_fn is None) or (run_owner_gate and owner_gate_fn is None)):
        sync_repo_dir = _ensure_repo_for_pre_cycle(repo, active_release_branch, summary, ensure_repo_fn=ensure_repo_fn, stop_requested_fn=stop_requested_fn)

    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=active_release_branch, stage="before_main_sync")
        return summary

    if run_main_sync and not summary["main_sync_blocked"]:
        try:
            eff_main_sync_fn = main_sync_fn
            uses_default_main_sync = eff_main_sync_fn is None
            if eff_main_sync_fn is None:
                from scripts.ci.release_train_main_sync import sync_main_to_active_release
                eff_main_sync_fn = sync_main_to_active_release
            sync_kwargs: dict[str, Any] = {
                "repo": repo, "repo_dir": sync_repo_dir,
                "active_release_branch": active_release_branch, "eval_cmd": resolved_eval_cmd,
            }
            if uses_default_main_sync and gh_run_fn is not None:
                sync_kwargs["gh_run_fn"] = gh_run_fn
            sync_res = eff_main_sync_fn(**sync_kwargs)
            action = getattr(sync_res, "action", str(sync_res))
            pr_num = getattr(sync_res, "pr_number", None)
            summary["main_sync"] = {"action": action, "pr_number": pr_num}
            blocked = action not in MAIN_SYNC_PASS_ACTIONS
            summary["main_sync_blocked"] = blocked
            summary["main_sync_wait_mode"] = "waiting" if action in MAIN_SYNC_WAIT_ACTIONS else ("permanent" if blocked else "none")
            log_turbo_event("main_sync", branch=active_release_branch, action=action, pr_number=pr_num, blocked=blocked, wait_mode=summary["main_sync_wait_mode"], detail=getattr(sync_res, "detail", ""))
        except (InterruptedError, RunCancelledError, UnreapedChildProcessError):
            raise
        except Exception as exc:
            safe_err = _sanitize_error(exc)
            summary["main_sync"] = {"action": "error", "error": safe_err}
            summary["main_sync_blocked"] = True
            summary["main_sync_wait_mode"] = "permanent"
            log_turbo_event("main_sync_error", branch=active_release_branch, error=type(exc).__name__)
            print(f"[turbo] WARNING: main_sync hook failed: {safe_err}", file=sys.stderr)

    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=active_release_branch, stage="before_owner_gate")
        return summary
    should_reconcile_protection = (
        bool(run_release_protection)
        if run_release_protection is not None
        else (
            reconcile_protection_fn is not None
            or (run_main_sync and sync_repo_dir is not None and (main_sync_fn is None or owner_gate_fn is None))
        )
    )
    if not summary["main_sync_blocked"] and should_reconcile_protection:
        if reconcile_protection_fn is not None:
            try:
                summary["release_protection"] = reconcile_protection_fn(repo, active_release_branch, sync_repo_dir)
            except Exception as exc:
                summary["release_protection"] = _handle_release_protection_error(active_release_branch, exc)
        else:
            summary["release_protection"] = _reconcile_active_release_protection(
                repo, active_release_branch, sync_repo_dir, dry_run=dry_run,
                gh_cli_factory=gh_cli_factory,
            )
    from scripts.ci._release_train_integration_helpers import _is_rollover_retarget_blocking, _should_run_rollover_retarget
    if _should_run_rollover_retarget(
        allow_rollover_retarget=allow_rollover_retarget, summary=summary, active_release_branch=active_release_branch,
        fallback_branch=fallback_branch, retarget_rollover_fn=retarget_rollover_fn, run_main_sync=run_main_sync,
        sync_repo_dir=sync_repo_dir, main_sync_fn=main_sync_fn, owner_gate_fn=owner_gate_fn,
    ):
        rr_res = _retarget_rollover_prs_if_needed(
            repo, active_release_branch, dry_run=dry_run, retarget_rollover_fn=retarget_rollover_fn,
            gh_cli_factory=gh_cli_factory,
        )
        summary["rollover_retarget"] = rr_res
        if _is_rollover_retarget_blocking(rr_res, has_custom_fn=retarget_rollover_fn is not None):
            summary["main_sync_blocked"] = True
            summary["main_sync_wait_mode"] = "blocked"
            summary["owner_gate"] = {"action": "owner_gate_skipped_rollover_retarget_failed"}
            return summary
    if not run_owner_gate or summary["main_sync_blocked"]:
        if run_owner_gate and summary["main_sync_blocked"] and summary["owner_gate"] is None:
            summary["owner_gate"] = {"action": "owner_gate_skipped_main_sync_blocked"}
        return summary
    if sync_repo_dir is None:
        summary["owner_gate"] = {"action": "owner_gate_skipped_no_repo_dir"}
        log_turbo_event("owner_gate_skipped", branch=active_release_branch, reason="no_repo_dir")
    else:
        try:
            gate_kwargs: dict[str, Any] = {
                "repo": repo, "active_release_branch": active_release_branch,
                "eval_cmd": resolved_eval_cmd, "repo_root": sync_repo_dir,
            }
            if max_prs_per_cycle is not None:
                gate_kwargs["max_prs_per_cycle"] = max_prs_per_cycle
            if time_budget_seconds is not None:
                gate_kwargs["time_budget_seconds"] = time_budget_seconds

            def _resolve_auto_squash() -> bool:
                if auto_squash_merge is not None:
                    return bool(auto_squash_merge)
                from scripts.ci._release_train_auto_merge import is_auto_squash_merge_enabled
                return is_auto_squash_merge_enabled(default=True)

            def _resolve_verifier() -> Any:
                if session_verifier is not None:
                    return session_verifier
                from scripts.ci._release_train_auto_merge import resolve_default_session_verifier
                return resolve_default_session_verifier(repo, session_db=session_db)

            if owner_gate_fn is None:
                from scripts.ci.owner_gate_state import default_attempt_state_path
                from scripts.ci.pr_owner_gate import scan_release_prs_for_owner_gate
                owner_gate_fn = scan_release_prs_for_owner_gate
                gate_kwargs.update(
                    attempt_state_path=default_attempt_state_path(),
                    max_prs_per_cycle=max_prs_per_cycle,
                    time_budget_seconds=time_budget_seconds,
                    session_db=session_db,
                    auto_squash_merge=_resolve_auto_squash(),
                    session_verifier=_resolve_verifier(),
                )
                if dry_run:
                    gate_kwargs["dry_run"] = True
                sig = inspect.signature(owner_gate_fn)
                has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            else:
                sig = inspect.signature(owner_gate_fn)
                has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
                if "auto_squash_merge" in sig.parameters:
                    gate_kwargs["auto_squash_merge"] = _resolve_auto_squash()
                if "session_verifier" in sig.parameters or has_var_kw:
                    gate_kwargs["session_verifier"] = _resolve_verifier()
                if "session_db" in sig.parameters or (session_db is not None and has_var_kw):
                    gate_kwargs["session_db"] = session_db
                if dry_run and "dry_run" in sig.parameters:
                    gate_kwargs["dry_run"] = True
            if stop_requested_fn is not None and ("stop_requested_fn" in sig.parameters or has_var_kw):
                gate_kwargs["stop_requested_fn"] = stop_requested_fn
            if ref_update_lock_path is not None and ("ref_update_lock_path" in sig.parameters or has_var_kw):
                gate_kwargs["ref_update_lock_path"] = ref_update_lock_path
            from scripts.ci.owner_gate_state import VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK
            gate_actions = list(owner_gate_fn(**gate_kwargs))
            gate_items: list[dict[str, Any]] = []
            bug_count = transient_rollback_count = auto_merged_count = auto_merge_refused_count = attempt_recorded_count = stale_rerun_count = 0
            for a in gate_actions:
                act = getattr(a, "action", str(a))
                vcls = getattr(a, "verdict_classification", "")
                stale_rerun_count += int(getattr(a, "stale_reruns", 0))
                item: dict[str, Any] = {"pr": getattr(a, "pr_number", None), "action": act}
                if getattr(a, "is_bug", False):
                    bug_count += 1
                    item.update(verdict=getattr(a, "verdict", ""), verdict_classification=vcls, is_bug=True, bug_code=getattr(a, "bug_code", ""))
                elif vcls == VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK:
                    transient_rollback_count += 1
                    item.update(verdict_classification=vcls, is_bug=False)
                if act == "auto_merged":
                    auto_merged_count += 1
                elif act in ("auto_merge_refused", "auto_merge_attestation_abort"):
                    auto_merge_refused_count += 1
                elif act == "attempt_already_recorded":
                    attempt_recorded_count += 1
                gate_items.append(item)
            summary["owner_gate"] = gate_items
            summary["owner_gate_stats"] = {"auto_merged": auto_merged_count, "stale_reruns": stale_rerun_count}
            log_turbo_event(
                "owner_gate", branch=active_release_branch, scanned=len(gate_actions),
                protocol_bugs=bug_count, transient_rollbacks=transient_rollback_count,
                auto_merged=auto_merged_count, auto_merge_refused=auto_merge_refused_count,
                attempt_already_recorded=attempt_recorded_count, stale_reruns=stale_rerun_count,
            )
            if bug_count:
                print(
                    f"[turbo] ERROR [PROTOCOL_BUG]: owner_gate detected {bug_count} PR(s) with verdict=UNKNOWN (classification=bug)",
                    file=sys.stderr,
                )
        except Exception as exc:
            safe_err = _sanitize_error(exc)
            summary["owner_gate"] = {"action": "error", "error": safe_err}
            log_turbo_event("owner_gate_error", branch=active_release_branch, error=type(exc).__name__)
            print(f"[turbo] WARNING: owner_gate hook failed: {safe_err}", file=sys.stderr)

    return summary
