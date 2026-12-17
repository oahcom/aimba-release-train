"""Private stdlib-only helpers for release_train_turbo retry classification and cycle parsing."""
from __future__ import annotations

import codecs, datetime as dt, inspect, json, math, os, re, selectors, shutil, signal, subprocess, sys, threading, time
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
        return DigestCheckResult(ready=False, reason="digest_head_sha_mismatch", head_sha=found_sha, age_seconds=age)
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

def log_turbo_event(event: str, **fields: Any) -> None:
    print(f"[turbo] {' '.join([f'event={event}', *(f'{k}={v}' for k, v in fields.items())])}", file=sys.stdout, flush=True)
    if event in ("supervisor_start", "cycle_end"):
        state = "ready" if event == "supervisor_start" else ("fatal" if (fields.get("action") == "fatal_exit" or fields.get("retry_class") == "fatal") else "cycle_ok")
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
    if error_type == "IntegrationAuditBlockedError":
        return "blocked_permanent", 300, "audit_blocked"
    norm_status = str(status or "").strip().lower()
    reason_l = str(blocking_reason or "").lower()
    if norm_status == "idle":
        return "idle", 120, "none"
    if _is_lock_contention_signal(reason_l, error_type=error_type, ejected=ejected):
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


def parse_bounded_float_env(
    env_name: str,
    default: float,
    *,
    min_value: float = 0.0,
    max_value: float,
    strict_min: bool = True,
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve a finite bounded float from explicit value or env (fail-closed)."""
    if explicit is not None:
        if isinstance(explicit, bool):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number")
        try:
            val = float(explicit)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number") from exc
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = float(default)
        else:
            try:
                val = float(raw)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be a finite number") from exc
    if not math.isfinite(val):
        raise ValueError(f"invalid {env_name}={val!r}: must be finite")
    if (val <= min_value) if strict_min else (val < min_value):
        op = ">" if strict_min else ">="
        raise ValueError(f"invalid {env_name}={val!r}: must be {op} {min_value}")
    if val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be <= {max_value}")
    return val


def parse_bounded_int_env(
    env_name: str,
    default: int,
    *,
    min_value: int = 1,
    max_value: int,
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve a bounded integer from explicit value or env (fail-closed)."""
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be an integer")
        val = explicit
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = int(default)
        else:
            try:
                val = int(raw, 10)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be an integer") from exc
    if val < min_value or val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be in [{min_value}, {max_value}]")
    return val


try:
    from scripts.ci.release_train_signal_guard import RunCancelledError, current_invocation_id, resolve_scripts_sha as _signal_resolve_scripts_sha, signal_process_graceful
except ImportError:  # pragma: no cover
    from release_train_signal_guard import RunCancelledError, current_invocation_id, resolve_scripts_sha as _signal_resolve_scripts_sha, signal_process_graceful  # type: ignore[no-redef]

DEFAULT_TURBO_STOP_GRACE_SECONDS = 30.0
TURBO_STOP_GRACE_SECONDS_ENV = "AIMBA_TURBO_STOP_GRACE_SECONDS"


def resolve_stop_grace_seconds(explicit: Optional[float] = None) -> float:
    """Resolve turbo stop grace seconds: env enforces [5.0, 120.0]; explicit allows >= 0.0 for unit tests."""
    if explicit is not None:
        return parse_bounded_float_env(
            TURBO_STOP_GRACE_SECONDS_ENV,
            DEFAULT_TURBO_STOP_GRACE_SECONDS,
            min_value=0.0,
            max_value=120.0,
            strict_min=False,
            explicit=explicit,
        )
    return parse_bounded_float_env(
        TURBO_STOP_GRACE_SECONDS_ENV,
        DEFAULT_TURBO_STOP_GRACE_SECONDS,
        min_value=5.0,
        max_value=120.0,
        strict_min=False,
    )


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
    stop_grace_seconds: Optional[float] = None,
    poll_interval_seconds: float = 0.1,
) -> tuple[int, str, str]:
    """Run a single cycle in its own session, inheriting stderr and tee-streaming stdout."""
    eff_grace = resolve_stop_grace_seconds(stop_grace_seconds)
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
        stop_deadline = time.monotonic() + max(0.0, eff_grace)
        signal_process_graceful(proc, signal.SIGTERM)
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
                    stop_deadline = time.monotonic() + max(0.0, eff_grace)
                    signal_process_graceful(proc, signal.SIGTERM)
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
                stop_deadline = time.monotonic() + max(0.0, eff_grace)
                signal_process_graceful(proc, signal.SIGTERM)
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
            signal_process_graceful(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=max(0.0, eff_grace))
            except subprocess.TimeoutExpired:
                signal_process_group(proc, signal.SIGKILL)
                proc.wait()
            reaped = True
        set_active_proc(None)
        remaining_grace = (
            max(0.0, stop_deadline - time.monotonic())
            if stop_deadline is not None
            else max(0.0, eff_grace)
        )
        _terminate_remaining_process_group(pgid, grace_seconds=remaining_grace)
    return returncode, "".join(stdout_chunks), ""


def run_interruptible_subprocess(
    argv: Sequence[str],
    *,
    input_text: str = "",
    timeout_seconds: float = 7200.0,
    env: Optional[Mapping[str, str]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    poll_interval: float = 0.25,
    grace_seconds: float = 2.0,
    shutdown_deadline_fn: Optional[Callable[[], Optional[float]]] = None,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group, aborting promptly via SIGTERM->SIGKILL on stop_requested_fn."""
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before subprocess launch")
    proc = subprocess.Popen(
        list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=None if env is None else dict(env), start_new_session=True,
    )
    eff_limit = float(timeout_seconds) if (timeout_seconds is not None and float(timeout_seconds) > 0) else 7200.0
    deadline = time.monotonic() + eff_limit
    first = True
    try:
        while True:
            if stop_requested_fn is not None and stop_requested_fn():
                raise InterruptedError("stop requested during subprocess execution")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(list(argv), eff_limit)
            try:
                out, err = proc.communicate(input=input_text if first else None, timeout=min(poll_interval, remaining))
                return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
            except subprocess.TimeoutExpired:
                first = False
    except BaseException:
        signal_process_group(proc, signal.SIGTERM)
        wait_grace = max(0.05, float(grace_seconds))
        if shutdown_deadline_fn is not None:
            shared_deadline = shutdown_deadline_fn()
            if shared_deadline is not None:
                wait_grace = max(0.01, min(wait_grace, shared_deadline - time.monotonic()))
        try:
            proc.wait(timeout=wait_grace)
        except subprocess.TimeoutExpired:
            signal_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        _terminate_remaining_process_group(proc.pid, grace_seconds=0.2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        raise


def ensure_managed_target_repo(
    repo_slug: str,
    *,
    target_dir: Path | str | None = None,
    reference_repo: Path | str | None = None,
    remote_url: str | None = None,
    env: Mapping[str, str] | None = None,
    run_fn: Callable[..., Any] = subprocess.run,
) -> Path:
    """Ensure a writable non-bare clone of `repo_slug` exists with authenticated HTTPS origin."""
    from scripts.ci.gh_transient_retry import run_git_clone_with_retry
    from scripts.ci.release_train_git_utils import managed_repo_lock
    from scripts.ci.release_train_github import build_github_git_env

    em = os.environ if env is None else env
    git_env = build_github_git_env(dict(em))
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
            chk = run_fn(["git", "rev-parse", "--is-bare-repository"], cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env)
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
                p = run_fn(["git", *args], capture_output=True, text=True, timeout=300, check=False, env=git_env)
                if p.returncode != 0:
                    raise RuntimeError(f"git clone {repo_slug} failed (rc={p.returncode}): {(p.stderr or '').strip()[:300]}")
                return p.stdout or ""

            run_git_clone_with_retry(subargs, _do_clone)
        cur = run_fn(["git", "remote", "get-url", "origin"], cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env)
        if cur.returncode != 0 or (cur.stdout or "").strip() != url:
            p = run_fn(["git", "remote", "set-url", "origin", url], cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env)
            if p.returncode != 0:
                raise RuntimeError(f"git remote set-url origin failed: {(p.stderr or '').strip()[:200]}")
    return dest


MAIN_SYNC_PASS_ACTIONS = frozenset({"in_sync", "already_synced", "merged", "branch_missing"})
MAIN_SYNC_WAIT_ACTIONS = frozenset({"pr_created", "pr_pending", "pr_updated", "lock_timeout", "snapshot_drifted"})


def _sanitize_error(exc: BaseException) -> str:
    from scripts.ci.release_train_status import _safe_error

    return _safe_error(str(exc))


def resolve_active_release_branch_for_cst_date(repo: str, cst_date: str) -> str:
    """Resolve active release branch for cst_date using carryover selection."""
    from scripts.ci.release_train_github import GitHubCLI
    from scripts.ci.release_train_phase2 import resolve_target_release_branch

    target_dt = dt.datetime.combine(
        dt.date.fromisoformat(cst_date), dt.time(12, 0), tzinfo=ZoneInfo("Asia/Shanghai"),
    )
    sel = resolve_target_release_branch(
        GitHubCLI(repo, dry_run=True),
        release_date=None,
        now=target_dt,
    )
    return sel.today_branch


_RELEASE_PROTECTION_CACHE_LOCK = threading.Lock()
_RELEASE_PROTECTION_CACHE: dict[tuple[str, str], tuple[float, tuple[str, ...], dict[str, Any]]] = {}
_RELEASE_PROTECTION_TTL_ENV = "AIMBA_RELEASE_PROTECTION_TTL_SECONDS"
def _clear_release_protection_cache() -> None:
    with _RELEASE_PROTECTION_CACHE_LOCK:
        _RELEASE_PROTECTION_CACHE.clear()
def _release_protection_ttl() -> float:
    raw = os.environ.get(_RELEASE_PROTECTION_TTL_ENV, "").strip()
    try:
        val = float(raw) if raw else 300.0
    except ValueError:
        return 300.0
    return min(3600.0, max(0.0, val)) if math.isfinite(val) else 300.0
def _reconcile_active_release_protection(repo: str, active_release_branch: str, repo_dir: Path | None, *, dry_run: bool = False) -> dict[str, Any]:
    """Reconcile release/* branch protection (strict=False, unlocked) before owner_gate/auto_merge."""
    if dry_run:
        return {"branch": active_release_branch, "status": "dry_run"}
    try:
        from scripts.ci.release_train_github import GitHubCLI
        from scripts.ci.release_train_selection import load_required_checks
        ttl, key, req_checks, checks_key = _release_protection_ttl(), (repo.lower(), active_release_branch), None, None
        if ttl > 0.0:
            req_checks = load_required_checks(repo_dir)
            checks_key, now = tuple(req_checks), time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                hit = _RELEASE_PROTECTION_CACHE.get(key)
                if hit is not None and now - hit[0] < ttl and hit[1] == checks_key:
                    return {**hit[2], "cached": True}
        gh = GitHubCLI(repo, dry_run=False)
        if not gh.branch_exists(active_release_branch):
            log_turbo_event("release_protection_skipped", branch=active_release_branch, reason="branch_missing")
            return {"branch": active_release_branch, "status": "skipped_missing"}
        if req_checks is None:
            req_checks = load_required_checks(repo_dir)
        gh.reconcile_integration_release_protection(active_release_branch, req_checks, locked=False)
        log_turbo_event("release_protection_reconciled", branch=active_release_branch, strict=False, locked=False)
        res = {"branch": active_release_branch, "status": "reconciled", "strict": False, "locked": False}
        if ttl > 0.0 and checks_key is not None:
            stored_at = time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                if key not in _RELEASE_PROTECTION_CACHE and len(_RELEASE_PROTECTION_CACHE) >= 64:
                    for ck in [k for k, (ts, _, _) in _RELEASE_PROTECTION_CACHE.items() if stored_at - ts >= ttl]:
                        _RELEASE_PROTECTION_CACHE.pop(ck, None)
                    while len(_RELEASE_PROTECTION_CACHE) >= 64:
                        _RELEASE_PROTECTION_CACHE.pop(min(_RELEASE_PROTECTION_CACHE, key=lambda k: _RELEASE_PROTECTION_CACHE[k][0]), None)
                _RELEASE_PROTECTION_CACHE[key] = (stored_at, checks_key, dict(res))
        return res
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("release_protection_reconcile_error", branch=active_release_branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: release branch protection reconcile failed for {active_release_branch}: {safe_err}", file=sys.stderr)
        return {"branch": active_release_branch, "status": "error", "error": safe_err}


def _retarget_rollover_prs_if_needed(
    repo: str, active_release_branch: str, *, dry_run: bool = False,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]] = None,
) -> Any:
    """Fail-closed rollover retarget from yesterday's release branch to active_release_branch."""
    try:
        if retarget_rollover_fn is not None:
            return retarget_rollover_fn(repo, active_release_branch)
        from scripts.ci.release_train_github import GitHubCLI
        from scripts.ci.release_train_integration import retarget_rollover_open_prs

        res = retarget_rollover_open_prs(GitHubCLI(repo, dry_run=dry_run), active_release_branch, dry_run=dry_run)
        log_turbo_event("rollover_retarget", branch=active_release_branch, old_base=res.get("old_base"), status=res.get("status"), checked_bases=len(res.get("checked_bases") or ()), retargeted=len(res.get("retargeted") or ()), failed=len(res.get("failed") or ()), reason=(res.get("audit") or {}).get("reason") or res.get("status"))
        return res
    except RunCancelledError:
        raise
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("rollover_retarget_error", branch=active_release_branch, error=type(exc).__name__)
        msg = "gh_unauthenticated" if any(m in safe_err for m in ("GH_TOKEN", "gh auth login", "not logged into")) else safe_err
        print(f"[turbo] WARNING: rollover PR retarget failed for {active_release_branch}: {msg}", file=sys.stderr)
        return {"new_base": active_release_branch, "status": "error", "error": safe_err, "retargeted": [], "failed": []}


def run_pre_cycle_governance_hooks(
    *, repo: str, cst_date: str, eval_cmd: str | None = None, repo_dir: Path | str | None = None,
    max_prs_per_cycle: int | None = None, time_budget_seconds: float | int | None = None,
    main_sync_fn: Optional[Callable[..., Any]] = None, owner_gate_fn: Optional[Callable[..., Any]] = None,
    ensure_repo_fn: Optional[Callable[..., Path]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None, run_main_sync: bool = True, run_owner_gate: bool = True,
    run_release_protection: Optional[bool] = None,
    active_release_branch: Optional[str] = None, resolve_branch_fn: Optional[Callable[[str, str], str]] = None,
    reconcile_protection_fn: Optional[Callable[[str, str, Optional[Path]], Any]] = None,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]] = None, allow_rollover_retarget: bool = True,
    auto_squash_merge: Optional[bool] = None, session_db: Path | str | None = None,
    session_verifier: Optional[Callable[[dict[str, str], str], tuple[bool, str]]] = None, dry_run: bool = False,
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
            resolved_branch = str(resolve_active_release_branch_for_cst_date(repo, cst_date) or "").strip()
            if not resolved_branch:
                raise ValueError("carryover branch resolution returned empty active_release_branch")
        else:
            resolved_branch = fallback_branch
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("branch_resolve_error", branch=fallback_branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: carryover branch resolution failed: {safe_err}", file=sys.stderr)
        return {"active_release_branch": fallback_branch, "main_sync": {"action": "branch_resolve_failed", "error": safe_err},
                "owner_gate": None, "main_sync_blocked": True, "main_sync_wait_mode": "permanent"}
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
        try:
            if ensure_repo_fn is None:
                ensure_repo_fn = ensure_managed_target_repo
            sync_repo_dir = ensure_repo_fn(repo)
        except Exception as exc:
            safe_err = _sanitize_error(exc)
            summary["main_sync"] = {"action": "repo_init_failed", "error": safe_err}
            summary["main_sync_blocked"] = True
            summary["main_sync_wait_mode"] = "permanent"
            log_turbo_event("main_sync_error", branch=active_release_branch, error=type(exc).__name__)
            print(f"[turbo] WARNING: managed target repo setup failed: {safe_err}", file=sys.stderr)

    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=active_release_branch, stage="before_main_sync")
        return summary

    if run_main_sync and not summary["main_sync_blocked"]:
        try:
            if main_sync_fn is None:
                from scripts.ci.release_train_main_sync import sync_main_to_active_release
                main_sync_fn = sync_main_to_active_release
            sync_res = main_sync_fn(repo=repo, repo_dir=sync_repo_dir, active_release_branch=active_release_branch, eval_cmd=resolved_eval_cmd)
            action = getattr(sync_res, "action", str(sync_res))
            pr_num = getattr(sync_res, "pr_number", None)
            summary["main_sync"] = {"action": action, "pr_number": pr_num}
            blocked = action not in MAIN_SYNC_PASS_ACTIONS
            summary["main_sync_blocked"] = blocked
            summary["main_sync_wait_mode"] = "waiting" if action in MAIN_SYNC_WAIT_ACTIONS else ("permanent" if blocked else "none")
            log_turbo_event("main_sync", branch=active_release_branch, action=action, pr_number=pr_num, blocked=blocked, wait_mode=summary["main_sync_wait_mode"])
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
    should_reconcile = (
        (reconcile_protection_fn is not None or (sync_repo_dir is not None and run_main_sync and (main_sync_fn is None or owner_gate_fn is None)))
        if run_release_protection is None else (bool(run_release_protection) and (reconcile_protection_fn is not None or sync_repo_dir is not None))
    )
    if not summary["main_sync_blocked"] and should_reconcile:
        if reconcile_protection_fn is not None:
            try:
                summary["release_protection"] = reconcile_protection_fn(repo, active_release_branch, sync_repo_dir)
            except Exception as exc:
                safe_err = _sanitize_error(exc)
                log_turbo_event("release_protection_reconcile_error", branch=active_release_branch, error=type(exc).__name__)
                print(f"[turbo] WARNING: release branch protection reconcile failed for {active_release_branch}: {safe_err}", file=sys.stderr)
                summary["release_protection"] = {"branch": active_release_branch, "status": "error", "error": safe_err}
        else:
            summary["release_protection"] = _reconcile_active_release_protection(repo, active_release_branch, sync_repo_dir, dry_run=dry_run)
    if allow_rollover_retarget and not summary["main_sync_blocked"] and active_release_branch == fallback_branch and (
        retarget_rollover_fn is not None or (sync_repo_dir is not None and run_main_sync and (main_sync_fn is None or (run_owner_gate and owner_gate_fn is None)))
    ):
        rr_res = _retarget_rollover_prs_if_needed(repo, active_release_branch, dry_run=dry_run, retarget_rollover_fn=retarget_rollover_fn)
        summary["rollover_retarget"] = rr_res
        if isinstance(rr_res, dict) and (rr_res.get("status") in {"partial_failure", "refused_not_ancestor"} or (rr_res.get("status") == "error" and (retarget_rollover_fn is not None or not any(m in str(rr_res.get("error") or "") for m in ("GH_TOKEN", "gh auth login", "not logged into"))))):
            summary["main_sync_blocked"] = True
            summary["main_sync_wait_mode"] = "blocked"
            summary["owner_gate"] = {"action": "owner_gate_skipped_rollover_retarget_failed"}
            return summary
    if not run_owner_gate:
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
            if owner_gate_fn is None:
                from scripts.ci._release_train_auto_merge import (
                    is_auto_squash_merge_enabled,
                    resolve_default_session_verifier,
                )
                from scripts.ci.owner_gate_state import default_attempt_state_path
                from scripts.ci.pr_owner_gate import scan_release_prs_for_owner_gate
                owner_gate_fn = scan_release_prs_for_owner_gate
                gate_kwargs["attempt_state_path"] = default_attempt_state_path()
                gate_kwargs["max_prs_per_cycle"] = max_prs_per_cycle
                gate_kwargs["time_budget_seconds"] = time_budget_seconds
                gate_kwargs["session_db"] = session_db
                gate_kwargs["auto_squash_merge"] = (
                    bool(auto_squash_merge)
                    if auto_squash_merge is not None
                    else is_auto_squash_merge_enabled(default=True)
                )
                gate_kwargs["session_verifier"] = (
                    session_verifier
                    if session_verifier is not None
                    else resolve_default_session_verifier(repo, session_db=session_db)
                )
                if dry_run:
                    gate_kwargs["dry_run"] = True
            else:
                sig_custom = inspect.signature(owner_gate_fn)
                has_custom_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_custom.parameters.values())
                if "auto_squash_merge" in sig_custom.parameters:
                    from scripts.ci._release_train_auto_merge import is_auto_squash_merge_enabled
                    gate_kwargs["auto_squash_merge"] = (
                        bool(auto_squash_merge)
                        if auto_squash_merge is not None
                        else is_auto_squash_merge_enabled(default=True)
                    )
                if "session_verifier" in sig_custom.parameters or has_custom_var_kw:
                    from scripts.ci._release_train_auto_merge import resolve_default_session_verifier
                    gate_kwargs["session_verifier"] = (
                        session_verifier
                        if session_verifier is not None
                        else resolve_default_session_verifier(repo, session_db=session_db)
                    )
                if "session_db" in sig_custom.parameters or (session_db is not None and has_custom_var_kw):
                    gate_kwargs["session_db"] = session_db
                if dry_run and "dry_run" in sig_custom.parameters:
                    gate_kwargs["dry_run"] = True
            if stop_requested_fn is not None:
                sig = inspect.signature(owner_gate_fn)
                if "stop_requested_fn" in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()):
                    gate_kwargs["stop_requested_fn"] = stop_requested_fn
            from scripts.ci.owner_gate_state import VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK
            gate_actions = list(owner_gate_fn(**gate_kwargs))
            summary["owner_gate"] = [
                {
                    "pr": getattr(a, "pr_number", None),
                    "action": getattr(a, "action", str(a)),
                    **(
                        {
                            "verdict": getattr(a, "verdict", ""),
                            "verdict_classification": getattr(a, "verdict_classification", ""),
                            "is_bug": True,
                            "bug_code": getattr(a, "bug_code", ""),
                        }
                        if getattr(a, "is_bug", False)
                        else (
                            {
                                "verdict_classification": getattr(a, "verdict_classification", ""),
                                "is_bug": False,
                            }
                            if getattr(a, "verdict_classification", "") == VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK
                            else {}
                        )
                    ),
                }
                for a in gate_actions
            ]
            bug_count = sum(1 for a in gate_actions if getattr(a, "is_bug", False))
            transient_rollback_count = sum(
                1 for a in gate_actions
                if not getattr(a, "is_bug", False)
                and getattr(a, "verdict_classification", "") == VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK
            )
            auto_merged_count = sum(1 for a in gate_actions if getattr(a, "action", "") == "auto_merged")
            auto_merge_refused_count = sum(
                1 for a in gate_actions
                if getattr(a, "action", "") in ("auto_merge_refused", "auto_merge_attestation_abort")
            )
            attempt_recorded_count = sum(
                1 for a in gate_actions
                if getattr(a, "action", "") == "attempt_already_recorded"
            )
            log_turbo_event(
                "owner_gate",
                branch=active_release_branch,
                scanned=len(gate_actions),
                protocol_bugs=bug_count,
                transient_rollbacks=transient_rollback_count,
                auto_merged=auto_merged_count,
                auto_merge_refused=auto_merge_refused_count,
                attempt_already_recorded=attempt_recorded_count,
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
