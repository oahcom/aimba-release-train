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
    digest_path: Path, *, expected_main_sha: str,
    max_age_seconds: int = BASELINE_DIGEST_MAX_AGE_SECONDS, now_epoch: Optional[float] = None,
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
    digest_path: Path, *, expected_main_sha: str, timeout_seconds: int = 180,
    poll_interval_seconds: float = 5.0, sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic, now_epoch_fn: Callable[[], float] = time.time,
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
    *, bridge_urls: Sequence[str] = (), so_mcp_url: str = "",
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


def _classify_blocked_outcome(reason_l: str, ejected: Sequence[Any], partial_batch: bool) -> tuple[str, int, str]:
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
    *, status: str, promoted: bool, main_before: str = "", main_after: str = "",
    partial_batch: bool = False, ejected: Sequence[Any] = (), blocking_reason: str = "",
    error_type: str = "", wait_seconds: Optional[int] = None, has_tx_checkpoint: bool = False,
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
    exit_code: int, summary: Mapping[str, Any], *, has_tx: bool,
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
        raise ValueError(f"invalid backoff bounds: base_seconds={base_seconds!r}, max_seconds={max_seconds!r}")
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
    env_name: str, default: float, *, min_value: float = 0.0, max_value: float,
    strict_min: bool = True, explicit: Optional[float] = None,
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
    env_name: str, default: int, *, min_value: int = 1, max_value: int,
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
    from scripts.ci.release_train_signal_guard import (
        RunCancelledError, _close_stream_quietly, _communicate_cancellable,
        current_invocation_id, resolve_scripts_sha as _signal_resolve_scripts_sha,
        signal_process_graceful, signal_process_group,
        terminate_process_group, terminate_remaining_process_group,
    )
except ImportError:  # pragma: no cover
    from release_train_signal_guard import (  # type: ignore[no-redef]
        RunCancelledError, _close_stream_quietly, _communicate_cancellable,
        current_invocation_id, resolve_scripts_sha as _signal_resolve_scripts_sha,
        signal_process_graceful, signal_process_group,
        terminate_process_group, terminate_remaining_process_group,
    )

DEFAULT_TURBO_STOP_GRACE_SECONDS = 30.0
TURBO_STOP_GRACE_SECONDS_ENV = "AIMBA_TURBO_STOP_GRACE_SECONDS"
_terminate_remaining_process_group = terminate_remaining_process_group


def resolve_stop_grace_seconds(explicit: Optional[float] = None) -> float:
    """Resolve turbo stop grace seconds: env enforces [5.0, 120.0]; explicit allows >= 0.0 for unit tests."""
    return parse_bounded_float_env(
        TURBO_STOP_GRACE_SECONDS_ENV, DEFAULT_TURBO_STOP_GRACE_SECONDS,
        min_value=0.0 if explicit is not None else 5.0, max_value=120.0, strict_min=False, explicit=explicit,
    )


def run_cycle_streaming(
    full_cmd: Sequence[str], *, set_active_proc: Callable[[Optional[subprocess.Popen[Any]]], None],
    is_stop_requested: Callable[[], bool], stop_grace_seconds: Optional[float] = None,
    poll_interval_seconds: float = 0.1, wakeup_rfd: Optional[int] = None,
) -> tuple[int, str, str]:
    """Run a single cycle in its own session, inheriting stderr and tee-streaming stdout."""
    eff_grace = resolve_stop_grace_seconds(stop_grace_seconds)
    proc = subprocess.Popen(list(full_cmd), stdout=subprocess.PIPE, stderr=None, bufsize=0, start_new_session=True)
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

    def _drain_fd(fd_num: int) -> None:
        while True:
            try:
                if not os.read(fd_num, 1024):
                    break
            except (BlockingIOError, InterruptedError, OSError):
                break

    def _next_wait() -> Optional[float]:
        nonlocal stop_deadline
        if stop_deadline is None and is_stop_requested():
            stop_deadline = time.monotonic() + max(0.0, eff_grace)
            signal_process_graceful(proc, signal.SIGTERM)
        if stop_deadline is None:
            return poll_interval_seconds
        remaining = stop_deadline - time.monotonic()
        return None if remaining <= 0 else min(poll_interval_seconds, remaining)

    try:
        if proc.stdout is not None:
            fd = proc.stdout.fileno()
            sel.register(fd, selectors.EVENT_READ, "stdout")
            if wakeup_rfd is not None:
                try:
                    sel.register(wakeup_rfd, selectors.EVENT_READ, "wakeup")
                except (OSError, ValueError):
                    pass
            while True:
                wait_t = _next_wait()
                if wait_t is None:
                    break
                events = sel.select(timeout=wait_t)
                if not events:
                    continue
                eof = False
                for key, _mask in events:
                    if key.data == "wakeup":
                        _drain_fd(int(key.fileobj))
                        if stop_deadline is None and is_stop_requested():
                            stop_deadline = time.monotonic() + max(0.0, eff_grace)
                            signal_process_graceful(proc, signal.SIGTERM)
                        continue
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        tail = decoder.decode(b"", final=True)
                        if tail:
                            sys.stdout.write(tail)
                            sys.stdout.flush()
                            stdout_chunks.append(tail)
                        eof = True
                        break
                    text = decoder.decode(chunk)
                    if text:
                        sys.stdout.write(text)
                        sys.stdout.flush()
                        stdout_chunks.append(text)
                if eof:
                    break
        while True:
            wait_t = _next_wait()
            if wait_t is None:
                signal_process_group(proc, signal.SIGKILL)
                returncode = proc.wait()
                break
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
        terminate_remaining_process_group(pgid, grace_seconds=remaining_grace)
    return returncode, "".join(stdout_chunks), ""


def run_interruptible_subprocess(
    argv: Sequence[str], *, input_text: str = "", timeout_seconds: float = 7200.0,
    env: Optional[Mapping[str, str]] = None, stop_requested_fn: Optional[Callable[[], bool]] = None,
    poll_interval: float = 0.25, grace_seconds: float = 2.0,
    shutdown_deadline_fn: Optional[Callable[[], Optional[float]]] = None,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group, aborting promptly via SIGTERM->SIGKILL on stop_requested_fn."""
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before subprocess launch")
    proc = subprocess.Popen(
        list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=False, env=None if env is None else dict(env), start_new_session=True,
    )
    eff_limit = float(timeout_seconds) if (timeout_seconds is not None and float(timeout_seconds) > 0) else 7200.0
    input_bytes = input_text.encode("utf-8") if input_text else b""
    stop_ev = _StopCallbackEvent(stop_requested_fn) if stop_requested_fn is not None else None
    try:
        out, err = _communicate_cancellable(
            proc, argv, input_bytes=input_bytes, timeout_val=eff_limit, active_guard=None,
            cancel_event=stop_ev, poll_interval=poll_interval, allow_during_cleanup=False,  # type: ignore[arg-type]
        )
        return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
    except BaseException as exc:
        wait_grace = max(0.05, float(grace_seconds))
        if shutdown_deadline_fn is not None:
            shared_deadline = shutdown_deadline_fn()
            if shared_deadline is not None:
                wait_grace = max(0.01, min(wait_grace, shared_deadline - time.monotonic()))
        terminate_process_group(proc, pgid=proc.pid, grace_seconds=wait_grace)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            _close_stream_quietly(stream)
        if isinstance(exc, RunCancelledError):
            raise InterruptedError("stop requested during subprocess execution") from exc
        raise


class _StopCallbackEvent:
    """Minimal Event-compatible adapter backed by a stop_requested_fn callback."""

    def __init__(self, fn: Callable[[], bool]) -> None:
        self._fn = fn

    def is_set(self) -> bool:
        return bool(self._fn())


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


MAIN_SYNC_PASS_ACTIONS = frozenset({"in_sync", "already_synced", "merged", "branch_missing", "skipped_mid_relay_cherry_pick"})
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


_RELEASE_PROTECTION_TTL_ENV = "AIMBA_RELEASE_PROTECTION_TTL_SECONDS"
_DEFAULT_RELEASE_PROTECTION_TTL_SECONDS = 300.0
_MAX_RELEASE_PROTECTION_TTL_SECONDS = 3600.0
_MAX_RELEASE_PROTECTION_CACHE_ENTRIES = 64
_RELEASE_PROTECTION_CACHE_LOCK = threading.Lock()
_RELEASE_PROTECTION_CACHE: dict[tuple[str, str], tuple[float, tuple[str, ...], dict[str, Any]]] = {}


def _clear_release_protection_cache() -> None:
    """Clear the in-process release branch protection TTL cache (for tests)."""
    with _RELEASE_PROTECTION_CACHE_LOCK:
        _RELEASE_PROTECTION_CACHE.clear()


def _resolve_release_protection_ttl_seconds() -> float:
    raw = (os.environ.get(_RELEASE_PROTECTION_TTL_ENV) or "").strip()
    if not raw:
        return _DEFAULT_RELEASE_PROTECTION_TTL_SECONDS
    try:
        val = float(raw)
    except ValueError:
        return _DEFAULT_RELEASE_PROTECTION_TTL_SECONDS
    return min(_MAX_RELEASE_PROTECTION_TTL_SECONDS, max(0.0, val)) if math.isfinite(val) else _DEFAULT_RELEASE_PROTECTION_TTL_SECONDS


def _handle_release_protection_error(active_release_branch: str, exc: BaseException) -> dict[str, Any]:
    safe_err = _sanitize_error(exc)
    log_turbo_event("release_protection_reconcile_error", branch=active_release_branch, error=type(exc).__name__)
    print(f"[turbo] WARNING: release branch protection reconcile failed for {active_release_branch}: {safe_err}", file=sys.stderr)
    return {"branch": active_release_branch, "status": "error", "error": safe_err}


def _reconcile_active_release_protection(
    repo: str, active_release_branch: str, repo_dir: Path | None, *, dry_run: bool = False,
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
        cache_key = (repo.lower(), active_release_branch)
        if ttl > 0.0:
            now = time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                entry = _RELEASE_PROTECTION_CACHE.get(cache_key)
                if entry is not None and (now - entry[0]) < ttl and entry[1] == checks_key:
                    return {**entry[2], "cached": True}
        gh = GitHubCLI(repo, dry_run=False)
        if not gh.branch_exists(active_release_branch):
            log_turbo_event("release_protection_skipped", branch=active_release_branch, reason="branch_missing")
            return {"branch": active_release_branch, "status": "skipped_missing"}
        gh.reconcile_integration_release_protection(active_release_branch, req_checks, locked=False)
        log_turbo_event("release_protection_reconciled", branch=active_release_branch, strict=False, locked=False)
        result: dict[str, Any] = {"branch": active_release_branch, "status": "reconciled", "strict": False, "locked": False}
        if ttl > 0.0:
            now = time.monotonic()
            with _RELEASE_PROTECTION_CACHE_LOCK:
                if cache_key not in _RELEASE_PROTECTION_CACHE and len(_RELEASE_PROTECTION_CACHE) >= _MAX_RELEASE_PROTECTION_CACHE_ENTRIES:
                    for k in [k for k, v in _RELEASE_PROTECTION_CACHE.items() if (now - v[0]) >= ttl]:
                        del _RELEASE_PROTECTION_CACHE[k]
                    if len(_RELEASE_PROTECTION_CACHE) >= _MAX_RELEASE_PROTECTION_CACHE_ENTRIES:
                        oldest = min(_RELEASE_PROTECTION_CACHE.items(), key=lambda kv: kv[1][0])[0]
                        del _RELEASE_PROTECTION_CACHE[oldest]
                _RELEASE_PROTECTION_CACHE[cache_key] = (now, checks_key, dict(result))
        return result
    except Exception as exc:
        return _handle_release_protection_error(active_release_branch, exc)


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
        print(f"[turbo] WARNING: rollover PR retarget failed for {active_release_branch}: {safe_err}", file=sys.stderr)
        return {"new_base": active_release_branch, "status": "error", "error": safe_err, "retargeted": [], "failed": []}


def _resolve_hook_release_branch(
    repo: str, cst_date: str, *, active_release_branch: Optional[str] = None,
    resolve_branch_fn: Optional[Callable[[str, str], str]] = None, has_custom_hooks: bool = False,
) -> tuple[str, Optional[dict[str, Any]]]:
    fallback = f"release/{cst_date}"
    try:
        if active_release_branch is not None:
            resolved = str(active_release_branch).strip()
            if not resolved:
                raise ValueError("active_release_branch must be a non-empty string")
            return resolved, None
        if resolve_branch_fn is not None:
            resolved = str(resolve_branch_fn(repo, cst_date) or "").strip()
            if not resolved:
                raise ValueError("resolve_branch_fn returned empty active_release_branch")
            return resolved, None
        if not has_custom_hooks:
            resolved = str(resolve_active_release_branch_for_cst_date(repo, cst_date) or "").strip()
            if not resolved:
                raise ValueError("carryover branch resolution returned empty active_release_branch")
            return resolved, None
        return fallback, None
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        log_turbo_event("branch_resolve_error", branch=fallback, error=type(exc).__name__)
        print(f"[turbo] WARNING: carryover branch resolution failed: {safe_err}", file=sys.stderr)
        return fallback, {
            "active_release_branch": fallback,
            "main_sync": {"action": "branch_resolve_failed", "error": safe_err},
            "owner_gate": None, "main_sync_blocked": True, "main_sync_wait_mode": "permanent",
        }


def _resolve_hook_repo_dir(
    repo: str, branch: str, repo_dir: Path | str | None, *,
    ensure_repo_fn: Optional[Callable[..., Path]], need_default_repo: bool, summary: dict[str, Any],
) -> Optional[Path]:
    sync_dir: Optional[Path] = Path(repo_dir) if (repo_dir is not None and str(repo_dir).strip()) else None
    if sync_dir is not None or (ensure_repo_fn is None and not need_default_repo):
        return sync_dir
    try:
        return (ensure_repo_fn or ensure_managed_target_repo)(repo)
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        summary["main_sync"] = {"action": "repo_init_failed", "error": safe_err}
        summary["main_sync_blocked"] = True
        summary["main_sync_wait_mode"] = "permanent"
        log_turbo_event("main_sync_error", branch=branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: managed target repo setup failed: {safe_err}", file=sys.stderr)
        return None


def _run_main_sync_step(
    repo: str, branch: str, sync_repo_dir: Optional[Path], resolved_eval_cmd: str,
    main_sync_fn: Optional[Callable[..., Any]], summary: dict[str, Any],
) -> None:
    try:
        fn = main_sync_fn
        if fn is None:
            from scripts.ci.release_train_main_sync import sync_main_to_active_release
            fn = sync_main_to_active_release
        sync_res = fn(repo=repo, repo_dir=sync_repo_dir, active_release_branch=branch, eval_cmd=resolved_eval_cmd)
        action = getattr(sync_res, "action", str(sync_res))
        pr_num = getattr(sync_res, "pr_number", None)
        blocked = action not in MAIN_SYNC_PASS_ACTIONS
        wait_mode = "waiting" if action in MAIN_SYNC_WAIT_ACTIONS else ("permanent" if blocked else "none")
        summary.update({"main_sync": {"action": action, "pr_number": pr_num}, "main_sync_blocked": blocked, "main_sync_wait_mode": wait_mode})
        log_turbo_event("main_sync", branch=branch, action=action, pr_number=pr_num, blocked=blocked, wait_mode=wait_mode)
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        summary.update({"main_sync": {"action": "error", "error": safe_err}, "main_sync_blocked": True, "main_sync_wait_mode": "permanent"})
        log_turbo_event("main_sync_error", branch=branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: main_sync hook failed: {safe_err}", file=sys.stderr)


def _run_release_protection_step(
    repo: str, branch: str, sync_repo_dir: Optional[Path], *,
    reconcile_protection_fn: Optional[Callable[[str, str, Optional[Path]], Any]], dry_run: bool,
) -> dict[str, Any]:
    if reconcile_protection_fn is None:
        return _reconcile_active_release_protection(repo, branch, sync_repo_dir, dry_run=dry_run)
    try:
        return reconcile_protection_fn(repo, branch, sync_repo_dir)
    except Exception as exc:
        return _handle_release_protection_error(branch, exc)


def _run_rollover_retarget_step(
    repo: str, branch: str, *, dry_run: bool,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]], summary: dict[str, Any],
) -> bool:
    """Run rollover retarget and fail-closed on partial_failure, refused_not_ancestor, or error (including auth errors)."""
    rr_res = _retarget_rollover_prs_if_needed(repo, branch, dry_run=dry_run, retarget_rollover_fn=retarget_rollover_fn)
    summary["rollover_retarget"] = rr_res
    if isinstance(rr_res, dict) and rr_res.get("status") in {"partial_failure", "refused_not_ancestor", "error"}:
        summary["main_sync_blocked"] = True
        summary["main_sync_wait_mode"] = "blocked"
        summary["owner_gate"] = {"action": "owner_gate_skipped_rollover_retarget_failed"}
        return False
    return True


def _build_owner_gate_call(
    *, repo: str, branch: str, resolved_eval_cmd: str, sync_repo_dir: Path,
    owner_gate_fn: Optional[Callable[..., Any]], max_prs_per_cycle: int | None,
    time_budget_seconds: float | int | None, auto_squash_merge: Optional[bool],
    session_db: Path | str | None, session_verifier: Optional[Callable[[dict[str, str], str], tuple[bool, str]]],
    stop_requested_fn: Optional[Callable[[], bool]], dry_run: bool,
) -> tuple[Callable[..., Any], dict[str, Any]]:
    gate_kwargs: dict[str, Any] = {
        "repo": repo, "active_release_branch": branch,
        "eval_cmd": resolved_eval_cmd, "repo_root": sync_repo_dir,
    }
    if max_prs_per_cycle is not None:
        gate_kwargs["max_prs_per_cycle"] = max_prs_per_cycle
    if time_budget_seconds is not None:
        gate_kwargs["time_budget_seconds"] = time_budget_seconds
    if owner_gate_fn is None:
        from scripts.ci._release_train_auto_merge import is_auto_squash_merge_enabled, resolve_default_session_verifier
        from scripts.ci.owner_gate_state import default_attempt_state_path
        from scripts.ci.pr_owner_gate import scan_release_prs_for_owner_gate
        owner_gate_fn = scan_release_prs_for_owner_gate
        gate_kwargs.update({
            "attempt_state_path": default_attempt_state_path(), "max_prs_per_cycle": max_prs_per_cycle,
            "time_budget_seconds": time_budget_seconds, "session_db": session_db,
            "auto_squash_merge": bool(auto_squash_merge) if auto_squash_merge is not None else is_auto_squash_merge_enabled(default=True),
            "session_verifier": session_verifier if session_verifier is not None else resolve_default_session_verifier(repo, session_db=session_db),
        })
        if dry_run:
            gate_kwargs["dry_run"] = True
    else:
        params = inspect.signature(owner_gate_fn).parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if "auto_squash_merge" in params:
            from scripts.ci._release_train_auto_merge import is_auto_squash_merge_enabled
            gate_kwargs["auto_squash_merge"] = bool(auto_squash_merge) if auto_squash_merge is not None else is_auto_squash_merge_enabled(default=True)
        if "session_verifier" in params or has_varkw:
            from scripts.ci._release_train_auto_merge import resolve_default_session_verifier
            gate_kwargs["session_verifier"] = session_verifier if session_verifier is not None else resolve_default_session_verifier(repo, session_db=session_db)
        if "session_db" in params or (session_db is not None and has_varkw):
            gate_kwargs["session_db"] = session_db
        if dry_run and "dry_run" in params:
            gate_kwargs["dry_run"] = True
    if stop_requested_fn is not None:
        params = inspect.signature(owner_gate_fn).parameters
        if "stop_requested_fn" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            gate_kwargs["stop_requested_fn"] = stop_requested_fn
    return owner_gate_fn, gate_kwargs


def _format_owner_gate_actions(branch: str, gate_actions: Sequence[Any]) -> list[dict[str, Any]]:
    from scripts.ci.owner_gate_state import VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK
    formatted: list[dict[str, Any]] = []
    counts = {"bug": 0, "tr": 0, "merged": 0, "refused": 0, "recorded": 0}
    for a in gate_actions:
        entry: dict[str, Any] = {"pr": getattr(a, "pr_number", None), "action": getattr(a, "action", str(a))}
        vc = getattr(a, "verdict_classification", "")
        if getattr(a, "is_bug", False):
            counts["bug"] += 1
            entry.update({"verdict": getattr(a, "verdict", ""), "verdict_classification": vc, "is_bug": True, "bug_code": getattr(a, "bug_code", "")})
        elif vc == VERDICT_CLASSIFICATION_TRANSIENT_ROLLBACK:
            counts["tr"] += 1
            entry.update({"verdict_classification": vc, "is_bug": False})
        act = entry["action"]
        if act == "auto_merged":
            counts["merged"] += 1
        elif act in ("auto_merge_refused", "auto_merge_attestation_abort"):
            counts["refused"] += 1
        elif act == "attempt_already_recorded":
            counts["recorded"] += 1
        formatted.append(entry)
    log_turbo_event(
        "owner_gate", branch=branch, scanned=len(gate_actions),
        protocol_bugs=counts["bug"], transient_rollbacks=counts["tr"],
        auto_merged=counts["merged"], auto_merge_refused=counts["refused"],
        attempt_already_recorded=counts["recorded"],
    )
    if counts["bug"]:
        print(f"[turbo] ERROR [PROTOCOL_BUG]: owner_gate detected {counts['bug']} PR(s) with verdict=UNKNOWN (classification=bug)", file=sys.stderr)
    return formatted


def run_owner_gate_hook(
    *, repo: str, cst_date: str, active_release_branch: Optional[str] = None,
    eval_cmd: str | None = None, repo_dir: Path | str | None = None,
    max_prs_per_cycle: int | None = None, time_budget_seconds: float | int | None = None,
    owner_gate_fn: Optional[Callable[..., Any]] = None, ensure_repo_fn: Optional[Callable[..., Path]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None, auto_squash_merge: Optional[bool] = None,
    session_db: Path | str | None = None,
    session_verifier: Optional[Callable[[dict[str, str], str], tuple[bool, str]]] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run Module A (Owner gate) directly for background execution without duplicating pre-cycle hooks."""
    branch = (active_release_branch or "").strip() or f"release/{cst_date}"
    summary: dict[str, Any] = {"active_release_branch": branch, "owner_gate": None}
    if stop_requested_fn is not None and bool(stop_requested_fn()):
        log_turbo_event("pre_cycle_stopped", branch=branch, stage="before_owner_gate")
        return summary
    sync_repo_dir = _resolve_hook_repo_dir(
        repo, branch, repo_dir, ensure_repo_fn=ensure_repo_fn,
        need_default_repo=(owner_gate_fn is None), summary=summary,
    )
    if sync_repo_dir is None:
        summary["owner_gate"] = {"action": "owner_gate_skipped_no_repo_dir"}
        log_turbo_event("owner_gate_skipped", branch=branch, reason="no_repo_dir")
        return summary
    try:
        fn, gate_kwargs = _build_owner_gate_call(
            repo=repo, branch=branch, resolved_eval_cmd=(eval_cmd or "").strip(),
            sync_repo_dir=sync_repo_dir, owner_gate_fn=owner_gate_fn,
            max_prs_per_cycle=max_prs_per_cycle, time_budget_seconds=time_budget_seconds,
            auto_squash_merge=auto_squash_merge, session_db=session_db,
            session_verifier=session_verifier, stop_requested_fn=stop_requested_fn, dry_run=dry_run,
        )
        summary["owner_gate"] = _format_owner_gate_actions(branch, list(fn(**gate_kwargs)))
    except Exception as exc:
        safe_err = _sanitize_error(exc)
        summary["owner_gate"] = {"action": "error", "error": safe_err}
        log_turbo_event("owner_gate_error", branch=branch, error=type(exc).__name__)
        print(f"[turbo] WARNING: owner_gate hook failed: {safe_err}", file=sys.stderr)
    return summary


def run_pre_cycle_governance_hooks(
    *, repo: str, cst_date: str, eval_cmd: str | None = None, repo_dir: Path | str | None = None,
    max_prs_per_cycle: int | None = None, time_budget_seconds: float | int | None = None,
    main_sync_fn: Optional[Callable[..., Any]] = None,
    owner_gate_fn: Optional[Callable[..., Any]] = None, ensure_repo_fn: Optional[Callable[..., Path]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None, run_main_sync: bool = True, run_owner_gate: bool = True,
    run_release_protection: Optional[bool] = None,
    active_release_branch: Optional[str] = None, resolve_branch_fn: Optional[Callable[[str, str], str]] = None,
    reconcile_protection_fn: Optional[Callable[[str, str, Optional[Path]], Any]] = None,
    retarget_rollover_fn: Optional[Callable[[str, str], Any]] = None, allow_rollover_retarget: bool = True,
    auto_squash_merge: Optional[bool] = None, session_db: Path | str | None = None,
    session_verifier: Optional[Callable[[dict[str, str], str], tuple[bool, str]]] = None, dry_run: bool = False,
) -> dict[str, Any]:
    """Run Module B (main->release sync), branch protection, rollover retarget, and optionally Module A (Owner gate)."""
    _stopped = lambda: stop_requested_fn is not None and bool(stop_requested_fn())
    fallback_branch = f"release/{cst_date}"
    branch, err_summary = _resolve_hook_release_branch(
        repo, cst_date, active_release_branch=active_release_branch,
        resolve_branch_fn=resolve_branch_fn,
        has_custom_hooks=any(fn is not None for fn in (ensure_repo_fn, main_sync_fn, owner_gate_fn)),
    )
    if err_summary is not None:
        return err_summary
    summary: dict[str, Any] = {
        "active_release_branch": branch, "main_sync": None, "owner_gate": None, "release_protection": None,
        "rollover_retarget": None, "main_sync_blocked": False, "main_sync_wait_mode": "none",
    }
    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=branch, stage="before_repo_init")
        return summary
    need_default_repo = (run_main_sync and main_sync_fn is None) or (run_owner_gate and owner_gate_fn is None)
    sync_repo_dir = _resolve_hook_repo_dir(
        repo, branch, repo_dir, ensure_repo_fn=ensure_repo_fn, need_default_repo=need_default_repo, summary=summary,
    )
    if sync_repo_dir is not None:
        summary["repo_dir"] = str(sync_repo_dir)
    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=branch, stage="before_main_sync")
        return summary
    if run_main_sync and not summary["main_sync_blocked"]:
        _run_main_sync_step(repo, branch, sync_repo_dir, (eval_cmd or "").strip(), main_sync_fn, summary)
    if _stopped():
        log_turbo_event("pre_cycle_stopped", branch=branch, stage="before_owner_gate")
        return summary
    should_reconcile_protection = (
        bool(run_release_protection) if run_release_protection is not None else (
            reconcile_protection_fn is not None or (run_main_sync and sync_repo_dir is not None and (main_sync_fn is None or owner_gate_fn is None))
        )
    )
    if not summary["main_sync_blocked"] and should_reconcile_protection:
        summary["release_protection"] = _run_release_protection_step(
            repo, branch, sync_repo_dir, reconcile_protection_fn=reconcile_protection_fn, dry_run=dry_run,
        )
    if allow_rollover_retarget and not summary["main_sync_blocked"] and branch == fallback_branch and (
        retarget_rollover_fn is not None
        or (run_main_sync and sync_repo_dir is not None and (main_sync_fn is None or owner_gate_fn is None))
    ):
        if not _run_rollover_retarget_step(repo, branch, dry_run=dry_run, retarget_rollover_fn=retarget_rollover_fn, summary=summary):
            return summary
    if not run_owner_gate:
        return summary
    og = run_owner_gate_hook(
        repo=repo, cst_date=cst_date, active_release_branch=branch, eval_cmd=eval_cmd, repo_dir=sync_repo_dir,
        max_prs_per_cycle=max_prs_per_cycle, time_budget_seconds=time_budget_seconds, owner_gate_fn=owner_gate_fn,
        ensure_repo_fn=None, stop_requested_fn=stop_requested_fn, auto_squash_merge=auto_squash_merge,
        session_db=session_db, session_verifier=session_verifier, dry_run=dry_run,
    )
    summary["owner_gate"] = og["owner_gate"]
    return summary
