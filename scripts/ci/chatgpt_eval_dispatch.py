#!/usr/bin/env python3
"""Stateless cold-start ChatGPT dispatcher via local so-mcp job queue.

Reads an Owner review prompt from stdin, verifies baseline digest freshness and
main HEAD SHA (Fail-Closed), drops privileges to so-mcp, delegates account
selection and failover natively to so-mcp via ``account="auto"`` (unless an
explicit non-``auto`` ``AIMBA_OWNER_ACCOUNT`` override is configured), enqueues
two-step cold-start ``session.create`` (ping) + ``session.send`` into
``/var/lib/so-mcp/work-items.sqlite3`` for ``so-mcp-worker.service`` with
bounded ``OUTCOME_UNKNOWN`` fresh-session retries, waits for completion,
paginates the full assistant reply (Fail-Closed), and prints the harvested
reply text to stdout with ``verified_conversation_id`` on stderr.
"""

from __future__ import annotations

import json
import math
import os
import pwd
import re
import stat
import sys
import time
import urllib.error
import uuid
from pathlib import Path

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import owner_verdict as _owner_verdict  # noqa: F401 - preload before _drop_privs() while snapshot dir is readable
import _owner_approval_hmac as _owner_hmac
from release_train_common import VALID_EVAL_PROVIDERS, make_outcome_unknown_retry_resolver
from release_train_receipt_ledger import dispatch_gemini_bridge_with_receipt

try:
    from _release_train_http_deadline import (
        GeminiBridgeUnavailableError,
        _is_safe_failover_exception,
    )
except ImportError:
    from scripts.ci._release_train_http_deadline import (  # type: ignore[no-redef]
        GeminiBridgeUnavailableError,
        _is_safe_failover_exception,
    )

try:
    from release_train_prompt_budget import MAX_PROMPT_UTF8_BYTES, PROMPT_HARD_BYTE_LIMIT
except ImportError:
    from scripts.ci.release_train_prompt_budget import MAX_PROMPT_UTF8_BYTES, PROMPT_HARD_BYTE_LIMIT  # type: ignore[no-redef]

try:
    from _release_train_turbo_runtime import parse_bounded_int_env
except ImportError:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env  # type: ignore[no-redef]

DEFAULT_OWNER_DISPATCH_TIMEOUT_SECONDS = 1800
MIN_OWNER_DISPATCH_TIMEOUT_SECONDS = 1
MAX_OWNER_DISPATCH_TIMEOUT_SECONDS = 7200

DB_PATH = Path("/var/lib/so-mcp/work-items.sqlite3")
SO_MCP_ROOT = "/srv/chatgpt-session-ops"
TARGET_USER = "so-mcp"
PRINCIPAL_ID = "aimba-release-train"
TENANT_ID = "aimba"
DEFAULT_ACCOUNT = "auto"
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_PAGINATION_PAGES = 64
MAX_ARCHIVE_REPLY_BYTES = 8 * 1024 * 1024
_FALLBACK_ELIGIBLE_HTTP_STATUS_CODES = frozenset({408, 429, 500, 502, 503, 504})
DEFAULT_BASELINE_DIGEST_PATH = "/var/lib/aimba/baseline_digest.md"
DEFAULT_OUTCOME_UNKNOWN_RETRIES = 2
MAX_OUTCOME_UNKNOWN_RETRIES = 5
DEFAULT_OUTCOME_UNKNOWN_BACKOFF_SECONDS = 5.0
DEFAULT_RETRYABLE_ERROR_RETRIES = 3
MAX_RETRYABLE_ERROR_RETRIES = 5
DEFAULT_RETRYABLE_BACKOFF_SCHEDULE = (65.0, 80.0, 95.0)
MAX_RETRYABLE_DELAY_SECONDS = 300.0
NON_TERMINAL_JOB_STATUSES = frozenset({"queued", "running", "pending"})
_NON_RETRYABLE_ERROR_CODES = frozenset({
    "UNAUTHENTICATED",
    "AUTH_REQUIRED",
    "PERMISSION_DENIED",
    "INVALID_ARGUMENT",
    "NOT_FOUND",
    "FAILED_PRECONDITION",
    "ALREADY_EXISTS",
    "UNIMPLEMENTED",
})


class _OutcomeUnknownError(RuntimeError):
    """Raised when a so-mcp job fails with error code OUTCOME_UNKNOWN."""


class _RetryableJobError(RuntimeError):
    """Raised when a so-mcp job fails with an explicitly retryable transient error."""

    def __init__(self, message: str, *, code: str = "", retry_after: float | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


class _SoMCPCapabilityError(RuntimeError):
    """Raised when AIMBA_GEMINI_TRANSPORT=so_mcp targets a client without gemini_routing support."""


def _extract_retry_after_seconds(err: dict) -> float | None:
    containers = [err]
    details = err.get("details")
    if isinstance(details, dict):
        containers.append(details)
    for container in containers:
        for key in ("retry_after", "retry_after_seconds", "cooldown_seconds", "backoff_seconds"):
            raw = container.get(key)
            if raw is None or isinstance(raw, bool):
                continue
            try:
                val = float(raw)
            except (TypeError, ValueError, OverflowError):
                continue
            if math.isfinite(val) and val >= 0.0:
                return min(val, MAX_RETRYABLE_DELAY_SECONDS)
    return None


def _classify_retryable_job_error(err: object) -> tuple[bool, str, float | None]:
    if not isinstance(err, dict):
        return False, "", None
    code = str(err.get("code") or "").strip().upper()
    if code == "OUTCOME_UNKNOWN" or code in _NON_RETRYABLE_ERROR_CODES:
        return False, code, None
    if err.get("retryable") is not True:
        return False, code, None
    return True, code, _extract_retry_after_seconds(err)


def _compute_retryable_delay(
    attempt_index: int,
    retry_after: float | None,
    backoff_seconds: float | None = None,
) -> float:
    if retry_after is not None:
        return min(max(0.0, float(retry_after)), MAX_RETRYABLE_DELAY_SECONDS)
    if backoff_seconds is not None:
        return min(max(0.0, float(backoff_seconds)) * (attempt_index + 1), MAX_RETRYABLE_DELAY_SECONDS)
    idx = min(max(0, attempt_index), len(DEFAULT_RETRYABLE_BACKOFF_SCHEDULE) - 1)
    return DEFAULT_RETRYABLE_BACKOFF_SCHEDULE[idx]


_resolve_retryable_error_retries = make_outcome_unknown_retry_resolver(
    env_var="AIMBA_DISPATCH_RETRYABLE_ERROR_RETRIES",
    default=DEFAULT_RETRYABLE_ERROR_RETRIES,
    max_retries=MAX_RETRYABLE_ERROR_RETRIES,
    allow_blank_default=True,
    accepts_env=True,
)


def _resolve_baseline_digest_path(env: dict[str, str]) -> Path:
    raw_digest_path = (env.get("AIMBA_BASELINE_DIGEST_PATH") or "").strip()
    return Path(raw_digest_path) if raw_digest_path else Path(DEFAULT_BASELINE_DIGEST_PATH)


_ALLOWED_BASELINE_MODES = frozenset({"", "repo_baseline", "aimba_digest"})


def _delegate_repo_baseline_check(
    digest_path: Path,
    env: dict[str, str],
    *,
    require_expected_sha: bool,
    max_age: int,
    preloaded: dict[str, object] | None = None,
) -> int:
    from _single_pr_owner_gate import verify_repo_baseline_digest_json  # noqa: PLC0415

    code, reason = verify_repo_baseline_digest_json(
        digest_path,
        expected_repo=(env.get("AIMBA_EXPECTED_REPO") or "").strip(),
        expected_main_sha=(env.get("AIMBA_EXPECTED_MAIN_SHA") or "").strip(),
        require_expected_sha=require_expected_sha,
        max_age_seconds=max_age,
        preloaded=preloaded,
    )
    if code != 0:
        print(f"chatgpt_eval_dispatch: Fail-Closed {reason}", file=sys.stderr)
    return code


def _verify_baseline_digest(env: dict[str, str], *, require_expected_sha: bool = True) -> int:
    from _single_pr_owner_gate import read_baseline_json_single_fd  # noqa: PLC0415

    digest_path = _resolve_baseline_digest_path(env)
    raw_max_age = (env.get("AIMBA_BASELINE_MAX_AGE_SECONDS") or "3600").strip()
    try:
        max_age = int(raw_max_age)
    except ValueError as exc:
        print(
            f"chatgpt_eval_dispatch: Fail-Closed invalid AIMBA_BASELINE_MAX_AGE_SECONDS={raw_max_age!r}: {exc}",
            file=sys.stderr,
        )
        return 6
    raw_mode = (env.get("AIMBA_BASELINE_MODE") or "").strip()
    if raw_mode not in _ALLOWED_BASELINE_MODES:
        print(f"chatgpt_eval_dispatch: Fail-Closed invalid AIMBA_BASELINE_MODE={raw_mode!r}", file=sys.stderr)
        return 6
    if raw_mode == "repo_baseline":
        return _delegate_repo_baseline_check(
            digest_path, env, require_expected_sha=require_expected_sha, max_age=max_age
        )
    parsed_digest, read_code, read_reason = read_baseline_json_single_fd(digest_path, max_age_seconds=max_age)
    if read_code != 0 or parsed_digest is None:
        print(f"chatgpt_eval_dispatch: Fail-Closed {read_reason}", file=sys.stderr)
        return read_code
    for req_key in ("head_sha", "required_contexts", "architecture_red_lines"):
        if req_key not in parsed_digest:
            print(f"chatgpt_eval_dispatch: Fail-Closed invalid baseline digest JSON: missing key {req_key}", file=sys.stderr)
            return 6
    if raw_mode == "" and "repo" in parsed_digest:
        return _delegate_repo_baseline_check(
            digest_path, env, require_expected_sha=require_expected_sha, max_age=max_age,
            preloaded=parsed_digest,
        )

    digest_sha = str(parsed_digest.get("head_sha") or "").strip()
    if not _FULL_SHA_RE.match(digest_sha):
        print(
            f"chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid ({digest_sha[:12]})",
            file=sys.stderr,
        )
        return 7
    if not require_expected_sha:
        return 0
    expected_sha = (env.get("AIMBA_EXPECTED_MAIN_SHA") or "").strip()
    if (
        not _FULL_SHA_RE.match(expected_sha)
        or digest_sha != expected_sha
    ):
        print(
            f"chatgpt_eval_dispatch: Fail-Closed baseline head_sha invalid/mismatch ({digest_sha[:12]} != {expected_sha[:12]})",
            file=sys.stderr,
        )
        return 7
    return 0


def _drop_privs() -> None:
    pw = pwd.getpwnam(TARGET_USER)
    if pw.pw_uid == 0 or pw.pw_gid == 0:
        raise PermissionError(
            f"chatgpt_eval_dispatch: Fail-Closed {TARGET_USER} must have non-root uid/gid"
        )
    if os.geteuid() == 0:
        os.initgroups(TARGET_USER, pw.pw_gid)
        os.setgid(pw.pw_gid)
        os.setuid(pw.pw_uid)

    uids = os.getresuid()
    gids = os.getresgid()
    allowed_gids = set(os.getgrouplist(TARGET_USER, pw.pw_gid)) - {0}
    supplementary_gids = set(os.getgroups())
    if (
        uids != (pw.pw_uid, pw.pw_uid, pw.pw_uid)
        or gids != (pw.pw_gid, pw.pw_gid, pw.pw_gid)
        or 0 in supplementary_gids
        or not supplementary_gids.issubset(allowed_gids)
    ):
        raise PermissionError(
            f"chatgpt_eval_dispatch: Fail-Closed unexpected identity "
            f"(uids={uids}, gids={gids}, supplementary_gids={sorted(supplementary_gids)}, "
            f"expected {TARGET_USER} uid={pw.pw_uid} gid={pw.pw_gid})"
        )
    os.environ["HOME"] = pw.pw_dir
    os.environ["USER"] = TARGET_USER
    os.umask(0o077)


def _preload_ci_modules_before_drop_privs() -> None:
    """Ensure lazy CI modules are loaded in sys.modules before _drop_privs().

    The run_from_main snapshot parent directory is 0700 root:root (under 0750
    root:train-review), so after dropping privileges to ``so-mcp`` the process
    cannot traverse it to resolve lazy imports such as ``owner_verdict``.
    """
    mod = sys.modules.get("owner_verdict") or sys.modules.get("scripts.ci.owner_verdict")
    if mod is None:
        import owner_verdict as mod  # noqa: PLC0415
    stage_mod = sys.modules.get("_owner_approval_stage") or sys.modules.get("scripts.ci._owner_approval_stage")
    if stage_mod is None:
        import _owner_approval_stage as stage_mod  # noqa: PLC0415
    reuse_mod = sys.modules.get("_owner_gate_receipt_reuse") or sys.modules.get("scripts.ci._owner_gate_receipt_reuse")
    if reuse_mod is None:
        import _owner_gate_receipt_reuse as reuse_mod  # noqa: PLC0415
    sys.modules.setdefault("owner_verdict", mod)
    sys.modules.setdefault("scripts.ci.owner_verdict", mod)
    sys.modules.setdefault("_owner_approval_stage", stage_mod)
    sys.modules.setdefault("scripts.ci._owner_approval_stage", stage_mod)
    sys.modules.setdefault("_owner_gate_receipt_reuse", reuse_mod)
    sys.modules.setdefault("scripts.ci._owner_gate_receipt_reuse", reuse_mod)
    sys.modules.setdefault("_owner_approval_hmac", _owner_hmac)
    sys.modules.setdefault("scripts.ci._owner_approval_hmac", _owner_hmac)


def _resolve_account(env: dict[str, str]) -> str:
    """Delegate account routing to so-mcp's native ``account="auto"`` by default.

    Only returns a pinned account when an operator explicitly sets a non-``auto``
    ``AIMBA_OWNER_ACCOUNT`` override.
    """
    override = (env.get("AIMBA_OWNER_ACCOUNT") or "").strip()
    if override and override.lower() != DEFAULT_ACCOUNT:
        return override
    return DEFAULT_ACCOUNT


_resolve_outcome_unknown_retries = make_outcome_unknown_retry_resolver(
    env_var="AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES",
    default=DEFAULT_OUTCOME_UNKNOWN_RETRIES,
    max_retries=MAX_OUTCOME_UNKNOWN_RETRIES,
    allow_blank_default=True,
    accepts_env=True,
)


def _poll_job(client, job_id: str, timeout_seconds: int = 1800, sleep_fn=time.sleep) -> dict:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        job = client.get_job(
            principal_id=PRINCIPAL_ID,
            tenant_id=TENANT_ID,
            job_id=job_id,
        )
        if not isinstance(job, dict):
            raise RuntimeError(
                f"so-mcp job {job_id} returned invalid payload type {type(job).__name__} (Fail-Closed)"
            )
        status = str(job.get("status") or "").strip().lower()
        if status == "succeeded":
            return job
        if status == "failed":
            err = job.get("error")
            err_code = str(err.get("code") or "").strip().upper() if isinstance(err, dict) else ""
            detail = json.dumps(err or job, ensure_ascii=False)[:600]
            if err_code == "OUTCOME_UNKNOWN":
                raise _OutcomeUnknownError(f"so-mcp job {job_id} failed: {detail}")
            is_retryable, norm_code, retry_after = _classify_retryable_job_error(err)
            if is_retryable:
                raise _RetryableJobError(
                    f"so-mcp job {job_id} failed: {detail}",
                    code=norm_code,
                    retry_after=retry_after,
                )
            raise RuntimeError(f"so-mcp job {job_id} failed: {detail}")
        if status in NON_TERMINAL_JOB_STATUSES:
            sleep_fn(2.0)
            continue
        detail = json.dumps(job, ensure_ascii=False)[:600]
        raise RuntimeError(
            f"so-mcp job {job_id} entered unexpected terminal/unknown status {status!r}: {detail}"
        )
    raise RuntimeError(f"so-mcp job {job_id} timed out after {timeout_seconds}s")


try:
    from scripts.ci._chatgpt_eval_dispatch_helpers import (
        create_and_resolve_session as _create_and_resolve_session,
        read_full_last_assistant_message as _read_full_last_assistant_message_impl,
        run_with_retryable_backoff as _run_with_retryable_backoff_impl,
        send_and_harvest_reply as _send_and_harvest_reply,
    )
except ImportError:
    from _chatgpt_eval_dispatch_helpers import (  # type: ignore[no-redef]
        create_and_resolve_session as _create_and_resolve_session,
        read_full_last_assistant_message as _read_full_last_assistant_message_impl,
        run_with_retryable_backoff as _run_with_retryable_backoff_impl,
        send_and_harvest_reply as _send_and_harvest_reply,
    )


def _read_full_last_assistant_message(client, conversation_id: str) -> str:
    return _read_full_last_assistant_message_impl(
        client,
        conversation_id,
        principal_id=PRINCIPAL_ID,
        tenant_id=TENANT_ID,
        max_pagination_pages=MAX_PAGINATION_PAGES,
    )

def _resolve_eval_provider(env: dict[str, str]) -> str:
    env_val = env.get("AIMBA_EVAL_PROVIDER")
    raw = (env_val or "").strip().lower()
    if not raw:
        return "chatgpt"
    if raw not in VALID_EVAL_PROVIDERS:
        raise ValueError(
            f"Invalid AIMBA_EVAL_PROVIDER value {env_val!r}; expected one of {', '.join(VALID_EVAL_PROVIDERS)}"
        )
    return raw


def _so_mcp_supports_gemini_routing(client) -> tuple[bool, str]:
    """Explicitly verify that the target so-mcp client advertises Gemini routing support.

    Fail-Closed: Wave 1 ChatGPTDirectClient instances do not consume ``provider`` or
    ``routing_policy`` in ``enqueue()`` and would silently execute ``gemini_only``
    prompts on ChatGPT if not rejected prior to enqueue.
    """
    try:
        marker = getattr(client, "supports_gemini_routing", None)
    except Exception as exc:
        return False, f"supports_gemini_routing probe failed: {type(exc).__name__}: {exc}"
    if callable(marker):
        try:
            return (True, "supports_gemini_routing()") if marker() is True else (
                False,
                "supports_gemini_routing() returned False",
            )
        except Exception as exc:
            return False, f"supports_gemini_routing() probe failed: {type(exc).__name__}: {exc}"
    if isinstance(marker, bool):
        return (True, "supports_gemini_routing=True") if marker else (
            False,
            "supports_gemini_routing=False",
        )
    try:
        caps_getter = getattr(client, "get_capabilities", None)
    except Exception as exc:
        return False, f"get_capabilities probe failed: {type(exc).__name__}: {exc}"
    if callable(caps_getter):
        try:
            caps = caps_getter()
        except Exception as exc:
            return False, f"get_capabilities() probe failed: {type(exc).__name__}: {exc}"
    else:
        try:
            caps = getattr(client, "capabilities", None)
        except Exception as exc:
            return False, f"capabilities probe failed: {type(exc).__name__}: {exc}"
    if isinstance(caps, dict):
        if caps.get("gemini_routing") is True:
            return True, "capabilities.gemini_routing=True"
        features = caps.get("features")
        if isinstance(features, (list, tuple, set, frozenset)) and "gemini_routing" in features:
            return True, "capabilities.features includes gemini_routing"
        providers = caps.get("providers")
        if isinstance(providers, (list, tuple, set, frozenset)) and "gemini" in providers:
            return True, "capabilities.providers includes gemini"
    elif isinstance(caps, (list, tuple, set, frozenset)) and "gemini_routing" in caps:
        return True, "capabilities includes gemini_routing"
    return False, "so-mcp client does not declare gemini_routing capability"


def _allowed_archive_roots(client, env: dict[str, str]) -> tuple[Path, ...]:
    explicit = (env.get("AIMBA_ARCHIVE_ALLOWED_ROOT") or "").strip()
    if explicit:
        return (Path(explicit).resolve(),)
    candidates = [
        Path(getattr(client, "database_path", DB_PATH) or DB_PATH).resolve().parent,
        DB_PATH.resolve().parent,
        Path(env.get("CHATGPT_SESSION_OPS_RUNTIME_DIR") or "/var/lib/so-mcp/chatgpt-session-ops").resolve(),
    ]
    roots: list[Path] = []
    for root in candidates:
        if root not in roots:
            roots.append(root)
    return tuple(roots)


def _read_validated_archive_reply(
    archive_path: str,
    *,
    allowed_roots: tuple[Path, ...],
    max_bytes: int = MAX_ARCHIVE_REPLY_BYTES,
) -> str:
    """Strictly validate archive_path confinement, file type, size cap, and UTF-8 (Fail-Closed)."""
    if not archive_path or "\x00" in archive_path:
        raise ValueError(f"chatgpt_eval_dispatch: Fail-Closed invalid archive_path {archive_path!r}")
    raw_path = Path(archive_path)
    if not raw_path.is_absolute() or ".." in raw_path.parts:
        raise ValueError(f"chatgpt_eval_dispatch: Fail-Closed archive_path must be absolute without '..': {archive_path!r}")
    if raw_path.is_symlink():
        raise ValueError(f"chatgpt_eval_dispatch: Fail-Closed symlink archive_path forbidden: {archive_path!r}")
    try:
        resolved = raw_path.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"chatgpt_eval_dispatch: Fail-Closed unreadable archive_path {archive_path!r}: {exc}") from exc
    if not any(resolved.is_relative_to(root) for root in allowed_roots):
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed archive_path escapes allowed roots: {resolved}"
        )
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(resolved), open_flags)
    except OSError as exc:
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed cannot open archive_path {resolved}: {exc}"
        ) from exc
    try:
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    f"chatgpt_eval_dispatch: Fail-Closed archive_path is not a regular file: {resolved}"
                )
            if st.st_size > max_bytes:
                raise ValueError(
                    f"chatgpt_eval_dispatch: Fail-Closed archive reply exceeds {max_bytes} bytes ({st.st_size})"
                )
            raw_bytes = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw_bytes) > max_bytes:
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed archive reply exceeds {max_bytes} bytes ({len(raw_bytes)})"
        )
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed archive reply is not valid UTF-8 ({resolved}): {exc}"
        ) from exc


def _is_fallback_eligible_gemini_error(exc: BaseException) -> bool:
    """Allow ChatGPT fallback only for controlled Gemini bridge unavailability,
    provably pre-connect transport failures, or allowlisted HTTP status codes."""
    if isinstance(exc, GeminiBridgeUnavailableError):
        return True
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _FALLBACK_ELIGIBLE_HTTP_STATUS_CODES
    if isinstance(exc, (urllib.error.URLError, OSError)):
        return _is_safe_failover_exception(exc)
    return False


def _dispatch_gemini_single_turn(
    client,
    prompt: str,
    *,
    send_timeout: int,
    env: dict[str, str] | None = None,
    sleep_fn=time.sleep,
    max_retryable_retries: int | None = None,
    retryable_backoff_seconds: float | None = None,
    record_owner_attestation: bool = True,
) -> tuple[str, str, str]:
    eff_env = dict(os.environ) if env is None else env
    if (eff_env.get("AIMBA_GEMINI_TRANSPORT") or "direct").strip().lower() != "so_mcp":
        db_path = Path(getattr(client, "database_path", DB_PATH) or DB_PATH)
        return dispatch_gemini_bridge_with_receipt(
            prompt,
            session_db=db_path,
            env=eff_env,
            record_owner_attestation=record_owner_attestation,
        )
    provider_mode = _resolve_eval_provider(eff_env)
    routing_policy = (
        "gemini_first"
        if provider_mode == "gemini_with_chatgpt_fallback"
        else "gemini_only"
    )
    cap_ok, cap_reason = _so_mcp_supports_gemini_routing(client)
    if not cap_ok:
        raise _SoMCPCapabilityError(
            f"chatgpt_eval_dispatch: Fail-Closed AIMBA_GEMINI_TRANSPORT=so_mcp requires "
            f"gemini_routing capability for routing_policy={routing_policy!r} ({cap_reason})"
        )
    retryable_retries = (
        _resolve_retryable_error_retries(eff_env)
        if max_retryable_retries is None
        else max(0, min(int(max_retryable_retries), MAX_RETRYABLE_ERROR_RETRIES))
    )

    def _enqueue_and_poll() -> dict:
        sub = client.enqueue(
            principal_id=PRINCIPAL_ID,
            tenant_id=TENANT_ID,
            operation="session.create",
            arguments={
                "account": DEFAULT_ACCOUNT,
                "provider": "gemini",
                "routing_policy": routing_policy,
                "idempotent_read_only": True,
                "prompt": prompt,
                "work_item_id": None,
            },
            idempotency_key=str(uuid.uuid4()),
        )
        return _poll_job(client, sub["job_id"], timeout_seconds=send_timeout, sleep_fn=sleep_fn)

    job = _run_with_retryable_backoff_impl(
        "gemini session.create",
        _enqueue_and_poll,
        retryable_retries=retryable_retries,
        retryable_backoff_seconds=retryable_backoff_seconds,
        retryable_exc_cls=_RetryableJobError,
        compute_delay_fn=_compute_retryable_delay,
        sleep_fn=sleep_fn,
    )
    res = job.get("result") or {}
    cid = str(res.get("conversation_id") or job.get("conversation_id") or "").strip()
    if not cid:
        raise RuntimeError(f"gemini session.create succeeded without conversation_id: {job}")
    resolved_provider = str(res.get("resolved_provider") or "").strip().lower()
    resolved_account = str(res.get("account") or "").strip()
    if routing_policy == "gemini_only" and resolved_provider != "gemini":
        raise RuntimeError(
            f"chatgpt_eval_dispatch: Fail-Closed provider='gemini' (routing_policy={routing_policy!r}) "
            f"rejected non-gemini channel resolved_provider={resolved_provider!r} "
            f"account={resolved_account!r} (conversation_id={cid})"
        )
    if routing_policy == "gemini_first" and resolved_provider and resolved_provider != "gemini":
        print(
            f"chatgpt_eval_dispatch: so_mcp routing_policy='gemini_first' fell back to "
            f"resolved_provider={resolved_provider!r} (conversation_id={cid})",
            file=sys.stderr,
        )
    archive_path = str(res.get("archive_path") or "").strip()
    if archive_path:
        reply_text = _read_validated_archive_reply(
            archive_path,
            allowed_roots=_allowed_archive_roots(client, eff_env),
        )
    else:
        reply_text = _read_full_last_assistant_message(client, cid)
    resolved = str(res.get("resolved_provider") or res.get("account") or "gemini").strip() or "gemini"
    return cid, resolved, reply_text


def _try_gemini_primary(
    client,
    prompt: str,
    *,
    fixed_cid: str,
    send_timeout: int,
    env: dict[str, str],
    sleep_fn=time.sleep,
    max_retryable_retries: int | None = None,
    retryable_backoff_seconds: float | None = None,
    record_owner_attestation: bool = True,
) -> tuple[str, str, str] | None:
    provider_mode = _resolve_eval_provider(env)
    if fixed_cid or provider_mode not in ("gemini", "gemini_with_chatgpt_fallback"):
        return None
    transport = (env.get("AIMBA_GEMINI_TRANSPORT") or "direct").strip().lower()
    try:
        return _dispatch_gemini_single_turn(
            client,
            prompt,
            send_timeout=send_timeout,
            env=env,
            sleep_fn=sleep_fn,
            max_retryable_retries=max_retryable_retries,
            retryable_backoff_seconds=retryable_backoff_seconds,
            record_owner_attestation=record_owner_attestation,
        )
    except _SoMCPCapabilityError as exc:
        # Pre-flight capability failure happens before enqueue(), so no remote job was submitted.
        # gemini_only must Fail-Closed; gemini_first takes an explicit observable fallback to ChatGPT.
        if provider_mode == "gemini":
            raise
        print(
            f"chatgpt_eval_dispatch: {exc}; explicitly falling back to ChatGPT",
            file=sys.stderr,
        )
        return None
    except Exception as exc:
        # In so_mcp transport mode, routing_policy="gemini_first" already handles
        # pre-submit ChatGPT fallback centrally; never double-fallback or retry
        # after an OUTCOME_UNKNOWN from so-mcp.
        if provider_mode == "gemini" or transport == "so_mcp" or not _is_fallback_eligible_gemini_error(exc):
            raise
        print(
            f"chatgpt_eval_dispatch: Gemini provider unavailable ({type(exc).__name__}: {exc}); "
            "falling back to ChatGPT",
            file=sys.stderr,
        )
        return None


def _dispatch_with_retry(
    client,
    prompt: str,
    *,
    env: dict[str, str],
    create_timeout: int,
    send_timeout: int,
    reuse_session_id: str | None = None,
    allow_new_session_on_retry: bool = False,
    max_retries: int | None = None,
    backoff_seconds: float | None = None,
    max_retryable_retries: int | None = None,
    retryable_backoff_seconds: float | None = None,
    sleep_fn=time.sleep,
    record_owner_attestation: bool = True,
) -> tuple[str, str, str]:
    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > MAX_PROMPT_UTF8_BYTES:
        raise ValueError(
            f"chatgpt_eval_dispatch: Fail-Closed prompt exceeds {PROMPT_HARD_BYTE_LIMIT} UTF-8 byte "
            f"hard limit ({prompt_bytes} >= {PROMPT_HARD_BYTE_LIMIT})"
        )
    fixed_cid = (reuse_session_id or "").strip()
    db_path = Path(getattr(client, "database_path", DB_PATH) or DB_PATH)

    def _record_owner_attestation(cid: str, acct: str, reply_text: str) -> None:
        if not record_owner_attestation:
            return
        _owner_hmac.maybe_record_owner_approval_attestation_from_dispatch(
            db_path, session_id=cid, prompt=prompt, reply=reply_text,
            provider=acct, env=env, require_hmac=True, allow_missing_session_db=True,
        )

    gemini_result = _try_gemini_primary(
        client,
        prompt,
        fixed_cid=fixed_cid,
        send_timeout=send_timeout,
        env=env,
        sleep_fn=sleep_fn,
        max_retryable_retries=max_retryable_retries,
        retryable_backoff_seconds=retryable_backoff_seconds,
        record_owner_attestation=record_owner_attestation,
    )
    if gemini_result is not None:
        _record_owner_attestation(*gemini_result)
        return gemini_result

    retries = (
        _resolve_outcome_unknown_retries(env)
        if max_retries is None
        else max(0, min(int(max_retries), MAX_OUTCOME_UNKNOWN_RETRIES))
    )
    backoff = (
        DEFAULT_OUTCOME_UNKNOWN_BACKOFF_SECONDS
        if backoff_seconds is None
        else max(0.0, float(backoff_seconds))
    )
    retryable_retries = (
        _resolve_retryable_error_retries(env)
        if max_retryable_retries is None
        else max(0, min(int(max_retryable_retries), MAX_RETRYABLE_ERROR_RETRIES))
    )
    effective_retries = retries if ((not fixed_cid) or allow_new_session_on_retry) else 0
    run_retryable = lambda op_label, fn: _run_with_retryable_backoff_impl(
        op_label,
        fn,
        retryable_retries=retryable_retries,
        retryable_backoff_seconds=retryable_backoff_seconds,
        retryable_exc_cls=_RetryableJobError,
        compute_delay_fn=_compute_retryable_delay,
        sleep_fn=sleep_fn,
    )

    for attempt in range(effective_retries + 1):
        selected_account = _resolve_account(env) if attempt == 0 else DEFAULT_ACCOUNT
        acct = selected_account
        try:
            if attempt == 0 and fixed_cid:
                cid = fixed_cid
            else:
                cid, acct = _create_and_resolve_session(
                    client, selected_account,
                    principal_id=PRINCIPAL_ID, tenant_id=TENANT_ID,
                    create_timeout=create_timeout, run_retryable_fn=run_retryable,
                    poll_job_fn=_poll_job, sleep_fn=sleep_fn,
                )
            send_account = acct if (acct and acct.lower() != "unknown") else selected_account
            reply_text = _send_and_harvest_reply(
                client, cid, send_account, prompt,
                principal_id=PRINCIPAL_ID, tenant_id=TENANT_ID,
                send_timeout=send_timeout, run_retryable_fn=run_retryable,
                poll_job_fn=_poll_job, read_reply_fn=_read_full_last_assistant_message,
                sleep_fn=sleep_fn,
            )
            _record_owner_attestation(cid, acct, reply_text)
            return cid, acct, reply_text
        except _OutcomeUnknownError as exc:
            if attempt >= effective_retries:
                raise RuntimeError(
                    f"so-mcp dispatch failed after {attempt + 1} attempt(s) due to OUTCOME_UNKNOWN: {exc}"
                ) from exc
            print(
                f"chatgpt_eval_dispatch: OUTCOME_UNKNOWN on attempt {attempt + 1}/{effective_retries + 1} "
                f"(account={acct}); retrying with fresh session",
                file=sys.stderr,
            )
            if backoff > 0:
                sleep_fn(backoff * (attempt + 1))

    raise RuntimeError("so-mcp dispatch exhausted retries unexpectedly")

def _resolve_owner_dispatch_timeouts(env: dict[str, str] | None = None) -> tuple[int, int]:
    create_timeout = parse_bounded_int_env(
        "AIMBA_OWNER_CREATE_TIMEOUT_SECONDS",
        DEFAULT_OWNER_DISPATCH_TIMEOUT_SECONDS,
        min_value=MIN_OWNER_DISPATCH_TIMEOUT_SECONDS,
        max_value=MAX_OWNER_DISPATCH_TIMEOUT_SECONDS,
        env=env,
    )
    send_timeout = parse_bounded_int_env(
        "AIMBA_OWNER_SEND_TIMEOUT_SECONDS",
        DEFAULT_OWNER_DISPATCH_TIMEOUT_SECONDS,
        min_value=MIN_OWNER_DISPATCH_TIMEOUT_SECONDS,
        max_value=MAX_OWNER_DISPATCH_TIMEOUT_SECONDS,
        env=env,
    )
    return create_timeout, send_timeout


def _execute_dispatch_session(
    prompt: str,
    *,
    record_owner_attestation: bool = True,
) -> tuple[str, str, str]:
    os.environ.setdefault("CHATGPT_SESSION_OPS_ACCOUNTS_DIR", "/var/lib/chatgpt-session-ops/accounts")
    os.environ.setdefault("CHATGPT_SESSION_OPS_RUNTIME_DIR", "/var/lib/so-mcp/chatgpt-session-ops")
    sys.path.insert(0, SO_MCP_ROOT)
    from src.session_ops.chatgpt_direct_client import ChatGPTDirectClient

    env = dict(os.environ)
    create_timeout, send_timeout = _resolve_owner_dispatch_timeouts(env)
    reuse_session_id = (env.get("AIMBA_OWNER_SESSION_ID") or "").strip() or None
    allow_new_session_on_retry = (env.get("AIMBA_DISPATCH_ALLOW_NEW_SESSION_ON_RETRY") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    client = ChatGPTDirectClient.from_env(str(DB_PATH), execution_mode="gateway")
    return _dispatch_with_retry(
        client,
        prompt,
        env=env,
        create_timeout=create_timeout,
        send_timeout=send_timeout,
        reuse_session_id=reuse_session_id,
        allow_new_session_on_retry=allow_new_session_on_retry,
        record_owner_attestation=record_owner_attestation,
    )


def _run_privilege_separated_dispatch(
    prompt: str,
    *,
    env: dict[str, str],
    dispatch_fn=None,
    drop_privs_fn=None,
) -> tuple[int, str, str, str]:
    """Run so-mcp dispatch in a forked unprivileged child so root signs HMAC attestations."""
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        try:
            (drop_privs_fn or _drop_privs)()
            fn = dispatch_fn or (lambda p: _execute_dispatch_session(p, record_owner_attestation=False))
            cid, acct, reply_text = fn(prompt)
            payload = json.dumps({"cid": cid, "acct": acct, "reply_text": reply_text}, ensure_ascii=False).encode("utf-8")
            view = memoryview(payload)
            written = 0
            while written < len(view):
                written += os.write(w_fd, view[written:])
        except BaseException as exc:
            print(f"chatgpt_eval_dispatch child error: {type(exc).__name__}: {exc}", file=sys.stderr)
            sys.stderr.flush()
            try:
                os.close(w_fd)
            except OSError:
                pass
            os._exit(1)
        try:
            os.close(w_fd)
        except OSError:
            pass
        os._exit(0)

    os.close(w_fd)
    chunks: list[bytes] = []
    max_pipe_bytes = MAX_ARCHIVE_REPLY_BYTES + 131072
    total = 0
    status = 0
    try:
        while True:
            chunk = os.read(r_fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_pipe_bytes:
                raise RuntimeError("chatgpt_eval_dispatch: child payload exceeded maximum size")
            chunks.append(chunk)
    finally:
        try:
            os.close(r_fd)
        finally:
            _, status = os.waitpid(pid, 0)
    if not os.WIFEXITED(status):
        return 1, "", "", ""
    exit_code = os.WEXITSTATUS(status)
    if exit_code != 0:
        return exit_code, "", "", ""
    data = json.loads(b"".join(chunks).decode("utf-8"))
    cid = str(data.get("cid") or "")
    acct = str(data.get("acct") or "")
    reply_text = str(data.get("reply_text") or "")
    if not reply_text:
        print(f"chatgpt_eval_dispatch: empty assistant reply for {cid}", file=sys.stderr)
        return 3, cid, acct, ""
    _owner_hmac.maybe_record_owner_approval_attestation_from_dispatch(
        DB_PATH,
        session_id=cid,
        prompt=prompt,
        reply=reply_text,
        provider=acct,
        env=env,
        require_hmac=True,
        allow_missing_session_db=True,
    )
    return 0, cid, acct, reply_text


def main() -> int:
    prompt = sys.stdin.read()
    if not prompt.strip():
        print("chatgpt_eval_dispatch: empty prompt on stdin", file=sys.stderr)
        return 2
    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > MAX_PROMPT_UTF8_BYTES:
        print(
            f"chatgpt_eval_dispatch: Fail-Closed prompt exceeds {PROMPT_HARD_BYTE_LIMIT} UTF-8 byte "
            f"hard limit ({prompt_bytes} >= {PROMPT_HARD_BYTE_LIMIT})",
            file=sys.stderr,
        )
        return 8

    rc = _verify_baseline_digest(dict(os.environ))
    if rc != 0:
        return rc

    os.environ.pop("GH_TOKEN", None)
    os.environ.pop("GITHUB_TOKEN", None)
    for k in ("TMPDIR", "TEMP", "TMP"):
        os.environ.pop(k, None)
    _preload_ci_modules_before_drop_privs()
    if os.geteuid() == 0:
        rc_sep, cid, acct, reply_text = _run_privilege_separated_dispatch(prompt, env=dict(os.environ))
        if rc_sep != 0:
            return rc_sep
    else:
        _drop_privs()
        cid, acct, reply_text = _execute_dispatch_session(prompt, record_owner_attestation=True)
        if not reply_text:
            print(f"chatgpt_eval_dispatch: empty assistant reply for {cid}", file=sys.stderr)
            return 3

    print(f"chatgpt_eval_dispatch: verified_conversation_id={cid} account={acct}", file=sys.stderr)
    sys.stdout.write(reply_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
