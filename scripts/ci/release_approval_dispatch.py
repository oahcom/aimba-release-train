#!/usr/bin/env python3
"""Owner evaluation subprocess dispatch and bounded retry helpers.

Extracted from `scripts/ci/release_approval.py` to keep both modules concise and
well below the 1,000-line maintainability cap.
"""
from __future__ import annotations

import inspect
import os
import re
import shlex
import subprocess
import sys
import time
from typing import Any, Callable, Sequence

try:
    from scripts.ci.release_train_common import (
        make_outcome_unknown_retry_resolver as _make_outcome_unknown_retry_resolver,
    )
except ImportError:
    from release_train_common import (  # type: ignore[no-redef]
        make_outcome_unknown_retry_resolver as _make_outcome_unknown_retry_resolver,
    )

_DISPATCH_SESSION_RE = re.compile(
    r"verified_conversation_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})",
    re.IGNORECASE,
)

DEFAULT_OWNER_RETRY_ATTEMPTS = 3

_OWNER_NON_TRANSIENT_ERROR_RE = re.compile(
    r"(?:verified_conversation_id"
    r"|\b(?:authentication|unauthorized|forbidden|permission\s+denied|permissionerror"
    r"|operation\s+not\s+permitted|invalid_token|http\s*(?:400|401|403|404|422)"
    r"|401\s+unauthorized|403\s+forbidden|422\s+unprocessable"
    r"|x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority"
    r"|syntaxerror|syntax\s+error|invalid\s+syntax|importerror|modulenotfounderror"
    r"|filenotfounderror|valueerror|typeerror|keyerror|attributeerror|nameerror|assertionerror)\b)",
    re.IGNORECASE,
)
_OWNER_TRANSIENT_ERROR_RE = re.compile(
    r"(?:\b(?:http\s*(?:error\s*)?5\d{2}|50[0234]\s*:?\s*(?:internal\s+server\s+error|bad\s+gateway|service\s+unavailable|gateway\s+timeout)"
    r"|http\s*(?:error\s*)?429|429\s+too\s+many\s+requests|status(?:_code)?\s*[:=]?\s*429|too\s+many\s+requests|rate[ -]?limit(?:ed|ing|\s+exceeded)?"
    r"|resource_exhausted|too\s+many\s+tasks|gemini_task_limit"
    r"|timed?\s*out|timeout|deadline\s+exceeded|outcome_unknown"
    r"|connection\s+(?:reset|refused|aborted|closed)|broken\s+pipe|network\s+(?:is\s+)?unreachable"
    r"|could\s+not\s+resolve\s+host|temporary\s+failure\s+in\s+name\s+resolution|remote\s+end\s+hung\s+up"
    r"|gnutls|tls\s+(?:handshake|connection)|remote\s+error:\s*tls:|bad\s+record\s+mac|goaway|stream\s+error)\b"
    r"|(?:^|[\s:\"'`])(?:unexpected\s+)?eof(?:\s|$|[\"',.]))",
    re.IGNORECASE,
)
_EXPLICIT_NON_RETRYABLE_RE = re.compile(
    r'(?:"retryable"\s*:\s*false\b|\bretryable\s*=\s*false\b)', re.IGNORECASE
)
_EXPLICIT_RETRYABLE_TRUE_RE = re.compile(
    r'(?:"retryable"\s*:\s*true\b|\bretryable\s*=\s*true\b)', re.IGNORECASE
)
_STRUCTURED_SO_MCP_CODE_RE = re.compile(
    r'"code"\s*:\s*"(?:RESOURCE_EXHAUSTED|DEPENDENCY_UNAVAILABLE)"', re.IGNORECASE
)

_resolve_outcome_unknown_retries = _make_outcome_unknown_retry_resolver(
    env_var="AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES",
    default=2,
    max_retries=5,
    allow_blank_default=False,
    accepts_env=False,
)


def _resolve_patched_attr(name: str, default_obj: Any) -> Any:
    """Honor unittest.mock patches applied to the re-exporting `release_approval` module."""
    for mod_name in ("scripts.ci.release_approval", "release_approval"):
        mod = sys.modules.get(mod_name)
        if mod is not None:
            candidate = getattr(mod, name, default_obj)
            if candidate is not default_obj:
                return candidate
    return default_obj


def _is_transient_outcome_unknown(stderr: str) -> bool:
    text = stderr or ""
    lowered = text.lower()
    fatal_markers = (
        "authentication",
        "unauthorized",
        "forbidden",
        "permission denied",
        "permissionerror",
        "operation not permitted",
        "invalid_token",
        "http 401",
        "http 403",
        "syntaxerror",
        "syntax error",
        "invalid syntax",
        "importerror",
        "filenotfounderror",
        "valueerror",
    )
    if any(marker in lowered for marker in fatal_markers):
        return False
    return re.search(r"\boutcome_unknown\b", text, re.IGNORECASE) is not None


def _resolve_owner_eval_timeout(explicit_timeout: int | None) -> int:
    """Resolve the owner evaluator deadline, failing loudly on unsafe configuration."""
    if explicit_timeout is not None:
        if isinstance(explicit_timeout, bool) or not isinstance(explicit_timeout, int) or explicit_timeout < 60:
            raise ValueError("Owner evaluation timeout must be an integer of at least 60 seconds")
        return explicit_timeout

    raw_timeout = os.environ.get("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS")
    if raw_timeout is None:
        return 2400
    try:
        timeout = int(raw_timeout.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        ) from exc
    if timeout < 60:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        )
    return timeout


def dispatch_chatgpt_owner_eval_with_session(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
    require_session_id: bool = True,
    max_outcome_unknown_retries: int | None = None,
    retry_delay_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke stateless ChatGPT/so-mcp eval command and require verified_conversation_id on stderr (Fail-Closed)."""
    resolved_timeout = _resolve_owner_eval_timeout(timeout_seconds)
    retries = _resolve_outcome_unknown_retries(max_outcome_unknown_retries)
    attempt = 0
    while True:
        attempt += 1
        try:
            proc = subprocess.run(
                list(eval_cmd),
                input=prompt,
                capture_output=True,
                text=True,
                timeout=resolved_timeout,
                check=True,
            )
            break
        except subprocess.CalledProcessError as exc:
            stderr = str(exc.stderr or "")
            detail = "\n".join(
                part.strip()
                for part in (exc.stderr, exc.stdout)
                if part and part.strip()
            )[:800]
            if _is_transient_outcome_unknown(stderr):
                if attempt <= retries:
                    if retry_delay_seconds > 0:
                        sleep_fn(retry_delay_seconds * attempt)
                    continue
                raise RuntimeError(
                    f"Dispatcher OUTCOME_UNKNOWN after {attempt} attempts: {detail}"
                ) from exc
            raise RuntimeError(
                f"Dispatcher exited with status {exc.returncode}: {detail}"
            ) from exc

    m = _DISPATCH_SESSION_RE.search(proc.stderr or "")
    sid = m.group(1) if m else ""
    if require_session_id and not sid:
        raise RuntimeError("Dispatcher did not emit verified_conversation_id on stderr (Fail-Closed)")
    return proc.stdout, sid


def dispatch_chatgpt_owner_eval(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
) -> str:
    """Invoke an external stateless ChatGPT/so-mcp evaluation command via stdin/stdout."""
    fn = _resolve_patched_attr(
        "dispatch_chatgpt_owner_eval_with_session",
        dispatch_chatgpt_owner_eval_with_session,
    )
    out, _ = fn(eval_cmd, prompt, timeout_seconds=timeout_seconds, require_session_id=False)
    return out


def _is_retryable_owner_eval_error(exc: BaseException) -> bool:
    """Return True only for explicit transient network/timeout/rate-limit/5xx/EOF or retryable so-mcp errors."""
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return True
    if not isinstance(exc, RuntimeError):
        return False
    msg = str(exc)
    if _OWNER_NON_TRANSIENT_ERROR_RE.search(msg) or _EXPLICIT_NON_RETRYABLE_RE.search(msg):
        return False
    if _STRUCTURED_SO_MCP_CODE_RE.search(msg):
        return _EXPLICIT_RETRYABLE_TRUE_RE.search(msg) is not None
    if re.search(r"\bdependency_unavailable\b", msg, re.IGNORECASE):
        return _EXPLICIT_RETRYABLE_TRUE_RE.search(msg) is not None
    return _OWNER_TRANSIENT_ERROR_RE.search(msg) is not None


def _call_owner_eval_single_attempt(eval_argv: Sequence[str], prompt: str) -> tuple[str, str]:
    """Invoke dispatch_chatgpt_owner_eval_with_session with inner OUTCOME_UNKNOWN retries disabled."""
    fn = _resolve_patched_attr(
        "dispatch_chatgpt_owner_eval_with_session",
        dispatch_chatgpt_owner_eval_with_session,
    )
    target = getattr(fn, "side_effect", None)
    sig_target = target if callable(target) else fn
    try:
        params = inspect.signature(sig_target).parameters
        accepts_retries = "max_outcome_unknown_retries" in params or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
    except (TypeError, ValueError):
        accepts_retries = True
    if accepts_retries:
        return fn(eval_argv, prompt, require_session_id=True, max_outcome_unknown_retries=0)
    return fn(eval_argv, prompt, require_session_id=True)


def dispatch_owner_eval_with_retry(
    eval_argv: Sequence[str],
    prompt: str,
    *,
    max_attempts: int = DEFAULT_OWNER_RETRY_ATTEMPTS,
    fallback_eval_cmd: str | None = None,
    retry_delay_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke primary owner dispatcher with bounded in-step retries and optional fallback."""
    single_fn = _resolve_patched_attr(
        "_call_owner_eval_single_attempt",
        _call_owner_eval_single_attempt,
    )
    attempts = max(1, max_attempts)
    last_exc: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return single_fn(eval_argv, prompt)
        except (RuntimeError, subprocess.TimeoutExpired, TimeoutError) as exc:
            if not _is_retryable_owner_eval_error(exc):
                raise
            last_exc = exc
            if attempt < attempts and retry_delay_seconds > 0:
                sleep_fn(retry_delay_seconds * attempt)
    fb_raw = (
        fallback_eval_cmd
        if fallback_eval_cmd is not None
        else os.environ.get("AIMBA_OWNER_FALLBACK_DISPATCHER_CMD", "")
    ).strip()
    if fb_raw:
        return single_fn(shlex.split(fb_raw), prompt)
    assert last_exc is not None
    raise last_exc
