#!/usr/bin/env python3
"""Bounded transient-retry helpers for read-only GitHub CLI and git network calls."""
from __future__ import annotations

import random
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, Sequence, TypeVar

T = TypeVar("T")

_TRANSIENT_PATTERNS = (
    re.compile(r"\bhttp\s*(?:502|503|504)\b", re.IGNORECASE),
    re.compile(r"\bhttp\s*429\b|\b429\s+too\s+many\s+requests\b|\btoo\s+many\s+requests\b", re.IGNORECASE),
    re.compile(r"\b502\s+bad\s+gateway\b", re.IGNORECASE),
    re.compile(r"\b503\s+service\s+unavailable\b", re.IGNORECASE),
    re.compile(r"\b504\s+gateway\s+timeout\b", re.IGNORECASE),
    re.compile(r"(?:^|[\s:\"\'])(?:unexpected\s+)?eof(?:\s|$|[\"\',.])", re.IGNORECASE),
    re.compile(r"\b(?:connection\s+reset(?:\s+by\s+peer)?|connection\s+refused|broken\s+pipe)\b", re.IGNORECASE),
    re.compile(r"\b(?:i/o\s+timeout|request\s+timeout|client\.timeout\s+exceeded|context\s+deadline\s+exceeded|timed\s+out)\b", re.IGNORECASE),
    re.compile(r"\b(?:stream\s+error|http2:\s*client\s+connection\s+lost|(?:server\s+sent\s+)?goaway)\b", re.IGNORECASE),
    re.compile(r"\b(?:gnutls|tls\s+handshake\s+timeout|tls\s+connection\s+(?:error|reset|closed)|remote\s+error:\s*tls:|bad\s+record\s+mac)\b", re.IGNORECASE),
)

_RATE_LIMIT_INDICATORS = re.compile(
    r"\b(?:rate[ -]?limit|too\s+many\s+requests|abuse\s+detection)\b",
    re.IGNORECASE,
)
_NON_TRANSIENT_CERT_ERROR = re.compile(
    r"\b(?:x509|certificate|verification\s+failed|verify\s+failed|untrusted|self[- ]signed|unknown\s+authority)\b",
    re.IGNORECASE,
)
_NON_TRANSIENT_AUTH_OR_VALIDATION = re.compile(
    r"\b(?:http\s*(?:400|401|404|422)|401\s+unauthorized|422\s+unprocessable)\b",
    re.IGNORECASE,
)
_NON_404_HTTP_STATUS = re.compile(
    r"(?:^|[^#\w/.-])(?:http\s*)?(?!404\b)[45]\d{2}\b",
    re.IGNORECASE,
)
_NOT_FOUND_PATTERNS = (
    re.compile(r"\bhttp\s*404\b", re.IGNORECASE),
    re.compile(r"\b404\s+not\s+found\b", re.IGNORECASE),
    re.compile(r"\bnot\s+found\b", re.IGNORECASE),
)
_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config",
    "--depth", "--filter", "--jobs", "-j", "--reference",
    "--reference-if-able", "--separate-git-dir", "--template", "-u", "--upload-pack",
})


def is_transient_error(exc: BaseException) -> bool:
    """Return True for transient network, gateway, or GitHub rate-limit failures."""
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    message = str(exc)
    if _NON_TRANSIENT_CERT_ERROR.search(message):
        return False
    if _NON_TRANSIENT_AUTH_OR_VALIDATION.search(message):
        return False
    if re.search(r"\bhttp\s*403\b", message, re.IGNORECASE):
        return bool(_RATE_LIMIT_INDICATORS.search(message))
    if _RATE_LIMIT_INDICATORS.search(message):
        return True
    return any(pat.search(message) for pat in _TRANSIENT_PATTERNS)


def is_not_found_error(message: str) -> bool:
    """Return True only for a genuine not-found response, never a transient failure."""
    text = (message or "").strip()
    if not text:
        return False
    if _NON_404_HTTP_STATUS.search(text) or is_transient_error(RuntimeError(text)):
        return False
    return any(pat.search(text) for pat in _NOT_FOUND_PATTERNS)


def run_with_transient_retry(
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
    rand_fn: Callable[[], float] = random.random,
) -> T:
    """Execute operation with bounded exponential backoff and jitter."""
    if attempts < 1:
        raise ValueError("attempts must be >= 1")
    for attempt in range(attempts):
        try:
            return operation()
        except Exception as exc:
            if not is_transient_error(exc) or attempt + 1 >= attempts:
                raise
            base_delay = backoff_seconds * (2 ** attempt)
            jitter = (
                base_delay * jitter_ratio
                * max(0.0, min(1.0, float(rand_fn())))
                if jitter_ratio > 0 else 0.0
            )
            sleep_fn(base_delay + jitter)
    raise AssertionError("unreachable retry loop")


def _extract_clone_dest(subargs: Sequence[str]) -> Path | None:
    positionals: list[str] = []
    skip_next = False
    for arg in subargs[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            continue
        if arg.startswith("-"):
            if "=" not in arg and arg in _CLONE_FLAGS_WITH_VALUE:
                skip_next = True
            continue
        positionals.append(arg)
    return Path(positionals[-1]) if len(positionals) >= 2 else None


def _cleanup_partial_clone(
    dest: Path, *, existed_before: bool, was_empty_before: bool
) -> None:
    if dest.is_symlink() or not dest.exists():
        return
    if not existed_before:
        shutil.rmtree(dest, ignore_errors=True)
    elif was_empty_before and dest.is_dir():
        for child in list(dest.iterdir()):
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child, ignore_errors=True)
            else:
                child.unlink(missing_ok=True)


def run_git_clone_with_retry(
    subargs: Sequence[str],
    operation: Callable[[], T],
    *,
    attempts: int = 3,
    backoff_seconds: float = 0.5,
    jitter_ratio: float = 0.25,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Retry transient clone failures, cleaning only newly created partial dirs."""
    dest = _extract_clone_dest(subargs)
    if dest is None or dest.is_symlink():
        return operation()
    existed_before = dest.exists()
    was_empty_before = existed_before and dest.is_dir() and not any(dest.iterdir())
    if existed_before and not was_empty_before:
        return operation()
    first_attempt = True

    def _attempt() -> T:
        nonlocal first_attempt
        if not first_attempt:
            _cleanup_partial_clone(
                dest,
                existed_before=existed_before,
                was_empty_before=was_empty_before,
            )
        first_attempt = False
        return operation()

    return run_with_transient_retry(
        _attempt,
        attempts=attempts,
        backoff_seconds=backoff_seconds,
        jitter_ratio=jitter_ratio,
        sleep_fn=sleep_fn,
    )
