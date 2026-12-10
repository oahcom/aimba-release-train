"""Bounded transient error classification and exponential backoff primitives for release_train."""
from __future__ import annotations

import math, random, re, subprocess, sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_mod = sys.modules.setdefault("release_train_retry", sys.modules[__name__])
try:
    import scripts.ci as _pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_train_retry") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_train_retry"] = _mod
    if not hasattr(_pkg, "release_train_retry"):
        _pkg.release_train_retry = sys.modules["scripts.ci.release_train_retry"]

from gh_transient_retry import DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS, is_rate_limit_error, is_transient_error, parse_rate_limit_info

DEFAULT_SOMCP_RATE_LIMIT_MAX_RETRIES = 3
MAX_SOMCP_RATE_LIMIT_RETRIES = 6
DEFAULT_SOMCP_MAX_BACKOFF_SECONDS = 60.0

_FATAL_RE = re.compile(
    r"\b(?:auth_required|authentication|unauthorized|forbidden|permission\s+denied|permissionerror|"
    r"operation\s+not\s+permitted|invalid_token|http\s*(?:400|401|403|404|422)|401\s+unauthorized|403\s+forbidden|"
    r"422\s+unprocessable|x509|certificate|syntaxerror|syntax\s+error|invalid\s+syntax|importerror|modulenotfounderror|"
    r"filenotfounderror|valueerror|typeerror|keyerror|attributeerror|nameerror|assertionerror)\b",
    re.I,
)
_RL_RE = re.compile(
    r"\b(?:http\s*429|429\s+too\s+many\s+requests|status(?:_code)?\s*[:=]?\s*429|too[ _]many[ _]requests|"
    r"resource_exhausted|account_cooldown|cooldown|rate[ _-]?limit(?:ed|ing|\s+exceeded)?)\b",
    re.I,
)
_OU_RE = re.compile(r"\boutcome_unknown\b", re.I)
_RA_RE = re.compile(r"\b(?:retry[-_ ]after(?:_seconds)?|cooldown(?:_seconds)?)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)\s*s?\b", re.I)


class SoMcpRateLimitError(RuntimeError):
    def __init__(self, msg: str, *, attempts: int = 1, retry_after_seconds: Optional[float] = None, err_code: str = "") -> None:
        super().__init__(msg)
        self.attempts, self.retry_after_seconds, self.err_code = attempts, retry_after_seconds, err_code


def _nn(v: Any) -> Optional[float]:
    if isinstance(v, bool) or v is None:
        return None
    try:
        n = float(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return n if math.isfinite(n) and n >= 0.0 else None


def extract_retry_after_seconds(exc: BaseException | str, err_dict: Optional[Dict[str, Any]] = None) -> Optional[float]:
    if isinstance(err_dict, dict):
        for k in ("cooldown_seconds", "retry_after_seconds", "retry_after"):
            if (v := _nn(err_dict.get(k))) is not None:
                return v
    if isinstance(exc, SoMcpRateLimitError) and exc.retry_after_seconds is not None:
        return _nn(exc.retry_after_seconds)
    m = _RA_RE.search(str(exc or ""))
    return _nn(m.group(1)) if m else None


def compute_bounded_backoff(
    attempt: int, *, base_seconds: float, max_seconds: float,
    retry_after_seconds: Optional[float] = None, jitter_ratio: float = 0.0, rand_fn: Callable[[], float] = random.random,
) -> float:
    cap = _nn(max_seconds)
    if not cap:
        return 0.0
    base, hint = _nn(base_seconds) or 0.0, _nn(retry_after_seconds)
    if base <= 0.0:
        return min(hint, cap) if hint is not None else 0.0
    exp = max(0, int(attempt) - 1) if not isinstance(attempt, bool) else 0
    delay = cap if exp >= 30 else min(base * (2 ** exp), cap)
    if (j := _nn(jitter_ratio) or 0.0) > 0.0 and math.isfinite(delay):
        try:
            delay *= 1.0 + j * max(0.0, min(1.0, float(rand_fn())))
        except Exception:
            pass
    if not math.isfinite(delay):
        delay = cap
    return max(0.0, min(max(delay, hint) if hint is not None else delay, cap))


def classify_somcp_error(exc: BaseException | str, *, err_code: str = "", err_dict: Optional[Dict[str, Any]] = None) -> Tuple[str, Optional[float]]:
    code, text, ra = (err_code or "").strip().upper(), str(exc or ""), extract_retry_after_seconds(exc, err_dict)
    if _FATAL_RE.search(text) or code in {"AUTH_REQUIRED", "UNAUTHORIZED", "FORBIDDEN", "INVALID_ARGUMENT"}:
        return "non_transient", None
    if isinstance(exc, SoMcpRateLimitError) or code in {"RESOURCE_EXHAUSTED", "RATE_LIMITED", "ACCOUNT_COOLDOWN", "TOO_MANY_REQUESTS"} or _RL_RE.search(text):
        return "rate_limit_cooldown", ra
    return ("outcome_unknown", ra) if (code == "OUTCOME_UNKNOWN" or _OU_RE.search(text)) else ("non_transient", None)


def is_check_runs_retryable_error(exc: BaseException) -> bool:
    return isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) or (isinstance(exc, RuntimeError) and (is_rate_limit_error(exc) or is_transient_error(exc)))


def resolve_somcp_rate_limit_retries(env: Dict[str, str], explicit: Optional[int] = None) -> int:
    if explicit is not None:
        return max(0, min(int(explicit), MAX_SOMCP_RATE_LIMIT_RETRIES))
    raw = (env.get("AIMBA_DISPATCH_RATE_LIMIT_RETRIES") or "").strip()
    if not raw:
        return DEFAULT_SOMCP_RATE_LIMIT_MAX_RETRIES
    parsed = int(raw)
    if not 0 <= parsed <= MAX_SOMCP_RATE_LIMIT_RETRIES:
        raise ValueError(f"AIMBA_DISPATCH_RATE_LIMIT_RETRIES={parsed} out of [0, {MAX_SOMCP_RATE_LIMIT_RETRIES}]")
    return parsed


def handle_check_runs_poll_error(
    exc: BaseException, sha: str, *, consecutive_transient: int, max_transient: int,
    poll_interval_seconds: float, max_rate_limit_wait_seconds: float = DEFAULT_MAX_RATE_LIMIT_WAIT_SECONDS,
) -> Tuple[int, float, str]:
    if not is_check_runs_retryable_error(exc):
        raise exc
    n, is_to = consecutive_transient + 1, isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
    if n > max_transient:
        raise RuntimeError(f"transient timeout limit exceeded ({max_transient}) for {sha[:12]}" if is_to else f"transient check-runs error limit exceeded ({max_transient}) for {sha[:12]}: {exc}") from exc
    if is_to:
        return n, float(poll_interval_seconds), f"WARNING: transient timeout ({n}/{max_transient}) polling required checks for {sha[:12]}: {type(exc).__name__}"
    kind, wait_s = ("rate-limit" if is_rate_limit_error(exc) else "transient"), float(poll_interval_seconds)
    if kind == "rate-limit":
        wait_s = compute_bounded_backoff(n, base_seconds=max(1.0, wait_s), max_seconds=max_rate_limit_wait_seconds, retry_after_seconds=_nn(parse_rate_limit_info(exc).get("wait_seconds")))
    return n, wait_s, f"WARNING: {kind} check-runs error ({n}/{max_transient}) polling required checks for {sha[:12]}: {type(exc).__name__}: {str(exc)[:200]}"
