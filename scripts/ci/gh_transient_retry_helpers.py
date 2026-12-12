#!/usr/bin/env python3
"""Core rate-limit, backoff, validation, and git-clone retry helpers."""
from __future__ import annotations

import inspect, math, os, shutil, sys, tempfile, time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

_CLONE_FLAGS_WITH_VALUE = frozenset({
    "-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--filter",
    "--jobs", "-j", "--reference", "--reference-if-able", "--separate-git-dir",
    "--template", "-u", "--upload-pack",
})


class RateLimitExceededError(RuntimeError):
    """Structured error raised when GitHub API rate-limit wait exceeds safe budget."""

    def __init__(
        self, message: str, *, resource: str = "unknown", remaining: int | None = None,
        reset_epoch: int | None = None, wait_seconds: float | None = None,
        max_wait_seconds: float | None = None, is_secondary: bool = False,
    ) -> None:
        super().__init__(message)
        self.resource, self.remaining, self.reset_epoch = resource, remaining, reset_epoch
        self.wait_seconds, self.max_wait_seconds, self.is_secondary = wait_seconds, max_wait_seconds, is_secondary


def _env_float(n, d):
    try:
        v = float(os.environ.get(n, "").strip())
        return v if math.isfinite(v) and v >= 0.0 else d
    except ValueError:
        return d


def _env_int(n, d):
    try:
        v = int(os.environ.get(n, "").strip())
        return v if v >= 0 else d
    except ValueError:
        return d


def _finite_non_negative(val, d):
    try:
        v = -1.0 if isinstance(val, bool) else float(val)
    except (TypeError, ValueError, OverflowError):
        return d
    return v if math.isfinite(v) and v >= 0.0 else d


def _parse_unsigned_int_token(r):
    return int(r) if r.isascii() and r.isdigit() and len(r) <= 20 else None


def _require_non_negative_int(v, n):
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ValueError(f"{n} must be a non-negative int")
    return v


def _require_finite_non_negative_float(val, n):
    msg = f"{n} must be a finite non-negative number"
    try:
        v = float(val) if not isinstance(val, bool) and isinstance(val, (int, float)) else -1.0
    except OverflowError as exc:
        raise ValueError(msg) from exc
    if not math.isfinite(v) or v < 0.0:
        raise ValueError(msg)
    return v


def _safe_float(fn):
    try:
        raw = fn()
        v = None if isinstance(raw, bool) else float(raw)
    except Exception:
        return None
    return v if v is not None and math.isfinite(v) else None


def _safe_now(fn):
    v = _safe_float(fn)
    return time.time() if v is None else v


def _safe_unit_rand(fn):
    v = _safe_float(fn)
    return 0.0 if v is None else max(0.0, min(1.0, v))


def _compute_backoff_delay(base_s, attempt, jit, rand_fn, *, cap_seconds):
    if base_s <= 0.0:
        return 0.0
    attempt = 0 if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0 else attempt
    if attempt >= 64:
        return cap_seconds
    try:
        b = base_s * (2 ** attempt)
        d = b + (b * jit * _safe_unit_rand(rand_fn) if jit > 0 else 0.0)
    except OverflowError:
        return cap_seconds
    return min(d, cap_seconds) if math.isfinite(d) else cap_seconds


def _format_reset_utc(ep):
    if ep is None or isinstance(ep, bool) or ep <= 0:
        return "unknown"
    try:
        return datetime.fromtimestamp(ep, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return "epoch:overflow" if isinstance(ep, int) and ep.bit_length() > 64 else f"epoch:{ep}"


def _default_log(m):
    print(m, file=sys.stderr)


def _parse_retry_after_date(raw, now, buf):
    try:
        dt = parsedate_to_datetime(raw)
        ts = (dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt).timestamp()
    except Exception:
        return None, None
    return (int(ts), max(0.0, int(ts) - now) + buf) if math.isfinite(ts) else (None, None)


def _parse_reset_from_msg(pat, msg, now, buf):
    m = pat.search(msg)
    pr = _parse_unsigned_int_token(m.group(1)) if m else None
    if pr is None:
        return None, None
    try:
        return pr, max(0.0, pr - now) + buf
    except OverflowError:
        return None, None


def _raise_rl(msg, info, ws, mw, exc, emit=None, sec=None, rst=...):
    if emit is not None:
        emit(f"[rate-limit] {msg} (decision=fail_fast)")
    raise RateLimitExceededError(
        msg, resource=info["resource"], remaining=info["remaining"],
        reset_epoch=info["reset_epoch"] if rst is ... else rst, wait_seconds=ws,
        max_wait_seconds=mw, is_secondary=info["is_secondary"] if sec is None else sec,
    ) from exc


def _handle_rate_limit_error(exc, att, atts, tot, mw, sb, jit, buf, clk, rnd, slp, rlq, emit, pfn, efn):
    if isinstance(exc, RateLimitExceededError):
        raise exc
    info = pfn(exc, clock_fn=clk, reset_buffer_seconds=buf)
    if info["wait_seconds"] is None and info["is_primary"] and rlq is not None:
        try:
            r, rem, rst, w = efn(rlq(), preferred_resource=info["resource"], clock_fn=clk, reset_buffer_seconds=buf)
            info = {**info, "resource": r, "remaining": rem, "reset_epoch": rst, "wait_seconds": w}
        except Exception:
            pass
    ws, res, rem, utc = info["wait_seconds"], info["resource"], info["remaining"], _format_reset_utc(info["reset_epoch"])
    p, tail, at = "GitHub API ", f" > max_wait={mw:.1f}s: {exc}", f"attempt={att + 1}/{atts}, decision=wait)"
    if ws is not None:
        if tot + ws > mw:
            _raise_rl(f"{p}rate limit exceeded ({res}, remaining={rem}); reset={utc} wait={ws:.1f}s (cumulative={tot + ws:.1f}s){tail}", info, tot + ws, mw, exc, emit)
        if att + 1 >= atts:
            _raise_rl(f"{p}rate limit persisted after {atts} attempts ({res}, reset={utc}): {exc}", info, ws, mw, exc)
        tot += ws
        emit(f"[rate-limit] {res} limited (remaining={rem}); waiting {ws:.1f}s (total_wait={tot:.1f}s/{mw:.1f}s) until reset={utc} ({at}")
        slp(ws)
        return tot
    if info["is_primary"]:
        _raise_rl(f"{p}primary rate limit exhausted ({res}, remaining={rem}, reset=unknown); failing fast instead of blind short retry: {exc}", info, None, mw, exc, emit, False, None)
    if att + 1 >= atts:
        raise exc
    d = _compute_backoff_delay(sb, att, jit, rnd, cap_seconds=max(mw + 1.0, 300.0))
    if tot + d > mw:
        _raise_rl(f"{p}secondary rate limit backoff {d:.1f}s (cumulative={tot + d:.1f}s){tail}", info, tot + d, mw, exc, sec=True)
    tot += d
    emit(f"[rate-limit] secondary rate limit ({res}); backing off {d:.1f}s (total_wait={tot:.1f}s/{mw:.1f}s, {at}")
    slp(d)
    return tot


def _find_clone_dest_index(args):
    pos, skip = [], False
    for i in range(1, len(args)):
        a = args[i]
        if skip:
            skip = False
            continue
        if a == "--":
            pos.extend(range(i + 1, len(args)))
            break
        if a.startswith("-"):
            skip = "=" not in a and a in _CLONE_FLAGS_WITH_VALUE
            continue
        pos.append(i)
    return pos[-1] if len(pos) >= 2 else None


def _extract_clone_dest(args):
    i = _find_clone_dest_index(args)
    return Path(args[i]) if i is not None else None


def _invoke_clone(op, args):
    return op(args) if len(inspect.signature(op).parameters) >= 1 else op()


def run_git_clone_with_retry(
    subargs: Any, operation: Any, *, attempts: int = 3,
    backoff_seconds: float = 0.5, jitter_ratio: float = 0.25, sleep_fn: Any = time.sleep,
) -> Any:
    """Retry transient git clone failures in an exclusive staging dir and atomically replace dest."""
    i = _find_clone_dest_index(subargs)
    dest = Path(subargs[i]) if i is not None else None
    if dest is None or dest.is_symlink() or (dest.exists() and not (dest.is_dir() and not any(dest.iterdir()))) or not dest.parent.is_dir():
        return _invoke_clone(operation, subargs)

    def _attempt():
        stg = Path(tempfile.mkdtemp(prefix=f".{dest.name}.clone-", dir=str(dest.parent)))
        args = list(subargs)
        args[i] = str(stg)
        try:
            res = _invoke_clone(operation, args)
            if dest.is_symlink():
                raise RuntimeError(f"Refusing to replace symlink clone destination: {dest}")
            os.replace(stg, dest)
            return res
        finally:
            if stg.exists():
                shutil.rmtree(stg, ignore_errors=False)

    gh = sys.modules.get("gh_transient_retry") or sys.modules.get("scripts.ci.gh_transient_retry")
    return gh.run_with_transient_retry(_attempt, attempts=attempts, backoff_seconds=backoff_seconds, jitter_ratio=jitter_ratio, sleep_fn=sleep_fn)


def _match_merged_pr_numbers(entries, target, sha):
    matched = set()
    for pr in entries:
        ma, ms = pr.get("merged_at"), pr.get("merge_commit_sha")
        if not isinstance(ma, str) or not ma.strip() or not isinstance(ms, str) or ms.strip().lower() != target:
            continue
        n = pr.get("number")
        if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            raise ValueError(f"Invalid merged PR number for commit {sha}: {n!r}")
        matched.add(n)
    if len(matched) > 1:
        raise ValueError(f"Ambiguous merged PRs for commit {sha}: {sorted(matched)}")
    return next(iter(matched)) if matched else None
