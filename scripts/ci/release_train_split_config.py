"""Fail-Closed configuration contract for decoupled promotion split & parallel worktrees.

All batch sizing, parallel worktree concurrency, CI polling/rate-limit, and shutdown
cleanup parameters are resolved from environment variables with explicit safe bounds.
Invalid, non-finite, boolean, or out-of-range values raise ValueError (Fail-Closed).
"""
from __future__ import annotations

import math
import os
import sys
from dataclasses import dataclass
from typing import Mapping, Optional, Tuple

sys.modules.setdefault("release_train_split_config", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_split_config", sys.modules[__name__])

VALID_SPECULATIVE_MODES = frozenset({
    "auto",
    "speculative_first",
    "parallel_first",
    "serial_legacy",
})

# Non-disableable safety baseline: touching any matching path forces the PR into
# the serialized Barrier group (cannot be split across independent parallel CI lanes).
DEFAULT_SHARED_SURFACE_PATTERNS: Tuple[str, ...] = (
    ".github/workflows/**",
    ".github/actions/**",
    ".governance/**",
    "scripts/ci/**",
    "scripts/governance/**",
    "scripts/check_*.py",
    "scripts/*index*.py",
    "scripts/gov_doc_fail_closed.py",
    "scripts/supersession_index.py",
    "scripts/bilingual-baseline.txt",
    "00-governance/**",
    "ARCHITECTURE_ROADMAP.md",
    "README.md",
    "VERIFICATION.txt",
    "Cargo.toml",
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "pyproject.toml",
    "requirements*.txt",
    ".gitattributes",
    ".gitignore",
    "**/*INDEX*.md",
    "**/*REGISTRY*",
    "**/registry*.json",
    "**/registry*.yaml",
    "**/schema*.json",
    "**/contract*.json",
)

# Domain-coupled directory prefixes whose PRs must stay in the same lane.
DEFAULT_DOMAIN_BUCKET_PREFIXES: Tuple[str, ...] = (
    "08-bmcp-protocol/",
    "14-ai-development/",
)

ENV_PROMOTION_BATCH_SIZE = "AIMBA_PROMOTION_BATCH_SIZE"
ENV_SPECULATIVE_MIN_BATCH_SIZE = "AIMBA_SPECULATIVE_MIN_BATCH_SIZE"
ENV_SPECULATIVE_SHRINK_FACTOR = "AIMBA_SPECULATIVE_SHRINK_FACTOR"
ENV_SPECULATIVE_MODE = "AIMBA_SPECULATIVE_MODE"
ENV_MAX_PARALLEL_SPLITS = "AIMBA_MAX_PARALLEL_SPLITS"
ENV_MAX_CONCURRENT_CI_PROBES = "AIMBA_MAX_CONCURRENT_CI_PROBES"
ENV_CI_POLL_INTERVAL_SECONDS = "AIMBA_CI_POLL_INTERVAL_SECONDS"
ENV_CI_POLL_STAGGER_SECONDS = "AIMBA_CI_POLL_STAGGER_SECONDS"
ENV_SPLIT_MAX_CI_PROBES_PER_CYCLE = "AIMBA_SPLIT_MAX_CI_PROBES_PER_CYCLE"
ENV_SPLIT_MIN_CORE_RATE_REMAINING = "AIMBA_SPLIT_MIN_CORE_RATE_REMAINING"
ENV_DISJOINT_BARRIER_GLOBS_EXTRA = "AIMBA_DISJOINT_BARRIER_GLOBS_EXTRA"
ENV_DISJOINT_MAX_PATHS_PER_PR = "AIMBA_DISJOINT_MAX_PATHS_PER_PR"
ENV_TURBO_STOP_GRACE_SECONDS = "AIMBA_TURBO_STOP_GRACE_SECONDS"
ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS = "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS"
ENV_STALE_TMP_MAX_AGE_SECONDS = "AIMBA_STALE_TMP_MAX_AGE_SECONDS"

MAX_EXTRA_BARRIER_GLOBS = 64


def parse_bounded_int(
    env_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve a bounded integer from explicit value or env (Fail-Closed)."""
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


def parse_bounded_float(
    env_name: str,
    default: float,
    *,
    min_value: float,
    max_value: float,
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    """Resolve a bounded finite float from explicit value or env (Fail-Closed)."""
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
    if val < min_value or val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be in [{min_value}, {max_value}]")
    return val


def parse_extra_barrier_globs(
    env: Optional[Mapping[str, str]] = None,
    *,
    explicit: Optional[str] = None,
) -> Tuple[str, ...]:
    """Parse optional additive CSV barrier globs (never disables built-in baseline)."""
    raw = explicit if explicit is not None else ((os.environ if env is None else env).get(ENV_DISJOINT_BARRIER_GLOBS_EXTRA) or "")
    stripped = raw.strip()
    if not stripped:
        return ()
    parts = [p.strip() for p in stripped.split(",")]
    if any(not p for p in parts):
        raise ValueError(f"invalid {ENV_DISJOINT_BARRIER_GLOBS_EXTRA}={raw!r}: contains empty glob segment")
    if len(parts) > MAX_EXTRA_BARRIER_GLOBS:
        raise ValueError(
            f"invalid {ENV_DISJOINT_BARRIER_GLOBS_EXTRA}: {len(parts)} entries exceeds limit {MAX_EXTRA_BARRIER_GLOBS}"
        )
    for pat in parts:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in pat):
            raise ValueError(f"invalid {ENV_DISJOINT_BARRIER_GLOBS_EXTRA} pattern {pat!r}: control characters forbidden")
        norm = pat.replace("\\", "/")
        if norm.startswith("/") or ".." in norm.split("/"):
            raise ValueError(f"invalid {ENV_DISJOINT_BARRIER_GLOBS_EXTRA} pattern {pat!r}: absolute or parent traversal forbidden")
    return tuple(parts)


@dataclass(frozen=True)
class SplitExecutionConfig:
    """Validated immutable execution configuration for promotion split & worktree pool."""

    promotion_batch_size: int = 16
    speculative_min_batch_size: int = 4
    speculative_shrink_factor: float = 0.5
    speculative_mode: str = "auto"
    max_parallel_splits: int = 4
    max_concurrent_ci_probes: int = 4
    ci_poll_interval_seconds: float = 20.0
    ci_poll_stagger_seconds: float = 3.0
    max_ci_probes_per_cycle: int = 32
    min_core_rate_remaining: int = 500
    extra_barrier_globs: Tuple[str, ...] = ()
    max_paths_per_pr: int = 200
    turbo_stop_grace_seconds: float = 30.0
    shutdown_cleanup_budget_seconds: float = 24.0
    stale_tmp_max_age_seconds: float = 3600.0

    @property
    def all_barrier_globs(self) -> Tuple[str, ...]:
        return DEFAULT_SHARED_SURFACE_PATTERNS + self.extra_barrier_globs


def load_split_execution_config(
    env: Optional[Mapping[str, str]] = None,
    *,
    explicit_batch_size: Optional[int] = None,
) -> SplitExecutionConfig:
    """Load and validate SplitExecutionConfig from environment (Fail-Closed)."""
    em = os.environ if env is None else env
    batch_size = parse_bounded_int(
        ENV_PROMOTION_BATCH_SIZE, 16, min_value=1, max_value=128,
        explicit=explicit_batch_size, env=em,
    )
    min_batch = parse_bounded_int(
        ENV_SPECULATIVE_MIN_BATCH_SIZE, min(4, batch_size), min_value=1, max_value=batch_size,
        env=em,
    )
    shrink_factor = parse_bounded_float(
        ENV_SPECULATIVE_SHRINK_FACTOR, 0.5, min_value=0.25, max_value=0.75, env=em,
    )
    raw_mode = (em.get(ENV_SPECULATIVE_MODE) or "").strip().lower() or "auto"
    if raw_mode not in VALID_SPECULATIVE_MODES:
        raise ValueError(
            f"invalid {ENV_SPECULATIVE_MODE}={raw_mode!r}: must be one of {sorted(VALID_SPECULATIVE_MODES)}"
        )
    max_parallel_splits = parse_bounded_int(
        ENV_MAX_PARALLEL_SPLITS, 4, min_value=1, max_value=8, env=em,
    )
    max_concurrent_ci_probes = parse_bounded_int(
        ENV_MAX_CONCURRENT_CI_PROBES, 4, min_value=1, max_value=8, env=em,
    )
    ci_poll_interval = parse_bounded_float(
        ENV_CI_POLL_INTERVAL_SECONDS, 20.0, min_value=10.0, max_value=120.0, env=em,
    )
    ci_poll_stagger = parse_bounded_float(
        ENV_CI_POLL_STAGGER_SECONDS, 3.0, min_value=0.5, max_value=30.0, env=em,
    )
    max_ci_probes = parse_bounded_int(
        ENV_SPLIT_MAX_CI_PROBES_PER_CYCLE, 32, min_value=4, max_value=120, env=em,
    )
    min_core_rate = parse_bounded_int(
        ENV_SPLIT_MIN_CORE_RATE_REMAINING, 500, min_value=100, max_value=4000, env=em,
    )
    extra_globs = parse_extra_barrier_globs(env=em)
    max_paths_per_pr = parse_bounded_int(
        ENV_DISJOINT_MAX_PATHS_PER_PR, 200, min_value=10, max_value=5000, env=em,
    )
    turbo_stop_grace = parse_bounded_float(
        ENV_TURBO_STOP_GRACE_SECONDS, 30.0, min_value=5.0, max_value=120.0, env=em,
    )
    default_budget = min(24.0, max(3.0, turbo_stop_grace - 2.0))
    shutdown_budget = parse_bounded_float(
        ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS, default_budget, min_value=3.0, max_value=90.0, env=em,
    )
    if shutdown_budget >= turbo_stop_grace:
        raise ValueError(
            f"invalid {ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS}={shutdown_budget!r}: "
            f"must be strictly less than {ENV_TURBO_STOP_GRACE_SECONDS}={turbo_stop_grace!r}"
        )
    stale_tmp_age = parse_bounded_float(
        ENV_STALE_TMP_MAX_AGE_SECONDS, 3600.0, min_value=60.0, max_value=86400.0, env=em,
    )
    return SplitExecutionConfig(
        promotion_batch_size=batch_size,
        speculative_min_batch_size=min_batch,
        speculative_shrink_factor=shrink_factor,
        speculative_mode=raw_mode,
        max_parallel_splits=max_parallel_splits,
        max_concurrent_ci_probes=max_concurrent_ci_probes,
        ci_poll_interval_seconds=ci_poll_interval,
        ci_poll_stagger_seconds=ci_poll_stagger,
        max_ci_probes_per_cycle=max_ci_probes,
        min_core_rate_remaining=min_core_rate,
        extra_barrier_globs=extra_globs,
        max_paths_per_pr=max_paths_per_pr,
        turbo_stop_grace_seconds=turbo_stop_grace,
        shutdown_cleanup_budget_seconds=shutdown_budget,
        stale_tmp_max_age_seconds=stale_tmp_age,
    )
