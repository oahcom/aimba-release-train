"""Shared comment extraction, retry-bound parsing, and run-scoped lookup cache helpers."""
from __future__ import annotations

import copy
import os
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional

sys.modules.setdefault("release_train_common", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_common", sys.modules[__name__])


def extract_comment_body(comment: Any) -> str:
    """Return the string body from either a raw comment string or a mapping payload."""
    if isinstance(comment, str):
        return comment
    if isinstance(comment, Mapping):
        return str(comment.get("body") or "")
    return ""


def extract_pr_comment_bodies(pr: Mapping[str, Any]) -> List[str]:
    """Extract comment body strings from a PR metadata mapping."""
    return [
        str(item.get("body") or "") if isinstance(item, Mapping) else str(item)
        for item in (pr.get("comments") or ())
    ]


def resolve_outcome_unknown_retries(
    *,
    env: Optional[Mapping[str, str]] = None,
    env_var: str,
    explicit_retries: Optional[int] = None,
    default: int = 2,
    max_retries: int = 5,
    allow_blank_default: bool = False,
) -> int:
    """Resolve and validate a bounded ``OUTCOME_UNKNOWN`` retry count (Fail-Closed)."""
    if explicit_retries is not None:
        if (
            isinstance(explicit_retries, bool)
            or not isinstance(explicit_retries, int)
            or not 0 <= explicit_retries <= max_retries
        ):
            raise ValueError(f"OUTCOME_UNKNOWN retries must be an integer in 0..{max_retries}")
        return explicit_retries

    source = os.environ if env is None else env
    raw = source.get(env_var)
    if raw is None:
        return default
    if isinstance(raw, str):
        text = raw.strip()
        if allow_blank_default and not text:
            return default
        try:
            parsed = int(text)
        except ValueError as exc:
            raise ValueError(
                f"Invalid {env_var}={raw!r}: must be an integer in 0..{max_retries}"
            ) from exc
    else:
        raise ValueError(f"Invalid {env_var}={raw!r}: must be an integer in 0..{max_retries}")
    if not 0 <= parsed <= max_retries:
        raise ValueError(
            f"Invalid {env_var}={parsed}: must be an integer in 0..{max_retries}"
        )
    return parsed


class IntegrationLookupCache:
    """Single-run, Fail-Closed deduplicating cache for integration audit & tail-scan lookups.

    Caches only successful returns (including explicit ``None`` for 404/unresolved);
    exceptions are never cached or swallowed so Fail-Closed error propagation is preserved.
    Mutable PR metadata payloads are deep-copied on store and read to prevent caller aliasing.
    """

    def __init__(self) -> None:
        self._pr_meta: Dict[int, Any] = {}
        self._resolved_pr: Dict[str, Optional[int]] = {}
        self._subjects: Dict[str, str] = {}
        self._zero_diff_bridge: Dict[str, bool] = {}

    def get_pr_metadata(self, pr_number: int, fetcher: Callable[[int], Any]) -> Any:
        if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
            return fetcher(pr_number)
        if pr_number in self._pr_meta:
            return copy.deepcopy(self._pr_meta[pr_number])
        result = fetcher(pr_number)
        self._pr_meta[pr_number] = copy.deepcopy(result)
        return copy.deepcopy(result)

    def resolve_pr_number(
        self, commit_sha: str, resolver: Callable[[str], Optional[int]]
    ) -> Optional[int]:
        key = str(commit_sha or "").strip().lower()
        if not key:
            return resolver(commit_sha)
        if key in self._resolved_pr:
            return self._resolved_pr[key]
        result = resolver(commit_sha)
        self._resolved_pr[key] = result
        return result

    def get_subject(self, commit_sha: str, fetcher: Callable[[str], str]) -> str:
        key = str(commit_sha or "").strip().lower()
        if not key:
            return fetcher(commit_sha)
        if key not in self._subjects:
            self._subjects[key] = fetcher(commit_sha)
        return self._subjects[key]

    def record_zero_diff_bridge(self, commit_sha: str, is_bridge: bool) -> None:
        key = str(commit_sha or "").strip().lower()
        if key:
            self._zero_diff_bridge[key] = bool(is_bridge)

    def is_zero_diff_bridge(self, commit_sha: str, checker: Callable[[str], bool]) -> bool:
        key = str(commit_sha or "").strip().lower()
        if not key:
            return bool(checker(commit_sha))
        if key not in self._zero_diff_bridge:
            self._zero_diff_bridge[key] = bool(checker(commit_sha))
        return self._zero_diff_bridge[key]
