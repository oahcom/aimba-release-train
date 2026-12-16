"""Shared comment extraction, retry-bound parsing, and run-scoped lookup cache helpers."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_common", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_common", sys.modules[__name__])

VALID_EVAL_PROVIDERS = ("gemini_with_chatgpt_fallback", "gemini", "chatgpt")
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_OWNER_REJECT_ISOLATION_MARKER = "aimba-owner-reject-isolation"


def is_positive_int(value: Any) -> bool:
    """Return True iff value is a strict positive integer (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def is_hex40(value: Any, *, lowercase_only: bool = True) -> bool:
    """Return True iff value is a 40-character hexadecimal commit SHA."""
    if not isinstance(value, str):
        return False
    pattern = _LOWER_HEX40_RE if lowercase_only else _HEX40_RE
    return pattern.fullmatch(value) is not None


def extract_pr_label_names(meta: Any, *, missing_ok: bool = False) -> Optional[List[str]]:
    """Return normalized lowercase REST/GraphQL label names, or None if malformed."""
    if not isinstance(meta, Mapping):
        return None
    labels = extract_pr_metadata_entries(meta, "labels", missing_ok=missing_ok)
    if labels is None:
        return None
    names: List[str] = []
    for entry in labels:
        name = entry.get("name") if isinstance(entry, Mapping) else entry
        if not isinstance(name, str):
            return None
        cleaned = name.strip().lower()
        if cleaned:
            names.append(cleaned)
    return names


def owner_reject_isolation_comment_state(meta: Any) -> Optional[bool]:
    """Return whether an ``aimba-owner-reject-isolation`` comment is present; None if malformed."""
    if not isinstance(meta, Mapping):
        return None
    comments = extract_pr_metadata_entries(meta, "comments", missing_ok=True)
    if comments is None:
        return None
    found = False
    for comment in comments:
        body = comment.get("body") if isinstance(comment, Mapping) else comment
        if not isinstance(body, str):
            return None
        found = found or (_OWNER_REJECT_ISOLATION_MARKER in body.lower())
    return found


def extract_comment_body(comment: Any) -> str:
    """Return the string body from either a raw comment string or a mapping payload."""
    if isinstance(comment, str):
        return comment
    if isinstance(comment, Mapping):
        return str(comment.get("body") or "")
    return ""


def extract_pr_metadata_entries(
    pr: Mapping[str, Any], key: str, *, missing_ok: bool = False,
) -> Optional[List[Any]]:
    """Normalize REST sequences and GraphQL ``{nodes: [...]}`` containers.

    ``None`` signals a malformed/missing required container. Callers handling
    authorization or promotion decisions must fail closed on that result.
    """
    if not isinstance(pr, Mapping) or not isinstance(key, str) or not key:
        return None
    if key not in pr:
        return [] if missing_ok else None
    raw = pr[key]
    if isinstance(raw, Mapping):
        if "nodes" not in raw:
            return None
        raw = raw.get("nodes")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return None
    return list(raw)


def extract_pr_comment_bodies(pr: Mapping[str, Any]) -> List[str]:
    """Extract comment body strings from a PR metadata mapping."""
    comments = extract_pr_metadata_entries(pr, "comments", missing_ok=True)
    if comments is None:
        return []
    return [
        str(item.get("body") or "") if isinstance(item, Mapping) else str(item)
        for item in comments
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


def make_outcome_unknown_retry_resolver(
    *,
    env_var: str,
    default: int = 2,
    max_retries: int = 5,
    allow_blank_default: bool = False,
    accepts_env: bool = False,
) -> Callable[..., int]:
    """Build a module-bound OUTCOME_UNKNOWN retry resolver backed by ``resolve_outcome_unknown_retries``."""
    if accepts_env:
        def _resolve_from_env(env: Mapping[str, str]) -> int:
            return resolve_outcome_unknown_retries(
                env=env,
                env_var=env_var,
                default=default,
                max_retries=max_retries,
                allow_blank_default=allow_blank_default,
            )

        return _resolve_from_env

    def _resolve_from_explicit(explicit_retries: Optional[int]) -> int:
        return resolve_outcome_unknown_retries(
            env_var=env_var,
            explicit_retries=explicit_retries,
            default=default,
            max_retries=max_retries,
            allow_blank_default=allow_blank_default,
        )

    return _resolve_from_explicit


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
        if not is_positive_int(pr_number):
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


def enrich_prs_parallel(
    pr_numbers: Sequence[int],
    fetcher: Callable[[int], Dict[str, Any]],
) -> Dict[int, Dict[str, Any]]:
    """Enrich multiple candidate PRs concurrently while preserving Fail-Closed exceptions."""
    nums = list(pr_numbers)
    if not nums:
        return {}
    if len(nums) == 1:
        return {nums[0]: fetcher(nums[0])}
    raw_workers = (os.environ.get("AIMBA_PR_ENRICH_WORKERS") or "8").strip()
    max_workers = max(1, min(8, int(raw_workers) if raw_workers.isdigit() else 8))
    results: Dict[int, Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {num: pool.submit(fetcher, num) for num in nums}
        for num in nums:
            results[num] = futs[num].result()
    return results


def parse_ordered_status_check_rollup(raw_checks: Sequence[Dict[str, Any]]) -> Dict[str, str]:
    """Build check name -> conclusion map ordered by completion/start timestamp (newest wins)."""
    ordered = sorted(
        enumerate(raw_checks),
        key=lambda pair: (
            str(pair[1].get("completedAt") or pair[1].get("startedAt") or ""),
            pair[0],
        ),
    )
    checks: Dict[str, str] = {}
    for _idx, c in ordered:
        name = c.get("name") or c.get("context") or ""
        if name:
            checks[name] = (c.get("conclusion") or c.get("state") or "").lower()
    return checks


def _load_create_payload_dicts(
    raw_args: Any,
    raw_res: Any,
) -> Optional[Tuple[Dict[str, Any], Dict[str, Any]]]:
    try:
        c_args = json.loads(raw_args or "{}")
        c_res = json.loads(raw_res or "{}")
    except (json.JSONDecodeError, TypeError, UnicodeDecodeError):
        return None
    if not (isinstance(c_args, dict) and isinstance(c_res, dict)):
        return None
    return c_args, c_res


def _is_durable_create_receipt(c_res: Mapping[str, Any]) -> bool:
    if c_res.get("reply_state") != "captured" or not c_res.get("receipt_durable"):
        return False
    digest = c_res.get("reply_sha256") or c_res.get("archive_sha256")
    return bool(str(digest or "").strip())


def _is_gemini_provider_pair(
    c_args: Mapping[str, Any],
    c_res: Mapping[str, Any],
) -> bool:
    args_provider = str(c_args.get("provider") or "").strip().lower()
    res_provider = str(c_res.get("provider") or "").strip().lower()
    return args_provider == "gemini" and res_provider == "gemini"


def extract_single_turn_gemini_create_row(
    cs_rows: Sequence[Tuple[Any, Any, Any]],
    total_sends: int,
) -> Optional[List[Tuple[Any, Any]]]:
    """Return single-element [(args_json, res_json)] if session is a cold-start single-turn durable create."""
    if total_sends != 0 or len(cs_rows) != 1 or cs_rows[0][0] != "succeeded":
        return None
    parsed = _load_create_payload_dicts(cs_rows[0][1], cs_rows[0][2])
    if parsed is None:
        return None
    c_args, c_res = parsed
    prompt_val = str(c_args.get("prompt") or "").strip()
    if not prompt_val or prompt_val.lower() == "ping":
        return None
    if _is_durable_create_receipt(c_res) or _is_gemini_provider_pair(c_args, c_res):
        return [(cs_rows[0][1], cs_rows[0][2])]
    return None


def isolate_unverified_with_atomic_bundles(
    verified_integrated: Sequence[Dict[str, Any]],
    unverified_integrated: Sequence[Dict[str, Any]],
    *,
    get_pr_meta: Callable[[int], Any],
    ejected: List[Dict[str, Any]],
    allow_empty_verified: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Isolate unverified commits while keeping verified commits eligible."""
    del get_pr_meta
    kept_verified = list(verified_integrated)
    isolated = list(unverified_integrated)
    if kept_verified or allow_empty_verified:
        for uitem in isolated:
            pr_num = uitem.get("pr_number")
            reason = str(uitem.get("reason") or "evidence verification failed")
            commit_obj = uitem.get("commit")
            raw_csha = uitem.get("commit_sha") or uitem.get("sha") or (
                commit_obj.get("sha") if isinstance(commit_obj, dict) else commit_obj
            ) or ""
            c_sha = str(raw_csha)[:12]
            print(
                f"WARNING: isolating unverified integrated commit {c_sha} "
                f"(PR #{pr_num if pr_num else 'unknown'}): {reason}",
                file=sys.stderr,
            )
            ejected.append({
                "number": pr_num if pr_num is not None else 0,
                "commit": str(raw_csha or ""),
                "reason": f"evidence: {reason}",
            })
    return kept_verified, isolated


REQUIRED_CHECKS_REL_PATH = "scripts/ci/config/main-required-contexts.json"


def parse_required_checks_json(raw: str, source_label: str) -> Tuple[str, ...]:
    """Parse main-required-contexts.json content (Fail-Closed on corrupt or missing contexts)."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid main-required-contexts.json at {source_label}: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"Invalid main-required-contexts.json at {source_label}: root must be an object")
    invs = data.get("inventories") or []
    if not isinstance(invs, list):
        raise RuntimeError(f"Invalid main-required-contexts.json at {source_label}: inventories must be a list")
    active = [inv for inv in invs if isinstance(inv, dict) and inv.get("effective_until") is None]
    chosen = active[-1] if active else (invs[-1] if invs and isinstance(invs[-1], dict) else None)
    if not (chosen and isinstance(chosen.get("contexts"), list) and chosen["contexts"]):
        raise RuntimeError(f"Invalid main-required-contexts.json at {source_label}: missing contexts")
    return tuple(str(c) for c in chosen["contexts"])


def read_origin_main_required_checks_raw(repo_root: Path) -> Optional[str]:
    """Read main-required-contexts.json from origin/main when repo_root is a git repo with origin/main.

    Returns None only when repo_root is not a git repository or refs/remotes/origin/main
    is absent in a healthy git repository. Any git timeout, OSError, repository/ownership
    error, or git show failure raises RuntimeError (Fail-Closed).
    """
    try:
        verify = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", "refs/remotes/origin/main"],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Failed to verify origin/main in {repo_root}: git rev-parse timed out after {exc.timeout}s"
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to verify origin/main in {repo_root}: {exc}") from exc
    if verify.returncode != 0:
        err = (verify.stderr or "").strip()
        if (verify.returncode == 1 and not err) or (
            verify.returncode == 128
            and "not a git repository" in err.lower()
            and not os.path.lexists(repo_root / ".git")
        ):
            return None
        detail = err or (verify.stdout or "").strip() or f"exit_code={verify.returncode}"
        raise RuntimeError(
            f"Failed to verify origin/main in {repo_root} (rc={verify.returncode}): {detail}"
        )
    try:
        show = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"origin/main:{REQUIRED_CHECKS_REL_PATH}"],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Failed to read origin/main:{REQUIRED_CHECKS_REL_PATH} in {repo_root}: "
            f"git show timed out after {exc.timeout}s"
        ) from exc
    except OSError as exc:
        raise RuntimeError(
            f"Failed to read origin/main:{REQUIRED_CHECKS_REL_PATH} in {repo_root}: {exc}"
        ) from exc
    if show.returncode != 0:
        detail = (show.stderr or show.stdout or "").strip() or f"exit_code={show.returncode}"
        raise RuntimeError(
            f"Failed to read origin/main:{REQUIRED_CHECKS_REL_PATH} in {repo_root} "
            f"(rc={show.returncode}): {detail}"
        )
    return show.stdout
