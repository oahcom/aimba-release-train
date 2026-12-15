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


HEX40_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.I)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$", re.I)
GEMINI_REVIEWER_RE = re.compile(r"^gemini-[a-z0-9][a-z0-9._-]{2,63}$", re.I)
_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?/[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$")
CHATGPT_REVIEW_PROVIDERS = frozenset({"chatgpt", "so-mcp"})
GEMINI_REVIEW_PROVIDERS = frozenset({"gemini", "gemini-subagent"})
ALLOWED_REVIEW_PROVIDERS = CHATGPT_REVIEW_PROVIDERS | GEMINI_REVIEW_PROVIDERS


def validate_repo_slug(repo: Optional[str]) -> Optional[str]:
    cleaned = str(repo or "").strip()
    if not _REPO_NAME_RE.fullmatch(cleaned):
        return None
    owner, name = cleaned.split("/", 1)
    return None if (".." in owner or ".." in name) else cleaned


def normalize_review_provider(raw: Any) -> Tuple[Optional[str], str]:
    if raw is None:
        return "chatgpt", "ok"
    if not isinstance(raw, str):
        return None, f"invalid review_provider {raw!r}: must be a string"
    cleaned = raw.strip().lower()
    if not cleaned:
        return None, "review_provider must not be empty"
    if cleaned in ALLOWED_REVIEW_PROVIDERS:
        return cleaned, "ok"
    return None, f"unsupported review_provider {raw!r}; expected one of chatgpt, so-mcp, gemini, gemini-subagent"


def is_gemini_review_provider(provider: Optional[str]) -> bool:
    return str(provider or "").strip().lower() in GEMINI_REVIEW_PROVIDERS


def resolve_reviewer_providers(
    review_provider: Any = None,
    reviewer_1_provider: Any = None,
    reviewer_2_provider: Any = None,
) -> Tuple[Optional[str], Optional[str], Optional[str], str]:
    norm_g, g_err = normalize_review_provider(review_provider)
    if norm_g is None:
        return None, None, None, g_err
    out: List[str] = []
    for field, raw_val in (("reviewer_1_provider", reviewer_1_provider), ("reviewer_2_provider", reviewer_2_provider)):
        if raw_val is None:
            out.append(norm_g)
            continue
        norm_s, s_err = normalize_review_provider(raw_val)
        if norm_s is None:
            return None, None, None, s_err.replace("review_provider", field)
        out.append(norm_s)
    return norm_g, out[0], out[1], "ok"


def validate_session_ids(
    worker: str,
    rev1: str,
    rev2: str,
    *,
    review_provider: Optional[str] = None,
    reviewer_1_provider: Optional[str] = None,
    reviewer_2_provider: Optional[str] = None,
) -> Tuple[bool, str, bool]:
    norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
    if norm_p is None:
        return False, prov_err, False
    for role, sid in (("worker_session", worker), ("reviewer_1", rev1), ("reviewer_2", rev2)):
        if "`" in sid:
            return False, f"{role} {sid!r} must not contain backticks", False
    worker_is_uuid = bool(UUID_SESSION_RE.fullmatch(worker))
    if not worker_is_uuid and not NON_CHATGPT_WORKER_RE.fullmatch(worker):
        return False, f"worker_session {worker!r} is neither a valid UUID nor a valid gemini/opencode session ID", False
    for role, sid, slot_prov in (("reviewer_1", rev1, prov1), ("reviewer_2", rev2, prov2)):
        if is_gemini_review_provider(slot_prov):
            if not (UUID_SESSION_RE.fullmatch(sid) or GEMINI_REVIEWER_RE.fullmatch(sid)):
                return False, f"{role} {sid!r} is neither a valid UUID nor a valid gemini reviewer ID", False
        elif not UUID_SESSION_RE.fullmatch(sid):
            return False, f"{role} {sid!r} is not a valid UUID", False
    if len({worker.lower(), rev1.lower(), rev2.lower()}) != 3:
        return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct", False
    return True, "ok", worker_is_uuid
