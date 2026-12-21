"""Shared comment extraction, retry-bound parsing, and run-scoped lookup cache helpers."""
from __future__ import annotations

import contextlib, copy, fcntl, json, os, re, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_common", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_common", sys.modules[__name__])

try:
    from .release_train_check_runs import check_run_recency_key
except ImportError:  # pragma: no cover
    from release_train_check_runs import check_run_recency_key  # type: ignore[no-redef]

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
        self._pr_evidence: Dict[Tuple[int, str], Tuple[bool, str]] = {}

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

    def verify_pr_evidence(self, meta: Any, verifier: Callable[[Any], Tuple[bool, str]]) -> Tuple[bool, str]:
        pr_num = meta.get("number") if isinstance(meta, dict) else None
        head_sha = str(meta.get("headRefOid") or "").strip().lower() if isinstance(meta, dict) else ""
        if not (is_positive_int(pr_num) and head_sha):
            return verifier(meta)
        key = (int(pr_num), head_sha)
        if key not in self._pr_evidence:
            self._pr_evidence[key] = verifier(meta)
        return self._pr_evidence[key]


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


class _RA:
    """Lazy proxy for owner_verdict (avoids startup import cycles)."""
    def __getattr__(self, k: str) -> Any:
        m = sys.modules.get("owner_verdict") or sys.modules.get("scripts.ci.owner_verdict")
        if m is None:
            m = __import__(f"{__package__}.owner_verdict", fromlist=["owner_verdict"]) if __package__ else __import__("owner_verdict")
        return getattr(m, k)


_ra: Any = _RA()
_HTML_TAG_RE, _ATX_HEADING_RE = re.compile(r"<[^>]+>"), re.compile(r"^\s*(#{1,6})\s+(.*?)\s*#*\s*$")
_VERDICT_HEADING_RE = re.compile(r"(?:final[\s_-]+verdict|verdict|final[\s_-]+decision|最终裁决|最终结论|裁决)", re.IGNORECASE)
_VERDICT_KV_LINE_RE = re.compile(r"^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|最终裁决|裁决)[*_\s]*[:：]\s*(.+?)\s*$", re.IGNORECASE)
_NARRATIVE_SUMMARY_KV_LINE_RE = re.compile(r"^\s*(?:[#>*_\-\s]*)(?:decision|status|conclusion|recommendation|outcome|结论)[*_\s]*[:：]\s*(.+?)\s*$", re.IGNORECASE)
_LEADING_VERDICT_TOKEN_RE = re.compile(
    r"^(?:(?:APPROVE|REJECT|REJECTED|REQUEST_CHANGES|CHANGES_REQUESTED|ACCEPT_WITH_CHANGES|NEEDS_CHANGES|NOT_APPROVE|NO_APPROVE|BLOCK|BLOCKED|DENY|DENIED|HOLD|DISAPPROVED|FAIL|FAILED)"
    r"(?=$|[\s*:：,，;；.。!！()（）【】/—–]|_+(?=$|[\s*:：,，;；.。!！()（）【】/—–]))"
    r"|(?:REJECTED|BLOCKED|FAILED|DENY|DENIED|HOLD|REQUEST_CHANGES|CHANGES_REQUESTED|NOT_APPROVE|NO_APPROVE|DISAPPROVED)-|APPROVE-(?:with|but|if|pending|conditional)\b)",
    re.IGNORECASE,
)
_VERDICT_JSON_RE = re.compile(r'"(?:final[\s_-]+)?verdict"\s*:\s*"([^"]+)"', re.IGNORECASE)
_STANDALONE_VERDICT_TOKENS = frozenset({
    "APPROVE", "REJECT", "REJECTED", "REQUEST_CHANGES", "ACCEPT_WITH_CHANGES", "CHANGES_REQUESTED",
    "BLOCK", "BLOCKED", "FAIL", "FAILED", "DENY", "DENIED", "HOLD", "DISAPPROVED", "NOT_APPROVE", "NO_APPROVE", "NEEDS_CHANGES",
})
_NEG, _WLD, _TGT, _REJ = r"cannot|can['’]t|do\s+not|don['’]t", r"would\s+not|wouldn['’]t", r"(?:(?:this|the)(?:\s+proposed)?\s+)?(?:pr|change|commit|patch|release)", r"reject(?:s|ed|ing)?"
_ZERO, _COND, _SP, _AP = r"(?:none|0|no|n/a|无)\b", r"conditional|revoked|withdrawn|rescinded", r"[\s_-]+", r"approv\w*"
_NO_AP_SAFE, _AP_AUX, _AP_ACT = r"(?:blocker|issue|defect|problem|concern|warning|error|gap|item|comment|note|feedback|change|conflict|failure|finding|risk)s?\b", r"(?:is|was|remains|has\s+been|will\s+be|should\s+be|must\s+be|can\s+be)", r"(?:granted|given|issued|provided|approved|recommended|warranted|justified)"
_HARD_VETO_PATTERN = (
    rf"(?:(?<![A-Za-z])(?:(?:{_NEG}|{_WLD}|will\s+not|won['’]t|unable\s+to|refuse(?:s|d)?\s+to)\s+approve|not{_SP}approve(?:d)?|no{_SP}approve|not\s+approving|(?:{_NEG})\s+merge"
    rf"|no\s+approval(?:\s+(?:{_AP_AUX}\s+)?{_AP_ACT}|(?!\s+{_NO_AP_SAFE}))"
    rf"|approval\s+(?:(?:{_AP_AUX}\s+)?(?:not\s+{_AP_ACT}|denied|rejected|withheld|refused|blocked|{_COND}|contingent|subject\s+to)|(?:(?:is|was|has|have|should|must)n['’]t|won['’]t|can['’]t|cannot|(?:has|have|will|should|must|can)\s+not)\s+(?:been\s+|be\s+)?{_AP_ACT})"
    rf"|(?:withhold(?:s|ing)?|deny(?:ing)?|denies|denied|refus(?:e|es|ed|ing)|decline(?:s|d|ing)?|not\s+(?:grant(?:ing)?|giv(?:e|ing)))\s+(?:the\s+|this\s+)?approval"
    rf"|accept{_SP}with{_SP}changes|request(?:ing)?{_SP}changes|changes{_SP}requested(?!\s*[:：]\s*{_ZERO})|needs{_SP}changes|disapprov(?:e|es|ed|ing|al)|(?:i|we|reviewer|this\s+review)\s+{_REJ}|{_REJ}\s+{_TGT}"
    rf"|{_TGT}\s+(?:is|was|has\s+been|should\s+be|must\s+be)\s+rejected|rejected\s+by\s+(?:the\s+)?reviewer|(?:{_COND})\s+approval|conditional(?:ly)?{_SP}{_AP}|not\s+an\s+unconditional\s+approval"
    rf"|(?:{_NEG}|{_WLD}|unable\s+to|not)\s+recommend(?:ing)?\s+{_AP}|recommend\s+against\s+{_AP}|not\s+recommended\s+for\s+(?:{_AP}|merge|merging|release)|oppose\s+{_AP})(?=$|[^A-Za-z])"
    r"|不予批准|不能批准|不批准|不予通过|不建议批准|不建议通过|拒绝合入|驳回发布|暂不合入|有条件批准)"
)
_VERDICT_BLOCK_CONFLICT_PATTERN = rf"(?:(?<![A-Za-z])(?:{_REJ}(?!\s+prs?\s*[:：]\s*{_ZERO})|prohibited|cannot\s+proceed|(?:is|are|remains?|still|currently)\s+blocked|blocked\s+(?:by|pending|until|on|due\s+to|because))(?=$|[^A-Za-z])|拒绝|驳回|打回|退回修改|需修改|需要修改|不通过|不同意|否决|被阻塞|仍阻塞|存在阻塞|受阻|有条件通过)"
_HARD_VETO_RE = re.compile(_HARD_VETO_PATTERN, re.IGNORECASE)
_GLOBAL_CONFLICT_RE = _NARRATIVE_CONFLICT_RE = re.compile(rf"(?:{_HARD_VETO_PATTERN}|{_VERDICT_BLOCK_CONFLICT_PATTERN})", re.IGNORECASE)
_NEGATED_REJ_PREFIX_RE = re.compile(r"(?:(?:does|do|did|would|will|should)[ \t]+not[ \t]+(?:warrant|justify|require|merit)|(?:doesn['’]t|don['’]t|didn['’]t|wouldn['’]t|won['’]t)[ \t]+(?:warrant|justify|require|merit)|no[ \t]+(?:reason|need|basis|grounds)[ \t]+to|not[ \t]+(?:warranting|justifying|requiring))[ \t]+$", re.IGNORECASE)
_VERDICT_KEY_PREFIX_RE = re.compile(r'''(?:(?:verdict|decision|status|conclusion|审查结论|结论|裁决|判定)[ \t"'`*\])]*|^[^\n\w]*)[ \t]*[:：=][ \t"'\[(`*]*$''', re.IGNORECASE)
_DOMAIN_REJECTED_SUFFIX_RE = re.compile(r"^(?:[ \t]*(?:与|和|/|or|and)[ \t]*consolidated|[ \t]+(?:state|status|lifecycle|variant|enum|状态|状态机)(?=$|[^A-Za-z]))", re.IGNORECASE)
_DOMAIN_REJECTED_FAIL_CLOSED_SUFFIX_RE = re.compile(r"^[ \t]+fail[- \t]+closed(?=$|[^A-Za-z])", re.IGNORECASE)
_TECH_INPUT_REJECTED_PREFIX_RE = re.compile(r"\b(?:inputs?|payloads?|tokens?|headers?|request_body|arguments?|args?|configs?|schemas?|retry-after|timeouts?|values?|fields?|params?|parameters?|entries|entry|records?|queries|query|options?|flags?)\b(?:[^.\n]{0,32}?\b(?:is|are|was|were|be|been))?[ \t]+$", re.IGNORECASE)
_DECISION_SUBJECT_REJECTED_PREFIX_RE = re.compile(r"\b(?:pr|pull[ \t]+request|changes?|patch(?:es)?|merge[sd]?|reviews?|reviewers?|submissions?|verdicts?|decisions?|requests?|releases?|owners?)\b", re.IGNORECASE)


def _strip_markdown_code(text: str) -> str:
    return _ra._strip_non_authoritative_text(text)


def _normalize_verdict_value(raw: str) -> str:
    return _HTML_TAG_RE.sub("", raw or "").strip().strip("*_`#\"'[]()（）【】 \t").rstrip(".。!！;；,，").strip()


def _has_hard_veto(text: str) -> bool:
    return any(not (m.group(0).lower().startswith("reject") and _NEGATED_REJ_PREFIX_RE.search(text[max(0, m.start() - 64):m.start()])) for m in _HARD_VETO_RE.finditer(text))


def _has_global_conflict(verdict_block: str) -> bool:
    for m in _GLOBAL_CONFLICT_RE.finditer(verdict_block):
        tok = m.group(0).lower()
        if tok.startswith("reject"):
            prefix = verdict_block[max(0, m.start() - 64):m.start()]
            if _NEGATED_REJ_PREFIX_RE.search(prefix):
                continue
            if tok == "rejected" and not _VERDICT_KEY_PREFIX_RE.search(prefix):
                suffix, line_prefix = verdict_block[m.end():m.end() + 48], prefix.rsplit("\n", 1)[-1]
                is_tech_fc = (
                    _DOMAIN_REJECTED_FAIL_CLOSED_SUFFIX_RE.search(suffix)
                    and _TECH_INPUT_REJECTED_PREFIX_RE.search(line_prefix)
                    and not _DECISION_SUBJECT_REJECTED_PREFIX_RE.search(line_prefix)
                )
                if _DOMAIN_REJECTED_SUFFIX_RE.search(suffix) or is_tech_fc:
                    continue
        return True
    return False


def _section_has_verdict_line(lines: Sequence[str]) -> bool:
    if _VERDICT_JSON_RE.search("\n".join(lines)):
        return True
    for raw in lines:
        if not (plain := _HTML_TAG_RE.sub("", raw).strip()):
            continue
        kv, sm = _VERDICT_KV_LINE_RE.match(plain), _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain)
        has_kv = bool(kv and kv.group(1).strip("*_ \t"))
        has_standalone = _normalize_verdict_value(plain).upper() in _STANDALONE_VERDICT_TOKENS
        has_summary = bool(sm and (_LEADING_VERDICT_TOKEN_RE.match(_normalize_verdict_value(sm.group(1))) or _GLOBAL_CONFLICT_RE.search(sm.group(1))))
        if has_kv or has_standalone or has_summary:
            return True
    return False


def _extract_verdict_context_block(text: str) -> str:
    sections, level, heading, buf = [], 0, "", []
    for line in text.splitlines():
        if m := _ATX_HEADING_RE.match(line):
            if buf or level:
                sections.append((level, heading, buf))
            level, heading, buf = len(m.group(1)), _HTML_TAG_RE.sub("", m.group(2)).strip(), [line]
        else:
            buf.append(line)
    if buf or level:
        sections.append((level, heading, buf))
    if len(sections) <= 1 and (not sections or sections[0][0] == 0):
        return text
    out, active_level = [], None
    for sec_level, sec_heading, sec_lines in sections:
        in_verdict = False
        if sec_level:
            if _VERDICT_HEADING_RE.search(sec_heading):
                in_verdict, active_level = True, sec_level
            elif active_level is not None and sec_level > active_level:
                in_verdict = True
            else:
                active_level = None
        if in_verdict or _section_has_verdict_line(sec_lines):
            out.extend(sec_lines)
    return "\n".join(out)


def parse_strict_final_verdict(reply_text: str) -> Tuple[bool, str]:
    if not reply_text or not reply_text.strip():
        return False, "empty review reply"
    stripped = _strip_markdown_code(reply_text)
    verdict_block = _extract_verdict_context_block(stripped)
    if _has_hard_veto(stripped) or (verdict_block and _has_global_conflict(verdict_block)):
        return False, "global negative or conditional verdict phrase detected"
    declarations = [_normalize_verdict_value(m.group(1)) for m in _VERDICT_JSON_RE.finditer(stripped)]
    for raw_line in stripped.splitlines():
        if not (plain := _HTML_TAG_RE.sub("", raw_line).strip()):
            continue
        if kv := _VERDICT_KV_LINE_RE.match(plain):
            if kv.group(1).strip("*_ \t"):
                declarations.append(_normalize_verdict_value(kv.group(1)))
        elif sm := _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain):
            norm_s = _normalize_verdict_value(sm.group(1))
            if norm_s.upper() in _STANDALONE_VERDICT_TOKENS or _LEADING_VERDICT_TOKEN_RE.match(norm_s) or _NARRATIVE_CONFLICT_RE.search(norm_s):
                declarations.append(norm_s)
        elif (norm_l := _normalize_verdict_value(plain)).upper() in _STANDALONE_VERDICT_TOKENS:
            declarations.append(norm_l.upper())
    if not declarations:
        return False, "no explicit final verdict declaration found"
    for val in declarations:
        if val.upper() != "APPROVE":
            return False, f"non-APPROVE or ambiguous verdict declaration {val!r}"
    return True, "ok"


REQUIRED_CHECKS: Tuple[str, ...] = ("BMCP conformance suite (hard gate)", "GOV-DOC-001 structural checks", "Test reachability")
READY_LABEL = "ready-for-release"
EJECTED_LABEL = "release-ejected"
BLOCKING_LABELS = (EJECTED_LABEL, "release-train-ejected", "do-not-merge", "needs-owner-triage", "owner-reject", "owner-rejected")
REQUIRED_CHECKS_APP_ID = 15368
CST = timezone(timedelta(hours=8))


@dataclass
class CandidatePR:
    number: int
    title: str
    head_sha: str
    created_at: str
    is_draft: bool
    labels: List[str]
    checks: Dict[str, str] = field(default_factory=dict)
    comments: List[str] = field(default_factory=list)
    base_branch: str = "main"
    body: str = ""
    closing_issues: List[int] = field(default_factory=list)


def evaluate_checks(check_runs: Sequence[Dict[str, Any]], required: Sequence[str] = REQUIRED_CHECKS) -> Tuple[str, List[str]]:
    latest: Dict[str, Tuple[Tuple[int, str, int], str, str]] = {}
    for idx, run in enumerate(check_runs or []):
        name = run.get("name") or ""
        if name not in required:
            continue
        app_info = run.get("app")
        if not isinstance(app_info, dict) or app_info.get("id") is None or int(app_info["id"]) != REQUIRED_CHECKS_APP_ID:
            continue
        key, status, conclusion, prev = check_run_recency_key(run, idx), (run.get("status") or "").lower(), (run.get("conclusion") or "").lower(), latest.get(name)
        if prev is None or key > prev[0]:
            latest[name] = (key, status, conclusion)

    missing_or_pending: List[str] = []
    failed: List[str] = []
    for req in required:
        if req not in latest:
            missing_or_pending.append(f"{req}:missing")
            continue
        _key, status, conclusion = latest[req]
        if status != "completed":
            missing_or_pending.append(f"{req}:{status or 'pending'}")
        elif conclusion != "success":
            failed.append(f"{req}:{conclusion or 'unknown'}")

    if failed:
        return "FAILURE", failed
    if missing_or_pending:
        return "PENDING", missing_or_pending
    return "SUCCESS", []


def sort_prs_with_p0_hotfix(prs: Sequence[Any], *, trusted_hotfix_prs: frozenset[int] = frozenset()) -> List[Any]:
    """Sort PRs with verified P0 hotfix PRs first, then by (created_at, number)."""
    return sorted(prs, key=lambda p: (0 if p.number in trusted_hotfix_prs else 1, p.created_at, p.number))


_SAFE_GIT_CONFIG_FLAGS: Tuple[str, ...] = ("-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "fetch.writeCommitGraph=false")
_THREAD_HELD_REPO_LOCKS = threading.local()


def _lock_key(repo_dir: Path) -> str:
    return str(Path(f"{repo_dir}.lock").resolve())


def is_managed_repo_lock_held(repo_dir: Path) -> bool:
    """Return True if the current thread currently holds `managed_repo_lock(repo_dir)`."""
    held = getattr(_THREAD_HELD_REPO_LOCKS, "counts", None)
    return bool(held) and int(held.get(_lock_key(repo_dir), 0)) > 0


@contextlib.contextmanager
def managed_repo_lock(repo_dir: Path, *, timeout_seconds: float = 60.0) -> Iterator[None]:
    """Serialize concurrent access to a shared managed git clone via non-blocking fcntl.flock."""
    lock_path = Path(f"{repo_dir}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    key = str(lock_path.resolve())
    deadline = time.monotonic() + max(0.0, float(timeout_seconds))
    with open(lock_path, "a+", encoding="utf-8") as fh:
        while True:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out after {timeout_seconds}s waiting for repo lock: {lock_path}") from exc
                time.sleep(0.1)
        held = getattr(_THREAD_HELD_REPO_LOCKS, "counts", None)
        if held is None:
            held = {}
            _THREAD_HELD_REPO_LOCKS.counts = held
        held[key] = int(held.get(key, 0)) + 1
        try:
            yield
        finally:
            remaining = int(held.get(key, 1)) - 1
            if remaining <= 0:
                held.pop(key, None)
            else:
                held[key] = remaining
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _is_valid_release_branch_date(branch: str) -> bool:
    """Return whether a release branch suffix is a real YYYY-MM-DD calendar date."""
    try:
        datetime.strptime(branch.removeprefix("release/"), "%Y-%m-%d")
    except ValueError:
        return False
    return True


class CIQueueTimeoutError(RuntimeError):
    """Raised Fail-Closed when required CI checks remain queued/pending past timeout."""


def build_integration_protection_payload(required_checks: Sequence[str], *, locked: bool = False) -> Dict[str, Any]:
    """Build the canonical protection payload for a release/* daily integration branch (strict=False)."""
    if not required_checks:
        raise ValueError("required_checks must not be empty")
    return {
        "required_status_checks": {"strict": False, "checks": [{"context": str(check), "app_id": REQUIRED_CHECKS_APP_ID} for check in required_checks]},
        "enforce_admins": True, "required_pull_request_reviews": None, "restrictions": None,
        "required_linear_history": True, "allow_force_pushes": False, "allow_deletions": False, "lock_branch": bool(locked),
    }


DEFAULT_SUPERSEDES_CUTOFF_UTC, SUPERSEDES_CUTOFF_ENV_VAR, MAX_COMBINE_UNIT_COMMITS = "2026-12-21T02:30:00Z", "AIMBA_SUPERSEDES_CUTOFF_UTC", 6


def _parse_utc_timestamp_common(raw: Any) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    dt = datetime.fromisoformat(cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)


def get_supersedes_cutoff_utc(cutoff_utc: Optional[str] = None) -> datetime:
    raw = str(cutoff_utc).strip() if cutoff_utc is not None else (os.environ.get(SUPERSEDES_CUTOFF_ENV_VAR, "").strip() or DEFAULT_SUPERSEDES_CUTOFF_UTC)
    return _parse_utc_timestamp_common(raw)


def is_supersedes_disallowed(timestamp: Optional[str] = None, *, cutoff_utc: Optional[str] = None) -> Tuple[bool, str]:
    """Fail-Closed check: return (True, reason) when legacy supersedes is disallowed at timestamp."""
    try:
        cutoff_dt = get_supersedes_cutoff_utc(cutoff_utc)
    except ValueError as exc:
        return True, f"invalid supersedes cutoff configuration: {exc}"
    if timestamp is None:
        ts_dt = datetime.now(timezone.utc)
    else:
        try:
            ts_dt = _parse_utc_timestamp_common(timestamp)
        except ValueError as exc:
            return True, f"invalid timestamp {timestamp!r} for supersedes cutoff evaluation: {exc}"
    if ts_dt >= cutoff_dt:
        return True, f"Aimba-Supersedes-Commit / ours silent drop is disallowed at/after cutoff {cutoff_dt.strftime('%Y-%m-%dT%H:%M:%SZ')} (got {ts_dt.strftime('%Y-%m-%dT%H:%M:%SZ')}); use Aimba-Combine-With-Commit instead"
    return False, "ok"


def normalize_and_check_sup_comb(supersedes_commits: Sequence[str], combine_with_commits: Sequence[str], *, now_utc: Optional[str], supersedes_cutoff_utc: Optional[str]) -> Tuple[Tuple[str, ...], Tuple[str, ...], Optional[str]]:
    sup_list = tuple(str(s).strip().lower() for s in (supersedes_commits or ()) if str(s).strip())
    comb_list = tuple(dict.fromkeys(str(s).strip().lower() for s in (combine_with_commits or ()) if str(s).strip()))
    if sup_list:
        disallowed, sup_reason = is_supersedes_disallowed(now_utc, cutoff_utc=supersedes_cutoff_utc)
        if disallowed:
            return (), (), f"supersedes_commits rejected: {sup_reason}"
    if comb_list:
        bad_comb = [c for c in comb_list if not is_hex40(c)]
        if bad_comb:
            return (), (), f"combine_with_commits requires strict 40-char hex SHAs, got {bad_comb!r}"
        if len(comb_list) > MAX_COMBINE_UNIT_COMMITS - 1:
            return (), (), f"combine_with_commits count {len(comb_list)} exceeds bounded limit {MAX_COMBINE_UNIT_COMMITS - 1}"
    return sup_list, comb_list, None
