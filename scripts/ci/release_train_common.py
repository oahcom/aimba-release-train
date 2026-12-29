"""Shared comment extraction, retry-bound parsing, and run-scoped lookup cache helpers."""
from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_common", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_common", sys.modules[__name__])

try:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env, parse_clamped_env
    from scripts.ci.release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from _release_train_turbo_runtime import parse_bounded_float_env, parse_clamped_env  # type: ignore[no-redef]
    from release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]

_ORIG_SUBPROCESS_RUN = subprocess.run

VALID_EVAL_PROVIDERS = ("gemini_with_chatgpt_fallback", "gemini", "chatgpt")
_LOWER_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_OWNER_REJECT_ISOLATION_MARKER = "aimba-owner-reject-isolation"
_FENCED_CODE_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*\r?$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]*`")
_OWNER_REJECT_ISOLATION_HTML_RE = re.compile(r"<!--\s*aimba-owner-reject-isolation\b", re.IGNORECASE)
PR_SUBJECT_SUFFIX_RE = re.compile(r"\(#([1-9][0-9]*)\)[ \t.,;:!?]*\Z")
PR_METADATA_JSON_FIELDS = (
    "number,title,body,headRefOid,createdAt,isDraft,labels,statusCheckRollup,"
    "comments,baseRefName,state,mergedAt,mergeCommit,closingIssuesReferences,files,updatedAt"
)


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
    """Return whether an HTML ``<!-- aimba-owner-reject-isolation...`` comment is present; None if malformed."""
    comments = extract_pr_metadata_entries(meta, "comments", missing_ok=True) if isinstance(meta, Mapping) else None
    if comments is None:
        return None
    found = False
    for comment in comments:
        body = comment.get("body") if isinstance(comment, Mapping) else comment
        if not isinstance(body, str):
            return None
        found = found or (_OWNER_REJECT_ISOLATION_MARKER in body.lower() and bool(_OWNER_REJECT_ISOLATION_HTML_RE.search(_INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", body)))))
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
        self._already_replayed_shas: Optional[frozenset[str]] = None
        self._tail_light_meta: Dict[int, Optional[Dict[str, Any]]] = {}
        self._tail_sup_comments: Dict[int, Tuple[Tuple[str, ...], bool]] = {}

    def get_pr_metadata(self, pr_number: int, fetcher: Callable[[int], Any]) -> Any:
        if not is_positive_int(pr_number):
            return fetcher(pr_number)
        if pr_number in self._pr_meta:
            return copy.deepcopy(self._pr_meta[pr_number])
        result = fetcher(pr_number)
        self._pr_meta[pr_number] = copy.deepcopy(result)
        return copy.deepcopy(result)

    def peek_pr_metadata(self, pr_number: int) -> Tuple[bool, Any]:
        if is_positive_int(pr_number) and pr_number in self._pr_meta:
            return True, copy.deepcopy(self._pr_meta[pr_number])
        return False, None

    def seed_pr_metadata(self, pr_number: int, payload: Any) -> None:
        if is_positive_int(pr_number) and pr_number not in self._pr_meta:
            self._pr_meta[pr_number] = copy.deepcopy(payload)

    def invalidate_pr_metadata(self, pr_numbers: Iterable[int]) -> None:
        for pr_number in pr_numbers:
            if is_positive_int(pr_number):
                self._pr_meta.pop(pr_number, None)
                self._tail_light_meta.pop(pr_number, None)

    def record_already_replayed_shas(self, shas: Sequence[str] | set[str] | frozenset[str]) -> None:
        self._already_replayed_shas = frozenset(
            str(s or "").strip().lower() for s in shas if str(s or "").strip()
        )

    def get_already_replayed_shas(self) -> Optional[frozenset[str]]:
        return self._already_replayed_shas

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

    def prefetch_tail_light_meta(
        self,
        pr_numbers: Sequence[int],
        fetcher: Callable[[Sequence[int]], Mapping[int, Optional[Dict[str, Any]]]],
    ) -> Dict[int, Optional[Dict[str, Any]]]:
        wanted = list(dict.fromkeys(int(n) for n in pr_numbers if is_positive_int(n)))
        missing = [n for n in wanted if n not in self._tail_light_meta]
        if missing:
            fetched = fetcher(missing)
            if isinstance(fetched, Mapping):
                for pr_num, payload in fetched.items():
                    if is_positive_int(pr_num):
                        self._tail_light_meta[int(pr_num)] = copy.deepcopy(payload)
        return {n: copy.deepcopy(self._tail_light_meta[n]) for n in wanted if n in self._tail_light_meta}

    def prefetch_tail_sup_comments(
        self,
        pr_numbers: Sequence[int],
        fetcher: Callable[[Sequence[int]], Mapping[int, Tuple[Tuple[str, ...], bool]]],
    ) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
        wanted = list(dict.fromkeys(int(n) for n in pr_numbers if is_positive_int(n)))
        missing = [n for n in wanted if n not in self._tail_sup_comments]
        if missing:
            fetched = fetcher(missing)
            if isinstance(fetched, Mapping):
                for pr_num, entry in fetched.items():
                    if is_positive_int(pr_num) and isinstance(entry, tuple) and len(entry) == 2:
                        self._tail_sup_comments[int(pr_num)] = (tuple(entry[0]), bool(entry[1]))
        return {n: self._tail_sup_comments[n] for n in wanted if n in self._tail_sup_comments}


def _parse_commit_message_output(stdout: str, *, subjects_only: bool) -> Dict[str, str]:
    out: Dict[str, str] = {}
    records = stdout.splitlines() if subjects_only else stdout.split("\x1e")
    sep = "\t" if subjects_only else "\x1f"
    for rec in records:
        if sep not in rec:
            continue
        raw_sha, msg = rec.split(sep, 1)
        norm = raw_sha.strip().lower()
        if norm:
            out[norm] = msg.strip()
    return out


def _run_guard_safe_subprocess(
    argv: Sequence[str], *, cwd: Optional[str] = None, timeout: float = 30.0
) -> subprocess.CompletedProcess[str]:
    guard = get_active_signal_guard()
    if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        return run_cancellable_subprocess(argv, cwd=cwd, timeout=timeout, guard=guard)
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout)


def read_local_commit_messages(
    repo_dir: Optional[str],
    shas: Sequence[str],
    *,
    subjects_only: bool = False,
) -> Dict[str, str]:
    """Batch-read commit subjects or full messages from local git; returns {} on error."""
    if not (repo_dir and shas):
        return {}
    fmt = "%H%x09%s" if subjects_only else "%H%x1f%B%x1e"
    out: Dict[str, str] = {}
    for start in range(0, len(shas), 200):
        chunk = [str(s).strip() for s in shas[start:start + 200] if str(s).strip()]
        if not chunk:
            continue
        try:
            proc = _run_guard_safe_subprocess(
                ["git", "show", "-s", f"--format={fmt}", *chunk],
                cwd=repo_dir, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return {}
        if proc.returncode != 0:
            return {}
        out.update(_parse_commit_message_output(proc.stdout, subjects_only=subjects_only))
    return out


def _resolve_pr_enrich_workers() -> int:
    return int(parse_clamped_env("AIMBA_PR_ENRICH_WORKERS", 8, min_value=1, max_value=8, as_int=True))


def enrich_prs_parallel(
    pr_numbers: Sequence[int],
    fetcher: Callable[[int], Dict[str, Any]],
) -> Dict[int, Dict[str, Any]]:
    """Enrich multiple candidate PRs concurrently while preserving Fail-Closed exceptions."""
    nums = list(pr_numbers)
    if not nums:
        return {}
    max_workers = _resolve_pr_enrich_workers()
    if len(nums) == 1:
        return {nums[0]: fetcher(nums[0])}
    results: Dict[int, Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {num: pool.submit(fetcher, num) for num in nums}
        for num in nums:
            results[num] = futs[num].result()
    return results


def rollup_entry_timestamp(entry: Mapping[str, Any]) -> str:
    """Return raw non-sentinel ISO timestamp string (completedAt/startedAt/createdAt); not TZ-normalized."""
    completed = str(entry.get("completedAt") or "").strip()
    if completed and not completed.startswith("0001-01-01"):
        return completed
    started = str(entry.get("startedAt") or "").strip()
    if started and not started.startswith("0001-01-01"):
        return started
    created = str(entry.get("createdAt") or "").strip()
    return "" if created.startswith("0001-01-01") else created


def parse_ordered_status_check_rollup(raw_checks: Sequence[Dict[str, Any]]) -> Dict[str, str]:
    """Build exact-case check name -> latest conclusion map ordered oldest->newest per normalized name.

    Case-variant spellings stay as separate keys synced to the newest verdict because callers
    (``release_train_main_sync``, ``release_train_selection`` via ``release_train_github``) do
    exact-case ``dict.get(req)`` lookups; do not treat ``len(result)`` as unique logical check count.
    """
    try:
        from scripts.ci._release_train_auto_merge_helpers import order_status_check_rollup_entries
    except ImportError:  # pragma: no cover
        from _release_train_auto_merge_helpers import order_status_check_rollup_entries  # type: ignore[no-redef]
    checks: Dict[str, str] = {}
    for _idx, c in order_status_check_rollup_entries(raw_checks):
        name = c.get("name") or c.get("context") or ""
        if name:
            val = (c.get("conclusion") or c.get("state") or "").lower()
            norm = name.strip().lower()
            for prev in list(checks):
                if prev != name and prev.strip().lower() == norm:
                    checks[prev] = val
            checks[name] = val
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
    if c_res.get("reply_state") != "captured" or c_res.get("receipt_durable") is not True:
        return False
    digest = c_res.get("reply_sha256") or c_res.get("archive_sha256")
    return bool(str(digest or "").strip())


def _is_durable_gemini_archive_receipt(c_res: Mapping[str, Any]) -> bool:
    if "receipt_durable" in c_res and c_res.get("receipt_durable") is not True:
        return False
    if "reply_state" in c_res and c_res.get("reply_state") is not None and c_res.get("reply_state") != "captured":
        return False
    is_gemini_exec = (
        str(c_res.get("provider") or "").strip().lower() == "gemini"
        or str(c_res.get("account") or "").strip().lower() == "gemini"
        or str(c_res.get("conversation_id") or "").strip().lower().startswith("gemini:")
    )
    if not is_gemini_exec:
        return False
    return bool(str(c_res.get("archive_path") or "").strip()) and bool(
        str(c_res.get("archive_sha256") or "").strip()
    )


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
    if (
        _is_durable_create_receipt(c_res)
        or _is_durable_gemini_archive_receipt(c_res)
        or _is_gemini_provider_pair(c_args, c_res)
    ):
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
            entry: Dict[str, Any] = {
                "number": pr_num if pr_num is not None else 0,
                "commit": str(raw_csha or ""),
                "reason": f"evidence: {reason}",
                **{k: True for k in ("deferred", "transient") if uitem.get(k) is True},
            }
            if mve := uitem.get("metadata_validation_error"):
                entry["metadata_validation_error"] = mve
            ejected.append(entry)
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


def validate_git_branch_name(branch: object, *, label: str = "default_branch") -> str:
    """Validate a git branch name strictly (git check-ref-format --branch subset, Fail-Closed)."""
    if (not isinstance(branch, str) or not branch or branch != branch.strip() or branch in ("@", "HEAD")
            or branch.startswith(("-", "/")) or branch.endswith(("/", ".")) or ".." in branch or "//" in branch or "@{" in branch
            or any(ord(ch) <= 32 or ord(ch) == 127 or ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf") or ch in "~^:?*[\\" for ch in branch)
            or any(not seg or seg in (".", "..") or seg.startswith(".") or seg.endswith(".lock") for seg in branch.split("/"))):
        raise ValueError(f"Invalid {label}: {branch!r}")
    return branch


def validate_safe_rel_path(rel_path: object, *, label: str = "rel_path") -> str:
    """Validate a safe POSIX relative path (no abs, traversal, flags, leading/trailing or non-ASCII spaces, or Cc/Cf)."""
    if (not isinstance(rel_path, str) or not rel_path or rel_path != rel_path.strip() or rel_path.startswith(("-", "/")) or rel_path.endswith("/")
            or "\\" in rel_path or ":" in rel_path or any(ord(ch) < 32 or ord(ch) == 127 or (ch.isspace() and ch != " ") or unicodedata.category(ch) in ("Cc", "Cf") for ch in rel_path)
            or any(not seg or seg != seg.strip() or seg in (".", "..") or seg.startswith("-") for seg in rel_path.split("/"))):
        raise ValueError(f"Invalid {label}: {rel_path!r}")
    return rel_path


def read_origin_main_required_checks_raw(repo_root: Path, *, default_branch: str = "main", rel_path: str = REQUIRED_CHECKS_REL_PATH) -> Optional[str]:
    """Read required checks JSON from origin/<default_branch>:<rel_path>; fail closed on errors."""
    try:
        branch = validate_git_branch_name(default_branch, label="default_branch")
        rel_path = validate_safe_rel_path(rel_path, label="required checks rel_path")
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    ref_name = f"refs/remotes/origin/{branch}"
    git_timeout = parse_bounded_float_env("AIMBA_REQUIRED_CHECKS_GIT_TIMEOUT_SECONDS", 15.0, min_value=1.0, max_value=120.0, strict_min=False)
    try:
        verify = _run_guard_safe_subprocess(["git", "-C", str(repo_root), "rev-parse", "--verify", "--quiet", ref_name], timeout=git_timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Failed to verify origin/{branch} in {repo_root}: git rev-parse timed out after {exc.timeout}s") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to verify origin/{branch} in {repo_root}: {exc}") from exc
    if verify.returncode != 0:
        err = (verify.stderr or "").strip()
        if (verify.returncode == 1 and not err) or (verify.returncode == 128 and "not a git repository" in err.lower() and not os.path.lexists(repo_root / ".git")):
            return None
        detail = err or (verify.stdout or "").strip() or f"exit_code={verify.returncode}"
        raise RuntimeError(f"Failed to verify origin/{branch} in {repo_root} (rc={verify.returncode}): {detail}")
    try:
        show = _run_guard_safe_subprocess(["git", "-C", str(repo_root), "show", f"origin/{branch}:{rel_path}"], timeout=git_timeout)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Failed to read origin/{branch}:{rel_path} in {repo_root}: git show timed out after {exc.timeout}s") from exc
    except OSError as exc:
        raise RuntimeError(f"Failed to read origin/{branch}:{rel_path} in {repo_root}: {exc}") from exc
    if show.returncode != 0:
        detail = (show.stderr or show.stdout or "").strip() or f"exit_code={show.returncode}"
        raise RuntimeError(f"Failed to read origin/{branch}:{rel_path} in {repo_root} (rc={show.returncode}): {detail}")
    return show.stdout


HEX40_RE = re.compile(r"^[0-9a-f]{40}$", re.I)
HEX_SHA_RE = re.compile(r"^[0-9a-f]{12,40}$", re.I)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
UUID_SESSION_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
NIL_UUID_SESSION = "00000000-0000-0000-0000-000000000000"
NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini[-:]|opencode-)[a-z0-9][a-z0-9._-]{2,63}$", re.I)
CANONICAL_NON_CHATGPT_WORKER_RE = re.compile(r"^(?:gemini|opencode)-(?P<suffix>[a-z0-9][a-z0-9._-]{2,63})$", re.I)
WORKER_PLACEHOLDER_SUFFIX_RE = re.compile(r"^(?:<[^>]+>|tbd|todo|n/a|none|null|placeholder|unknown)$", re.I)
GEMINI_REVIEWER_RE = re.compile(r"^gemini[-:][a-z0-9][a-z0-9._-]{2,63}$", re.I)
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


def canonicalize_session_id(sid: str) -> str:
    """Canonicalize session IDs so gemini:<id> and gemini-<id> map to the same key."""
    low = str(sid or "").strip().lower()
    return ("gemini-" + low[7:]) if low.startswith("gemini:") else low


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
    if len({canonicalize_session_id(worker), canonicalize_session_id(rev1), canonicalize_session_id(rev2)}) != 3:
        return False, "worker_session, reviewer_1, and reviewer_2 must all be distinct", False
    return True, "ok", worker_is_uuid


def validate_canonical_worker_session(worker: str, *, allow_chatgpt_uuid: bool = False) -> Tuple[bool, str]:
    """Validate worker_session against the cross-repo safe intersection of train and AMBA preflight rules."""
    cleaned = str(worker or "").strip()
    if not cleaned or "`" in cleaned or WORKER_PLACEHOLDER_SUFFIX_RE.fullmatch(cleaned):
        return False, f"worker_session {worker!r} is empty, contains backticks, or is a placeholder"
    if UUID_SESSION_RE.fullmatch(cleaned):
        if cleaned.lower() == NIL_UUID_SESSION:
            return False, f"worker_session {worker!r} must not be the nil UUID"
        if not allow_chatgpt_uuid:
            return False, f"non-ChatGPT worker_session {worker!r} must not be a bare UUID (use canonical gemini-<suffix> or opencode-<suffix>)"
        return True, "ok"
    m = CANONICAL_NON_CHATGPT_WORKER_RE.fullmatch(cleaned)
    if not m:
        return False, f"worker_session {worker!r} violates cross-repo safe intersection ^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$"
    if WORKER_PLACEHOLDER_SUFFIX_RE.fullmatch(m.group("suffix")):
        return False, f"worker_session {worker!r} uses a disallowed placeholder suffix"
    return True, "ok"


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
VERDICT_RELAX_HYPHEN_TECH_TERMS_ENV = "AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS"
_DEFAULT_BOOL_TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
_DEFAULT_BOOL_FALSE_VALUES = frozenset({"0", "false", "no", "off"})
# Fail-Closed whitelist: only allow full safe compound identifiers/phrases for
# owner-reject isolation checks; never allow bare `owner-reject` or `owner-rejected`.
_HYPHEN_TECH_REJECT_WHITELIST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?:(?:aimba-)?owner-reject(?:-|[ \t]+)isolation|(?:zero|no)[ \t]+owner-reject[ \t]+markers?)"
    r"(?![A-Za-z0-9_-])"
)


def parse_bool_env(
    env_name: str,
    *,
    default: bool = True,
    env: Mapping[str, str] | None = None,
    allowed_true: frozenset[str] = _DEFAULT_BOOL_TRUE_VALUES,
    allowed_false: frozenset[str] = _DEFAULT_BOOL_FALSE_VALUES,
    on_invalid: str = "false",
    log_prefix: str = "",
) -> bool:
    """Parse a boolean environment variable with explicit Fail-Closed invalid handling."""
    if on_invalid not in ("false", "raise"):
        raise ValueError(f"on_invalid must be 'false' or 'raise', got {on_invalid!r}")
    src = os.environ if env is None else env
    raw_val = src.get(env_name)
    if raw_val is None or not str(raw_val).strip():
        return bool(default)
    norm = str(raw_val).strip().lower()
    if norm in allowed_true:
        return True
    if norm in allowed_false:
        return False
    if on_invalid == "raise":
        allowed_desc = "/".join(sorted(allowed_false | allowed_true))
        raise ValueError(f"invalid {env_name}={raw_val!r}: expected {allowed_desc}")
    prefix = f"{log_prefix} " if log_prefix else ""
    print(f"{prefix}WARNING: invalid {env_name}={raw_val!r}; failing closed to False", file=sys.stderr)
    return False


def _is_verdict_relax_hyphen_tech_terms_enabled(env: Mapping[str, str] | None = None) -> bool:
    return parse_bool_env(
        VERDICT_RELAX_HYPHEN_TECH_TERMS_ENV,
        default=True,
        env=env,
        allowed_true=frozenset({"1"}),
        allowed_false=frozenset({"0"}),
        on_invalid="raise",
    )


def _is_hyphen_tech_reject_term(verdict_block: str, match: re.Match[str], prefix: str) -> bool:
    if not _is_verdict_relax_hyphen_tech_terms_enabled():
        return False
    line_start = verdict_block.rfind("\n", 0, match.start()) + 1
    line_end = verdict_block.find("\n", match.end())
    raw_line = verdict_block[line_start : len(verdict_block) if line_end == -1 else line_end]
    plain_line = _HTML_TAG_RE.sub("", raw_line).strip()
    if _VERDICT_KV_LINE_RE.match(plain_line) or _NARRATIVE_SUMMARY_KV_LINE_RE.match(plain_line):
        return False
    if _VERDICT_KEY_PREFIX_RE.search(prefix):
        return False
    rel_s, rel_e = match.start() - line_start, match.end() - line_start
    return any(wm.start() <= rel_s and rel_e <= wm.end() for wm in _HYPHEN_TECH_REJECT_WHITELIST_RE.finditer(raw_line))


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
            if _is_hyphen_tech_reject_term(verdict_block, m, prefix):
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
    _is_verdict_relax_hyphen_tech_terms_enabled()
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


def parse_iso_utc(ts: str) -> Optional[dt.datetime]:
    raw = (ts or "").strip()
    if not raw:
        return None
    try:
        parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return parsed.replace(tzinfo=dt.timezone.utc) if parsed.tzinfo is None else parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def effective_run_dt(run: Mapping[str, Any]) -> Optional[dt.datetime]:
    return parse_iso_utc(str(run.get("startedAt") or "")) or parse_iso_utc(str(run.get("createdAt") or ""))


def resolve_owner_gate_lock_timeout_seconds(env: Optional[Mapping[str, Any]] = None) -> float:
    return parse_bounded_float_env(
        "AIMBA_OWNER_GATE_LOCK_TIMEOUT_SECONDS", 15.0, min_value=1.0, max_value=300.0, strict_min=False, env=env,
    )


def save_json_atomic(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

