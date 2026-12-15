"""Shared comment extraction, retry-bound parsing, and run-scoped lookup cache helpers."""
from __future__ import annotations

import base64
import copy
import json
import os
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_common", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_common", sys.modules[__name__])

VALID_EVAL_PROVIDERS = ("gemini_with_chatgpt_fallback", "gemini", "chatgpt")
EJECTED_LABEL = "release-ejected"
BLOCKING_LABELS = (
    EJECTED_LABEL,
    "release-train-ejected",
    "do-not-merge",
    "needs-owner-triage",
    "owner-reject",
    "owner-rejected",
)
_AUTH_DEDUP_KEYS = frozenset({"http.https://github.com/.extraheader", "credential.helper"})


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


def build_github_git_env(
    base_env: Optional[Dict[str, str]] = None,
    *,
    token: Optional[str] = None,
) -> Dict[str, str]:
    """Build git env with deduplicated in-memory GitHub HTTPS extraheader auth."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    existing: List[Tuple[str, str]] = []
    try:
        raw_count = int((env.get("GIT_CONFIG_COUNT") or "0").strip() or "0")
    except ValueError:
        raw_count = 0
    for idx in range(max(0, raw_count)):
        k = env.pop(f"GIT_CONFIG_KEY_{idx}", None)
        v = env.pop(f"GIT_CONFIG_VALUE_{idx}", None)
        if k is not None and v is not None and k.strip().lower() not in _AUTH_DEDUP_KEYS:
            existing.append((k, v))
    tok = (token if token is not None else (env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or "")).strip()
    cfg_items: List[Tuple[str, str]] = [
        *existing,
        ("http.version", "HTTP/1.1"),
        ("http.lowSpeedLimit", "1000"),
        ("http.lowSpeedTime", "30"),
    ]
    if tok:
        b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
        cfg_items.extend([
            ("credential.helper", ""),
            ("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {b64}"),
        ])
    env["GIT_CONFIG_COUNT"] = str(len(cfg_items))
    for idx, (k, v) in enumerate(cfg_items):
        env[f"GIT_CONFIG_KEY_{idx}"] = k
        env[f"GIT_CONFIG_VALUE_{idx}"] = v
    return env


def signal_process_group(proc: Optional[subprocess.Popen[Any]], signum: int) -> None:
    """Best-effort propagate a signal to an active child process group (valid until reaped)."""
    if proc is not None and proc.pid > 0:
        try:
            os.killpg(proc.pid, signum)
        except (ProcessLookupError, PermissionError, OSError):
            pass


def _terminate_remaining_process_group(pgid: int, *, grace_seconds: float) -> None:
    """Ensure no descendant remains alive in pgid (SIGTERM -> bounded wait -> SIGKILL)."""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        return
    deadline = time.monotonic() + max(0.0, grace_seconds)
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return
        time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def run_interruptible_subprocess(
    argv: Sequence[str],
    *,
    input_text: str = "",
    timeout_seconds: float = 7200.0,
    env: Optional[Mapping[str, str]] = None,
    stop_requested_fn: Optional[Callable[[], bool]] = None,
    poll_interval: float = 0.25,
    grace_seconds: float = 2.0,
    shutdown_deadline_fn: Optional[Callable[[], Optional[float]]] = None,
) -> subprocess.CompletedProcess[str]:
    """Run argv in its own process group, aborting promptly via SIGTERM->SIGKILL on stop_requested_fn."""
    if stop_requested_fn is not None and stop_requested_fn():
        raise InterruptedError("stop requested before subprocess launch")
    proc = subprocess.Popen(
        list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=None if env is None else dict(env), start_new_session=True,
    )
    eff_limit = float(timeout_seconds) if (timeout_seconds is not None and float(timeout_seconds) > 0) else 7200.0
    deadline = time.monotonic() + eff_limit
    first = True
    try:
        while True:
            if stop_requested_fn is not None and stop_requested_fn():
                raise InterruptedError("stop requested during subprocess execution")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(list(argv), eff_limit)
            try:
                out, err = proc.communicate(input=input_text if first else None, timeout=min(poll_interval, remaining))
                return subprocess.CompletedProcess(list(argv), proc.returncode, out, err)
            except subprocess.TimeoutExpired:
                first = False
    except BaseException:
        signal_process_group(proc, signal.SIGTERM)
        wait_grace = max(0.05, float(grace_seconds))
        if shutdown_deadline_fn is not None:
            shared_deadline = shutdown_deadline_fn()
            if shared_deadline is not None:
                wait_grace = max(0.01, min(wait_grace, shared_deadline - time.monotonic()))
        try:
            proc.wait(timeout=wait_grace)
        except subprocess.TimeoutExpired:
            signal_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        _terminate_remaining_process_group(proc.pid, grace_seconds=0.2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        raise
