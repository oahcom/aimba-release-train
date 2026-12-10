#!/usr/bin/env python3
"""Preflight contract checks, diagnostics, rollover retargeting, and staging hygiene (Issue #63)."""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

DEFAULT_MIN_TMP_FREE_MB = 128
DEFAULT_SO_MCP_READYZ_TIMEOUT_SECONDS = 5.0
DEFAULT_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS = 60.0
DEFAULT_REQUIRED_CHECKS_APP_ID = 15368

TRANSIENT_CHECK_CONCLUSIONS = frozenset({
    "stale",
    "startup_failure",
    "timed_out",
    "cancelled",
    "action_required",
})

SO_MCP_RATE_LIMIT_CODES = frozenset({
    "RESOURCE_EXHAUSTED",
    "RATE_LIMITED",
    "ACCOUNT_COOLDOWN",
    "TOO_MANY_REQUESTS",
    "HTTP_429",
})

_SO_MCP_RL_DETAIL_RE = re.compile(
    r"\b(?:resource_exhausted|account_cooldown|rate_limited|too\s+many\s+requests|http\s*429|cooldown)\b",
    re.IGNORECASE,
)
_RETRY_AFTER_TEXT_RE = re.compile(
    r"(?:retry_after_seconds|retry_after|cooldown_seconds|cooldown)\s*[:=]\s*(\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_STAGING_DATE_RE = re.compile(r"^release-staging/(\d{4}-\d{2}-\d{2})$")
_UNAVAILABLE_POOL_STATUSES = frozenset({"exhausted", "cooldown", "rate_limited", "unavailable"})


def _parse_non_negative_int(raw: str, name: str) -> int:
    text = raw.strip()
    if not re.fullmatch(r"\d+", text):
        raise ValueError(f"Invalid {name}={raw!r}: must be a non-negative integer")
    return int(text)


def _parse_positive_int(raw: str, name: str) -> int:
    val = _parse_non_negative_int(raw, name)
    if val <= 0:
        raise ValueError(f"Invalid {name}={raw!r}: must be a positive integer")
    return val


def _parse_finite_float(raw: str, name: str, *, require_positive: bool = False) -> float:
    text = raw.strip()
    try:
        val = float(text)
    except ValueError as exc:
        raise ValueError(f"Invalid {name}={raw!r}: must be a finite number") from exc
    if not math.isfinite(val) or val < 0.0 or (require_positive and val <= 0.0):
        bound = "positive" if require_positive else "non-negative"
        raise ValueError(f"Invalid {name}={raw!r}: must be a finite {bound} number")
    return val


def validate_preflight_env(env: Mapping[str, str]) -> Dict[str, Any]:
    """Validate release-train preflight environment contracts (Fail-Closed on invalid values)."""
    parsed: Dict[str, Any] = {
        "min_tmp_free_mb": DEFAULT_MIN_TMP_FREE_MB,
        "so_mcp_readyz_url": "",
        "so_mcp_readyz_timeout_seconds": DEFAULT_SO_MCP_READYZ_TIMEOUT_SECONDS,
        "so_mcp_max_cooldown_wait_seconds": DEFAULT_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS,
    }
    raw_tmp = (env.get("AIMBA_MIN_TMP_FREE_MB") or "").strip()
    if raw_tmp:
        parsed["min_tmp_free_mb"] = _parse_non_negative_int(raw_tmp, "AIMBA_MIN_TMP_FREE_MB")

    raw_readyz = (env.get("AIMBA_SO_MCP_READYZ_URL") or "").strip()
    if raw_readyz:
        u = urllib.parse.urlsplit(raw_readyz)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(
                f"Invalid AIMBA_SO_MCP_READYZ_URL={raw_readyz!r}: must be http(s) URL with hostname"
            )
        parsed["so_mcp_readyz_url"] = raw_readyz

    raw_timeout = (env.get("AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS") or "").strip()
    if raw_timeout:
        parsed["so_mcp_readyz_timeout_seconds"] = _parse_finite_float(
            raw_timeout, "AIMBA_SO_MCP_READYZ_TIMEOUT_SECONDS", require_positive=True
        )

    raw_cooldown = (env.get("AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS") or "").strip()
    if raw_cooldown:
        parsed["so_mcp_max_cooldown_wait_seconds"] = _parse_finite_float(
            raw_cooldown, "AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS", require_positive=False
        )

    raw_age = (env.get("AIMBA_BASELINE_MAX_AGE_SECONDS") or "").strip()
    if raw_age:
        parsed["baseline_max_age_seconds"] = _parse_positive_int(
            raw_age, "AIMBA_BASELINE_MAX_AGE_SECONDS"
        )

    raw_max_commits = (env.get("AIMBA_MAX_COMMITS_PER_BATCH") or "").strip()
    if raw_max_commits:
        parsed["max_commits_per_batch"] = _parse_non_negative_int(
            raw_max_commits, "AIMBA_MAX_COMMITS_PER_BATCH"
        )

    raw_retries = (env.get("AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES") or "").strip()
    if raw_retries:
        retries = _parse_non_negative_int(raw_retries, "AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES")
        if retries > 5:
            raise ValueError(
                f"Invalid AIMBA_DISPATCH_OUTCOME_UNKNOWN_RETRIES={retries}: must be in [0, 5]"
            )
        parsed["outcome_unknown_retries"] = retries
    return parsed


def check_tmp_disk_space(
    *,
    min_free_mb: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
    tmp_dir: Optional[str] = None,
    disk_usage_fn: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Fail-Closed preflight check for temporary workspace free disk space."""
    if min_free_mb is None:
        raw = ((env if env is not None else os.environ).get("AIMBA_MIN_TMP_FREE_MB") or "").strip()
        required_mb = _parse_non_negative_int(raw, "AIMBA_MIN_TMP_FREE_MB") if raw else DEFAULT_MIN_TMP_FREE_MB
    else:
        if isinstance(min_free_mb, bool) or not isinstance(min_free_mb, int) or min_free_mb < 0:
            raise ValueError(f"min_free_mb must be a non-negative integer, got {min_free_mb!r}")
        required_mb = min_free_mb

    target_dir = tmp_dir or tempfile.gettempdir()
    usage = (disk_usage_fn or shutil.disk_usage)(target_dir)
    free_bytes = int(getattr(usage, "free", 0))
    free_mb = free_bytes / (1024.0 * 1024.0)
    if required_mb > 0 and free_bytes < required_mb * 1024 * 1024:
        raise RuntimeError(
            f"Fail-Closed preflight: insufficient temp disk space in {target_dir} "
            f"(free={free_mb:.1f}MB < required={required_mb}MB)"
        )
    return {
        "ok": True,
        "path": target_dir,
        "free_mb": round(free_mb, 1),
        "required_mb": required_mb,
    }


def _ensure_require_worker_param(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise RuntimeError(f"Fail-Closed preflight: invalid so-mcp /readyz URL {url!r}")
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    if not any(k == "require_worker" for k, _ in query):
        query.append(("require_worker", "1"))
    return urllib.parse.urlunsplit((
        parts.scheme, parts.netloc, parts.path or "/readyz",
        urllib.parse.urlencode(query), parts.fragment,
    ))


def _check_readyz_payload_health(payload: Mapping[str, Any], final_url: str) -> None:
    for flag in ("ok", "ready", "worker_alive", "worker_ready"):
        if flag in payload and payload[flag] is False:
            raise RuntimeError(
                f"Fail-Closed preflight: so-mcp /readyz reported {flag}=false at {final_url}"
            )
    pool_status = str(payload.get("pool_status") or "").strip().lower()
    if pool_status in _UNAVAILABLE_POOL_STATUSES:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp account pool status={pool_status!r} at {final_url}"
        )
    if payload.get("all_in_cooldown") is True:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp account pool all_in_cooldown=true at {final_url}"
        )
    avail = payload.get("available_accounts")
    if isinstance(avail, int) and not isinstance(avail, bool) and avail == 0:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp available_accounts=0 at {final_url}"
        )
    pool = payload.get("account_pool")
    if isinstance(pool, Mapping):
        p_avail = pool.get("available")
        if isinstance(p_avail, int) and not isinstance(p_avail, bool) and p_avail == 0:
            raise RuntimeError(
                f"Fail-Closed preflight: so-mcp account_pool.available=0 at {final_url}"
            )
        if pool.get("all_in_cooldown") is True:
            raise RuntimeError(
                f"Fail-Closed preflight: so-mcp account_pool.all_in_cooldown=true at {final_url}"
            )


def check_so_mcp_readyz(
    url: str,
    *,
    timeout_seconds: float = DEFAULT_SO_MCP_READYZ_TIMEOUT_SECONDS,
    opener: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Verify so-mcp `/readyz?require_worker=1` health and account pool availability (Fail-Closed)."""
    final_url = _ensure_require_worker_param(url.strip())
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(final_url, timeout=timeout_seconds) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp /readyz HTTP {exc.code} at {final_url}"
        ) from exc
    except Exception as exc:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp /readyz unreachable at {final_url}: {exc}"
        ) from exc

    if status != 200:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp /readyz returned HTTP {status} at {final_url}"
        )
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp /readyz returned non-JSON payload at {final_url}"
        ) from exc
    if not isinstance(payload, dict):
        raise RuntimeError(
            f"Fail-Closed preflight: so-mcp /readyz JSON must be an object at {final_url}"
        )
    _check_readyz_payload_health(payload, final_url)
    return {"ok": True, "url": final_url, "payload": payload}


def classify_audit_failure_reason(reason: str) -> str:
    """Classify an integration-audit rejection reason into a deterministic failure category."""
    low = (reason or "").strip().lower()
    if not low:
        return "evidence_rejected"
    if low.startswith("audit error:"):
        return "audit_error"
    if "missing valid aimba_review_evidence" in low or "no aimba_review_evidence" in low:
        return "missing_evidence"
    if any(tok in low for tok in ("head_sha", "headrefoid", "sha mismatch", "does not match")):
        return "sha_mismatch"
    if any(tok in low for tok in ("verdict", "not approve", "strict verdict")):
        return "verdict_rejected"
    if any(tok in low for tok in ("sqlite", "session", "provenance", "reused", "distinct")):
        return "session_provenance_failed"
    if any(tok in low for tok in (
        "not merged", "merge timestamp", "audited integration branch",
        "no (#pr)", "reverse lookup", "squash merge commit", "ancestry proof",
    )):
        return "provenance_contract_violation"
    return "evidence_rejected"


def emit_upfront_audit_block_summary(
    unverified_commits: Sequence[Mapping[str, Any]],
    *,
    total_scanned: int,
    verified_count: int,
) -> Dict[str, Any]:
    """Emit structured upfront summary of ALL blocking historical commits before failing closed."""
    summary = {
        "total_scanned": int(total_scanned),
        "verified_count": int(verified_count),
        "unverified_count": len(unverified_commits),
        "unverified_commits": [
            {
                "pr_number": item.get("pr_number"),
                "commit_sha": item.get("commit_sha") or "",
                "head_sha": item.get("head_sha") or "",
                "failure_category": item.get("failure_category") or "evidence_rejected",
                "reason": item.get("reason") or "",
            }
            for item in unverified_commits
        ],
    }
    print(
        f"[release-train] upfront_audit_blocked: {json.dumps(summary, ensure_ascii=False, sort_keys=True)}",
        file=sys.stderr,
    )
    return summary


def classify_check_run_failure(run: Mapping[str, Any]) -> Dict[str, Any]:
    """Classify a single failed/non-success check-run with actionable diagnostic metadata."""
    output = run.get("output") if isinstance(run.get("output"), Mapping) else {}
    title = str(output.get("title") or "").strip()[:160]
    summary = str(output.get("summary") or "").strip()[:300]
    conclusion = str(run.get("conclusion") or "").strip().lower()
    status = str(run.get("status") or "").strip().lower()
    combined = f"{conclusion} {title} {summary}".upper()
    if "NOT_RUNNABLE" in combined:
        kind = "not_runnable"
    elif conclusion in TRANSIENT_CHECK_CONCLUSIONS:
        kind = "transient_infra"
    elif conclusion == "failure":
        kind = "deterministic_failure"
    else:
        kind = "unknown_failure"
    return {
        "name": str(run.get("name") or ""),
        "id": run.get("id"),
        "status": status,
        "conclusion": conclusion,
        "html_url": str(run.get("html_url") or ""),
        "output_title": title,
        "output_summary": summary,
        "failure_kind": kind,
    }


def collect_check_run_diagnostics(
    runs: Sequence[Mapping[str, Any]],
    required: Sequence[str],
    *,
    app_id: int = DEFAULT_REQUIRED_CHECKS_APP_ID,
) -> List[Dict[str, Any]]:
    """Build actionable per-gate diagnostic entries for all non-success required check-runs."""
    latest: Dict[str, Tuple[Tuple[str, int, int], Mapping[str, Any]]] = {}
    for idx, run in enumerate(runs or []):
        name = str(run.get("name") or "")
        if name not in required:
            continue
        app_info = run.get("app")
        if not isinstance(app_info, Mapping) or app_info.get("id") is None or int(app_info["id"]) != app_id:
            continue
        ts = str(run.get("created_at") or run.get("started_at") or run.get("completed_at") or "")
        key = (ts, int(run.get("id") or 0), -idx)
        prev = latest.get(name)
        if prev is None or key > prev[0]:
            latest[name] = (key, run)

    diagnostics: List[Dict[str, Any]] = []
    for req in required:
        if req not in latest:
            diagnostics.append({
                "name": req, "id": None, "status": "missing", "conclusion": "missing",
                "html_url": "", "output_title": "", "output_summary": "", "failure_kind": "missing_check",
            })
            continue
        run = latest[req][1]
        status = str(run.get("status") or "").lower()
        conclusion = str(run.get("conclusion") or "").lower()
        if status == "completed" and conclusion == "success":
            continue
        diagnostics.append(classify_check_run_failure(run))
    return diagnostics


def emit_check_run_diagnostics(sha: str, diagnostics: Sequence[Mapping[str, Any]]) -> None:
    """Emit structured check-run failure diagnostics to stderr."""
    if not diagnostics:
        return
    payload = {"sha": sha[:12], "failed_checks": list(diagnostics)}
    print(
        f"[release-train] check_run_diagnostics: {json.dumps(payload, ensure_ascii=False, sort_keys=True)}",
        file=sys.stderr,
    )


def classify_so_mcp_rate_limit(
    err_code: str,
    detail: str,
    error_obj: Any = None,
) -> Tuple[bool, Optional[float]]:
    """Detect so-mcp rate-limit/cooldown errors and extract retry_after seconds if present."""
    code_up = (err_code or "").strip().upper()
    is_rl = code_up in SO_MCP_RATE_LIMIT_CODES or bool(_SO_MCP_RL_DETAIL_RE.search(detail or ""))
    if not is_rl:
        return False, None

    retry_after: Optional[float] = None
    if isinstance(error_obj, Mapping):
        for key in ("retry_after_seconds", "retry_after", "cooldown_seconds"):
            val = error_obj.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)) and float(val) >= 0:
                retry_after = float(val)
                break
    if retry_after is None:
        m = _RETRY_AFTER_TEXT_RE.search(detail or "")
        if m:
            retry_after = _parse_optional_seconds(m.group(1))
    return True, retry_after


def _parse_optional_seconds(raw: str) -> Optional[float]:
    try:
        parsed = float(raw)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) and parsed >= 0 else None


def detect_open_prs_targeting_sealed_branches(
    gh: Any,
    sealed_branches: Sequence[str],
    *,
    active_branch: str,
    repo: str = "",
) -> List[Dict[str, Any]]:
    """Detect open PRs still targeting sealed/historical release branches and emit retarget guidance."""
    list_fn = getattr(gh, "list_open_prs_by_base", None)
    if not callable(list_fn):
        return []
    found: List[Dict[str, Any]] = []
    seen: set[Tuple[int, str]] = set()
    for old_base in sealed_branches:
        if not old_base or old_base == active_branch:
            continue
        raw_prs = list_fn(old_base)
        if not isinstance(raw_prs, list):
            continue
        _collect_retarget_entries(raw_prs, old_base, active_branch, repo, seen, found)
    if found:
        print(
            "[release-train] rollover_retarget_required: "
            + json.dumps(
                {"active_branch": active_branch, "open_prs": found},
                ensure_ascii=False,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
    return found


def _collect_retarget_entries(
    raw_prs: Sequence[Any],
    old_base: str,
    active_branch: str,
    repo: str,
    seen: set[Tuple[int, str]],
    out: List[Dict[str, Any]],
) -> None:
    for item in raw_prs:
        num = item.get("number") if isinstance(item, Mapping) else item
        if isinstance(num, bool) or not isinstance(num, int) or num <= 0:
            continue
        key = (num, old_base)
        if key in seen:
            continue
        seen.add(key)
        cmd = (
            f"gh api -X PATCH repos/{repo}/pulls/{num} -f base={active_branch}"
            if repo
            else f"gh pr edit {num} --base {active_branch}"
        )
        out.append({
            "pr_number": num,
            "old_base": old_base,
            "target_base": active_branch,
            "retarget_command": cmd,
        })


def _flatten_matching_refs(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, list):
        return []
    items: List[Dict[str, Any]] = []
    for entry in payload:
        if isinstance(entry, list):
            items.extend(x for x in entry if isinstance(x, dict))
        elif isinstance(entry, dict):
            items.append(entry)
    return items


def _classify_staging_ref(
    item: Mapping[str, Any],
    *,
    today_date: date,
    active_staging_branch: Optional[str],
) -> Optional[Dict[str, Any]]:
    ref = str(item.get("ref") or "")
    if not ref.startswith("refs/heads/release-staging/"):
        return None
    branch = ref.removeprefix("refs/heads/")
    if branch == active_staging_branch:
        return None
    sha = str((item.get("object") or {}).get("sha") or "").strip()
    m = _STAGING_DATE_RE.fullmatch(branch)
    if not m:
        return {"branch": branch, "sha": sha, "dated_past": False}
    try:
        b_date = date.fromisoformat(m.group(1))
    except ValueError:
        return {"branch": branch, "sha": sha, "dated_past": False}
    if b_date >= today_date:
        return None
    return {"branch": branch, "sha": sha, "dated_past": True}


def _cleanup_stale_branch(gh: Any, entry: Mapping[str, Any], cleaned: List[str], errors: List[str]) -> None:
    if not entry.get("dated_past") or not entry.get("sha") or getattr(gh, "dry_run", False):
        return
    branch = str(entry["branch"])
    try:
        gh.delete_branch(branch, expected_sha=str(entry["sha"]))
        cleaned.append(branch)
    except Exception as exc:
        errors.append(f"{branch}: {exc}")


def inspect_stale_staging_branches(
    gh: Any,
    *,
    today_date: date,
    active_staging_branch: Optional[str] = None,
    cleanup: bool = False,
) -> Dict[str, Any]:
    """Detect stale remote `release-staging/*` branches and optionally clean up dated past ones."""
    run_fn = getattr(gh, "_run_with_transient_retry", None)
    repo = getattr(gh, "repo", "")
    if not callable(run_fn) or not isinstance(repo, str) or not repo:
        return {"stale": [], "cleaned": [], "cleanup_errors": []}
    out = run_fn([
        "gh", "api", "--paginate", "--slurp",
        f"repos/{repo}/git/matching-refs/heads/release-staging/?per_page=100",
    ])
    if not isinstance(out, str) or not out.strip():
        return {"stale": [], "cleaned": [], "cleanup_errors": []}
    refs = _flatten_matching_refs(json.loads(out))

    stale: List[Dict[str, Any]] = []
    cleaned: List[str] = []
    cleanup_errors: List[str] = []
    for item in refs:
        entry = _classify_staging_ref(item, today_date=today_date, active_staging_branch=active_staging_branch)
        if entry is None:
            continue
        stale.append(entry)
        if cleanup:
            _cleanup_stale_branch(gh, entry, cleaned, cleanup_errors)

    if stale:
        print(
            "[release-train] stale_staging_branches: "
            + json.dumps(
                {"stale": stale, "cleaned": cleaned, "cleanup_errors": cleanup_errors},
                ensure_ascii=False,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
    return {"stale": stale, "cleaned": cleaned, "cleanup_errors": cleanup_errors}
