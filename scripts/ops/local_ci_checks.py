#!/usr/bin/env python3
"""Audit check manifests, isolated worktree lifecycle, and subprocess execution."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass, field
import functools
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Callable, Iterator, Mapping, Sequence

from local_ci_stream import StreamSink, collect_process_output

DEFAULT_TIMEOUT_SECONDS = 300
RED_REQUIRED_MERGES_SINCE = "2026-11-29T10:57:57Z"
SUMMARY_SNIPPET_CHARS = 400
TERM_GRACE_SECONDS = 3.0
GH_AUTH_TOKEN_TIMEOUT_SECONDS = 10
TRANSIENT_RETRY_BACKOFF_SECONDS = 2.0
GIT_FETCH_MAX_RETRIES = 2
GIT_FETCH_BACKOFF_BASE_SECONDS = 1.0
DEGRADED_NO_ADMIN_TOKEN = "degraded_no_admin_token"
PROTECTION_FINGERPRINT_DEGRADED_MARKER = "PROTECTION FINGERPRINT: DEGRADED"
PROTECTION_FINGERPRINT_DRIFT_RE = re.compile(r"\bDIRECTION=(?!UNCHANGED\b)\S+", re.IGNORECASE)
PROTECTION_FINGERPRINT_VIOLATION_MARKER = "POLICY_VIOLATION:"
TRANSIENT_HTTP_STATUS_RE = re.compile(r"\b(?:429|500|502|503|504)\b")
TRANSIENT_NETWORK_ERROR_MARKERS = (
    "incompleteread", "remotedisconnected", "connectionreseterror", "connection reset",
    "connection refused", "timed out", "timeout", "rate limit", "secondary rate limit",
    "temporary failure", "temporarily unavailable", "bad gateway", "service unavailable",
    "gateway timeout", "eof", "tls handshake", "proxy",
)

# Mirrors .github/workflows/aid-2026-001-manifest-validation.yml verbatim.
AID_2026_001_MANIFEST_VALIDATION_CODE = """
from pathlib import Path
import yaml
from yaml.constructor import ConstructorError

class UniqueKeyLoader(yaml.SafeLoader):
    pass

def construct_unique_mapping(loader, node, deep=False):
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise ConstructorError(
                "while constructing a mapping", node.start_mark,
                "found an unhashable mapping key", key_node.start_mark,
            ) from exc
        if key in mapping:
            raise ConstructorError(
                "while constructing a mapping", node.start_mark,
                f"duplicate key {key!r}", key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping

UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    construct_unique_mapping,
)

def strict_load(source):
    return yaml.load(source, Loader=UniqueKeyLoader)

for label, fixture in (
    ("top-level", "work_item_id: AID-2026-001\\nwork_item_id: OTHER\\n"),
    ("nested", "review:\\n  status: PASS\\n  status: FAIL\\n"),
):
    try:
        strict_load(fixture)
    except ConstructorError:
        pass
    else:
        raise AssertionError(f"duplicate {label} YAML key was accepted")

path = Path("14-ai-development/work-items/AID-2026-001/manifest.yaml")
data = strict_load(path.read_text(encoding="utf-8"))
assert isinstance(data, dict), "Manifest root must be a YAML mapping"
required = (
    "work_item_id", "title", "class", "risk", "status",
    "repository", "base_branch", "r3_test_matrix",
    "r3_security_specialist_prompt", "r3_forget_specialist_prompt",
    "integration_reviewer_prompt",
)
missing = [k for k in required if k not in data]
assert not missing, f"Missing required top-level keys: {missing}"
assert data["work_item_id"] == "AID-2026-001"
assert data["class"] == "ARCH"
assert data["risk"] == "R3"
for key in (
    "r3_test_matrix", "r3_security_specialist_prompt",
    "r3_forget_specialist_prompt", "integration_reviewer_prompt",
):
    assert Path(data[key]).is_file(), f"Manifest path does not exist: {key}={data[key]}"
print("AID-2026-001 Manifest: strict YAML parse, duplicate-key regressions and required-field/path checks PASS")
""".strip()


@dataclass(frozen=True)
class CheckSpec:
    name: str
    cmd: tuple[str, ...]
    extra_env: Mapping[str, str] = field(default_factory=dict)
    prefer_admin_token: bool = False


@dataclass
class CheckResult:
    name: str
    cmd: list[str]
    ok: bool
    exit_code: int
    duration_sec: float
    stdout_tail: str = ""
    stderr_tail: str = ""
    timed_out: bool = False
    dry_run: bool = False
    alert_emitted: bool = False
    alert_deduped: bool = False
    degraded: bool = False
    degraded_reason: str = ""
    pf_summary_drift: bool = field(default=False, repr=False, compare=False)
    pf_degraded_seen: bool = field(default=False, repr=False, compare=False)
    pf_unverifiable_seen: bool = field(default=False, repr=False, compare=False)
    stream_incomplete: bool = field(default=False, repr=False, compare=False)

    def to_report_dict(self) -> dict[str, object]:
        return {
            "name": self.name, "cmd": list(self.cmd), "ok": self.ok,
            "exit_code": self.exit_code, "duration_sec": self.duration_sec,
            "stdout_tail": self.stdout_tail, "stderr_tail": self.stderr_tail,
            "timed_out": self.timed_out, "dry_run": self.dry_run,
            "alert_emitted": self.alert_emitted, "alert_deduped": self.alert_deduped,
            "degraded": self.degraded, "degraded_reason": self.degraded_reason,
        }


def build_schedule_checks(py: str, repo: str) -> tuple[CheckSpec, ...]:
    """Return the 4 offloaded scheduled audit check specifications."""
    return (
        CheckSpec(
            "required-context-audit",
            (py, "scripts/ci/check_required_context_execution.py",
             "--repo", repo, "--all-open", "--require-app-id", "--require-test-merge"),
            prefer_admin_token=True,
        ),
        CheckSpec(
            "protection-fingerprint",
            (py, "scripts/ci/check_protection_fingerprint.py",
             "--repo", repo, "--branch", "main",
             "--required-contexts", "scripts/ci/config/main-required-contexts.json"),
            prefer_admin_token=True,
        ),
        CheckSpec(
            "issue-closure-audit",
            (py, "scripts/ci/check_issue_closure_audit.py",
             "--repo", repo, "--reconcile-closed", "--max-issues", "100"),
        ),
        CheckSpec(
            "red-required-merges",
            (py, "scripts/ci/check_red_required_merges.py",
             "--repo", repo, "--since", RED_REQUIRED_MERGES_SINCE, "--limit", "200",
             "--baseline", "scripts/ci/baselines/red-required-merges.txt", "--format", "text"),
        ),
    )


def build_main_checks(
    py: str, repo: str, sha: str, timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
) -> tuple[CheckSpec, ...]:
    """Return the 9 offloaded main-branch lightweight audit specifications.

    Note: `h-applied-delivery-evidence-conformance` is intentionally kept on
    GitHub Actions because it requires `npm ci` and `rfc8785`, which must not
    pollute the local server environment.
    """
    pub = (
        "13-engineering-decisions/technology-research/"
        "TECH-REALITY-001-A/owner-remediation/reference-model"
    )
    base_health_wait = min(max(0, timeout_seconds - 30), 240)
    return (
        CheckSpec("aid-2026-001-manifest-validation", (py, "-c", AID_2026_001_MANIFEST_VALIDATION_CODE)),
        CheckSpec("aid-2026-001-reference-model", (
            py, "-m", "unittest", "discover",
            "-s", "14-ai-development/work-items/AID-2026-001/reference-model", "-v",
        )),
        CheckSpec("g-applied-reference-model", (
            py, "-m", "unittest", "discover",
            "-s", "06-memory-context/reference-model", "-p", "test_*.py", "-v",
        )),
        CheckSpec("publication-protocol-reference-model", (
            py, "-m", "unittest", "discover", "-s", pub, "-p", "test_publication_protocol.py", "-v",
        )),
        CheckSpec("markdown-link-integrity", (py, "scripts/ci/check_markdown_link_integrity.py", "--tree", sha)),
        CheckSpec("owner-governance-traceability", (
            py, "scripts/ci/check_owner_governance_traceability.py",
            "--baseline", "scripts/ci/baselines/owner-governance-traceability.txt",
        )),
        CheckSpec("claim-authority-drift", (py, "scripts/ci/check_claim_authority_drift.py")),
        CheckSpec(
            "base-branch-health",
            (py, "scripts/ci/check_base_branch_health.py",
             "--repo", repo, "--format", "text", "--wait-seconds", str(base_health_wait)),
            extra_env={"BASE_SHA": sha},
        ),
        CheckSpec("runner-admission-policy", (py, "scripts/ci/audit_runner_admission.py")),
    )


def select_checks(all_checks: Sequence[CheckSpec], only_raw: Sequence[str] | None) -> list[CheckSpec]:
    if only_raw is None:
        return list(all_checks)
    requested = [p.strip() for item in only_raw for p in item.split(",") if p.strip()]
    if not requested:
        raise ValueError("--only must specify at least one check name")
    by_name = {c.name: c for c in all_checks}
    unknown = [n for n in requested if n not in by_name]
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}. Valid: {', '.join(sorted(by_name))}")
    seen: set[str] = set()
    return [by_name[n] for n in requested if not (n in seen or seen.add(n))]


@functools.lru_cache(maxsize=1)
def _resolve_gh_auth_token() -> str | None:
    """Resolve a GitHub token via `gh auth token` once per process (never logs token)."""
    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=GH_AUTH_TOKEN_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    token = (proc.stdout or "").strip()
    return token or None


def build_subprocess_env(extra_env: Mapping[str, str], *, prefer_admin_token: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    admin_tok = (env.get("REPO_ADMIN_TOKEN") or env.get("PROTECTION_FINGERPRINT_TOKEN")) if prefer_admin_token else None
    token = admin_tok or env.get("GITHUB_TOKEN") or env.get("GH_TOKEN") or _resolve_gh_auth_token()
    if token:
        env["GITHUB_TOKEN"] = token
        env["GH_TOKEN"] = token
    env.update(extra_env)
    return env


def _is_transient_network_error(stdout: str, stderr: str) -> bool:
    combined = f"{stdout}\n{stderr}"
    if TRANSIENT_HTTP_STATUS_RE.search(combined):
        return True
    lowered = combined.lower()
    return any(marker in lowered for marker in TRANSIENT_NETWORK_ERROR_MARKERS)


def _execute_check_once(
    spec: CheckSpec, work_dir: Path, env: dict[str, str], timeout_seconds: int
) -> tuple[CheckResult, bool]:
    started = time.monotonic()
    scan_pf = spec.name == "protection-fingerprint"
    try:
        proc = subprocess.Popen(
            list(spec.cmd), cwd=str(work_dir), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        err = str(exc)
        return CheckResult(
            spec.name, list(spec.cmd), False, 127, round(time.monotonic() - started, 3),
            stderr_tail=err[-SUMMARY_SNIPPET_CHARS:],
        ), _is_transient_network_error("", err)
    sink_kw = dict(
        tail_chars=SUMMARY_SNIPPET_CHARS,
        transient_matcher=lambda text: _is_transient_network_error(text, ""),
        scan_protection=scan_pf,
        drift_re=PROTECTION_FINGERPRINT_DRIFT_RE,
        violation_marker=PROTECTION_FINGERPRINT_VIOLATION_MARKER,
        degraded_marker=PROTECTION_FINGERPRINT_DEGRADED_MARKER,
    )
    out_sink, err_sink = StreamSink(**sink_kw), StreamSink(**sink_kw)
    timed_out, rc, stream_alive = collect_process_output(
        proc, timeout_seconds, grace_seconds=TERM_GRACE_SECONDS, out_sink=out_sink, err_sink=err_sink,
    )
    out_tail, out_meta = out_sink.finish()
    err_tail, err_meta = err_sink.finish()
    read_err = str(out_meta["read_error"] or err_meta["read_error"] or "")
    incomplete = stream_alive or bool(read_err)
    if incomplete:
        note = f"Stream read error: {read_err}" if read_err else "Incomplete subprocess output stream"
        err_tail = (f"{err_tail}\n{note}" if err_tail else note)[-SUMMARY_SNIPPET_CHARS:]
        rc = rc if rc != 0 else 2
    if timed_out and not err_tail:
        err_tail = f"Timed out after {timeout_seconds}s"[-SUMMARY_SNIPPET_CHARS:]
    return CheckResult(
        spec.name, list(spec.cmd), (not timed_out) and (not incomplete) and rc == 0, rc,
        round(time.monotonic() - started, 3),
        stdout_tail=out_tail, stderr_tail=err_tail, timed_out=timed_out,
        pf_summary_drift=bool(out_meta["pf_summary_drift"] or err_meta["pf_summary_drift"]),
        pf_degraded_seen=bool(out_meta["pf_degraded_seen"] or err_meta["pf_degraded_seen"]),
        pf_unverifiable_seen=bool(out_meta["pf_unverifiable_seen"] or err_meta["pf_unverifiable_seen"]),
        stream_incomplete=incomplete,
    ), bool(out_meta["transient_error"] or err_meta["transient_error"])


def run_single_check(
    spec: CheckSpec,
    work_dir: Path,
    timeout_seconds: int,
    dry_run: bool,
    *,
    max_transient_retries: int = 1,
    retry_backoff_seconds: float = TRANSIENT_RETRY_BACKOFF_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> CheckResult:
    if dry_run:
        return CheckResult(spec.name, list(spec.cmd), True, 0, 0.0, dry_run=True)
    started = time.monotonic()
    env = build_subprocess_env(spec.extra_env, prefer_admin_token=spec.prefer_admin_token)
    attempts = max(1, 1 + max_transient_retries)
    res: CheckResult | None = None
    for attempt in range(attempts):
        res, is_transient = _execute_check_once(spec, work_dir, env, timeout_seconds)
        if res.ok or res.timed_out or attempt + 1 >= attempts or not is_transient:
            break
        sleep_fn(retry_backoff_seconds)
    assert res is not None
    res.duration_sec = round(time.monotonic() - started, 3)
    return res


def _run_git_cmd(cmd: list[str], *, timeout: int, label: str) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{label} timed out after {exc.timeout}s") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"{label} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc


def _run_git_fetch_with_retry(
    cmd: list[str],
    *,
    timeout: int,
    label: str,
    max_retries: int = GIT_FETCH_MAX_RETRIES,
    backoff_base_seconds: float = GIT_FETCH_BACKOFF_BASE_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> subprocess.CompletedProcess[str]:
    attempts = max(1, 1 + max_retries)
    last_proc: subprocess.CompletedProcess[str] | None = None
    for attempt in range(attempts):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{label} timed out after {exc.timeout}s") from exc
        if proc.returncode == 0:
            return proc
        last_proc = proc
        if attempt + 1 >= attempts or not _is_transient_network_error(proc.stdout or "", proc.stderr or ""):
            break
        sleep_fn(backoff_base_seconds * (2 ** attempt))
    assert last_proc is not None
    raise RuntimeError(f"{label} failed (rc={last_proc.returncode}): {last_proc.stderr.strip()}")


def resolve_origin_main_sha(
    repo_dir: Path,
    *,
    do_fetch: bool,
    max_retries: int = GIT_FETCH_MAX_RETRIES,
    backoff_base_seconds: float = GIT_FETCH_BACKOFF_BASE_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> str:
    if do_fetch:
        _run_git_fetch_with_retry(
            ["git", "-C", str(repo_dir), "fetch", "--quiet", "origin", "main"],
            timeout=60, label="git fetch origin main",
            max_retries=max_retries, backoff_base_seconds=backoff_base_seconds, sleep_fn=sleep_fn,
        )
    rev = _run_git_cmd(
        ["git", "-C", str(repo_dir), "rev-parse", "origin/main"],
        timeout=15, label="git rev-parse origin/main",
    )
    sha = rev.stdout.strip()
    if not sha:
        raise RuntimeError("git rev-parse origin/main failed (rc=0): empty output")
    return sha


def _warn_cleanup(message: str) -> None:
    print(f"[local-ci] WARNING: {message}", file=sys.stderr)


def _cleanup_isolated_worktree(repo_dir: Path, wt_dir: Path) -> None:
    needs_prune = False
    try:
        rm = subprocess.run(
            ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt_dir)],
            capture_output=True, text=True, timeout=60, check=False,
        )
        needs_prune = rm.returncode != 0
        if needs_prune:
            detail = (rm.stderr or rm.stdout or "").strip() or f"exit_code={rm.returncode}"
            _warn_cleanup(f"git worktree remove failed for {wt_dir}: {detail}")
    except subprocess.TimeoutExpired:
        needs_prune = True
        _warn_cleanup(f"git worktree remove timed out after 60s for {wt_dir}")
    if not needs_prune:
        return
    if wt_dir.exists():
        try:
            shutil.rmtree(wt_dir)
        except OSError as exc:
            _warn_cleanup(f"failed to remove worktree directory {wt_dir}: {exc}")
    try:
        prune = subprocess.run(
            ["git", "-C", str(repo_dir), "worktree", "prune"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        if prune.returncode != 0:
            detail = (prune.stderr or prune.stdout or "").strip() or f"exit_code={prune.returncode}"
            _warn_cleanup(f"git worktree prune failed for {repo_dir}: {detail}")
    except subprocess.TimeoutExpired:
        _warn_cleanup(f"git worktree prune timed out after 30s for {repo_dir}")


@contextmanager
def isolated_worktree(repo_dir: Path, target_sha: str) -> Iterator[Path]:
    """Create a detached temporary worktree at target_sha and always remove it."""
    parent = Path(tempfile.mkdtemp(prefix="aimba-local-ci-wt-"))
    wt_dir = parent / "repo"
    created = False
    try:
        _run_git_cmd(
            ["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(wt_dir), target_sha],
            timeout=60, label="git worktree add --detach",
        )
        created = True
        yield wt_dir
    finally:
        if created:
            _cleanup_isolated_worktree(repo_dir, wt_dir)
        if parent.exists():
            try:
                shutil.rmtree(parent)
            except OSError as exc:
                _warn_cleanup(f"failed to remove temporary worktree parent {parent}: {exc}")


def prepare_claim_authority_refs(
    work_dir: Path,
    *,
    max_retries: int = GIT_FETCH_MAX_RETRIES,
    backoff_base_seconds: float = GIT_FETCH_BACKOFF_BASE_SECONDS,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[bool, str]:
    """Fetch A/B claim refs required by claim-authority-drift; fail closed on error."""
    steps = (
        ("fetch A claim refs", ["git", "-C", str(work_dir), "fetch", "--no-tags", "origin",
                                "+refs/heads/aid-claims/*:refs/remotes/origin/aid-claims/*"], True),
        ("fetch B claim ledger ref", ["git", "-C", str(work_dir), "fetch", "--no-tags", "origin",
                                      "+refs/heads/work-item-claims:refs/remotes/origin/work-item-claims"], True),
        ("verify B work-item-claims ref", ["git", "-C", str(work_dir), "show-ref", "--verify", "--quiet",
                                           "refs/remotes/origin/work-item-claims"], False),
    )
    for label, cmd, retryable in steps:
        attempts = max(1, 1 + max_retries) if retryable else 1
        last_detail = ""
        for attempt in range(attempts):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
            except subprocess.TimeoutExpired as exc:
                return False, f"claim-authority-drift pre-fetch failed ({label}): timed out after {exc.timeout}s"
            if proc.returncode == 0:
                last_detail = ""
                break
            last_detail = proc.stderr.strip() or f"exit_code={proc.returncode}"
            if attempt + 1 >= attempts or not _is_transient_network_error(proc.stdout or "", proc.stderr or ""):
                return False, f"claim-authority-drift pre-fetch failed ({label}): {last_detail}"
            sleep_fn(backoff_base_seconds * (2 ** attempt))
        if last_detail:
            return False, f"claim-authority-drift pre-fetch failed ({label}): {last_detail}"
    return True, ""


def prepare_claim_preset(
    selected_specs: Sequence[CheckSpec],
    exec_dir: Path,
    *,
    dry_run: bool,
    no_fetch: bool,
    claim_refs_preparer: Callable[[Path], tuple[bool, str]],
) -> dict[str, CheckResult]:
    if dry_run or no_fetch:
        return {}
    claim_spec = next((s for s in selected_specs if s.name == "claim-authority-drift"), None)
    if claim_spec is None:
        return {}
    ok_refs, err_msg = claim_refs_preparer(exec_dir)
    if ok_refs:
        return {}
    return {
        claim_spec.name: CheckResult(
            name=claim_spec.name, cmd=list(claim_spec.cmd),
            ok=False, exit_code=2, duration_sec=0.0, stderr_tail=err_msg,
        )
    }


def execute_checks_concurrently(
    specs: Sequence[CheckSpec],
    *,
    work_dir: Path,
    max_workers: int,
    timeout_seconds: int,
    dry_run: bool,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
    preset_results: Mapping[str, CheckResult] | None = None,
) -> dict[str, CheckResult]:
    results_by_name: dict[str, CheckResult] = dict(preset_results or {})
    to_run = [s for s in specs if s.name not in results_by_name]
    if not to_run:
        return results_by_name
    with ThreadPoolExecutor(max_workers=min(max_workers, len(to_run))) as pool:
        futures = {pool.submit(runner_fn, spec, work_dir, timeout_seconds, dry_run): spec.name for spec in to_run}
        for fut in as_completed(futures):
            res = fut.result()
            results_by_name[res.name] = res
    return results_by_name


def run_in_worktree(
    repo_dir: Path,
    *,
    dry_run: bool,
    target_sha: str | None,
    worktree_ctx: Callable[[Path, str], Iterator[Path]] | None,
    callback: Callable[[Path], list[CheckResult]],
) -> list[CheckResult]:
    if dry_run:
        return callback(repo_dir)
    assert target_sha is not None
    wt_factory = worktree_ctx or isolated_worktree
    with wt_factory(repo_dir, target_sha) as exec_dir:
        return callback(exec_dir)


def is_degraded_no_admin_token(res: CheckResult, env: Mapping[str, str] | None = None) -> bool:
    """Classify protection-fingerprint rc=2 DEGRADED when no admin token is configured and zero summary drift occurred."""
    if res.dry_run or res.ok or res.stream_incomplete or res.name != "protection-fingerprint" or res.exit_code != 2:
        return False
    source = os.environ if env is None else env
    if (source.get("REPO_ADMIN_TOKEN") or "").strip() or (source.get("PROTECTION_FINGERPRINT_TOKEN") or "").strip():
        return False
    combined = f"{res.stdout_tail}\n{res.stderr_tail}"
    if res.pf_summary_drift or PROTECTION_FINGERPRINT_DRIFT_RE.search(combined) or PROTECTION_FINGERPRINT_VIOLATION_MARKER in combined:
        return False
    has_degraded = res.pf_degraded_seen or (PROTECTION_FINGERPRINT_DEGRADED_MARKER in combined)
    has_unverifiable = res.pf_unverifiable_seen or ("unverifiable" in combined.lower())
    return has_degraded and has_unverifiable


def summarize_audit_counts(results: Sequence[CheckResult], *, dry_run: bool) -> tuple[str, int, int, int]:
    passed = sum(1 for r in results if r.ok)
    degraded = sum(1 for r in results if (not r.ok and r.degraded))
    failed = len(results) - passed - degraded
    if dry_run:
        return "dry_run", passed, degraded, failed
    if failed > 0:
        return "failed", passed, degraded, failed
    if degraded > 0:
        reasons = {r.degraded_reason for r in results if (not r.ok and r.degraded and r.degraded_reason)}
        return (next(iter(reasons)) if len(reasons) == 1 else "degraded"), passed, degraded, failed
    return "passed", passed, degraded, failed
