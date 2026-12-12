#!/usr/bin/env python3
"""Lightweight concurrent local CI offload runner for AIMBA audits (stdlib only)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Iterator, Mapping, Sequence

DEFAULT_REPO_DIR = Path("/home/ubuntu/AiMemoryBrainArchitecture")
DEFAULT_REPO_SLUG = "oahcom/AiMemoryBrainArchitecture"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "aimba-local-ci"
DEFAULT_MIN_MEM_MIB = 800
DEFAULT_MAX_WORKERS = 4
DEFAULT_TIMEOUT_SECONDS = 300
MIN_WORKERS, MAX_WORKERS = 1, 4
ALERT_DEDUP_WINDOW_SECONDS = 24 * 3600
RED_REQUIRED_MERGES_SINCE = "2026-11-29T10:57:57Z"
SUMMARY_SNIPPET_CHARS = 400
TERM_GRACE_SECONDS = 3.0

_ALERT_THREAD_LOCK = threading.Lock()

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
    py: str,
    repo: str,
    sha: str,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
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
        CheckSpec("aid-2026-001-manifest-validation", (
            py, "-c", AID_2026_001_MANIFEST_VALIDATION_CODE,
        )),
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
        CheckSpec("markdown-link-integrity", (
            py, "scripts/ci/check_markdown_link_integrity.py", "--tree", sha,
        )),
        CheckSpec("owner-governance-traceability", (
            py, "scripts/ci/check_owner_governance_traceability.py",
            "--baseline", "scripts/ci/baselines/owner-governance-traceability.txt",
        )),
        CheckSpec("claim-authority-drift", (
            py, "scripts/ci/check_claim_authority_drift.py",
        )),
        CheckSpec(
            "base-branch-health",
            (py, "scripts/ci/check_base_branch_health.py",
             "--repo", repo, "--format", "text", "--wait-seconds", str(base_health_wait)),
            extra_env={"BASE_SHA": sha},
        ),
        CheckSpec("runner-admission-policy", (
            py, "scripts/ci/audit_runner_admission.py",
        )),
    )


def utc_now(now_epoch: float | None = None) -> datetime:
    return datetime.fromtimestamp(time.time() if now_epoch is None else now_epoch, tz=timezone.utc)


def atomic_write_text(target: Path, content: str) -> None:
    """Atomically write UTF-8 text via same-directory temp file + os.replace()."""
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=str(target.parent), prefix=f".{target.name}.", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def read_mem_available_mib(meminfo_path: Path = Path("/proc/meminfo")) -> float | None:
    """Return MemAvailable in MiB, or None (fail-closed) on any read/parse/unit error."""
    try:
        content = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in content.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 3 and parts[2] == "kB":
                try:
                    kb = int(parts[1])
                except ValueError:
                    return None
                return (kb / 1024.0) if kb >= 0 else None
            return None
    return None


def acquire_lock(lock_path: Path) -> int | None:
    """Acquire non-blocking exclusive flock; return fd or None if already locked."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    try:
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    except OSError:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
        raise
    return fd


def release_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def lower_priority(nice_delta: int = 10) -> int | None:
    try:
        return os.nice(nice_delta)
    except OSError:
        return None


def record_alert(
    alerts_path: Path,
    *,
    suite: str,
    check_name: str,
    dedup_key: str,
    exit_code: int,
    summary: str,
    now_epoch: float | None = None,
    window_seconds: int = ALERT_DEDUP_WINDOW_SECONDS,
) -> bool:
    """Append alert to alerts.jsonl unless (check_name, dedup_key) fired within 24h."""
    now_ts = time.time() if now_epoch is None else now_epoch
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = alerts_path.parent / f"{alerts_path.name}.lock"

    with _ALERT_THREAD_LOCK:
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            if alerts_path.exists():
                with alerts_path.open("r", encoding="utf-8") as fh:
                    for raw in fh:
                        raw = raw.strip()
                        if not raw:
                            continue
                        try:
                            entry = json.loads(raw)
                        except json.JSONDecodeError:
                            continue
                        if (
                            entry.get("check_name") == check_name
                            and entry.get("dedup_key") == dedup_key
                            and isinstance(entry.get("epoch"), (int, float))
                            and 0 <= (now_ts - float(entry["epoch"])) < window_seconds
                        ):
                            return False
            payload = {
                "ts": utc_now(now_ts).isoformat(),
                "epoch": round(now_ts, 3),
                "suite": suite,
                "check_name": check_name,
                "dedup_key": dedup_key,
                "exit_code": exit_code,
                "summary": summary[:SUMMARY_SNIPPET_CHARS],
            }
            with alerts_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
                fh.flush()
            return True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)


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


def build_subprocess_env(extra_env: Mapping[str, str], *, prefer_admin_token: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    if prefer_admin_token:
        admin_tok = env.get("REPO_ADMIN_TOKEN") or env.get("PROTECTION_FINGERPRINT_TOKEN")
        if admin_tok:
            env["GITHUB_TOKEN"] = admin_tok
            env["GH_TOKEN"] = admin_tok
    if "GITHUB_TOKEN" in env and "GH_TOKEN" not in env:
        env["GH_TOKEN"] = env["GITHUB_TOKEN"]
    elif "GH_TOKEN" in env and "GITHUB_TOKEN" not in env:
        env["GITHUB_TOKEN"] = env["GH_TOKEN"]
    env.update(extra_env)
    return env


def _terminate_process_group(proc: subprocess.Popen[str]) -> tuple[str, str]:
    """Terminate an entire process group: SIGTERM -> grace wait -> SIGKILL."""
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        out, err = proc.communicate(timeout=TERM_GRACE_SECONDS)
        return out or "", err or ""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        out, err = proc.communicate()
        proc.wait()
        return out or "", err or ""


def run_single_check(spec: CheckSpec, work_dir: Path, timeout_seconds: int, dry_run: bool) -> CheckResult:
    if dry_run:
        return CheckResult(spec.name, list(spec.cmd), True, 0, 0.0, dry_run=True)
    started = time.monotonic()
    env = build_subprocess_env(spec.extra_env, prefer_admin_token=spec.prefer_admin_token)
    try:
        proc = subprocess.Popen(
            list(spec.cmd), cwd=str(work_dir), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
        )
    except OSError as exc:
        return CheckResult(
            spec.name, list(spec.cmd), False, 127, round(time.monotonic() - started, 3),
            stderr_tail=str(exc)[-SUMMARY_SNIPPET_CHARS:],
        )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_seconds)
        return CheckResult(
            spec.name, list(spec.cmd), proc.returncode == 0, proc.returncode,
            round(time.monotonic() - started, 3),
            stdout_tail=(stdout or "")[-SUMMARY_SNIPPET_CHARS:],
            stderr_tail=(stderr or "")[-SUMMARY_SNIPPET_CHARS:],
        )
    except subprocess.TimeoutExpired:
        stdout, stderr = _terminate_process_group(proc)
        return CheckResult(
            spec.name, list(spec.cmd), False, 124, round(time.monotonic() - started, 3),
            stdout_tail=stdout[-SUMMARY_SNIPPET_CHARS:],
            stderr_tail=(stderr or f"Timed out after {timeout_seconds}s")[-SUMMARY_SNIPPET_CHARS:],
            timed_out=True,
        )


def resolve_origin_main_sha(repo_dir: Path, *, do_fetch: bool) -> str:
    if do_fetch:
        fetch = subprocess.run(
            ["git", "-C", str(repo_dir), "fetch", "--quiet", "origin", "main"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if fetch.returncode != 0:
            raise RuntimeError(f"git fetch origin main failed (rc={fetch.returncode}): {fetch.stderr.strip()}")
    rev = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "origin/main"],
        capture_output=True, text=True, timeout=15, check=False,
    )
    if rev.returncode != 0 or not rev.stdout.strip():
        raise RuntimeError(f"git rev-parse origin/main failed (rc={rev.returncode}): {rev.stderr.strip()}")
    return rev.stdout.strip()


@contextmanager
def isolated_worktree(repo_dir: Path, target_sha: str) -> Iterator[Path]:
    """Create a detached temporary worktree at target_sha and always remove it."""
    parent = Path(tempfile.mkdtemp(prefix="aimba-local-ci-wt-"))
    wt_dir = parent / "repo"
    created = False
    try:
        add = subprocess.run(
            ["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(wt_dir), target_sha],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if add.returncode != 0:
            raise RuntimeError(
                f"git worktree add --detach failed (rc={add.returncode}): {add.stderr.strip()}"
            )
        created = True
        yield wt_dir
    finally:
        if created:
            rm = subprocess.run(
                ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt_dir)],
                capture_output=True, text=True, timeout=60, check=False,
            )
            if rm.returncode != 0:
                shutil.rmtree(wt_dir, ignore_errors=True)
                subprocess.run(
                    ["git", "-C", str(repo_dir), "worktree", "prune"],
                    capture_output=True, text=True, timeout=30, check=False,
                )
        shutil.rmtree(parent, ignore_errors=True)


def prepare_claim_authority_refs(work_dir: Path) -> tuple[bool, str]:
    """Fetch A/B claim refs required by claim-authority-drift; fail closed on error."""
    steps = (
        ("fetch A claim refs", ["git", "-C", str(work_dir), "fetch", "--no-tags", "origin",
                                "+refs/heads/aid-claims/*:refs/remotes/origin/aid-claims/*"]),
        ("fetch B claim ledger ref", ["git", "-C", str(work_dir), "fetch", "--no-tags", "origin",
                                      "+refs/heads/work-item-claims:refs/remotes/origin/work-item-claims"]),
        ("verify B work-item-claims ref", ["git", "-C", str(work_dir), "show-ref", "--verify", "--quiet",
                                           "refs/remotes/origin/work-item-claims"]),
    )
    for label, cmd in steps:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if proc.returncode != 0:
            detail = proc.stderr.strip() or f"exit_code={proc.returncode}"
            return False, f"claim-authority-drift pre-fetch failed ({label}): {detail}"
    return True, ""


def execute_suite(
    specs: Sequence[CheckSpec],
    *,
    suite: str,
    work_dir: Path,
    max_workers: int,
    timeout_seconds: int,
    dry_run: bool,
    alerts_path: Path,
    dedup_key: str,
    now_epoch: float | None = None,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
    preset_results: Mapping[str, CheckResult] | None = None,
) -> list[CheckResult]:
    results_by_name: dict[str, CheckResult] = dict(preset_results or {})
    to_run = [s for s in specs if s.name not in results_by_name]
    if to_run:
        with ThreadPoolExecutor(max_workers=min(max_workers, len(to_run))) as pool:
            futures = {pool.submit(runner_fn, spec, work_dir, timeout_seconds, dry_run): spec.name for spec in to_run}
            for fut in as_completed(futures):
                res = fut.result()
                results_by_name[res.name] = res

    ordered: list[CheckResult] = []
    for spec in specs:
        res = results_by_name[spec.name]
        if not dry_run and not res.ok:
            summary = res.stderr_tail.strip() or res.stdout_tail.strip() or f"exit_code={res.exit_code}"
            emitted = record_alert(
                alerts_path, suite=suite, check_name=res.name, dedup_key=dedup_key,
                exit_code=res.exit_code, summary=summary, now_epoch=now_epoch,
            )
            res.alert_emitted, res.alert_deduped = emitted, not emitted
        ordered.append(res)
    return ordered


def write_run_report(
    runs_dir: Path, suite: str, report: dict, *, short_sha: str | None = None, now_epoch: float | None = None
) -> Path:
    stamp = utc_now(now_epoch).strftime("%Y%m%dT%H%M%SZ")
    out_path = runs_dir / f"{stamp}-{suite}{f'-{short_sha}' if short_sha else ''}.json"
    atomic_write_text(out_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    return out_path


def validate_max_workers(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value}") from exc
    if not (MIN_WORKERS <= parsed <= MAX_WORKERS):
        raise argparse.ArgumentTypeError(
            f"--max-workers must be between {MIN_WORKERS} and {MAX_WORKERS} (got {parsed})"
        )
    return parsed


def validate_positive_int(flag_name: str) -> Callable[[str], int]:
    def _validator(value: str) -> int:
        try:
            parsed = int(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid integer: {value}") from exc
        if parsed < 1:
            raise argparse.ArgumentTypeError(f"{flag_name} must be >= 1 (got {parsed})")
        return parsed
    return _validator


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR)
    common.add_argument("--repo", default=DEFAULT_REPO_SLUG)
    common.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    common.add_argument("--max-workers", type=validate_max_workers, default=DEFAULT_MAX_WORKERS)
    common.add_argument("--min-mem-mib", type=validate_positive_int("--min-mem-mib"), default=DEFAULT_MIN_MEM_MIB)
    common.add_argument("--timeout", type=validate_positive_int("--timeout"), default=DEFAULT_TIMEOUT_SECONDS)
    common.add_argument("--no-fetch", action="store_true", help="Skip git fetch origin main and claim refs.")
    common.add_argument("--only", action="append", default=None, help="Comma-separated check names")
    common.add_argument("--dry-run", action="store_true")
    common.add_argument("--json", dest="as_json", action="store_true")

    parser = argparse.ArgumentParser(
        prog="local_ci_runner.py",
        description="Lightweight concurrent local CI offload runner for AIMBA audits.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("schedule-audits", parents=[common], help="Run the 4 offloaded scheduled audits.")
    p_main = sub.add_parser("main-audits", parents=[common], help="Run the 9 offloaded main-branch audits.")
    p_main.add_argument("--force", action="store_true", help="Run even if origin/main SHA is unchanged.")
    p_main.add_argument("--advance-on-failure", action="store_true", help="Advance last_main_sha even on failure.")
    return parser


def emit_output(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    header = f"[local-ci] suite={report.get('suite', '')} status={report.get('status', 'unknown')}"
    if report.get("reason"):
        header += f" reason={report['reason']}"
    if report.get("target_sha"):
        header += f" sha={report['target_sha'][:12]}"
    if report.get("mem_available_mib") is not None:
        header += f" mem_avail={report['mem_available_mib']:.1f}MiB"
    print(header)
    for item in report.get("results", []):
        flag = "DRY" if item.get("dry_run") else ("PASS" if item.get("ok") else "FAIL")
        line = f"  [{flag}] {item['name']} (rc={item['exit_code']}, {item['duration_sec']:.2f}s)"
        if item.get("dry_run"):
            cmd_preview = " ".join(item["cmd"])
            if len(cmd_preview) > 160:
                cmd_preview = cmd_preview[:157] + "..."
            line += f" :: {cmd_preview}"
        elif not item.get("ok"):
            line += " [alert:sent]" if item.get("alert_emitted") else (
                " [alert:dedup-24h]" if item.get("alert_deduped") else ""
            )
        print(line)
    if report.get("report_path"):
        print(f"[local-ci] report={report['report_path']}")


def _finish(as_json: bool, rc: int, *, ts: str, suite: str, status: str, **extra: object) -> int:
    emit_output({"ts": ts, "suite": suite, "status": status, "results": [], **extra}, as_json)
    return rc


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    now_epoch: float | None = None,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
    sha_resolver: Callable[[Path, bool], str] | None = None,
    worktree_ctx: Callable[[Path, str], Iterator[Path]] | None = None,
    claim_refs_preparer: Callable[[Path], tuple[bool, str]] = prepare_claim_authority_refs,
) -> int:
    args = build_parser().parse_args(argv)
    now_ts = time.time() if now_epoch is None else now_epoch
    ts_iso, today_utc = utc_now(now_ts).isoformat(), utc_now(now_ts).strftime("%Y-%m-%d")

    cache_dir: Path = args.cache_dir.expanduser()
    lock_path, alerts_path = cache_dir / "runner.lock", cache_dir / "alerts.jsonl"
    runs_dir, last_sha_path = cache_dir / "runs", cache_dir / "last_main_sha"

    lock_fd = acquire_lock(lock_path)
    if lock_fd is None:
        return _finish(args.as_json, 0, ts=ts_iso, suite=args.command, status="skipped",
                       reason="lock_busy", lock_path=str(lock_path))

    try:
        lower_priority(10)
        mem_mib = read_mem_available_mib(meminfo_path)
        if mem_mib is None or mem_mib < args.min_mem_mib:
            reason = "meminfo_unreadable" if mem_mib is None else "low_memory"
            summary = (
                f"Fail-closed: unable to read MemAvailable from {meminfo_path}"
                if mem_mib is None
                else f"MemAvailable {mem_mib:.1f} MiB < threshold {args.min_mem_mib} MiB"
            )
            emitted = False if args.dry_run else record_alert(
                alerts_path, suite=args.command, check_name="memory-guard",
                dedup_key=today_utc, exit_code=75, summary=summary, now_epoch=now_ts,
            )
            return _finish(args.as_json, 0, ts=ts_iso, suite=args.command, status="skipped",
                           reason=reason, mem_available_mib=mem_mib, min_mem_mib=args.min_mem_mib,
                           alert_emitted=emitted)

        py = sys.executable or "python3"
        resolver = sha_resolver or (lambda rd, df: resolve_origin_main_sha(rd, do_fetch=df))
        need_sha = (args.command == "main-audits") or (not args.dry_run)
        target_sha: str | None = None
        if need_sha:
            try:
                target_sha = resolver(args.repo_dir, (not args.dry_run) and (not args.no_fetch))
            except RuntimeError as exc:
                if not args.dry_run:
                    record_alert(
                        alerts_path, suite=args.command, check_name="git-sha-resolve",
                        dedup_key=today_utc, exit_code=2, summary=str(exc), now_epoch=now_ts,
                    )
                return _finish(args.as_json, 1, ts=ts_iso, suite=args.command, status="error",
                               reason="git_sha_resolve_failed", error=str(exc),
                               mem_available_mib=round(mem_mib, 1))

        if args.command == "schedule-audits":
            dedup_key = today_utc
            all_specs = build_schedule_checks(py, args.repo)
        else:
            assert target_sha is not None
            prev_sha = last_sha_path.read_text(encoding="utf-8").strip() if last_sha_path.exists() else ""
            if not args.force and prev_sha and prev_sha == target_sha:
                return _finish(args.as_json, 0, ts=ts_iso, suite="main-audits", status="noop",
                               reason="sha_unchanged", target_sha=target_sha, last_main_sha=prev_sha,
                               mem_available_mib=round(mem_mib, 1))
            dedup_key = target_sha
            all_specs = build_main_checks(py, args.repo, target_sha, timeout_seconds=args.timeout)

        try:
            selected_specs = select_checks(all_specs, args.only)
        except ValueError as exc:
            print(f"[local-ci] ERROR: {exc}", file=sys.stderr)
            return 2

        wt_factory = worktree_ctx or isolated_worktree

        def _run_in_dir(exec_dir: Path) -> list[CheckResult]:
            preset: dict[str, CheckResult] = {}
            if (not args.dry_run) and (not args.no_fetch):
                claim_spec = next((s for s in selected_specs if s.name == "claim-authority-drift"), None)
                if claim_spec is not None:
                    ok_refs, err_msg = claim_refs_preparer(exec_dir)
                    if not ok_refs:
                        preset[claim_spec.name] = CheckResult(
                            name=claim_spec.name, cmd=list(claim_spec.cmd),
                            ok=False, exit_code=2, duration_sec=0.0, stderr_tail=err_msg,
                        )
            return execute_suite(
                selected_specs, suite=args.command, work_dir=exec_dir, max_workers=args.max_workers,
                timeout_seconds=args.timeout, dry_run=args.dry_run, alerts_path=alerts_path,
                dedup_key=dedup_key, now_epoch=now_ts, runner_fn=runner_fn, preset_results=preset,
            )

        if args.dry_run:
            results = _run_in_dir(args.repo_dir)
        else:
            assert target_sha is not None
            try:
                with wt_factory(args.repo_dir, target_sha) as exec_dir:
                    results = _run_in_dir(exec_dir)
            except RuntimeError as exc:
                record_alert(
                    alerts_path, suite=args.command, check_name="worktree-setup",
                    dedup_key=dedup_key, exit_code=2, summary=str(exc), now_epoch=now_ts,
                )
                return _finish(args.as_json, 1, ts=ts_iso, suite=args.command, status="error",
                               reason="worktree_setup_failed", error=str(exc),
                               target_sha=target_sha, mem_available_mib=round(mem_mib, 1))

        passed = sum(1 for r in results if r.ok)
        all_ok = passed == len(results)
        report: dict = {
            "ts": ts_iso, "suite": args.command,
            "status": "dry_run" if args.dry_run else ("passed" if all_ok else "failed"),
            "repo_dir": str(args.repo_dir), "repo": args.repo, "max_workers": args.max_workers,
            "mem_available_mib": round(mem_mib, 1), "total": len(results),
            "passed": passed, "failed": len(results) - passed, "results": [asdict(r) for r in results],
        }
        if target_sha:
            report["target_sha"] = target_sha
        if not args.dry_run:
            report["report_path"] = str(write_run_report(
                runs_dir, args.command, report,
                short_sha=target_sha[:12] if target_sha else None, now_epoch=now_ts,
            ))
            if args.command == "main-audits":
                updated = bool((not args.only) and target_sha and (all_ok or args.advance_on_failure))
                if updated:
                    atomic_write_text(last_sha_path, target_sha + "\n")
                report["last_main_sha_updated"] = updated

        emit_output(report, args.as_json)
        return 0 if (args.dry_run or all_ok) else 1
    finally:
        release_lock(lock_fd)


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
