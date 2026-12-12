#!/usr/bin/env python3
"""Lightweight concurrent local CI offload runner for AIMBA audits (stdlib only)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Mapping, Sequence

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


@dataclass(frozen=True)
class CheckSpec:
    name: str
    cmd: tuple[str, ...]
    extra_env: Mapping[str, str] = field(default_factory=dict)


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
        CheckSpec("required-context-audit", (
            py, "scripts/ci/check_required_context_execution.py",
            "--all-open", "--require-app-id", "--require-test-merge",
        )),
        CheckSpec("protection-fingerprint", (
            py, "scripts/ci/check_protection_fingerprint.py",
            "--repo", repo, "--branch", "main",
            "--required-contexts", "scripts/ci/config/main-required-contexts.json",
        )),
        CheckSpec("issue-closure-audit", (
            py, "scripts/ci/check_issue_closure_audit.py",
            "--repo", repo, "--reconcile-closed", "--max-issues", "100",
        )),
        CheckSpec("red-required-merges", (
            py, "scripts/ci/check_red_required_merges.py",
            "--repo", repo, "--since", RED_REQUIRED_MERGES_SINCE, "--limit", "200",
            "--baseline", "scripts/ci/baselines/red-required-merges.txt", "--format", "text",
        )),
    )


def build_main_checks(py: str, repo: str, sha: str) -> tuple[CheckSpec, ...]:
    """Return the 10 offloaded main-branch lightweight audit specifications."""
    pub = (
        "13-engineering-decisions/technology-research/"
        "TECH-REALITY-001-A/owner-remediation/reference-model"
    )
    return (
        # 8 lightweight reference-model & governance/audit checks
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
        CheckSpec("merge-group-coverage", (
            py, "scripts/ci/check_merge_group_coverage.py", "--repo", repo, "--branch", "main",
        )),
        CheckSpec("merge-group-payload-dependencies", (
            py, "scripts/ci/check_merge_group_payload_dependencies.py",
            "--repo", repo, "--branch", "main",
        )),
        CheckSpec("claim-authority-drift", (
            py, "scripts/ci/check_claim_authority_drift.py",
        )),
        # 2 explicit base/runner health audits
        CheckSpec(
            "base-branch-health",
            (py, "scripts/ci/check_base_branch_health.py", "--repo", repo, "--format", "text"),
            extra_env={"BASE_SHA": sha},
        ),
        CheckSpec("runner-admission-policy", (
            py, "scripts/ci/audit_runner_admission.py",
        )),
    )


def utc_now(now_epoch: float | None = None) -> datetime:
    return datetime.fromtimestamp(time.time() if now_epoch is None else now_epoch, tz=timezone.utc)


def read_mem_available_mib(meminfo_path: Path = Path("/proc/meminfo")) -> float | None:
    """Return MemAvailable in MiB, or None (fail-closed) on any read/parse error."""
    try:
        content = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in content.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1]) / 1024.0
                except ValueError:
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
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode("ascii"))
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
    if alerts_path.exists():
        try:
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
        except OSError:
            pass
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
    return True


def select_checks(all_checks: Sequence[CheckSpec], only_raw: Sequence[str] | None) -> list[CheckSpec]:
    if not only_raw:
        return list(all_checks)
    requested = [p.strip() for item in only_raw for p in item.split(",") if p.strip()]
    by_name = {c.name: c for c in all_checks}
    unknown = [n for n in requested if n not in by_name]
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}. Valid: {', '.join(sorted(by_name))}")
    seen: set[str] = set()
    return [by_name[n] for n in requested if not (n in seen or seen.add(n))]


def build_subprocess_env(extra_env: Mapping[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    if "GITHUB_TOKEN" in env and "GH_TOKEN" not in env:
        env["GH_TOKEN"] = env["GITHUB_TOKEN"]
    elif "GH_TOKEN" in env and "GITHUB_TOKEN" not in env:
        env["GITHUB_TOKEN"] = env["GH_TOKEN"]
    env.update(extra_env)
    return env


def run_single_check(spec: CheckSpec, repo_dir: Path, timeout_seconds: int, dry_run: bool) -> CheckResult:
    if dry_run:
        return CheckResult(spec.name, list(spec.cmd), True, 0, 0.0, dry_run=True)
    started = time.monotonic()
    try:
        proc = subprocess.run(
            list(spec.cmd), cwd=str(repo_dir), env=build_subprocess_env(spec.extra_env),
            capture_output=True, text=True, timeout=timeout_seconds, check=False,
        )
        return CheckResult(
            spec.name, list(spec.cmd), proc.returncode == 0, proc.returncode,
            round(time.monotonic() - started, 3),
            stdout_tail=(proc.stdout or "")[-SUMMARY_SNIPPET_CHARS:],
            stderr_tail=(proc.stderr or "")[-SUMMARY_SNIPPET_CHARS:],
        )
    except subprocess.TimeoutExpired as exc:
        err = exc.stderr if isinstance(exc.stderr, str) else ""
        return CheckResult(
            spec.name, list(spec.cmd), False, 124, round(time.monotonic() - started, 3),
            stderr_tail=(err or f"Timed out after {timeout_seconds}s")[-SUMMARY_SNIPPET_CHARS:],
            timed_out=True,
        )
    except OSError as exc:
        return CheckResult(
            spec.name, list(spec.cmd), False, 127, round(time.monotonic() - started, 3),
            stderr_tail=str(exc)[-SUMMARY_SNIPPET_CHARS:],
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


def execute_suite(
    specs: Sequence[CheckSpec],
    *,
    suite: str,
    repo_dir: Path,
    max_workers: int,
    timeout_seconds: int,
    dry_run: bool,
    alerts_path: Path,
    dedup_key: str,
    now_epoch: float | None = None,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
) -> list[CheckResult]:
    results_by_name: dict[str, CheckResult] = {}
    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(specs)))) as pool:
        futures = {pool.submit(runner_fn, spec, repo_dir, timeout_seconds, dry_run): spec.name for spec in specs}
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
    runs_dir.mkdir(parents=True, exist_ok=True)
    stamp = utc_now(now_epoch).strftime("%Y%m%dT%H%M%SZ")
    out_path = runs_dir / f"{stamp}-{suite}{f'-{short_sha}' if short_sha else ''}.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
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


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR)
    common.add_argument("--repo", default=DEFAULT_REPO_SLUG)
    common.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR)
    common.add_argument("--max-workers", type=validate_max_workers, default=DEFAULT_MAX_WORKERS)
    common.add_argument("--min-mem-mib", type=int, default=DEFAULT_MIN_MEM_MIB)
    common.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS)
    common.add_argument("--only", action="append", default=None, help="Comma-separated check names")
    common.add_argument("--dry-run", action="store_true")
    common.add_argument("--json", dest="as_json", action="store_true")

    parser = argparse.ArgumentParser(
        prog="local_ci_runner.py",
        description="Lightweight concurrent local CI offload runner for AIMBA audits.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("schedule-audits", parents=[common], help="Run the 4 offloaded scheduled audits.")
    p_main = sub.add_parser("main-audits", parents=[common], help="Run the 10 offloaded main-branch audits.")
    p_main.add_argument("--force", action="store_true", help="Run even if origin/main SHA is unchanged.")
    p_main.add_argument("--no-fetch", action="store_true", help="Skip git fetch origin main.")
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
            line += f" :: {' '.join(item['cmd'])}"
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

        py, target_sha, dedup_key = sys.executable or "python3", None, today_utc
        if args.command == "schedule-audits":
            all_specs = build_schedule_checks(py, args.repo)
        else:
            resolver = sha_resolver or (lambda rd, df: resolve_origin_main_sha(rd, do_fetch=df))
            try:
                target_sha = resolver(args.repo_dir, (not args.dry_run) and (not args.no_fetch))
            except RuntimeError as exc:
                if not args.dry_run:
                    record_alert(
                        alerts_path, suite="main-audits", check_name="git-sha-resolve",
                        dedup_key=today_utc, exit_code=2, summary=str(exc), now_epoch=now_ts,
                    )
                return _finish(args.as_json, 1, ts=ts_iso, suite="main-audits", status="error",
                               reason="git_sha_resolve_failed", error=str(exc),
                               mem_available_mib=round(mem_mib, 1))

            prev_sha = last_sha_path.read_text(encoding="utf-8").strip() if last_sha_path.exists() else ""
            if not args.force and prev_sha and prev_sha == target_sha:
                return _finish(args.as_json, 0, ts=ts_iso, suite="main-audits", status="noop",
                               reason="sha_unchanged", target_sha=target_sha, last_main_sha=prev_sha,
                               mem_available_mib=round(mem_mib, 1))
            dedup_key, all_specs = target_sha, build_main_checks(py, args.repo, target_sha)

        try:
            selected_specs = select_checks(all_specs, args.only)
        except ValueError as exc:
            print(f"[local-ci] ERROR: {exc}", file=sys.stderr)
            return 2

        results = execute_suite(
            selected_specs, suite=args.command, repo_dir=args.repo_dir, max_workers=args.max_workers,
            timeout_seconds=args.timeout, dry_run=args.dry_run, alerts_path=alerts_path,
            dedup_key=dedup_key, now_epoch=now_ts, runner_fn=runner_fn,
        )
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
                    last_sha_path.parent.mkdir(parents=True, exist_ok=True)
                    last_sha_path.write_text(target_sha + "\n", encoding="utf-8")
                report["last_main_sha_updated"] = updated

        emit_output(report, args.as_json)
        return 0 if (args.dry_run or all_ok) else 1
    finally:
        release_lock(lock_fd)


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
