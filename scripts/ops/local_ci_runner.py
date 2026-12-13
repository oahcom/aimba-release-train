#!/usr/bin/env python3
"""Lightweight concurrent local CI offload runner for AIMBA audits (stdlib only)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import fcntl
import json
import math
import os
from pathlib import Path
import subprocess  # noqa: F401 - re-exported for test patching compatibility
import sys
import tempfile
import threading
import time
from typing import Callable, Iterator, Mapping, Sequence

_OPS_DIR = Path(__file__).resolve().parent
if str(_OPS_DIR) not in sys.path:
    sys.path.insert(0, str(_OPS_DIR))

from local_ci_cache_prune import (  # noqa: E402
    BYTES_PER_GB, CACHE_API_BACKOFF_BASE_SECONDS, CACHE_API_MAX_ATTEMPTS,
    CACHE_API_MAX_PAGES, CACHE_API_PER_PAGE, DEFAULT_CACHE_MIN_AGE_HOURS,
    DEFAULT_CACHE_TARGET_GB, apply_cache_deletions, delete_actions_cache,
    emit_cache_prune_lines, is_protected_cache_ref, list_actions_caches,
    parse_iso_epoch, plan_cache_prune, run_cache_prune_workflow,
)
from local_ci_checks import (  # noqa: E402
    AID_2026_001_MANIFEST_VALIDATION_CODE, DEFAULT_TIMEOUT_SECONDS,
    DEGRADED_NO_ADMIN_TOKEN, RED_REQUIRED_MERGES_SINCE, SUMMARY_SNIPPET_CHARS,
    TERM_GRACE_SECONDS,
    CheckResult, CheckSpec, build_main_checks, build_schedule_checks,
    build_subprocess_env, execute_checks_concurrently,
    is_degraded_no_admin_token, isolated_worktree,
    prepare_claim_authority_refs, prepare_claim_preset,
    resolve_origin_main_sha, run_in_worktree, run_single_check, select_checks,
    summarize_audit_counts,
)

DEFAULT_REPO_DIR = Path("/home/ubuntu/AiMemoryBrainArchitecture")
DEFAULT_REPO_SLUG = "oahcom/AiMemoryBrainArchitecture"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "aimba-local-ci"
DEFAULT_MIN_MEM_MIB = 800
DEFAULT_MAX_WORKERS = 4
MIN_WORKERS, MAX_WORKERS = 1, 4
ALERT_DEDUP_WINDOW_SECONDS = 24 * 3600
ALERT_RETENTION_SECONDS = 7 * 24 * 3600
MAX_RUN_REPORTS = 100
_ALERT_THREAD_LOCK = threading.Lock()


def utc_now(now_epoch: float | None = None) -> datetime:
    return datetime.fromtimestamp(time.time() if now_epoch is None else now_epoch, tz=timezone.utc)


def _unlink_quiet(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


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
            _unlink_quiet(tmp_path)


def _parse_mem_available_kb(line: str) -> float | None:
    parts = line.split()
    if len(parts) < 3 or parts[2] != "kB":
        return None
    try:
        kb = int(parts[1])
    except ValueError:
        return None
    return (kb / 1024.0) if kb >= 0 else None


def read_mem_available_mib(meminfo_path: Path = Path("/proc/meminfo")) -> float | None:
    """Return MemAvailable in MiB, or None (fail-closed) on any read/parse/unit error."""
    try:
        content = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in content.splitlines():
        if line.startswith("MemAvailable:"):
            return _parse_mem_available_kb(line)
    return None


def acquire_lock(lock_path: Path) -> int | None:
    """Acquire non-blocking exclusive flock; return fd or None if already locked."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return None
    except OSError as exc:
        os.close(fd)
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
            return None
        raise
    try:
        os.ftruncate(fd, 0)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
    except OSError:
        release_lock(fd)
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


def _parse_alert_line(raw: str) -> dict | None:
    text = raw.strip()
    if not text:
        return None
    try:
        entry = json.loads(text)
    except json.JSONDecodeError:
        return None
    return entry if isinstance(entry, dict) else None


def _load_retained_alerts(
    alerts_path: Path, *, now_ts: float, retention_seconds: int
) -> tuple[list[tuple[str, dict]], bool]:
    if not alerts_path.exists():
        return [], False
    kept: list[tuple[str, dict]] = []
    pruned = False
    for raw in alerts_path.read_text(encoding="utf-8").splitlines():
        entry = _parse_alert_line(raw)
        if entry is None:
            pruned = True
            continue
        epoch = entry.get("epoch")
        if isinstance(epoch, (int, float)) and (now_ts - float(epoch)) > retention_seconds:
            pruned = True
            continue
        kept.append((raw.strip(), entry))
    return kept, pruned


def _is_alert_deduped(
    entries: Sequence[tuple[str, dict]], *, check_name: str, dedup_key: str,
    now_ts: float, window_seconds: int,
) -> bool:
    for _, entry in entries:
        epoch = entry.get("epoch")
        if (
            entry.get("check_name") == check_name and entry.get("dedup_key") == dedup_key
            and isinstance(epoch, (int, float)) and 0 <= (now_ts - float(epoch)) < window_seconds
        ):
            return True
    return False


def _record_alert_locked(
    alerts_path: Path, *, suite: str, check_name: str, dedup_key: str,
    exit_code: int, summary: str, now_ts: float, window_seconds: int, retention_seconds: int,
) -> bool:
    kept, pruned = _load_retained_alerts(alerts_path, now_ts=now_ts, retention_seconds=retention_seconds)
    if _is_alert_deduped(kept, check_name=check_name, dedup_key=dedup_key, now_ts=now_ts, window_seconds=window_seconds):
        if pruned:
            atomic_write_text(alerts_path, "\n".join(line for line, _ in kept) + ("\n" if kept else ""))
        return False

    payload = {
        "ts": utc_now(now_ts).isoformat(), "epoch": round(now_ts, 3),
        "suite": suite, "check_name": check_name, "dedup_key": dedup_key,
        "exit_code": exit_code, "summary": summary[:SUMMARY_SNIPPET_CHARS],
    }
    encoded = json.dumps(payload, ensure_ascii=False)
    if pruned:
        atomic_write_text(alerts_path, "\n".join([line for line, _ in kept] + [encoded]) + "\n")
    else:
        with alerts_path.open("a", encoding="utf-8") as fh:
            fh.write(encoded + "\n")
            fh.flush()
    return True


def record_alert(
    alerts_path: Path, *, suite: str, check_name: str, dedup_key: str,
    exit_code: int, summary: str, now_epoch: float | None = None,
    window_seconds: int = ALERT_DEDUP_WINDOW_SECONDS, retention_seconds: int = ALERT_RETENTION_SECONDS,
) -> bool:
    """Append alert to alerts.jsonl unless deduped within 24h; prune alerts older than 7 days."""
    now_ts = time.time() if now_epoch is None else now_epoch
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = alerts_path.parent / f"{alerts_path.name}.lock"
    with _ALERT_THREAD_LOCK:
        fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            return _record_alert_locked(
                alerts_path, suite=suite, check_name=check_name, dedup_key=dedup_key,
                exit_code=exit_code, summary=summary, now_ts=now_ts,
                window_seconds=window_seconds, retention_seconds=retention_seconds,
            )
        finally:
            release_lock(fd)


def execute_suite(
    specs: Sequence[CheckSpec], *, suite: str, work_dir: Path, max_workers: int,
    timeout_seconds: int, dry_run: bool, alerts_path: Path, dedup_key: str,
    now_epoch: float | None = None,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
    preset_results: Mapping[str, CheckResult] | None = None,
) -> list[CheckResult]:
    results_by_name = execute_checks_concurrently(
        specs, work_dir=work_dir, max_workers=max_workers, timeout_seconds=timeout_seconds,
        dry_run=dry_run, runner_fn=runner_fn, preset_results=preset_results,
    )
    ordered: list[CheckResult] = []
    for spec in specs:
        res = results_by_name[spec.name]
        if not dry_run and not res.ok:
            if is_degraded_no_admin_token(res):
                res.degraded = True
                res.degraded_reason = DEGRADED_NO_ADMIN_TOKEN
            else:
                summary = res.stderr_tail.strip() or res.stdout_tail.strip() or f"exit_code={res.exit_code}"
                emitted = record_alert(
                    alerts_path, suite=suite, check_name=res.name, dedup_key=dedup_key,
                    exit_code=res.exit_code, summary=summary, now_epoch=now_epoch,
                )
                res.alert_emitted, res.alert_deduped = emitted, not emitted
        ordered.append(res)
    return ordered


def prune_old_run_reports(runs_dir: Path, *, max_reports: int = MAX_RUN_REPORTS) -> int:
    """Keep at most max_reports newest JSON reports in runs_dir; return deleted count."""
    if max_reports < 1 or not runs_dir.is_dir():
        return 0
    reports = sorted(runs_dir.glob("*.json"), key=lambda p: p.name)
    excess = len(reports) - max_reports
    if excess <= 0:
        return 0
    for old_path in reports[:excess]:
        _unlink_quiet(old_path)
    return excess


def write_run_report(
    runs_dir: Path, suite: str, report: dict, *, short_sha: str | None = None,
    now_epoch: float | None = None, max_reports: int = MAX_RUN_REPORTS,
) -> Path:
    stamp = utc_now(now_epoch).strftime("%Y%m%dT%H%M%S_%fZ")
    out_path = runs_dir / f"{stamp}-{suite}{f'-{short_sha}' if short_sha else ''}-p{os.getpid()}.json"
    atomic_write_text(out_path, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    prune_old_run_reports(runs_dir, max_reports=max_reports)
    return out_path


def validate_max_workers(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value}") from exc
    if not (MIN_WORKERS <= parsed <= MAX_WORKERS):
        raise argparse.ArgumentTypeError(f"--max-workers must be between {MIN_WORKERS} and {MAX_WORKERS} (got {parsed})")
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


def validate_non_negative_float(flag_name: str) -> Callable[[str], float]:
    def _validator(value: str) -> float:
        try:
            parsed = float(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid number: {value}") from exc
        if not math.isfinite(parsed) or parsed < 0.0:
            raise argparse.ArgumentTypeError(f"{flag_name} must be finite and >= 0 (got {value})")
        return parsed
    return _validator


def build_parser() -> argparse.ArgumentParser:
    shared = argparse.ArgumentParser(add_help=False)
    shared.add_argument("--repo", default=DEFAULT_REPO_SLUG)
    shared.add_argument("--cache-dir", "--state-dir", dest="cache_dir", type=Path, default=DEFAULT_CACHE_DIR)
    shared.add_argument("--min-mem-mib", type=validate_positive_int("--min-mem-mib"), default=DEFAULT_MIN_MEM_MIB)
    shared.add_argument("--timeout", type=validate_positive_int("--timeout"), default=DEFAULT_TIMEOUT_SECONDS)
    shared.add_argument("--dry-run", action="store_true")
    shared.add_argument("--json", dest="as_json", action="store_true")

    audit_common = argparse.ArgumentParser(add_help=False, parents=[shared])
    audit_common.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR)
    audit_common.add_argument("--max-workers", type=validate_max_workers, default=DEFAULT_MAX_WORKERS)
    audit_common.add_argument("--no-fetch", action="store_true", help="Skip git fetch origin main and claim refs.")
    audit_common.add_argument("--only", action="append", default=None, help="Comma-separated check names")

    parser = argparse.ArgumentParser(
        prog="local_ci_runner.py",
        description="Lightweight concurrent local CI offload runner for AIMBA audits.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("schedule-audits", parents=[audit_common], help="Run the 4 offloaded scheduled audits.")
    p_main = sub.add_parser("main-audits", parents=[audit_common], help="Run the 9 offloaded main-branch audits.")
    p_main.add_argument("--force", action="store_true", help="Run even if origin/main SHA is unchanged.")
    p_main.add_argument("--advance-on-failure", action="store_true", help="Advance last_main_sha even on failure.")
    p_prune = sub.add_parser(
        "cache-prune", parents=[shared],
        help="Prune expired/LRU non-protected GitHub Actions caches to keep headroom below 10 GB.",
    )
    p_prune.add_argument("--min-age-hours", type=validate_non_negative_float("--min-age-hours"),
                         default=DEFAULT_CACHE_MIN_AGE_HOURS)
    p_prune.add_argument("--target-gb", type=validate_non_negative_float("--target-gb"),
                         default=DEFAULT_CACHE_TARGET_GB)
    return parser


def _format_result_line(item: dict) -> str:
    flag = "DRY" if item.get("dry_run") else ("PASS" if item.get("ok") else ("DEGRADED" if item.get("degraded") else "FAIL"))
    line = f"  [{flag}] {item['name']} (rc={item['exit_code']}, {item['duration_sec']:.2f}s)"
    if item.get("dry_run"):
        cmd_preview = " ".join(item["cmd"])
        return f"{line} :: {cmd_preview[:157] + '...' if len(cmd_preview) > 160 else cmd_preview}"
    if item.get("degraded"):
        return f"{line} [{item.get('degraded_reason') or 'degraded'}]"
    if not item.get("ok"):
        suffix = " [alert:sent]" if item.get("alert_emitted") else (" [alert:dedup-24h]" if item.get("alert_deduped") else "")
        return line + suffix
    return line


def _emit_result_lines(results: Sequence[dict]) -> None:
    for item in results:
        print(_format_result_line(item))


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
    if report.get("suite") == "cache-prune" and "plan" in report:
        emit_cache_prune_lines(report)
    _emit_result_lines(report.get("results", []))
    if report.get("report_path"):
        print(f"[local-ci] report={report['report_path']}")


def _finish(as_json: bool, rc: int, *, ts: str, suite: str, status: str, **extra: object) -> int:
    emit_output({"ts": ts, "suite": suite, "status": status, "results": [], **extra}, as_json)
    return rc


def _check_memory_guard(
    args: argparse.Namespace, *, meminfo_path: Path, alerts_path: Path,
    ts_iso: str, today_utc: str, now_ts: float,
) -> tuple[float | None, int | None]:
    mem_mib = read_mem_available_mib(meminfo_path)
    if mem_mib is not None and mem_mib >= args.min_mem_mib:
        return mem_mib, None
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
    rc = _finish(
        args.as_json, 0, ts=ts_iso, suite=args.command, status="skipped",
        reason=reason, mem_available_mib=mem_mib, min_mem_mib=args.min_mem_mib, alert_emitted=emitted,
    )
    return None, rc


def _finalize_audit_report(
    args: argparse.Namespace, *, results: Sequence[CheckResult], target_sha: str | None,
    mem_mib: float, ts_iso: str, now_ts: float, runs_dir: Path, last_sha_path: Path,
) -> int:
    status, passed, degraded, failed = summarize_audit_counts(results, dry_run=args.dry_run)
    all_ok = failed == 0 and degraded == 0
    report: dict = {
        "ts": ts_iso, "suite": args.command,
        "status": status,
        "repo_dir": str(args.repo_dir), "repo": args.repo, "max_workers": args.max_workers,
        "mem_available_mib": round(mem_mib, 1), "total": len(results),
        "passed": passed, "degraded": degraded, "failed": failed,
        "results": [r.to_report_dict() for r in results],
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
    return 0 if (args.dry_run or failed == 0) else 1


def _run_audit_cli(
    args: argparse.Namespace, *, mem_mib: float, ts_iso: str, today_utc: str, now_ts: float,
    alerts_path: Path, runs_dir: Path, last_sha_path: Path,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult],
    sha_resolver: Callable[[Path, bool], str] | None,
    worktree_ctx: Callable[[Path, str], Iterator[Path]] | None,
    claim_refs_preparer: Callable[[Path], tuple[bool, str]],
) -> int:
    need_sha = (args.command == "main-audits") or (not args.dry_run)
    resolver = sha_resolver or (lambda rd, df: resolve_origin_main_sha(rd, do_fetch=df))
    try:
        target_sha = resolver(args.repo_dir, (not args.dry_run) and (not args.no_fetch)) if need_sha else None
    except RuntimeError as exc:
        if not args.dry_run:
            record_alert(alerts_path, suite=args.command, check_name="git-sha-resolve",
                         dedup_key=today_utc, exit_code=2, summary=str(exc), now_epoch=now_ts)
        return _finish(args.as_json, 1, ts=ts_iso, suite=args.command, status="error",
                       reason="git_sha_resolve_failed", error=str(exc), mem_available_mib=round(mem_mib, 1))

    py = sys.executable or "python3"
    if args.command == "schedule-audits":
        dedup_key, all_specs = today_utc, build_schedule_checks(py, args.repo)
    else:
        assert target_sha is not None
        prev_sha = last_sha_path.read_text(encoding="utf-8").strip() if last_sha_path.exists() else ""
        if not args.force and prev_sha and prev_sha == target_sha:
            return _finish(args.as_json, 0, ts=ts_iso, suite="main-audits", status="noop",
                           reason="sha_unchanged", target_sha=target_sha, last_main_sha=prev_sha,
                           mem_available_mib=round(mem_mib, 1))
        dedup_key, all_specs = target_sha, build_main_checks(py, args.repo, target_sha, timeout_seconds=args.timeout)

    try:
        selected_specs = select_checks(all_specs, args.only)
    except ValueError as exc:
        print(f"[local-ci] ERROR: {exc}", file=sys.stderr)
        return 2

    def _run_dir(exec_dir: Path) -> list[CheckResult]:
        preset = prepare_claim_preset(
            selected_specs, exec_dir, dry_run=args.dry_run, no_fetch=args.no_fetch,
            claim_refs_preparer=claim_refs_preparer,
        )
        return execute_suite(
            selected_specs, suite=args.command, work_dir=exec_dir, max_workers=args.max_workers,
            timeout_seconds=args.timeout, dry_run=args.dry_run, alerts_path=alerts_path,
            dedup_key=dedup_key, now_epoch=now_ts, runner_fn=runner_fn, preset_results=preset,
        )

    try:
        results = run_in_worktree(
            args.repo_dir, dry_run=args.dry_run, target_sha=target_sha,
            worktree_ctx=worktree_ctx, callback=_run_dir,
        )
    except RuntimeError as exc:
        record_alert(alerts_path, suite=args.command, check_name="worktree-setup",
                     dedup_key=dedup_key, exit_code=2, summary=str(exc), now_epoch=now_ts)
        return _finish(args.as_json, 1, ts=ts_iso, suite=args.command, status="error",
                       reason="worktree_setup_failed", error=str(exc),
                       target_sha=target_sha, mem_available_mib=round(mem_mib, 1))

    return _finalize_audit_report(
        args, results=results, target_sha=target_sha, mem_mib=mem_mib,
        ts_iso=ts_iso, now_ts=now_ts, runs_dir=runs_dir, last_sha_path=last_sha_path,
    )


def run_cli(
    argv: Sequence[str] | None = None, *, meminfo_path: Path = Path("/proc/meminfo"),
    now_epoch: float | None = None,
    runner_fn: Callable[[CheckSpec, Path, int, bool], CheckResult] = run_single_check,
    sha_resolver: Callable[[Path, bool], str] | None = None,
    worktree_ctx: Callable[[Path, str], Iterator[Path]] | None = None,
    claim_refs_preparer: Callable[[Path], tuple[bool, str]] = prepare_claim_authority_refs,
    cache_lister: Callable[..., list[dict]] | None = None,
    cache_deleter: Callable[..., tuple[bool, int, str]] | None = None,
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
        mem_mib, skip_rc = _check_memory_guard(
            args, meminfo_path=meminfo_path, alerts_path=alerts_path,
            ts_iso=ts_iso, today_utc=today_utc, now_ts=now_ts,
        )
        if skip_rc is not None:
            return skip_rc
        assert mem_mib is not None

        if args.command == "cache-prune":
            prune_report, rc = run_cache_prune_workflow(
                repo=args.repo, timeout=args.timeout, dry_run=args.dry_run,
                min_age_hours=args.min_age_hours, target_gb=args.target_gb,
                mem_mib=mem_mib, ts_iso=ts_iso, today_utc=today_utc, now_ts=now_ts,
                alerts_path=alerts_path, runs_dir=runs_dir,
                record_alert_fn=record_alert, write_report_fn=write_run_report,
                cache_lister=cache_lister, cache_deleter=cache_deleter,
            )
            emit_output(prune_report, args.as_json)
            return rc
        return _run_audit_cli(
            args, mem_mib=mem_mib, ts_iso=ts_iso, today_utc=today_utc, now_ts=now_ts,
            alerts_path=alerts_path, runs_dir=runs_dir, last_sha_path=last_sha_path,
            runner_fn=runner_fn, sha_resolver=sha_resolver, worktree_ctx=worktree_ctx,
            claim_refs_preparer=claim_refs_preparer,
        )
    finally:
        release_lock(lock_fd)


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
