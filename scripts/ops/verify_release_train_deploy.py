#!/usr/bin/env python3
"""Deployment & acceptance hard-gate verifier for aimba-release-train-turbo.service.

Enforces two mandatory verification phases (exits non-zero on ANY assertion failure):
1. Busy-state Restart Hygiene Gate (exit codes 10-19):
   - Snapshots pre-restart InvocationID, MainPID, cgroup v2 `(pid, starttime_ticks)` set,
     TMPDIR / `.git/worktrees/*` directory set, and exact journalctl cursor.
   - After restart, verifies NEW_INV != OLD_INV, NEW_MAIN != OLD_MAIN, 0 surviving
     `(pid, starttime_ticks)` entries from the old cgroup (no orphan grandchildren),
     and `OLD_DIRS & CURRENT_DIRS == empty` (while allowing new-invocation worktrees).
2. Live Business-Cycle Telemetry Gate (exit codes 20-29):
   - Queries journald strictly bound by `_SYSTEMD_INVOCATION_ID=<NEW_INV> --after-cursor=<CURSOR>`.
   - Verifies `scripts_sha == expected_scripts_sha`, valid `split_plan` bounds,
     `worktree_cleaned == true` on all `parallel_split_result` and `combined_verify` records,
     zero forbidden error patterns, and complete `cycle_start -> cycle_end` with `retry_class != "fatal"`.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_SPLIT_PLAN_PREFIX = "[release-train] split_plan="
_PARALLEL_RESULT_PREFIX = "[release-train] parallel_split_result="
_COMBINED_VERIFY_PREFIX = "[release-train] combined_verify="
_TURBO_PREFIX = "[turbo] "
_FORBIDDEN_LOG_PATTERNS: Tuple[str, ...] = (
    "Traceback (most recent call last):",
    "exit_code=-9",
    "Fail-Closed: cannot clean temporary",
    "PreflightContractError",
)

# Synchronized with vm43-ops#143 transient workspace/worktree prefixes under TMPDIR.
MANAGED_TMP_DIR_PREFIXES: Tuple[str, ...] = (
    "aimba-release-train-",
    "aimba-release-recover-",
    "aimba-revert-",
    "aimba-main-sync-",
    "aimba-local-ci-wt-",
    "wt-pool-",
    "wt-",
)


@dataclass(frozen=True)
class PreRestartSnapshot:
    invocation_id: str
    main_pid: int
    control_group: str
    old_procs: Tuple[Tuple[int, int], ...]
    old_dirs: Tuple[str, ...]
    journal_cursor: str


@dataclass(frozen=True)
class TelemetryCheckResult:
    ok: bool
    exit_code: int
    reason: str
    cycles_observed: int = 0
    split_plans_checked: int = 0
    parallel_results_checked: int = 0
    combined_verifies_checked: int = 0


def read_proc_starttime(pid: int) -> Optional[int]:
    """Read `/proc/<pid>/stat` field 22 (starttime ticks)."""
    if pid <= 0:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19], 10)
    except ValueError:
        return None


def read_cgroup_procs(control_group: str, *, cgroup_root: Path = Path("/sys/fs/cgroup")) -> List[Tuple[int, int]]:
    """Collect `(pid, starttime_ticks)` for every process currently in a systemd cgroup."""
    cg_rel = str(control_group or "").strip().lstrip("/")
    procs_file = cgroup_root / cg_rel / "cgroup.procs" if cg_rel else cgroup_root / "cgroup.procs"
    if not procs_file.is_file():
        return []
    out: List[Tuple[int, int]] = []
    for line in procs_file.read_text(encoding="utf-8", errors="replace").splitlines():
        tok = line.strip()
        if not tok.isdigit():
            continue
        pid = int(tok, 10)
        st = read_proc_starttime(pid)
        if st is not None:
            out.append((pid, st))
    return out


def verify_old_procs_zeroed(
    old_procs: Sequence[Tuple[int, int]],
    *,
    read_starttime_fn: Callable[[int], Optional[int]] = read_proc_starttime,
) -> Tuple[bool, List[str]]:
    """Verify every `(pid, starttime_ticks)` from before restart is completely gone."""
    survivors: List[str] = []
    for pid, old_start in old_procs:
        cur = read_starttime_fn(pid)
        if cur is not None and cur == old_start:
            survivors.append(f"{pid}:{old_start}")
    return (len(survivors) == 0), survivors


def snapshot_managed_dirs(
    tmp_dir: Path,
    repo_dirs: Sequence[Path] = (),
    *,
    tmp_prefixes: Sequence[str] = MANAGED_TMP_DIR_PREFIXES,
) -> List[str]:
    """Snapshot transient managed tmp entries (by prefix) and `.git/worktrees/*` admin entries."""
    dirs: Set[str] = set()
    prefixes = tuple(tmp_prefixes)
    if tmp_dir.is_dir():
        dirs.update(str(e) for e in tmp_dir.iterdir() if e.name.startswith(prefixes))
    for rdir in repo_dirs:
        wt_admin = rdir / ".git" / "worktrees"
        if wt_admin.is_dir():
            dirs.update(str(e) for e in wt_admin.iterdir())
    return sorted(dirs)


def verify_old_dirs_zeroed(old_dirs: Sequence[str], current_dirs: Sequence[str]) -> Tuple[bool, List[str]]:
    """Verify intersection of pre-restart dirs and current dirs is empty (allows new-invocation dirs)."""
    leftover = sorted(set(old_dirs) & set(current_dirs))
    return (len(leftover) == 0), leftover


def _parse_turbo_kv(line: str) -> Dict[str, str]:
    idx = line.find(_TURBO_PREFIX)
    if idx == -1:
        return {}
    out: Dict[str, str] = {}
    for tok in line[idx + len(_TURBO_PREFIX) :].split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _extract_json_after(line: str, prefix: str) -> Optional[Dict[str, Any]]:
    idx = line.find(prefix)
    if idx == -1:
        return None
    try:
        parsed = json.loads(line[idx + len(prefix) :].strip())
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _validate_split_plan(
    line: str, expected_batch_size: Optional[int], expected_parallel_workers: Optional[int]
) -> Optional[TelemetryCheckResult]:
    plan = _extract_json_after(line, _SPLIT_PLAN_PREFIX)
    if plan is None:
        return TelemetryCheckResult(False, 21, "malformed_split_plan_json")
    bs, pw = plan.get("batch_size"), plan.get("parallel_workers")
    if not isinstance(bs, int) or isinstance(bs, bool) or not (1 <= bs <= 128):
        return TelemetryCheckResult(False, 21, f"invalid_split_plan_batch_size:{bs!r}")
    if not isinstance(pw, int) or isinstance(pw, bool) or not (1 <= pw <= 8):
        return TelemetryCheckResult(False, 21, f"invalid_split_plan_parallel_workers:{pw!r}")
    if expected_batch_size is not None and bs != expected_batch_size:
        return TelemetryCheckResult(False, 21, f"batch_size_mismatch:{bs}!={expected_batch_size}")
    if expected_parallel_workers is not None and pw != expected_parallel_workers:
        return TelemetryCheckResult(False, 21, f"parallel_workers_mismatch:{pw}!={expected_parallel_workers}")
    return None


def _validate_worktree_cleaned(line: str, prefix: str, label: str) -> Optional[TelemetryCheckResult]:
    rec = _extract_json_after(line, prefix)
    if rec is None or rec.get("worktree_cleaned") is not True:
        return TelemetryCheckResult(False, 22, f"{label}_worktree_not_cleaned:{rec!r}")
    return None


def _find_forbidden_pattern(line: str) -> Optional[str]:
    for pat in _FORBIDDEN_LOG_PATTERNS:
        if pat in line:
            return pat
    return None


def _process_turbo_kv_line(
    line: str, counts: Dict[str, int], seen_shas: Set[str]
) -> Optional[TelemetryCheckResult]:
    kv = _parse_turbo_kv(line)
    if not kv:
        return None
    sha = kv.get("scripts_sha", "")
    if sha and sha != "unknown":
        seen_shas.add(sha.lower())
    ev = kv.get("event", "")
    if ev == "cycle_start":
        counts["starts"] += 1
    elif ev == "cycle_end":
        counts["ends"] += 1
        if kv.get("retry_class") == "fatal":
            return TelemetryCheckResult(False, 24, f"fatal_cycle_end:{line.strip()}")
    return None


def _process_telemetry_line(
    line: str,
    counts: Dict[str, int],
    seen_shas: Set[str],
    expected_batch_size: Optional[int],
    expected_parallel_workers: Optional[int],
) -> Optional[TelemetryCheckResult]:
    bad_pat = _find_forbidden_pattern(line)
    if bad_pat is not None:
        return TelemetryCheckResult(False, 23, f"forbidden_log_pattern:{bad_pat}")
    if _SPLIT_PLAN_PREFIX in line:
        err = _validate_split_plan(line, expected_batch_size, expected_parallel_workers)
        if err is not None:
            return err
        counts["plans"] += 1
    if _PARALLEL_RESULT_PREFIX in line:
        err = _validate_worktree_cleaned(line, _PARALLEL_RESULT_PREFIX, "parallel_split")
        if err is not None:
            return err
        counts["parallel"] += 1
    if _COMBINED_VERIFY_PREFIX in line:
        err = _validate_worktree_cleaned(line, _COMBINED_VERIFY_PREFIX, "combined_verify")
        if err is not None:
            return err
        counts["combined"] += 1
    return _process_turbo_kv_line(line, counts, seen_shas)


def verify_cycle_telemetry_lines(
    lines: Iterable[str],
    *,
    expected_scripts_sha: Optional[str] = None,
    expected_batch_size: Optional[int] = None,
    expected_parallel_workers: Optional[int] = None,
    require_cycle_end: bool = True,
) -> TelemetryCheckResult:
    """Deterministically validate structured business-cycle logs emitted after restart."""
    counts = {"starts": 0, "ends": 0, "plans": 0, "parallel": 0, "combined": 0}
    seen_shas: Set[str] = set()

    for line in lines:
        err = _process_telemetry_line(line, counts, seen_shas, expected_batch_size, expected_parallel_workers)
        if err is not None:
            return err

    if expected_scripts_sha:
        exp = expected_scripts_sha.strip().lower()
        if not seen_shas:
            return TelemetryCheckResult(False, 24, f"scripts_sha_not_yet_observed: expected={exp}")
        if exp not in seen_shas:
            return TelemetryCheckResult(False, 25, f"scripts_sha_mismatch: expected={exp} seen={sorted(seen_shas)}")
    if require_cycle_end and (counts["starts"] < 1 or counts["ends"] < 1):
        return TelemetryCheckResult(False, 24, f"incomplete_cycle: starts={counts['starts']} ends={counts['ends']}")
    return TelemetryCheckResult(True, 0, "ok", counts["ends"], counts["plans"], counts["parallel"], counts["combined"])


def _run_cmd(argv: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(argv), text=True, capture_output=True, check=False, timeout=timeout)


def _systemd_prop(unit: str, prop: str) -> str:
    p = _run_cmd(["systemctl", "show", "-p", prop, "--value", unit])
    if p.returncode != 0:
        raise RuntimeError(f"systemctl show {prop} failed: {p.stderr.strip()}")
    return (p.stdout or "").strip()


def _current_journal_cursor(unit: str) -> str:
    p = _run_cmd(["journalctl", "-u", unit, "-n", "1", "--show-cursor", "--no-pager"])
    for line in reversed((p.stdout or "").splitlines()):
        m = re.match(r"^--\s*cursor:\s*(\S+)", line.strip())
        if m:
            return m.group(1)
    return ""


def take_pre_restart_snapshot(unit: str, tmp_dir: Path, repo_dirs: Sequence[Path]) -> PreRestartSnapshot:
    inv = _systemd_prop(unit, "InvocationID")
    mp_raw = _systemd_prop(unit, "MainPID")
    cg = _systemd_prop(unit, "ControlGroup")
    return PreRestartSnapshot(
        inv,
        int(mp_raw) if mp_raw.isdigit() else 0,
        cg,
        tuple(read_cgroup_procs(cg)) if cg else (),
        tuple(snapshot_managed_dirs(tmp_dir, repo_dirs)),
        _current_journal_cursor(unit),
    )


def _execute_restart_hygiene_gate(
    unit: str, snap: PreRestartSnapshot, tmp_dir: Path, repo_dirs: Sequence[Path], timeout_s: int
) -> Tuple[int, str]:
    r = _run_cmd(["systemctl", "restart", unit], timeout=max(30, timeout_s))
    if r.returncode != 0:
        print(json.dumps({"ok": False, "phase": "restart", "error": r.stderr.strip()}), file=sys.stderr)
        return 11, ""
    deadline = time.monotonic() + timeout_s
    new_inv, new_main = "", 0
    while time.monotonic() < deadline:
        active, sub = _systemd_prop(unit, "ActiveState"), _systemd_prop(unit, "SubState")
        new_inv = _systemd_prop(unit, "InvocationID")
        mp = _systemd_prop(unit, "MainPID")
        new_main = int(mp) if mp.isdigit() else 0
        if active == "active" and sub == "running" and new_inv and new_inv != snap.invocation_id and new_main != snap.main_pid:
            break
        time.sleep(1.0)
    else:
        print(json.dumps({"ok": False, "phase": "restart_converge", "new_inv": new_inv}), file=sys.stderr)
        return 11, ""
    procs_ok, survivors = verify_old_procs_zeroed(snap.old_procs)
    if not procs_ok:
        print(json.dumps({"ok": False, "phase": "cgroup_zero", "survivors": survivors}), file=sys.stderr)
        return 12, ""
    dirs_ok, leftovers = verify_old_dirs_zeroed(snap.old_dirs, snapshot_managed_dirs(tmp_dir, repo_dirs))
    if not dirs_ok:
        print(json.dumps({"ok": False, "phase": "dirs_zero", "leftovers": leftovers}), file=sys.stderr)
        return 13, ""
    return 0, new_inv


def _poll_live_telemetry_gate(args: argparse.Namespace, new_inv: str, cursor: str) -> TelemetryCheckResult:
    deadline = time.monotonic() + max(1, args.telemetry_wait_seconds)
    last_res = TelemetryCheckResult(False, 24, "no_logs_observed")
    while True:
        jcmd = ["journalctl", "-u", args.unit, "-o", "cat", "--no-pager"]
        if new_inv:
            jcmd.append(f"_SYSTEMD_INVOCATION_ID={new_inv}")
        if cursor:
            jcmd.append(f"--after-cursor={cursor}")
        jp = _run_cmd(jcmd, timeout=30)
        last_res = verify_cycle_telemetry_lines(
            (jp.stdout or "").splitlines(),
            expected_scripts_sha=args.expected_scripts_sha,
            expected_batch_size=args.expected_batch_size,
            expected_parallel_workers=args.expected_parallel_workers,
            require_cycle_end=not args.skip_cycle_end,
        )
        if last_res.ok or last_res.exit_code in (21, 22, 23, 25) or time.monotonic() >= deadline:
            return last_res
        time.sleep(2.0)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify busy-state restart hygiene and live cycle telemetry.")
    parser.add_argument("--unit", default="aimba-release-train-turbo.service")
    parser.add_argument("--tmp-dir", default="/var/lib/aimba-release-train/tmp")
    parser.add_argument("--repo-dir", action="append", default=None)
    parser.add_argument("--expected-scripts-sha", default=None)
    parser.add_argument("--expected-batch-size", type=int, default=None)
    parser.add_argument("--expected-parallel-workers", type=int, default=None)
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--restart-timeout-seconds", type=int, default=60)
    parser.add_argument("--telemetry-wait-seconds", type=int, default=120)
    parser.add_argument("--skip-cycle-end", action="store_true")
    args = parser.parse_args(argv)

    tmp_dir = Path(args.tmp_dir)
    raw_repo_dirs = args.repo_dir if args.repo_dir else ["/var/lib/aimba-release-train/aimba-sync-repo"]
    repo_dirs = [Path(p) for p in raw_repo_dirs if p]
    snap = take_pre_restart_snapshot(args.unit, tmp_dir, repo_dirs)
    new_inv = snap.invocation_id
    if args.restart:
        rc, new_inv = _execute_restart_hygiene_gate(args.unit, snap, tmp_dir, repo_dirs, args.restart_timeout_seconds)
        if rc != 0:
            return rc

    last_res = _poll_live_telemetry_gate(args, new_inv, snap.journal_cursor)
    print(json.dumps({
        "ok": last_res.ok,
        "exit_code": last_res.exit_code,
        "reason": last_res.reason,
        "invocation_id": new_inv,
        "cycles_observed": last_res.cycles_observed,
        "split_plans_checked": last_res.split_plans_checked,
        "parallel_results_checked": last_res.parallel_results_checked,
        "combined_verifies_checked": last_res.combined_verifies_checked,
    }, ensure_ascii=False))
    return last_res.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
