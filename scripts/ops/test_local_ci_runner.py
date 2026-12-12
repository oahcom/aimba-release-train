#!/usr/bin/env python3
"""Unit tests for scripts/ops/local_ci_runner.py (pure local/mock, no network)."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import sys
import threading
import time
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_ci_runner as runner  # noqa: E402

SAMPLE_SHA = "a" * 40
SAMPLE_SHA_2 = "b" * 40
BASE_EPOCH = 1797120000.0  # 2026-12-13T00:00:00Z


def _write_meminfo(tmp_path: Path, kb: int | None = 2_000_000, raw: str | None = None) -> Path:
    p = tmp_path / "meminfo"
    if raw is not None:
        p.write_text(raw, encoding="utf-8")
    elif kb is not None:
        p.write_text(f"MemTotal:        3800000 kB\nMemAvailable:    {kb} kB\n", encoding="utf-8")
    return p


def _ok_runner(spec: runner.CheckSpec, repo_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
    return runner.CheckResult(
        name=spec.name,
        cmd=list(spec.cmd),
        ok=True,
        exit_code=0,
        duration_sec=0.01,
        dry_run=dry_run,
    )


def test_lock_reentrancy_skips_when_held(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    lock_file = cache_dir / "runner.lock"
    fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    called: list[str] = []

    def fail_if_called(spec, repo_dir, timeout, dry_run):
        called.append(spec.name)
        return _ok_runner(spec, repo_dir, timeout, dry_run)

    try:
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=fail_if_called,
        )
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)

    assert rc == 0
    assert called == []
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "skipped"
    assert out["reason"] == "lock_busy"
    assert not (cache_dir / "runs").exists()


def test_memory_guard_low_memory_skips_and_alerts_with_dedup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    low_mem = _write_meminfo(tmp_path, kb=500 * 1024)  # 500 MiB < 800 MiB
    called: list[str] = []

    rc1 = runner.run_cli(
        ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=low_mem,
        now_epoch=BASE_EPOCH,
        runner_fn=lambda s, r, t, d: called.append(s.name) or _ok_runner(s, r, t, d),
    )
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 0
    assert called == []
    assert out1["status"] == "skipped"
    assert out1["reason"] == "low_memory"
    assert out1["alert_emitted"] is True

    # Second run 1 hour later on same UTC day -> deduped
    rc2 = runner.run_cli(
        ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=low_mem,
        now_epoch=BASE_EPOCH + 3600,
        runner_fn=_ok_runner,
    )
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["status"] == "skipped"
    assert out2["alert_emitted"] is False

    alerts = (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(alerts) == 1
    assert json.loads(alerts[0])["check_name"] == "memory-guard"


def test_memory_guard_fail_closed_on_missing_or_corrupt_meminfo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    missing = tmp_path / "does-not-exist"
    rc1 = runner.run_cli(
        ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=missing,
        now_epoch=BASE_EPOCH,
        runner_fn=_ok_runner,
    )
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 0
    assert out1["status"] == "skipped"
    assert out1["reason"] == "meminfo_unreadable"
    assert out1["alert_emitted"] is True

    corrupt = _write_meminfo(tmp_path, raw="MemTotal: 1000 kB\nMemAvailable: not-an-int kB\n")
    assert runner.read_mem_available_mib(corrupt) is None


@pytest.mark.parametrize("bad_workers", ["0", "-1", "5", "16", "abc"])
def test_max_workers_hard_limit_rejects_out_of_range(bad_workers: str) -> None:
    parser = runner.build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["schedule-audits", "--max-workers", bad_workers])
    assert exc.value.code == 2


def test_lower_priority_called_before_execution(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    with mock.patch.object(runner, "lower_priority", return_value=10) as m_nice:
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--dry-run", "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=_ok_runner,
        )
    assert rc == 0
    m_nice.assert_called_once_with(10)
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "dry_run"
    assert out["total"] == 4


def test_schedule_audits_only_and_unknown_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    ran: list[str] = []

    def tracking_runner(spec, repo_dir, timeout, dry_run):
        ran.append(spec.name)
        return _ok_runner(spec, repo_dir, timeout, dry_run)

    rc = runner.run_cli(
        [
            "schedule-audits",
            "--cache-dir",
            str(cache_dir),
            "--repo-dir",
            str(tmp_path),
            "--only",
            "required-context-audit,red-required-merges",
            "--json",
        ],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=tracking_runner,
    )
    assert rc == 0
    assert set(ran) == {"required-context-audit", "red-required-merges"}
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed"
    assert out["total"] == 2
    assert Path(out["report_path"]).is_file()

    rc_bad = runner.run_cli(
        [
            "schedule-audits",
            "--cache-dir",
            str(cache_dir),
            "--repo-dir",
            str(tmp_path),
            "--only",
            "nonexistent-check",
        ],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=tracking_runner,
    )
    assert rc_bad == 2
    assert "Unknown check(s): nonexistent-check" in capsys.readouterr().err


def test_main_audits_noop_when_sha_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "last_main_sha").write_text(SAMPLE_SHA + "\n", encoding="utf-8")
    called: list[str] = []

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=lambda s, r, t, d: called.append(s.name) or _ok_runner(s, r, t, d),
        sha_resolver=lambda rd, df: SAMPLE_SHA,
    )
    assert rc == 0
    assert called == []
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "noop"
    assert out["reason"] == "sha_unchanged"
    assert not (cache_dir / "runs").exists()


def test_main_audits_runs_10_checks_concurrently_and_updates_sha_on_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    active = 0
    max_observed = 0
    lock = threading.Lock()
    seen_envs: dict[str, dict[str, str]] = {}

    def concurrent_runner(spec, repo_dir, timeout, dry_run):
        nonlocal active, max_observed
        with lock:
            active += 1
            max_observed = max(max_observed, active)
            seen_envs[spec.name] = dict(spec.extra_env)
        time.sleep(0.03)
        with lock:
            active -= 1
        return _ok_runner(spec, repo_dir, timeout, dry_run)

    rc = runner.run_cli(
        [
            "main-audits",
            "--cache-dir",
            str(cache_dir),
            "--repo-dir",
            str(tmp_path),
            "--max-workers",
            "4",
            "--json",
        ],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=concurrent_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA,
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed"
    assert out["total"] == 10
    assert out["passed"] == 10
    assert out["failed"] == 0
    assert out["last_main_sha_updated"] is True
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA
    assert Path(out["report_path"]).is_file()
    assert 2 <= max_observed <= 4
    names = {item["name"] for item in out["results"]}
    assert "base-branch-health" in names
    assert "runner-admission-policy" in names
    assert seen_envs["base-branch-health"]["BASE_SHA"] == SAMPLE_SHA


def test_main_audits_failure_keeps_sha_and_dedups_alerts_24h(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "last_main_sha").write_text(SAMPLE_SHA + "\n", encoding="utf-8")

    def mixed_runner(spec, repo_dir, timeout, dry_run):
        if spec.name in {"base-branch-health", "runner-admission-policy"}:
            return runner.CheckResult(
                name=spec.name,
                cmd=list(spec.cmd),
                ok=False,
                exit_code=1,
                duration_sec=0.02,
                stderr_tail=f"{spec.name} failed",
            )
        return _ok_runner(spec, repo_dir, timeout, dry_run)

    # First run on SAMPLE_SHA_2 -> fails, emits 2 alerts, does not advance last_main_sha
    rc1 = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
    )
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 1
    assert out1["status"] == "failed"
    assert out1["passed"] == 8
    assert out1["failed"] == 2
    assert out1["last_main_sha_updated"] is False
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA

    # Second run 2 hours later on same SAMPLE_SHA_2 -> alerts deduped
    rc2 = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH + 7200,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
    )
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 1
    failed_items2 = [r for r in out2["results"] if not r["ok"]]
    assert all(r["alert_deduped"] and not r["alert_emitted"] for r in failed_items2)

    alerts = (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(alerts) == 2

    # Third run >24h later with --advance-on-failure -> re-emits alerts and advances SHA
    rc3 = runner.run_cli(
        [
            "main-audits",
            "--cache-dir",
            str(cache_dir),
            "--repo-dir",
            str(tmp_path),
            "--advance-on-failure",
            "--json",
        ],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH + 24 * 3600 + 5,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
    )
    out3 = json.loads(capsys.readouterr().out)
    assert rc3 == 1
    assert out3["last_main_sha_updated"] is True
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA_2
    alerts_after = (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(alerts_after) == 4


def test_dry_run_has_no_side_effects_and_skips_fetch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    fetch_flags: list[bool] = []

    def resolver(rd: Path, do_fetch: bool) -> str:
        fetch_flags.append(do_fetch)
        return SAMPLE_SHA

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--dry-run", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        sha_resolver=resolver,
    )
    assert rc == 0
    assert fetch_flags == [False]
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "dry_run"
    assert out["total"] == 10
    assert all(r["dry_run"] for r in out["results"])
    assert not (cache_dir / "runs").exists()
    assert not (cache_dir / "last_main_sha").exists()
    assert not (cache_dir / "alerts.jsonl").exists()


def test_record_alert_tolerates_corrupt_jsonl_and_separates_keys(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.jsonl"
    alerts_path.write_text("{not valid json\n\n", encoding="utf-8")

    assert runner.record_alert(
        alerts_path,
        suite="schedule-audits",
        check_name="issue-closure-audit",
        dedup_key="2026-12-13",
        exit_code=1,
        summary="boom",
        now_epoch=BASE_EPOCH,
    ) is True
    assert runner.record_alert(
        alerts_path,
        suite="schedule-audits",
        check_name="issue-closure-audit",
        dedup_key="2026-12-13",
        exit_code=1,
        summary="boom again",
        now_epoch=BASE_EPOCH + 10,
    ) is False
    assert runner.record_alert(
        alerts_path,
        suite="schedule-audits",
        check_name="issue-closure-audit",
        dedup_key="2026-12-14",
        exit_code=1,
        summary="next day",
        now_epoch=BASE_EPOCH + 10,
    ) is True


def test_run_single_check_local_subprocess_and_timeout(tmp_path: Path) -> None:
    ok_spec = runner.CheckSpec(name="ok", cmd=(sys.executable, "-c", "print('hello')"))
    res_ok = runner.run_single_check(ok_spec, tmp_path, timeout_seconds=10, dry_run=False)
    assert res_ok.ok is True
    assert res_ok.exit_code == 0
    assert "hello" in res_ok.stdout_tail

    fail_spec = runner.CheckSpec(
        name="fail", cmd=(sys.executable, "-c", "import sys; sys.stderr.write('err'); sys.exit(3)")
    )
    res_fail = runner.run_single_check(fail_spec, tmp_path, timeout_seconds=10, dry_run=False)
    assert res_fail.ok is False
    assert res_fail.exit_code == 3
    assert "err" in res_fail.stderr_tail

    timeout_spec = runner.CheckSpec(
        name="slow", cmd=(sys.executable, "-c", "import time; time.sleep(2)")
    )
    res_to = runner.run_single_check(timeout_spec, tmp_path, timeout_seconds=1, dry_run=False)
    assert res_to.ok is False
    assert res_to.timed_out is True
    assert res_to.exit_code == 124


def test_main_audits_sha_resolve_error_emits_alert(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"

    def broken_resolver(rd: Path, do_fetch: bool) -> str:
        raise RuntimeError("git fetch origin main failed")

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        sha_resolver=broken_resolver,
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "error"
    assert out["reason"] == "git_sha_resolve_failed"
    alerts = (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(alerts) == 1
    assert json.loads(alerts[0])["check_name"] == "git-sha-resolve"
