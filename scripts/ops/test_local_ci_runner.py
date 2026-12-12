#!/usr/bin/env python3
"""Unit tests for scripts/ops/local_ci_runner.py (pure local/mock, no network)."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Iterator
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


def _ok_runner(spec: runner.CheckSpec, work_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
    return runner.CheckResult(
        name=spec.name, cmd=list(spec.cmd), ok=True, exit_code=0, duration_sec=0.01, dry_run=dry_run
    )


@contextmanager
def _fake_worktree(repo_dir: Path, sha: str) -> Iterator[Path]:
    yield repo_dir / f"isolated-{sha[:8]}"


def _ok_claim_refs(work_dir: Path) -> tuple[bool, str]:
    return True, ""


def test_lock_reentrancy_skips_when_held(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    lock_file = cache_dir / "runner.lock"
    fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o644)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    called: list[str] = []

    try:
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=lambda s, r, t, d: called.append(s.name) or _ok_runner(s, r, t, d),
            sha_resolver=lambda rd, df: SAMPLE_SHA,
            worktree_ctx=_fake_worktree,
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
        sha_resolver=lambda rd, df: SAMPLE_SHA,
        worktree_ctx=_fake_worktree,
    )
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 0 and called == []
    assert out1["status"] == "skipped" and out1["reason"] == "low_memory"
    assert out1["alert_emitted"] is True

    rc2 = runner.run_cli(
        ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=low_mem,
        now_epoch=BASE_EPOCH + 3600,
        runner_fn=_ok_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA,
        worktree_ctx=_fake_worktree,
    )
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0 and out2["alert_emitted"] is False
    alerts = (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(alerts) == 1 and json.loads(alerts[0])["check_name"] == "memory-guard"


def test_memory_guard_fail_closed_on_missing_corrupt_unit_or_negative(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    rc = runner.run_cli(
        ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=tmp_path / "missing-meminfo",
        now_epoch=BASE_EPOCH,
        runner_fn=_ok_runner,
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["reason"] == "meminfo_unreadable" and out["alert_emitted"] is True

    assert runner.read_mem_available_mib(_write_meminfo(tmp_path, raw="MemAvailable: not-int kB\n")) is None
    assert runner.read_mem_available_mib(_write_meminfo(tmp_path, raw="MemAvailable: 1024000 MB\n")) is None
    assert runner.read_mem_available_mib(_write_meminfo(tmp_path, raw="MemAvailable: 1024000\n")) is None
    assert runner.read_mem_available_mib(_write_meminfo(tmp_path, raw="MemAvailable: -100 kB\n")) is None
    assert runner.read_mem_available_mib(_write_meminfo(tmp_path, raw="MemAvailable: 1024 kB\n")) == 1.0


@pytest.mark.parametrize("bad_workers", ["0", "-1", "5", "16", "abc"])
def test_max_workers_hard_limit_rejects_out_of_range(bad_workers: str) -> None:
    with pytest.raises(SystemExit) as exc:
        runner.build_parser().parse_args(["schedule-audits", "--max-workers", bad_workers])
    assert exc.value.code == 2


@pytest.mark.parametrize("flag,bad_val", [("--min-mem-mib", "0"), ("--min-mem-mib", "-5"), ("--timeout", "0"), ("--timeout", "-10")])
def test_positive_int_flags_reject_non_positive(flag: str, bad_val: str) -> None:
    with pytest.raises(SystemExit) as exc:
        runner.build_parser().parse_args(["schedule-audits", flag, bad_val])
    assert exc.value.code == 2


def test_only_empty_or_whitespace_raises_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cache_dir = tmp_path / "cache"
    for empty_val in ("", "   ", " , , "):
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
             "--dry-run", "--only", empty_val],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
        )
        assert rc == 2
        assert "--only must specify at least one check name" in capsys.readouterr().err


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
    assert out["status"] == "dry_run" and out["total"] == 4


def test_schedule_audits_uses_isolated_worktree_and_repo_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    seen_dirs: set[Path] = set()
    seen_cmds: dict[str, list[str]] = {}

    def tracking_runner(spec, work_dir, timeout, dry_run):
        seen_dirs.add(work_dir)
        seen_cmds[spec.name] = list(spec.cmd)
        return _ok_runner(spec, work_dir, timeout, dry_run)

    rc = runner.run_cli(
        [
            "schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
            "--repo", "oahcom/CustomRepo", "--only", "required-context-audit,red-required-merges", "--json",
        ],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=tracking_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA,
        worktree_ctx=_fake_worktree,
    )
    assert rc == 0
    assert seen_dirs == {tmp_path / f"isolated-{SAMPLE_SHA[:8]}"}
    assert "--repo" in seen_cmds["required-context-audit"]
    assert "oahcom/CustomRepo" in seen_cmds["required-context-audit"]
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed" and out["total"] == 2 and Path(out["report_path"]).is_file()


def test_build_subprocess_env_prefers_admin_tokens() -> None:
    with mock.patch.dict(os.environ, {
        "GITHUB_TOKEN": "basic-tok",
        "REPO_ADMIN_TOKEN": "admin-tok",
        "PROTECTION_FINGERPRINT_TOKEN": "fp-tok",
    }, clear=True):
        env_admin = runner.build_subprocess_env({}, prefer_admin_token=True)
        assert env_admin["GITHUB_TOKEN"] == "admin-tok"
        assert env_admin["GH_TOKEN"] == "admin-tok"
        env_basic = runner.build_subprocess_env({}, prefer_admin_token=False)
        assert env_basic["GITHUB_TOKEN"] == "basic-tok"
        assert env_basic["GH_TOKEN"] == "basic-tok"

    with mock.patch.dict(os.environ, {
        "GITHUB_TOKEN": "basic-tok",
        "PROTECTION_FINGERPRINT_TOKEN": "fp-tok",
    }, clear=True):
        env_fp = runner.build_subprocess_env({}, prefer_admin_token=True)
        assert env_fp["GITHUB_TOKEN"] == "fp-tok"
        assert env_fp["GH_TOKEN"] == "fp-tok"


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
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=_ok_claim_refs,
    )
    assert rc == 0 and called == []
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "noop" and out["reason"] == "sha_unchanged"
    assert not (cache_dir / "runs").exists()


def test_main_audits_runs_9_checks_concurrently_and_updates_sha_on_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    active = 0
    max_observed = 0
    lock = threading.Lock()
    seen_envs: dict[str, dict[str, str]] = {}
    seen_cmds: dict[str, list[str]] = {}
    seen_dirs: set[Path] = set()

    def concurrent_runner(spec, work_dir, timeout, dry_run):
        nonlocal active, max_observed
        with lock:
            active += 1
            max_observed = max(max_observed, active)
            seen_envs[spec.name] = dict(spec.extra_env)
            seen_cmds[spec.name] = list(spec.cmd)
            seen_dirs.add(work_dir)
        time.sleep(0.03)
        with lock:
            active -= 1
        return _ok_runner(spec, work_dir, timeout, dry_run)

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
         "--max-workers", "4", "--timeout", "180", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=concurrent_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA,
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=_ok_claim_refs,
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed" and out["total"] == 9 and out["passed"] == 9
    assert out["last_main_sha_updated"] is True
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA
    assert Path(out["report_path"]).is_file()
    assert 2 <= max_observed <= 4
    assert seen_dirs == {tmp_path / f"isolated-{SAMPLE_SHA[:8]}"}

    names = {item["name"] for item in out["results"]}
    assert "aid-2026-001-manifest-validation" in names
    assert "base-branch-health" in names
    assert "runner-admission-policy" in names
    assert "merge-group-coverage" not in names
    assert "merge-group-payload-dependencies" not in names
    assert seen_envs["base-branch-health"]["BASE_SHA"] == SAMPLE_SHA
    assert "--wait-seconds" in seen_cmds["base-branch-health"]
    idx = seen_cmds["base-branch-health"].index("--wait-seconds")
    assert seen_cmds["base-branch-health"][idx + 1] == "150"  # min(max(0, 180-30), 240)


def test_claim_authority_drift_prefetch_failure_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    ran: list[str] = []

    def tracking_runner(spec, work_dir, timeout, dry_run):
        ran.append(spec.name)
        return _ok_runner(spec, work_dir, timeout, dry_run)

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
         "--only", "claim-authority-drift,runner-admission-policy", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=tracking_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA,
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=lambda wd: (False, "fetch B claim ledger ref failed"),
    )
    assert rc == 1
    assert ran == ["runner-admission-policy"]  # claim-authority-drift must not run on stale refs
    out = json.loads(capsys.readouterr().out)
    by_name = {r["name"]: r for r in out["results"]}
    assert by_name["claim-authority-drift"]["ok"] is False
    assert by_name["claim-authority-drift"]["exit_code"] == 2
    assert "fetch B claim ledger ref failed" in by_name["claim-authority-drift"]["stderr_tail"]
    assert by_name["claim-authority-drift"]["alert_emitted"] is True


def test_main_audits_failure_keeps_sha_and_dedups_alerts_24h(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "last_main_sha").write_text(SAMPLE_SHA + "\n", encoding="utf-8")

    def mixed_runner(spec, work_dir, timeout, dry_run):
        if spec.name in {"base-branch-health", "runner-admission-policy"}:
            return runner.CheckResult(
                name=spec.name, cmd=list(spec.cmd), ok=False, exit_code=1,
                duration_sec=0.02, stderr_tail=f"{spec.name} failed",
            )
        return _ok_runner(spec, work_dir, timeout, dry_run)

    rc1 = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=_ok_claim_refs,
    )
    out1 = json.loads(capsys.readouterr().out)
    assert rc1 == 1 and out1["passed"] == 7 and out1["failed"] == 2
    assert out1["last_main_sha_updated"] is False
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA

    rc2 = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH + 7200,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=_ok_claim_refs,
    )
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 1
    assert all(r["alert_deduped"] and not r["alert_emitted"] for r in out2["results"] if not r["ok"])
    assert len((cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()) == 2

    rc3 = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
         "--advance-on-failure", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH + 24 * 3600 + 5,
        runner_fn=mixed_runner,
        sha_resolver=lambda rd, df: SAMPLE_SHA_2,
        worktree_ctx=_fake_worktree,
        claim_refs_preparer=_ok_claim_refs,
    )
    out3 = json.loads(capsys.readouterr().out)
    assert rc3 == 1 and out3["last_main_sha_updated"] is True
    assert (cache_dir / "last_main_sha").read_text(encoding="utf-8").strip() == SAMPLE_SHA_2
    assert len((cache_dir / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()) == 4


def test_dry_run_has_no_side_effects_and_skips_fetch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    fetch_flags: list[bool] = []

    rc = runner.run_cli(
        ["main-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--dry-run", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        sha_resolver=lambda rd, df: fetch_flags.append(df) or SAMPLE_SHA,
    )
    assert rc == 0 and fetch_flags == [False]
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "dry_run" and out["total"] == 9
    assert not (cache_dir / "runs").exists()
    assert not (cache_dir / "last_main_sha").exists()
    assert not (cache_dir / "alerts.jsonl").exists()


def test_isolated_worktree_creates_and_cleans_up_even_on_error(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
    git("init", "-b", "main")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "Test")
    (repo / "hello.txt").write_text("clean\n", encoding="utf-8")
    git("add", "hello.txt")
    git("commit", "-m", "init")
    sha = git("rev-parse", "HEAD").stdout.strip()
    # Dirty the primary working tree to prove isolated worktree sees clean committed snapshot.
    (repo / "hello.txt").write_text("dirty\n", encoding="utf-8")

    captured_path: Path | None = None
    with runner.isolated_worktree(repo, sha) as wt:
        captured_path = wt
        assert wt.is_dir()
        assert wt != repo
        assert (wt / "hello.txt").read_text(encoding="utf-8") == "clean\n"
    assert captured_path is not None and not captured_path.exists()
    assert not captured_path.parent.exists()
    assert len(git("worktree", "list", "--porcelain").stdout.strip().split("\n\n")) == 1

    # Also verify cleanup when an exception is raised inside the context.
    captured_err_path: Path | None = None
    with pytest.raises(ValueError, match="boom"):
        with runner.isolated_worktree(repo, sha) as wt:
            captured_err_path = wt
            raise ValueError("boom")
    assert captured_err_path is not None and not captured_err_path.exists()
    assert len(git("worktree", "list", "--porcelain").stdout.strip().split("\n\n")) == 1


def test_run_single_check_timeout_kills_process_group(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    spawner = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(60)"
    )
    spec = runner.CheckSpec(name="pg-timeout", cmd=(sys.executable, "-c", spawner))
    res = runner.run_single_check(spec, tmp_path, timeout_seconds=1, dry_run=False)
    assert res.ok is False and res.timed_out is True and res.exit_code == 124
    assert pid_file.exists()
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())

    # Allow brief OS reaping window, then confirm grandchild process is gone.
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(child_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert alive is False, f"Descendant process {child_pid} survived timeout killpg"


def test_record_alert_multithreaded_concurrency(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.jsonl"
    barrier = threading.Barrier(8)
    results: list[bool] = []
    res_lock = threading.Lock()

    def worker(idx: int) -> None:
        barrier.wait()
        # All 8 threads race on the same key, plus each writes its own unique key.
        r_shared = runner.record_alert(
            alerts_path, suite="main-audits", check_name="shared-check",
            dedup_key=SAMPLE_SHA, exit_code=1, summary=f"t{idx}", now_epoch=BASE_EPOCH,
        )
        r_unique = runner.record_alert(
            alerts_path, suite="main-audits", check_name=f"unique-{idx}",
            dedup_key=SAMPLE_SHA, exit_code=1, summary=f"u{idx}", now_epoch=BASE_EPOCH,
        )
        with res_lock:
            results.append(r_shared)
            assert r_unique is True

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count(True) == 1
    lines = alerts_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 9  # 1 shared + 8 unique
    parsed = [json.loads(line) for line in lines]
    assert sum(1 for p in parsed if p["check_name"] == "shared-check") == 1


def test_all_manifest_scripts_exist_in_origin_main() -> None:
    repo = runner.DEFAULT_REPO_DIR
    if not (repo / ".git").exists():
        pytest.skip(f"Target repo {repo} not present in this environment")
    rev = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", "origin/main"],
        capture_output=True, text=True, check=False,
    )
    if rev.returncode != 0:
        pytest.skip("origin/main ref not available in target repo")

    specs = (
        *runner.build_schedule_checks(sys.executable, runner.DEFAULT_REPO_SLUG),
        *runner.build_main_checks(sys.executable, runner.DEFAULT_REPO_SLUG, rev.stdout.strip()),
    )
    paths_to_check: set[str] = {"14-ai-development/work-items/AID-2026-001/manifest.yaml"}
    for spec in specs:
        for i, tok in enumerate(spec.cmd):
            if tok.startswith(("scripts/", "06-", "13-", "14-")):
                paths_to_check.add(tok)
            if tok == "-p" and i >= 2 and spec.cmd[i - 2] == "-s" and "*" not in spec.cmd[i + 1]:
                paths_to_check.add(f"{spec.cmd[i - 1]}/{spec.cmd[i + 1]}")

    missing = [
        p for p in sorted(paths_to_check)
        if subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-e", f"origin/main:{p}"],
            capture_output=True, check=False,
        ).returncode != 0
    ]
    assert missing == [], f"Paths missing from origin/main: {missing}"
