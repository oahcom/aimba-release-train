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
import local_ci_checks as checks  # noqa: E402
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


def _collect_manifest_script_paths(main_sha: str) -> set[str]:
    specs = (
        *runner.build_schedule_checks(sys.executable, runner.DEFAULT_REPO_SLUG),
        *runner.build_main_checks(sys.executable, runner.DEFAULT_REPO_SLUG, main_sha),
    )
    paths_to_check: set[str] = {"14-ai-development/work-items/AID-2026-001/manifest.yaml"}
    for spec in specs:
        for i, tok in enumerate(spec.cmd):
            if tok.startswith(("scripts/", "06-", "13-", "14-")):
                paths_to_check.add(tok)
            if tok == "-p" and i >= 2 and spec.cmd[i - 2] == "-s" and "*" not in spec.cmd[i + 1]:
                paths_to_check.add(f"{spec.cmd[i - 1]}/{spec.cmd[i + 1]}")
    return paths_to_check


def _missing_manifest_paths(repo: Path, paths: set[str]) -> list[str]:
    return [
        p for p in sorted(paths)
        if subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-e", f"origin/main:{p}"],
            capture_output=True, check=False,
        ).returncode != 0
    ]


def test_manifest_script_paths_contract_and_missing_detection(tmp_path: Path) -> None:
    expected_contract_paths = {
        "14-ai-development/work-items/AID-2026-001/manifest.yaml",
        "scripts/ci/audit_runner_admission.py",
        "scripts/ci/check_base_branch_health.py",
        "scripts/ci/check_claim_authority_drift.py",
        "scripts/ci/check_issue_closure_audit.py",
        "scripts/ci/check_markdown_link_integrity.py",
        "scripts/ci/check_owner_governance_traceability.py",
        "scripts/ci/check_protection_fingerprint.py",
        "scripts/ci/check_red_required_merges.py",
        "scripts/ci/check_required_context_execution.py",
        "scripts/ci/config/main-required-contexts.json",
    }
    collected = _collect_manifest_script_paths("a" * 40)
    assert expected_contract_paths.issubset(collected)

    repo = tmp_path / "contract-repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@local"], check=True, capture_output=True)

    present_subset = {
        "14-ai-development/work-items/AID-2026-001/manifest.yaml",
        "scripts/ci/check_base_branch_health.py",
    }
    absent_path = "scripts/ci/audit_runner_admission.py"
    for rel in sorted(present_subset):
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("ok\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "seed fixed subset"], check=True, capture_output=True)
    head_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True,
    ).stdout.strip()
    subprocess.run(
        ["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", head_sha],
        check=True, capture_output=True,
    )

    assert _missing_manifest_paths(repo, present_subset) == []
    assert _missing_manifest_paths(repo, present_subset | {absent_path}) == [absent_path]


@pytest.mark.external_repo
def test_all_manifest_scripts_exist_in_origin_main() -> None:
    repo = runner.DEFAULT_REPO_DIR
    try:
        has_git = (repo / ".git").exists()
    except OSError:
        has_git = False
    if not has_git:
        pytest.skip(f"Target repo {repo} not accessible in this environment")
    rev = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", "origin/main"],
        capture_output=True, text=True, check=False,
    )
    if rev.returncode != 0:
        pytest.skip("origin/main ref not available in target repo")

    paths_to_check = _collect_manifest_script_paths(rev.stdout.strip())
    missing = _missing_manifest_paths(repo, paths_to_check)
    assert missing == [], f"Paths missing from origin/main: {missing}"


def test_git_helpers_convert_timeout_to_structured_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    timeout_exc = subprocess.TimeoutExpired(cmd=["git"], timeout=60)

    with mock.patch.object(runner.subprocess, "run", side_effect=timeout_exc):
        with pytest.raises(RuntimeError, match="git fetch origin main timed out after 60s"):
            runner.resolve_origin_main_sha(tmp_path, do_fetch=True)

    with mock.patch.object(runner.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["git"], timeout=15)):
        with pytest.raises(RuntimeError, match="git rev-parse origin/main timed out after 15s"):
            runner.resolve_origin_main_sha(tmp_path, do_fetch=False)

    with mock.patch.object(runner.subprocess, "run", side_effect=timeout_exc):
        with pytest.raises(RuntimeError, match="git worktree add --detach timed out after 60s"):
            with runner.isolated_worktree(tmp_path, SAMPLE_SHA):
                pass

    # Cleanup timeout in isolated_worktree must not raise and must fall back to prune.
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        if "add" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if "remove" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=60)
        if "prune" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch.object(runner.subprocess, "run", side_effect=fake_run):
        with runner.isolated_worktree(tmp_path, SAMPLE_SHA) as wt:
            assert wt.parent.exists()
    assert any("prune" in c for c in calls)

    with mock.patch.object(runner.subprocess, "run", side_effect=timeout_exc):
        ok, msg = runner.prepare_claim_authority_refs(tmp_path)
    assert ok is False
    assert "timed out after 60s" in msg

    # End-to-end: resolve timeout inside run_cli emits structured JSON error + alert.
    cache_dir = tmp_path / "cache"
    with mock.patch.object(runner.subprocess, "run", side_effect=timeout_exc):
        rc = runner.run_cli(
            ["main-audits", "--state-dir", str(cache_dir), "--repo-dir", str(tmp_path), "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
        )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "error"
    assert out["reason"] == "git_sha_resolve_failed"
    assert "timed out" in out["error"]
    assert (cache_dir / "alerts.jsonl").exists()


def test_write_run_report_prevents_same_second_collisions(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    p1 = runner.write_run_report(runs_dir, "main-audits", {"i": 1}, short_sha="abcdef123456", now_epoch=BASE_EPOCH + 0.000111)
    p2 = runner.write_run_report(runs_dir, "main-audits", {"i": 2}, short_sha="abcdef123456", now_epoch=BASE_EPOCH + 0.000222)
    assert p1 != p2
    assert p1.is_file() and p2.is_file()
    assert f"-p{os.getpid()}.json" in p1.name

    with mock.patch.object(runner.os, "getpid", return_value=424242):
        p3 = runner.write_run_report(runs_dir, "main-audits", {"i": 3}, short_sha="abcdef123456", now_epoch=BASE_EPOCH + 0.000111)
    assert p3 != p1 and p3.name.endswith("-p424242.json")


def _iso_hours_ago(hours: float) -> str:
    return runner.utc_now(BASE_EPOCH - hours * 3600.0).isoformat().replace("+00:00", "Z")


def test_cache_prune_never_deletes_protected_refs_even_when_old_and_over_target() -> None:
    gib = runner.BYTES_PER_GB
    caches = [
        {"id": 1, "ref": "refs/heads/main", "key": "k-main", "size_in_bytes": 5 * gib, "last_accessed_at": _iso_hours_ago(200)},
        {"id": 2, "ref": "refs/heads/release/2026-12-12", "key": "k-rel1", "size_in_bytes": 3 * gib, "last_accessed_at": _iso_hours_ago(150)},
        {"id": 3, "ref": "refs/heads/release/2026-12-13", "key": "k-rel2", "size_in_bytes": 2 * gib, "last_accessed_at": _iso_hours_ago(100)},
        {"id": 4, "ref": "", "key": "k-empty", "size_in_bytes": 1 * gib, "last_accessed_at": _iso_hours_ago(100)},
        {"id": 5, "ref": None, "key": "k-none", "size_in_bytes": 1 * gib, "last_accessed_at": _iso_hours_ago(100)},
    ]
    plan = runner.plan_cache_prune(caches, now_epoch=BASE_EPOCH, min_age_hours=24.0, target_gb=7.5)
    assert plan["protected_caches"] == 5
    assert plan["unprotected_caches"] == 0
    assert plan["candidate_count"] == 0
    assert plan["candidates"] == []
    assert plan["target_reached"] is False  # protected baseline alone exceeds 7.5 GiB, must still never touch


def test_cache_prune_age_and_lru_trim_to_target_gb() -> None:
    gib = runner.BYTES_PER_GB
    caches = [
        # Protected baseline: 4 GiB total (must never be touched)
        {"id": 10, "ref": "refs/heads/main", "key": "main-rust", "size_in_bytes": 3 * gib, "last_accessed_at": _iso_hours_ago(96)},
        {"id": 11, "ref": "refs/heads/release/2026-12-13", "key": "rel-rust", "size_in_bytes": 1 * gib, "last_accessed_at": _iso_hours_ago(72)},
        # Unprotected & expired (>= 24h): 2 GiB
        {"id": 20, "ref": "refs/pull/4001/merge", "key": "pr-old", "size_in_bytes": 2 * gib, "last_accessed_at": _iso_hours_ago(30)},
        # Unprotected & fresh (< 24h): 4 GiB total (oldest first: 21=10h, 22=5h, 23=1h)
        {"id": 21, "ref": "refs/pull/4002/merge", "key": "pr-lru-1", "size_in_bytes": 2 * gib, "last_accessed_at": _iso_hours_ago(10)},
        {"id": 22, "ref": "refs/heads/feat/temp", "key": "feat-lru-2", "size_in_bytes": 1 * gib, "last_accessed_at": _iso_hours_ago(5)},
        {"id": 23, "ref": "refs/pull/4003/merge", "key": "pr-newest", "size_in_bytes": 1 * gib, "last_accessed_at": _iso_hours_ago(1)},
    ]
    # Total = 10 GiB. After deleting expired id=20 (2 GiB), remaining = 8 GiB > 7.5 GiB.
    # LRU trim must delete id=21 (2 GiB, oldest fresh) -> remaining = 6 GiB <= 7.5 GiB, keeping id=22 and id=23.
    plan = runner.plan_cache_prune(caches, now_epoch=BASE_EPOCH, min_age_hours=24.0, target_gb=7.5)
    assert plan["total_gb"] == 10.0
    assert plan["protected_caches"] == 2 and plan["protected_gb"] == 4.0
    assert plan["expired_age_count"] == 1
    assert plan["lru_target_trim_count"] == 1
    assert [c["id"] for c in plan["candidates"]] == [20, 21]
    assert [c["reason"] for c in plan["candidates"]] == ["expired_age", "lru_target_trim"]
    assert plan["reclaim_gb"] == 4.0
    assert plan["projected_remaining_gb"] == 6.0
    assert plan["target_reached"] is True


def test_cache_prune_cli_dry_run_and_apply_and_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    gib = runner.BYTES_PER_GB
    sample_caches = [
        {"id": 1, "ref": "refs/heads/main", "key": "main-k", "size_in_bytes": 4 * gib, "last_accessed_at": _iso_hours_ago(100)},
        {"id": 2, "ref": "refs/pull/99/merge", "key": "pr-99", "size_in_bytes": 2 * gib, "last_accessed_at": _iso_hours_ago(48)},
        {"id": 3, "ref": "refs/pull/100/merge", "key": "pr-100", "size_in_bytes": 3 * gib, "last_accessed_at": _iso_hours_ago(6)},
    ]
    cache_dir = tmp_path / "state"
    deleted: list[int] = []

    # Dry-run: zero delete calls, no runs/ or alerts.jsonl written.
    rc_dry = runner.run_cli(
        ["cache-prune", "--state-dir", str(cache_dir), "--repo", "oahcom/Test", "--dry-run", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        cache_lister=lambda repo, timeout: sample_caches,
        cache_deleter=lambda repo, cid, timeout: deleted.append(cid) or (True, 0, ""),
    )
    assert rc_dry == 0 and deleted == []
    out_dry = json.loads(capsys.readouterr().out)
    assert out_dry["status"] == "dry_run" and out_dry["deleted_count"] == 0
    assert [c["id"] for c in out_dry["plan"]["candidates"]] == [2]
    assert not (cache_dir / "runs").exists()
    assert not (cache_dir / "alerts.jsonl").exists()

    # Real apply with partial failure: deletes only candidate id=2, alerts on failure, writes report.
    rc_fail = runner.run_cli(
        ["cache-prune", "--state-dir", str(cache_dir), "--repo", "oahcom/Test", "--target-gb", "5.0", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        cache_lister=lambda repo, timeout: sample_caches,
        cache_deleter=lambda repo, cid, timeout: (
            deleted.append(cid) or ((True, 0, "") if cid == 2 else (False, 1, "HTTP 500"))
        ),
    )
    assert rc_fail == 1 and deleted == [2, 3]
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["status"] == "failed" and out_fail["deleted_count"] == 1 and out_fail["failed_count"] == 1
    assert Path(out_fail["report_path"]).is_file()
    assert (cache_dir / "alerts.jsonl").exists()

    # Memory guard protects cache-prune too.
    rc_low = runner.run_cli(
        ["cache-prune", "--state-dir", str(cache_dir), "--dry-run", "--json"],
        meminfo_path=_write_meminfo(tmp_path, kb=400 * 1024),
        now_epoch=BASE_EPOCH,
        cache_lister=lambda repo, timeout: (_ for _ in ()).throw(AssertionError("must not list under low mem")),
    )
    assert rc_low == 0
    assert json.loads(capsys.readouterr().out)["reason"] == "low_memory"


def test_list_actions_caches_pagination_dedup_and_timeout() -> None:
    page1 = {"total_count": 101, "actions_caches": [{"id": i, "ref": f"refs/pull/{i}/merge"} for i in range(1, 101)]}
    page2 = {"total_count": 101, "actions_caches": [{"id": 100, "ref": "refs/pull/100/merge"}, {"id": 101, "ref": "refs/pull/101/merge"}]}
    responses = [
        subprocess.CompletedProcess(["gh"], 0, json.dumps(page1), ""),
        subprocess.CompletedProcess(["gh"], 0, json.dumps(page2), ""),
    ]
    with mock.patch.object(runner.subprocess, "run", side_effect=responses) as m_run:
        items = runner.list_actions_caches("oahcom/Test", timeout_seconds=30)
    assert len(items) == 101
    assert m_run.call_count == 2

    with mock.patch.object(runner.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=30)):
        with pytest.raises(RuntimeError, match="timed out after 30s"):
            runner.list_actions_caches("oahcom/Test", timeout_seconds=30)


@pytest.mark.parametrize("flag,bad_val", [("--min-age-hours", "-1"), ("--min-age-hours", "nan"), ("--target-gb", "-0.5"), ("--target-gb", "inf")])
def test_cache_prune_float_flags_reject_invalid(flag: str, bad_val: str) -> None:
    with pytest.raises(SystemExit) as exc:
        runner.build_parser().parse_args(["cache-prune", flag, bad_val])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--only", "required-context-audit"],
        ["--repo-dir", "/tmp"],
        ["--no-fetch"],
        ["--max-workers", "2"],
    ],
)
def test_cache_prune_rejects_audit_only_flags(extra_args: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        runner.build_parser().parse_args(["cache-prune", *extra_args])
    assert exc.value.code == 2


def test_list_actions_caches_retries_transient_and_fails_closed_on_max_pages() -> None:
    page_ok = {"actions_caches": [{"id": 7, "ref": "refs/pull/7/merge"}]}
    sleeps: list[float] = []
    transient_responses = [
        subprocess.CompletedProcess(["gh"], 1, "", "HTTP 429: secondary rate limit"),
        subprocess.CompletedProcess(["gh"], 1, "", "HTTP 502 Bad Gateway"),
        subprocess.CompletedProcess(["gh"], 0, json.dumps(page_ok), ""),
    ]
    with mock.patch.object(runner.subprocess, "run", side_effect=transient_responses) as m_run:
        items = runner.list_actions_caches("oahcom/Test", timeout_seconds=30, sleep_fn=sleeps.append)
    assert len(items) == 1 and items[0]["id"] == 7
    assert m_run.call_count == 3
    assert sleeps == [1.0, 2.0]

    # Reaching CACHE_API_MAX_PAGES with a full last page must raise RuntimeError (fail-closed).
    full_page = {"actions_caches": [{"id": i, "ref": f"refs/pull/{i}/merge"} for i in range(1, 3)]}
    with mock.patch("local_ci_cache_prune.CACHE_API_PER_PAGE", 2),          mock.patch("local_ci_cache_prune.CACHE_API_MAX_PAGES", 2),          mock.patch.object(
             runner.subprocess, "run",
             return_value=subprocess.CompletedProcess(["gh"], 0, json.dumps(full_page), ""),
         ):
        with pytest.raises(RuntimeError, match="refusing to silently truncate"):
            runner.list_actions_caches("oahcom/Test", timeout_seconds=30, sleep_fn=lambda _: None)


def test_delete_actions_cache_retries_404_timeout_and_non_transient_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sleeps: list[float] = []
    # Transient 503 then success
    with mock.patch.object(
        runner.subprocess, "run",
        side_effect=[
            subprocess.CompletedProcess(["gh"], 1, "", "HTTP 503 Service Unavailable"),
            subprocess.CompletedProcess(["gh"], 0, "", ""),
        ],
    ) as m_run:
        ok, rc, detail = runner.delete_actions_cache("oahcom/Test", 101, sleep_fn=sleeps.append)
    assert (ok, rc, detail) == (True, 0, "")
    assert m_run.call_count == 2 and sleeps == [1.0]

    # Timeout retried up to max_attempts then fails with rc=124
    sleeps.clear()
    with mock.patch.object(
        runner.subprocess, "run",
        side_effect=subprocess.TimeoutExpired(cmd=["gh"], timeout=15),
    ) as m_run:
        ok, rc, detail = runner.delete_actions_cache(
            "oahcom/Test", 102, timeout_seconds=15, max_attempts=3, sleep_fn=sleeps.append
        )
    assert ok is False and rc == 124 and "timed out after 15s" in detail
    assert m_run.call_count == 3 and sleeps == [1.0, 2.0]

    # HTTP 404 is classified as already_absent (ok=True, rc=0) without retrying
    with mock.patch.object(
        runner.subprocess, "run",
        return_value=subprocess.CompletedProcess(["gh"], 1, "", "gh: Not Found (HTTP 404)"),
    ) as m_run:
        ok, rc, detail = runner.delete_actions_cache("oahcom/Test", 103, sleep_fn=lambda _: None)
    assert (ok, rc, detail) == (True, 0, "already_absent")
    assert m_run.call_count == 1

    # Non-transient 403 fails immediately without retrying
    with mock.patch.object(
        runner.subprocess, "run",
        return_value=subprocess.CompletedProcess(["gh"], 1, "", "gh: Forbidden (HTTP 403)"),
    ) as m_run:
        ok, rc, detail = runner.delete_actions_cache("oahcom/Test", 104, sleep_fn=lambda _: None)
    assert ok is False and rc == 1 and "403" in detail
    assert m_run.call_count == 1

    # OSError fails immediately with rc=127
    with mock.patch.object(runner.subprocess, "run", side_effect=OSError("gh not found")):
        ok, rc, detail = runner.delete_actions_cache("oahcom/Test", 105, sleep_fn=lambda _: None)
    assert ok is False and rc == 127 and "gh not found" in detail

    # End-to-end cache-prune treats already_absent as non-failing
    gib = runner.BYTES_PER_GB
    caches = [{"id": 200, "ref": "refs/pull/200/merge", "key": "gone", "size_in_bytes": gib, "last_accessed_at": _iso_hours_ago(48)}]
    rc_cli = runner.run_cli(
        ["cache-prune", "--state-dir", str(tmp_path / "state"), "--repo", "oahcom/Test", "--json"],
        meminfo_path=_write_meminfo(tmp_path),
        now_epoch=BASE_EPOCH,
        cache_lister=lambda repo, timeout: caches,
        cache_deleter=lambda repo, cid, timeout: (True, 0, "already_absent"),
    )
    assert rc_cli == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "passed"
    assert out["deleted_count"] == 0
    assert out["already_absent_count"] == 1 and out["already_absent_ids"] == [200]
    assert out["failed_count"] == 0


def test_write_run_report_rotates_and_caps_report_count(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    created: list[Path] = []
    for i in range(7):
        p = runner.write_run_report(
            runs_dir, "schedule-audits", {"seq": i}, now_epoch=BASE_EPOCH + i, max_reports=4
        )
        created.append(p)
    remaining = sorted(runs_dir.glob("*.json"), key=lambda p: p.name)
    assert len(remaining) == 4
    assert [p.name for p in remaining] == [p.name for p in created[-4:]]


def test_record_alert_prunes_entries_older_than_retention_window(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.jsonl"
    stale_epoch = BASE_EPOCH - (8 * 24 * 3600)
    recent_epoch = BASE_EPOCH - (2 * 24 * 3600)
    alerts_path.write_text(
        "\n".join([
            json.dumps({"ts": "old", "epoch": stale_epoch, "suite": "s", "check_name": "old-chk", "dedup_key": "k", "exit_code": 1, "summary": "old"}),
            "not-valid-json",
            json.dumps({"ts": "mid", "epoch": recent_epoch, "suite": "s", "check_name": "recent-chk", "dedup_key": "k", "exit_code": 1, "summary": "mid"}),
        ]) + "\n",
        encoding="utf-8",
    )
    emitted = runner.record_alert(
        alerts_path, suite="schedule-audits", check_name="new-chk",
        dedup_key="2026-12-13", exit_code=1, summary="fresh failure", now_epoch=BASE_EPOCH,
    )
    assert emitted is True
    lines = [json.loads(line) for line in alerts_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [entry["check_name"] for entry in lines] == ["recent-chk", "new-chk"]


def test_emit_output_text_rendering_for_audits_and_cache_prune(capsys: pytest.CaptureFixture[str]) -> None:
    audit_report = {
        "suite": "main-audits",
        "status": "failed",
        "target_sha": SAMPLE_SHA,
        "mem_available_mib": 1536.2,
        "report_path": "/tmp/run.json",
        "results": [
            {"name": "chk-pass", "cmd": ["py", "a.py"], "ok": True, "exit_code": 0, "duration_sec": 0.5, "dry_run": False},
            {"name": "chk-fail-new", "cmd": ["py", "b.py"], "ok": False, "exit_code": 1, "duration_sec": 1.2, "dry_run": False, "alert_emitted": True, "alert_deduped": False},
            {"name": "chk-fail-dup", "cmd": ["py", "c.py"], "ok": False, "exit_code": 2, "duration_sec": 0.3, "dry_run": False, "alert_emitted": False, "alert_deduped": True},
            {"name": "chk-dry", "cmd": ["py", "x" * 200], "ok": True, "exit_code": 0, "duration_sec": 0.0, "dry_run": True},
        ],
    }
    runner.emit_output(audit_report, as_json=False)
    text = capsys.readouterr().out
    assert "[local-ci] suite=main-audits status=failed" in text
    assert f"sha={SAMPLE_SHA[:12]}" in text
    assert "mem_avail=1536.2MiB" in text
    assert "[PASS] chk-pass (rc=0, 0.50s)" in text
    assert "[FAIL] chk-fail-new (rc=1, 1.20s) [alert:sent]" in text
    assert "[FAIL] chk-fail-dup (rc=2, 0.30s) [alert:dedup-24h]" in text
    assert "[DRY] chk-dry (rc=0, 0.00s) :: " in text and "..." in text
    assert "[local-ci] report=/tmp/run.json" in text

    candidates = [
        {"id": i, "ref": f"refs/pull/{i}/merge", "size_mib": 10.0, "age_hours": 30.0 if i % 2 else None, "reason": "expired_age", "key": f"k-{i}"}
        for i in range(1, 28)
    ]
    prune_report = {
        "suite": "cache-prune",
        "status": "passed",
        "dry_run": False,
        "repo": "oahcom/Test",
        "mem_available_mib": 1400.0,
        "deleted_count": 26,
        "deleted_gb": 0.25,
        "already_absent_count": 1,
        "failed_count": 0,
        "plan": {
            "total_caches": 30, "total_gb": 5.0,
            "protected_caches": 3, "protected_gb": 2.0,
            "unprotected_caches": 27, "unprotected_gb": 3.0,
            "candidate_count": 27, "expired_age_count": 27, "lru_target_trim_count": 0,
            "reclaim_gb": 3.0, "projected_remaining_gb": 2.0,
            "target_gb": 7.5, "target_reached": True,
            "candidates": candidates,
        },
        "results": [],
    }
    runner.emit_output(prune_report, as_json=False)
    prune_text = capsys.readouterr().out
    assert "[cache] repo=oahcom/Test total=30" in prune_text
    assert "[apply] deleted=26 (0.250 GiB) already_absent=1 failed=0" in prune_text
    assert "age=n/a" in prune_text
    assert "... and 2 more candidate(s)" in prune_text


def test_build_subprocess_env_falls_back_to_cached_gh_auth_token() -> None:
    checks._resolve_gh_auth_token.cache_clear()
    try:
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=True), mock.patch.object(
            checks.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["gh", "auth", "token"], 0, "gho_mock_token_123\n", ""),
        ) as m_run:
            env1 = runner.build_subprocess_env({})
            env2 = runner.build_subprocess_env({"EXTRA": "1"}, prefer_admin_token=True)
        assert env1["GITHUB_TOKEN"] == "gho_mock_token_123"
        assert env1["GH_TOKEN"] == "gho_mock_token_123"
        assert env2["GITHUB_TOKEN"] == "gho_mock_token_123"
        assert env2["GH_TOKEN"] == "gho_mock_token_123"
        assert env2["EXTRA"] == "1"
        m_run.assert_called_once_with(
            ["gh", "auth", "token"],
            capture_output=True,
            text=True,
            timeout=checks.GH_AUTH_TOKEN_TIMEOUT_SECONDS,
            check=False,
        )
    finally:
        checks._resolve_gh_auth_token.cache_clear()


def test_build_subprocess_env_skips_gh_auth_when_token_present_and_handles_failures() -> None:
    checks._resolve_gh_auth_token.cache_clear()
    try:
        with mock.patch.dict(os.environ, {"GH_TOKEN": "already-set"}, clear=True), mock.patch.object(
            checks.subprocess, "run"
        ) as m_run:
            env = runner.build_subprocess_env({})
        assert env["GITHUB_TOKEN"] == "already-set"
        assert env["GH_TOKEN"] == "already-set"
        m_run.assert_not_called()

        for side_effect in (
            [subprocess.CompletedProcess(["gh", "auth", "token"], 1, "", "not logged in")],
            [OSError("gh not found")],
            [subprocess.TimeoutExpired(cmd=["gh", "auth", "token"], timeout=10)],
        ):
            checks._resolve_gh_auth_token.cache_clear()
            with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}, clear=True), mock.patch.object(
                checks.subprocess, "run", side_effect=side_effect
            ):
                env_fail = runner.build_subprocess_env({})
            assert "GITHUB_TOKEN" not in env_fail
            assert "GH_TOKEN" not in env_fail
    finally:
        checks._resolve_gh_auth_token.cache_clear()


@pytest.mark.parametrize(
    "stdout_msg,stderr_msg",
    [
        ("", "http.client.IncompleteRead: IncompleteRead(123 bytes read)"),
        ("", "http.client.RemoteDisconnected: Remote end closed connection"),
        ("", "ConnectionResetError: [Errno 104] Connection reset by peer"),
        ("urllib.error.URLError: <urlopen error timed out>", ""),
    ],
)
def test_run_single_check_retries_once_on_transient_network_error(
    tmp_path: Path, stdout_msg: str, stderr_msg: str
) -> None:
    spec = runner.CheckSpec(name="issue-closure-audit", cmd=("python3", "audit.py"))
    sleeps: list[float] = []
    first_proc = mock.MagicMock(returncode=1)
    first_proc.communicate.return_value = (stdout_msg, stderr_msg)
    second_proc = mock.MagicMock(returncode=0)
    second_proc.communicate.return_value = ("audit ok\n", "")

    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=True), mock.patch.object(
        checks.subprocess, "Popen", side_effect=[first_proc, second_proc]
    ) as m_popen:
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=30, dry_run=False, sleep_fn=sleeps.append)

    assert res.ok is True and res.exit_code == 0
    assert "audit ok" in res.stdout_tail
    assert m_popen.call_count == 2
    assert sleeps == [2.0]


def test_run_single_check_retry_bounds_and_non_transient_no_retry(tmp_path: Path) -> None:
    spec = runner.CheckSpec(name="required-context-audit", cmd=("python3", "audit.py"))

    # Persistent transient error retries only once (2 total attempts).
    sleeps: list[float] = []
    fail_p1 = mock.MagicMock(returncode=1)
    fail_p1.communicate.return_value = ("", "IncompleteRead: first")
    fail_p2 = mock.MagicMock(returncode=1)
    fail_p2.communicate.return_value = ("", "IncompleteRead: second")
    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=True), mock.patch.object(
        checks.subprocess, "Popen", side_effect=[fail_p1, fail_p2]
    ) as m_popen:
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=30, dry_run=False, sleep_fn=sleeps.append)
    assert res.ok is False and res.exit_code == 1
    assert "second" in res.stderr_tail
    assert m_popen.call_count == 2
    assert sleeps == [2.0]

    # Non-transient error does not retry.
    sleeps.clear()
    non_transient = mock.MagicMock(returncode=1)
    non_transient.communicate.return_value = ("", "HTTP 403 Forbidden")
    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "tok"}, clear=True), mock.patch.object(
        checks.subprocess, "Popen", return_value=non_transient
    ) as m_popen:
        res_nt = checks.run_single_check(spec, tmp_path, timeout_seconds=30, dry_run=False, sleep_fn=sleeps.append)
    assert res_nt.ok is False and res_nt.exit_code == 1
    assert m_popen.call_count == 1
    assert sleeps == []
