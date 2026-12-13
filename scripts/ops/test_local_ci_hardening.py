#!/usr/bin/env python3
"""Hardening unit tests for local_ci_runner.py and local_ci_checks.py (pure local/mock, no network)."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Iterator
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_ci_checks as checks  # noqa: E402
import local_ci_runner as runner  # noqa: E402

SAMPLE_SHA = "a" * 40
BASE_EPOCH = 1797120000.0  # 2026-12-13T00:00:00Z


def _write_meminfo(tmp_path: Path, kb: int = 2_000_000) -> Path:
    p = tmp_path / "meminfo"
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


@pytest.mark.parametrize(
    "err_text",
    [
        "HTTP 502 Bad Gateway",
        "HTTP 503 Service Unavailable",
        "HTTP 504 Gateway Timeout",
        "HTTP 429 Too Many Requests",
        "Connection refused to 127.0.0.1:7897",
        "fatal: early EOF",
        "net/http: TLS handshake timeout",
        "Received HTTP code 502 from proxy after CONNECT",
        "Proxy CONNECT aborted",
    ],
)
def test_transient_network_error_markers_cover_proxy_and_http_failures(err_text: str) -> None:
    assert checks._is_transient_network_error("", err_text) is True


def test_resolve_origin_main_sha_retries_transient_fetch_and_fails_closed_after_exhaustion(tmp_path: Path) -> None:
    sleeps: list[float] = []
    # 2 transient proxy errors then success on 3rd attempt
    responses = [
        subprocess.CompletedProcess(["git"], 128, "", "fatal: unable to access: Received HTTP code 502 from proxy"),
        subprocess.CompletedProcess(["git"], 128, "", "fatal: early EOF"),
        subprocess.CompletedProcess(["git"], 0, "", ""),
        subprocess.CompletedProcess(["git"], 0, SAMPLE_SHA + "\n", ""),
    ]
    with mock.patch.object(checks.subprocess, "run", side_effect=responses) as m_run:
        sha = checks.resolve_origin_main_sha(tmp_path, do_fetch=True, sleep_fn=sleeps.append)
    assert sha == SAMPLE_SHA
    assert m_run.call_count == 4
    assert sleeps == [1.0, 2.0]

    # Persistent transient failure exhausts retries (3 attempts total) and raises RuntimeError
    sleeps.clear()
    always_503 = subprocess.CompletedProcess(["git"], 128, "", "HTTP 503 Service Unavailable")
    with mock.patch.object(checks.subprocess, "run", return_value=always_503) as m_run:
        with pytest.raises(RuntimeError, match="git fetch origin main failed"):
            checks.resolve_origin_main_sha(tmp_path, do_fetch=True, sleep_fn=sleeps.append)
    assert m_run.call_count == 3
    assert sleeps == [1.0, 2.0]

    # Non-transient error does not retry
    sleeps.clear()
    non_transient = subprocess.CompletedProcess(["git"], 128, "", "fatal: repository not found (HTTP 403)")
    with mock.patch.object(checks.subprocess, "run", return_value=non_transient) as m_run:
        with pytest.raises(RuntimeError, match="403"):
            checks.resolve_origin_main_sha(tmp_path, do_fetch=True, sleep_fn=sleeps.append)
    assert m_run.call_count == 1
    assert sleeps == []


def test_prepare_claim_authority_refs_retries_transient_fetch_and_fails_closed(tmp_path: Path) -> None:
    sleeps: list[float] = []
    responses = [
        subprocess.CompletedProcess(["git"], 128, "", "Connection refused (proxy 127.0.0.1:7897)"),
        subprocess.CompletedProcess(["git"], 0, "", ""),  # step 1 succeeds on retry
        subprocess.CompletedProcess(["git"], 128, "", "TLS handshake timeout"),
        subprocess.CompletedProcess(["git"], 0, "", ""),  # step 2 succeeds on retry
        subprocess.CompletedProcess(["git"], 0, "", ""),  # step 3 show-ref
    ]
    with mock.patch.object(checks.subprocess, "run", side_effect=responses) as m_run:
        ok, msg = checks.prepare_claim_authority_refs(tmp_path, sleep_fn=sleeps.append)
    assert (ok, msg) == (True, "")
    assert m_run.call_count == 5
    assert sleeps == [1.0, 1.0]

    # Exhausted transient failure fails closed
    sleeps.clear()
    always_eof = subprocess.CompletedProcess(["git"], 128, "", "fatal: unexpected EOF")
    with mock.patch.object(checks.subprocess, "run", return_value=always_eof) as m_run:
        ok2, msg2 = checks.prepare_claim_authority_refs(tmp_path, sleep_fn=sleeps.append)
    assert ok2 is False
    assert "unexpected EOF" in msg2
    assert m_run.call_count == 3
    assert sleeps == [1.0, 2.0]


def test_cleanup_isolated_worktree_logs_warning_instead_of_silent_ignore(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    wt_dir = tmp_path / "wt"
    wt_dir.mkdir()
    with mock.patch.object(
        checks.subprocess,
        "run",
        side_effect=[
            subprocess.CompletedProcess(["git"], 1, "", "worktree remove failed"),
            subprocess.CompletedProcess(["git"], 1, "", "worktree prune failed"),
        ],
    ), mock.patch.object(checks.shutil, "rmtree", side_effect=PermissionError("busy dir")):
        checks._cleanup_isolated_worktree(tmp_path, wt_dir)

    err = capsys.readouterr().err
    assert "WARNING" in err
    assert "worktree remove failed" in err
    assert "busy dir" in err
    assert "worktree prune failed" in err


def test_protection_fingerprint_degraded_without_admin_token_does_not_alert(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cache_dir = tmp_path / "cache"
    degraded_out = (
        "DEGRADED: /protection returned HTTP 403; falling back to summary\n"
        "PROTECTION FINGERPRINT: DEGRADED (3 summary field(s) matched; "
        "11 full-fingerprint field(s) unverifiable)\n"
    )

    def fake_runner(spec: runner.CheckSpec, work_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
        if spec.name == "protection-fingerprint":
            return runner.CheckResult(
                name=spec.name, cmd=list(spec.cmd), ok=False, exit_code=2,
                duration_sec=0.2, stdout_tail=degraded_out,
            )
        return _ok_runner(spec, work_dir, timeout, dry_run)

    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "basic-tok"}, clear=True):
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
             "--only", "protection-fingerprint,red-required-merges", "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=fake_runner,
            sha_resolver=lambda rd, df: SAMPLE_SHA,
            worktree_ctx=_fake_worktree,
        )

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "degraded_no_admin_token"
    assert out["passed"] == 1
    assert out["degraded"] == 1
    assert out["failed"] == 0
    by_name = {r["name"]: r for r in out["results"]}
    fp = by_name["protection-fingerprint"]
    assert fp["ok"] is False
    assert fp["exit_code"] == 2
    assert fp["degraded"] is True
    assert fp["degraded_reason"] == "degraded_no_admin_token"
    assert fp["alert_emitted"] is False
    assert not (cache_dir / "alerts.jsonl").exists()
    # Visible in persisted JSON report as well
    persisted = json.loads(Path(out["report_path"]).read_text(encoding="utf-8"))
    assert persisted["status"] == "degraded_no_admin_token"
    assert persisted["degraded"] == 1


@pytest.mark.parametrize(
    "env_vars,exit_code,stdout_text",
    [
        # Real drift (rc=1) without admin token MUST strictly fail + alert
        ({"GITHUB_TOKEN": "basic-tok"}, 1, "PROTECTION FINGERPRINT: 1 field(s) changed, DRIFT"),
        # rc=2 DEGRADED when REPO_ADMIN_TOKEN IS provided MUST strictly fail + alert
        (
            {"REPO_ADMIN_TOKEN": "admin-tok"},
            2,
            "PROTECTION FINGERPRINT: DEGRADED (11 full-fingerprint field(s) unverifiable)",
        ),
        # rc=2 DEGRADED when PROTECTION_FINGERPRINT_TOKEN IS provided MUST strictly fail + alert
        (
            {"PROTECTION_FINGERPRINT_TOKEN": "fp-admin-tok"},
            2,
            "PROTECTION FINGERPRINT: DEGRADED (11 full-fingerprint field(s) unverifiable)",
        ),
        # rc=2 without DEGRADED+unverifiable marker (e.g. corrupt baseline) MUST strictly fail + alert
        ({"GITHUB_TOKEN": "basic-tok"}, 2, "IncompleteError: baseline JSON corrupt"),
    ],
)
def test_protection_fingerprint_real_drift_or_admin_token_rc2_strictly_fails_and_alerts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    env_vars: dict[str, str],
    exit_code: int,
    stdout_text: str,
) -> None:
    cache_dir = tmp_path / "cache"

    def fake_runner(spec: runner.CheckSpec, work_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
        return runner.CheckResult(
            name=spec.name, cmd=list(spec.cmd), ok=False, exit_code=exit_code,
            duration_sec=0.1, stdout_tail=stdout_text,
        )

    with mock.patch.dict(os.environ, env_vars, clear=True):
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
             "--only", "protection-fingerprint", "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=fake_runner,
            sha_resolver=lambda rd, df: SAMPLE_SHA,
            worktree_ctx=_fake_worktree,
        )

    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed"
    assert out["degraded"] == 0
    assert out["failed"] == 1
    fp = out["results"][0]
    assert fp["degraded"] is False
    assert fp["alert_emitted"] is True
    alerts = [json.loads(line) for line in (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["check_name"] == "protection-fingerprint"
    assert alerts[0]["exit_code"] == exit_code


def _build_upstream_degraded_summary_output(contexts_direction: str) -> str:
    """Build exact multi-line stdout matching upstream check_protection_fingerprint.py (>600 chars)."""
    unverifiable_fields = (
        "strict", "required_signatures", "enforce_admins",
        "required_linear_history", "allow_force_pushes", "allow_deletions",
        "block_creations", "required_conversation_resolution", "lock_branch",
        "allow_fork_syncing", "required_pull_request_reviews",
    )
    contexts_by_direction = {
        "UNCHANGED": ('["a","b","c"]', '["a","b","c"]'),
        "LOOSENED": ('["a","b","c"]', '["a","b"]'),
        "TIGHTENED": ('["a","b"]', '["a","b","c"]'),
        "CHANGED": ('["a","b"]', '["a","c"]'),
    }
    recorded_ctx, live_ctx = contexts_by_direction[contexts_direction]
    lines = [
        "REST_QUOTA_EXHAUSTED: /protection returned HTTP 403",
        "DEGRADED: /protection returned HTTP 403; attempting GraphQL before the branch summary endpoint.",
        "GRAPHQL_DEGRADED: GraphQL forbidden; using the branch summary endpoint.",
        "FIELD enabled: recorded=true live=true DIRECTION=UNCHANGED",
        f"FIELD contexts: recorded={recorded_ctx} live={live_ctx} DIRECTION={contexts_direction}",
        'FIELD enforcement_level: recorded="everyone" live="everyone" DIRECTION=UNCHANGED',
    ]
    if contexts_direction == "TIGHTENED":
        lines.append("NOTICE: contexts tightened; review and synchronize the fingerprint baseline.")
    for field_name in unverifiable_fields:
        lines.append(
            f"UNVERIFIABLE {field_name} (requires a successful Administration-authorized /protection read)"
        )
    lines.append(
        "INCOMPLETE: full branch-protection fingerprint was not verified; "
        "summary-only results cannot establish full compliance."
    )
    lines.append(
        "PROTECTION FINGERPRINT: DEGRADED 3 summary field(s) compared, "
        "11 full-fingerprint field(s) unverifiable"
    )
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("drift_direction", ["LOOSENED", "TIGHTENED", "CHANGED"])
def test_protection_fingerprint_summary_drift_beyond_400_char_tail_fails_closed_and_alerts(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    drift_direction: str,
) -> None:
    """Contract regression: >600-char upstream output with summary drift must never degrade."""
    cache_dir = tmp_path / "cache"
    full_out = _build_upstream_degraded_summary_output(drift_direction)
    assert len(full_out) > 600
    assert f"DIRECTION={drift_direction}" not in full_out[-checks.SUMMARY_SNIPPET_CHARS:]

    script = tmp_path / "fake_protection_check.py"
    script.write_text(
        f"import sys\nsys.stdout.write({full_out!r})\nraise SystemExit(2)\n",
        encoding="utf-8",
    )

    def exec_real_check(spec: runner.CheckSpec, work_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
        work_dir.mkdir(parents=True, exist_ok=True)
        patched_spec = checks.CheckSpec(spec.name, (sys.executable, str(script)))
        return checks.run_single_check(patched_spec, work_dir, timeout, dry_run, max_transient_retries=0)

    # Direct check via _execute_check_once / run_single_check + is_degraded_no_admin_token
    direct_res = exec_real_check(
        checks.CheckSpec("protection-fingerprint", (sys.executable, str(script))),
        tmp_path / "direct", 30, False,
    )
    assert direct_res.exit_code == 2
    assert f"DIRECTION={drift_direction}" not in direct_res.stdout_tail
    assert f"DIRECTION={drift_direction}" in direct_res.stdout_full
    assert checks.is_degraded_no_admin_token(direct_res, env={"GITHUB_TOKEN": "basic-tok"}) is False

    # End-to-end via run_cli: must strictly fail (rc=1) and call record_alert()
    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "basic-tok"}, clear=True), \
         mock.patch.object(runner, "record_alert", wraps=runner.record_alert) as m_alert:
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
             "--only", "protection-fingerprint", "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=exec_real_check,
            sha_resolver=lambda rd, df: SAMPLE_SHA,
            worktree_ctx=_fake_worktree,
        )

    assert rc == 1
    m_alert.assert_called_once()
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "failed"
    assert out["degraded"] == 0
    assert out["failed"] == 1
    fp = out["results"][0]
    assert fp["degraded"] is False
    assert fp["alert_emitted"] is True
    assert "stdout_full" not in fp
    assert "stderr_full" not in fp
    alerts = [json.loads(line) for line in (cache_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["check_name"] == "protection-fingerprint"
    assert alerts[0]["exit_code"] == 2


def test_protection_fingerprint_zero_drift_full_contract_output_degrades_without_admin_token(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Contract regression: >600-char upstream output with all DIRECTION=UNCHANGED degrades cleanly."""
    cache_dir = tmp_path / "cache"
    full_out = _build_upstream_degraded_summary_output("UNCHANGED")
    assert len(full_out) > 600

    script = tmp_path / "fake_protection_unchanged.py"
    script.write_text(
        f"import sys\nsys.stdout.write({full_out!r})\nraise SystemExit(2)\n",
        encoding="utf-8",
    )

    def exec_real_check(spec: runner.CheckSpec, work_dir: Path, timeout: int, dry_run: bool) -> runner.CheckResult:
        work_dir.mkdir(parents=True, exist_ok=True)
        patched_spec = checks.CheckSpec(spec.name, (sys.executable, str(script)))
        return checks.run_single_check(patched_spec, work_dir, timeout, dry_run, max_transient_retries=0)

    with mock.patch.dict(os.environ, {"GITHUB_TOKEN": "basic-tok"}, clear=True):
        rc = runner.run_cli(
            ["schedule-audits", "--cache-dir", str(cache_dir), "--repo-dir", str(tmp_path),
             "--only", "protection-fingerprint", "--json"],
            meminfo_path=_write_meminfo(tmp_path),
            now_epoch=BASE_EPOCH,
            runner_fn=exec_real_check,
            sha_resolver=lambda rd, df: SAMPLE_SHA,
            worktree_ctx=_fake_worktree,
        )

    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "degraded_no_admin_token"
    assert out["degraded"] == 1
    assert out["failed"] == 0
    assert out["results"][0]["degraded"] is True
    assert out["results"][0]["degraded_reason"] == "degraded_no_admin_token"
    assert not (cache_dir / "alerts.jsonl").exists()


def test_non_protection_fingerprint_check_does_not_retain_full_output_in_check_result(tmp_path: Path) -> None:
    """Memory hygiene: only protection-fingerprint retains stdout_full/stderr_full on CheckResult."""
    big_out = "O" * 800 + "TAIL_OUT"
    big_err = "E" * 800 + "TAIL_ERR"
    script = tmp_path / "noisy_check.py"
    script.write_text(
        f"import sys\nsys.stdout.write({big_out!r})\nsys.stderr.write({big_err!r})\nraise SystemExit(1)\n",
        encoding="utf-8",
    )
    spec = checks.CheckSpec("red-required-merges", (sys.executable, str(script)))
    res = checks.run_single_check(spec, tmp_path, 30, False, max_transient_retries=0)
    assert res.ok is False
    assert res.exit_code == 1
    assert res.stdout_tail.endswith("TAIL_OUT")
    assert len(res.stdout_tail) == checks.SUMMARY_SNIPPET_CHARS
    assert res.stderr_tail.endswith("TAIL_ERR")
    assert len(res.stderr_tail) == checks.SUMMARY_SNIPPET_CHARS
    assert res.stdout_full == ""
    assert res.stderr_full == ""
    report_dict = res.to_report_dict()
    assert "stdout_full" not in report_dict
    assert "stderr_full" not in report_dict
    assert report_dict["name"] == "red-required-merges"
