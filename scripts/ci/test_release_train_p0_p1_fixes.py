"""Real-subprocess SIGTERM cleanup E2E tests and Track B P0/P1 regression tests."""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import List

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = _REPO_ROOT / "scripts" / "ci"
for _p in (str(_CI_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import scripts.ci.chatgpt_eval_dispatch as ced
import scripts.ci.release_train_disjoint_planner as planner
import scripts.ci.release_train_preflight as preflight
import scripts.ci.release_train_promotion_entry as promo_entry
import scripts.ci.release_train_signal_guard as sig_guard
import scripts.ci.release_train_worktree_pool as wt_pool
import scripts.ops.verify_release_train_deploy as deploy_verifier


def _wait_for_file(path: Path, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for marker file {path}")


def test_real_subprocess_sigterm_allows_gh_unlock_and_exits_without_traceback(tmp_path: Path) -> None:
    """P0-2 real E2E: SIGTERM during active run unwinds ExitStack, executes real stub gh unlock, no Traceback."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh_log = tmp_path / "gh_calls.jsonl"
    ready_marker = tmp_path / "ready.marker"
    lock_file = tmp_path / "release-train.lock"

    gh_stub = bin_dir / "gh"
    gh_stub.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys, time
log_path = {str(gh_log)!r}
ready_path = {str(ready_marker)!r}
args = sys.argv[1:]
stdin_data = ""
if "--input" in args:
    stdin_data = sys.stdin.read()
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"args": args, "stdin": stdin_data}}) + "\\n")
if args[:3] == ["api", "-X", "PUT"] and "/protection" in " ".join(args):
    print(json.dumps({{"ok": True}}))
    sys.exit(0)
if args[:2] == ["api", "rate_limit"]:
    print(json.dumps({{"resources": {{"core": {{"remaining": 4999, "limit": 5000, "reset": 9999999999}}, "graphql": {{"remaining": 4999, "limit": 5000, "reset": 9999999999}}}}}}))
    sys.exit(0)
if args[:2] == ["api", "blocking-step"]:
    with open(ready_path, "w", encoding="utf-8") as mf:
        mf.write(str(os.getpid()))
    time.sleep(30.0)
    sys.exit(0)
print("{{}}")
sys.exit(0)
""",
        encoding="utf-8",
    )
    gh_stub.chmod(gh_stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    child_script = tmp_path / "run_child.py"
    child_script.write_text(
        f"""import contextlib, datetime, sys
from pathlib import Path
sys.path.insert(0, {str(_REPO_ROOT)!r})
sys.path.insert(0, {str(_CI_DIR)!r})
import scripts.ci.release_train as rt
from scripts.ci.release_train_github import GitHubCLI
from scripts.ci.release_train_signal_guard import ShutdownSignalGuard
from scripts.ci.release_train_stages import BranchUnlockGuard

def _fake_run_release_train(repo, **kwargs):
    gh = GitHubCLI(repo, dry_run=False)
    lock_path = Path(kwargs["lock_file"])
    today = datetime.datetime.now(rt.CST).date()
    today_branch = f"release/{{today.isoformat()}}"
    with contextlib.ExitStack() as release_guard:
        release_guard.enter_context(ShutdownSignalGuard(cleanup_budget_seconds=10.0))
        ug = BranchUnlockGuard(gh, lock_path, today_branch, today, False, rt)
        ug.active_required = ["ci/test"]
        release_guard.callback(ug.unlock_if_unpromoted)
        # Blocks inside real cancellable gh subprocess until parent sends real SIGTERM
        gh._run(["gh", "api", "blocking-step"], timeout=60)
    return {{"mode": "execute", "status": "completed"}}

rt.run_release_train = _fake_run_release_train
rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture", "--lock-file", {str(lock_file)!r}])
raise SystemExit(rc)
""",
        encoding="utf-8",
    )

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"

    proc = subprocess.Popen(
        [sys.executable, str(child_script)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_marker, timeout=10.0)
        os.kill(proc.pid, signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=10.0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    assert proc.returncode == 143, f"expected CANCELLED_EXIT_CODE=143, got {proc.returncode}, stderr={stderr}"
    assert "Traceback (most recent call last):" not in stderr, f"unexpected traceback in stderr:\n{stderr}"
    assert "CRITICAL: failed to unlock" not in stderr, f"unlock failed during SIGTERM cleanup:\n{stderr}"

    payload = json.loads(stdout)
    assert payload["status"] == "cancelled"
    assert payload["error_type"] == "RunCancelledError"

    calls = [json.loads(line) for line in gh_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    unlock_calls = [
        c for c in calls
        if c["args"][:3] == ["api", "-X", "PUT"] and "/protection" in " ".join(c["args"])
    ]
    assert len(unlock_calls) == 1, f"expected 1 gh unlock call during cleanup, got {calls}"
    unlock_body = json.loads(unlock_calls[0]["stdin"])
    assert unlock_body["lock_branch"] is False


def test_real_subprocess_turbo_sleep_interruptible_exits_under_3s_on_sigterm(tmp_path: Path) -> None:
    """P0-3 real E2E: release_train_turbo sleeping 240s exits cleanly in <3s on real SIGTERM."""
    ready_marker = tmp_path / "turbo_ready.marker"
    child_script = tmp_path / "run_turbo_child.py"
    child_script.write_text(
        f"""import os, signal, sys
sys.path.insert(0, {str(_REPO_ROOT)!r})
sys.path.insert(0, {str(_CI_DIR)!r})
from scripts.ci.release_train_turbo import TurboSupervisor, WorkIdentity

sup = TurboSupervisor(
    repo="oahcom/AiMemoryBrainArchitecture",
    release_train_cmd=[sys.executable, "-c", "print('ok')"],
    lock_file={str(tmp_path / 'turbo.lock')!r},
    idle_poll_seconds=240.0,
    health_check_fn=lambda: type("H", (), {{"healthy": True, "reason": "ok"}})(),
    fetch_work_identity_fn=lambda d: WorkIdentity(d, "a" * 40, f"release/{{d}}", "b" * 40, ()),
    run_cycle_fn=lambda _cmd, _d: (0, '{{"status": "idle", "promoted": false}}', ""),
)

orig_sleep = sup._sleep_interruptible
def _marked_sleep(seconds):
    with open({str(ready_marker)!r}, "w", encoding="utf-8") as mf:
        mf.write(f"{{os.getpid()}}:{{seconds}}")
    orig_sleep(seconds)

sup._sleep_interruptible = _marked_sleep
signal.signal(signal.SIGTERM, lambda s, _f: sup.request_stop(s))
signal.signal(signal.SIGINT, lambda s, _f: sup.request_stop(s))
raise SystemExit(sup.run_forever())
""",
        encoding="utf-8",
    )

    proc = subprocess.Popen(
        [sys.executable, str(child_script)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_file(ready_marker, timeout=10.0)
        time.sleep(0.1)
        t0 = time.monotonic()
        os.kill(proc.pid, signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=5.0)
        elapsed = time.monotonic() - t0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    assert proc.returncode == 0, f"expected clean exit 0, got {proc.returncode}, stderr={stderr}"
    assert elapsed < 3.0, f"turbo took {elapsed:.2f}s to exit on SIGTERM (expected < 3.0s)"
    assert "Traceback (most recent call last):" not in stderr
    assert "event=supervisor_exit" in stdout


def test_cleanup_budget_exhausted_still_fails_closed() -> None:
    """P0-2 budget cap: allow_during_cleanup=True must still fail if cleanup budget is exhausted."""
    guard = sig_guard.ShutdownSignalGuard(cleanup_budget_seconds=1.0, install_handlers=False)
    with guard:
        guard.request_cancel(signal.SIGTERM)
        guard._shutdown_deadline = time.monotonic() - 1.0
        with pytest.raises(sig_guard.RunCancelledError, match="cleanup budget exhausted"):
            sig_guard.run_cancellable_subprocess(
                [sys.executable, "-c", "print('should-not-run')"],
                guard=guard,
                allow_during_cleanup=True,
            )


def test_delete_remote_staging_branch_runs_under_cancelled_signal_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P0-2: _StagingRefManager._delete_remote_staging_branch succeeds under cancelled ShutdownSignalGuard."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    git_log = tmp_path / "git_calls.jsonl"
    remote_sha = "a" * 40
    branch = "release-staging/split-2026-12-14-deadbeef01"
    git_stub = bin_dir / "git"
    git_stub.write_text(
        f"""#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
with open({str(git_log)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if args and args[0] == "ls-remote":
    print("{remote_sha}\\trefs/heads/{branch}")
    sys.exit(0)
if args and args[0] == "push":
    sys.exit(0)
sys.exit(0)
""",
        encoding="utf-8",
    )
    git_stub.chmod(git_stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")

    from scripts.ci.release_train_github import GitHubCLI

    gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
    mgr = promo_entry._StagingRefManager(
        gh,
        repo_dir=str(tmp_path),
        staging_prefix="release-staging/split-2026-12-14",
        required_checks=["ci"],
        timeout_per_pr=60,
        wait_for_checks=lambda *a, **k: (True, []),
        preverified_ci_shas=None,
    )
    guard = sig_guard.ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False)
    with guard:
        guard.request_cancel(signal.SIGTERM)
        assert mgr._delete_remote_staging_branch(branch, {remote_sha}, push_timeout=10) is True

    calls = [json.loads(line) for line in git_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(c and c[0] == "ls-remote" for c in calls), f"expected ls-remote call, got {calls}"
    assert any(c and c[0] == "push" and f":refs/heads/{branch}" in c for c in calls), f"expected push delete call, got {calls}"


def test_wal_tracks_main_temp_workspace_and_startup_gc_reaps_orphan(tmp_path: Path) -> None:
    """P1-1: managed_temp_workspace records aimba-release-train-* in CleanupWAL; startup_gc reaps crash orphan."""
    pending_dir = tmp_path / "pending-cleanup"
    base_tmp = tmp_path / "tmpbase"
    base_tmp.mkdir()

    wal_clean = wt_pool.CleanupWAL(pending_dir, run_id="cleanrun1")
    with preflight.managed_temp_workspace(prefix="aimba-release-train-", base_dir=str(base_tmp), wal=wal_clean) as ws:
        assert Path(ws).is_dir()
        assert wal_clean.path.is_file()
        wal_data = json.loads(wal_clean.path.read_text(encoding="utf-8"))
        assert wal_data["tmp_dir"] == ws
    assert not Path(ws).exists()
    assert not wal_clean.path.exists()

    orphan_dir = base_tmp / "aimba-release-train-crashed01"
    orphan_dir.mkdir()
    (orphan_dir / "marker.txt").write_text("leaked", encoding="utf-8")
    wal_crash = wt_pool.CleanupWAL(pending_dir, run_id="crashrun1")
    wal_crash.pid = 99999999
    wal_crash.starttime_ticks = 12345
    wal_crash.record_tmp_dir(orphan_dir)
    assert wal_crash.path.is_file()

    rep = wt_pool.prune_orphaned_worktrees_and_tmp(pending_dir)
    assert str(orphan_dir) in rep.removed_tmp_dirs
    assert not orphan_dir.exists()
    assert not wal_crash.path.exists()


def test_promotion_entry_fail_closed_config_and_auto_probe_rate_quota(monkeypatch: pytest.MonkeyPatch) -> None:
    """P1-2: invalid split config raises ValueError; auto-mode speculative probe enforces rate/budget & cancel."""
    monkeypatch.setenv("AIMBA_SPECULATIVE_MODE", "definitely_invalid_mode")
    cand = type("C", (), {"number": 1, "head_sha": "a" * 40, "comments": (), "title": "t"})()
    with pytest.raises(ValueError, match="AIMBA_SPECULATIVE_MODE"):
        promo_entry.promote_approved_candidates(
            object(),
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir="/tmp",
            lock_path=Path("/tmp/x.lock"),
            today_branch="release/2026-12-14",
            tag_base="v2026.12.14",
            expected_main_sha="b" * 40,
            accepted_prs=[1],
            candidate_prs=[cand],
            required_checks=["ci"],
            review_verifier=lambda *a, **k: (True, "ok"),
            session_verifier=None,
            batch_size=4,
            timeout_per_pr=60,
            now=None,  # type: ignore[arg-type]
            wait_for_checks=lambda *a, **k: (True, []),
            on_promotion_started=lambda: None,
            write_tx_checkpoint=lambda *a, **k: None,
            clear_tx_checkpoint=lambda *a, **k: None,
            run_phase2_promotion=lambda *a, **k: "v",
            owner_approval_callback=lambda *a, **k: ("", None, ()),
        )

    class _StubGH:
        def _git_remote(self, subargs, **_kw):
            return ""
        def _run(self, args, **_kw):
            return json.dumps({"resources": {"core": {"remaining": 4000, "reset": 9999999999}}})
        def get_check_runs(self, sha):
            return []

    cfg = promo_entry.SplitExecutionConfig(max_ci_probes_per_cycle=1, min_core_rate_remaining=500)
    mgr = promo_entry._StagingRefManager(
        _StubGH(),
        repo_dir="/tmp",
        staging_prefix="release-staging/split-2026-12-14",
        required_checks=["ci"],
        timeout_per_pr=60,
        wait_for_checks=lambda *a, **k: (True, []),
        preverified_ci_shas=None,
        split_config=cfg,
    )
    assert mgr.verify_candidate_ci_isolated("c" * 40, ()) == (True, [])
    assert mgr._probe_count == 1
    with pytest.raises(RuntimeError, match="probe budget exhausted"):
        mgr.verify_candidate_ci_isolated("d" * 40, ())

    guard = sig_guard.ShutdownSignalGuard(install_handlers=False)
    with guard:
        guard.request_cancel(signal.SIGTERM)
        with pytest.raises(sig_guard.RunCancelledError):
            mgr.verify_candidate_ci_isolated("e" * 40, ())


def test_disjoint_planner_multi_segment_double_star_globs() -> None:
    """P1-3: multi-segment `**` glob matching covers **/a/b.json, a/**/b/c.py, and root a/b.json."""
    assert planner._glob_matches_path("a/b.json", "**/a/b.json") is True
    assert planner._glob_matches_path("x/a/b.json", "**/a/b.json") is True
    assert planner._glob_matches_path("x/y/a/b.json", "**/a/b.json") is True
    assert planner._glob_matches_path("xa/b.json", "**/a/b.json") is False
    assert planner._glob_matches_path("a/b.json/extra", "**/a/b.json") is False

    assert planner._glob_matches_path("a/b/c.py", "a/**/b/c.py") is True
    assert planner._glob_matches_path("a/x/b/c.py", "a/**/b/c.py") is True
    assert planner._glob_matches_path("a/x/y/b/c.py", "a/**/b/c.py") is True
    assert planner._glob_matches_path("x/a/b/c.py", "a/**/b/c.py") is False

    assert planner._glob_matches_path("a/b.json", "a/b.json") is True
    assert planner._glob_matches_path("sub/a/b.json", "a/b.json") is False


def test_chatgpt_eval_dispatch_so_mcp_resource_exhausted_backoff_and_channel_guard(tmp_path: Path) -> None:
    """P1-4: so_mcp retries RESOURCE_EXHAUSTED with backoff and rejects non-gemini channel when provider='gemini'."""
    arch = tmp_path / "reply.md"
    arch.write_text("VERDICT: APPROVE", encoding="utf-8")

    class _RetryingClient:
        def __init__(self) -> None:
            self.database_path = tmp_path / "fake.sqlite3"
            self.calls = 0

        def enqueue(self, **kwargs):
            self.calls += 1
            return {"job_id": f"job_{self.calls}"}

        def get_job(self, **_kwargs):
            if self.calls == 1:
                return {
                    "status": "failed",
                    "error": {"code": "RESOURCE_EXHAUSTED", "retryable": True, "retry_after_seconds": 1},
                }
            return {
                "status": "succeeded",
                "result": {
                    "conversation_id": "22222222-2222-4222-8222-222222222222",
                    "resolved_provider": "gemini",
                    "archive_path": str(arch),
                },
            }

    sleeps: List[float] = []
    client = _RetryingClient()
    env = {"AIMBA_EVAL_PROVIDER": "gemini", "AIMBA_GEMINI_TRANSPORT": "so_mcp"}
    cid, resolved, reply = ced._dispatch_gemini_single_turn(
        client, "prompt", send_timeout=60, env=env, sleep_fn=sleeps.append, max_retryable_retries=2,
    )
    assert client.calls == 2
    assert len(sleeps) == 1 and sleeps[0] > 0
    assert cid == "22222222-2222-4222-8222-222222222222"
    assert resolved == "gemini"
    assert reply == "VERDICT: APPROVE"

    class _WrongChannelClient:
        def __init__(self) -> None:
            self.database_path = tmp_path / "fake.sqlite3"

        def enqueue(self, **kwargs):
            return {"job_id": "job_wrong"}

        def get_job(self, **_kwargs):
            return {
                "status": "succeeded",
                "result": {
                    "conversation_id": "33333333-3333-4333-8333-333333333333",
                    "resolved_provider": "chatgpt",
                    "archive_path": str(arch),
                },
            }

    with pytest.raises(RuntimeError, match="rejected non-gemini channel"):
        ced._dispatch_gemini_single_turn(
            _WrongChannelClient(), "prompt", send_timeout=60, env=env, sleep_fn=lambda _s: None,
        )


def test_verify_release_train_deploy_managed_tmp_prefixes_synced(tmp_path: Path) -> None:
    """P1-5: verify_release_train_deploy filters TMPDIR by MANAGED_TMP_DIR_PREFIXES."""
    expected = (
        "aimba-release-train-",
        "aimba-release-recover-",
        "aimba-revert-",
        "aimba-main-sync-",
        "aimba-local-ci-wt-",
        "wt-pool-",
        "wt-",
    )
    assert deploy_verifier.MANAGED_TMP_DIR_PREFIXES == expected
    (tmp_path / "aimba-release-train-abc").mkdir()
    (tmp_path / "wt-lane1").mkdir()
    (tmp_path / ".local").mkdir()
    (tmp_path / "gh-cli-cache").mkdir()
    snap = deploy_verifier.snapshot_managed_dirs(tmp_path)
    names = {Path(p).name for p in snap}
    assert names == {"aimba-release-train-abc", "wt-lane1"}
