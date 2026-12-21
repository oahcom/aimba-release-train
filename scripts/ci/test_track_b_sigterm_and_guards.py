"""Track B + Track A regression tests including real-subprocess SIGTERM tests."""
from __future__ import annotations

import json
import os
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci._test_daily_batch_profile_helpers import write_daily_batch_ff_profiles_dir


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _prepare_daily_batch_ff_site_override(tmp_path: Path, lock_file: Path) -> Path:
    daily_profiles_dir = write_daily_batch_ff_profiles_dir(
        tmp_path / "daily_profiles",
        "oahcom/AiMemoryBrainArchitecture",
        lock_file=str(lock_file),
    )
    site_override = tmp_path / "site_override"
    site_override.mkdir()
    (site_override / "sitecustomize.py").write_text(
        f"""import importlib
import sys
from pathlib import Path

_override = Path({str(daily_profiles_dir)!r})
_ci_dir = {str(REPO_ROOT / "scripts" / "ci")!r}
_repo_root = {str(REPO_ROOT)!r}
if _ci_dir not in sys.path:
    sys.path.insert(0, _ci_dir)
import repo_profile
repo_profile.DEFAULT_REPO_PROFILES_DIR = _override
if _repo_root not in sys.path:
    sys.path.insert(0, _repo_root)
importlib.invalidate_caches()
try:
    import scripts.ci.repo_profile as _pkg_repo_profile
    _pkg_repo_profile.DEFAULT_REPO_PROFILES_DIR = _override
except ImportError:
    pass
""",
        encoding="utf-8",
    )
    return site_override


def _pid_alive(pid: int) -> bool:
    try:
        os.waitpid(pid, os.WNOHANG)
    except (ChildProcessError, OSError):
        pass
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = stat_text.rfind(")")
        if rparen >= 0:
            fields = stat_text[rparen + 2 :].split()
            if fields and fields[0] in ("Z", "X", "x"):
                return False
        return True
    except FileNotFoundError:
        return False
    except OSError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_release_train_sigterm_unlocks_branch_emits_cancelled_json_and_reaps_grandchildren(tmp_path: Path) -> None:
    """Real-subprocess SIGTERM mid-cycle unlocks branch, emits cancelled JSON, and reaps grandchildren."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    gh_log = tmp_path / "gh_calls.jsonl"
    ready_file = tmp_path / "ready.flag"
    grandchild_pid_file = tmp_path / "grandchild.pid"
    lock_file = tmp_path / "rt.lock"
    session_db = tmp_path / "work-items.sqlite3"
    session_db.write_text("", encoding="utf-8")
    site_override = _prepare_daily_batch_ff_site_override(tmp_path, lock_file)

    fake_gh = fake_bin / "gh"
    _write_executable(
        fake_gh,
        f"""#!{sys.executable}
import json, os, subprocess, sys, time
from pathlib import Path

args = sys.argv[1:]
stdin_data = ""
if "--input" in args:
    stdin_data = sys.stdin.read()

with Path({str(gh_log)!r}).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"args": args, "stdin": stdin_data}}) + "\\n")

joined = " ".join(args)
if "rate_limit" in joined:
    print(json.dumps({{
        "resources": {{
            "core": {{"remaining": 5000, "reset": 9999999999}},
            "graphql": {{"remaining": 5000, "reset": 9999999999}},
        }}
    }}))
    sys.exit(0)
if "/protection" in joined:
    if "-X" in args and "PUT" in args:
        print(json.dumps({{"lock_branch": {{"enabled": False}}}}))
    else:
        print(json.dumps({{"lock_branch": {{"enabled": False}}}}))
    sys.exit(0)
if "git/ref/heads/" in joined:
    print(json.dumps({{"object": {{"sha": "a" * 40}}}}))
    sys.exit(0)
if "branches/" in joined:
    print(json.dumps({{"name": "release/2026-12-14", "commit": {{"sha": "a" * 40}}}}))
    sys.exit(0)
if args[:2] == ["pr", "list"]:
    gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    Path({str(grandchild_pid_file)!r}).write_text(str(gc.pid), encoding="utf-8")
    Path({str(ready_file)!r}).write_text("READY", encoding="utf-8")
    time.sleep(30)
    sys.exit(0)
print("[]")
""",
    )

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{site_override}{os.pathsep}{existing_pp}" if existing_pp else str(site_override)
    env["PYTHONUNBUFFERED"] = "1"
    env["AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS"] = "8"

    proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "ci" / "release_train.py"),
            "--repo",
            "oahcom/AiMemoryBrainArchitecture",
            "--lock-file",
            str(lock_file),
            "--session-db",
            str(session_db),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        while not ready_file.exists() and time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        assert ready_file.exists(), f"release_train did not reach pr list; rc={proc.poll()} stderr={proc.stderr.read() if proc.stderr else ''}"

        proc.send_signal(signal.SIGTERM)
        stdout, stderr = proc.communicate(timeout=12.0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    assert proc.returncode == 143, f"expected cancelled exit 143, got {proc.returncode}; stderr={stderr}"
    assert "CRITICAL: failed to unlock" not in stderr, f"unlock failed: {stderr}"
    assert "Traceback" not in stderr, f"unhandled traceback: {stderr}"

    parsed_json = None
    brace_start = stdout.find("{")
    if brace_start != -1:
        try:
            obj = json.loads(stdout[brace_start:])
            if isinstance(obj, dict) and obj.get("status") == "cancelled":
                parsed_json = obj
        except json.JSONDecodeError:
            parsed_json = None
    assert parsed_json is not None, f"expected cancelled JSON in stdout; got stdout={stdout!r} stderr={stderr!r}"

    calls = [json.loads(ln) for ln in gh_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
    unlock_puts = [
        c for c in calls
        if "/protection" in " ".join(c["args"])
        and "PUT" in c["args"]
        and ("false" in c["stdin"].lower() or "lock_branch=false" in " ".join(c["args"]).lower())
    ]
    assert unlock_puts, f"expected unlock PUT /protection call during cleanup; calls={calls}"

    gc_pid = int(grandchild_pid_file.read_text(encoding="utf-8").strip())
    reap_deadline = time.monotonic() + 3.0
    while _pid_alive(gc_pid) and time.monotonic() < reap_deadline:
        time.sleep(0.05)
    assert not _pid_alive(gc_pid), f"grandchild process {gc_pid} leaked after SIGTERM"


def test_release_train_turbo_sigterm_wakes_long_sleep_within_3s(tmp_path: Path) -> None:
    """Real-subprocess SIGTERM wakes release_train_turbo.py out of a 240s sleep in <3s."""
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake_gh = fake_bin / "gh"
    _write_executable(
        fake_gh,
        f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
joined = " ".join(args)
if "git/ref/heads/" in joined:
    print("a" * 40)
    sys.exit(0)
if args[:2] == ["pr", "list"]:
    print("[]")
    sys.exit(0)
print("{{}}")
""",
    )

    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"
    env["PYTHONUNBUFFERED"] = "1"
    state_file = tmp_path / "turbo_state.json"
    lock_file = tmp_path / "turbo_rt.lock"
    site_override = _prepare_daily_batch_ff_site_override(tmp_path, lock_file)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{site_override}{os.pathsep}{existing_pp}" if existing_pp else str(site_override)

    proc = subprocess.Popen(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "ci" / "release_train_turbo.py"),
            "--repo",
            "oahcom/AiMemoryBrainArchitecture",
            "--idle-poll-seconds",
            "240",
            "--permanent-poll-seconds",
            "240",
            "--status-file",
            str(state_file),
            "--lock-file",
            str(lock_file),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    captured: list[str] = []
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        entered_sleep = False
        wait_deadline = time.monotonic() + 8.0
        while time.monotonic() < wait_deadline:
            if proc.poll() is not None:
                break
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                line = proc.stdout.readline()
                if line:
                    captured.append(line)
                    low = line.lower()
                    if "sleep" in low or "idle" in low or "poll" in low or "240" in low:
                        entered_sleep = True
                        break
        assert entered_sleep or proc.poll() is None, f"turbo exited early: rc={proc.poll()} out={''.join(captured)}"

        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rest, _ = proc.communicate(timeout=5.0)
        elapsed = time.monotonic() - t0
        captured.append(rest or "")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)

    full_out = "".join(captured)
    assert proc.returncode == 0, f"expected clean exit 0, got {proc.returncode}; out={full_out}"
    assert elapsed < 3.0, f"SIGTERM wake took {elapsed:.2f}s (expected <3s); out={full_out}"


def test_cleanup_wal_records_and_prunes_orphaned_aimba_release_train_tmp_dir(tmp_path: Path) -> None:
    """P1-2a: CleanupWAL records aimba-release-train-* tmp dirs and startup_gc prunes orphans."""
    from scripts.ci._release_train_promotion_split_helpers import CleanupWAL, prune_orphaned_worktrees_and_tmp

    wal_dir = tmp_path / "wal"
    orphan_dir = tmp_path / "aimba-release-train-orphan123"
    orphan_dir.mkdir()
    (orphan_dir / "marker.txt").write_text("stale", encoding="utf-8")

    wal = CleanupWAL(wal_dir, repo_dir=str(tmp_path))
    wal.record_tmp_dir(str(orphan_dir))
    wal_data = json.loads(wal.path.read_text(encoding="utf-8"))
    wal_data["pid"] = 99999999
    wal_data["proc_starttime_ticks"] = None
    wal.path.write_text(json.dumps(wal_data), encoding="utf-8")
    assert orphan_dir.exists()

    report = prune_orphaned_worktrees_and_tmp(
        wal_dir,
        repo_dir_fallback=str(tmp_path),
    )
    assert not orphan_dir.exists()
    assert len(report.removed_tmp_dirs) >= 1


def test_speculative_probe_enforces_budget_and_cancel_event(tmp_path: Path) -> None:
    """P1-3: Isolated CI probe honors cancel_event and max_ci_probes_per_cycle."""
    from scripts.ci.release_train_promotion_entry import _StagingRefManager
    from scripts.ci.release_train_promotion_split import PromotionCandidate
    from scripts.ci.release_train_signal_guard import RunCancelledError

    class _FakeGH:
        def _git_remote(self, args, **_kw):
            return ""

        def _run(self, args, **_kw):
            return json.dumps({"resources": {"core": {"remaining": 5000, "reset": 9999999999}}})

        def get_check_runs(self, sha):
            return []

    mgr = _StagingRefManager(
        _FakeGH(),
        repo_dir=str(tmp_path),
        staging_prefix="release-staging/split-2026-12-14",
        required_checks=("ci",),
        timeout_per_pr=10,
        wait_for_checks=lambda *_a, **_kw: (True, []),
        preverified_ci_shas=(),
        max_ci_probes_per_cycle=1,
    )
    cand = PromotionCandidate(pr_number=1, sha="a" * 40, head_sha="a" * 40)

    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(RunCancelledError):
        mgr.verify_candidate_ci_isolated("a" * 40, [cand], lane_id="speculative", cancel_event=cancelled)

    active = threading.Event()
    ok, _ = mgr.verify_candidate_ci_isolated("a" * 40, [cand], lane_id="speculative", cancel_event=active)
    assert ok is True

    with pytest.raises(RuntimeError, match="probe budget exhausted"):
        mgr.verify_candidate_ci_isolated("b" * 40, [cand], lane_id="speculative", cancel_event=active)


def test_legacy_track_b_env_vars_ignored_while_active_env_vars_enforced(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """Legacy vm43-ops Track B env vars are safely ignored; active env vars remain fail-closed."""
    from scripts.ci._release_train_promotion_split_helpers import (
        resolve_promotion_batch_size,
        resolve_shutdown_cleanup_budget_seconds,
        resolve_stale_tmp_max_age_seconds,
    )

    monkeypatch.setenv("AIMBA_SPECULATIVE_MODE", "definitely_invalid_mode")
    monkeypatch.setenv("AIMBA_MAX_PARALLEL_SPLITS", "not-an-integer")
    monkeypatch.setenv("AIMBA_MAX_CONCURRENT_CI_PROBES", "0")
    monkeypatch.setenv("AIMBA_PROMOTION_BATCH_SIZE", "8")
    assert resolve_promotion_batch_size(None) == 8
    err = capsys.readouterr().err
    assert "AIMBA_SPECULATIVE_MODE" in err
    assert "AIMBA_MAX_PARALLEL_SPLITS" in err
    assert "AIMBA_MAX_CONCURRENT_CI_PROBES" in err

    assert resolve_shutdown_cleanup_budget_seconds(
        env={"AIMBA_TURBO_STOP_GRACE_SECONDS": "25", "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "15"}
    ) == 15.0
    assert resolve_stale_tmp_max_age_seconds(env={"AIMBA_STALE_TMP_MAX_AGE_SECONDS": "600"}) == 600.0
    with pytest.raises(ValueError):
        resolve_promotion_batch_size(None, env={"AIMBA_PROMOTION_BATCH_SIZE": "0"})
    with pytest.raises(ValueError):
        resolve_shutdown_cleanup_budget_seconds(
            env={"AIMBA_TURBO_STOP_GRACE_SECONDS": "10", "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS": "10"}
        )
    with pytest.raises(ValueError):
        resolve_stale_tmp_max_age_seconds(env={"AIMBA_STALE_TMP_MAX_AGE_SECONDS": "10"})


def test_chatgpt_eval_dispatch_gemini_only_fail_closed_on_wrong_provider(tmp_path: Path) -> None:
    """Track A P2: routing_policy=gemini_only rejects non-gemini resolved_provider."""
    from scripts.ci import chatgpt_eval_dispatch as ced

    archive = tmp_path / "reply.txt"
    archive.write_text("MISROUTED", encoding="utf-8")

    class _MisroutedClient:
        supports_gemini_routing = True

        def enqueue(self, **_kw):
            return {"job_id": "cgj_bad"}

        def get_job(self, **_kw):
            return {
                "status": "succeeded",
                "conversation_id": "22222222-2222-5222-8222-222222222222",
                "result": {
                    "conversation_id": "22222222-2222-5222-8222-222222222222",
                    "archive_path": str(archive),
                    "resolved_provider": "chatgpt",
                },
            }

    with pytest.raises(RuntimeError, match="gemini_only"):
        ced._dispatch_gemini_single_turn(
            _MisroutedClient(),
            "audit prompt",
            send_timeout=10,
            env={"AIMBA_EVAL_PROVIDER": "gemini", "AIMBA_GEMINI_TRANSPORT": "so_mcp"},
            sleep_fn=lambda _: None,
        )


def test_prune_orphaned_wal_deletes_remote_branch_when_local_repo_deleted(tmp_path: Path) -> None:
    """Startup GC deletes orphaned remote staging branch via ephemeral git repo when local repo_dir is gone."""
    from scripts.ci._release_train_promotion_split_helpers import CleanupWAL, prune_orphaned_worktrees_and_tmp

    origin_bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", str(origin_bare)], check=True, capture_output=True, text=True)

    seed_repo = tmp_path / "seed"
    subprocess.run(["git", "clone", str(origin_bare), str(seed_repo)], check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.email", "ci@example.com"], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "config", "user.name", "CI"], check=True)
    (seed_repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(seed_repo), "add", "README.md"], check=True)
    subprocess.run(["git", "-C", str(seed_repo), "commit", "-m", "init"], check=True, capture_output=True)
    sha = subprocess.check_output(["git", "-C", str(seed_repo), "rev-parse", "HEAD"], text=True).strip()
    staging_br = "release-staging/split-2026-12-14-orphan1"
    subprocess.run(["git", "-C", str(seed_repo), "push", "origin", f"HEAD:refs/heads/{staging_br}"], check=True, capture_output=True)

    wal_dir = tmp_path / "wal"
    deleted_local_repo = tmp_path / "gone-repo"
    wal = CleanupWAL(wal_dir, repo_dir=str(deleted_local_repo))
    wal.record_remote_branch(staging_br, sha)
    wal_data = json.loads(wal.path.read_text(encoding="utf-8"))
    wal_data["pid"] = 99999999
    wal_data["proc_starttime_ticks"] = None
    wal.path.write_text(json.dumps(wal_data), encoding="utf-8")

    rep = prune_orphaned_worktrees_and_tmp(wal_dir, repo=str(origin_bare))
    assert staging_br in rep.deleted_remote_branches
    assert not rep.failed_items
    assert not wal.path.exists()
    ls_out = subprocess.check_output(
        ["git", "ls-remote", "--heads", str(origin_bare), f"refs/heads/{staging_br}"], text=True
    ).strip()
    assert ls_out == ""


def test_enter_cycle_signal_guard_and_gc_sweeps_untracked_stale_tmp_dirs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    """enter_cycle_signal_guard_and_gc sweeps legacy untracked aimba-release-train-* dirs under lock."""
    from contextlib import ExitStack
    from scripts.ci._release_train_promotion_split_helpers import enter_cycle_signal_guard_and_gc

    fake_tmp = tmp_path / "tmp"
    fake_tmp.mkdir()
    legacy_dir = fake_tmp / "aimba-release-train-legacy123"
    legacy_dir.mkdir()
    (legacy_dir / "stale.txt").write_text("old", encoding="utf-8")
    unrelated_dir = fake_tmp / "keep-me"
    unrelated_dir.mkdir()

    monkeypatch.setenv("TMPDIR", str(fake_tmp))
    monkeypatch.setattr(tempfile, "tempdir", str(fake_tmp))

    lock_file = tmp_path / "rt.lock"
    with ExitStack() as stack:
        rep = enter_cycle_signal_guard_and_gc(stack, lock_file, 4, repo="oahcom/AiMemoryBrainArchitecture")

    assert not legacy_dir.exists()
    assert unrelated_dir.exists()
    assert not rep.failed_items
    err = capsys.readouterr().err
    assert "swept_stale_tmp=1" in err


def test_run_git_uncancellable_injects_github_git_env_and_terminal_prompt_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """_run_git_uncancellable merges build_github_git_env() auth and GIT_TERMINAL_PROMPT=0."""
    from scripts.ci import _release_train_promotion_split_helpers as wp

    captured_env: dict[str, str] = {}

    def _fake_run(cmd, *, cwd=None, env=None, text=None, capture_output=None, check=None, timeout=None):
        if cmd[:3] == ["gh", "auth", "token"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="gho_test_token_123\n", stderr="")
        if env:
            captured_env.update(env)
        return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(wp.subprocess, "run", _fake_run)

    proc = wp._run_git_uncancellable(str(tmp_path), ["ls-remote", "--heads", "origin"])
    assert proc is not None and proc.returncode == 0
    assert captured_env.get("GIT_TERMINAL_PROMPT") == "0"
    count = int(captured_env.get("GIT_CONFIG_COUNT", "0"))
    cfg = {captured_env.get(f"GIT_CONFIG_KEY_{i}"): captured_env.get(f"GIT_CONFIG_VALUE_{i}") for i in range(count)}
    assert cfg.get("http.https://github.com/.extraheader", "").startswith("AUTHORIZATION: basic ")
