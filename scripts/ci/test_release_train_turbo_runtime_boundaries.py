"""Real POSIX subprocess regressions for turbo process, pipe, and SIGTERM boundaries."""

from __future__ import annotations

import os
import signal
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _git(cwd: Path, *args: str) -> str:
    cp = subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True, timeout=15,
    )
    return cp.stdout.strip()


def _init_main_sync_repo(tmp_path: Path) -> Path:
    bare = tmp_path / "origin.git"
    repo = tmp_path / "sync-repo"
    subprocess.run(
        ["git", "init", "--bare", "--initial-branch=main", str(bare)],
        check=True, capture_output=True, text=True, timeout=15,
    )
    subprocess.run(
        ["git", "clone", str(bare), str(repo)],
        check=True, capture_output=True, text=True, timeout=15,
    )
    _git(repo, "config", "user.name", "Turbo E2E")
    _git(repo, "config", "user.email", "turbo-e2e@example.invalid")
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    config = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
    config.parent.mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "scripts" / "ci" / "config" / "main-required-contexts.json", config)
    _git(repo, "add", "README.md")
    _git(repo, "add", "scripts/ci/config/main-required-contexts.json")
    _git(repo, "commit", "-m", "seed")
    _git(repo, "push", "-u", "origin", "main")
    _git(repo, "branch", "release/2026-12-18")
    _git(repo, "push", "origin", "release/2026-12-18")
    (repo / "README.md").write_text("seed\nmain update\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "main update")
    _git(repo, "push", "origin", "main")
    _git(repo, "fetch", "origin")
    return repo


def _write_fake_gh(tmp_path: Path, pid_file: Path) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(
        "#!/usr/bin/env python3\n"
        "import os, time\n"
        "open(os.environ['FAKE_GH_PID_FILE'], 'w').write(str(os.getpid()))\n"
        "time.sleep(20)\n",
        encoding="utf-8",
    )
    gh.chmod(0o755)
    return bin_dir


def _wait_for_pid_file(path: Path, timeout: float = 4.0) -> int:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return int(path.read_text(encoding="ascii"))
            except (OSError, ValueError):
                pass
        time.sleep(0.01)
    raise AssertionError(f"fake gh did not start: {path}")


def _pid_is_gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
    except FileNotFoundError:
        return True
    return stat.rsplit(")", 1)[-1].split()[0] in {"Z", "X"}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux /proc and PR_SET_CHILD_SUBREAPER")
def test_zombie_only_process_group_does_not_consume_remaining_grace() -> None:
    """An adopted zombie is not an active descendant even when killpg(pgid, 0) succeeds."""
    code = r"""
import ctypes, os, sys, time
from scripts.ci._release_train_turbo_runtime import _terminate_remaining_process_group
libc = ctypes.CDLL(None, use_errno=True)
PR_SET_CHILD_SUBREAPER = 36
assert libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0
rfd, wfd = os.pipe()
leader = os.fork()
if leader == 0:
    os.close(rfd)
    os.setsid()
    grandchild = os.fork()
    if grandchild == 0:
        os.close(wfd)
        os._exit(0)
    os.write(wfd, str(grandchild).encode("ascii"))
    os.close(wfd)
    os._exit(0)
os.close(wfd)
grandchild = int(os.read(rfd, 64).decode("ascii"))
os.close(rfd)
os.waitpid(leader, 0)
deadline = time.monotonic() + 2.0
while time.monotonic() < deadline:
    try:
        stat = open(f"/proc/{grandchild}/stat", encoding="ascii").read()
    except FileNotFoundError:
        raise AssertionError("subreaper did not retain the orphaned grandchild")
    if stat.rsplit(")", 1)[-1].split()[0] == "Z":
        break
    time.sleep(0.01)
else:
    raise AssertionError("grandchild did not become a zombie")
os.killpg(leader, 0)
started = time.monotonic()
_terminate_remaining_process_group(leader, grace_seconds=0.8)
elapsed = time.monotonic() - started
os.waitpid(grandchild, 0)
libc.prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
assert elapsed < 0.25, f"zombie-only process group consumed {elapsed:.3f}s"
print(f"zombie-only pgid reclaimed in {elapsed:.3f}s")
"""
    cp = subprocess.run(
        [sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, timeout=5,
    )
    assert cp.returncode == 0, f"rc={cp.returncode}\nstdout={cp.stdout}\nstderr={cp.stderr}"
    assert "zombie-only pgid reclaimed" in cp.stdout


def test_cycle_streaming_bounds_pipe_drain_after_real_leader_exit() -> None:
    """A real grandchild holding stdout cannot pin the selector until cycle_deadline."""
    from scripts.ci import _release_train_turbo_runtime as runtime

    child_code = (
        "import os,signal,time\n"
        "pid=os.fork()\n"
        "if pid == 0:\n"
        " signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        " time.sleep(15)\n"
        " os._exit(0)\n"
        "print('leader-finished', flush=True)\n"
    )
    active: list[Any] = []
    started = time.monotonic()
    rc, stdout, _stderr = runtime.run_cycle_streaming(
        [sys.executable, "-c", child_code],
        set_active_proc=lambda proc: active.append(proc),
        is_stop_requested=lambda: False,
        stop_grace_seconds=0.1,
        poll_interval_seconds=0.01,
        cycle_timeout_seconds=8.0,
        max_captured_stdout_bytes=4096,
        sigkill_reap_timeout_seconds=1.0,
        post_exit_pipe_drain_seconds=0.15,
    )
    elapsed = time.monotonic() - started
    assert rc == 0
    assert "leader-finished" in stdout
    assert elapsed < 2.0, f"pipe leak waited {elapsed:.2f}s instead of bounded drain"
    assert active and active[-1] is None
    assert runtime.resolve_post_exit_pipe_drain_seconds(0.15) == pytest.approx(0.15)


def test_post_exit_pipe_drain_env_is_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from scripts.ci import _release_train_turbo_runtime as runtime

    monkeypatch.setenv(runtime.TURBO_POST_EXIT_PIPE_DRAIN_SECONDS_ENV, "30.1")
    with pytest.raises(ValueError, match=runtime.TURBO_POST_EXIT_PIPE_DRAIN_SECONDS_ENV):
        runtime.resolve_post_exit_pipe_drain_seconds()


@pytest.mark.parametrize("stage", ["release_protection", "rollover_retarget", "main_sync"])
def test_pre_cycle_gh_commands_abort_on_real_sigterm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str,
) -> None:
    """Each pre-cycle GitHub path uses the same interruptible process-group runner."""
    from scripts.ci import _release_train_turbo_helpers as helpers
    from scripts.ci.release_train_turbo import TurboSupervisor

    pid_file = tmp_path / "gh.pid"
    bin_dir = _write_fake_gh(tmp_path, pid_file)
    monkeypatch.setenv("FAKE_GH_PID_FILE", str(pid_file))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    monkeypatch.setenv("AIMBA_TURBO_POLL_INTERVAL_SECONDS", "0.01")
    monkeypatch.setenv("AIMBA_TURBO_SUBPROCESS_GRACE_SECONDS", "0.05")
    from types import SimpleNamespace
    from scripts.ci import release_train_locking as locking
    from scripts.ci.repo_profile import RequiredCheck, RequiredCI

    e2e_profile = SimpleNamespace(
        repo="oahcom/e2e-repo",
        required_ci=RequiredCI(source="inline_checks", file_path=None, checks=(RequiredCheck("pytest", 15368),)),
        review_gate=SimpleNamespace(baseline_mode="repo_baseline", trusted_logins=()),
    )
    monkeypatch.setattr(locking, "resolve_optional_repo_profile", lambda repo, *a, **kw: e2e_profile if repo == "oahcom/e2e-repo" else None)

    sup = TurboSupervisor(
        repo="oahcom/e2e-repo",
        release_train_cmd=("true",),
        lock_file=str(tmp_path / "train.lock"),
        baseline_digest_path=tmp_path / "digest.md",
        gh_query_timeout_seconds=10.0,
    )
    branch = "release/2026-12-18"
    previous = signal.signal(signal.SIGTERM, lambda signum, _frame: sup.request_stop(signum))

    def _send_term_after_gh_starts() -> None:
        pid = _wait_for_pid_file(pid_file)
        assert pid > 0
        os.kill(os.getpid(), signal.SIGTERM)

    watcher = threading.Thread(target=_send_term_after_gh_starts, daemon=True)
    watcher.start()
    try:
        with pytest.raises(InterruptedError):
            if stage == "release_protection":
                helpers._clear_release_protection_cache()
                helpers._reconcile_active_release_protection(
                    "oahcom/e2e-repo",
                    branch,
                    REPO_ROOT,
                    gh_cli_factory=lambda repo, dry_run=False: sup._build_interruptible_gh_cli(dry_run=dry_run),
                )
            elif stage == "rollover_retarget":
                helpers._retarget_rollover_prs_if_needed(
                    "oahcom/e2e-repo",
                    branch,
                    gh_cli_factory=lambda repo, dry_run=False: sup._build_interruptible_gh_cli(dry_run=dry_run),
                )
            else:
                repo_dir = _init_main_sync_repo(tmp_path)
                helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/e2e-repo",
                    cst_date="2026-12-18",
                    repo_dir=repo_dir,
                    active_release_branch=branch,
                    run_owner_gate=False,
                    run_release_protection=False,
                    allow_rollover_retarget=False,
                    stop_requested_fn=lambda: sup._stop_requested,
                    gh_run_fn=lambda argv, timeout=30: sup._run_interruptible_gh(
                        argv, timeout_seconds=timeout,
                    ),
                )
        assert sup._stop_requested
        gh_pid = int(pid_file.read_text(encoding="ascii"))
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and not _pid_is_gone(gh_pid):
            time.sleep(0.01)
        assert _pid_is_gone(gh_pid), f"interrupted gh process {gh_pid} survived SIGTERM"
    finally:
        signal.signal(signal.SIGTERM, previous)
        watcher.join(timeout=5.0)
        sup.close()


def test_run_forever_reports_unreaped_child_as_fatal_nonzero_in_real_process(tmp_path: Path) -> None:
    """The supervisor converts the unreaped-child invariant into health-v1 fatal and rc=1."""
    code = r"""
import sys
from scripts.ci._release_train_turbo_runtime import UnreapedChildProcessError
from scripts.ci.release_train_turbo import TurboSupervisor
class FailingSupervisor(TurboSupervisor):
    def run_once(self):
        raise UnreapedChildProcessError(424242, 1.0)
sup = FailingSupervisor(
    repo="oahcom/e2e-repo",
    release_train_cmd=("true",),
    lock_file=sys.argv[1],
    baseline_digest_path=sys.argv[2],
)
rc = sup.run_forever(max_cycles=1)
print(f"RETURN_CODE={rc}", flush=True)
raise SystemExit(rc)
"""
    cp = subprocess.run(
        [sys.executable, "-c", code, str(tmp_path / "train.lock"), str(tmp_path / "digest.md")],
        cwd=REPO_ROOT, capture_output=True, text=True, timeout=5,
    )
    assert cp.returncode == 1, f"rc={cp.returncode}\nstdout={cp.stdout}\nstderr={cp.stderr}"
    assert "RETURN_CODE=1" in cp.stdout
    assert "event=unreaped_child_process_fatal" in cp.stdout
    assert "event=supervisor_exit action=fatal_exit" in cp.stdout
    assert '"state": "fatal"' in cp.stdout
    assert "Traceback" not in cp.stderr
