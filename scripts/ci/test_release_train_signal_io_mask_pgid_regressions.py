"""Real-process regressions for subprocess pipe errors, signal masks, and PGID cleanup."""
from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

import scripts.ci.release_train_signal_guard as signal_guard
import scripts.ci.release_train_turbo as turbo


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe and process-group semantics required")
def test_pipe_read_eio_raises_and_reaps_real_child(capsys: pytest.CaptureFixture[str]) -> None:
    real_popen = subprocess.Popen
    real_read = os.read
    captured: dict[str, subprocess.Popen[bytes]] = {}

    def capture_popen(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        captured["proc"] = proc
        return proc

    def fail_child_stdout(fd: int, size: int) -> bytes:
        proc = captured.get("proc")
        if proc is not None and proc.stdout is not None and fd == proc.stdout.fileno():
            raise OSError(errno.EIO, "injected pipe read EIO")
        return real_read(fd, size)

    with mock.patch.object(signal_guard.subprocess, "Popen", side_effect=capture_popen), mock.patch.object(
        signal_guard.os, "read", side_effect=fail_child_stdout
    ):
        with pytest.raises(OSError) as exc:
            signal_guard.run_cancellable_subprocess(
                [sys.executable, "-c", "import os,time; os.write(1,b'prefix'); time.sleep(30)"],
                timeout=5,
                grace_seconds=0.1,
            )

    proc = captured["proc"]
    assert exc.value.errno == errno.EIO
    assert proc.poll() is not None, "child must be reaped before the read error escapes"
    assert "stdout read failed" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe semantics required")
def test_stdin_write_eio_raises_and_reaps_real_child(capsys: pytest.CaptureFixture[str]) -> None:
    real_popen = subprocess.Popen
    real_write = os.write
    captured: dict[str, subprocess.Popen[bytes]] = {}

    def capture_popen(*args, **kwargs):
        proc = real_popen(*args, **kwargs)
        captured["proc"] = proc
        return proc

    def fail_child_stdin(fd: int, data) -> int:
        proc = captured.get("proc")
        if proc is not None and proc.stdin is not None and fd == proc.stdin.fileno():
            raise OSError(errno.EIO, "injected pipe write EIO")
        return real_write(fd, data)

    with mock.patch.object(signal_guard.subprocess, "Popen", side_effect=capture_popen), mock.patch.object(
        signal_guard.os, "write", side_effect=fail_child_stdin
    ):
        with pytest.raises(OSError) as exc:
            signal_guard.run_cancellable_subprocess(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                input_text="x" * 200_000,
                timeout=5,
                grace_seconds=0.1,
            )

    proc = captured["proc"]
    assert exc.value.errno == errno.EIO
    assert proc.poll() is not None, "child must be reaped before the write error escapes"
    assert "stdin write failed" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="POSIX pipe semantics required")
def test_expected_broken_pipe_is_tolerated_when_child_closes_stdin() -> None:
    result = signal_guard.run_cancellable_subprocess(
        [
            sys.executable,
            "-c",
            "import sys,time; time.sleep(.2); sys.stdin.close(); print('child-finished',flush=True)",
        ],
        input_text="x" * 200_000,
        timeout=5,
    )
    assert result.returncode == 0
    assert "child-finished" in result.stdout


@pytest.mark.skipif(not hasattr(signal, "pthread_sigmask"), reason="pthread_sigmask unavailable")
@pytest.mark.parametrize("preblock_term", [False, True])
def test_turbo_close_restores_exact_prior_signal_mask(preblock_term: bool) -> None:
    original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
    desired_mask = set(original_mask)
    if preblock_term:
        desired_mask.add(signal.SIGTERM)
    else:
        desired_mask.discard(signal.SIGTERM)
    signal.pthread_sigmask(signal.SIG_SETMASK, desired_mask)
    supervisor = None
    try:
        supervisor = turbo.TurboSupervisor(repo="test/repo", release_train_cmd=[sys.executable])
        supervisor.close()
        restored = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        assert restored == desired_mask
        supervisor.close()  # idempotent close must preserve the same mask too
        assert signal.pthread_sigmask(signal.SIG_BLOCK, set()) == desired_mask
    finally:
        if supervisor is not None:
            supervisor.close()
        signal.pthread_sigmask(signal.SIG_SETMASK, original_mask)


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups required")
def test_terminate_all_retains_pgid_when_kill_cannot_remove_survivor(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pid_file = tmp_path / "grandchild.pid"
    child_code = (
        "import subprocess,sys; "
        f"p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        f"open({str(pid_file)!r},'w').write(str(p.pid))"
    )
    registry = signal_guard.ChildProcessRegistry()
    proc = registry.spawn_and_register(
        [sys.executable, "-c", child_code],
        {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "start_new_session": True,
        },
    )
    try:
        proc.wait(timeout=5)
        assert pid_file.exists()

        def deny_group_access(pgid: int, sig: int) -> None:
            raise OSError(errno.EPERM, "injected process-group permission denied")

        with mock.patch.object(signal_guard.os, "killpg", side_effect=deny_group_access):
            terminated = registry.terminate_all(grace_seconds=0.05)

        assert terminated == 0, "a surviving PGID must not be counted as terminated"
        assert registry.active_pids() == {proc.pid}, "surviving PGID must remain registered"
        assert "process-group cleanup incomplete" in capsys.readouterr().err
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
