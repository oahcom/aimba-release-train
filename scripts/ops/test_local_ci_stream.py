#!/usr/bin/env python3
"""Regression tests for scripts/ops/local_ci_stream.py (orphan SIGKILL, boundary overlap, UTF-8, read errors)."""

from __future__ import annotations

import io
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import local_ci_checks as checks  # noqa: E402
import local_ci_stream as stream  # noqa: E402


def _make_sink(*, scan_protection: bool = True) -> stream.StreamSink:
    return stream.StreamSink(
        tail_chars=checks.SUMMARY_SNIPPET_CHARS,
        transient_matcher=lambda text: checks._is_transient_network_error(text, ""),
        scan_protection=scan_protection,
        drift_re=checks.PROTECTION_FINGERPRINT_DRIFT_RE,
        violation_marker=checks.PROTECTION_FINGERPRINT_VIOLATION_MARKER,
        degraded_marker=checks.PROTECTION_FINGERPRINT_DEGRADED_MARKER,
    )


def test_orphan_sigterm_ignoring_descendant_is_sigkilled_and_flushed_tail_preserved(tmp_path: Path) -> None:
    """P1-1: parent exits after spawning a SIGTERM-ignoring descendant holding stdout/stderr pipes."""
    pid_file = tmp_path / "orphan.pid"
    child_code = (
        "import signal, sys, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "sys.stdout.write('ORPHAN_FLUSHED_SIGNAL DIRECTION=LOOSENED\\n'); "
        "sys.stdout.flush(); "
        "time.sleep(60)"
    )
    parent_script = tmp_path / "spawn_orphan.py"
    parent_script.write_text(
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
        f"open({str(pid_file)!r}, 'w').write(str(p.pid))\n"
        "time.sleep(0.2)\n"
        "sys.stdout.write('PARENT_DONE\\n')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )

    spec = checks.CheckSpec("protection-fingerprint", (sys.executable, str(parent_script)))
    with mock.patch.object(checks, "TERM_GRACE_SECONDS", 0.4):
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=10, dry_run=False, max_transient_retries=0)

    assert pid_file.exists()
    orphan_pid = int(pid_file.read_text(encoding="utf-8").strip())
    # Verify orphan descendant was SIGKILLed and is no longer alive
    deadline = time.monotonic() + 2.0
    alive = True
    while time.monotonic() < deadline:
        try:
            os.kill(orphan_pid, 0)
            time.sleep(0.05)
        except ProcessLookupError:
            alive = False
            break
    assert alive is False, f"SIGTERM-ignoring orphan descendant {orphan_pid} survived SIGKILL"
    assert res.stream_incomplete is False
    assert "ORPHAN_FLUSHED_SIGNAL" in res.stdout_tail or "PARENT_DONE" in res.stdout_tail
    assert res.pf_summary_drift is True


@pytest.mark.parametrize("marker", ["DIRECTION=LOOSENED", "POLICY_VIOLATION: live enforce_admins"])
def test_stream_sink_detects_marker_straddling_4096_char_no_newline_boundary(marker: str) -> None:
    """P2-2: single newline-free line crossing STREAM_LINE_LIMIT (4096) still matches via 128-char overlap."""
    sink = _make_sink(scan_protection=True)
    # Place marker right across the 4096-character slice boundary (with word boundary spaces)
    prefix_len = stream.STREAM_LINE_LIMIT - (len(marker) // 2)
    payload = ("A" * (prefix_len - 1)) + " " + marker + " " + ("B" * 5000)
    # Feed in small chunks to also stress cross-chunk boundary handling
    for i in range(0, len(payload), 1000):
        sink.feed(payload[i:i + 1000])
    tail, meta = sink.finish()
    assert len(tail) == checks.SUMMARY_SNIPPET_CHARS
    assert tail == "B" * checks.SUMMARY_SNIPPET_CHARS
    assert meta["pf_summary_drift"] is True


def test_binary_stream_handles_invalid_utf8_and_split_multibyte_sequences(tmp_path: Path) -> None:
    """P2-2: invalid UTF-8 bytes and split multi-byte UTF-8 do not crash reader and preserve signals."""
    script = tmp_path / "bad_utf8.py"
    script.write_text(
        "import sys\n"
        "out = sys.stdout.buffer\n"
        "out.write(b'prefix \\xff\\xfe\\x80 middle ')\n"
        "out.flush()\n"
        "out.write('中文'.encode('utf-8')[:2])\n"
        "out.flush()\n"
        "out.write('中文'.encode('utf-8')[2:] + b' POLICY_VIOLATION: bad\\n')\n"
        "out.flush()\n"
        "raise SystemExit(2)\n",
        encoding="utf-8",
    )
    spec = checks.CheckSpec("protection-fingerprint", (sys.executable, str(script)))
    res = checks.run_single_check(spec, tmp_path, timeout_seconds=15, dry_run=False, max_transient_retries=0)
    assert res.exit_code == 2
    assert res.stream_incomplete is False
    assert "\ufffd" in res.stdout_tail
    assert "中文" in res.stdout_tail
    assert res.pf_summary_drift is True
    assert checks.is_degraded_no_admin_token(res, env={"GITHUB_TOKEN": "tok"}) is False


def test_pipe_read_oserror_fails_closed_even_when_process_exits_zero(tmp_path: Path) -> None:
    """P2-1: OSError during pipe drain must record read_error and force fail-closed (ok=False)."""

    class BrokenPipe(io.BytesIO):
        def read1(self, size: int = -1) -> bytes:
            raise OSError("synthetic EIO on pipe read")

    fake_proc = mock.MagicMock()
    fake_proc.pid = 999999
    fake_proc.stdout = BrokenPipe()
    fake_proc.stderr = io.BytesIO(b"")
    fake_proc.wait.return_value = 0

    spec = checks.CheckSpec("red-required-merges", ("python3", "audit.py"))
    with mock.patch.object(checks.subprocess, "Popen", return_value=fake_proc):
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=10, dry_run=False, max_transient_retries=0)

    assert res.ok is False
    assert res.exit_code == 2
    assert res.stream_incomplete is True
    assert "synthetic EIO on pipe read" in res.stderr_tail


def test_stream_incomplete_fails_closed_and_blocks_degraded_classification(tmp_path: Path) -> None:
    """P1-1: if reader thread remains alive after SIGKILL+join, result fails closed and never degrades."""
    spec = checks.CheckSpec("protection-fingerprint", ("python3", "fp.py"))
    degraded_out = "PROTECTION FINGERPRINT: DEGRADED 3 summary field(s) compared, 11 full-fingerprint field(s) unverifiable\n"

    def fake_collect(proc, timeout_seconds, *, grace_seconds, out_sink, err_sink):
        out_sink.feed(degraded_out)
        return False, 2, True  # stream_incomplete=True

    with mock.patch.object(checks.subprocess, "Popen", return_value=mock.MagicMock(pid=12345)), \
         mock.patch.object(checks, "collect_process_output", side_effect=fake_collect):
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=10, dry_run=False, max_transient_retries=0)

    assert res.ok is False
    assert res.exit_code == 2
    assert res.stream_incomplete is True
    assert "Incomplete subprocess output stream" in res.stderr_tail
    assert checks.is_degraded_no_admin_token(res, env={"GITHUB_TOKEN": "basic-tok"}) is False


def test_pipe_read_value_error_fails_closed_even_when_process_exits_zero(tmp_path: Path) -> None:
    """P1-01: non-OSError (ValueError on closed file) during pipe drain/close must fail closed."""

    class ClosedPipe(io.BytesIO):
        def __init__(self) -> None:
            super().__init__()
            self._close_raised = False

        def read1(self, size: int = -1) -> bytes:
            raise ValueError("I/O operation on closed file")

        def close(self) -> None:
            if not self._close_raised:
                self._close_raised = True
                raise ValueError("I/O operation on closed file")
            super().close()

    fake_proc = mock.MagicMock()
    fake_proc.pid = 999998
    fake_proc.stdout = ClosedPipe()
    fake_proc.stderr = io.BytesIO(b"")
    fake_proc.wait.return_value = 0

    spec = checks.CheckSpec("red-required-merges", ("python3", "audit.py"))
    with mock.patch.object(checks.subprocess, "Popen", return_value=fake_proc):
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=10, dry_run=False, max_transient_retries=0)

    assert res.ok is False
    assert res.exit_code == 2
    assert res.stream_incomplete is True
    assert "ValueError: I/O operation on closed file" in res.stderr_tail


def test_pipe_read_empty_message_oserror_fails_closed(tmp_path: Path) -> None:
    """P1-01: empty-message OSError() must still produce a truthy read_error and fail closed."""

    class SilentBrokenPipe(io.BytesIO):
        def read1(self, size: int = -1) -> bytes:
            raise OSError()

    fake_proc = mock.MagicMock()
    fake_proc.pid = 999997
    fake_proc.stdout = SilentBrokenPipe()
    fake_proc.stderr = io.BytesIO(b"")
    fake_proc.wait.return_value = 0

    spec = checks.CheckSpec("red-required-merges", ("python3", "audit.py"))
    with mock.patch.object(checks.subprocess, "Popen", return_value=fake_proc):
        res = checks.run_single_check(spec, tmp_path, timeout_seconds=10, dry_run=False, max_transient_retries=0)

    assert res.ok is False
    assert res.exit_code == 2
    assert res.stream_incomplete is True
    assert "OSError:" in res.stderr_tail
