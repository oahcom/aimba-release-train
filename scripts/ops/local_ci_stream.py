#!/usr/bin/env python3
"""Bounded streaming stdout/stderr reader and incremental signal scanner for local CI checks."""

from __future__ import annotations

import io
import os
import re
import signal
import subprocess
import threading
from typing import Callable

STREAM_CHUNK_CHARS = 4096
STREAM_LINE_LIMIT = 4096
STREAM_OVERLAP_CHARS = 128


class StreamSink:
    """Bounded rolling-tail + line-safe incremental signal scanner (O(1) memory)."""

    def __init__(
        self,
        *,
        tail_chars: int,
        transient_matcher: Callable[[str], bool],
        scan_protection: bool,
        drift_re: re.Pattern[str],
        violation_marker: str,
        degraded_marker: str,
    ) -> None:
        self._tail_chars = tail_chars
        self._transient_matcher = transient_matcher
        self._scan_protection = scan_protection
        self._drift_re = drift_re
        self._violation_marker = violation_marker
        self._degraded_marker = degraded_marker
        self._tail = ""
        self._buf = ""
        self.transient_error = False
        self.pf_summary_drift = False
        self.pf_degraded_seen = False
        self.pf_unverifiable_seen = False

    def _scan_text(self, text: str) -> None:
        if not text:
            return
        if not self.transient_error and self._transient_matcher(text):
            self.transient_error = True
        if not self._scan_protection:
            return
        if not self.pf_summary_drift and (
            self._drift_re.search(text) or self._violation_marker in text
        ):
            self.pf_summary_drift = True
        if not self.pf_degraded_seen and self._degraded_marker in text:
            self.pf_degraded_seen = True
        if not self.pf_unverifiable_seen and "unverifiable" in text.lower():
            self.pf_unverifiable_seen = True

    def feed(self, chunk: str) -> None:
        if not chunk:
            return
        self._tail = (self._tail + chunk)[-self._tail_chars:]
        self._buf += chunk
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            self._scan_text(line)
        if len(self._buf) > STREAM_LINE_LIMIT:
            self._scan_text(self._buf)
            self._buf = self._buf[-STREAM_OVERLAP_CHARS:]

    def finish(self) -> str:
        if self._buf:
            self._scan_text(self._buf)
            self._buf = ""
        return self._tail


def kill_process_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except OSError:
        pass


def terminate_process_group_wait(proc: subprocess.Popen[str], grace_seconds: float) -> None:
    """Terminate an entire process group: SIGTERM -> grace wait -> SIGKILL."""
    kill_process_group(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        kill_process_group(proc.pid, signal.SIGKILL)
        proc.wait()


def _terminate_mock_process(proc: subprocess.Popen[str], grace_seconds: float) -> tuple[str, str]:
    kill_process_group(proc.pid, signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=grace_seconds)
        return out or "", err or ""
    except subprocess.TimeoutExpired:
        kill_process_group(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
        proc.wait()
        return out or "", err or ""


def _drain_pipe_to_sink(pipe: object, sink: StreamSink) -> None:
    try:
        while True:
            chunk = pipe.read(STREAM_CHUNK_CHARS)  # type: ignore[attr-defined]
            if not chunk:
                break
            sink.feed(chunk)
    except OSError:
        pass
    finally:
        try:
            pipe.close()  # type: ignore[attr-defined]
        except OSError:
            pass


def collect_process_output(
    proc: subprocess.Popen[str],
    timeout_seconds: int,
    *,
    grace_seconds: float,
    out_sink: StreamSink,
    err_sink: StreamSink,
) -> tuple[bool, int]:
    """Stream stdout/stderr concurrently into bounded sinks with timeout enforcement."""
    if not isinstance(getattr(proc, "stdout", None), io.IOBase):
        try:
            out_s, err_s = proc.communicate(timeout=timeout_seconds)
            timed_out, rc = False, proc.returncode
        except subprocess.TimeoutExpired:
            out_s, err_s = _terminate_mock_process(proc, grace_seconds)
            timed_out, rc = True, 124
        out_sink.feed(out_s or "")
        err_sink.feed(err_s or "")
        return timed_out, rc

    t_out = threading.Thread(target=_drain_pipe_to_sink, args=(proc.stdout, out_sink), daemon=True)
    t_err = threading.Thread(target=_drain_pipe_to_sink, args=(proc.stderr, err_sink), daemon=True)
    t_out.start()
    t_err.start()
    timed_out = False
    try:
        rc = proc.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out, rc = True, 124
        terminate_process_group_wait(proc, grace_seconds)
    t_out.join(timeout=grace_seconds)
    t_err.join(timeout=grace_seconds)
    return timed_out, rc
