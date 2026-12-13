#!/usr/bin/env python3
"""Bounded streaming stdout/stderr reader and incremental signal scanner for local CI checks."""

from __future__ import annotations

import codecs
import io
import os
import re
import signal
import subprocess
import threading
import time
from typing import Callable

STREAM_CHUNK_BYTES = 4096
STREAM_LINE_LIMIT = 4096
STREAM_OVERLAP_CHARS = 128


class StreamSink:
    """Thread-safe bounded rolling-tail + line-safe incremental signal scanner (O(1) memory)."""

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
        self._lock = threading.Lock()
        self._tail = ""
        self._buf = ""
        self.transient_error = False
        self.pf_summary_drift = False
        self.pf_degraded_seen = False
        self.pf_unverifiable_seen = False
        self.read_error = ""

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
        with self._lock:
            self._tail = (self._tail + chunk)[-self._tail_chars:]
            self._buf += chunk
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                self._scan_text(line)
            if len(self._buf) > STREAM_LINE_LIMIT:
                self._scan_text(self._buf)
                self._buf = self._buf[-STREAM_OVERLAP_CHARS:]

    def record_read_error(self, message: str) -> None:
        with self._lock:
            if not self.read_error:
                self.read_error = message

    def finish(self) -> tuple[str, dict[str, object]]:
        with self._lock:
            if self._buf:
                self._scan_text(self._buf)
                self._buf = ""
            return self._tail, {
                "transient_error": self.transient_error,
                "pf_summary_drift": self.pf_summary_drift,
                "pf_degraded_seen": self.pf_degraded_seen,
                "pf_unverifiable_seen": self.pf_unverifiable_seen,
                "read_error": self.read_error,
            }


def kill_process_group(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except OSError:
        pass


def terminate_process_group_wait(proc: subprocess.Popen[bytes], grace_seconds: float) -> None:
    """Terminate an entire process group: SIGTERM -> grace wait -> SIGKILL."""
    kill_process_group(proc.pid, signal.SIGTERM)
    try:
        proc.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        kill_process_group(proc.pid, signal.SIGKILL)
        proc.wait()


def _decode_maybe_bytes(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _terminate_mock_process(proc: subprocess.Popen[bytes], grace_seconds: float) -> tuple[str, str]:
    kill_process_group(proc.pid, signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=grace_seconds)
        return _decode_maybe_bytes(out), _decode_maybe_bytes(err)
    except subprocess.TimeoutExpired:
        kill_process_group(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
        proc.wait()
        return _decode_maybe_bytes(out), _decode_maybe_bytes(err)


def _read_pipe_chunk(pipe: object) -> bytes | str:
    if hasattr(pipe, "read1"):
        return pipe.read1(STREAM_CHUNK_BYTES)  # type: ignore[attr-defined]
    return pipe.read(STREAM_CHUNK_BYTES)  # type: ignore[attr-defined]


def _drain_pipe_to_sink(pipe: object, sink: StreamSink) -> None:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        while True:
            raw = _read_pipe_chunk(pipe)
            if not raw:
                break
            text = decoder.decode(raw, final=False) if isinstance(raw, (bytes, bytearray)) else str(raw)
            sink.feed(text)
        tail = decoder.decode(b"", final=True)
        if tail:
            sink.feed(tail)
    except Exception as exc:
        sink.record_read_error(f"{type(exc).__name__}: {exc}")
    finally:
        try:
            pipe.close()  # type: ignore[attr-defined]
        except (OSError, ValueError):
            pass


def _join_threads(threads: tuple[threading.Thread, ...], timeout_seconds: float) -> bool:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    for thread in threads:
        thread.join(timeout=max(0.0, deadline - time.monotonic()))
    return any(thread.is_alive() for thread in threads)


def collect_process_output(
    proc: subprocess.Popen[bytes],
    timeout_seconds: int,
    *,
    grace_seconds: float,
    out_sink: StreamSink,
    err_sink: StreamSink,
) -> tuple[bool, int, bool]:
    """Stream stdout/stderr concurrently into bounded sinks with orphan-kill & timeout enforcement."""
    if not isinstance(getattr(proc, "stdout", None), io.IOBase):
        try:
            out_s, err_s = proc.communicate(timeout=timeout_seconds)
            timed_out, rc = False, proc.returncode
        except subprocess.TimeoutExpired:
            out_s, err_s = _terminate_mock_process(proc, grace_seconds)
            timed_out, rc = True, 124
        out_sink.feed(_decode_maybe_bytes(out_s))
        err_sink.feed(_decode_maybe_bytes(err_s))
        return timed_out, rc, False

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
    still_alive = _join_threads((t_out, t_err), grace_seconds)
    if still_alive:
        kill_process_group(proc.pid, signal.SIGKILL)
        still_alive = _join_threads((t_out, t_err), grace_seconds)
    return timed_out, rc, still_alive
