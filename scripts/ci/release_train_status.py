#!/usr/bin/env python3
"""Public release-train status file I/O and lifecycle scope."""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import json
import os
import re
import signal
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from .owner_verdict import format_approval_blocking_reason
    from .gh_transient_retry import RateLimitExceededError
    from .release_train_promotion_isolation import CIQueueTimeoutError
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from owner_verdict import format_approval_blocking_reason
    from gh_transient_retry import RateLimitExceededError
    from release_train_promotion_isolation import CIQueueTimeoutError

DEFAULT_STATUS_FILE = "/var/lib/aimba-release-train/status.json"
MAX_LOCK_HOLD_SECONDS = 12600
NON_SUCCESS_TRAIN_STATES = frozenset({"blocked", "failed", "aborted", "interrupted"})
_MAX_VALID_PID = (1 << 31) - 1


class TrainSignalAbort(SystemExit):
    """Raised when the release train receives SIGTERM/SIGINT so context managers unwind cleanly."""

    def __init__(self, signum: int, *, state: str, message: str) -> None:
        super().__init__(128 + int(signum))
        self.signum = int(signum)
        self.train_state = str(state)
        self.message = str(message)

    def __str__(self) -> str:
        return self.message


def _is_pid_alive(pid: Any) -> bool:
    """Return True if ``pid`` is a positive int matching a live (or non-ESRCH) OS process."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if pid > _MAX_VALID_PID:
        return True
    try:
        os.kill(pid, 0)
        return True
    except OverflowError:
        return True
    except ProcessLookupError:
        return False
    except OSError as exc:
        return exc.errno != errno.ESRCH


def _reconcile_stale_running_payload(data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Return an updated aborted copy when ``data`` is a stale running status with a dead PID."""
    if str(data.get("state") or "").strip().lower() != "running":
        return None
    pid = data.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > _MAX_VALID_PID:
        return None
    if _is_pid_alive(pid):
        return None
    reconciled = dict(data)
    reconciled["state"] = "aborted"
    reconciled["phase"] = "stale_pid"
    reconciled["stale"] = True
    reconciled["error"] = _safe_error(
        f"stale running status: pid {pid} is no longer alive"
    )
    return reconciled


def is_non_success_state(state: Any) -> bool:
    """Return True when a train state represents a blocked or failed non-success outcome."""
    return str(state or "").strip().lower() in NON_SUCCESS_TRAIN_STATES


def classify_execute_outcome(
    *,
    promoted: bool,
    main_sha: str,
    last_good_sha: str,
    approval_decision: Any,
    ejected: Sequence[Any],
) -> tuple[str, bool, str]:
    """Return (state, blocked, blocking_reason) for a completed execute run."""
    if promoted:
        return "promoted", False, ""
    reasons: List[str] = []
    if approval_decision is not None and not getattr(approval_decision, "approved", False):
        reasons.append(format_approval_blocking_reason(approval_decision))
    if ejected:
        reasons.append(
            "; ".join(
                f"#{item.get('number')}: {item.get('reason', 'rejected')}"
                if isinstance(item, dict)
                else str(item)
                for item in ejected
            )
        )
    if not reasons and last_good_sha != main_sha:
        reasons.append(f"unpromoted pending changes at {last_good_sha[:12]}")
    if reasons:
        return "blocked", True, "; ".join(reasons)
    return "idle", False, ""


def status_path_for_lock(lock_file: str) -> Path:
    return Path(lock_file).parent / "status.json"


def tx_checkpoint_path_for_lock(lock_file: str) -> Path:
    lock_path = Path(lock_file)
    return lock_path.with_suffix(lock_path.suffix + ".tx.json")


def _safe_error(value: str) -> str:
    text = str(value or "")

    if re.search(
        r"(?i)\b(?:prompt|system_prompt|developer_prompt|environment|env|"
        r"environment_variables|env_vars)\s*[:=]",
        text,
    ):
        return "[REDACTED]"

    text = re.sub(
        r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]+|Bearer\s+\S+",
        "[REDACTED]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/]+@",
        r"\1[REDACTED]@",
        text,
    )
    text = re.sub(
        r"(?i)\b(Authorization[ \t]*:[ \t]*)(?:Basic|token|Bearer)[ \t]+\S+",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(
        r"(?i)\b(?:GH_TOKEN|GITHUB_TOKEN|AIMBA_[A-Z0-9_]+)\s*[=:]\s*\S+",
        "[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)\btoken\s*[=:]\s*\S+", "[REDACTED]", text)

    return text[:500]


def _int_list(values: Sequence[Any]) -> List[int]:
    result = []
    for value in values or ():
        try:
            result.append(int(value))
        except (TypeError, ValueError):
            continue
    return result


def write_train_status(
    status_path: Any,
    *,
    state: str,
    phase: str,
    today_branch: str,
    next_branch: str,
    target_sha: str = "",
    accepted_prs: Sequence[Any] = (),
    ejected_prs: Sequence[Any] = (),
    error: str = "",
    started_at: str = "",
    pid: Optional[int] = None,
) -> bool:
    path = Path(status_path)
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    ejected = []
    for item in ejected_prs or ():
        if isinstance(item, dict):
            try:
                ejected.append({
                    "number": int(item["number"]),
                    "reason": _safe_error(item.get("reason") or "")[:200],
                })
            except (KeyError, TypeError, ValueError):
                continue
        else:
            try:
                ejected.append(int(item))
            except (TypeError, ValueError):
                continue

    payload = {
        "schema_version": 1,
        "state": str(state),
        "phase": str(phase),
        "today_branch": str(today_branch),
        "next_branch": str(next_branch),
        "target_sha": str(target_sha),
        "accepted_prs": _int_list(accepted_prs),
        "ejected_prs": ejected,
        "error": _safe_error(error),
        "started_at": str(started_at),
        "updated_at": now,
        "pid": int(pid if pid is not None else os.getpid()),
    }

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with _status_io_lock(path):
            _atomic_write_json_unlocked(path, payload)
        return True
    except Exception:
        return False


def _atomic_write_json_unlocked(path: Path, payload: Dict[str, Any]) -> None:
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix=".release-status-", dir=str(path.parent))
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except Exception:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise


@contextlib.contextmanager
def _status_io_lock(status_path: Path):
    """Serialize status.json replace and stale-PID reconciliation via a companion flock."""
    lock_path = status_path.parent / f".{status_path.name}.lock"
    lock_fd = -1
    try:
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def read_train_status(
    status_path: Any,
    *,
    check_pid: bool = True,
    reconcile_stale: bool = False,
) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(status_path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
    except Exception:
        return None
    if check_pid:
        reconciled = _reconcile_stale_running_payload(data)
        if reconciled is not None:
            if reconcile_stale:
                path = Path(status_path)
                try:
                    with _status_io_lock(path):
                        live = json.loads(path.read_text(encoding="utf-8"))
                        if not isinstance(live, dict):
                            return None
                        live_rec = _reconcile_stale_running_payload(live)
                        if live_rec is None:
                            return live
                        raw_pid = live.get("pid")
                        saved_pid = int(raw_pid) if raw_pid is not None and not isinstance(raw_pid, bool) else None
                        payload = {
                            "schema_version": 1,
                            "state": "aborted",
                            "phase": "stale_pid",
                            "today_branch": str(live.get("today_branch") or ""),
                            "next_branch": str(live.get("next_branch") or ""),
                            "target_sha": str(live.get("target_sha") or ""),
                            "accepted_prs": _int_list(live.get("accepted_prs") or ()),
                            "ejected_prs": live.get("ejected_prs") or [],
                            "error": live_rec["error"],
                            "started_at": str(live.get("started_at") or ""),
                            "updated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                            "pid": int(saved_pid if saved_pid is not None else os.getpid()),
                        }
                        _atomic_write_json_unlocked(path, payload)
                        return live_rec
                except Exception:
                    return reconciled
            return reconciled
    return data


class _TrainStatusScope:
    def __init__(
        self,
        lock_file: str,
        dry_run: bool,
        status_file: Optional[str] = None,
    ):
        self.path = (
            Path(status_file)
            if status_file
            else status_path_for_lock(lock_file)
        )
        self.dry_run = dry_run
        self.running = False
        self.finished = False
        self.today = ""
        self.next = ""
        self.started = ""
        self.final: Dict[str, Any] = {}
        self._prev_handlers: Dict[int, Any] = {}
        self._signal_handling = False

    def _restore_signal_handlers(self) -> None:
        for sig, prev in list(self._prev_handlers.items()):
            try:
                signal.signal(sig, prev)
            except Exception:
                pass
        self._prev_handlers.clear()

    def _handle_signal(self, signum: int, _frame: Any) -> None:
        if self._signal_handling:
            return
        self._signal_handling = True
        state = "interrupted" if signum == signal.SIGINT else "aborted"
        try:
            sig_name = signal.Signals(signum).name
        except ValueError:
            sig_name = f"SIG{signum}"
        verb = "interrupted" if state == "interrupted" else "terminated"
        err_msg = f"{verb} by signal {sig_name} ({signum})"
        if not self.dry_run and self.running:
            # Defer disk I/O and flock acquisition to __exit__ so any in-flight
            # _status_io_lock on the interrupted main thread unwinds and releases
            # its flock cleanly before terminal state persistence (no self-deadlock).
            self.final = {"state": state, "phase": state, "error": err_msg}
            self.finished = True
        self._restore_signal_handlers()
        raise TrainSignalAbort(signum, state=state, message=err_msg)

    def reconcile_stale(self) -> Optional[Dict[str, Any]]:
        """Reconcile a dead-PID running status on disk (call after acquiring the train flock)."""
        if self.dry_run:
            return None
        return read_train_status(self.path, check_pid=True, reconcile_stale=True)

    def mark_running(
        self,
        today_branch: str,
        next_branch: str,
        phase: str = "started",
    ) -> None:
        if self.dry_run:
            return

        self.today = today_branch
        self.next = next_branch
        self.started = dt.datetime.now(dt.timezone.utc).isoformat()
        self.running = True

        write_train_status(
            self.path,
            state="running",
            phase=phase,
            today_branch=self.today,
            next_branch=self.next,
            started_at=self.started,
        )

    def mark_finished(
        self,
        *,
        state: str,
        phase: str,
        target_sha: str = "",
        accepted_prs: Sequence[Any] = (),
        ejected_prs: Sequence[Any] = (),
        error: str = "",
    ) -> None:
        if self.dry_run or not self.running:
            return

        self.final = {
            "state": state,
            "phase": phase,
            "target_sha": target_sha,
            "accepted_prs": accepted_prs,
            "ejected_prs": ejected_prs,
            "error": error,
        }
        self.finished = True

    def __enter__(self) -> "_TrainStatusScope":
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    self._prev_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, self._handle_signal)
                except (OSError, ValueError):
                    pass
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        prev_sigmask = None
        pending_sig: Optional[TrainSignalAbort] = None
        try:
            try:
                if hasattr(signal, "pthread_sigmask") and threading.current_thread() is threading.main_thread():
                    prev_sigmask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
            except TrainSignalAbort as sig_exc:
                pending_sig = sig_exc
                if hasattr(signal, "pthread_sigmask") and threading.current_thread() is threading.main_thread():
                    try:
                        prev_sigmask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT})
                    except (OSError, ValueError):
                        prev_sigmask = None
            except (OSError, ValueError):
                prev_sigmask = None
            if self.dry_run or not self.running:
                if pending_sig is not None:
                    raise pending_sig
                return False
            active_exc = pending_sig if pending_sig is not None else exc
            if active_exc is not None:
                exc_state = str(getattr(active_exc, "train_state", "") or "").strip()
                if not exc_state:
                    if isinstance(active_exc, KeyboardInterrupt):
                        exc_state = "interrupted"
                    elif isinstance(active_exc, (CIQueueTimeoutError, RateLimitExceededError)):
                        exc_state = "blocked"
                    else:
                        exc_state = "failed"
                final = {"state": exc_state, "phase": exc_state, "error": str(active_exc)}
            elif self.finished:
                final = self.final
            else:
                return False
            try:
                write_train_status(
                    self.path, today_branch=self.today, next_branch=self.next, started_at=self.started, **final
                )
            except Exception:
                pass
            if pending_sig is not None:
                raise pending_sig
        finally:
            self._restore_signal_handlers()
            if prev_sigmask is not None:
                try:
                    signal.pthread_sigmask(signal.SIG_SETMASK, prev_sigmask)
                except (OSError, ValueError):
                    pass
        return False


def train_status_scope(
    lock_file: str,
    *,
    dry_run: bool = False,
    status_file: Optional[str] = None,
) -> _TrainStatusScope:
    return _TrainStatusScope(lock_file, dry_run, status_file=status_file)
