#!/usr/bin/env python3
"""Public release-train status and read-only PR boarding preflight."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from .gh_transient_retry import is_not_found_error, run_with_transient_retry
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from gh_transient_retry import is_not_found_error, run_with_transient_retry

DEFAULT_STATUS_FILE = "/var/lib/aimba-release-train/status.json"
MAX_LOCK_HOLD_SECONDS = 5400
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
        reasons.append(str(getattr(approval_decision, "reason", "") or "owner approval denied"))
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
                exc_state = str(getattr(active_exc, "train_state", "") or "").strip() or (
                    "interrupted" if isinstance(active_exc, KeyboardInterrupt) else "failed"
                )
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


def classify_train_state(
    *,
    today_branch: str,
    next_branch: str,
    promoted_today: bool = False,
    today_branch_locked: Optional[bool],
    staging_branch_active: bool,
    local_status: Optional[Dict[str, Any]] = None,
    now: Optional[dt.datetime] = None,
    today_branch_exists: bool = True,
    today_branch_protected: bool = True,
    recovery_pending: bool = False,
) -> Dict[str, Any]:
    """Classify integration state (fail-closed when protection is missing or indeterminate).

    ``promoted_today`` is retained for caller compatibility; same-day multi-promotion
    keeps ``today_branch`` active regardless of tag presence.
    """
    local_running = (
        isinstance(local_status, dict)
        and local_status.get("state") == "running"
    )

    if local_running:
        pid = local_status.get("pid")
        if pid is not None:
            local_running = _is_pid_alive(pid)

    if local_running:
        updated_at = local_status.get("updated_at")
        if isinstance(updated_at, str) and updated_at.strip():
            try:
                updated_dt = dt.datetime.fromisoformat(
                    updated_at.strip().replace("Z", "+00:00")
                )
                if updated_dt.tzinfo is None:
                    updated_dt = updated_dt.replace(tzinfo=dt.timezone.utc)

                ref_now = now or dt.datetime.now(dt.timezone.utc)
                if ref_now.tzinfo is None:
                    ref_now = ref_now.replace(tzinfo=dt.timezone.utc)

                local_running = (
                    (ref_now - updated_dt).total_seconds()
                    <= MAX_LOCK_HOLD_SECONDS
                )
            except (TypeError, ValueError, OverflowError):
                local_running = False

    running = staging_branch_active or local_running

    if running:
        state = "TRAIN_RUNNING"
        active = None
        reason = "Release train is running; wait for it to finish."
    elif recovery_pending:
        state = "RECOVERY_PENDING"
        active = None
        reason = "Unfinished Phase 2 transaction checkpoint (.tx.json) is pending recovery; wait for recovery to complete."
    elif not today_branch_exists:
        state = "WAITING_PRIOR_RELEASE"
        active = None
        reason = f"Today's integration branch {today_branch} does not exist yet; wait for prior release promotion."
    elif not today_branch_protected or not isinstance(today_branch_locked, bool):
        state = "PROTECTION_MISSING"
        active = None
        reason = (
            f"Today's integration branch {today_branch} lacks verifiable branch "
            "protection; refusing to open for integration (fail-closed)."
        )
    elif not today_branch_locked:
        state = "OPEN_FOR_INTEGRATION"
        active = today_branch
        reason = "Today's integration branch is open."
    else:
        state = "LOCKED_UNEXPECTED"
        active = None
        reason = "Today's branch is locked while the release train is not running."

    return {
        "train_status": state,
        "active_integration_branch": active,
        "reason": reason,
        "today_branch": today_branch,
        "next_branch": next_branch,
    }


def _labels(pr: Dict[str, Any]) -> List[str]:
    return [
        str(item.get("name") if isinstance(item, dict) else item)
        for item in (pr.get("labels") or [])
    ]


def _comments(pr: Dict[str, Any]) -> List[str]:
    return [
        str(item.get("body") or "") if isinstance(item, dict) else str(item)
        for item in (pr.get("comments") or [])
    ]


def evaluate_pr_boarding(
    pr_data: Dict[str, Any],
    *,
    train_state: Dict[str, Any],
    required_checks: Sequence[str],
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    require_ready_label: bool = False,
) -> Dict[str, Any]:
    import release_train as rt

    number = pr_data.get("number")
    head = str(pr_data.get("head_sha") or pr_data.get("headRefOid") or "")
    base = str(pr_data.get("base_branch") or pr_data.get("baseRefName") or "")
    state = str(pr_data.get("state") or "").lower()
    draft = bool(pr_data.get("is_draft", pr_data.get("isDraft", False)))

    labels = _labels(pr_data)
    comments = _comments(pr_data)
    expected = train_state.get("active_integration_branch")
    reasons: List[str] = []
    verdict_checks: List[Dict[str, Any]] = []

    train = train_state.get("train_status")

    if train != "OPEN_FOR_INTEGRATION":
        reasons.append(f"Train state blocks boarding: {train}.")

    if state != "open":
        reasons.append(f"PR state must be open (found {state or 'unknown'}).")

    if draft:
        reasons.append("Draft PR cannot board.")

    allowed_bases = (
        {"main", expected} if expected else {"main"}
    )
    if expected is not None and base not in allowed_bases:
        reasons.append(
            f"Base branch mismatch: expected {expected!r}, found {base!r}."
        )

    blocked = sorted(set(labels).intersection(rt.BLOCKING_LABELS))
    if blocked:
        reasons.append("Blocking labels: " + ", ".join(blocked))

    if require_ready_label and rt.READY_LABEL not in labels:
        reasons.append(f"Missing required label {rt.READY_LABEL}.")

    checks_status, checks_detail = rt.evaluate_checks(
        pr_data.get("check_runs") or [],
        required=required_checks,
    )
    if checks_status != "SUCCESS":
        reasons.append(
            f"Required CI checks are {checks_status}: "
            + ", ".join(checks_detail)
        )

    evidence_ok, evidence_reason = rt.verify_review_evidence(
        comments, head
    )

    evidence_obj = None
    if evidence_ok:
        for body in reversed(comments):
            for match in rt.REVIEW_EVIDENCE_RE.finditer(body or ""):
                try:
                    candidate = json.loads(match.group(1))
                except (ValueError, TypeError):
                    continue

                if not isinstance(candidate, dict):
                    continue

                ev_sha = str(candidate.get("head_sha") or "").strip()
                if (
                    ev_sha
                    and len(ev_sha) >= 12
                    and (head.startswith(ev_sha) or ev_sha == head)
                ):
                    evidence_obj = candidate
                    break

            if evidence_obj is not None:
                break

    if not evidence_ok:
        reasons.append("Review evidence invalid: " + evidence_reason)
    elif evidence_obj is not None:
        for role in ("reviewer_1_reply", "reviewer_2_reply"):
            reply = evidence_obj.get(role)
            if isinstance(reply, str) and reply.strip():
                ok, reason = rt.parse_strict_final_verdict(reply)
                verdict_checks.append({
                    "role": role,
                    "ok": ok,
                    "reason": reason,
                })
                if not ok:
                    reasons.append(
                        f"{role} strict verdict rejected: {reason}"
                    )

    if not evidence_ok and any(
        "<!-- AIMBA_REVIEW_EVIDENCE:" in body
        and not rt.REVIEW_EVIDENCE_RE.search(body)
        for body in comments
    ):
        reasons.append(
            "AIMBA_REVIEW_EVIDENCE must be a single-line JSON comment."
        )

    # Select exactly one action using deterministic blocker priority.
    if train == "TRAIN_RUNNING":
        next_action = "Wait for the release train to finish, then rerun preflight."
    elif train == "RECOVERY_PENDING":
        next_action = "Wait for pending Phase 2 recovery to finish, then rerun preflight."
    elif train == "WAITING_PRIOR_RELEASE":
        next_action = "Wait for the prior release branch to finish promoting and today's branch to open, then rerun preflight."
    elif train == "PROTECTION_MISSING":
        today_name = train_state.get("today_branch") or "today's integration branch"
        next_action = f"Reconcile branch protection on {today_name}, then rerun preflight."
    elif train == "LOCKED_UNEXPECTED":
        next_action = "Resolve the unexpected branch lock, then rerun preflight."
    elif state != "open":
        next_action = f"Reopen PR #{number}, then rerun preflight."
    elif draft:
        next_action = f"Mark PR #{number} ready for review, then rerun preflight."
    elif expected is not None and base not in allowed_bases:
        next_action = (
            f"Run: gh api -X PATCH repos/{repo}/pulls/{number} "
            f"-f base={expected}"
        )
    elif blocked:
        next_action = (
            "Resolve the blocking labels: " + ", ".join(blocked)
            + ", then rerun preflight."
        )
    elif checks_status != "SUCCESS":
        next_action = (
            "Fix or wait for all six required CI checks to complete successfully, "
            "then rerun preflight."
        )
    elif not evidence_ok or any(not item["ok"] for item in verdict_checks):
        next_action = (
            "Post a valid single-line AIMBA_REVIEW_EVIDENCE JSON comment "
            "and ensure both reviewer replies have strict APPROVE verdicts, "
            "then rerun preflight."
        )
    elif require_ready_label and rt.READY_LABEL not in labels:
        next_action = (
            f"Add the {rt.READY_LABEL} label to PR #{number}, then rerun preflight."
        )
    elif reasons:
        next_action = "Resolve the remaining blocking reasons, then rerun preflight."
    else:
        if base == "main" and expected:
            next_action = (
                f"PR is eligible to board the 22:00 CST release train. "
                f"For daytime integration, optionally run: gh api -X PATCH repos/{repo}/pulls/{number} -f base={expected}"
            )
        else:
            next_action = "PR is ready to board the release train."

    eligible = not reasons

    return {
        "eligible": eligible,
        "pr_number": number,
        "head_sha": head,
        "base_branch": base,
        "expected_base_branch": expected,
        "train_status": train,
        "checks_status": checks_status,
        "checks_detail": checks_detail,
        "review_evidence_ok": evidence_ok,
        "review_evidence_reason": evidence_reason,
        "provenance_verified": False,
        "verdict_checks": verdict_checks,
        "blocking_reasons": reasons,
        "next_action": next_action,
    }


def _gh_api(path: str, *, paginate: bool = False) -> Any:
    command = ["gh", "api"]
    if paginate:
        command.extend(["--paginate", "--slurp"])
    command.append(path)

    def _run_once() -> Any:
        proc = subprocess.run(
            command,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode:
            raise RuntimeError(
                f"gh api failed ({proc.returncode}): {_safe_error(proc.stderr)}"
            )
        return json.loads(proc.stdout)

    return run_with_transient_retry(_run_once, sleep_fn=time.sleep)


def _gh_optional(path: str) -> Optional[Any]:
    try:
        return _gh_api(path)
    except Exception as exc:
        if is_not_found_error(str(exc)):
            return None
        raise


def run_preflight(
    repo: str,
    *,
    pr_number: Optional[int] = None,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
    status_file: Optional[str] = None,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    import release_train as rt

    today, nxt = rt.daily_release_branches(now)
    tag = rt.daily_release_tag(now)

    local_path = (
        Path(status_file)
        if status_file
        else status_path_for_lock(lock_file)
    )
    local = read_train_status(local_path)

    default_path = Path(DEFAULT_STATUS_FILE)
    if (
        local is None
        and not status_file
        and local_path != default_path
    ):
        fallback = read_train_status(default_path)
        if fallback is not None:
            local = fallback
            local_path = default_path

    tx_path = tx_checkpoint_path_for_lock(lock_file)
    try:
        os.stat(tx_path)
    except FileNotFoundError:
        recovery_pending = False
    except OSError:
        recovery_pending = True
    else:
        recovery_pending = True

    tag_ref = _gh_optional(f"repos/{repo}/git/ref/tags/{tag}")
    protection = _gh_optional(
        f"repos/{repo}/branches/"
        f"{urllib.parse.quote(today, safe='')}/protection"
    )
    if protection is not None:
        today_exists = True
    else:
        today_ref = _gh_optional(
            f"repos/{repo}/git/ref/heads/{urllib.parse.quote(today, safe='/')}"
        )
        today_exists = today_ref is not None
    refs = _gh_api(
        f"repos/{repo}/git/matching-refs/heads/release-staging/"
    )

    expected_staging_refs = {
        f"refs/heads/{today.replace('release/', 'release-staging/', 1)}",
        f"refs/heads/{nxt.replace('release/', 'release-staging/', 1)}",
    }
    staging_active = any(
        isinstance(ref, dict) and ref.get("ref") in expected_staging_refs
        for ref in (refs or [])
    )

    # GitHub returns lock_branch as {"enabled": bool} (or bool in tests).
    # Missing or unreadable protection on an existing branch MUST fail closed.
    today_protected = False
    locked: Optional[bool] = None
    if isinstance(protection, dict):
        lb = protection.get("lock_branch")
        if isinstance(lb, dict) and isinstance(lb.get("enabled"), bool):
            today_protected = True
            locked = lb["enabled"]
        elif isinstance(lb, bool):
            today_protected = True
            locked = lb

    train = classify_train_state(
        today_branch=today,
        next_branch=nxt,
        promoted_today=tag_ref is not None,
        today_branch_locked=locked,
        staging_branch_active=staging_active,
        local_status=local,
        now=now,
        today_branch_exists=today_exists,
        today_branch_protected=today_protected,
        recovery_pending=recovery_pending,
    )

    result: Dict[str, Any] = {
        "repo": repo,
        "tag": tag,
        **train,
        "status_file": str(local_path),
        "local_status": local,
    }

    if pr_number is not None:
        pr = _gh_api(f"repos/{repo}/pulls/{int(pr_number)}")
        comments = _gh_api(
            f"repos/{repo}/issues/{int(pr_number)}/comments?per_page=100",
            paginate=True,
        )
        sha = str(pr.get("head", {}).get("sha") or "")
        checks = _gh_api(
            f"repos/{repo}/commits/{sha}/check-runs?per_page=100",
            paginate=True,
        )

        comment_pages = (
            comments
            if isinstance(comments, list)
            else []
        )
        flattened_comments = []
        for page in comment_pages:
            if isinstance(page, list):
                flattened_comments.extend(page)
            else:
                flattened_comments.append(page)

        check_pages = checks if isinstance(checks, list) else [checks]
        merged_check_runs = []
        for page in check_pages:
            if isinstance(page, dict):
                runs = page.get("check_runs") or []
                if isinstance(runs, list):
                    merged_check_runs.extend(runs)

        pr_data = {
            "number": pr.get("number"),
            "head_sha": sha,
            "base_branch": pr.get("base", {}).get("ref"),
            "state": pr.get("state"),
            "is_draft": pr.get("draft"),
            "labels": pr.get("labels") or [],
            "comments": flattened_comments,
            "check_runs": merged_check_runs,
        }

        result["boarding"] = evaluate_pr_boarding(
            pr_data,
            train_state=train,
            required_checks=rt.load_required_checks(),
            repo=repo,
        )
        result["eligible"] = result["boarding"]["eligible"]

    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only release train status/preflight"
    )
    parser.add_argument(
        "--repo",
        default="oahcom/AiMemoryBrainArchitecture",
    )
    parser.add_argument("--pr", type=int, default=None)
    parser.add_argument(
        "--lock-file",
        default="/var/lib/aimba-release-train/release-train.lock",
    )
    parser.add_argument("--status-file", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        result = run_preflight(
            args.repo,
            pr_number=args.pr,
            lock_file=args.lock_file,
            status_file=args.status_file,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return int(
            args.pr is not None and not result.get("eligible", False)
        )
    except Exception as exc:
        print(json.dumps(
            {"error": _safe_error(str(exc))},
            ensure_ascii=False,
            indent=2,
        ))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
