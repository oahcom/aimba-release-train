"""Isolated git worktree pool with WAL tombstone crash recovery and startup idempotent GC.

Key invariants:
- Detached worktrees only (`git worktree add --detach`), zero local refs/heads/* contention.
- All git invocations carry `-c gc.auto=0 -c maintenance.auto=false -c fetch.writeCommitGraph=false`.
- Short critical section (`_git_meta_lock`) wraps only `worktree add/remove/prune`; replay
  and remote push run lock-free in parallel across lanes.
- Write-Ahead Log (WAL) tombstones under `<state_dir>/pending-cleanup/<run_id>.json` record
  `(pid, proc_starttime_ticks, invocation_id, worktree_paths, tmp_dirs, remote_branches)`
  BEFORE creating worktrees or pushing remote branches, enabling 100% idempotent recovery
  after SIGKILL / OOM / power loss without misdeleting live or foreign-SHA branches.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_worktree_pool", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_worktree_pool", sys.modules[__name__])

try:
    from scripts.ci.release_train_signal_guard import ShutdownSignalGuard, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from release_train_signal_guard import ShutdownSignalGuard, run_cancellable_subprocess  # type: ignore[no-redef]

DEFAULT_PENDING_CLEANUP_SUBDIR = "pending-cleanup"
_DEFAULT_STATE_DIR = "/var/lib/aimba-release-train"
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_FORBIDDEN_BRANCH_CHARS_RE = re.compile(r"[\x00-\x20\x7f~^:?*\[\]\\]")

SAFE_GIT_CONFIG_FLAGS: Tuple[str, ...] = (
    "-c", "gc.auto=0",
    "-c", "maintenance.auto=false",
    "-c", "fetch.writeCommitGraph=false",
)


def _is_safe_token(value: str) -> bool:
    return bool(_SAFE_TOKEN_RE.fullmatch(value)) and ".." not in value and value not in (".", "..")


def _is_safe_remote_branch(branch: str) -> bool:
    if not isinstance(branch, str):
        return False
    b = branch.strip()
    if not b or b != branch or b.startswith("-") or b.startswith("/") or b.endswith("/") or b.endswith("."):
        return False
    if ".." in b or "//" in b or "@{" in b:
        return False
    if _FORBIDDEN_BRANCH_CHARS_RE.search(b):
        return False
    return True


def _is_safe_deletable_dir(path: Path) -> bool:
    raw = str(path).strip()
    if not raw or raw in ("/", ".", ".."):
        return False
    if path.is_symlink():
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    if resolved == resolved.parent:
        return False
    return True


def read_proc_starttime_ticks(pid: int) -> Optional[int]:
    """Read Linux `/proc/<pid>/stat` field 22 (starttime in clock ticks) to guard against PID reuse."""
    if os.name != "posix" or pid <= 0:
        return None
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19], 10)
    except ValueError:
        return None


def is_process_instance_alive(pid: int, starttime_ticks: Optional[int]) -> bool:
    """Return True iff `pid` is alive AND (when known on Linux) matches `starttime_ticks`."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False
    if starttime_ticks is not None and os.name == "posix" and Path("/proc").is_dir():
        cur_start = read_proc_starttime_ticks(pid)
        if cur_start is None:
            return False
        return cur_start == starttime_ticks
    return True


def current_invocation_prefix(invocation_id: Optional[str] = None) -> str:
    raw = (invocation_id if invocation_id is not None else os.environ.get("INVOCATION_ID", "")).strip()
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", raw)[:8]
    return cleaned or "local"


def resolve_pending_cleanup_dir(
    pending_dir: Optional[Path] = None,
    *,
    lock_file: Optional[str | Path] = None,
) -> Path:
    if pending_dir is not None:
        return Path(pending_dir)
    state_dir = (
        (os.environ.get("AIMBA_RELEASE_TRAIN_STATE_DIR") or "").strip()
        or (os.environ.get("AIMBA_STATE_DIR") or "").strip()
    )
    if state_dir:
        return Path(state_dir) / DEFAULT_PENDING_CLEANUP_SUBDIR
    if lock_file is not None and str(lock_file).strip():
        return Path(str(lock_file).strip()).parent / DEFAULT_PENDING_CLEANUP_SUBDIR
    return Path(_DEFAULT_STATE_DIR) / DEFAULT_PENDING_CLEANUP_SUBDIR


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".wal_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, sort_keys=True, ensure_ascii=False)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _build_uncancellable_git_env() -> Dict[str, str]:
    try:
        from scripts.ci.release_train_github import build_github_git_env
    except ImportError:  # pragma: no cover
        from release_train_github import build_github_git_env  # type: ignore[no-redef]
    tok: Optional[str] = None
    if not (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip():
        try:
            gh_p = subprocess.run(["gh", "auth", "token"], text=True, capture_output=True, check=False, timeout=5)
            if gh_p.returncode == 0 and gh_p.stdout.strip():
                tok = gh_p.stdout.strip()
        except (subprocess.SubprocessError, OSError):
            pass
    env = build_github_git_env(token=tok)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _run_git_uncancellable(repo_dir: str, args: Sequence[str], *, timeout: int = 30) -> Optional[subprocess.CompletedProcess[str]]:
    try:
        return subprocess.run(
            ["git", *SAFE_GIT_CONFIG_FLAGS, *args],
            cwd=repo_dir,
            env=_build_uncancellable_git_env(),
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None


class CleanupWAL:
    """Per-run Write-Ahead Log tombstone for crash-safe worktree & remote branch GC."""

    def __init__(
        self,
        pending_dir: Path,
        *,
        run_id: Optional[str] = None,
        repo_dir: Optional[str] = None,
        tmp_dir: Optional[str] = None,
        invocation_id: Optional[str] = None,
    ) -> None:
        resolved_run_id = run_id if run_id is not None else uuid.uuid4().hex[:12]
        if not isinstance(resolved_run_id, str) or not _is_safe_token(resolved_run_id):
            raise ValueError(f"invalid WAL run_id: {run_id!r}")
        self.pending_dir = Path(pending_dir)
        self.run_id = resolved_run_id
        self.pid = os.getpid()
        self.starttime_ticks = read_proc_starttime_ticks(self.pid)
        self.invocation_id = (invocation_id if invocation_id is not None else os.environ.get("INVOCATION_ID", "")).strip()
        self.repo_dir = str(repo_dir or "")
        self.tmp_dir = str(tmp_dir or "")
        self.path = self.pending_dir / f"{self.run_id}.json"
        self._lock = threading.Lock()
        self._worktree_paths: List[str] = []
        self._remote_branches: Dict[str, str] = {}
        self._tmp_dir_tracked = False

    def _flush_locked(self) -> None:
        payload = {
            "version": 1,
            "run_id": self.run_id,
            "pid": self.pid,
            "proc_starttime_ticks": self.starttime_ticks,
            "invocation_id": self.invocation_id,
            "repo_dir": self.repo_dir,
            "tmp_dir": self.tmp_dir,
            "worktree_paths": list(self._worktree_paths),
            "remote_branches": dict(self._remote_branches),
        }
        _atomic_write_json(self.path, payload)

    def record_worktree(self, wt_path: Path | str) -> None:
        norm = str(wt_path)
        with self._lock:
            if norm not in self._worktree_paths:
                self._worktree_paths.append(norm)
            self._flush_locked()

    def clear_worktree(self, wt_path: Path | str) -> None:
        norm = str(wt_path)
        with self._lock:
            if norm in self._worktree_paths:
                self._worktree_paths.remove(norm)
                self._flush_locked()

    def record_remote_branch(self, branch: str, expected_sha: str) -> None:
        clean_sha = str(expected_sha or "").strip().lower()
        if not _is_safe_remote_branch(branch) or not _HEX40_RE.fullmatch(clean_sha):
            raise ValueError(f"invalid WAL remote branch entry: branch={branch!r}, sha={expected_sha!r}")
        with self._lock:
            self._remote_branches[branch] = clean_sha
            self._flush_locked()

    def clear_remote_branch(self, branch: str) -> None:
        with self._lock:
            if branch in self._remote_branches:
                self._remote_branches.pop(branch, None)
                self._flush_locked()

    def record_tmp_dir(self, tmp_dir: Path | str) -> None:
        norm = str(tmp_dir or "").strip()
        if not norm:
            raise ValueError("invalid WAL tmp_dir: empty")
        with self._lock:
            self.tmp_dir = norm
            self._tmp_dir_tracked = True
            self._flush_locked()

    def clear_tmp_dir(self) -> None:
        with self._lock:
            if self._tmp_dir_tracked or self.tmp_dir:
                self.tmp_dir = ""
                self._tmp_dir_tracked = False
                self._flush_locked()

    def finalize_if_empty(self) -> bool:
        with self._lock:
            if self._worktree_paths or self._remote_branches or (self._tmp_dir_tracked and self.tmp_dir):
                self._flush_locked()
                return False
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            return True


@dataclass(frozen=True)
class WorktreeLease:
    lane_id: str
    path: Path
    base_sha: str


class WorktreePool:
    """Manages detached git worktrees under a controlled root with short metadata locking."""

    def __init__(
        self,
        repo_dir: str | Path,
        worktree_root: str | Path,
        *,
        wal: Optional[CleanupWAL] = None,
        guard: Optional[ShutdownSignalGuard] = None,
        invocation_id: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> None:
        resolved_run_id = run_id if run_id is not None else (wal.run_id if wal is not None else uuid.uuid4().hex[:10])
        if not isinstance(resolved_run_id, str) or not _is_safe_token(resolved_run_id):
            raise ValueError(f"invalid worktree run_id: {run_id!r}")
        self.repo_dir = str(repo_dir)
        self.worktree_root = Path(worktree_root)
        self.wal = wal
        self.guard = guard
        self.inv_prefix = current_invocation_prefix(invocation_id)
        self.run_id = resolved_run_id
        self._git_meta_lock = threading.Lock()
        self._active: Dict[str, WorktreeLease] = {}

    def _run_git_meta(self, args: Sequence[str], *, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
        return run_cancellable_subprocess(
            ["git", *SAFE_GIT_CONFIG_FLAGS, *args],
            cwd=self.repo_dir,
            timeout=timeout,
            guard=self.guard,
        )

    def _rollback_failed_add_locked(self, wt_path: Path) -> None:
        _run_git_uncancellable(self.repo_dir, ["worktree", "remove", "--force", str(wt_path)], timeout=20)
        if wt_path.exists() and not wt_path.is_symlink():
            shutil.rmtree(wt_path, ignore_errors=True)
        _run_git_uncancellable(self.repo_dir, ["worktree", "prune", "--expire=now"], timeout=20)
        if not wt_path.exists() and self.wal is not None:
            self.wal.clear_worktree(wt_path)

    def acquire_worktree(self, lane_id: str, base_sha: str) -> WorktreeLease:
        clean_lane = str(lane_id or "").strip()
        if not _is_safe_token(clean_lane):
            raise ValueError(f"invalid worktree lane_id: {lane_id!r}")
        clean_sha = str(base_sha or "").strip().lower()
        if not _HEX40_RE.fullmatch(clean_sha):
            raise ValueError(f"invalid worktree base_sha: {base_sha!r}")

        self.worktree_root.mkdir(parents=True, exist_ok=True)
        wt_name = f"wt-{self.inv_prefix}-{self.run_id}-{clean_lane}-{uuid.uuid4().hex[:6]}"
        wt_path = self.worktree_root / wt_name

        if self.wal is not None:
            self.wal.record_worktree(wt_path)

        with self._git_meta_lock:
            try:
                proc = self._run_git_meta(["worktree", "add", "--detach", str(wt_path), clean_sha])
            except BaseException:
                self._rollback_failed_add_locked(wt_path)
                raise
            if proc.returncode != 0:
                self._rollback_failed_add_locked(wt_path)
                raise RuntimeError(
                    f"Fail-Closed: git worktree add failed for lane={clean_lane}: {proc.stderr.strip()}"
                )
            lease = WorktreeLease(lane_id=clean_lane, path=wt_path, base_sha=clean_sha)
            self._active[str(wt_path)] = lease
            return lease

    def release_worktree(self, lease: WorktreeLease) -> bool:
        wt_key = str(lease.path)
        with self._git_meta_lock:
            proc = _run_git_uncancellable(self.repo_dir, ["worktree", "remove", "--force", wt_key], timeout=30)
            removed = proc is not None and proc.returncode == 0
            if lease.path.exists() and not lease.path.is_symlink():
                shutil.rmtree(lease.path, ignore_errors=True)
            _run_git_uncancellable(self.repo_dir, ["worktree", "prune", "--expire=now"], timeout=30)
            self._active.pop(wt_key, None)
            cleaned = not lease.path.exists()
            if cleaned and self.wal is not None:
                self.wal.clear_worktree(lease.path)
            return removed or cleaned

    def cleanup_all(self) -> bool:
        with self._git_meta_lock:
            leases = list(self._active.values())
        all_ok = True
        for lease in leases:
            if not self.release_worktree(lease):
                all_ok = False
        with self._git_meta_lock:
            _run_git_uncancellable(self.repo_dir, ["worktree", "prune", "--expire=now"], timeout=30)
        return all_ok


@dataclass(frozen=True)
class StartupGCReport:
    processed_wals: int
    removed_worktrees: Tuple[str, ...]
    removed_tmp_dirs: Tuple[str, ...]
    deleted_remote_branches: Tuple[str, ...]
    skipped_live_wals: Tuple[str, ...]
    failed_items: Tuple[str, ...]


def _delete_remote_branch_with_lease(
    repo_dir: str,
    branch: str,
    expected_sha: str,
    git_remote_fn: Optional[Callable[[Sequence[str], str], str]] = None,
) -> Tuple[bool, str]:
    """Delete a remote staging branch ONLY if its exact live remote SHA matches expected_sha."""
    if not _is_safe_remote_branch(branch):
        return False, f"invalid_branch:{branch!r}"
    clean_expected = str(expected_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean_expected):
        return False, f"invalid_expected_sha:{expected_sha!r}"

    target_ref = f"refs/heads/{branch}"
    if git_remote_fn is not None:
        try:
            ls_out = git_remote_fn(["ls-remote", "--heads", "origin", target_ref], repo_dir)
        except Exception as exc:
            return False, f"ls-remote error: {exc}"
    else:
        proc = _run_git_uncancellable(repo_dir, ["ls-remote", "--heads", "origin", target_ref], timeout=15)
        if proc is None:
            return False, "ls-remote timeout_or_oserror"
        if proc.returncode != 0:
            return False, f"ls-remote failed: {proc.stderr.strip()}"
        ls_out = proc.stdout

    matched_shas: List[str] = []
    for line in (ls_out or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and parts[1] == target_ref:
            matched_shas.append(parts[0].lower())
    if not matched_shas:
        return True, "already_absent"
    if len(matched_shas) != 1 or matched_shas[0] != clean_expected:
        return False, f"lease_mismatch: remote={matched_shas[0][:12]} expected={clean_expected[:12]}"

    push_args = [
        "push",
        f"--force-with-lease={target_ref}:{clean_expected}",
        "origin",
        f":{target_ref}",
    ]
    if git_remote_fn is not None:
        try:
            git_remote_fn(push_args, repo_dir)
            return True, "deleted"
        except Exception as exc:
            return False, str(exc)
    proc = _run_git_uncancellable(repo_dir, push_args, timeout=20)
    if proc is None:
        return False, "push timeout_or_oserror"
    if proc.returncode != 0:
        return False, proc.stderr.strip() or f"push rc={proc.returncode}"
    return True, "deleted"


def _parse_wal_record(wal_file: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    try:
        data = json.loads(wal_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None, f"bad_wal:{wal_file.name}:not_a_dict"
        raw_pid = data.get("pid", 0)
        if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) or raw_pid < 0:
            return None, f"bad_wal:{wal_file.name}:invalid_pid"
        raw_ticks = data.get("proc_starttime_ticks")
        if raw_ticks is not None and (isinstance(raw_ticks, bool) or not isinstance(raw_ticks, int) or raw_ticks < 0):
            return None, f"bad_wal:{wal_file.name}:invalid_starttime_ticks"
        raw_wts = data.get("worktree_paths") or []
        if not isinstance(raw_wts, list) or not all(isinstance(x, str) for x in raw_wts):
            return None, f"bad_wal:{wal_file.name}:invalid_worktree_paths"
        raw_rems = data.get("remote_branches") or {}
        if not isinstance(raw_rems, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw_rems.items()):
            return None, f"bad_wal:{wal_file.name}:invalid_remote_branches"
        return data, None
    except Exception as exc:
        return None, f"bad_wal:{wal_file.name}:{exc}"


def _delete_remote_branch_ephemeral(
    repo_slug: str,
    branch: str,
    expected_sha: str,
    *,
    git_remote_fn: Optional[Callable[[Sequence[str], str], str]] = None,
) -> Tuple[bool, str]:
    remote_url = (
        repo_slug
        if ("://" in repo_slug or repo_slug.startswith("git@") or Path(repo_slug).is_dir())
        else f"https://github.com/{repo_slug}.git"
    )
    with tempfile.TemporaryDirectory(prefix="aimba-gc-remote-") as tmp_git_dir:
        init_proc = _run_git_uncancellable(tmp_git_dir, ["init", "-q"], timeout=15)
        if init_proc is None or init_proc.returncode != 0:
            return False, f"ephemeral_git_init:{init_proc.stderr.strip() if init_proc else 'oserror'}"
        rem_proc = _run_git_uncancellable(tmp_git_dir, ["remote", "add", "origin", remote_url], timeout=15)
        if rem_proc is None or rem_proc.returncode != 0:
            return False, f"ephemeral_remote_add:{rem_proc.stderr.strip() if rem_proc else 'oserror'}"
        return _delete_remote_branch_with_lease(
            tmp_git_dir, branch, expected_sha, git_remote_fn=git_remote_fn
        )


def prune_orphaned_worktrees_and_tmp(
    pending_dir: Path,
    *,
    repo_dir_fallback: Optional[str | Path] = None,
    git_remote_fn: Optional[Callable[[Sequence[str], str], str]] = None,
    current_invocation_id: Optional[str] = None,
    repo: str = "",
) -> StartupGCReport:
    """Idempotently reap orphaned worktrees, tmp dirs, and remote branches recorded in WAL tombstones."""
    _ = current_invocation_id  # Retained for API compatibility; liveness is authoritative across invocations.
    pdir = Path(pending_dir)
    if not pdir.is_dir():
        return StartupGCReport(0, (), (), (), (), ())

    processed = 0
    removed_wts: List[str] = []
    removed_tmps: List[str] = []
    deleted_remotes: List[str] = []
    skipped_live: List[str] = []
    failed: List[str] = []

    for wal_file in sorted(pdir.glob("*.json")):
        data, parse_err = _parse_wal_record(wal_file)
        if parse_err is not None or data is None:
            failed.append(parse_err or f"bad_wal:{wal_file.name}")
            continue

        pid = int(data.get("pid") or 0)
        start_ticks = data.get("proc_starttime_ticks")
        # P0 invariant: NEVER touch resources belonging to ANY live process instance, regardless of invocation_id.
        if pid == os.getpid() or (pid > 0 and is_process_instance_alive(pid, start_ticks)):
            skipped_live.append(wal_file.name)
            continue

        processed += 1
        repo_dir = str(data.get("repo_dir") or repo_dir_fallback or "").strip()
        remaining_wts: List[str] = []
        for wt_str in data.get("worktree_paths") or ():
            wt_p = Path(wt_str)
            if not _is_safe_deletable_dir(wt_p):
                failed.append(f"wt_unsafe:{wt_str}")
                continue
            if repo_dir and Path(repo_dir).is_dir():
                _run_git_uncancellable(repo_dir, ["worktree", "remove", "--force", wt_str], timeout=20)
            if wt_p.exists():
                try:
                    shutil.rmtree(wt_p)
                except OSError as exc:
                    failed.append(f"wt_rm:{wt_str}:{exc}")
                    remaining_wts.append(wt_str)
                    continue
            removed_wts.append(wt_str)

        if repo_dir and Path(repo_dir).is_dir():
            _run_git_uncancellable(repo_dir, ["worktree", "prune", "--expire=now"], timeout=20)

        remaining_remotes: Dict[str, str] = {}
        remote_repo = repo_dir if (repo_dir and Path(repo_dir).is_dir()) else str(repo_dir_fallback or "")
        repo_slug = str(data.get("repo") or repo or os.environ.get("GITHUB_REPOSITORY") or "").strip()
        for br, expected_sha in (data.get("remote_branches") or {}).items():
            if remote_repo and Path(remote_repo).is_dir():
                ok, detail = _delete_remote_branch_with_lease(
                    remote_repo, br, expected_sha, git_remote_fn=git_remote_fn
                )
            elif git_remote_fn is not None:
                ok, detail = _delete_remote_branch_with_lease(
                    remote_repo, br, expected_sha, git_remote_fn=git_remote_fn
                )
            elif repo_slug:
                ok, detail = _delete_remote_branch_ephemeral(
                    repo_slug, br, expected_sha, git_remote_fn=git_remote_fn
                )
            else:
                failed.append(f"remote_no_repo:{br}")
                remaining_remotes[br] = expected_sha
                continue
            if ok:
                deleted_remotes.append(br)
            elif detail.startswith(("lease_mismatch:", "invalid_branch:", "invalid_expected_sha:")):
                failed.append(f"remote_lease_refused:{br}:{detail}")
            else:
                failed.append(f"remote_delete:{br}:{detail}")
                remaining_remotes[br] = expected_sha

        tmp_str = str(data.get("tmp_dir") or "").strip()
        tmp_failed = False
        if tmp_str and not remaining_wts:
            tmp_p = Path(tmp_str)
            if tmp_p.exists():
                if not _is_safe_deletable_dir(tmp_p):
                    failed.append(f"tmp_unsafe:{tmp_str}")
                    tmp_failed = True
                else:
                    try:
                        shutil.rmtree(tmp_p)
                        removed_tmps.append(tmp_str)
                    except OSError as exc:
                        failed.append(f"tmp_rm:{tmp_str}:{exc}")
                        tmp_failed = True

        if not remaining_wts and not remaining_remotes and not tmp_failed:
            try:
                wal_file.unlink()
            except OSError as exc:
                failed.append(f"wal_unlink:{wal_file.name}:{exc}")
        else:
            data["worktree_paths"] = remaining_wts
            data["remote_branches"] = remaining_remotes
            try:
                _atomic_write_json(wal_file, data)
            except OSError as exc:
                failed.append(f"wal_update:{wal_file.name}:{exc}")

    return StartupGCReport(
        processed_wals=processed,
        removed_worktrees=tuple(removed_wts),
        removed_tmp_dirs=tuple(removed_tmps),
        deleted_remote_branches=tuple(deleted_remotes),
        skipped_live_wals=tuple(skipped_live),
        failed_items=tuple(failed),
    )


def enter_cycle_signal_guard_and_gc(
    release_guard: Any, lock_path: Path, batch_size: int, *, repo: str = "",
) -> StartupGCReport:
    """Install ShutdownSignalGuard on release_guard and run startup WAL GC once lock is held."""
    try:
        from scripts.ci.release_train_split_config import load_split_execution_config
        from scripts.ci.release_train_preflight import cleanup_stale_temp_dirs
    except ImportError:  # pragma: no cover
        from release_train_split_config import load_split_execution_config  # type: ignore[no-redef]
        from release_train_preflight import cleanup_stale_temp_dirs  # type: ignore[no-redef]
    try:
        sc = load_split_execution_config(explicit_batch_size=max(1, min(128, int(batch_size))))
        budget = sc.shutdown_cleanup_budget_seconds
    except ValueError as exc:
        print(
            f"WARNING: malformed split/shutdown config (falling back to 24.0s cleanup budget): {exc}",
            file=sys.stderr,
            flush=True,
        )
        budget = 24.0
    release_guard.enter_context(ShutdownSignalGuard(cleanup_budget_seconds=budget))
    gc_rep = prune_orphaned_worktrees_and_tmp(resolve_pending_cleanup_dir(lock_file=lock_path), repo=repo)
    raw_age = (os.environ.get("AIMBA_STALE_TMP_MIN_AGE_SECONDS") or "").strip()
    try:
        stale_age = max(0.0, float(raw_age)) if raw_age else 0.0
    except ValueError as exc:
        print(f"WARNING: invalid AIMBA_STALE_TMP_MIN_AGE_SECONDS={raw_age!r}: {exc}", file=sys.stderr, flush=True)
        stale_age = 0.0
    stale_rep = cleanup_stale_temp_dirs(Path(tempfile.gettempdir()), max_age_seconds=stale_age)
    failed_suffix = f" failed_items={','.join(gc_rep.failed_items)}" if gc_rep.failed_items else ""
    print(
        f"[turbo] event=startup_gc_done processed_wals={gc_rep.processed_wals} "
        f"removed_worktrees={len(gc_rep.removed_worktrees)} "
        f"removed_tmp_dirs={len(gc_rep.removed_tmp_dirs)} "
        f"deleted_remote_branches={len(gc_rep.deleted_remote_branches)} "
        f"swept_stale_tmp={len(stale_rep.removed)} "
        f"failed={len(gc_rep.failed_items)}{failed_suffix}",
        file=sys.stderr,
        flush=True,
    )
    return gc_rep
