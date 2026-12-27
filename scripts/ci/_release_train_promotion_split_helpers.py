"""Private stdlib-only helpers for release_train_promotion_split and lightweight WAL/GC."""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Pattern, Sequence, Set, Tuple

sys.modules.setdefault("_release_train_promotion_split_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_promotion_split_helpers", sys.modules[__name__])

ENV_PROMOTION_BATCH_SIZE = "AIMBA_PROMOTION_BATCH_SIZE"
ENV_TURBO_STOP_GRACE_SECONDS = "AIMBA_TURBO_STOP_GRACE_SECONDS"
ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS = "AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS"
ENV_STALE_TMP_MAX_AGE_SECONDS = "AIMBA_STALE_TMP_MAX_AGE_SECONDS"

LEGACY_TRACK_B_ENV_VARS: Tuple[str, ...] = (
    "AIMBA_SPECULATIVE_MODE",
    "AIMBA_MAX_PARALLEL_SPLITS",
    "AIMBA_MAX_CONCURRENT_CI_PROBES",
)

DEFAULT_MAX_CI_PROBES_PER_CYCLE = 32
DEFAULT_MIN_CORE_RATE_REMAINING = 500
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


def warn_legacy_track_b_env_vars(env: Optional[Mapping[str, str]] = None) -> Tuple[str, ...]:
    """Safely ignore legacy Track B env vars (kept for frozen vm43-ops systemd compat)."""
    em = os.environ if env is None else env
    present = tuple(k for k in LEGACY_TRACK_B_ENV_VARS if (em.get(k) or "").strip())
    if present:
        print(
            f"WARNING: ignoring deprecated Track B env var(s) (serial single-track mode active): {', '.join(present)}",
            file=sys.stderr,
            flush=True,
        )
    return present


def _parse_bounded_int(
    env_name: str,
    default: int,
    *,
    min_value: int,
    max_value: int,
    explicit: Optional[int] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be an integer")
        val = explicit
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = int(default)
        else:
            try:
                val = int(raw, 10)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be an integer") from exc
    if val < min_value or val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be in [{min_value}, {max_value}]")
    return val


def _parse_bounded_float(
    env_name: str,
    default: float,
    *,
    min_value: float,
    max_value: float,
    explicit: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> float:
    if explicit is not None:
        if isinstance(explicit, bool):
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number")
        try:
            val = float(explicit)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid {env_name}={explicit!r}: must be a finite number") from exc
    else:
        em = os.environ if env is None else env
        raw = (em.get(env_name) or "").strip()
        if not raw:
            val = float(default)
        else:
            try:
                val = float(raw)
            except ValueError as exc:
                raise ValueError(f"invalid {env_name}={raw!r}: must be a finite number") from exc
    if not math.isfinite(val):
        raise ValueError(f"invalid {env_name}={val!r}: must be finite")
    if val < min_value or val > max_value:
        raise ValueError(f"invalid {env_name}={val!r}: must be in [{min_value}, {max_value}]")
    return val


def resolve_promotion_batch_size(
    explicit_batch_size: Optional[int] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    """Resolve active AIMBA_PROMOTION_BATCH_SIZE while safely ignoring legacy Track B env vars."""
    warn_legacy_track_b_env_vars(env=env)
    return _parse_bounded_int(
        ENV_PROMOTION_BATCH_SIZE, 16, min_value=1, max_value=128, explicit=explicit_batch_size, env=env,
    )


def resolve_shutdown_cleanup_budget_seconds(*, env: Optional[Mapping[str, str]] = None) -> float:
    """Resolve active AIMBA_SHUTDOWN_CLEANUP_BUDGET_SECONDS bounded by AIMBA_TURBO_STOP_GRACE_SECONDS."""
    em = os.environ if env is None else env
    turbo_stop_grace = _parse_bounded_float(
        ENV_TURBO_STOP_GRACE_SECONDS, 30.0, min_value=5.0, max_value=120.0, env=em,
    )
    default_budget = min(24.0, max(3.0, turbo_stop_grace - 2.0))
    shutdown_budget = _parse_bounded_float(
        ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS, default_budget, min_value=3.0, max_value=90.0, env=em,
    )
    if shutdown_budget >= turbo_stop_grace:
        raise ValueError(
            f"invalid {ENV_SHUTDOWN_CLEANUP_BUDGET_SECONDS}={shutdown_budget!r}: "
            f"must be strictly less than {ENV_TURBO_STOP_GRACE_SECONDS}={turbo_stop_grace!r}"
        )
    return shutdown_budget


def resolve_stale_tmp_max_age_seconds(*, env: Optional[Mapping[str, str]] = None) -> float:
    """Resolve active AIMBA_STALE_TMP_MAX_AGE_SECONDS."""
    return _parse_bounded_float(
        ENV_STALE_TMP_MAX_AGE_SECONDS, 3600.0, min_value=60.0, max_value=86400.0, env=env,
    )


def _is_safe_token(value: str) -> bool:
    return bool(_SAFE_TOKEN_RE.fullmatch(value)) and ".." not in value and value not in (".", "..")


def _is_safe_remote_branch(branch: str) -> bool:
    if not isinstance(branch, str):
        return False
    b = branch.strip()
    if not b or b != branch or b.startswith("-") or b.startswith("/") or b.endswith("/") or b.endswith("."):
        return False
    if ".." in b or "//" in b or "@{" in b or _FORBIDDEN_BRANCH_CHARS_RE.search(b):
        return False
    return True


def _is_safe_deletable_dir(path: Path) -> bool:
    raw = str(path).strip()
    if not raw or raw in ("/", ".", "..") or path.is_symlink():
        return False
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved != resolved.parent


def read_proc_starttime_ticks(pid: int) -> Optional[int]:
    """Read Linux `/proc/<pid>/stat` field 22 (starttime in clock ticks) to guard against PID reuse."""
    if os.name != "posix" or pid <= 0:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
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
        return cur_start is not None and cur_start == starttime_ticks
    return True


def resolve_pending_cleanup_dir(
    pending_dir: Optional[Path] = None,
    *,
    lock_file: Optional[str | Path] = None,
    profile: Any = None,
) -> Path:
    if pending_dir is not None:
        return Path(pending_dir)
    v2_ext = getattr(profile, "v2_ext", None)
    if v2_ext is not None and getattr(v2_ext, "pending_cleanup_dir", None):
        return Path(v2_ext.pending_cleanup_dir)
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


def _run_git_uncancellable(
    repo_dir: str, args: Sequence[str], *, timeout: int = 30,
) -> Optional[subprocess.CompletedProcess[str]]:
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
    """Lightweight per-run Write-Ahead Log tombstone for crash-safe tmp_dir & staging-ref GC."""

    def __init__(
        self,
        pending_dir: Path,
        *,
        run_id: Optional[str] = None,
        repo_dir: Optional[str] = None,
        tmp_dir: Optional[str] = None,
        invocation_id: Optional[str] = None,
        repo: str = "",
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
        self.repo = str(repo or "").strip()
        self.path = self.pending_dir / f"{self.run_id}.json"
        self._lock = threading.Lock()
        self._remote_branches: Dict[str, str] = {}
        self._tmp_dir_tracked = False

    def _flush_locked(self) -> None:
        payload = {
            "version": 1,
            "run_id": self.run_id,
            "pid": self.pid,
            "proc_starttime_ticks": self.starttime_ticks,
            "invocation_id": self.invocation_id,
            "repo": self.repo,
            "repo_dir": self.repo_dir,
            "tmp_dir": self.tmp_dir,
            "remote_branches": dict(self._remote_branches),
        }
        _atomic_write_json(self.path, payload)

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
            if self._remote_branches or (self._tmp_dir_tracked and self.tmp_dir):
                self._flush_locked()
                return False
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass
            return True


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
    *,
    allow_absent: bool = True,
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

    matched_shas = [
        parts[0].lower()
        for line in (ls_out or "").splitlines()
        if len((parts := line.strip().split())) >= 2 and parts[1] == target_ref
    ]
    if not matched_shas:
        return (True, "already_absent") if allow_absent else (False, "remote_unknown_repo")
    if len(matched_shas) != 1 or matched_shas[0] != clean_expected:
        return False, f"lease_mismatch: remote={matched_shas[0][:12]} expected={clean_expected[:12]}"

    push_args = ["push", f"--force-with-lease={target_ref}:{clean_expected}", "origin", f":{target_ref}"]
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


def _clean_github_pair(path_str: str) -> Optional[str]:
    if path_str.endswith(".git"):
        path_str = path_str[:-4]
    segs = path_str.split("/")
    if len(segs) != 2 or not all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", s) and s not in (".", "..") for s in segs):
        return None
    return f"{segs[0]}/{segs[1]}".lower()


def _parse_github_url_slug(raw: str, *, allow_credentials: bool) -> Optional[str]:
    import urllib.parse
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if (parsed.hostname or "").lower() != "github.com" or parsed.query or parsed.fragment:
        return None
    if scheme == "https":
        if port not in (None, 443) or (not allow_credentials and (parsed.username is not None or parsed.password is not None)):
            return None
    elif not (scheme == "ssh" and port in (None, 22) and parsed.username == "git" and parsed.password is None):
        return None
    if parsed.path.startswith("//") or parsed.path.endswith("//"):
        return None
    return _clean_github_pair(parsed.path.lstrip("/").rstrip("/"))


def _parse_strict_github_slug(raw: str, *, allow_credentials: bool = False) -> Optional[str]:
    """Parse strictly validated owner/repo or github.com HTTPS/SSH URL; return lowercase owner/repo or None."""
    import unicodedata
    if (not isinstance(raw, str) or not raw or raw != raw.strip()
            or any(ch.isspace() or ord(ch) <= 32 or ord(ch) == 127 or unicodedata.category(ch) in ("Cc", "Cf") for ch in raw)):
        return None
    if "://" in raw:
        return _parse_github_url_slug(raw, allow_credentials=allow_credentials)
    if raw.startswith("git@github.com:"):
        ssh_path = raw[len("git@github.com:") :]
        if ssh_path.startswith("//") or ssh_path.endswith("//"):
            return None
        return _clean_github_pair(ssh_path.lstrip("/").rstrip("/"))
    return None if raw.endswith(".git") else _clean_github_pair(raw)


def _is_valid_wal_repo_field(raw_repo: Any) -> bool:
    """Whitelist WAL repo identities: empty/None, safe owner/repo (no .git), or strict credential-free github.com URL."""
    if raw_repo is None or raw_repo == "":
        return True
    return isinstance(raw_repo, str) and _parse_strict_github_slug(raw_repo, allow_credentials=False) is not None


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
        if not _is_valid_wal_repo_field(data.get("repo")):
            return None, f"bad_wal:{wal_file.name}:invalid_repo"
        return data, None
    except Exception as exc:
        return None, f"bad_wal:{wal_file.name}:{exc}"


def _delete_remote_branch_ephemeral(
    repo_slug: str,
    branch: str,
    expected_sha: str,
    *,
    git_remote_fn: Optional[Callable[[Sequence[str], str], str]] = None,
    allow_absent: bool = True,
    allow_local_dir: bool = False,
) -> Tuple[bool, str]:
    remote_url = (
        repo_slug
        if ("://" in repo_slug or repo_slug.startswith("git@") or (allow_local_dir and Path(repo_slug).is_dir()))
        else f"https://github.com/{repo_slug}.git"
    )
    with tempfile.TemporaryDirectory(prefix="aimba-gc-remote-") as tmp_git_dir:
        init_proc = _run_git_uncancellable(tmp_git_dir, ["init", "-q"], timeout=15)
        if init_proc is None or init_proc.returncode != 0:
            return False, f"ephemeral_git_init:{init_proc.stderr.strip() if init_proc else 'oserror'}"
        rem_proc = _run_git_uncancellable(tmp_git_dir, ["remote", "add", "origin", remote_url], timeout=15)
        if rem_proc is None or rem_proc.returncode != 0:
            return False, f"ephemeral_remote_add:{rem_proc.stderr.strip() if rem_proc else 'oserror'}"
        return _delete_remote_branch_with_lease(tmp_git_dir, branch, expected_sha, git_remote_fn=git_remote_fn, allow_absent=allow_absent)


def _normalize_repo_identity(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" not in s and not s.startswith("git@") and Path(s).exists():
        return os.path.normcase(os.path.realpath(s))
    return _parse_strict_github_slug(s, allow_credentials=True) or ""


def _repo_dir_matches_target(data_repo_dir: str, target_repo: str) -> bool:
    proc = _run_git_uncancellable(data_repo_dir, ["remote", "get-url", "origin"], timeout=10)
    if proc is None or proc.returncode != 0:
        return False
    norm_origin = _normalize_repo_identity(proc.stdout)
    norm_target = _normalize_repo_identity(target_repo)
    return bool(norm_origin and norm_target and norm_origin == norm_target)


def _resolve_wal_remote_target(
    data: Mapping[str, Any], target_repo: str, repo_dir_fallback: Optional[str | Path],
) -> Tuple[str, str, bool]:
    """Return ``(remote_repo_dir, repo_slug, unverified_owner)`` for WAL remote branch GC."""
    data_repo_dir = str(data.get("repo_dir") or "").strip()
    data_dir_ok = bool(data_repo_dir and Path(data_repo_dir).is_dir())
    wal_repo = str(data.get("repo") or "").strip()
    target_norm = str(target_repo or "").strip()
    unverified_owner = bool(not wal_repo and not data_dir_ok)
    remote_repo = data_repo_dir if data_dir_ok else str(repo_dir_fallback or "")
    repo_slug = wal_repo or target_norm or str(os.environ.get("GITHUB_REPOSITORY") or "").strip()
    return remote_repo, repo_slug, unverified_owner


def _should_skip_wal_entry(data: Mapping[str, Any], target_repo: str) -> bool:
    wal_repo = str(data.get("repo") or "").strip()
    exp_repo = str(target_repo or "").strip()
    if wal_repo and exp_repo:
        wn, en = _normalize_repo_identity(wal_repo), _normalize_repo_identity(exp_repo)
        if not wn or not en or wn != en:
            return True
    if not wal_repo and exp_repo:
        data_repo_dir = str(data.get("repo_dir") or "").strip()
        if data_repo_dir and Path(data_repo_dir).is_dir() and not _repo_dir_matches_target(data_repo_dir, target_repo):
            return True
    pid = int(data.get("pid") or 0)
    return pid == os.getpid() or (pid > 0 and is_process_instance_alive(pid, data.get("proc_starttime_ticks")))


def prune_orphaned_worktrees_and_tmp(
    pending_dir: Path,
    *,
    repo_dir_fallback: Optional[str | Path] = None,
    git_remote_fn: Optional[Callable[[Sequence[str], str], str]] = None,
    current_invocation_id: Optional[str] = None,
    repo: str = "",
) -> StartupGCReport:
    """Idempotently reap orphaned tmp dirs, remote staging branches, and any legacy worktrees from WAL tombstones."""
    _ = current_invocation_id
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

        if _should_skip_wal_entry(data, repo):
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

        if (data.get("worktree_paths") or ()) and repo_dir and Path(repo_dir).is_dir():
            _run_git_uncancellable(repo_dir, ["worktree", "prune", "--expire=now"], timeout=20)

        remaining_remotes: Dict[str, str] = {}
        remote_repo, repo_slug, unverified_owner = _resolve_wal_remote_target(data, repo, repo_dir_fallback)
        for br, expected_sha in (data.get("remote_branches") or {}).items():
            if unverified_owner and not remote_repo and git_remote_fn is not None:
                failed.append(f"remote_unknown_repo:{br}")
                remaining_remotes[br] = expected_sha
                continue
            if (remote_repo and Path(remote_repo).is_dir()) or git_remote_fn is not None:
                ok, detail = _delete_remote_branch_with_lease(
                    remote_repo, br, expected_sha, git_remote_fn=git_remote_fn, allow_absent=not unverified_owner,
                )
            elif repo_slug:
                ok, detail = _delete_remote_branch_ephemeral(
                    repo_slug, br, expected_sha, git_remote_fn=git_remote_fn, allow_absent=not unverified_owner,
                    allow_local_dir=not bool(str(data.get("repo") or "").strip()),
                )
            else:
                failed.append(f"remote_no_repo:{br}")
                remaining_remotes[br] = expected_sha
                continue
            if ok:
                deleted_remotes.append(br)
            elif detail == "remote_unknown_repo":
                failed.append(f"remote_unknown_repo:{br}")
                remaining_remotes[br] = expected_sha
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
    """Install ShutdownSignalGuard on release_guard and run startup WAL/tmp GC once lock is held."""
    _ = batch_size
    try:
        from scripts.ci.release_train_preflight import cleanup_stale_temp_dirs
        from scripts.ci.release_train_signal_guard import ShutdownSignalGuard
    except ImportError:  # pragma: no cover
        from release_train_preflight import cleanup_stale_temp_dirs  # type: ignore[no-redef]
        from release_train_signal_guard import ShutdownSignalGuard  # type: ignore[no-redef]
    warn_legacy_track_b_env_vars()
    try:
        budget = resolve_shutdown_cleanup_budget_seconds()
    except ValueError as exc:
        print(
            f"WARNING: malformed shutdown config (falling back to 24.0s cleanup budget): {exc}",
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


def _resolve_candidate_commit_object(
    repo_dir: str,
    sha: str,
    fetch_commit: Optional[Callable[[str], Any]],
    run_git_fn: Callable[..., Any],
) -> Any:
    resolved = run_git_fn(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    if resolved.returncode != 0 and fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            pass
        resolved = run_git_fn(repo_dir, ["rev-parse", "--verify", f"{sha}^{{commit}}"])
    return resolved


def _is_open_pr_idempotent(
    cand: Any,
    sha: str,
    repo_dir: str,
    base_sha: str,
    exclude_refs: Sequence[str],
    promoted_patch_ids: Set[str],
    seen_in_batch: Set[str],
    *,
    patch_id_fn: Callable[[str, str], Optional[str]],
    resolve_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
) -> Tuple[str, Optional[Any]]:
    commit_shas, err = resolve_commits_fn(repo_dir, cand, base_sha, exclude_refs=exclude_refs)
    if err is not None:
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number, sha=sha, stage="validation", reason=err,
        )
    raw_pids = [patch_id_fn(csha, repo_dir) for csha in commit_shas]
    if any(p is None for p in raw_pids):
        seen_in_batch.update(p for p in raw_pids if p is not None)
        return "remaining", None
    pids = [p for p in raw_pids if p is not None]
    if raw_pids and all(p in promoted_patch_ids or p in seen_in_batch for p in pids):
        return "skipped", None
    seen_in_batch.update(pids)
    return "remaining", None


def classify_candidate_idempotency(
    cand: Any,
    repo_dir: str,
    promoted_patch_ids: Set[str],
    seen_in_batch: Set[str],
    *,
    fetch_commit: Optional[Callable[[str], Any]],
    base_sha: Optional[str],
    exclude_refs: Sequence[str],
    hex40_re: Pattern[str],
    run_git_fn: Callable[..., Any],
    patch_id_fn: Callable[[str, str], Optional[str]],
    resolve_commits_fn: Callable[..., Tuple[List[str], Optional[str]]],
    isolated_failure_cls: type,
) -> Tuple[str, Optional[Any]]:
    sha = str(cand.sha or "").strip().lower()
    if not hex40_re.fullmatch(sha):
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number,
            sha=str(cand.sha or ""),
            stage="validation",
            reason="candidate commit SHA is not a valid 40-char hex SHA",
        )
    resolved = _resolve_candidate_commit_object(repo_dir, sha, fetch_commit, run_git_fn)
    if resolved.returncode != 0:
        return "invalid", isolated_failure_cls(
            pr_number=cand.pr_number,
            sha=sha,
            stage="validation",
            reason=f"candidate commit object unavailable: {resolved.stderr.strip() or sha[:12]}",
        )
    if base_sha is not None and cand.is_open_pr:
        return _is_open_pr_idempotent(
            cand, sha, repo_dir, base_sha, exclude_refs, promoted_patch_ids, seen_in_batch,
            patch_id_fn=patch_id_fn, resolve_commits_fn=resolve_commits_fn,
            isolated_failure_cls=isolated_failure_cls,
        )
    pid = patch_id_fn(sha, repo_dir)
    if pid is not None and (pid in promoted_patch_ids or pid in seen_in_batch):
        return "skipped", None
    if pid is not None:
        seen_in_batch.add(pid)
    return "remaining", None


def _verify_promoted_main_attestor(cand: Any, src_sha: str, repo_dir: str, run_git_fn: Callable[..., Any]) -> bool:
    if cand.is_open_pr or getattr(cand, "attested_by_promoted_main_pr", False) is not True:
        return False
    att_pr = getattr(cand, "attested_by_pr", None)
    m_sha = str(getattr(cand, "attested_by_promoted_main_sha", "") or "").strip().lower()
    if not (isinstance(att_pr, int) and not isinstance(att_pr, bool) and att_pr > 0) or not _HEX40_RE.fullmatch(m_sha):
        return False
    if run_git_fn(repo_dir, ["rev-parse", "--verify", f"{m_sha}^{{commit}}"]).returncode != 0:
        return False
    m_msg = run_git_fn(repo_dir, ["show", "-s", "--format=%B", m_sha])
    if m_msg.returncode != 0:
        return False
    try:
        from scripts.ci._release_train_attestation_helpers import parse_retroactive_attestation_commits
    except ImportError:
        from _release_train_attestation_helpers import parse_retroactive_attestation_commits
    return src_sha in parse_retroactive_attestation_commits(m_msg.stdout or "")


def verify_single_candidate_evidence(
    cand: Any,
    *,
    repo: str,
    repo_dir: str,
    review_verifier: Callable[..., Tuple[bool, str]],
    session_verifier: Optional[Callable[..., Any]],
    fetch_commit: Optional[Callable[[str], Any]],
    run_git_fn: Callable[..., Any],
    verify_evidence_fn: Callable[..., Tuple[bool, str, Any]],
    cherry_pick_footer_re: Pattern[str],
) -> Tuple[bool, str]:
    ok, reason, _verified_via = verify_evidence_fn(
        cand.comments, cand.head_sha, cand.sha,
        review_verifier=review_verifier, session_verifier=session_verifier,
        pr_number=cand.pr_number, repo=repo, repo_dir=repo_dir, fetch_commit=fetch_commit,
    )
    if ok or cand.is_open_pr:
        return ok, reason
    msg_proc = run_git_fn(repo_dir, ["show", "-s", "--format=%B", cand.sha])
    match = cherry_pick_footer_re.search(msg_proc.stdout or "") if msg_proc.returncode == 0 else None
    src_sha = match.group(1).lower() if match else str(cand.sha or "").strip().lower()
    if match and run_git_fn(repo_dir, ["rev-parse", "--verify", f"{src_sha}^{{commit}}"]).returncode == 0:
        ok, reason, _verified_via = verify_evidence_fn(
            cand.comments, cand.head_sha, src_sha,
            review_verifier=review_verifier, session_verifier=session_verifier,
            pr_number=cand.pr_number, repo=repo, repo_dir=repo_dir, fetch_commit=fetch_commit,
        )
    if not ok and _verify_promoted_main_attestor(cand, src_sha, repo_dir, run_git_fn):
        return True, "retroactive_pr_attestation_promoted_on_main"
    return ok, reason


def execute_phase2_split_promotion(
    gh: Any,
    *,
    repo: str,
    repo_dir: str,
    today_branch: str,
    tag_base: str,
    main_before: str,
    target_sha: str,
    accepted_candidates: Sequence[Any],
    accepted_prs: Sequence[int],
    skipped_idempotent: Sequence[Any],
    all_ejected: Sequence[Any],
    diagnostics: Sequence[str],
    owner_rejection_metadata: Dict[int, Dict[str, str]],
    today_snapshot_sha: Optional[str],
    effective_partial: bool,
    lock_path: Path,
    required_checks: Sequence[str],
    now: Optional[datetime],
    write_tx_checkpoint: Callable[[Path, Dict[str, Any]], Any],
    clear_tx_checkpoint: Callable[[Path], Any],
    run_phase2_promotion_fn: Callable[..., str],
    on_promotion_started: Optional[Callable[[], None]],
    format_release_notes_fn: Callable[..., str],
    promotion_split_result_cls: type,
) -> Any:
    release_notes = format_release_notes_fn(
        tag=tag_base,
        today_branch=today_branch,
        next_branch="",
        main_before=main_before,
        main_after=target_sha,
        accepted=accepted_prs,
        ejected=[{"number": f.pr_number, "reason": f"{f.stage}: {f.reason}"} for f in all_ejected],
        skipped=[(c.pr_number, "already_promoted_patch_id") for c in skipped_idempotent],
    )
    phase2_tx: Dict[str, Any] = {
        "repo": repo,
        "today_branch": today_branch,
        "next_branch": "",
        "tag_base": tag_base,
        "main_before": main_before,
        "target_sha": target_sha,
        "accepted": accepted_prs,
        "release_notes": release_notes,
        "completed_stages": [],
        "partial_batch": effective_partial,
    }
    if today_snapshot_sha is not None and not effective_partial:
        phase2_tx["expected_today_sha"] = today_snapshot_sha
    write_tx_checkpoint(lock_path, phase2_tx)
    if on_promotion_started is not None:
        on_promotion_started()
    release_tag = run_phase2_promotion_fn(
        gh, repo_dir, phase2_tx, lock_path, required_checks,
        write_tx_checkpoint, clear_tx_checkpoint,
        lambda _gh, _old, _new: [],
        now=now,
    )
    return promotion_split_result_cls(
        promoted=True,
        main_before=main_before,
        promoted_main=target_sha,
        today_branch=today_branch,
        release_tag=release_tag,
        accepted_prs=tuple(accepted_prs),
        accepted_shas=tuple(c.sha for c in accepted_candidates),
        skipped_idempotent_prs=tuple(c.pr_number for c in skipped_idempotent),
        ejected=tuple(all_ejected),
        diagnostics=tuple(diagnostics),
        owner_rejection_metadata=owner_rejection_metadata,
        today_branch_converged=bool(phase2_tx.get("today_branch_converged", True)),
        issue_close_summary=dict(phase2_tx.get("issue_close_summary") or {}),
    )
