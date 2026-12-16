"""Convergence attempt state locking and GitHub CLI adapters (Issue #324)."""
from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, Mapping, Optional

sys.modules.setdefault("_release_train_convergence_state", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_convergence_state", sys.modules[__name__])

try:
    from scripts.ci._release_train_convergence_git import _default_run_git
except ImportError:  # pragma: no cover
    from _release_train_convergence_git import _default_run_git  # type: ignore[no-redef]

_DEFAULT_STATE_FILENAME = "convergence_attempts_state.json"


def _norm_sha_key(sha: str) -> str:
    return str(sha or "").strip().lower()


class ConvergenceStateError(RuntimeError):
    """Raised Fail-Closed when convergence attempt state cannot be safely read."""


def _load_attempt_state(state_path: Optional[Path]) -> Dict[str, Any]:
    if state_path is None or not state_path.exists():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConvergenceStateError(f"corrupt_attempt_state_fail_closed: {exc}") from exc
    if not isinstance(data, dict):
        raise ConvergenceStateError("corrupt_attempt_state_fail_closed: expected JSON object")
    normalized: Dict[str, Any] = {}
    for sha_key, entry in data.items():
        if not isinstance(sha_key, str) or not isinstance(entry, dict):
            raise ConvergenceStateError(
                f"corrupt_attempt_state_fail_closed: invalid entry for key {sha_key!r}"
            )
        if "attempts" in entry:
            attempts_val = entry["attempts"]
            if isinstance(attempts_val, bool) or not isinstance(attempts_val, int) or attempts_val < 0:
                raise ConvergenceStateError(
                    f"corrupt_attempt_state_fail_closed: invalid attempts {attempts_val!r} for {sha_key}"
                )
        if "last_status" in entry and not isinstance(entry["last_status"], str):
            raise ConvergenceStateError(
                f"corrupt_attempt_state_fail_closed: invalid last_status for {sha_key}"
            )
        norm_key = _norm_sha_key(sha_key)
        if norm_key in normalized:
            prev = normalized[norm_key]
            merged = dict(prev)
            merged["attempts"] = max(int(prev.get("attempts") or 0), int(entry.get("attempts") or 0))
            if prev.get("last_status") == "escalated" or entry.get("last_status") == "escalated":
                merged["last_status"] = "escalated"
            elif "last_status" in entry:
                merged["last_status"] = entry["last_status"]
            if entry.get("pr_url"):
                merged["pr_url"] = entry["pr_url"]
            normalized[norm_key] = merged
        else:
            normalized[norm_key] = dict(entry)
    return normalized


@contextlib.contextmanager
def _locked_attempt_state(state_path: Optional[Path]) -> Iterator[None]:
    if state_path is None:
        yield
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.with_suffix(".lock")
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _fsync_directory(dir_path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(dir_path), flags)
    except OSError as exc:
        if exc.errno in (errno.EINVAL, errno.EBADF, errno.EACCES):
            return
        raise
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EACCES):
            raise
    finally:
        os.close(dir_fd)


def _save_attempt_state_atomic(state_path: Optional[Path], data: Mapping[str, Any]) -> None:
    if state_path is None:
        return
    state_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".conv_state_", suffix=".tmp", dir=str(state_path.parent))
    try:
        normalized = {_norm_sha_key(str(k)): v for k, v in data.items()}
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(normalized, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    _fsync_directory(state_path.parent)


def _record_attempt(
    state_path: Optional[Path],
    target_sha: str,
    *,
    status: str,
    pr_url: str = "",
) -> int:
    key = _norm_sha_key(target_sha)
    data = _load_attempt_state(state_path)
    prev = data.get(key) if isinstance(data.get(key), dict) else {}
    count = int(prev.get("attempts") or 0) + 1
    data[key] = {"attempts": count, "last_status": status, "pr_url": pr_url}
    _save_attempt_state_atomic(state_path, data)
    return count


def default_has_inflight_pr(repo: str, target_sha: str) -> bool:
    """Check GitHub for an open convergence PR for `target_sha`; Fail-Closed (True) on query error."""
    short_sha = _norm_sha_key(target_sha)[:10]
    if not short_sha:
        return True
    try:
        proc = subprocess.run(
            [
                "gh", "pr", "list",
                "--repo", repo,
                "--state", "open",
                "--search", short_sha,
                "--json", "number,headRefName",
                "--limit", "20",
            ],
            capture_output=True, text=True, check=False, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return True
    if proc.returncode != 0:
        return True
    try:
        items = json.loads(proc.stdout or "[]")
    except ValueError:
        return True
    if not isinstance(items, list):
        return True
    for item in items:
        if isinstance(item, Mapping):
            head = str(item.get("headRefName") or "").strip().lower()
            if head.startswith("chore/converge-") and short_sha in head:
                return True
    return False


def _find_existing_convergence_pr_url(repo: str, branch_name: str, repo_dir: str) -> str:
    existing = subprocess.run(
        [
            "gh", "pr", "list",
            "--repo", repo,
            "--state", "open",
            "--head", branch_name,
            "--json", "url",
            "--limit", "1",
        ],
        cwd=repo_dir, capture_output=True, text=True, check=False, timeout=30,
    )
    if existing.returncode != 0:
        return ""
    try:
        items = json.loads(existing.stdout or "[]")
    except ValueError:
        return ""
    if not isinstance(items, list):
        return ""
    for item in items:
        if isinstance(item, Mapping) and str(item.get("url") or "").strip():
            return str(item["url"]).strip()
    return ""


def default_open_convergence_pr(
    repo: str,
    release_branch: str,
    branch_name: str,
    title: str,
    pr_body: str,
    repo_dir: str,
) -> str:
    """Push the convergence branch and open a PR targeting `release_branch` via `gh`."""
    push = _default_run_git(repo_dir, ["push", "-u", "origin", branch_name])
    if push.returncode != 0:
        raise RuntimeError(f"git push failed: {push.stderr.strip()}")
    proc = subprocess.run(
        [
            "gh", "pr", "create",
            "--repo", repo,
            "--base", release_branch,
            "--head", branch_name,
            "--title", title,
            "--body", pr_body,
        ],
        cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60,
    )
    if proc.returncode != 0:
        existing_url = _find_existing_convergence_pr_url(repo, branch_name, repo_dir)
        if existing_url:
            return existing_url
        raise RuntimeError(f"gh pr create failed: {proc.stderr.strip()}")
    return proc.stdout.strip().splitlines()[-1].strip() if proc.stdout.strip() else ""


def default_escalate_convergence(
    repo: str,
    target_pr: Optional[int],
    target_sha: str,
    reason: str,
) -> None:
    """Annotate a downstream PR when present; bare-commit escalation is persisted by the caller."""
    if not target_pr:
        return
    marker = f"[release-train-convergence] Escalated `{target_sha[:12]}`"
    view = subprocess.run(
        ["gh", "pr", "view", str(target_pr), "--repo", repo, "--json", "comments"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if view.returncode == 0:
        try:
            comments = (json.loads(view.stdout or "{}") or {}).get("comments") or []
            if any(isinstance(c, Mapping) and marker in str(c.get("body") or "") for c in comments):
                return
        except ValueError:
            pass
    edit = subprocess.run(
        ["gh", "pr", "edit", str(target_pr), "--repo", repo, "--add-label", "needs-owner-triage"],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if edit.returncode != 0:
        raise RuntimeError(f"gh pr edit failed: {edit.stderr.strip()}")
    body = f"[release-train-convergence] Escalated `{target_sha[:12]}` for Owner triage: {reason}"
    comment = subprocess.run(
        ["gh", "pr", "comment", str(target_pr), "--repo", repo, "--body", body],
        capture_output=True, text=True, check=False, timeout=30,
    )
    if comment.returncode != 0:
        raise RuntimeError(f"gh pr comment failed: {comment.stderr.strip()}")
