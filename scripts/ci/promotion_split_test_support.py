"""Shared test doubles and helpers for decoupled promotion-split integration tests (Part of #105)."""
from __future__ import annotations

import subprocess
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Sequence, Tuple

from scripts.ci.release_train_promotion_split import (
    promote_decoupled_batch as _promote_decoupled_batch,
)


def promote_decoupled_batch(*args: Any, **kwargs: Any):
    kwargs.setdefault(
        "owner_approval_callback",
        lambda sha, prs: (sha, SimpleNamespace(approved=True), list(prs)),
    )
    return _promote_decoupled_batch(*args, **kwargs)


class _LocalGit:
    def __init__(self, cwd: Path):
        self.cwd = cwd

    def run(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.cwd, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        path = self.cwd / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.run("add", filename)
        self.run("commit", "-m", message)
        return self.run("rev-parse", "HEAD")


class _FakeGitHub:
    def __init__(self, cwd: Path):
        self.cwd = cwd
        self.unlocks: List[Tuple[str, bool]] = []
        self.protections: List[Tuple[str, bool]] = []
        self.created_releases: List[Tuple[str, str]] = []
        self.ensured_branches: List[Tuple[str, str]] = []
        self.pushes: List[List[str]] = []
        self.ejected_prs: List[Tuple[int, str]] = []

    def _git_remote(self, args: Sequence[str], *, cwd: Any = None, timeout: int = 180) -> str:
        if args and args[0] == "push":
            self.pushes.append(list(args))
        proc = subprocess.run(["git", *args], cwd=cwd or self.cwd, text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def _run(self, args: Sequence[str], *, cwd: Any = None, **kwargs: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd or self.cwd, text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    @contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False):
        self.unlocks.append((branch, allow_force_push))
        yield

    def ensure_branch(self, branch: str, sha: str) -> None:
        check = subprocess.run(
            ["git", "ls-remote", "--heads", "origin", branch],
            cwd=self.cwd,
            text=True,
            capture_output=True,
        )
        if not check.stdout.strip():
            self._git_remote(["push", "origin", f"{sha}:refs/heads/{branch}"])
        self.ensured_branches.append((branch, sha))

    def reconcile_integration_release_protection(self, branch: str, checks: Sequence[str], *, locked: bool = False) -> None:
        _ = checks
        self.protections.append((branch, locked))

    def create_github_release(self, tag: str, sha: str, notes: str) -> str:
        _ = notes
        self.created_releases.append((tag, sha))
        return tag

    def set_branch_lock(self, _branch: str, _locked: bool) -> None:
        pass

    def reconcile_main_protection(self, _checks: Sequence[str], *, locked: bool = True) -> None:
        _ = locked

    def branch_exists(self, _branch: str) -> bool:
        return False

    def list_ready_prs(self, *, today_branch: str | None = None, include_main: bool = True) -> List[Any]:
        _ = (today_branch, include_main)
        return list(getattr(self, "ready_prs", []))

    def get_check_runs(self, _sha: str) -> List[dict[str, Any]]:
        return [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]

    def eject_pr(self, pr_number: int, reason: str) -> None:
        self.ejected_prs.append((pr_number, reason))


def _make_review_verifier(approved_shas: set[str]):
    def _verify(bodies: Sequence[str], head_sha: str, **kwargs: Any) -> Tuple[bool, str]:
        _ = kwargs
        if head_sha.lower() in approved_shas and any("APPROVE" in b for b in bodies):
            return True, "verified"
        return False, f"missing valid review evidence for {head_sha[:12]}"

    return _verify

