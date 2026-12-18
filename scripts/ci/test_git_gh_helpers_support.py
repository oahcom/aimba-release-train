"""Thin stateless git/attestation helpers shared by scripts/ci test modules."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Mapping, Sequence


def run_git(
    cwd: Path | str,
    *args: str,
    check: bool = False,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a real git subprocess in ``cwd`` and optionally fail on non-zero exit."""
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        env=dict(env) if env is not None else None,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr or proc.stdout}"
        )
    return proc


def init_git_repo(
    repo_dir: Path | str,
    *,
    branch: str = "main",
    bare: bool = False,
    name: str = "Test",
    email: str = "test@local",
    initial_files: Mapping[str, str] | None = None,
    initial_message: str = "chore: base",
) -> Path:
    """Initialize a real bare or working git repository in ``repo_dir``."""
    path = Path(repo_dir)
    path.mkdir(parents=True, exist_ok=True)
    if bare:
        run_git(path, "init", "--bare", "-b", branch, check=True)
        return path
    run_git(path, "init", "-b", branch, check=True)
    run_git(path, "config", "user.name", name, check=True)
    run_git(path, "config", "user.email", email, check=True)
    run_git(path, "config", "commit.gpgsign", "false", check=True)
    if initial_files:
        commit_files(path, initial_files, initial_message)
    return path


def commit_files(
    repo_dir: Path | str,
    files: Mapping[str, str],
    message: str,
    *,
    allow_empty: bool = False,
    env: Mapping[str, str] | None = None,
) -> str:
    """Write ``files`` under ``repo_dir``, stage, commit, and return HEAD SHA."""
    root = Path(repo_dir)
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    if files:
        run_git(root, "add", "-A", check=True, env=env)
    cmd = ["commit", "-m", message]
    if allow_empty:
        cmd.insert(1, "--allow-empty")
    run_git(root, *cmd, check=True, env=env)
    return run_git(root, "rev-parse", "HEAD", check=True, env=env).stdout.strip()


def make_attestation_block(
    shas: Sequence[str],
    *,
    reason: str | None = "audited",
    version: int = 1,
) -> str:
    """Build an ``aimba-retroactive-attestation`` HTML comment block."""
    payload: dict[str, object] = {"version": version, "attested_commits": list(shas)}
    if reason is not None:
        payload["reason"] = reason
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"
