"""Shared stdlib-only GitHub auth, managed target-repo clone, and governance helpers."""
from __future__ import annotations

import base64
import datetime as dt
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

DEFAULT_STATE_DIR = "/var/lib/aimba-release-train"
DEFAULT_SYNC_REPO_NAME = "aimba-sync-repo"
DEFAULT_TRUSTED_LOGINS = frozenset({"oahcom", "aimba-release-train", "github-actions[bot]"})
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_FENCED_CODE_RE = re.compile(r"(?m)^[ \t]*(`{3,}|~{3,})[^\n]*\n.*?^[ \t]*\1[ \t]*$", re.DOTALL)
_BLOCKQUOTE_LINE_RE = re.compile(r"(?m)^[ \t]*>.*$")


def is_valid_calendar_date(date_str: str) -> bool:
    raw = (date_str or "").strip()
    if not _DATE_RE.fullmatch(raw):
        return False
    try:
        dt.date.fromisoformat(raw)
        return True
    except ValueError:
        return False


def resolve_trusted_logins(trusted_logins: Sequence[str] | None = None) -> frozenset[str]:
    if trusted_logins is not None:
        return frozenset(x.strip().lower() for x in trusted_logins if x and x.strip())
    raw = (os.environ.get("AIMBA_OWNER_GATE_TRUSTED_LOGINS") or "").strip()
    extra = {x.strip().lower() for x in raw.split(",") if x.strip()} if raw else set()
    return frozenset(x.lower() for x in DEFAULT_TRUSTED_LOGINS) | extra


def strip_markdown_quotes_and_code(text: str) -> str:
    """Remove fenced code blocks (``` / ~~~) and blockquote lines (>) before directive/receipt parsing."""
    cleaned = _FENCED_CODE_RE.sub("", text or "")
    return _BLOCKQUOTE_LINE_RE.sub("", cleaned)


def build_github_git_env(
    base_env: Mapping[str, str] | None = None,
    *,
    token: str | None = None,
) -> dict[str, str]:
    """Build git env with in-memory GitHub HTTPS extraheader auth (never written to .git/config)."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    tok = (token if token is not None else (env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or "")).strip()
    if not tok:
        return env
    b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
    try:
        count = int((env.get("GIT_CONFIG_COUNT") or "0").strip() or "0")
    except ValueError:
        count = 0
    env[f"GIT_CONFIG_KEY_{count}"] = "http.https://github.com/.extraheader"
    env[f"GIT_CONFIG_VALUE_{count}"] = f"AUTHORIZATION: basic {b64}"
    env["GIT_CONFIG_COUNT"] = str(count + 1)
    return env


def resolve_managed_repo_dir(
    target_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    em = os.environ if env is None else env
    if target_dir is not None and str(target_dir).strip():
        return Path(target_dir)
    explicit = (em.get("AIMBA_SYNC_REPO_DIR") or "").strip()
    if explicit:
        return Path(explicit)
    state_dir = (em.get("AIMBA_STATE_DIR") or DEFAULT_STATE_DIR).strip() or DEFAULT_STATE_DIR
    return Path(state_dir) / DEFAULT_SYNC_REPO_NAME


def _is_non_bare_git_repo(repo_dir: Path, *, run_fn: Callable[..., Any], env: Mapping[str, str]) -> bool:
    if not (repo_dir / ".git").exists():
        return False
    proc = run_fn(
        ["git", "rev-parse", "--is-bare-repository"],
        cwd=str(repo_dir), capture_output=True, text=True, timeout=15, check=False, env=env,
    )
    return proc.returncode == 0 and (proc.stdout or "").strip().lower() == "false"


def ensure_managed_target_repo(
    repo_slug: str,
    *,
    target_dir: Path | str | None = None,
    reference_repo: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    run_fn: Callable[..., Any] = subprocess.run,
) -> Path:
    """Ensure a writable non-bare clone of `repo_slug` exists with authenticated HTTPS origin."""
    em = os.environ if env is None else env
    git_env = build_github_git_env(em)
    dest = resolve_managed_repo_dir(target_dir, env=em)
    remote_url = f"https://github.com/{repo_slug.strip()}.git"

    if not _is_non_bare_git_repo(dest, run_fn=run_fn, env=git_env):
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone"]
        raw_ref = reference_repo if reference_repo is not None else (em.get("AIMBA_GIT_REFERENCE_REPO") or "").strip()
        if raw_ref and Path(raw_ref).exists() and os.access(raw_ref, os.R_OK):
            cmd.extend(["--reference-if-able", str(raw_ref)])
        cmd.extend([remote_url, str(dest)])
        proc = run_fn(cmd, capture_output=True, text=True, timeout=300, check=False, env=git_env)
        if proc.returncode != 0:
            raise RuntimeError(f"git clone {repo_slug} into {dest} failed (rc={proc.returncode}): {(proc.stderr or '').strip()[:300]}")

    cur_url = run_fn(
        ["git", "remote", "get-url", "origin"],
        cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env,
    )
    if cur_url.returncode != 0 or (cur_url.stdout or "").strip() != remote_url:
        set_proc = run_fn(
            ["git", "remote", "set-url", "origin", remote_url],
            cwd=str(dest), capture_output=True, text=True, timeout=15, check=False, env=git_env,
        )
        if set_proc.returncode != 0:
            raise RuntimeError(f"git remote set-url origin failed: {(set_proc.stderr or '').strip()[:200]}")
    return dest
