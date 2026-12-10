"""Shared Git subprocess and 40-char hex SHA validation helpers for release-train modules."""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Sequence

sys.modules.setdefault("release_train_git_utils", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_git_utils", sys.modules[__name__])

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _require_hex40(value: str, label: str) -> str:
    """Validate and normalize a 40-character hexadecimal Git SHA (Fail-Closed)."""
    clean = str(value or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean):
        raise RuntimeError(f"Fail-Closed: invalid 40-char SHA for {label}: {value!r}")
    return clean


def _run_git(repo_dir: str, args: Sequence[str], *, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    """Run a git command in ``repo_dir`` without raising on non-zero exit status."""
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
