"""Shared Git and 40-char SHA validation helpers for release train modules."""
from __future__ import annotations

import re
import subprocess
from typing import Sequence

_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _require_hex40(value: str, label: str = "sha") -> str:
    clean = str(value or "").strip().lower()
    if not _HEX40_RE.fullmatch(clean):
        raise RuntimeError(f"Fail-Closed: invalid 40-char SHA for {label}: {value!r}")
    return clean


def _run_git(
    repo_dir: str,
    args: Sequence[str],
    *,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
