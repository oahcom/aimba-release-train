"""Fail-Closed protected governance path guard using git diff --raw -z -M -C."""

from __future__ import annotations

import posixpath
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_RAW_HEADER_RE = re.compile(
    r"^:(?P<old_mode>[0-7]{6})\s+(?P<new_mode>[0-7]{6})\s+"
    r"(?P<old_sha>[0-9a-f]{40,64})\s+(?P<new_sha>[0-9a-f]{40,64})\s+"
    r"(?P<status>[A-Z][0-9]*)$"
)
_SYMLINK_MODE = "120000"


@dataclass(frozen=True)
class GovernancePathHit:
    path: str
    matched_pattern: str
    change_type: str


@dataclass(frozen=True)
class GovernanceDiffEntry:
    path: str
    change_type: str
    new_mode: str = "100644"
    symlink_target: str | None = None


def _normalize_rel_posix(raw_path: str) -> str:
    if "\x00" in raw_path:
        raise ValueError(f"NUL byte forbidden in path: {raw_path!r}")
    p = raw_path.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = re.sub(r"/{2,}", "/", p)
    return p


def _validate_pattern(raw_pattern: str) -> str:
    if not isinstance(raw_pattern, str) or not raw_pattern.strip():
        raise ValueError(f"Invalid empty governance pattern: {raw_pattern!r}")
    pat = _normalize_rel_posix(raw_pattern.strip())
    if pat.startswith("/") or ".." in pat.split("/"):
        raise ValueError(f"Unsafe governance pattern: {raw_pattern!r}")
    return pat


def compile_governance_glob(raw_pattern: str) -> tuple[str, re.Pattern[str]]:
    """Compile a repo-relative glob pattern (** crosses /, * does not) into an anchored regex."""
    pat = _validate_pattern(raw_pattern)
    parts: list[str] = ["^"]
    i = 0
    n = len(pat)
    while i < n:
        if pat.startswith("**/", i):
            parts.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            parts.append(".*")
            i += 2
        elif pat[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pat[i]))
            i += 1
    parts.append("$")
    flags = re.IGNORECASE if pat.lower().startswith(".github/") else 0
    return pat, re.compile("".join(parts), flags)


def _read_symlink_target(repo_root: Path, head_sha: str, rel_path: str, timeout: float) -> str:
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "show", f"{head_sha}:{rel_path}"],
        cwd=str(repo_root),
        capture_output=True,
        timeout=timeout,
        check=True,
    )
    return proc.stdout.decode("utf-8", errors="surrogateescape").rstrip("\r\n")


def _resolve_symlink_path(link_path: str, target: str) -> tuple[str | None, bool]:
    if not target or "\x00" in target:
        return None, True
    if target.startswith("/"):
        return target, True
    parent = posixpath.dirname(_normalize_rel_posix(link_path))
    joined = posixpath.normpath(posixpath.join(parent, target.replace("\\", "/")))
    if joined == ".." or joined.startswith("../"):
        return joined, True
    return _normalize_rel_posix(joined), False


def collect_pr_governance_diff_entries(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 30.0,
) -> tuple[GovernanceDiffEntry, ...]:
    """Collect real git diff --raw -z -M -C entries including rename/copy sides and symlinks."""
    b = str(base_sha or "").strip().lower()
    h = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(h)):
        raise ValueError(f"Expected 40-char commit SHAs, got base={base_sha!r}, head={head_sha!r}")
    if b == h:
        return ()
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--raw", "--no-abbrev", "-z", "-M", "-C", "--no-ext-diff", b, h],
        cwd=str(repo_root),
        capture_output=True,
        timeout=timeout,
        check=True,
    )
    tokens = proc.stdout.decode("utf-8", errors="surrogateescape").split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    entries: list[GovernanceDiffEntry] = []
    idx = 0
    while idx < len(tokens):
        m = _RAW_HEADER_RE.match(tokens[idx])
        if m is None:
            raise ValueError(f"Malformed git diff --raw header: {tokens[idx]!r}")
        status_code = m.group("status")[0]
        new_mode = m.group("new_mode")
        idx += 1
        if status_code in ("R", "C"):
            old_p = _normalize_rel_posix(tokens[idx])
            new_p = _normalize_rel_posix(tokens[idx + 1])
            idx += 2
            entries.append(GovernanceDiffEntry(path=old_p, change_type=status_code, new_mode=m.group("old_mode")))
            target = _read_symlink_target(repo_root, h, new_p, timeout) if new_mode == _SYMLINK_MODE else None
            entries.append(GovernanceDiffEntry(path=new_p, change_type=status_code, new_mode=new_mode, symlink_target=target))
        else:
            path_p = _normalize_rel_posix(tokens[idx])
            idx += 1
            target = _read_symlink_target(repo_root, h, path_p, timeout) if new_mode == _SYMLINK_MODE else None
            entries.append(GovernanceDiffEntry(path=path_p, change_type=status_code, new_mode=new_mode, symlink_target=target))
    return tuple(entries)


def match_protected_governance_paths(
    diff_entries: Sequence[GovernanceDiffEntry | tuple[str, str]],
    protected_patterns: Sequence[str],
) -> tuple[GovernancePathHit, ...]:
    """Match diff entries against protected globs (Fail-Closed on empty rules or escaping symlinks)."""
    if not protected_patterns:
        raise ValueError("protected_patterns must be non-empty when governance path guard is enabled")
    compiled = [compile_governance_glob(p) for p in protected_patterns]
    hits: list[GovernancePathHit] = []
    for raw in diff_entries:
        if isinstance(raw, GovernanceDiffEntry):
            entry = raw
        else:
            entry = GovernanceDiffEntry(path=_normalize_rel_posix(raw[1]), change_type=raw[0])
        if entry.new_mode == _SYMLINK_MODE:
            resolved, escapes = _resolve_symlink_path(entry.path, entry.symlink_target or "")
            if escapes:
                hits.append(GovernancePathHit(path=entry.path, matched_pattern="<symlink-escape>", change_type="SYMLINK"))
                continue
            candidates = (entry.path, resolved or entry.path)
            ctype = "SYMLINK"
        else:
            candidates = (entry.path,)
            ctype = entry.change_type
        for cand in candidates:
            if cand.startswith("/") or ".." in cand.split("/"):
                hits.append(GovernancePathHit(path=entry.path, matched_pattern="<path-traversal>", change_type=ctype))
                break
            matched = next((pat for pat, rx in compiled if rx.fullmatch(cand)), None)
            if matched is not None:
                hits.append(GovernancePathHit(path=entry.path, matched_pattern=matched, change_type=ctype))
                break
    return tuple(hits)
