"""Fail-Closed protected governance path guard using git diff --raw -z -M -C."""

from __future__ import annotations

import os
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
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_SYMLINK_MODE = "120000"
_GITLINK_MODE = "160000"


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


def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _normalize_rel_posix(raw_path: str) -> str:
    if "\x00" in raw_path or "\r" in raw_path or "\n" in raw_path:
        raise ValueError(f"Control characters forbidden in path: {raw_path!r}")
    p = raw_path.replace("\\", "/")
    parts = [seg for seg in p.split("/") if seg not in ("", ".")]
    return "/".join(parts)


def _validate_pattern(raw_pattern: str) -> str:
    if not isinstance(raw_pattern, str) or not raw_pattern.strip():
        raise ValueError(f"Invalid empty governance pattern: {raw_pattern!r}")
    stripped = raw_pattern.strip()
    if "\x00" in stripped or "\r" in stripped or "\n" in stripped:
        raise ValueError(f"Control characters forbidden in governance pattern: {raw_pattern!r}")
    raw_posix = stripped.replace("\\", "/")
    if raw_posix.startswith("/") or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_posix):
        raise ValueError(f"Unsafe governance pattern: {raw_pattern!r}")
    pat = _normalize_rel_posix(raw_posix)
    if not pat or ".." in pat.split("/"):
        raise ValueError(f"Unsafe governance pattern: {raw_pattern!r}")
    return pat


def compile_governance_glob(raw_pattern: str) -> tuple[str, re.Pattern[str]]:
    """Compile a repo-relative glob pattern (** crosses /, * does not) into a case-insensitive regex."""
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
    return pat, re.compile("".join(parts), re.IGNORECASE)


def _run_git_bytes(argv: Sequence[str], *, cwd: Path, timeout: float) -> bytes:
    """Run git using safe flags and cancellable subprocess when a ShutdownSignalGuard is active."""
    try:
        from scripts.ci.release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS
        from scripts.ci.release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess
    except ImportError:
        from release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS  # type: ignore[no-redef]
        from release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]
    full_argv = ["git", *_SAFE_GIT_CONFIG_FLAGS, *argv]
    guard = get_active_signal_guard()
    if guard is not None:
        proc = run_cancellable_subprocess(full_argv, cwd=str(cwd), env=_git_env(), timeout=timeout, guard=guard, text=False)
        if proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, full_argv, proc.stdout, proc.stderr)
        return proc.stdout if isinstance(proc.stdout, bytes) else (proc.stdout or "").encode("utf-8", errors="surrogateescape")
    done = subprocess.run(full_argv, cwd=str(cwd), env=_git_env(), capture_output=True, timeout=timeout, check=True)
    return done.stdout


def _read_symlink_target(repo_root: Path, commit_sha: str, rel_path: str, timeout: float) -> str:
    raw = _run_git_bytes(["-c", "core.quotePath=false", "show", f"{commit_sha}:{rel_path}"], cwd=repo_root, timeout=timeout)
    return raw.decode("utf-8", errors="surrogateescape")


def _is_raw_absolute_path(raw_path: str) -> bool:
    norm = raw_path.replace("\\", "/")
    return norm.startswith("/") or bool(_DRIVE_LETTER_RE.match(norm))


def _resolve_symlink_path(link_path: str, target: str) -> tuple[str | None, bool]:
    if not target or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return target, True
    norm_t = target.replace("\\", "/")
    if norm_t.startswith("/") or _DRIVE_LETTER_RE.match(norm_t):
        return target, True
    parent = posixpath.dirname(_normalize_rel_posix(link_path))
    joined = posixpath.normpath(posixpath.join(parent, norm_t))
    if joined == ".." or joined.startswith("../"):
        return joined, True
    if joined == ".":
        return ".", False
    return _normalize_rel_posix(joined), False


def _compile_segment_regex(seg: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    for ch in seg:
        if ch == "*":
            parts.append("[^/]*")
        elif ch == "?":
            parts.append("[^/]")
        else:
            parts.append(re.escape(ch))
    parts.append("$")
    return re.compile("".join(parts), re.IGNORECASE)


def _is_ancestor_of_pattern(cand: str, pat: str) -> bool:
    if cand in ("", "."):
        return True
    pat_parts = pat.split("/")
    cand_parts = cand.split("/")
    for idx, c_seg in enumerate(cand_parts):
        if idx >= len(pat_parts):
            return False
        p_seg = pat_parts[idx]
        if "**" in p_seg:
            return True
        if not _compile_segment_regex(p_seg).fullmatch(c_seg):
            return False
    return True


def _match_candidate(cand: str, compiled: Sequence[tuple[str, re.Pattern[str]]], *, is_dir_like: bool) -> str | None:
    for pat, rx in compiled:
        if rx.fullmatch(cand):
            return pat
        if is_dir_like and (
            (pat.endswith("/**") and rx.fullmatch(cand + "/"))
            or _is_ancestor_of_pattern(cand, pat)
        ):
            return pat
    return None


def _build_entry(
    repo_root: Path,
    commit_sha: str,
    raw_rel_path: str,
    change_type: str,
    mode: str,
    timeout: float,
) -> GovernanceDiffEntry:
    norm_path = _normalize_rel_posix(raw_rel_path)
    target = _read_symlink_target(repo_root, commit_sha, raw_rel_path, timeout) if mode == _SYMLINK_MODE else None
    return GovernanceDiffEntry(path=norm_path, change_type=change_type, new_mode=mode, symlink_target=target)


def collect_pr_governance_diff_entries(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 30.0,
) -> tuple[GovernanceDiffEntry, ...]:
    """Collect real git diff --raw -z -M -C entries (callers must pass merge-base as base_sha)."""
    b = str(base_sha or "").strip().lower()
    h = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b) and _HEX40_RE.fullmatch(h)):
        raise ValueError(f"Expected 40-char commit SHAs, got base={base_sha!r}, head={head_sha!r}")
    if b == h:
        return ()
    raw_diff = _run_git_bytes(
        [
            "-c", "core.quotePath=false", "diff",
            "--raw", "--no-abbrev", "-z", "-M", "-C", "--no-ext-diff", "--ignore-submodules=none",
            b, h,
        ],
        cwd=repo_root,
        timeout=timeout,
    )
    tokens = raw_diff.decode("utf-8", errors="surrogateescape").split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    entries: list[GovernanceDiffEntry] = []
    idx = 0
    while idx < len(tokens):
        m = _RAW_HEADER_RE.match(tokens[idx])
        if m is None:
            raise ValueError(f"Malformed git diff --raw header: {tokens[idx]!r}")
        status_code = m.group("status")[0]
        old_mode, new_mode = m.group("old_mode"), m.group("new_mode")
        idx += 1
        if status_code in ("R", "C"):
            raw_old, raw_new = tokens[idx], tokens[idx + 1]
            idx += 2
            entries.append(_build_entry(repo_root, b, raw_old, status_code, old_mode, timeout))
            entries.append(_build_entry(repo_root, h, raw_new, status_code, new_mode, timeout))
        elif status_code == "D":
            raw_p = tokens[idx]
            idx += 1
            entries.append(_build_entry(repo_root, b, raw_p, status_code, old_mode, timeout))
        else:
            raw_p = tokens[idx]
            idx += 1
            if old_mode in (_SYMLINK_MODE, _GITLINK_MODE) and status_code != "A":
                entries.append(_build_entry(repo_root, b, raw_p, status_code, old_mode, timeout))
            entries.append(_build_entry(repo_root, h, raw_p, status_code, new_mode, timeout))
    return tuple(entries)


def _entry_candidates(entry: GovernanceDiffEntry) -> tuple[tuple[str, ...], str, bool, str | None]:
    if entry.new_mode == _SYMLINK_MODE:
        resolved, escapes = _resolve_symlink_path(entry.path, entry.symlink_target or "")
        if escapes:
            return (), "SYMLINK", True, "<symlink-escape>"
        return (entry.path, resolved if resolved is not None else entry.path), "SYMLINK", True, None
    return (entry.path,), entry.change_type, entry.new_mode == _GITLINK_MODE, None


def match_protected_governance_paths(
    diff_entries: Sequence[GovernanceDiffEntry | tuple[str, str]],
    protected_patterns: Sequence[str],
) -> tuple[GovernancePathHit, ...]:
    """Match diff entries against protected globs (Fail-Closed on empty rules, escaping symlinks, or dir symlinks/gitlinks)."""
    if not protected_patterns:
        raise ValueError("protected_patterns must be non-empty when governance path guard is enabled")
    compiled = [compile_governance_glob(p) for p in protected_patterns]
    hits: list[GovernancePathHit] = []
    for raw in diff_entries:
        raw_path = raw.path if isinstance(raw, GovernanceDiffEntry) else raw[1]
        raw_ctype = raw.change_type if isinstance(raw, GovernanceDiffEntry) else raw[0]
        if _is_raw_absolute_path(raw_path) or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
            hits.append(GovernancePathHit(path=raw_path, matched_pattern="<path-traversal>", change_type=raw_ctype))
            continue
        if isinstance(raw, GovernanceDiffEntry):
            entry = GovernanceDiffEntry(
                path=_normalize_rel_posix(raw.path),
                change_type=raw.change_type,
                new_mode=raw.new_mode,
                symlink_target=raw.symlink_target,
            )
        else:
            entry = GovernanceDiffEntry(path=_normalize_rel_posix(raw[1]), change_type=raw[0])
        candidates, ctype, is_dir_like, direct_hit = _entry_candidates(entry)
        if direct_hit is not None:
            hits.append(GovernancePathHit(path=entry.path, matched_pattern=direct_hit, change_type=ctype))
            continue
        for cand in candidates:
            if ".." in cand.split("/"):
                hits.append(GovernancePathHit(path=entry.path, matched_pattern="<path-traversal>", change_type=ctype))
                break
            matched = _match_candidate(cand, compiled, is_dir_like=is_dir_like)
            if matched is not None:
                hits.append(GovernancePathHit(path=entry.path, matched_pattern=matched, change_type=ctype))
                break
    return tuple(hits)
