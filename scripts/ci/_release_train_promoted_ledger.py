"""Durable, fail-closed promoted-commit ledger (`orig_sha -> main_sha`).

Records commits promoted from ``release/*`` onto ``main`` (via cherry-pick,
bundle combine, or confirmed ``skipped_empty``) only after ``main`` push
succeeds. Reads verify that every recorded ``main_sha`` is an ancestor of
the current ``origin/main`` before trusting it to skip ``orig_sha``; any
missing, corrupt, unreadable, or stale entry fails closed (returns empty and
falls back to normal verification).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Sequence, Set, Tuple

try:
    from scripts.ci._release_train_state_io import (
        StateIOError,
        locked_state_file,
        read_json_object_nofollow,
        rmw_json_object,
    )
except ImportError:  # pragma: no cover
    from _release_train_state_io import (  # type: ignore[no-redef]
        StateIOError,
        locked_state_file,
        read_json_object_nofollow,
        rmw_json_object,
    )

SCHEMA_VERSION = 1
DEFAULT_STATE_DIR = "/var/lib/aimba-release-train"
DEFAULT_LEDGER_FILENAME = "promoted_commit_ledger.json"
LEDGER_PATH_ENV = "AIMBA_PROMOTED_LEDGER_PATH"
MAX_LEDGER_BYTES = 8 * 1024 * 1024

ALLOWED_MODES = frozenset({"cherry_pick", "bundle_combine", "skipped_empty", "promoted"})
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_CHERRY_PICK_FOOTER_RE = re.compile(r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$")


def _normalize_sha(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if _HEX40_RE.fullmatch(text) else ""


def _normalize_repo(value: Any) -> str:
    return str(value or "").strip().lower()


def resolve_promoted_ledger_path(ledger_path: Optional[Path | str] = None) -> Path:
    """Resolve the durable promoted-commit ledger path."""
    if ledger_path is not None and str(ledger_path).strip():
        return Path(ledger_path)
    explicit = (os.environ.get(LEDGER_PATH_ENV) or "").strip()
    if explicit:
        return Path(explicit)
    state_dir = (
        (os.environ.get("AIMBA_RELEASE_TRAIN_STATE_DIR") or "").strip()
        or (os.environ.get("AIMBA_STATE_DIR") or "").strip()
        or DEFAULT_STATE_DIR
    )
    return Path(state_dir) / DEFAULT_LEDGER_FILENAME


def _default_is_ancestor(repo_dir: str, ancestor: str, descendant: str) -> bool:
    """Fail-closed ancestry probe: True only when git exits 0."""
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--is-ancestor", ancestor, descendant],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _read_ledger_entries_fail_closed(path: Path) -> Optional[Dict[str, Any]]:
    """Read validated ledger entries under shared flock; return None on any error."""
    try:
        with locked_state_file(path, shared=True):
            data = read_json_object_nofollow(path, max_bytes=MAX_LEDGER_BYTES)
    except (StateIOError, OSError) as exc:
        print(
            f"[release-train] event=promoted_ledger_read_failed path={path} "
            f"error={type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return None
    if data is None:
        return None
    if data.get("schema_version") != SCHEMA_VERSION:
        print(
            f"[release-train] event=promoted_ledger_schema_mismatch path={path} "
            f"schema_version={data.get('schema_version')!r}",
            file=sys.stderr,
        )
        return None
    entries = data.get("entries")
    if not isinstance(entries, dict):
        print(
            f"[release-train] event=promoted_ledger_corrupt path={path} "
            "reason=entries_not_object",
            file=sys.stderr,
        )
        return None
    return entries


def lookup_verified_promoted_shas(
    candidate_shas: Iterable[str],
    current_main_sha: str,
    *,
    repo_dir: str,
    ledger_path: Optional[Path | str] = None,
    repo: str = "",
    is_ancestor_fn: Optional[Callable[[str, str, str], bool]] = None,
) -> Set[str]:
    """Return candidate original SHAs proven promoted into current_main_sha via ledger.

    Fail-closed: missing, corrupt, unreadable, repo-mismatched, or non-ancestor
    entries are ignored so the caller falls back to normal verification.
    """
    norm_main = _normalize_sha(current_main_sha)
    if not norm_main:
        return set()
    wanted = {s for raw in candidate_shas if (s := _normalize_sha(raw))}
    if not wanted:
        return set()

    path = resolve_promoted_ledger_path(ledger_path)
    entries = _read_ledger_entries_fail_closed(path)
    if not entries:
        return set()

    norm_repo = _normalize_repo(repo)
    check_ancestor = is_ancestor_fn or _default_is_ancestor
    ancestry_cache: Dict[str, bool] = {}
    verified: Set[str] = set()

    for orig_sha in wanted:
        record = entries.get(orig_sha)
        if not isinstance(record, Mapping):
            continue
        recorded_main = _normalize_sha(record.get("main_sha"))
        if not recorded_main:
            continue
        entry_repo = _normalize_repo(record.get("repo"))
        if norm_repo and entry_repo and entry_repo != norm_repo:
            continue
        if recorded_main not in ancestry_cache:
            ancestry_cache[recorded_main] = (
                True
                if recorded_main == norm_main
                else bool(check_ancestor(repo_dir, recorded_main, norm_main))
            )
        if ancestry_cache[recorded_main]:
            verified.add(orig_sha)
    return verified


def record_promoted_commits(
    mappings: Sequence[Mapping[str, Any]],
    *,
    target_main_sha: str = "",
    repo_dir: Optional[str] = None,
    ledger_path: Optional[Path | str] = None,
    repo: str = "",
    is_ancestor_fn: Optional[Callable[[str, str, str], bool]] = None,
) -> int:
    """Atomically record verified ``orig_sha -> main_sha`` entries after main push.

    Returns the number of entries added or updated. Fail-closed on invalid SHAs,
    unknown modes, or (when ``repo_dir`` and ``target_main_sha`` are given) any
    ``main_sha`` that is not an ancestor of ``target_main_sha``.
    """
    norm_target = _normalize_sha(target_main_sha)
    norm_repo = _normalize_repo(repo)
    check_ancestor = is_ancestor_fn or _default_is_ancestor
    ancestry_cache: Dict[str, bool] = {}
    validated: list[Tuple[str, str, str]] = []

    for item in mappings:
        if not isinstance(item, Mapping):
            continue
        orig_sha = _normalize_sha(item.get("orig_sha"))
        main_sha = _normalize_sha(item.get("main_sha")) or norm_target
        mode = str(item.get("mode") or "promoted").strip().lower()
        if not orig_sha or not main_sha or mode not in ALLOWED_MODES:
            continue
        if repo_dir and norm_target and main_sha != norm_target:
            if main_sha not in ancestry_cache:
                ancestry_cache[main_sha] = bool(check_ancestor(repo_dir, main_sha, norm_target))
            if not ancestry_cache[main_sha]:
                continue
        validated.append((orig_sha, main_sha, mode))

    if not validated:
        return 0

    path = resolve_promoted_ledger_path(ledger_path)
    recorded_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _mutate(state: Dict[str, Any]) -> int:
        if state and state.get("schema_version") not in (None, SCHEMA_VERSION):
            raise StateIOError(
                f"Refusing to mutate ledger with unsupported schema_version="
                f"{state.get('schema_version')!r}"
            )
        entries = state.get("entries")
        if entries is None:
            entries = {}
        elif not isinstance(entries, dict):
            raise StateIOError("Refusing to mutate ledger with non-object 'entries'")
        state["schema_version"] = SCHEMA_VERSION
        state["entries"] = entries
        written = 0
        for orig_sha, main_sha, mode in validated:
            entry: Dict[str, str] = {
                "main_sha": main_sha,
                "mode": mode,
                "recorded_at": recorded_at,
            }
            if norm_repo:
                entry["repo"] = norm_repo
            entries[orig_sha] = entry
            written += 1
        return written

    try:
        return int(
            rmw_json_object(
                path,
                _mutate,
                indent=2,
                sort_keys=True,
                max_bytes=MAX_LEDGER_BYTES,
                write_when=lambda count: count > 0,
            )
        )
    except (StateIOError, OSError) as exc:
        print(
            f"[release-train] event=promoted_ledger_write_failed path={path} "
            f"error={type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 0


def collect_pushed_commit_mappings(
    repo_dir: str,
    main_before: str,
    target_sha: str,
    *,
    explicit_mappings: Sequence[Mapping[str, Any]] = (),
) -> list[Dict[str, str]]:
    """Derive ``orig_sha -> main_sha`` mappings for commits pushed in main_before..target_sha."""
    norm_before = _normalize_sha(main_before)
    norm_target = _normalize_sha(target_sha)
    if not norm_target:
        return []

    mappings: list[Dict[str, str]] = []
    if norm_before and norm_before != norm_target:
        try:
            rev = subprocess.run(
                ["git", "rev-list", "--first-parent", f"{norm_before}..{norm_target}"],
                cwd=repo_dir,
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            rev = None
        if rev is not None and rev.returncode == 0:
            for line in rev.stdout.splitlines():
                commit_sha = _normalize_sha(line)
                if not commit_sha:
                    continue
                try:
                    msg = subprocess.run(
                        ["git", "show", "-s", "--format=%B", commit_sha],
                        cwd=repo_dir,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                except (OSError, subprocess.SubprocessError):
                    continue
                if msg.returncode != 0:
                    continue
                footers = _CHERRY_PICK_FOOTER_RE.findall(msg.stdout or "")
                mode = "bundle_combine" if len(footers) >= 2 else "cherry_pick"
                for orig_sha in footers:
                    mappings.append({
                        "orig_sha": orig_sha.lower(),
                        "main_sha": commit_sha,
                        "mode": mode,
                    })

    for item in explicit_mappings:
        if not isinstance(item, Mapping):
            continue
        orig_sha = _normalize_sha(item.get("orig_sha"))
        main_sha = _normalize_sha(item.get("main_sha")) or norm_target
        mode = str(item.get("mode") or "promoted").strip().lower()
        if orig_sha and main_sha and mode in ALLOWED_MODES:
            mappings.append({"orig_sha": orig_sha, "main_sha": main_sha, "mode": mode})
    return mappings


def record_promoted_commits_after_main_push(
    repo_dir: str,
    *,
    main_before: str,
    target_sha: str,
    explicit_mappings: Sequence[Mapping[str, Any]] = (),
    ledger_path: Optional[Path | str] = None,
    repo: str = "",
) -> int:
    """Collect and persist promoted commit mappings strictly after main push succeeded."""
    mappings = collect_pushed_commit_mappings(
        repo_dir,
        main_before,
        target_sha,
        explicit_mappings=explicit_mappings,
    )
    if not mappings:
        return 0
    return record_promoted_commits(
        mappings,
        target_main_sha=target_sha,
        repo_dir=repo_dir,
        ledger_path=ledger_path,
        repo=repo,
    )
