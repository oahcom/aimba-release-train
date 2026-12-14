#!/usr/bin/env python3
"""Owner domain-scope fingerprint computation and repository identifier normalization.

Extracted from `scripts/ci/release_train_drift_gate.py` so both modules remain
compact and below cyclomatic complexity thresholds.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_approval_roster import (
        map_changed_paths_to_owners,
        normalize_changed_path,
    )
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        map_changed_paths_to_owners,
        normalize_changed_path,
    )

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_REPO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_GIT_REMOTE_REPO_RE = re.compile(
    r"(?:^(?:https?|ssh)://[^/]+/|^[a-z0-9._-]+@[^:]+:)(?P<slug>[^/\s]+/[^/\s]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_RAW_DIFF_HEADER_RE = re.compile(
    r"^:(?P<src_mode>[0-7]{6})\s+(?P<dst_mode>[0-7]{6})\s+"
    r"(?P<src_blob>[0-9a-f]{40,64})\s+(?P<dst_blob>[0-9a-f]{40,64})\s+"
    r"(?P<status>[A-Z][0-9]*)$"
)

RawDiffEntry = Tuple[str, str, str, str, str]


def _parse_git_raw_diff_z(raw_output: str) -> Optional[Dict[str, RawDiffEntry]]:
    """Parse NUL-delimited `git diff --raw --no-renames --full-index -z` output (Fail-Closed)."""
    if not raw_output:
        return {}
    tokens = raw_output.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if len(tokens) % 2 != 0:
        return None
    entries: Dict[str, RawDiffEntry] = {}
    for idx in range(0, len(tokens), 2):
        match = _RAW_DIFF_HEADER_RE.match(tokens[idx])
        raw_path = tokens[idx + 1]
        if raw_path != raw_path.strip():
            return None
        norm_path = normalize_changed_path(raw_path)
        if match is None or not norm_path or norm_path in entries:
            return None
        entries[norm_path] = (
            match.group("src_mode"),
            match.group("dst_mode"),
            match.group("src_blob"),
            match.group("dst_blob"),
            match.group("status"),
        )
    return entries


def normalize_repo_id(repo: Optional[str]) -> Optional[str]:
    """Normalize and strictly validate a GitHub-style `owner/repo` identifier (Fail-Closed)."""
    if repo is None or not isinstance(repo, str):
        return None
    raw = repo.strip()
    if raw.lower().endswith(".git"):
        raw = raw[:-4]
    raw = raw.strip("/").lower()
    if not raw or ".." in raw or not _REPO_ID_RE.fullmatch(raw):
        return None
    return raw


def _remaining_timeout(
    default_timeout: float,
    deadline_monotonic: Optional[float],
    *,
    clock_fn: Callable[[], float] = time.monotonic,
    context: str = "git subprocess",
) -> float:
    if deadline_monotonic is None:
        return float(default_timeout)
    remaining = deadline_monotonic - clock_fn()
    if remaining <= 0.0:
        raise TimeoutError(f"deadline reached before {context}")
    return min(float(default_timeout), remaining)


def _resolve_repo_id_from_git_remote(
    repo_root: Path,
    *,
    timeout: float = 10.0,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    """Resolve normalized `owner/repo` from git remote `origin` (returns None on failure)."""
    eff_timeout = _remaining_timeout(
        timeout, deadline_monotonic, clock_fn=clock_fn, context="git config remote.origin.url"
    )
    try:
        proc = subprocess.run(
            ["git", "config", "--get", "remote.origin.url"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise TimeoutError("deadline reached during git config remote.origin.url") from exc
        return None
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    raw_url = (proc.stdout or "").strip()
    match = _GIT_REMOTE_REPO_RE.match(raw_url)
    if match is None:
        return None
    return normalize_repo_id(match.group("slug"))


def collect_git_raw_diff_entries(
    repo_root: Path,
    base_sha: str,
    release_sha: str,
    *,
    timeout: float = 60.0,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Dict[str, RawDiffEntry]]:
    """Run `git diff --raw --no-abbrev --no-renames -z` once for a validated 40-hex commit range."""
    b_sha = str(base_sha or "").strip().lower()
    r_sha = str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha:
        return None
    eff_timeout = _remaining_timeout(
        timeout, deadline_monotonic, clock_fn=clock_fn, context="git diff --raw"
    )
    try:
        proc = subprocess.run(
            [
                "git", "-c", "core.quotePath=false", "diff",
                "--raw", "--no-abbrev", "--no-renames", "--ignore-submodules=none", "--no-ext-diff", "-z",
                b_sha, r_sha,
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise TimeoutError("deadline reached during git diff --raw") from exc
        return None
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    return _parse_git_raw_diff_z(proc.stdout)


def _resolve_unique_merge_base(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 30.0,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    """Return the single unique merge-base commit between `base_sha` and `head_sha` (Fail-Closed)."""
    b_sha = str(base_sha or "").strip().lower()
    h_sha = str(head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(h_sha)) or b_sha == h_sha:
        return None
    eff_timeout = _remaining_timeout(
        timeout, deadline_monotonic, clock_fn=clock_fn, context="git merge-base --all"
    )
    try:
        proc = subprocess.run(
            ["git", "merge-base", "--all", b_sha, h_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=eff_timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise TimeoutError("deadline reached during git merge-base --all") from exc
        return None
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    bases = [ln.strip().lower() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if len(bases) != 1 or not _HEX40_RE.fullmatch(bases[0]):
        return None
    return bases[0]


def collect_pr_git_raw_diff_entries(
    repo_root: Path,
    base_sha: str,
    pr_head_sha: str,
    *,
    timeout: float = 60.0,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Dict[str, RawDiffEntry]]:
    """Collect a PR's own incremental raw diff (`merge-base..pr_head_sha`), Fail-Closed on multi/missing merge-base."""
    mb = _resolve_unique_merge_base(
        repo_root, base_sha, pr_head_sha, timeout=min(timeout, 30.0),
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )
    if mb is None:
        return None
    return collect_git_raw_diff_entries(
        repo_root, mb, pr_head_sha, timeout=timeout,
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )


def _git_commit_exists(repo_root: Path, commit_sha: str, *, timeout: float = 10.0) -> bool:
    try:
        proc = subprocess.run(
            ["git", "cat-file", "-e", f"{commit_sha}^{{commit}}"],
            cwd=str(repo_root), capture_output=True, text=True, timeout=timeout, check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _build_git_fetch_env() -> Dict[str, str]:
    """Build non-interactive git fetch env with GitHub HTTPS auth headers when available."""
    try:
        try:
            from scripts.ci.release_train_github import build_github_git_env
        except ImportError:
            from release_train_github import build_github_git_env  # type: ignore[no-redef]
        env = dict(build_github_git_env())
    except Exception:
        env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _ensure_pr_commit_available(repo_root: Path, pr_num: int, head_sha: str, *, timeout: float = 30.0) -> bool:
    """Verify `head_sha` exists locally as a commit, fetching read-only `origin refs/pull/<pr>/head` on demand."""
    if _git_commit_exists(repo_root, head_sha):
        return True
    try:
        proc = subprocess.run(
            ["git", "fetch", "--no-tags", "origin", f"refs/pull/{pr_num}/head"],
            cwd=str(repo_root), env=_build_git_fetch_env(), capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0 and _git_commit_exists(repo_root, head_sha)


def _resolve_non_chief_owner_spec(
    owner_id: str,
    config: Mapping[str, Any],
) -> Optional[Tuple[str, Mapping[str, Any]]]:
    oid = str(owner_id or "").strip().upper()
    chief = str(config.get("chief_owner", "A")).strip().upper()
    owners = config.get("owners")
    if not isinstance(owners, Mapping) or oid not in owners or oid == chief:
        return None
    spec = owners[oid]
    if not isinstance(spec, Mapping) or bool(spec.get("is_chief_owner")):
        return None
    return oid, spec


def _changed_files_match_diff(
    changed_files: Sequence[str],
    entries_by_path: Mapping[str, RawDiffEntry],
) -> bool:
    normalized_changed: set[str] = set()
    for raw_changed in changed_files:
        if raw_changed != raw_changed.strip():
            return False
        norm_changed = normalize_changed_path(raw_changed)
        if not norm_changed or norm_changed in normalized_changed:
            return False
        normalized_changed.add(norm_changed)
    return normalized_changed == set(entries_by_path)


def _load_owners_config_from_git(repo_root: Path, base_sha: str) -> Optional[Mapping[str, Any]]:
    """Lazily load `release-owners.json` from `base_sha` when caller omits explicit `config`."""
    try:
        try:
            from scripts.ci.release_approval import load_release_owners_from_git
        except ImportError:
            from release_approval import load_release_owners_from_git  # type: ignore[no-redef]
        cfg = load_release_owners_from_git(Path(repo_root), base_sha)
    except Exception:
        return None
    return cfg if isinstance(cfg, Mapping) else None


def extract_owner_scoped_diff_entries(
    owner_id: str,
    config: Mapping[str, Any],
    entries_by_path: Mapping[str, RawDiffEntry],
) -> Optional[Dict[str, RawDiffEntry]]:
    """Pure helper: filter `entries_by_path` to files inside non-chief `owner_id`'s domain."""
    resolved_owner = _resolve_non_chief_owner_spec(owner_id, config)
    if resolved_owner is None:
        return None
    oid, _spec = resolved_owner
    matched_by_owner, _ = map_changed_paths_to_owners(sorted(entries_by_path), config)
    return {rel_path: entries_by_path[rel_path] for rel_path in sorted(matched_by_owner.get(oid, ()))}


def slice_owner_scope_diff_entries(
    owner_id: str,
    config: Mapping[str, Any],
    *,
    repo: str,
    base_sha: str,
    entries_by_path: Mapping[str, RawDiffEntry],
) -> Optional[Tuple[Optional[str], frozenset[str]]]:
    """Pure helper: slice diff entries to `owner_id` domain and compute canonical v3 SHA-256 + touched paths.

    Returns:
      - ``None`` on Fail-Closed anomaly (Chief Owner, unknown owner, invalid repo/base_sha, serialization error).
      - ``(None, frozenset())`` when no changed file in ``entries_by_path`` falls into ``owner_id``'s domain.
      - ``(sha256_hex, frozenset(scoped_paths))`` when one or more changed files fall into ``owner_id``'s domain.
    """
    resolved_owner = _resolve_non_chief_owner_spec(owner_id, config)
    if resolved_owner is None:
        return None
    oid, spec = resolved_owner
    b_sha = str(base_sha or "").strip().lower()
    norm_repo = normalize_repo_id(repo)
    if not _HEX40_RE.fullmatch(b_sha) or norm_repo is None:
        return None
    matched_by_owner, _ = map_changed_paths_to_owners(sorted(entries_by_path), config)
    scoped_paths = sorted(matched_by_owner.get(oid, ()))
    if not scoped_paths:
        return None, frozenset()
    scoped_records: List[List[str]] = [[rel_path, *entries_by_path[rel_path]] for rel_path in scoped_paths]
    try:
        payload = json.dumps(
            {
                "v": 3,
                "repo": norm_repo,
                "owner": oid,
                "owner_spec": dict(spec),
                "base_sha": b_sha,
                "files": scoped_records,
            },
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=True,
        )
    except (TypeError, ValueError):
        return None
    return hashlib.sha256(payload.encode("utf-8")).hexdigest(), frozenset(scoped_paths)


def compute_pr_owner_scope_fingerprint(
    repo_root: Path,
    owner_id: str,
    base_sha: str,
    pr_head_sha: str,
    *,
    config: Optional[Mapping[str, Any]] = None,
    repo: Optional[str] = None,
    raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Tuple[Optional[str], frozenset[str]]]:
    """Compute per-PR Stage 1 Owner domain fingerprint and touched domain file set (Fail-Closed)."""
    b_sha = str(base_sha or "").strip().lower()
    h_sha = str(pr_head_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(h_sha)) or b_sha == h_sha:
        return None
    root = Path(repo_root)
    eff_cfg = config if config is not None else _load_owners_config_from_git(root, b_sha)
    if eff_cfg is None or _resolve_non_chief_owner_spec(owner_id, eff_cfg) is None:
        return None
    norm_repo = (
        normalize_repo_id(repo)
        if repo is not None
        else _resolve_repo_id_from_git_remote(root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    )
    if norm_repo is None:
        return None
    entries_by_path = (
        raw_diff_entries
        if raw_diff_entries is not None
        else collect_pr_git_raw_diff_entries(
            root, b_sha, h_sha, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
        )
    )
    if entries_by_path is None:
        return None
    return slice_owner_scope_diff_entries(
        owner_id, eff_cfg, repo=norm_repo, base_sha=b_sha, entries_by_path=entries_by_path
    )


def compute_owner_domain_scope_fingerprint(
    repo_root: Path,
    owner_id: str,
    config: Mapping[str, Any],
    *,
    base_sha: str,
    release_sha: str,
    changed_files: Optional[Sequence[str]] = None,
    repo: Optional[str] = None,
    raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    """Compute exact git tree/blob fingerprint for a non-chief Stage 1 Owner's full domain scope.

    Covers all paths matched by the owner's `path_prefixes`, `root_files`,
    `bilateral_path_keywords`, and `cross_cutting` `trigger_extensions` in `base_sha..release_sha`.
    Returns None for Chief Owner A, unresolvable repository slug, or any git/input anomaly (Fail-Closed).
    """
    if _resolve_non_chief_owner_spec(owner_id, config) is None:
        return None
    b_sha = str(base_sha or "").strip().lower()
    r_sha = str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha:
        return None
    norm_repo = (
        normalize_repo_id(repo)
        if repo is not None
        else _resolve_repo_id_from_git_remote(repo_root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)
    )
    if norm_repo is None:
        return None
    entries_by_path = (
        raw_diff_entries
        if raw_diff_entries is not None
        else collect_git_raw_diff_entries(
            repo_root, b_sha, r_sha, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
        )
    )
    if entries_by_path is None:
        return None
    if changed_files is not None and not _changed_files_match_diff(changed_files, entries_by_path):
        return None
    sliced = slice_owner_scope_diff_entries(
        owner_id, config, repo=norm_repo, base_sha=b_sha, entries_by_path=entries_by_path
    )
    return sliced[0] if sliced is not None else None


def normalize_pr_head_shas(
    pr_head_shas: Mapping[int, str],
    *,
    base_sha: str,
    expected_pr_numbers: Optional[Sequence[int]] = None,
) -> Optional[List[Tuple[int, str]]]:
    """Strictly validate `{pr_number: 40-hex head_sha}` attribution map (Fail-Closed)."""
    b_sha = str(base_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(b_sha) or not isinstance(pr_head_shas, Mapping) or not pr_head_shas:
        return None
    normalized: Dict[int, str] = {}
    for raw_num, raw_sha in pr_head_shas.items():
        if isinstance(raw_num, bool) or not isinstance(raw_num, int) or raw_num <= 0:
            return None
        h_sha = str(raw_sha or "").strip().lower()
        if not _HEX40_RE.fullmatch(h_sha) or h_sha == b_sha:
            return None
        normalized[raw_num] = h_sha
    if expected_pr_numbers is not None:
        target_nums: List[int] = []
        for raw_exp in expected_pr_numbers:
            if isinstance(raw_exp, bool) or not isinstance(raw_exp, int) or raw_exp <= 0:
                return None
            if raw_exp not in normalized:
                return None
            target_nums.append(raw_exp)
        if not target_nums:
            return None
        return [(num, normalized[num]) for num in sorted(set(target_nums))]
    return sorted(normalized.items())


def collect_disjoint_pr_owner_scopes(
    repo_root: Path,
    *,
    owner_id: str,
    owners_cfg: Mapping[str, Any],
    base_sha: str,
    release_sha: str,
    pr_head_shas: Mapping[int, str],
    expected_pr_numbers: Optional[Sequence[int]] = None,
    repo: Optional[str] = None,
    batch_raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, RawDiffEntry]]]] = None,
) -> Optional[List[Tuple[int, str, str]]]:
    """Return `[(pr_num, pr_head_sha, pr_owner_scope_fp), ...]` iff impacted PRs are disjoint and cover batch diff."""
    if _resolve_non_chief_owner_spec(owner_id, owners_cfg) is None:
        return None
    b_sha = str(base_sha or "").strip().lower()
    r_sha = str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha:
        return None
    root = Path(repo_root)
    if not root.is_dir():
        return None
    pr_items = normalize_pr_head_shas(pr_head_shas, base_sha=b_sha, expected_pr_numbers=expected_pr_numbers)
    if pr_items is None:
        return None
    batch_entries = (
        batch_raw_diff_entries
        if batch_raw_diff_entries is not None
        else collect_git_raw_diff_entries(root, b_sha, r_sha)
    )
    if batch_entries is None:
        return None
    batch_owner_entries = extract_owner_scoped_diff_entries(owner_id, owners_cfg, batch_entries)
    if not batch_owner_entries:
        return None
    fp_repo = normalize_repo_id(repo) if repo is not None else _resolve_repo_id_from_git_remote(root)
    if fp_repo is None:
        return None
    seen_paths: set[str] = set()
    union_owner_entries: Dict[str, RawDiffEntry] = {}
    impacted: List[Tuple[int, str, str]] = []
    for pr_num, h_sha in pr_items:
        cache_key = f"{b_sha}:{h_sha}"
        if pr_raw_diff_cache is not None and cache_key in pr_raw_diff_cache:
            pr_entries = pr_raw_diff_cache[cache_key]
        else:
            pr_entries = (
                collect_pr_git_raw_diff_entries(root, b_sha, h_sha)
                if _ensure_pr_commit_available(root, pr_num, h_sha)
                else None
            )
            if pr_raw_diff_cache is not None:
                pr_raw_diff_cache[cache_key] = pr_entries
        if pr_entries is None:
            return None
        sliced = slice_owner_scope_diff_entries(owner_id, owners_cfg, repo=fp_repo, base_sha=b_sha, entries_by_path=pr_entries)
        if sliced is None:
            return None
        pr_fp, pr_paths = sliced
        if not pr_paths:
            continue
        if pr_fp is None or (seen_paths & pr_paths):
            return None
        seen_paths.update(pr_paths)
        for rel_path in pr_paths:
            union_owner_entries[rel_path] = pr_entries[rel_path]
        impacted.append((pr_num, h_sha, pr_fp))
    if not impacted or union_owner_entries != batch_owner_entries:
        return None
    return impacted
