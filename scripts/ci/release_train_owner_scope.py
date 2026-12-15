#!/usr/bin/env python3
"""Layer-0 Owner domain-scope fingerprinting, pure diff-summary scoping, and repo ID normalization."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_owner_scope", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_owner_scope", sys.modules[__name__])

try:
    from scripts.ci.release_approval_roster import (
        map_changed_paths_to_owners,
        normalize_changed_path,
    )
    from scripts.ci.release_train_common import build_github_git_env
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        map_changed_paths_to_owners,
        normalize_changed_path,
    )
    from release_train_common import build_github_git_env  # type: ignore[no-redef]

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
_DIFF_STAT_TOTAL_RE = re.compile(r"^\s*\d+\s+files?\s+changed\b")
_BRACED_RENAME_RE = re.compile(
    r"^(?P<prefix>.*?)\{(?P<old>[^{}]*?)\s*=>\s*(?P<new>[^{}]*?)\}(?P<suffix>.*)$"
)

RawDiffEntry = Tuple[str, str, str, str, str]


@dataclass(frozen=True)
class DomainScopeResult:
    owner_id: str
    is_chief: bool
    raw_file_count: int
    scoped_file_count: int
    raw_diff_bytes: int
    scoped_diff_bytes: int
    scoped_changed_files: tuple[str, ...]
    scoped_diff_summary: str
    cross_module_overview: str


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


def _run_git(
    repo_root: Path,
    argv: Sequence[str],
    *,
    timeout: float,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
    context: str = "git subprocess",
    env: Optional[Mapping[str, str]] = None,
) -> Optional[subprocess.CompletedProcess[str]]:
    """Run a bounded git subprocess; propagate TimeoutError on shared deadline, fail closed otherwise."""
    eff_timeout = _remaining_timeout(
        timeout, deadline_monotonic, clock_fn=clock_fn, context=context
    )
    run_kw: Dict[str, Any] = {
        "cwd": str(repo_root),
        "capture_output": True,
        "text": True,
        "timeout": eff_timeout,
        "check": False,
    }
    if env is not None:
        run_kw["env"] = dict(env)
    try:
        return subprocess.run(list(argv), **run_kw)
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise TimeoutError(f"deadline reached during {context}") from exc
        return None
    except TimeoutError:
        raise
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None


def _resolve_repo_id_from_git_remote(
    repo_root: Path,
    *,
    timeout: float = 10.0,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    """Resolve normalized `owner/repo` from git remote `origin` (returns None on failure)."""
    proc = _run_git(
        repo_root,
        ["git", "config", "--get", "remote.origin.url"],
        timeout=timeout,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
        context="git config remote.origin.url",
    )
    if proc is None or proc.returncode != 0:
        return None
    match = _GIT_REMOTE_REPO_RE.match((proc.stdout or "").strip())
    if match is None:
        return None
    return normalize_repo_id(match.group("slug"))


def _resolve_repo_slug(
    repo_root: Path,
    repo: Optional[str],
    *,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[str]:
    if repo is not None:
        return normalize_repo_id(repo)
    return _resolve_repo_id_from_git_remote(
        repo_root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
    )


def _validate_sha_pair(first_sha: str, second_sha: str) -> Optional[Tuple[str, str]]:
    a = str(first_sha or "").strip().lower()
    b = str(second_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(a) and _HEX40_RE.fullmatch(b)) or a == b:
        return None
    return a, b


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
    pair = _validate_sha_pair(base_sha, release_sha)
    if pair is None:
        return None
    b_sha, r_sha = pair
    proc = _run_git(
        repo_root,
        [
            "git",
            "-c",
            "core.quotePath=false",
            "diff",
            "--raw",
            "--no-abbrev",
            "--no-renames",
            "--ignore-submodules=none",
            "--no-ext-diff",
            "-z",
            b_sha,
            r_sha,
        ],
        timeout=timeout,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
        context="git diff --raw",
    )
    if proc is None or proc.returncode != 0:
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
    pair = _validate_sha_pair(base_sha, head_sha)
    if pair is None:
        return None
    b_sha, h_sha = pair
    proc = _run_git(
        repo_root,
        ["git", "merge-base", "--all", b_sha, h_sha],
        timeout=timeout,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
        context="git merge-base --all",
    )
    if proc is None or proc.returncode != 0:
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
        repo_root,
        base_sha,
        pr_head_sha,
        timeout=min(timeout, 30.0),
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
    )
    if mb is None:
        return None
    return collect_git_raw_diff_entries(
        repo_root,
        mb,
        pr_head_sha,
        timeout=timeout,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
    )


def _git_commit_exists(repo_root: Path, commit_sha: str, *, timeout: float = 10.0) -> bool:
    proc = _run_git(
        repo_root,
        ["git", "cat-file", "-e", f"{commit_sha}^{{commit}}"],
        timeout=timeout,
    )
    return proc is not None and proc.returncode == 0


def _build_git_fetch_env() -> Dict[str, str]:
    """Build non-interactive git fetch env with GitHub HTTPS auth headers when available."""
    try:
        env = dict(build_github_git_env())
    except Exception:
        env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _ensure_pr_commit_available(
    repo_root: Path,
    pr_num: int,
    head_sha: str,
    *,
    timeout: float = 30.0,
) -> bool:
    """Verify `head_sha` exists locally as a commit, fetching read-only `origin refs/pull/<pr>/head` on demand."""
    if _git_commit_exists(repo_root, head_sha):
        return True
    proc = _run_git(
        repo_root,
        ["git", "fetch", "--no-tags", "origin", f"refs/pull/{pr_num}/head"],
        timeout=timeout,
        env=_build_git_fetch_env(),
    )
    return proc is not None and proc.returncode == 0 and _git_commit_exists(repo_root, head_sha)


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
    """Pure helper: slice diff entries to `owner_id` domain and compute canonical v3 SHA-256 + touched paths."""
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
    load_config_fn: Optional[Callable[[Path, str], Mapping[str, Any]]] = None,
    repo: Optional[str] = None,
    raw_diff_entries: Optional[Mapping[str, RawDiffEntry]] = None,
    deadline_monotonic: Optional[float] = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Optional[Tuple[Optional[str], frozenset[str]]]:
    """Compute per-PR Stage 1 Owner domain fingerprint and touched domain file set (Fail-Closed)."""
    pair = _validate_sha_pair(base_sha, pr_head_sha)
    if pair is None:
        return None
    b_sha, h_sha = pair
    root = Path(repo_root)
    eff_cfg: Optional[Mapping[str, Any]] = config
    if eff_cfg is None and load_config_fn is not None:
        try:
            loaded = load_config_fn(root, b_sha)
            eff_cfg = loaded if isinstance(loaded, Mapping) else None
        except Exception:
            return None
    if eff_cfg is None or _resolve_non_chief_owner_spec(owner_id, eff_cfg) is None:
        return None
    norm_repo = _resolve_repo_slug(
        root, repo, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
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
    """Compute exact git tree/blob fingerprint for a non-chief Stage 1 Owner's full domain scope (Fail-Closed)."""
    if _resolve_non_chief_owner_spec(owner_id, config) is None:
        return None
    pair = _validate_sha_pair(base_sha, release_sha)
    if pair is None:
        return None
    b_sha, r_sha = pair
    norm_repo = _resolve_repo_slug(
        repo_root, repo, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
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
            if (
                isinstance(raw_exp, bool)
                or not isinstance(raw_exp, int)
                or raw_exp <= 0
                or raw_exp not in normalized
            ):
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
    pair = _validate_sha_pair(base_sha, release_sha)
    root = Path(repo_root)
    if pair is None or not root.is_dir():
        return None
    b_sha, r_sha = pair
    pr_items = normalize_pr_head_shas(
        pr_head_shas, base_sha=b_sha, expected_pr_numbers=expected_pr_numbers
    )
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
    fp_repo = _resolve_repo_slug(root, repo)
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
        sliced = slice_owner_scope_diff_entries(
            owner_id, owners_cfg, repo=fp_repo, base_sha=b_sha, entries_by_path=pr_entries
        )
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


def _expand_git_stat_paths(stat_path: str) -> List[str]:
    raw = (stat_path or "").strip()
    if not raw:
        return []
    m = _BRACED_RENAME_RE.match(raw)
    if m:
        prefix, old, new, suffix = m.group("prefix"), m.group("old"), m.group("new"), m.group("suffix")
        return [
            cand
            for cand in (
                f"{prefix}{old}{suffix}".replace("//", "/").strip(),
                f"{prefix}{new}{suffix}".replace("//", "/").strip(),
            )
            if cand
        ]
    if " => " in raw:
        left, right = raw.split(" => ", 1)
        return [p.strip() for p in (left, right) if p.strip()]
    return [raw]


def _matches_domain_stat_path(
    stat_path: str,
    domain_set: set[str],
    domain_files: Sequence[str],
) -> bool:
    for candidate in _expand_git_stat_paths(stat_path):
        norm = normalize_changed_path(candidate)
        if not norm:
            continue
        if norm in domain_set:
            return True
        if norm.startswith(".../"):
            suffix = norm[3:]
            if any(df.endswith(suffix) for df in domain_files):
                return True
    return False


def filter_diff_summary_for_domain(
    diff_summary: str,
    domain_files: Sequence[str],
    *,
    total_files: int,
    owner_id: str,
) -> str:
    """Filter `git diff --stat` output to files owned by `owner_id`, keeping a concise total."""
    raw = diff_summary or ""
    if not raw.strip():
        return raw
    domain_set = {normalize_changed_path(p) for p in domain_files}
    kept_lines: List[str] = []
    total_line: Optional[str] = None
    saw_pipe_stat = False
    for line in raw.splitlines():
        if "|" in line:
            saw_pipe_stat = True
            path_part = line.split("|", 1)[0].strip()
            if _matches_domain_stat_path(path_part, domain_set, list(domain_set)):
                kept_lines.append(line)
        elif _DIFF_STAT_TOTAL_RE.match(line):
            total_line = line.strip()
    if not saw_pipe_stat:
        return "[diff summary omitted: unparsed format]"
    header = (
        f"Domain-scoped diff --stat for Owner {owner_id} "
        f"({len(domain_files)}/{total_files} files):"
    )
    parts = [header, *kept_lines]
    if total_line:
        parts.append(f"Global batch total: {total_line}")
    return "\n".join(parts)


def scope_owner_review_context(
    owner_id: str,
    config: Mapping[str, Any],
    *,
    changed_files: Sequence[str],
    diff_summary: str,
) -> DomainScopeResult:
    """Scope changed_files & diff_summary to Module Owner's domain; keep Chief Owner global."""
    oid = str(owner_id).strip().upper()
    chief = str(config.get("chief_owner", "A")).strip().upper()
    spec = config["owners"][oid]
    is_chief = (oid == chief) or bool(spec.get("is_chief_owner"))
    is_cross_cutting = bool(spec.get("cross_cutting"))
    raw_diff_bytes = len((diff_summary or "").encode("utf-8"))

    if is_chief or is_cross_cutting:
        return DomainScopeResult(
            owner_id=oid,
            is_chief=is_chief,
            raw_file_count=len(changed_files),
            scoped_file_count=len(changed_files),
            raw_diff_bytes=raw_diff_bytes,
            scoped_diff_bytes=raw_diff_bytes,
            scoped_changed_files=tuple(changed_files),
            scoped_diff_summary=diff_summary,
            cross_module_overview="",
        )

    matched_by_owner, _ = map_changed_paths_to_owners(changed_files, config)
    domain_files = matched_by_owner.get(oid, [])
    if changed_files and not domain_files:
        raise ValueError(
            f"Domain scoping produced 0 files for Module Owner {oid} "
            f"out of {len(changed_files)} changed file(s) (Fail-Closed)"
        )
    if len(domain_files) == len(changed_files):
        return DomainScopeResult(
            owner_id=oid,
            is_chief=False,
            raw_file_count=len(changed_files),
            scoped_file_count=len(domain_files),
            raw_diff_bytes=raw_diff_bytes,
            scoped_diff_bytes=raw_diff_bytes,
            scoped_changed_files=tuple(changed_files),
            scoped_diff_summary=diff_summary,
            cross_module_overview="",
        )

    scoped_diff = filter_diff_summary_for_domain(
        diff_summary,
        domain_files,
        total_files=len(changed_files),
        owner_id=oid,
    )
    overview_items = ", ".join(f"Owner {k}={len(v)}" for k, v in sorted(matched_by_owner.items()))
    overview = (
        f"Cross-module overview ({len(changed_files)} total files): {overview_items or 'none'}; "
        f"showing {len(domain_files)} file(s) in Owner {oid} scope."
    )
    return DomainScopeResult(
        owner_id=oid,
        is_chief=False,
        raw_file_count=len(changed_files),
        scoped_file_count=len(domain_files),
        raw_diff_bytes=raw_diff_bytes,
        scoped_diff_bytes=len(scoped_diff.encode("utf-8")),
        scoped_changed_files=tuple(domain_files),
        scoped_diff_summary=scoped_diff,
        cross_module_overview=overview,
    )


def log_domain_prompt_scope(
    scope: DomainScopeResult,
    prompt_text: str,
    *,
    budget_result: Any = None,
) -> Dict[str, Any]:
    """Emit structured observability metrics for domain-scoped prompt size & SHA256."""
    prompt_bytes = len(prompt_text.encode("utf-8"))
    metrics: Dict[str, Any] = {
        "owner": scope.owner_id,
        "is_chief": scope.is_chief,
        "raw_files": scope.raw_file_count,
        "scoped_files": scope.scoped_file_count,
        "raw_diff_bytes": scope.raw_diff_bytes,
        "scoped_diff_bytes": scope.scoped_diff_bytes,
        "prompt_bytes": prompt_bytes,
        "prompt_sha256": hashlib.sha256(prompt_text.encode("utf-8")).hexdigest(),
    }
    if budget_result is not None and getattr(budget_result, "truncated", False):
        metrics["raw_prompt_bytes"] = int(getattr(budget_result, "raw_bytes", prompt_bytes))
        metrics["prompt_truncated"] = True
        metrics["truncated_sections"] = list(getattr(budget_result, "truncated_sections", ()))
    print(f"[release-train] domain prompt scope: {json.dumps(metrics, sort_keys=True)}", file=sys.stderr)
    return metrics
