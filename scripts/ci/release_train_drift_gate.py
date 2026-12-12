#!/usr/bin/env python3
"""Domain-scoped Owner prompt helper and host-vs-origin/main deployment drift gate."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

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

_DIFF_STAT_TOTAL_RE = re.compile(r"^\s*\d+\s+files?\s+changed\b")
_BRACED_RENAME_RE = re.compile(r"^(?P<prefix>.*?)\{(?P<old>[^{}]*?)\s*=>\s*(?P<new>[^{}]*?)\}(?P<suffix>.*)$")
_HOTPATCH_SUFFIXES = (".bak", ".orig", ".rej", ".hotfix", ".tmp")
_TRUTHY_ENV = frozenset({"1", "true", "yes", "on"})
_MANAGED_EXTENSIONS = frozenset({".py", ".sh", ".json", ".yaml", ".yml"})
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


def _parse_git_raw_diff_z(raw_output: str) -> Optional[Dict[str, Tuple[str, str, str, str, str]]]:
    """Parse NUL-delimited `git diff --raw --no-renames --full-index -z` output (Fail-Closed)."""
    if not raw_output:
        return {}
    tokens = raw_output.split("\x00")
    if tokens and tokens[-1] == "":
        tokens.pop()
    if len(tokens) % 2 != 0:
        return None
    entries: Dict[str, Tuple[str, str, str, str, str]] = {}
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


def _resolve_repo_id_from_git_remote(repo_root: Path) -> Optional[str]:
    """Best-effort resolution of normalized `owner/repo` from git remote `origin`."""
    try:
        proc = subprocess.run(
            ["git", "config", "--get", "remote.origin.url"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    raw_url = (proc.stdout or "").strip()
    match = _GIT_REMOTE_REPO_RE.match(raw_url)
    if match is None:
        return None
    return normalize_repo_id(match.group("slug"))


def compute_owner_domain_scope_fingerprint(
    repo_root: Path,
    owner_id: str,
    config: Mapping[str, Any],
    *,
    base_sha: str,
    release_sha: str,
    changed_files: Optional[Sequence[str]] = None,
    repo: Optional[str] = None,
) -> Optional[str]:
    """Compute exact git tree/blob fingerprint for a non-chief Stage 1 Owner's full domain scope.

    Covers all paths matched by the owner's `path_prefixes`, `root_files`,
    `bilateral_path_keywords`, and `cross_cutting` `trigger_extensions` in `base_sha..release_sha`.
    Returns None for Chief Owner A or on any git/input anomaly (Fail-Closed).
    """
    oid = str(owner_id or "").strip().upper()
    chief = str(config.get("chief_owner", "A")).strip().upper()
    owners = config.get("owners")
    if not isinstance(owners, Mapping) or oid not in owners or oid == chief:
        return None
    spec = owners[oid]
    if not isinstance(spec, Mapping) or bool(spec.get("is_chief_owner")):
        return None
    b_sha = str(base_sha or "").strip().lower()
    r_sha = str(release_sha or "").strip().lower()
    if not (_HEX40_RE.fullmatch(b_sha) and _HEX40_RE.fullmatch(r_sha)) or b_sha == r_sha:
        return None
    if repo is not None:
        norm_repo = normalize_repo_id(repo)
        if norm_repo is None:
            return None
    else:
        norm_repo = _resolve_repo_id_from_git_remote(repo_root) or ""
    try:
        proc = subprocess.run(
            ["git", "-c", "core.quotePath=false", "diff", "--raw", "--no-abbrev", "--no-renames", "-z", b_sha, r_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if proc.returncode != 0:
        return None
    entries_by_path = _parse_git_raw_diff_z(proc.stdout)
    if entries_by_path is None:
        return None
    if changed_files is not None:
        normalized_changed: set[str] = set()
        for raw_changed in changed_files:
            if raw_changed != raw_changed.strip():
                return None
            norm_changed = normalize_changed_path(raw_changed)
            if not norm_changed or norm_changed in normalized_changed:
                return None
            normalized_changed.add(norm_changed)
        if normalized_changed != set(entries_by_path):
            return None
    matched_by_owner, _ = map_changed_paths_to_owners(sorted(entries_by_path), config)
    scoped_paths = sorted(matched_by_owner.get(oid, ()))
    if not scoped_paths:
        return None
    scoped_records: List[List[str]] = []
    for rel_path in scoped_paths:
        entry = entries_by_path.get(rel_path)
        if entry is None:
            return None
        scoped_records.append([rel_path, *entry])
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
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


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


@dataclass(frozen=True)
class DriftFinding:
    rel_path: str
    status: str  # "modified" | "missing" | "untracked_hotpatch"
    expected_sha256: str
    actual_sha256: str


@dataclass(frozen=True)
class DriftCheckResult:
    ok: bool
    bypassed: bool
    trusted_ref: str
    host_dir: str
    checked_count: int
    findings: tuple[DriftFinding, ...] = ()


class HostDeploymentDriftError(RuntimeError):
    """Raised when host deployment scripts drift from trusted origin/main."""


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


def _matches_domain_stat_path(stat_path: str, domain_set: set[str], domain_files: Sequence[str]) -> bool:
    for candidate in _expand_git_stat_paths(stat_path):
        norm = normalize_changed_path(candidate)
        if not norm:
            continue
        if norm in domain_set:
            return True
        if norm.startswith(".../") and any(df.endswith(norm[3:]) for df in domain_files):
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


def _validate_git_ref(ref: str) -> str:
    clean = (ref or "").strip()
    if not clean or clean.startswith("-"):
        raise ValueError(f"Invalid trusted Git ref: {ref!r}")
    return clean


def _git_blob_sha256(repo_root: Path, ref: str, rel_path: str) -> str:
    clean_ref = _validate_git_ref(ref)
    clean_rel = normalize_changed_path(rel_path)
    try:
        proc = subprocess.run(
            ["git", "show", f"{clean_ref}:{clean_rel}"],
            cwd=str(repo_root),
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode("utf-8", errors="replace").strip()
        raise HostDeploymentDriftError(
            f"Failed to read trusted blob {clean_ref}:{clean_rel} in {repo_root}: {stderr or exc}"
        ) from exc
    return hashlib.sha256(proc.stdout).hexdigest()


def _list_managed_rel_paths(
    repo_root: Path,
    ref: str,
    prefixes: Sequence[str] = ("scripts/ci",),
) -> List[str]:
    clean_ref = _validate_git_ref(ref)
    try:
        proc = subprocess.run(
            ["git", "ls-tree", "-r", "--name-only", clean_ref, "--", *prefixes],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        raise HostDeploymentDriftError(
            f"Failed to list managed files at {clean_ref} in {repo_root}: {stderr or exc}"
        ) from exc
    paths: List[str] = []
    for line in proc.stdout.splitlines():
        rel = normalize_changed_path(line)
        if not rel:
            continue
        name = Path(rel).name
        if name.startswith("test_") or "__pycache__" in rel:
            continue
        if Path(rel).suffix in _MANAGED_EXTENSIONS:
            paths.append(rel)
    return sorted(paths)


def _is_hotpatch_artifact(path: Path) -> bool:
    name = path.name.lower()
    return any(sfx in name for sfx in _HOTPATCH_SUFFIXES)


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _find_symlink_component(path: Path, rel: str) -> Optional[DriftFinding]:
    absolute = path.absolute()
    for component in reversed((absolute, *absolute.parents)):
        if component.is_symlink():
            return DriftFinding(rel, "symlink_not_allowed", "", str(component))
    return None


def _resolve_pinned_commit_sha(repo_root: Path, clean_ref: str) -> str:
    # Pin mutable names (for example origin/main) once. Every subsequent Git
    # read must address this immutable commit, never the original ref name.
    try:
        resolved = subprocess.run(
            ["git", "rev-parse", "--verify", f"{clean_ref}^{{commit}}"],
            cwd=str(repo_root), capture_output=True, text=True, check=True,
        )
    except (subprocess.CalledProcessError, OSError) as exc:
        raise HostDeploymentDriftError(
            f"Trusted ref {clean_ref!r} cannot be resolved in {repo_root} (Fail-Closed): {exc}"
        ) from exc
    pinned_sha = (resolved.stdout or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", pinned_sha):
        raise HostDeploymentDriftError(
            f"Trusted ref {clean_ref!r} did not resolve to a valid 40-character commit SHA (Fail-Closed)"
        )
    return pinned_sha


def _bypass_or_raise_drift(
    *,
    allow_drift: bool,
    warning_msg: str,
    error_msg: str,
    trusted_ref: str,
    host_dir: str,
    checked_count: int,
    findings: Sequence[DriftFinding],
) -> DriftCheckResult:
    if allow_drift:
        print(warning_msg, file=sys.stderr)
        return DriftCheckResult(
            ok=False, bypassed=True, trusted_ref=trusted_ref,
            host_dir=host_dir, checked_count=checked_count, findings=tuple(findings),
        )
    raise HostDeploymentDriftError(error_msg)


def _check_file_against_trusted_blob(
    repo_root: Path,
    pinned_sha: str,
    clean_rel: str,
    target: Path,
    *,
    finding_label: Optional[str] = None,
) -> Optional[DriftFinding]:
    label = clean_rel if finding_label is None else finding_label
    link = _find_symlink_component(target, clean_rel)
    if link is not None:
        return link
    try:
        expected_sha = _git_blob_sha256(repo_root, pinned_sha, clean_rel)
    except HostDeploymentDriftError:
        actual_sha = _file_sha256(target) if target.is_file() else ""
        return DriftFinding(label, "trusted_blob_missing", "", actual_sha)
    if not target.is_file():
        return DriftFinding(label, "missing", expected_sha, "")
    actual_sha = _file_sha256(target)
    if actual_sha != expected_sha:
        return DriftFinding(label, "modified", expected_sha, actual_sha)
    return None


def _check_untracked_ci_item(item: Path, host_dir: Path, rel_set: set[str]) -> Optional[DriftFinding]:
    if "__pycache__" in item.parts:
        return None
    rel_posix = item.relative_to(host_dir).as_posix()
    item_link = _find_symlink_component(item, rel_posix)
    if item_link is not None:
        return item_link
    if not item.is_file():
        return None
    rel = normalize_changed_path(rel_posix)
    is_untracked_managed = (
        item.suffix in _MANAGED_EXTENSIONS and not item.name.startswith("test_") and rel not in rel_set
    )
    if _is_hotpatch_artifact(item) or is_untracked_managed:
        return DriftFinding(rel, "untracked_hotpatch", "", _file_sha256(item))
    return None


def _scan_ci_dir_drift(host_dir: Path, rel_set: set[str], *, scan_untracked: bool) -> List[DriftFinding]:
    ci_dir = host_dir / "scripts" / "ci"
    ci_link = _find_symlink_component(ci_dir, "scripts/ci")
    if ci_link is not None:
        return [ci_link]
    if not (scan_untracked and ci_dir.is_dir()):
        return []
    findings: List[DriftFinding] = []
    for item in sorted(ci_dir.rglob("*")):
        finding = _check_untracked_ci_item(item, host_dir, rel_set)
        if finding is not None:
            findings.append(finding)
    return findings


def _verify_host_dir_drift(
    repo_root: Path, pinned_sha: str, host_dir: Path, *,
    clean_ref: str, tracked_rel_paths: Optional[Sequence[str]], allow_drift: bool,
) -> tuple[Optional[DriftCheckResult], int, List[DriftFinding]]:
    host_link = _find_symlink_component(host_dir, ".")
    if host_link is not None:
        detail = f"{host_link.rel_path} [{host_link.status}]"
        early = _bypass_or_raise_drift(
            allow_drift=allow_drift, warning_msg=f"[release-train] WARNING: drift bypassed: {detail}",
            error_msg=f"Host deployment drift detected against {clean_ref} (Fail-Closed): {detail}",
            trusted_ref=clean_ref, host_dir=str(host_dir), checked_count=0, findings=(host_link,),
        )
        return early, 0, []
    if not host_dir.is_dir():
        msg = f"Host deployment directory missing: {host_dir} (Fail-Closed)"
        early = _bypass_or_raise_drift(
            allow_drift=allow_drift, warning_msg=f"[release-train] WARNING: drift bypassed: {msg}",
            error_msg=msg, trusted_ref=clean_ref, host_dir=str(host_dir),
            checked_count=0, findings=(DriftFinding(".", "missing", "", ""),),
        )
        return early, 0, []
    try:
        rel_paths = (
            [normalize_changed_path(p) for p in tracked_rel_paths]
            if tracked_rel_paths is not None
            else _list_managed_rel_paths(repo_root, pinned_sha)
        )
    except HostDeploymentDriftError as exc:
        if not allow_drift:
            raise
        print(f"[release-train] WARNING: drift bypassed: {exc}", file=sys.stderr)
        early = DriftCheckResult(
            ok=False, bypassed=True, trusted_ref=clean_ref, host_dir=str(host_dir),
            checked_count=0, findings=(DriftFinding("scripts/ci", "trusted_ref_error", "", ""),),
        )
        return early, 0, []

    findings: List[DriftFinding] = []
    if not rel_paths:
        findings.append(DriftFinding("scripts/ci", "empty_managed_set", "", ""))
    checked_count = 0
    for rel in rel_paths:
        checked_count += 1
        finding = _check_file_against_trusted_blob(repo_root, pinned_sha, rel, host_dir / rel)
        if finding is not None:
            findings.append(finding)
    findings.extend(_scan_ci_dir_drift(host_dir, set(rel_paths), scan_untracked=tracked_rel_paths is None))
    return None, checked_count, findings


def verify_host_deployment_drift(
    repo_root: Path,
    *,
    host_dir: Optional[Path] = None,
    trusted_ref: str = "origin/main",
    tracked_rel_paths: Optional[Sequence[str]] = None,
    extra_file_checks: Optional[Mapping[str, Path]] = None,
    allow_drift: bool = False,
) -> DriftCheckResult:
    """Verify host deployment scripts match `trusted_ref` SHA256 (Fail-Closed by default)."""
    clean_ref = _validate_git_ref(trusted_ref)
    pinned_sha = _resolve_pinned_commit_sha(repo_root, clean_ref)
    findings: List[DriftFinding] = []
    checked_count = 0

    if host_dir is not None:
        early, checked_count, host_findings = _verify_host_dir_drift(
            repo_root, pinned_sha, host_dir,
            clean_ref=clean_ref, tracked_rel_paths=tracked_rel_paths, allow_drift=allow_drift,
        )
        if early is not None:
            return early
        findings.extend(host_findings)

    for rel_path, disk_path in sorted((extra_file_checks or {}).items()):
        clean_rel = normalize_changed_path(rel_path)
        checked_count += 1
        finding = _check_file_against_trusted_blob(
            repo_root, pinned_sha, clean_rel, disk_path, finding_label=f"{clean_rel} ({disk_path})",
        )
        if finding is not None:
            findings.append(finding)

    if findings:
        detail = "; ".join(
            f"{f.rel_path} [{f.status}: expected={f.expected_sha256[:12] or 'none'} "
            f"actual={f.actual_sha256[:12] or 'missing'}]"
            for f in findings
        )
        return _bypass_or_raise_drift(
            allow_drift=allow_drift,
            warning_msg=f"[release-train] WARNING: host-vs-{clean_ref} deployment drift bypassed: {detail}",
            error_msg=f"Host deployment drift detected against {clean_ref} (Fail-Closed): {detail}",
            trusted_ref=clean_ref, host_dir=str(host_dir or ""),
            checked_count=checked_count, findings=findings,
        )

    return DriftCheckResult(True, False, clean_ref, str(host_dir or ""), checked_count, ())


def _extract_dispatcher_path(chatgpt_eval_cmd: Optional[str]) -> Optional[Path]:
    if not chatgpt_eval_cmd or not chatgpt_eval_cmd.strip():
        return None
    for token in shlex.split(chatgpt_eval_cmd):
        if token.endswith("chatgpt_eval_dispatch.py"):
            return Path(token)
    return None


def _resolve_tool_repo_root(repo_root: Optional[Path] = None) -> Path:
    env_dir = os.environ.get("AIMBA_TOOL_REPO_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    if repo_root is not None:
        return repo_root
    return Path(__file__).resolve().parents[2]


def run_startup_drift_gate(
    repo_root: Optional[Path] = None,
    *,
    chatgpt_eval_cmd: Optional[str] = None,
    trusted_ref: str = "origin/main",
) -> Optional[DriftCheckResult]:
    """Run host deployment drift gate against the aimba-release-train tool repo when configured."""
    raw_host_dir = os.environ.get("AIMBA_HOST_DEPLOY_DIR", "").strip()
    verify_disp = os.environ.get("AIMBA_VERIFY_DISPATCHER_DRIFT", "").strip().lower() in _TRUTHY_ENV
    if not raw_host_dir and not verify_disp:
        return None
    allow_drift = os.environ.get("AIMBA_ALLOW_HOST_DRIFT", "").strip().lower() in _TRUTHY_ENV
    effective_ref = os.environ.get("AIMBA_DRIFT_TRUSTED_REF", "").strip() or trusted_ref
    tool_repo_root = _resolve_tool_repo_root(repo_root)
    host_dir = Path(raw_host_dir) if raw_host_dir else None
    extra: Dict[str, Path] = {}
    disp_path = _extract_dispatcher_path(chatgpt_eval_cmd)
    if verify_disp and disp_path is None:
        finding = DriftFinding("scripts/ci/chatgpt_eval_dispatch.py", "dispatcher_path_missing", "", "")
        message = "dispatcher_path_missing: dispatcher drift verification enabled but chatgpt_eval_cmd does not resolve chatgpt_eval_dispatch.py (Fail-Closed)"
        if allow_drift:
            print(f"[release-train] WARNING: drift bypassed: {message}", file=sys.stderr)
            return DriftCheckResult(False, True, effective_ref, str(host_dir or ""), 0, (finding,))
        raise HostDeploymentDriftError(message)
    if disp_path is not None and (verify_disp or host_dir is not None):
        extra["scripts/ci/chatgpt_eval_dispatch.py"] = disp_path
    return verify_host_deployment_drift(
        tool_repo_root,
        host_dir=host_dir,
        trusted_ref=effective_ref,
        extra_file_checks=extra,
        allow_drift=allow_drift,
    )
