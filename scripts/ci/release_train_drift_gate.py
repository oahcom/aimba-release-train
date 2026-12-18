#!/usr/bin/env python3
"""Domain-scoped Owner prompt helper."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence

try:
    from scripts.ci.owner_scope_roster import (
        _GIT_REMOTE_REPO_RE,
        _HEX40_RE,
        _RAW_DIFF_HEADER_RE,
        _REPO_ID_RE,
        _parse_git_raw_diff_z,
        _resolve_repo_id_from_git_remote,
        collect_git_raw_diff_entries,
        compute_owner_domain_scope_fingerprint,
        map_changed_paths_to_owners,
        normalize_changed_path,
        normalize_repo_id,
    )
except ImportError:
    from owner_scope_roster import (  # type: ignore[no-redef]
        _GIT_REMOTE_REPO_RE,
        _HEX40_RE,
        _RAW_DIFF_HEADER_RE,
        _REPO_ID_RE,
        _parse_git_raw_diff_z,
        _resolve_repo_id_from_git_remote,
        collect_git_raw_diff_entries,
        compute_owner_domain_scope_fingerprint,
        map_changed_paths_to_owners,
        normalize_changed_path,
        normalize_repo_id,
    )

_DIFF_STAT_TOTAL_RE = re.compile(r"^\s*\d+\s+files?\s+changed\b")
_BRACED_RENAME_RE = re.compile(r"^(?P<prefix>.*?)\{(?P<old>[^{}]*?)\s*=>\s*(?P<new>[^{}]*?)\}(?P<suffix>.*)$")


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
