#!/usr/bin/env python3
"""Domain-scoped Owner prompt helper."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence

try:
    from scripts.ci.owner_scope_roster import (
        _HEX40_RE,
        collect_git_raw_diff_entries,
        compute_owner_domain_scope_fingerprint,
        map_changed_paths_to_owners,
        normalize_changed_path,
        normalize_repo_id,
    )
except ImportError:
    from owner_scope_roster import (  # type: ignore[no-redef]
        _HEX40_RE,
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
    owner_id: str; is_chief: bool; raw_file_count: int; scoped_file_count: int; raw_diff_bytes: int
    scoped_diff_bytes: int; scoped_changed_files: tuple[str, ...]; scoped_diff_summary: str; cross_module_overview: str


def _expand_git_stat_paths(stat_path: str) -> List[str]:
    raw = (stat_path or "").strip()
    if not raw: return []
    m = _BRACED_RENAME_RE.match(raw)
    if m:
        prefix, old, new, suffix = m.group("prefix"), m.group("old"), m.group("new"), m.group("suffix")
        cands = (f"{prefix}{old}{suffix}".replace("//", "/").strip(), f"{prefix}{new}{suffix}".replace("//", "/").strip())
        return [c for c in cands if c]
    if " => " in raw: return [p.strip() for p in raw.split(" => ", 1) if p.strip()]
    return [raw]


def _matches_domain_stat_path(stat_path: str, domain_set: set[str], domain_files: Sequence[str]) -> bool:
    for candidate in _expand_git_stat_paths(stat_path):
        norm = normalize_changed_path(candidate)
        if not norm:
            continue
        if norm in domain_set:
            return True
        if norm.startswith("..."):
            suffix = norm[3:].lstrip("/")
            if suffix and any(df.endswith(suffix) for df in domain_files):
                return True
    return False


def filter_diff_summary_for_domain(diff_summary: str, domain_files: Sequence[str], *, total_files: int, owner_id: str) -> str:
    """Filter `git diff --stat` output to files owned by `owner_id`, keeping a concise total."""
    raw = diff_summary or ""
    if not raw.strip(): return raw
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
    if not saw_pipe_stat: return "[diff summary omitted: unparsed format]"
    header = f"Domain-scoped diff --stat for Owner {owner_id} ({len(domain_files)}/{total_files} files):"
    parts = [header, *kept_lines]
    if total_line: parts.append(f"Global batch total: {total_line}")
    return "\n".join(parts)


def scope_owner_review_context(owner_id: str, config: Mapping[str, Any], *, changed_files: Sequence[str], diff_summary: str) -> DomainScopeResult:
    """Scope changed_files & diff_summary to Module Owner's domain; keep Chief Owner global."""
    oid = str(owner_id).strip().upper()
    chief = str(config.get("chief_owner", "A")).strip().upper()
    spec = config["owners"][oid]
    is_chief = (oid == chief) or bool(spec.get("is_chief_owner"))
    is_cross_cutting = bool(spec.get("cross_cutting"))
    raw_diff_bytes = len((diff_summary or "").encode("utf-8"))

    if is_chief or is_cross_cutting:
        return DomainScopeResult(owner_id=oid, is_chief=is_chief, raw_file_count=len(changed_files), scoped_file_count=len(changed_files), raw_diff_bytes=raw_diff_bytes,
            scoped_diff_bytes=raw_diff_bytes, scoped_changed_files=tuple(changed_files), scoped_diff_summary=diff_summary, cross_module_overview="")

    matched_by_owner, _ = map_changed_paths_to_owners(changed_files, config)
    domain_files = matched_by_owner.get(oid, [])
    if changed_files and not domain_files:
        raise ValueError(
            f"Domain scoping produced 0 files for Module Owner {oid} "
            f"out of {len(changed_files)} changed file(s) (Fail-Closed)"
        )
    if len(domain_files) == len(changed_files):
        return DomainScopeResult(owner_id=oid, is_chief=False, raw_file_count=len(changed_files), scoped_file_count=len(domain_files), raw_diff_bytes=raw_diff_bytes,
            scoped_diff_bytes=raw_diff_bytes, scoped_changed_files=tuple(changed_files), scoped_diff_summary=diff_summary, cross_module_overview="")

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
    return DomainScopeResult(owner_id=oid, is_chief=False, raw_file_count=len(changed_files), scoped_file_count=len(domain_files), raw_diff_bytes=raw_diff_bytes,
        scoped_diff_bytes=len(scoped_diff.encode("utf-8")), scoped_changed_files=tuple(domain_files), scoped_diff_summary=scoped_diff, cross_module_overview=overview)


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
SCOPED_DIFF_MAX_FILE_BYTES, SCOPED_DIFF_MAX_TOTAL_BYTES, SCOPED_DIFF_TIMEOUT_SECONDS = 6000, 12000, 20

def _cap_scoped_diff_text(text: str, max_bytes: int, label: str) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes: return text
    marker = f"\n... [TRUNCATED: {label} kept={{kept}}/{len(raw)}B limit={max_bytes}B]\n"
    budget = max_bytes - len(marker.format(kept=len(raw)).encode("utf-8"))
    if budget <= 0: return ""
    kept = raw[:budget].decode("utf-8", errors="ignore")
    nl = kept.rfind("\n")
    if nl > len(kept) // 2: kept = kept[:nl]
    return kept + marker.format(kept=len(kept.encode("utf-8")))

def append_scoped_diff_evidence(
    diff_summary: str, *, repo_root: Any, base_sha: Optional[str], head_sha: Optional[str],
    scoped_files: Sequence[str], enabled: bool = False,
) -> str:
    """Append bounded real `git diff base..head -- scoped_files` evidence for slim Owner prompts."""
    files = list(filter(None, map(normalize_changed_path, scoped_files)))
    if not (enabled and isinstance(base_sha, str) and isinstance(head_sha, str) and _HEX40_RE.fullmatch(base_sha) and _HEX40_RE.fullmatch(head_sha) and files): return diff_summary
    cmd = ["git", "-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "--ignore-submodules=none", f"{base_sha}..{head_sha}", "--", *files]
    try:
        proc = subprocess.run(cmd, cwd=str(repo_root), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=SCOPED_DIFF_TIMEOUT_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return diff_summary
    if proc.returncode != 0 or not proc.stdout.strip(): return diff_summary
    blocks = [b for b in re.split(r"(?m)(?=^diff --git )", proc.stdout) if b.strip()]
    header = f"\n\n#### 域内真实 Diff（`{base_sha[:12]}..{head_sha[:12]}`）\n"
    room = SCOPED_DIFF_MAX_TOTAL_BYTES - len(header.encode("utf-8")) - 64
    kept: List[str] = []
    used = 0
    for block in blocks:
        if room - used <= 0: break
        piece = _cap_scoped_diff_text(block, min(SCOPED_DIFF_MAX_FILE_BYTES, room - used), "scoped diff")
        if not piece: break
        if not piece.endswith("\n"): piece += "\n"
        kept.append(piece)
        used += len(piece.encode("utf-8"))
    if not kept: return diff_summary
    omitted = len(blocks) - len(kept)
    tail = f"... [scoped diff files omitted: {omitted}]\n" if omitted else ""
    return diff_summary.rstrip() + header + "".join(kept) + tail
