#!/usr/bin/env python3
"""Deterministic, checksummed inline evidence bundle for stateless Owner Gate sessions.

Stateless cold-start ChatGPT sessions dispatched via `so-mcp` do not have Rmc
(`vm-43-ubuntu`) or direct GitHub access. Rather than ordering them to invoke
unavailable external tools (which guarantees Fail-Closed false rejections), the
release-train control plane collects and verifies a deterministic inline evidence
bundle locally and embeds it directly into the Owner review prompt.

Fail-Closed invariants:
- Invalid SHAs, `git diff` execution errors, or empty raw diff for non-empty
  `changed_files` raise `EvidenceBundleError`.
- Missing or non-green required CI checks (when `require_ci_check_runs=True`
  and `active_required_checks` is non-empty) mark the bundle INCOMPLETE and
  raise `EvidenceBundleError` by default.
- Raw unified diffs exceeding `max_patch_bytes` mark the bundle INCOMPLETE
  (`patch_truncated=True`) and raise `EvidenceBundleError` by default.
- Even when rendered with `fail_closed_on_incomplete=False`, any `INCOMPLETE`
  bundle or prompt-budget truncation of the `evidence_bundle` section is
  detected by `prompt_has_incomplete_evidence_bundle()` and blocks `APPROVE`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from scripts.ci.release_approval_roster import (
        normalize_changed_path,
        sanitize_path_for_prompt,
    )
    from scripts.ci.release_train_prompt_budget import truncate_utf8_bytes, utf8_byte_len
    from scripts.ci.release_train_selection import REQUIRED_CHECKS_APP_ID
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        normalize_changed_path,
        sanitize_path_for_prompt,
    )
    from release_train_prompt_budget import truncate_utf8_bytes, utf8_byte_len  # type: ignore[no-redef]
    from release_train_selection import REQUIRED_CHECKS_APP_ID  # type: ignore[no-redef]

EVIDENCE_BUNDLE_HEADER = "## Dispatcher-Verified Inline Evidence Bundle"
EVIDENCE_BUNDLE_COMPLETE_MARKER = "AIMBA_INLINE_EVIDENCE_BUNDLE: COMPLETE"
EVIDENCE_BUNDLE_INCOMPLETE_MARKER = "AIMBA_INLINE_EVIDENCE_BUNDLE: INCOMPLETE"
DEFAULT_MAX_PATCH_BYTES = 12_000
MAX_CONFIGURABLE_PATCH_BYTES = 24_000
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PROMPT_BUDGET_TRUNCATED_LINE_RE = re.compile(
    r"^\s*\[PROMPT_BUDGET_TRUNCATED:[^\]]*\btrimmed=([^\s\]]+)"
)
_SECTION_TRUNCATED_LINE_RE = re.compile(r"^\s*(?:\.\.\.\s*)?\[TRUNCATED:\s*evidence_bundle\b")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_STATUS_LINE_RE = re.compile(r"^\s*-\s*Status:\s*(.*)$")
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3}|[\"\\abfnrtv])")
_BINARY_DIFF_RE = re.compile(
    r'^Binary files (?:"a/((?:[^"\\]|\\.)+)"|a/(.+?)) and (?:"b/((?:[^"\\]|\\.)+)"|b/(.+?)) differ$'
)


class EvidenceBundleError(RuntimeError):
    """Raised when inline evidence collection fails or violates Fail-Closed completeness."""


@dataclass(frozen=True)
class OwnerEvidenceBundle:
    repo: str
    base_sha: str
    release_sha: str
    pr_records: Tuple[Dict[str, Any], ...]
    ci_checks: Tuple[Dict[str, str], ...]
    required_checks: Tuple[str, ...]
    impacted_module_owners: Tuple[str, ...]
    raw_diff: str
    raw_diff_bytes: int
    raw_diff_sha256: str
    max_patch_bytes: int
    patch_truncated: bool
    ci_verified: bool
    incomplete_reasons: Tuple[str, ...]
    bundle_sha256: str

    @property
    def is_complete(self) -> bool:
        return (not self.incomplete_reasons) and (not self.patch_truncated) and self.ci_verified


def resolve_max_patch_bytes(env: Optional[Mapping[str, str]] = None) -> int:
    """Resolve bounded max raw-diff byte budget from env (Fail-Closed on invalid values)."""
    source = os.environ if env is None else env
    raw = str(source.get("AIMBA_EVIDENCE_BUNDLE_MAX_PATCH_BYTES") or "").strip()
    if not raw:
        return DEFAULT_MAX_PATCH_BYTES
    try:
        val = int(raw)
    except ValueError as exc:
        raise EvidenceBundleError(
            f"Invalid AIMBA_EVIDENCE_BUNDLE_MAX_PATCH_BYTES={raw!r}: {exc} (Fail-Closed)"
        ) from exc
    if val <= 0 or val > MAX_CONFIGURABLE_PATCH_BYTES:
        raise EvidenceBundleError(
            f"AIMBA_EVIDENCE_BUNDLE_MAX_PATCH_BYTES={val} out of bounds "
            f"(1..{MAX_CONFIGURABLE_PATCH_BYTES}) (Fail-Closed)"
        )
    return val


def _latest_check_runs_by_name(
    check_runs: Sequence[Mapping[str, Any]],
    *,
    required_names: Optional[Sequence[str]] = None,
) -> Dict[str, Dict[str, str]]:
    """Deduplicate authentic GitHub Actions check runs (app.id == 15368) by name.

    Aligns with ``release_train_selection.evaluate_checks``:
    - Rejects check runs whose ``app.id`` is missing, non-integer/bool, or != 15368.
    - Filters to ``required_names`` when provided so optional checks cannot perturb hashes.
    - Breaks ties newest-first using ``(ts, run_id, -idx)``.
    """
    required_set = (
        {str(n).strip() for n in required_names if str(n).strip()}
        if required_names is not None
        else None
    )
    best: Dict[str, Tuple[Tuple[str, int, int], Dict[str, str]]] = {}
    for idx, item in enumerate(check_runs):
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        if required_set is not None and name not in required_set:
            continue
        app_info = item.get("app")
        if not isinstance(app_info, Mapping):
            continue
        raw_app_id = app_info.get("id")
        if raw_app_id is None or isinstance(raw_app_id, bool):
            continue
        try:
            app_id = int(raw_app_id)
        except (TypeError, ValueError):
            continue
        if app_id != REQUIRED_CHECKS_APP_ID:
            continue
        ts = str(item.get("created_at") or item.get("started_at") or item.get("completed_at") or "")
        raw_id = item.get("id")
        try:
            run_id = int(raw_id) if raw_id is not None and not isinstance(raw_id, bool) else 0
        except (TypeError, ValueError):
            run_id = 0
        key = (ts, run_id, -idx)
        entry = {
            "name": name,
            "status": str(item.get("status") or "").strip().lower() or "unknown",
            "conclusion": str(item.get("conclusion") or "").strip().lower() or "none",
        }
        prev = best.get(name)
        if prev is None or key > prev[0]:
            best[name] = (key, entry)
    return {name: best[name][1] for name in sorted(best)}


def _safe_markdown_fence(body: str, lang: str = "diff") -> Tuple[str, str]:
    """Return an opening/closing tilde fence guaranteed not to collide with content."""
    longest = 0
    for m in re.finditer(r"~{3,}", body or ""):
        longest = max(longest, len(m.group(0)))
    fence = "~" * max(4, longest + 1)
    return f"{fence}{lang}", fence


def filter_unified_diff_for_files(raw_diff: str, allowed_files: Sequence[str]) -> str:
    """Filter a unified `git diff` string to only sections matching `allowed_files`.

    Handles spaces, embedded `` b/`` path segments, git C-quoted paths, renames,
    and binary diff headers accurately.
    """
    if not raw_diff or not allowed_files:
        return ""
    allowed_set = {normalize_changed_path(p) for p in allowed_files if normalize_changed_path(p)}
    if not allowed_set:
        return ""
    sections: List[List[str]] = []
    current: List[str] = []
    for line in raw_diff.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current:
                sections.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        sections.append(current)
    kept = ["".join(sec) for sec in sections if any(p in allowed_set for p in _extract_section_paths(sec))]
    return "".join(kept)


def _unquote_git_path(raw: str) -> str:
    """Decode a git C-quoted path (e.g. ``"dir/a\\tb.txt"`` or UTF-8 octal escapes)."""
    s = (raw or "").strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out = bytearray()
        i = 0
        simple_map = {
            '"': ord('"'), "\\": ord("\\"), "a": 7, "b": 8,
            "f": 12, "n": 10, "r": 13, "t": 9, "v": 11,
        }
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in simple_map:
                    out.append(simple_map[nxt])
                    i += 2
                    continue
                if i + 3 < len(inner) and all(ch in "01234567" for ch in inner[i + 1 : i + 4]):
                    out.append(int(inner[i + 1 : i + 4], 8))
                    i += 4
                    continue
            out.extend(inner[i].encode("utf-8"))
            i += 1
        return out.decode("utf-8", errors="replace")
    return s


def _strip_ab_prefix(path: str, prefix: str) -> str:
    unquoted = _unquote_git_path(path)
    if unquoted == "/dev/null":
        return ""
    if unquoted.startswith(prefix):
        unquoted = unquoted[len(prefix):]
    return normalize_changed_path(unquoted)


def _parse_diff_git_header_paths(header_line: str) -> List[str]:
    """Parse a ``diff --git ...`` header line, supporting quoted paths and embedded `` b/``."""
    rest = header_line[len("diff --git "):].rstrip("\r\n")
    paths: List[str] = []
    if rest.startswith('"'):
        # Parse two C-quoted tokens (or one quoted + one unquoted)
        tokens: List[str] = []
        i = 0
        n = len(rest)
        while i < n and len(tokens) < 2:
            while i < n and rest[i] == " ":
                i += 1
            if i >= n:
                break
            if rest[i] == '"':
                j = i + 1
                while j < n:
                    if rest[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    if rest[j] == '"':
                        j += 1
                        break
                    j += 1
                tokens.append(rest[i:j])
                i = j
            else:
                tokens.append(rest[i:])
                break
        if len(tokens) == 2:
            for tok, pref in ((tokens[0], "a/"), (tokens[1], "b/")):
                norm = _strip_ab_prefix(tok, pref)
                if norm:
                    paths.append(norm)
        return paths
    # Unquoted identical path fast-path (exact even when path contains " b/")
    if rest.startswith("a/") and len(rest) >= 5 and (len(rest) - 1) % 2 == 0:
        mid = (len(rest) - 1) // 2
        if rest[mid : mid + 3] == " b/" and rest[2:mid] == rest[mid + 3 :]:
            norm = normalize_changed_path(rest[2:mid])
            return [norm] if norm else []
    # Fallback for unquoted renames: collect all candidate splits on " b/"
    if rest.startswith("a/"):
        idx = rest.find(" b/", 2)
        while idx != -1:
            a_norm = normalize_changed_path(rest[2:idx])
            b_norm = normalize_changed_path(rest[idx + 3 :])
            if a_norm:
                paths.append(a_norm)
            if b_norm:
                paths.append(b_norm)
            idx = rest.find(" b/", idx + 3)
    return paths


def _extract_section_paths(section_lines: Sequence[str]) -> set[str]:
    """Extract canonical repo-relative paths touched by a single ``diff --git`` section."""
    found: set[str] = set()
    explicit_header_paths: set[str] = set()
    for idx, raw_line in enumerate(section_lines):
        line = raw_line.rstrip("\r\n")
        if idx == 0 and line.startswith("diff --git "):
            continue
        if line.startswith("@@ "):
            break
        if line.startswith("--- "):
            norm = _strip_ab_prefix(line[4:].split("\t", 1)[0], "a/")
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("+++ "):
            norm = _strip_ab_prefix(line[4:].split("\t", 1)[0], "b/")
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("rename from "):
            norm = normalize_changed_path(_unquote_git_path(line[len("rename from "):]))
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("rename to "):
            norm = normalize_changed_path(_unquote_git_path(line[len("rename to "):]))
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("copy from "):
            norm = normalize_changed_path(_unquote_git_path(line[len("copy from "):]))
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("copy to "):
            norm = normalize_changed_path(_unquote_git_path(line[len("copy to "):]))
            if norm:
                explicit_header_paths.add(norm)
        elif line.startswith("Binary files "):
            bm = _BINARY_DIFF_RE.match(line)
            if bm:
                for grp in bm.groups():
                    if grp:
                        norm = normalize_changed_path(_unquote_git_path(f'"{grp}"' if "\\" in grp else grp))
                        if norm:
                            explicit_header_paths.add(norm)
    if explicit_header_paths:
        return explicit_header_paths
    if section_lines and section_lines[0].startswith("diff --git "):
        found.update(_parse_diff_git_header_paths(section_lines[0]))
    return found


def collect_owner_evidence_bundle(
    *,
    tmpdir: Path,
    repo: str,
    main_sha: str,
    release_sha: str,
    changed_files: Sequence[str],
    approval_prs: Sequence[Any],
    integrated_pr_nums: Sequence[int] = (),
    impacted_module_owners: Sequence[str] = (),
    active_required_checks: Sequence[str] = (),
    check_runs: Optional[Sequence[Mapping[str, Any]]] = None,
    max_patch_bytes: Optional[int] = None,
    require_ci_check_runs: bool = True,
    fail_closed_on_incomplete: bool = True,
    run_git_fn: Optional[Callable[[List[str]], str]] = None,
) -> OwnerEvidenceBundle:
    """Collect a deterministic, checksummed evidence bundle from local git + verified CI data."""
    base_sha = (main_sha or "").strip().lower()
    head_sha = (release_sha or "").strip().lower()
    if not _FULL_SHA_RE.fullmatch(base_sha):
        raise EvidenceBundleError(f"Invalid base main_sha for evidence bundle: {main_sha!r} (Fail-Closed)")
    if not _FULL_SHA_RE.fullmatch(head_sha):
        raise EvidenceBundleError(f"Invalid candidate release_sha for evidence bundle: {release_sha!r} (Fail-Closed)")
    clean_repo = (repo or "").strip()
    if not clean_repo:
        raise EvidenceBundleError("Empty repo name for evidence bundle (Fail-Closed)")

    if max_patch_bytes is None:
        patch_budget = resolve_max_patch_bytes()
    else:
        if isinstance(max_patch_bytes, bool) or not isinstance(max_patch_bytes, int):
            raise EvidenceBundleError(
                f"Invalid max_patch_bytes={max_patch_bytes!r} (must be positive int, not bool) (Fail-Closed)"
            )
        patch_budget = max_patch_bytes
    if patch_budget <= 0 or patch_budget > MAX_CONFIGURABLE_PATCH_BYTES:
        raise EvidenceBundleError(
            f"Invalid max_patch_bytes={patch_budget} (allowed 1..{MAX_CONFIGURABLE_PATCH_BYTES}) (Fail-Closed)"
        )

    git_argv = [
        "git", "-c", "core.quotePath=false", "diff",
        "--no-color", "--no-ext-diff", f"{base_sha}..{head_sha}",
    ]
    try:
        if run_git_fn is not None:
            raw_diff = run_git_fn(git_argv)
        else:
            proc = subprocess.run(
                git_argv,
                cwd=str(tmpdir),
                capture_output=True,
                text=True,
                errors="replace",
                check=True,
                timeout=60,
            )
            raw_diff = proc.stdout
    except Exception as exc:
        raise EvidenceBundleError(
            f"Failed to collect raw git diff {base_sha[:12]}..{head_sha[:12]}: {exc} (Fail-Closed)"
        ) from exc

    if raw_diff is None:
        raw_diff = ""
    raw_diff_bytes = utf8_byte_len(raw_diff)
    raw_diff_sha256 = hashlib.sha256(raw_diff.encode("utf-8")).hexdigest()

    if changed_files and not raw_diff.strip():
        raise EvidenceBundleError(
            f"Collected empty raw git diff for {len(changed_files)} changed file(s) "
            f"in {base_sha[:12]}..{head_sha[:12]} (Fail-Closed)"
        )

    incomplete_reasons: List[str] = []
    patch_truncated = raw_diff_bytes > patch_budget
    if patch_truncated:
        incomplete_reasons.append(f"raw_diff_exceeds_budget ({raw_diff_bytes}B > {patch_budget}B)")
        effective_diff = truncate_utf8_bytes(raw_diff, patch_budget, prefer_newline=True)
    else:
        effective_diff = raw_diff

    required_sorted = tuple(sorted({str(c).strip() for c in active_required_checks if str(c).strip()}))
    latest_checks = _latest_check_runs_by_name(
        check_runs or (),
        required_names=required_sorted if required_sorted else (),
    )
    ci_checks_tuple = tuple(latest_checks[name] for name in sorted(latest_checks))

    if required_sorted:
        if check_runs is None:
            if require_ci_check_runs:
                ci_verified = False
                incomplete_reasons.append("missing_required_ci_check_runs")
            else:
                ci_verified = True
        else:
            bad_checks: List[str] = []
            for req_name in required_sorted:
                rec = latest_checks.get(req_name)
                if rec is None:
                    bad_checks.append(f"{req_name}:missing")
                elif rec["status"] != "completed" or rec["conclusion"] != "success":
                    bad_checks.append(f"{req_name}:{rec['status']}/{rec['conclusion']}")
            if bad_checks:
                ci_verified = False
                incomplete_reasons.append(f"required_ci_not_green ({', '.join(bad_checks)})")
            else:
                ci_verified = True
    else:
        ci_verified = True

    integrated_set = {int(n) for n in integrated_pr_nums}
    pr_records_list: List[Dict[str, Any]] = []
    for pr in sorted(approval_prs, key=lambda item: int(getattr(item, "number", 0))):
        pr_num = int(getattr(pr, "number", 0))
        pr_title = sanitize_path_for_prompt(str(getattr(pr, "title", "") or "").strip())
        pr_head = sanitize_path_for_prompt(str(getattr(pr, "head_sha", "") or "").strip())
        pr_records_list.append({
            "number": pr_num,
            "state": "MERGED" if pr_num in integrated_set else "OPEN",
            "head_sha": pr_head,
            "title": pr_title,
        })
    pr_records = tuple(pr_records_list)
    impacted_tuple = tuple(sorted({str(o).strip().upper() for o in impacted_module_owners if str(o).strip()}))

    canonical_payload = {
        "repo": clean_repo,
        "base_sha": base_sha,
        "release_sha": head_sha,
        "pr_records": list(pr_records),
        "ci_checks": list(ci_checks_tuple),
        "required_checks": list(required_sorted),
        "impacted_module_owners": list(impacted_tuple),
        "raw_diff_sha256": raw_diff_sha256,
        "raw_diff_bytes": raw_diff_bytes,
        "patch_truncated": patch_truncated,
        "ci_verified": ci_verified,
        "incomplete_reasons": list(incomplete_reasons),
    }
    bundle_sha256 = hashlib.sha256(
        json.dumps(canonical_payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    bundle = OwnerEvidenceBundle(
        repo=clean_repo,
        base_sha=base_sha,
        release_sha=head_sha,
        pr_records=pr_records,
        ci_checks=ci_checks_tuple,
        required_checks=required_sorted,
        impacted_module_owners=impacted_tuple,
        raw_diff=effective_diff,
        raw_diff_bytes=raw_diff_bytes,
        raw_diff_sha256=raw_diff_sha256,
        max_patch_bytes=patch_budget,
        patch_truncated=patch_truncated,
        ci_verified=ci_verified,
        incomplete_reasons=tuple(incomplete_reasons),
        bundle_sha256=bundle_sha256,
    )
    if fail_closed_on_incomplete and not bundle.is_complete:
        raise EvidenceBundleError(
            f"Incomplete inline evidence bundle for {head_sha[:12]}: "
            f"{'; '.join(bundle.incomplete_reasons) or 'unspecified'} (Fail-Closed)"
        )
    return bundle


def render_owner_evidence_bundle(
    bundle: OwnerEvidenceBundle,
    *,
    stage1_approvals: Sequence[Any] = (),
    is_chief: bool = False,
    scoped_files: Optional[Sequence[str]] = None,
    fail_closed_on_empty_scope: bool = True,
) -> str:
    """Render a deterministic, human- and machine-auditable inline evidence block."""
    normalized_scoped = (
        [normalize_changed_path(p) for p in scoped_files if normalize_changed_path(p)]
        if (not is_chief and scoped_files is not None)
        else None
    )
    rendered_diff = (
        filter_unified_diff_for_files(bundle.raw_diff, normalized_scoped)
        if normalized_scoped is not None
        else bundle.raw_diff
    )
    empty_scoped_diff = bool(normalized_scoped) and not rendered_diff.strip()
    if empty_scoped_diff and fail_closed_on_empty_scope:
        raise EvidenceBundleError(
            f"Domain-scoped unified diff slice is empty for {len(normalized_scoped)} scoped file(s) "
            f"in {bundle.base_sha[:12]}..{bundle.release_sha[:12]} (Fail-Closed)"
        )
    extra_incomplete: List[str] = list(bundle.incomplete_reasons)
    if empty_scoped_diff:
        extra_incomplete.append(f"empty_scoped_diff ({len(normalized_scoped)} scoped file(s))")

    if bundle.is_complete and not empty_scoped_diff:
        status_line = EVIDENCE_BUNDLE_COMPLETE_MARKER
    else:
        reasons = "; ".join(extra_incomplete) or "incomplete"
        status_line = (
            f"{EVIDENCE_BUNDLE_INCOMPLETE_MARKER} ({reasons}) — "
            "FAIL-CLOSED: Evidence is incomplete/truncated; you MUST output `verdict: REJECT`."
        )

    lines: List[str] = [
        EVIDENCE_BUNDLE_HEADER,
        f"- Status: `{status_line}`",
        f"- Bundle SHA-256: `{bundle.bundle_sha256}`",
        f"- Target Repo: `{sanitize_path_for_prompt(bundle.repo)}`",
        f"- Exact Diff Range: `{bundle.base_sha}..{bundle.release_sha}`",
        (
            f"- Raw Diff SHA-256: `{bundle.raw_diff_sha256}` "
            f"({bundle.raw_diff_bytes} bytes, max_budget={bundle.max_patch_bytes} bytes, "
            f"truncated={'yes' if bundle.patch_truncated else 'no'})"
        ),
        "",
        "### Included PRs & Verified Metadata",
    ]
    if bundle.pr_records:
        for pr in bundle.pr_records:
            head_part = f", head_sha=`{pr['head_sha']}`" if pr["head_sha"] else ""
            title_part = f" — {pr['title']}" if pr["title"] else ""
            lines.append(f"- PR #{pr['number']} (`{pr['state']}`{head_part}){title_part}")
    else:
        lines.append("- (none)")

    lines.append("")
    lines.append(f"### Verified CI Check Runs (`{bundle.release_sha}`)")
    if bundle.ci_checks:
        req_set = set(bundle.required_checks)
        for chk in bundle.ci_checks:
            req_tag = " [REQUIRED]" if chk["name"] in req_set else ""
            lines.append(
                f"- `{sanitize_path_for_prompt(chk['name'])}`{req_tag}: "
                f"`{chk['status']}` / `{chk['conclusion']}`"
            )
    elif bundle.required_checks:
        lines.append(
            "- Required checks pre-verified by control plane: "
            + ", ".join(f"`{sanitize_path_for_prompt(c)}`" for c in bundle.required_checks)
        )
    else:
        lines.append("- (no required checks configured)")

    lines.append("")
    lines.append("### Stage 1 Module Owner Status")
    if not bundle.impacted_module_owners:
        lines.append(
            "- Impacted Stage 1 Owners (0): none matched by `release-owners.json`; "
            "Chief Owner A is the sole required Owner Gate for this candidate."
        )
    elif is_chief:
        approved_map = {
            str(getattr(ap, "owner", "")).strip().upper(): ap
            for ap in stage1_approvals
            if getattr(ap, "release_sha", "") == bundle.release_sha
        }
        for oid in bundle.impacted_module_owners:
            ap = approved_map.get(oid)
            if ap is not None:
                sid = sanitize_path_for_prompt(str(getattr(ap, "session_id", "") or "").strip())
                lines.append(
                    f"- Owner {oid}: `{getattr(ap, 'verdict', 'UNKNOWN')}` "
                    f"(session=`{sid}`, release_sha=`{bundle.release_sha}`)"
                )
            else:
                lines.append(f"- Owner {oid}: `MISSING` (Fail-Closed)")
    else:
        lines.append(
            "- Impacted Stage 1 Owners: "
            + ", ".join(f"Owner {oid}" for oid in bundle.impacted_module_owners)
        )

    lines.append("")
    if normalized_scoped is not None:
        scoped_sha = hashlib.sha256(rendered_diff.encode("utf-8")).hexdigest()
        lines.append(
            f"### Domain-Scoped Raw Unified Diff (`{bundle.base_sha}..{bundle.release_sha}`, "
            f"scoped_files={len(normalized_scoped)}, scoped_sha256=`{scoped_sha}`)"
        )
    else:
        lines.append(f"### Raw Unified Diff (`{bundle.base_sha}..{bundle.release_sha}`)")
    open_fence, close_fence = _safe_markdown_fence(rendered_diff, lang="diff")
    lines.append(open_fence)
    if rendered_diff:
        lines.append(rendered_diff.rstrip("\n"))
    if bundle.patch_truncated:
        lines.append(
            f"... [INCOMPLETE_RAW_DIFF: kept <= {bundle.max_patch_bytes}/{bundle.raw_diff_bytes}B, "
            f"full_sha256={bundle.raw_diff_sha256} — FAIL-CLOSED]"
        )
    lines.append(close_fence)
    return "\n".join(lines) + "\n\n"


def prompt_has_incomplete_evidence_bundle(prompt: str) -> Tuple[bool, str]:
    """Fail-Closed check: detect incomplete or budget-truncated inline evidence bundles.

    Ignores fenced code blocks (e.g. ``~~~~diff ... ~~~~``) so legitimate diffs
    mentioning guard literal strings cannot trigger a Self-DoS, while strictly
    inspecting control-plane status and truncation lines outside fences.
    """
    text = prompt or ""
    in_fence_char = ""
    in_fence_len = 0
    in_bundle_header = False
    for line in text.splitlines():
        fm = _FENCE_OPEN_RE.match(line)
        if in_fence_char:
            if (
                fm
                and fm.group(1)[0] == in_fence_char
                and len(fm.group(1)) >= in_fence_len
                and not fm.group(2).strip()
            ):
                in_fence_char = ""
                in_fence_len = 0
            continue
        if fm:
            in_fence_char = fm.group(1)[0]
            in_fence_len = len(fm.group(1))
            in_bundle_header = False
            continue
        stripped = line.strip()
        if stripped == EVIDENCE_BUNDLE_HEADER:
            in_bundle_header = True
            continue
        if stripped.startswith("#"):
            in_bundle_header = False
        if in_bundle_header:
            sm = _STATUS_LINE_RE.match(line)
            if sm and EVIDENCE_BUNDLE_INCOMPLETE_MARKER in sm.group(1):
                return True, "inline evidence bundle marked INCOMPLETE (Fail-Closed)"
        if _SECTION_TRUNCATED_LINE_RE.match(line):
            return True, "inline evidence bundle section truncated for prompt byte budget (Fail-Closed)"
        bm = _PROMPT_BUDGET_TRUNCATED_LINE_RE.match(line)
        if bm:
            trimmed = {part.strip() for part in bm.group(1).split(",") if part.strip()}
            if "evidence_bundle" in trimmed or "last_resort_context" in trimmed:
                return True, f"inline evidence bundle truncated by prompt budget ({bm.group(1)}) (Fail-Closed)"
    return False, "OK"
