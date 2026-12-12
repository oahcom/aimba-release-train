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
except ImportError:
    from release_approval_roster import (  # type: ignore[no-redef]
        normalize_changed_path,
        sanitize_path_for_prompt,
    )
    from release_train_prompt_budget import truncate_utf8_bytes, utf8_byte_len  # type: ignore[no-redef]

EVIDENCE_BUNDLE_HEADER = "## Dispatcher-Verified Inline Evidence Bundle"
EVIDENCE_BUNDLE_COMPLETE_MARKER = "AIMBA_INLINE_EVIDENCE_BUNDLE: COMPLETE"
EVIDENCE_BUNDLE_INCOMPLETE_MARKER = "AIMBA_INLINE_EVIDENCE_BUNDLE: INCOMPLETE"
DEFAULT_MAX_PATCH_BYTES = 12_000
MAX_CONFIGURABLE_PATCH_BYTES = 24_000
_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PROMPT_BUDGET_TRUNCATED_RE = re.compile(r"\[PROMPT_BUDGET_TRUNCATED:[^\]]*\btrimmed=([^\s\]]+)")
_SECTION_TRUNCATED_RE = re.compile(r"\[TRUNCATED:\s*evidence_bundle\b")
_DIFF_GIT_HEADER_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")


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
) -> Dict[str, Dict[str, str]]:
    """Deduplicate GitHub check runs by name, keeping the highest numeric id (or latest entry)."""
    best: Dict[str, Tuple[int, int, Dict[str, str]]] = {}
    for idx, item in enumerate(check_runs):
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        raw_id = item.get("id")
        try:
            numeric_id = int(raw_id) if raw_id is not None and not isinstance(raw_id, bool) else -1
        except (TypeError, ValueError):
            numeric_id = -1
        entry = {
            "name": name,
            "status": str(item.get("status") or "").strip().lower() or "unknown",
            "conclusion": str(item.get("conclusion") or "").strip().lower() or "none",
        }
        prev = best.get(name)
        if prev is None or (numeric_id, idx) > (prev[0], prev[1]):
            best[name] = (numeric_id, idx, entry)
    return {name: best[name][2] for name in sorted(best)}


def _safe_markdown_fence(body: str, lang: str = "diff") -> Tuple[str, str]:
    """Return an opening/closing tilde fence guaranteed not to collide with content."""
    longest = 0
    for m in re.finditer(r"~{3,}", body or ""):
        longest = max(longest, len(m.group(0)))
    fence = "~" * max(4, longest + 1)
    return f"{fence}{lang}", fence


def filter_unified_diff_for_files(raw_diff: str, allowed_files: Sequence[str]) -> str:
    """Filter a unified `git diff` string to only sections matching `allowed_files`."""
    if not raw_diff or not allowed_files:
        return ""
    allowed_set = {normalize_changed_path(p) for p in allowed_files if normalize_changed_path(p)}
    if not allowed_set:
        return ""
    kept_sections: List[str] = []
    current_lines: List[str] = []
    keep_current = False
    for line in raw_diff.splitlines(keepends=True):
        m = _DIFF_GIT_HEADER_RE.match(line.rstrip("\r\n"))
        if m:
            if current_lines and keep_current:
                kept_sections.append("".join(current_lines))
            a_path = normalize_changed_path(m.group(1))
            b_path = normalize_changed_path(m.group(2))
            keep_current = (a_path in allowed_set) or (b_path in allowed_set)
            current_lines = [line]
        elif current_lines:
            current_lines.append(line)
    if current_lines and keep_current:
        kept_sections.append("".join(current_lines))
    return "".join(kept_sections)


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

    patch_budget = resolve_max_patch_bytes() if max_patch_bytes is None else int(max_patch_bytes)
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
    latest_checks = _latest_check_runs_by_name(check_runs or ())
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
) -> str:
    """Render a deterministic, human- and machine-auditable inline evidence block."""
    if bundle.is_complete:
        status_line = EVIDENCE_BUNDLE_COMPLETE_MARKER
    else:
        reasons = "; ".join(bundle.incomplete_reasons) or "incomplete"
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
    if (not is_chief) and scoped_files is not None:
        rendered_diff = filter_unified_diff_for_files(bundle.raw_diff, scoped_files)
        scoped_sha = hashlib.sha256(rendered_diff.encode("utf-8")).hexdigest()
        lines.append(
            f"### Domain-Scoped Raw Unified Diff (`{bundle.base_sha}..{bundle.release_sha}`, "
            f"scoped_files={len(scoped_files)}, scoped_sha256=`{scoped_sha}`)"
        )
    else:
        rendered_diff = bundle.raw_diff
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
    """Fail-Closed check: detect incomplete or budget-truncated inline evidence bundles."""
    text = prompt or ""
    if EVIDENCE_BUNDLE_INCOMPLETE_MARKER in text:
        return True, "inline evidence bundle marked INCOMPLETE (Fail-Closed)"
    if _SECTION_TRUNCATED_RE.search(text):
        return True, "inline evidence bundle section truncated for prompt byte budget (Fail-Closed)"
    m = _PROMPT_BUDGET_TRUNCATED_RE.search(text)
    if m:
        trimmed = {part.strip() for part in m.group(1).split(",") if part.strip()}
        if "evidence_bundle" in trimmed or "last_resort_context" in trimmed:
            return True, f"inline evidence bundle truncated by prompt budget ({m.group(1)}) (Fail-Closed)"
    return False, "OK"
